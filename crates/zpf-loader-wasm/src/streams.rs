//! 一条流在加载器里的队列和发送额度。
//!
//! 内核的 `stream_frame` / `stream_grant` 不能阻塞，也不能去拿 `Store` 锁：
//! guest 正卡在 `stream-read` 时，那把锁在宿主函数手里。

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::c_void;
use std::mem::offset_of;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::{Notify, Semaphore};
use zpf_abi::{frame_kind, status, ZBytes, ZCompletion, ZFrame, ZHostApi, ZResult, ZStreamParams};

use crate::options::RestartTracker;

/// 内核送来的一帧。字节已经从 `ZFrame` 里复制出来。
pub(crate) enum InFrame {
    Data(Vec<u8>),
    End,
    Failed {
        code: u32,
        retryable: bool,
        message: String,
    },
}

pub(crate) fn decode_in_frame(
    kind: u32,
    code: u32,
    retryable: u8,
    data: Vec<u8>,
) -> Option<InFrame> {
    match kind {
        frame_kind::DATA => Some(InFrame::Data(data)),
        frame_kind::END => Some(InFrame::End),
        frame_kind::ERROR => Some(InFrame::Failed {
            code,
            retryable: retryable != 0,
            message: String::from_utf8_lossy(&data).into_owned(),
        }),
        _ => None,
    }
}

/// 让发送端从额度等待里醒来的原因。
#[derive(Clone)]
pub(crate) struct StreamFault {
    pub code: u32,
    pub retryable: bool,
    pub message: String,
}

/// 内核帧进入本端之后的处置。额度归还必须在放下流槽锁之后做，避免宿主回调再进来时把自己卡住。
enum Ingest {
    Quiet,
    /// 这帧不再交给读者，调用方归还 1 点额度。
    Grant,
    /// 两端都已结束且没有读者，调用方摘掉流槽。
    DropSlot,
    PeerFailed {
        code: u32,
        retryable: bool,
        message: String,
        drop_slot: bool,
    },
}

/// 全部流。奇数 sid 从 1 开始，由 guest 的 `stream-open` 分配。
pub(crate) struct StreamHub {
    /// 下一次 guest 打开流要用的 sid。
    next_sid: AtomicU64,
    table: Mutex<HashMap<u64, Arc<StreamSlot>>>,
    /// 已经摘掉、但内核仍可能送来扣过额度的数据帧。终止帧不占额度，条目留到实例结束。
    sinks: Mutex<HashSet<u64>>,
    /// 调用 `stream_frame` / `stream_grant` 用。不形成 `&ZHostApi`。
    host: *const ZHostApi,
    /// 入站流成功接受（`accept_ok`）时把池的连续 trap 计数清零。
    restart_tracker: Arc<RestartTracker>,
}

// SAFETY: 指针在实例存活期间有效，函数表可跨线程调用。
unsafe impl Send for StreamHub {}
// SAFETY: 同上。表本身用互斥锁保护。
unsafe impl Sync for StreamHub {}

impl StreamHub {
    pub(crate) fn new(host: *const ZHostApi, restart_tracker: Arc<RestartTracker>) -> Self {
        Self {
            next_sid: AtomicU64::new(1),
            table: Mutex::new(HashMap::new()),
            sinks: Mutex::new(HashSet::new()),
            host,
            restart_tracker,
        }
    }

    pub(crate) fn new_inbound_slot(
        &self,
        initial_credit: u32,
        max_frame: usize,
        done: ZCompletion,
    ) -> Arc<StreamSlot> {
        StreamSlot::from_kernel(
            initial_credit,
            max_frame,
            done,
            Arc::clone(&self.restart_tracker),
        )
    }

    /// 与 `zpf-sdk` 相同：1、3、5……
    pub(crate) fn alloc_sid(&self) -> u64 {
        self.next_sid.fetch_add(2, Ordering::Relaxed)
    }

    pub(crate) fn try_insert(&self, sid: u64, slot: Arc<StreamSlot>) -> bool {
        let mut table = lock_map(&self.table);
        if table.contains_key(&sid) {
            return false;
        }
        table.insert(sid, slot);
        true
    }

    pub(crate) fn get(&self, sid: u64) -> Option<Arc<StreamSlot>> {
        lock_map(&self.table).get(&sid).cloned()
    }

    /// 内核还没把流建起来。摘掉即可，不必替不存在的窗口还额度。
    pub(crate) fn remove(&self, sid: u64) {
        lock_map(&self.table).remove(&sid);
    }

    pub(crate) fn contains(&self, sid: u64) -> bool {
        lock_map(&self.table).contains_key(&sid)
    }

    /// 还在队列里、尚未交给读者的数据帧数量。流已经摘掉时是 0。
    #[cfg(test)]
    pub(crate) fn queued_data(&self, sid: u64) -> usize {
        self.get(sid).map(|slot| slot.queued_data()).unwrap_or(0)
    }

    pub(crate) fn push(&self, sid: u64, frame: InFrame) {
        let Some(slot) = self.get(sid) else {
            // 流槽可以先摘掉。对端已经扣过额度的数据帧不能因为 sid 不在表里就丢掉。
            if matches!(frame, InFrame::Data(_)) && self.is_sink(sid) {
                self.grant_peer(sid, 1);
            }
            return;
        };
        match slot.ingest(frame) {
            Ingest::Quiet => {}
            Ingest::Grant => self.grant_peer(sid, 1),
            Ingest::DropSlot => self.forget_live(sid, &slot),
            Ingest::PeerFailed {
                code,
                retryable,
                message,
                drop_slot,
            } => {
                slot.fail_writers(code, retryable, message);
                if drop_slot {
                    self.forget_live(sid, &slot);
                }
            }
        }
    }

    /// guest 的 `stream-cancel`。与 `zpf-sdk` 的 `StreamSender::fail` 一样，
    /// 用 `ZHostApi.stream_frame` 发一条取消错误帧通知内核。已经排在前面的数据帧仍留给 `stream-read`。
    pub(crate) fn guest_cancel(&self, sid: u64) {
        let Some(slot) = self.get(sid) else {
            return;
        };
        if !slot.begin_terminal() {
            return;
        }
        slot.push_cancel_marker();
        slot.fail_writers(status::CANCELLED, false, "流被取消".into());
        self.send_error(sid, status::CANCELLED, false, "流被取消");
    }

    /// 内核已经接受这条流，但 guest 不会再读。先还掉排队的数据帧，再摘掉。
    /// 之后迟到的数据帧走 sink，仍然还额度。
    pub(crate) fn abandon_after_accept(&self, sid: u64, code: u32, message: &str) {
        let Some(slot) = self.get(sid) else {
            self.remember_sink(sid);
            return;
        };
        if slot.begin_terminal() {
            self.send_error(sid, code, false, message);
        }
        let (grants, _) = slot.seal_receiver();
        self.grant_peer(sid, grants);
        self.forget_live(sid, &slot);
    }

    pub(crate) fn grant(&self, sid: u64, credit: u32) {
        if let Some(slot) = self.get(sid) {
            slot.add_credit(credit);
        }
    }

    /// 处理函数返回后不再读。已经排队的数据帧立刻把额度还回去。
    /// 两端都结束时摘掉流槽；摘掉之后的数据帧由 sink 继续还额度。
    pub(crate) fn mark_receiver_gone(&self, sid: u64) {
        let Some(slot) = self.get(sid) else {
            return;
        };
        let (grants, drop_slot) = slot.seal_receiver();
        self.grant_peer(sid, grants);
        if drop_slot {
            self.forget_live(sid, &slot);
        }
    }

    /// 在表锁里先摘槽再记 sink，避免中间有一帧两边都看不见。
    fn forget_live(&self, sid: u64, slot: &Arc<StreamSlot>) {
        let mut table = lock_map(&self.table);
        if table.get(&sid).is_some_and(|cur| Arc::ptr_eq(cur, slot)) {
            table.remove(&sid);
            lock_sinks(&self.sinks).insert(sid);
        }
    }

    fn is_sink(&self, sid: u64) -> bool {
        lock_sinks(&self.sinks).contains(&sid)
    }

    fn remember_sink(&self, sid: u64) {
        lock_sinks(&self.sinks).insert(sid);
    }

    pub(crate) fn send_data(&self, sid: u64, data: &[u8]) -> Result<(), EmitFail> {
        emit_frame(
            self.host,
            sid,
            ZFrame {
                kind: frame_kind::DATA,
                code: 0,
                retryable: 0,
                _pad: [0; 7],
                data: ZBytes::borrowed(data),
            },
        )
    }

    pub(crate) fn send_end(&self, sid: u64) {
        let _ = emit_frame(
            self.host,
            sid,
            ZFrame {
                kind: frame_kind::END,
                code: 0,
                retryable: 0,
                _pad: [0; 7],
                data: ZBytes::EMPTY,
            },
        );
    }

    pub(crate) fn send_error(&self, sid: u64, code: u32, retryable: bool, message: &str) {
        let _ = emit_frame(
            self.host,
            sid,
            ZFrame {
                kind: frame_kind::ERROR,
                code,
                retryable: u8::from(retryable),
                _pad: [0; 7],
                data: ZBytes::borrowed(message.as_bytes()),
            },
        );
    }

    pub(crate) fn grant_peer(&self, sid: u64, credit: u32) {
        emit_grant(self.host, sid, credit);
    }
}

/// 接收端是否还在、队列、以及两端是否已经结束。这三件事必须同一把锁，
/// 否则 `mark_receiver_gone` 排空之后，`push` 仍可能把数据帧放进去。
struct SlotState {
    queue: VecDeque<InFrame>,
    receiver_gone: bool,
    recv_done: bool,
    send_done: bool,
}

pub(crate) struct StreamSlot {
    state: Mutex<SlotState>,
    readable: Notify,
    credit: Semaphore,
    /// 对端错误或本端取消。发送端拿不到额度时返回这个，而不是一直等。
    failed: Notify,
    writer_fault: Mutex<Option<StreamFault>>,
    max_frame: AtomicUsize,
    pending: PendingDone,
}

impl StreamSlot {
    pub(crate) fn from_kernel(
        initial_credit: u32,
        max_frame: usize,
        done: ZCompletion,
        restart_tracker: Arc<RestartTracker>,
    ) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(SlotState::fresh()),
            readable: Notify::new(),
            credit: permits(initial_credit),
            failed: Notify::new(),
            writer_fault: Mutex::new(None),
            max_frame: AtomicUsize::new(max_frame),
            pending: PendingDone::inbound(done, restart_tracker),
        })
    }

    pub(crate) fn from_guest() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(SlotState::fresh()),
            readable: Notify::new(),
            credit: permits(0),
            failed: Notify::new(),
            writer_fault: Mutex::new(None),
            max_frame: AtomicUsize::new(0),
            pending: PendingDone::outbound(),
        })
    }

    pub(crate) fn accept_ok(&self) {
        self.pending.accept_ok();
    }

    /// 还没接受时，用这次错误完成内核的 `done`。已经接受过则返回 `false`。
    pub(crate) fn reject(&self, code: u32, retryable: bool, fatal: bool, message: &str) -> bool {
        self.pending.reject(code, retryable, fatal, message)
    }

    pub(crate) fn set_params(&self, params: ZStreamParams) {
        self.max_frame
            .store(params.max_frame_size as usize, Ordering::SeqCst);
        self.add_credit(params.initial_credit);
    }

    pub(crate) fn max_frame(&self) -> usize {
        self.max_frame.load(Ordering::SeqCst)
    }

    pub(crate) fn pop(&self) -> Option<InFrame> {
        lock_state(&self.state).queue.pop_front()
    }

    /// 取消已经把帧取出时放回去。接收端已经离开则数据帧不再入队，调用方要还额度。
    pub(crate) fn unpop(&self, frame: InFrame) -> bool {
        let mut state = lock_state(&self.state);
        if state.receiver_gone && matches!(frame, InFrame::Data(_)) {
            return true;
        }
        state.queue.push_front(frame);
        drop(state);
        self.readable.notify_one();
        false
    }

    #[cfg(test)]
    fn queued_data(&self) -> usize {
        lock_state(&self.state)
            .queue
            .iter()
            .filter(|frame| matches!(frame, InFrame::Data(_)))
            .count()
    }

    /// 检查、入队、以及「不再交给读者就还额度」都在 `state` 这把锁里决定。
    fn ingest(&self, frame: InFrame) -> Ingest {
        let mut state = lock_state(&self.state);
        match frame {
            InFrame::Data(_) if state.receiver_gone || state.recv_done => Ingest::Grant,
            InFrame::Data(data) => {
                state.queue.push_back(InFrame::Data(data));
                drop(state);
                self.readable.notify_one();
                Ingest::Quiet
            }
            InFrame::End => {
                if state.recv_done {
                    return Ingest::Quiet;
                }
                state.recv_done = true;
                if state.receiver_gone {
                    return if state.send_done {
                        Ingest::DropSlot
                    } else {
                        Ingest::Quiet
                    };
                }
                state.queue.push_back(InFrame::End);
                drop(state);
                self.readable.notify_one();
                Ingest::Quiet
            }
            InFrame::Failed {
                code,
                retryable,
                message,
            } => {
                let first = !state.recv_done;
                state.recv_done = true;
                state.send_done = true;
                let drop_slot = state.receiver_gone;
                if first && !drop_slot {
                    state.queue.push_back(InFrame::Failed {
                        code,
                        retryable,
                        message: message.clone(),
                    });
                    drop(state);
                    self.readable.notify_one();
                }
                Ingest::PeerFailed {
                    code,
                    retryable,
                    message,
                    drop_slot,
                }
            }
        }
    }

    /// 挂到已有数据帧后面。不把接收方向标成结束，读者还能把前面的数据读走。
    fn push_cancel_marker(&self) {
        let mut state = lock_state(&self.state);
        if state.receiver_gone || state.recv_done {
            return;
        }
        state.queue.push_back(InFrame::Failed {
            code: status::CANCELLED,
            retryable: false,
            message: "流被取消".into(),
        });
        drop(state);
        self.readable.notify_one();
    }

    /// 不再有人读。返回要归还的额度，以及能否摘掉这条流。
    fn seal_receiver(&self) -> (u32, bool) {
        let mut state = lock_state(&self.state);
        state.receiver_gone = true;
        let mut grants = 0u32;
        for frame in state.queue.drain(..) {
            if matches!(frame, InFrame::Data(_)) {
                grants = grants.saturating_add(1);
            }
        }
        let drop_slot = state.send_done && state.recv_done;
        (grants, drop_slot)
    }

    pub(crate) async fn wait_readable(&self) {
        self.readable.notified().await;
    }

    pub(crate) async fn wait_failed(&self) {
        self.failed.notified().await;
    }

    pub(crate) fn credit(&self) -> &Semaphore {
        &self.credit
    }

    pub(crate) fn writer_fault(&self) -> Option<StreamFault> {
        lock_fault(&self.writer_fault).clone()
    }

    pub(crate) fn fail_writers(&self, code: u32, retryable: bool, message: String) {
        {
            let mut fault = lock_fault(&self.writer_fault);
            if fault.is_none() {
                *fault = Some(StreamFault {
                    code,
                    retryable,
                    message,
                });
            }
        }
        self.failed.notify_waiters();
        // 没有人在等时也留一个许可，后来的 `stream-write` 不会错过这次失败。
        self.failed.notify_one();
    }

    pub(crate) fn add_credit(&self, n: u32) {
        if n == 0 {
            return;
        }
        let room = Semaphore::MAX_PERMITS.saturating_sub(self.credit.available_permits());
        let add = (n as usize).min(room);
        if add > 0 {
            self.credit.add_permits(add);
        }
    }

    /// 这个方向的终止帧只能发一次。
    pub(crate) fn begin_terminal(&self) -> bool {
        let mut state = lock_state(&self.state);
        if state.send_done {
            return false;
        }
        state.send_done = true;
        true
    }
}

impl SlotState {
    fn fresh() -> Self {
        Self {
            queue: VecDeque::new(),
            receiver_gone: false,
            recv_done: false,
            send_done: false,
        }
    }
}

fn permits(initial: u32) -> Semaphore {
    let n = (initial as usize).min(Semaphore::MAX_PERMITS);
    Semaphore::new(n)
}

struct PendingDone {
    inner: Mutex<PendingInner>,
    restart_tracker: Option<Arc<RestartTracker>>,
}

struct PendingInner {
    done: Option<CompletionPtr>,
    accepted: bool,
}

struct CompletionPtr {
    ctx: *mut c_void,
    complete: unsafe extern "C" fn(*mut c_void, ZResult),
}

// SAFETY: 完成回调可在任意线程调用，`ctx` 由内核保持到回调结束。
unsafe impl Send for CompletionPtr {}
// SAFETY: 同上。真正调用前会先把指针从互斥锁里取出。
unsafe impl Sync for CompletionPtr {}

impl PendingDone {
    fn inbound(done: ZCompletion, restart_tracker: Arc<RestartTracker>) -> Self {
        Self {
            inner: Mutex::new(PendingInner {
                done: Some(CompletionPtr {
                    ctx: done.ctx,
                    complete: done.complete,
                }),
                accepted: false,
            }),
            restart_tracker: Some(restart_tracker),
        }
    }

    fn outbound() -> Self {
        Self {
            inner: Mutex::new(PendingInner {
                done: None,
                accepted: true,
            }),
            restart_tracker: None,
        }
    }

    fn accept_ok(&self) {
        let done = {
            let mut inner = lock_pending(&self.inner);
            if inner.accepted {
                return;
            }
            inner.accepted = true;
            inner.done.take()
        };
        if let Some(done) = done {
            if let Some(tracker) = &self.restart_tracker {
                tracker.on_call_succeeded();
            }
            finish_ptr(done, ZResult::ok(ZBytes::EMPTY, zpf_abi::codec::RAW));
        }
    }

    fn reject(&self, code: u32, retryable: bool, fatal: bool, message: &str) -> bool {
        let done = {
            let mut inner = lock_pending(&self.inner);
            if inner.accepted {
                return false;
            }
            inner.accepted = true;
            inner.done.take()
        };
        let Some(done) = done else {
            return false;
        };
        let mut result = ZResult::err(code, retryable, ZBytes::borrowed(message.as_bytes()));
        if code == status::PLUGIN_FAULT && !fatal {
            result._pad[0] = 1;
        }
        finish_ptr(done, result);
        true
    }
}

impl Drop for PendingDone {
    fn drop(&mut self) {
        let done = lock_pending(&self.inner).done.take();
        if let Some(done) = done {
            let result = ZResult::err(
                status::INTERNAL,
                false,
                ZBytes::borrowed("加载器没有完成这次流打开".as_bytes()),
            );
            finish_ptr(done, result);
        }
    }
}

fn finish_ptr(done: CompletionPtr, result: ZResult) {
    unsafe { (done.complete)(done.ctx, result) };
}

fn lock_map(
    table: &Mutex<HashMap<u64, Arc<StreamSlot>>>,
) -> std::sync::MutexGuard<'_, HashMap<u64, Arc<StreamSlot>>> {
    table.lock().unwrap_or_else(|err| err.into_inner())
}

fn lock_state(state: &Mutex<SlotState>) -> std::sync::MutexGuard<'_, SlotState> {
    state.lock().unwrap_or_else(|err| err.into_inner())
}

fn lock_sinks(sinks: &Mutex<HashSet<u64>>) -> std::sync::MutexGuard<'_, HashSet<u64>> {
    sinks.lock().unwrap_or_else(|err| err.into_inner())
}

fn lock_fault(
    fault: &Mutex<Option<StreamFault>>,
) -> std::sync::MutexGuard<'_, Option<StreamFault>> {
    fault.lock().unwrap_or_else(|err| err.into_inner())
}

fn lock_pending(inner: &Mutex<PendingInner>) -> std::sync::MutexGuard<'_, PendingInner> {
    inner.lock().unwrap_or_else(|err| err.into_inner())
}

type StreamFrameFn = unsafe extern "C" fn(*mut c_void, u64, ZFrame);
type StreamGrantFn = unsafe extern "C" fn(*mut c_void, u64, u32);

pub(crate) enum EmitFail {
    Missing,
    TooOld,
}

fn emit_frame(api: *const ZHostApi, sid: u64, frame: ZFrame) -> Result<(), EmitFail> {
    let (host, func) = read_fn::<StreamFrameFn>(api, offset_of!(ZHostApi, stream_frame))?;
    unsafe { func(host, sid, frame) };
    Ok(())
}

fn emit_grant(api: *const ZHostApi, sid: u64, credit: u32) {
    if credit == 0 {
        return;
    }
    let Some((host, func)) = read_fn::<StreamGrantFn>(api, offset_of!(ZHostApi, stream_grant)).ok()
    else {
        return;
    };
    unsafe { func(host, sid, credit) };
}

fn read_fn<T: Copy>(api: *const ZHostApi, offset: usize) -> Result<(*mut c_void, T), EmitFail> {
    if api.is_null() {
        return Err(EmitFail::Missing);
    }
    // SAFETY: 非空表的第一个字段是 `size: usize`。实例存活期间指针有效。
    let size = unsafe { api.cast::<usize>().read() };
    let host = read_copy::<*mut c_void>(api, size, offset_of!(ZHostApi, host))?;
    let func = read_copy::<T>(api, size, offset)?;
    Ok((host, func))
}

fn read_copy<T: Copy>(api: *const ZHostApi, size: usize, offset: usize) -> Result<T, EmitFail> {
    let width = std::mem::size_of::<T>();
    if size < offset + width {
        return Err(EmitFail::TooOld);
    }
    // SAFETY: `size` 盖住了这段字节。只复制字段，不形成 `&ZHostApi`。
    Ok(unsafe { api.byte_add(offset).cast::<T>().read() })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
    use std::sync::Mutex;
    use std::time::Duration;

    use zpf_abi::{
        codec, frame_kind, status, ZBytes, ZCall, ZCompletion, ZFrame, ZHostApi, ZLoaderVTable,
        ZResult,
    };

    use super::*;

    struct Probe {
        grants: AtomicU32,
        frames: Mutex<Vec<(u32, u32)>>,
    }

    fn lock_frames(probe: &Probe) -> Vec<(u32, u32)> {
        probe
            .frames
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }

    unsafe extern "C" fn stub_result(_: *mut c_void, mut a: ZBytes, mut b: ZBytes) -> ZResult {
        unsafe {
            a.release();
            b.release();
        }
        ZResult::ok(ZBytes::EMPTY, codec::RAW)
    }

    unsafe extern "C" fn stub_anon(_: *mut c_void, _: u64) -> ZResult {
        ZResult::ok(ZBytes::EMPTY, codec::RAW)
    }

    unsafe extern "C" fn stub_lookup(
        _: *mut c_void,
        mut a: ZBytes,
        mut b: ZBytes,
        _: u8,
    ) -> ZResult {
        unsafe {
            a.release();
            b.release();
        }
        ZResult::ok(ZBytes::EMPTY, codec::RAW)
    }

    unsafe extern "C" fn stub_invoke(_: *mut c_void, _: u64, mut call: ZCall, _: ZCompletion) {
        unsafe {
            call.method.release();
            call.payload.release();
            call.caller.release();
            call.origin.release();
            call.traceparent.release();
            call.headers.release();
            call.handles.release();
        }
    }

    unsafe extern "C" fn stub_cancel(_: *mut c_void, _: u64) {}

    unsafe extern "C" fn stub_open(
        _: *mut c_void,
        _: u64,
        mut call: ZCall,
        _: u64,
        _: ZCompletion,
    ) {
        unsafe {
            call.method.release();
            call.payload.release();
            call.caller.release();
            call.origin.release();
            call.traceparent.release();
            call.headers.release();
            call.handles.release();
        }
    }

    unsafe extern "C" fn record_frame(host: *mut c_void, _: u64, mut frame: ZFrame) {
        let probe = unsafe { &*host.cast::<Probe>() };
        probe
            .frames
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .push((frame.kind, frame.code));
        unsafe { frame.data.release() };
    }

    unsafe extern "C" fn record_grant(host: *mut c_void, _: u64, credit: u32) {
        let probe = unsafe { &*host.cast::<Probe>() };
        probe.grants.fetch_add(credit, Ordering::SeqCst);
    }

    unsafe extern "C" fn stub_release(_: *mut c_void, _: u64) -> ZResult {
        ZResult::ok(ZBytes::EMPTY, codec::RAW)
    }

    unsafe extern "C" fn stub_log(_: *mut c_void, _: u32, mut message: ZBytes) {
        unsafe { message.release() };
    }

    unsafe extern "C" fn stub_loader(
        _: *mut c_void,
        mut kind: ZBytes,
        _: *mut c_void,
        _: *const ZLoaderVTable,
    ) -> ZResult {
        unsafe { kind.release() };
        ZResult::ok(ZBytes::EMPTY, codec::RAW)
    }

    fn api_for(probe: &Probe) -> ZHostApi {
        ZHostApi {
            size: std::mem::size_of::<ZHostApi>(),
            host: std::ptr::from_ref(probe).cast_mut().cast(),
            plugin_id: ZBytes::EMPTY,
            worker_threads: 0,
            _pad: 0,
            register: stub_result,
            register_anonymous: stub_anon,
            lookup_one: stub_lookup,
            lookup_all: stub_result,
            invoke: stub_invoke,
            cancel: stub_cancel,
            open_stream: stub_open,
            stream_frame: record_frame,
            stream_grant: record_grant,
            release_handle: stub_release,
            log: stub_log,
            register_loader: stub_loader,
            unregister: stub_anon,
        }
    }

    fn hub_with(api: &ZHostApi, sid: u64) -> StreamHub {
        let tracker = Arc::new(RestartTracker::new(
            crate::options::RestartMode::OnFailure,
            3,
        ));
        let hub = StreamHub::new(api, tracker);
        assert!(hub.try_insert(sid, StreamSlot::from_guest()));
        hub
    }

    #[test]
    fn 接收端离开后再入队的数据帧归还额度且不留在队列() {
        let probe = Probe {
            grants: AtomicU32::new(0),
            frames: Mutex::new(Vec::new()),
        };
        let api = api_for(&probe);
        let hub = hub_with(&api, 2);
        hub.mark_receiver_gone(2);
        hub.push(2, InFrame::Data(b"late".to_vec()));
        assert_eq!(hub.queued_data(2), 0);
        assert_eq!(probe.grants.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn 离开与入队交错时数据帧不会留在队列() {
        let probe = Probe {
            grants: AtomicU32::new(0),
            frames: Mutex::new(Vec::new()),
        };
        let api = api_for(&probe);
        let hub = hub_with(&api, 2);
        let stop = AtomicBool::new(false);
        let pushed = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                while !stop.load(Ordering::SeqCst) {
                    hub.push(2, InFrame::Data(vec![1]));
                    pushed.fetch_add(1, Ordering::SeqCst);
                }
                for _ in 0..128 {
                    hub.push(2, InFrame::Data(vec![1]));
                    pushed.fetch_add(1, Ordering::SeqCst);
                }
            });
            std::thread::sleep(Duration::from_millis(10));
            hub.mark_receiver_gone(2);
            stop.store(true, Ordering::SeqCst);
        });
        assert_eq!(hub.queued_data(2), 0, "离开之后的数据帧不能留在队列里");
        assert_eq!(
            probe.grants.load(Ordering::SeqCst) as usize,
            pushed.load(Ordering::SeqCst),
            "每一帧数据都要还额度"
        );
    }

    #[test]
    fn 两端结束后摘掉流且结束前的数据帧归还额度() {
        let probe = Probe {
            grants: AtomicU32::new(0),
            frames: Mutex::new(Vec::new()),
        };
        let api = api_for(&probe);
        let hub = hub_with(&api, 4);
        hub.push(4, InFrame::Data(b"early".to_vec()));
        let slot = hub.get(4).expect("流还在");
        assert!(slot.begin_terminal());
        hub.push(4, InFrame::End);
        assert!(hub.contains(4), "读者还在时结束帧仍要留在这条流上");
        hub.mark_receiver_gone(4);
        assert!(!hub.contains(4), "两端都结束后表里不能再留着这条流");
        assert_eq!(hub.queued_data(4), 0);
        assert_eq!(probe.grants.load(Ordering::SeqCst), 1);
        hub.push(4, InFrame::Data(b"late".to_vec()));
        assert_eq!(probe.grants.load(Ordering::SeqCst), 2);
        assert_eq!(hub.queued_data(4), 0);
    }

    #[test]
    fn stream_cancel_用错误帧通知内核并保留已排队的数据帧() {
        let probe = Probe {
            grants: AtomicU32::new(0),
            frames: Mutex::new(Vec::new()),
        };
        let api = api_for(&probe);
        let hub = hub_with(&api, 6);
        hub.push(6, InFrame::Data(b"queued".to_vec()));
        hub.guest_cancel(6);
        assert!(
            lock_frames(&probe)
                .iter()
                .any(|(kind, code)| *kind == frame_kind::ERROR && *code == status::CANCELLED),
            "要调用 ZHostApi.stream_frame 发送取消错误帧"
        );
        let slot = hub.get(6).expect("取消后已排队的数据还要能读");
        match slot.pop() {
            Some(InFrame::Data(data)) => assert_eq!(data, b"queued"),
            _ => panic!("排在前面的数据帧应先被读到"),
        }
    }

    #[test]
    fn pending_done_reject_sets_nonfatal_pad_and_accept_ok_resets_trap_budget() {
        unsafe extern "C" fn capture_pad(ctx: *mut c_void, mut res: ZResult) {
            let tx =
                unsafe { Box::from_raw(ctx.cast::<std::sync::mpsc::Sender<(u32, [u8; 2])>>()) };
            let out = (res.code, res._pad);
            unsafe {
                res.payload.release();
                res.details.release();
                res.handles.release();
            }
            let _ = tx.send(out);
        }

        let tracker = Arc::new(RestartTracker::new(
            crate::options::RestartMode::OnFailure,
            1,
        ));
        assert!(tracker.try_reserve_restart());

        // non-fatal reject -> _pad[0] == 1，且不把已占用的 trap 计数清零
        let (tx1, rx1) = std::sync::mpsc::channel::<(u32, [u8; 2])>();
        let slot1 = StreamSlot::from_kernel(
            4,
            1024,
            ZCompletion {
                ctx: Box::into_raw(Box::new(tx1)).cast(),
                complete: capture_pad,
            },
            Arc::clone(&tracker),
        );
        assert!(slot1.reject(status::PLUGIN_FAULT, true, false, "trap"));
        assert_eq!(rx1.recv().unwrap(), (status::PLUGIN_FAULT, [1, 0]));

        // 重新构造 1 次预算占用，验证 accept_ok 会将连续 trap 计数清零
        let tracker2 = Arc::new(RestartTracker::new(
            crate::options::RestartMode::OnFailure,
            1,
        ));
        assert!(tracker2.try_reserve_restart());
        let (tx2, rx2) = std::sync::mpsc::channel::<(u32, [u8; 2])>();
        let slot2 = StreamSlot::from_kernel(
            4,
            1024,
            ZCompletion {
                ctx: Box::into_raw(Box::new(tx2)).cast(),
                complete: capture_pad,
            },
            Arc::clone(&tracker2),
        );
        slot2.accept_ok();
        assert_eq!(rx2.recv().unwrap(), (status::OK, [0, 0]));
        assert!(
            tracker2.try_reserve_restart(),
            "accept_ok 应在回调前将连续 trap 计数清零"
        );
    }
}
