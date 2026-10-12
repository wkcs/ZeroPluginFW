//! 一条流在加载器里的队列和发送额度。
//!
//! 内核的 `stream_frame` / `stream_grant` 不能阻塞，也不能去拿 `Store` 锁：
//! guest 正卡在 `stream-read` 时，那把锁在宿主函数手里。

use std::collections::{HashMap, VecDeque};
use std::ffi::c_void;
use std::mem::offset_of;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::{Notify, Semaphore};
use zpf_abi::{frame_kind, status, ZBytes, ZCompletion, ZFrame, ZHostApi, ZResult, ZStreamParams};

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

/// 全部流。奇数 sid 从 1 开始，由 guest 的 `stream-open` 分配。
pub(crate) struct StreamHub {
    /// 下一次 guest 打开流要用的 sid。
    next_sid: AtomicU64,
    table: Mutex<HashMap<u64, Arc<StreamSlot>>>,
    /// 调用 `stream_frame` / `stream_grant` 用。不形成 `&ZHostApi`。
    host: *const ZHostApi,
}

// SAFETY: 指针在实例存活期间有效，函数表可跨线程调用。
unsafe impl Send for StreamHub {}
// SAFETY: 同上。表本身用互斥锁保护。
unsafe impl Sync for StreamHub {}

impl StreamHub {
    pub(crate) fn new(host: *const ZHostApi) -> Self {
        Self {
            next_sid: AtomicU64::new(1),
            table: Mutex::new(HashMap::new()),
            host,
        }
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

    pub(crate) fn remove(&self, sid: u64) {
        lock_map(&self.table).remove(&sid);
    }

    pub(crate) fn push(&self, sid: u64, frame: InFrame) {
        let Some(slot) = self.get(sid) else {
            return;
        };
        if slot.receiver_gone.load(Ordering::SeqCst) {
            if matches!(frame, InFrame::Data(_)) {
                self.grant_peer(sid, 1);
            }
            return;
        }
        if let InFrame::Failed {
            code,
            retryable,
            ref message,
        } = frame
        {
            slot.fail_writers(code, retryable, message.clone());
        }
        slot.enqueue(frame);
    }

    pub(crate) fn grant(&self, sid: u64, credit: u32) {
        if let Some(slot) = self.get(sid) {
            slot.add_credit(credit);
        }
    }

    /// 处理函数返回后不再读。已经排队的数据帧立刻把额度还回去。
    pub(crate) fn mark_receiver_gone(&self, sid: u64) {
        let Some(slot) = self.get(sid) else {
            return;
        };
        slot.receiver_gone.store(true, Ordering::SeqCst);
        while let Some(frame) = slot.pop() {
            if matches!(frame, InFrame::Data(_)) {
                self.grant_peer(sid, 1);
            }
        }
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

pub(crate) struct StreamSlot {
    queue: Mutex<VecDeque<InFrame>>,
    readable: Notify,
    credit: Semaphore,
    /// 对端错误或本端取消。发送端拿不到额度时返回这个，而不是一直等。
    failed: Notify,
    writer_fault: Mutex<Option<StreamFault>>,
    max_frame: AtomicUsize,
    send_done: AtomicBool,
    receiver_gone: AtomicBool,
    pending: PendingDone,
}

impl StreamSlot {
    pub(crate) fn from_kernel(
        initial_credit: u32,
        max_frame: usize,
        done: ZCompletion,
    ) -> Arc<Self> {
        Arc::new(Self {
            queue: Mutex::new(VecDeque::new()),
            readable: Notify::new(),
            credit: permits(initial_credit),
            failed: Notify::new(),
            writer_fault: Mutex::new(None),
            max_frame: AtomicUsize::new(max_frame),
            send_done: AtomicBool::new(false),
            receiver_gone: AtomicBool::new(false),
            pending: PendingDone::inbound(done),
        })
    }

    pub(crate) fn from_guest() -> Arc<Self> {
        Arc::new(Self {
            queue: Mutex::new(VecDeque::new()),
            readable: Notify::new(),
            credit: permits(0),
            failed: Notify::new(),
            writer_fault: Mutex::new(None),
            max_frame: AtomicUsize::new(0),
            send_done: AtomicBool::new(false),
            receiver_gone: AtomicBool::new(false),
            pending: PendingDone::outbound(),
        })
    }

    pub(crate) fn accept_ok(&self) {
        self.pending.accept_ok();
    }

    /// 还没接受时，用这次错误完成内核的 `done`。已经接受过则返回 `false`。
    pub(crate) fn reject(&self, code: u32, retryable: bool, message: &str) -> bool {
        self.pending.reject(code, retryable, message)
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
        lock_queue(&self.queue).pop_front()
    }

    /// 取消已经把帧取出时放回去，不交给 guest。
    pub(crate) fn push_front(&self, frame: InFrame) {
        lock_queue(&self.queue).push_front(frame);
        self.readable.notify_one();
    }

    pub(crate) fn enqueue(&self, frame: InFrame) {
        lock_queue(&self.queue).push_back(frame);
        self.readable.notify_one();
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
        !self.send_done.swap(true, Ordering::SeqCst)
    }
}

fn permits(initial: u32) -> Semaphore {
    let n = (initial as usize).min(Semaphore::MAX_PERMITS);
    Semaphore::new(n)
}

struct PendingDone {
    inner: Mutex<PendingInner>,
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
    fn inbound(done: ZCompletion) -> Self {
        Self {
            inner: Mutex::new(PendingInner {
                done: Some(CompletionPtr {
                    ctx: done.ctx,
                    complete: done.complete,
                }),
                accepted: false,
            }),
        }
    }

    fn outbound() -> Self {
        Self {
            inner: Mutex::new(PendingInner {
                done: None,
                accepted: true,
            }),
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
            finish_ptr(done, ZResult::ok(ZBytes::EMPTY, zpf_abi::codec::RAW));
        }
    }

    fn reject(&self, code: u32, retryable: bool, message: &str) -> bool {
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
        let result = ZResult::err(code, retryable, ZBytes::borrowed(message.as_bytes()));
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

fn lock_queue(queue: &Mutex<VecDeque<InFrame>>) -> std::sync::MutexGuard<'_, VecDeque<InFrame>> {
    queue.lock().unwrap_or_else(|err| err.into_inner())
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
