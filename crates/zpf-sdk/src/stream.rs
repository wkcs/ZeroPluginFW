//! 双向流：[`StreamEnd`]、[`StreamSender`]、[`StreamReceiver`]。
//!
//! # 额度协议（与内核的桥接任务对应）
//!
//! - 每条流用一个全局唯一的 `sid`：内核分配偶数，插件分配奇数，两个方向走同一组
//!   `stream_frame` / `stream_grant`。
//! - **发送**：`StreamSender::send` 先在本地信号量上取 1 点额度（初始值是 `ZStreamParams.initial_credit`，
//!   内核每处理完一个数据帧就通过 `vtable.stream_grant(sid, 1)` 归还），再调用 `ZHostApi.stream_frame`。
//!   `End`/`Error` 帧不占额度。
//! - **接收**：`StreamReceiver::recv` 取出一个数据帧后调用 `ZHostApi.stream_grant(sid, 1)`，
//!   把额度还给对端。
//! - `vtable.stream_frame` / `vtable.stream_grant` 由内核从任意线程同步调用，**绝不能阻塞**：
//!   帧只是被塞进无界通道、额度只是加到信号量上，真正的处理都在任务里。
//!   通道不会被撑爆，因为对端的发送被我们归还的额度门控。

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use tokio::sync::{mpsc, Semaphore};
use zpf_abi::ZStreamParams;

use crate::completion::CompletionCell;
use crate::error::{Error, Result};
use crate::host::{
    outbound_completion, outbound_register, outbound_unregister, HostInner, OutMeta, OutboundCancel,
};
use crate::types::{Codec, Frame, InvokeOpts, ServiceRef};
use crate::wire::{frame_to_z, lock};

#[derive(Default)]
struct State {
    /// 本端的发送方向已经结束（发出过 `End`/`Error`，或被对端的错误帧终止）
    send_done: bool,
    /// 对端的方向已经结束（收到过 `End`/`Error`）
    recv_done: bool,
    /// 接收端已经被丢弃或不再有人读：之后到达的数据帧直接归还额度并丢弃
    receiver_gone: bool,
    /// 整条流被终止的原因（对端错误帧、实例销毁）
    terminated: Option<Error>,
}

/// 一条流在 SDK 内部的共享状态，流表里和 `StreamSender`/`StreamReceiver` 各持有一份。
pub(crate) struct StreamShared {
    sid: u64,
    /// `None` 是进程内回路：帧直接送到本端接收通道，不经过宿主。
    host: Option<Arc<HostInner>>,
    /// 发送额度
    credit: Semaphore,
    max_frame: AtomicUsize,
    /// 送往 `StreamReceiver` 的帧
    incoming: mpsc::UnboundedSender<Frame>,
    /// 提供者一侧：`vtable.stream_open` 的 `done`。处理函数第一次使用这条流时（或返回时）才完成它，
    /// 因为内核要等 `done` 成功之后才开始搬运帧，而处理函数往往会一直运行到流结束。
    accept: Option<Arc<CompletionCell>>,
    /// `done` 确实是以“成功”完成的（被 `cancel` 或销毁以错误完成时不算接受）
    accepted: AtomicBool,
    /// 消费者一侧（插件自己打开的流）：发送端被丢弃时自动补发 `End`。
    /// 提供者一侧由处理函数的返回值决定终止帧，不能在丢弃时抢先发 `End`。
    auto_end_on_drop: bool,
    closed_notify: tokio::sync::Notify,
    state: Mutex<State>,
}

impl StreamShared {
    pub(crate) fn new(
        host: Arc<HostInner>,
        sid: u64,
        initial_credit: u32,
        max_frame: usize,
        accept: Option<Arc<CompletionCell>>,
        auto_end_on_drop: bool,
    ) -> (Arc<Self>, mpsc::UnboundedReceiver<Frame>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let shared = Arc::new(Self {
            sid,
            host: Some(host),
            credit: Semaphore::new(0),
            max_frame: AtomicUsize::new(max_frame),
            incoming: tx,
            accept,
            accepted: AtomicBool::new(false),
            auto_end_on_drop,
            closed_notify: tokio::sync::Notify::new(),
            state: Mutex::new(State::default()),
        });
        shared.add_credit(initial_credit);
        (shared, rx)
    }

    /// 进程内的一对端点。`auto_end_on_drop` 为真时，发送端丢弃且尚未结束则补发 `End`。
    /// 不登记流表，丢弃时也不会向宿主归还额度。
    pub(crate) fn loopback(auto_end_on_drop: bool) -> (StreamSender, StreamReceiver) {
        let (tx, rx) = mpsc::unbounded_channel();
        let shared = Arc::new(Self {
            sid: 0,
            host: None,
            credit: Semaphore::new(0),
            max_frame: AtomicUsize::new(usize::MAX),
            incoming: tx,
            accept: None,
            accepted: AtomicBool::new(true),
            auto_end_on_drop,
            closed_notify: tokio::sync::Notify::new(),
            state: Mutex::new(State::default()),
        });
        (
            StreamSender::new(shared.clone()),
            StreamReceiver::new(shared, rx),
        )
    }

    pub(crate) fn sid(&self) -> u64 {
        self.sid
    }

    /// 流建立后（拿到对端参数）设置初始额度与帧大小上限。
    fn set_params(&self, params: ZStreamParams) {
        self.max_frame
            .store(params.max_frame_size as usize, Ordering::SeqCst);
        self.add_credit(params.initial_credit);
    }

    /// 归还发送额度（`vtable.stream_grant`）。饱和：信号量的上限被超过时只补到上限，不 panic。
    pub(crate) fn add_credit(&self, n: u32) {
        let room = Semaphore::MAX_PERMITS.saturating_sub(self.credit.available_permits());
        self.credit.add_permits((n as usize).min(room));
    }

    /// 完成提供者一侧的 `stream_open` 的 `done`（接受这条流）。重复调用无害。
    pub(crate) fn accept(&self) {
        if let Some(cell) = &self.accept {
            if cell.complete_ok(&[], Codec::Raw) {
                self.accepted.store(true, Ordering::SeqCst);
            }
        }
    }

    /// 这条流是否已经被接受（消费者一侧恒为 `true`）。
    pub(crate) fn is_accepted(&self) -> bool {
        self.accept.is_none() || self.accepted.load(Ordering::SeqCst)
    }

    /// 向对端归还接收额度。
    fn grant_to_peer(&self, n: u32) {
        let Some(host) = &self.host else {
            return;
        };
        let _ = host.with_api(|api| {
            // SAFETY: `api.host` 与函数表在闸门内有效。
            unsafe { (api.stream_grant)(api.host, self.sid, n) }
        });
    }

    fn closed_error(&self) -> Error {
        lock(&self.state)
            .terminated
            .clone()
            .unwrap_or_else(|| Error::cancelled("流已经关闭"))
    }

    fn finished(&self) -> bool {
        let st = lock(&self.state);
        st.send_done && st.recv_done
    }

    /// 两个方向都结束后从流表移除。
    fn remove_if_finished(self: &Arc<Self>) {
        if self.finished() {
            if let Some(host) = &self.host {
                host.remove_stream(self);
            }
        }
    }

    /// 内核送来一帧（`vtable.stream_frame`）。不阻塞。
    pub(crate) fn on_frame(self: &Arc<Self>, frame: Frame) {
        let mut st = lock(&self.state);
        match frame {
            Frame::Data(data) => {
                if st.recv_done {
                    return;
                }
                if st.receiver_gone {
                    drop(st);
                    // 没有人读了：立即归还额度，免得对端因为我们而卡住
                    self.grant_to_peer(1);
                } else {
                    let _ = self.incoming.send(Frame::Data(data));
                }
            }
            Frame::End => {
                if st.recv_done {
                    return;
                }
                st.recv_done = true;
                let _ = self.incoming.send(Frame::End);
                drop(st);
                self.remove_if_finished();
            }
            Frame::Error(err) => {
                // 错误帧终止整条流：即使对端的发送方向早已 `End`，也要让被额度卡住的发送端醒来
                let first = !st.recv_done;
                st.recv_done = true;
                st.send_done = true;
                st.terminated.get_or_insert_with(|| err.clone());
                if first {
                    let _ = self.incoming.send(Frame::Error(err));
                }
                drop(st);
                self.credit.close();
                self.closed_notify.notify_waiters();
                self.remove_if_finished();
            }
        }
    }

    /// 本地终止整条流（实例销毁）：发送端得到 `err`，接收端读到错误帧。不向内核发任何东西。
    pub(crate) fn terminate(&self, err: Error) {
        let mut st = lock(&self.state);
        let first = !st.recv_done;
        st.recv_done = true;
        st.send_done = true;
        st.terminated.get_or_insert_with(|| err.clone());
        if first {
            let _ = self.incoming.send(Frame::Error(err));
        }
        drop(st);
        self.credit.close();
        self.closed_notify.notify_waiters();
    }

    /// 放弃一条没有被接受的流（处理函数在使用它之前就返回了错误）：静默移除，不发帧。
    pub(crate) fn abandon(self: &Arc<Self>) {
        {
            let mut st = lock(&self.state);
            st.send_done = true;
            st.recv_done = true;
            st.receiver_gone = true;
        }
        self.credit.close();
        self.closed_notify.notify_waiters();
        if let Some(host) = &self.host {
            host.remove_stream(self);
        }
    }

    /// 接收端不再有人读。
    pub(crate) fn receiver_gone(&self) {
        lock(&self.state).receiver_gone = true;
    }

    fn check_sendable(&self) -> Result<()> {
        let st = lock(&self.state);
        if st.send_done {
            return Err(st
                .terminated
                .clone()
                .unwrap_or_else(|| Error::invalid_argument("这个方向已经发送过终止帧")));
        }
        Ok(())
    }

    /// 向内核发一帧（借用 `frame` 的缓冲）。
    fn push_to_host(&self, frame: &Frame) -> Result<()> {
        let Some(host) = &self.host else {
            self.deliver_local(frame.clone());
            return Ok(());
        };
        host.with_api(|api| {
            let z = frame_to_z(frame);
            // SAFETY: `api.host` 与函数表在闸门内有效；帧的缓冲借用 `frame`，内核在返回前复制。
            unsafe { (api.stream_frame)(api.host, self.sid, z) }
        })
        .ok_or_else(|| Error::unavailable("插件实例已经关闭"))
    }

    /// 进程内回路：把帧直接放进接收通道。不向宿主归还额度。
    fn deliver_local(&self, frame: Frame) {
        let mut st = lock(&self.state);
        match frame {
            Frame::Data(data) => {
                if st.recv_done || st.receiver_gone {
                    return;
                }
                let _ = self.incoming.send(Frame::Data(data));
            }
            Frame::End => {
                if st.recv_done {
                    return;
                }
                st.recv_done = true;
                let _ = self.incoming.send(Frame::End);
            }
            Frame::Error(err) => {
                let first = !st.recv_done;
                st.recv_done = true;
                st.send_done = true;
                st.terminated.get_or_insert_with(|| err.clone());
                if first {
                    let _ = self.incoming.send(Frame::Error(err));
                }
                drop(st);
                self.credit.close();
            }
        }
    }

    /// 发送一个数据帧：先取额度（可能等待），再发。
    async fn send_data(&self, data: Bytes) -> Result<()> {
        self.accept();
        self.check_sendable()?;
        if self.host.is_none() {
            self.deliver_local(Frame::Data(data));
            return Ok(());
        }
        let max = self.max_frame.load(Ordering::SeqCst);
        if data.len() > max {
            return Err(Error::invalid_argument(format!(
                "帧大小 {} 字节超过上限 {max} 字节",
                data.len()
            )));
        }
        let permit = self
            .credit
            .acquire()
            .await
            .map_err(|_| self.closed_error())?;
        // 额度归内核的归还流程所有，不能随许可证的释放回到信号量
        permit.forget();
        // 等待额度期间流可能已经被终止
        self.check_sendable()?;
        self.push_to_host(&Frame::Data(data))
    }

    /// 发送终止帧（`End`/`Error`）。每个方向只能发一次。
    /// `accept` 为 `true` 时先接受流（提供者一侧第一次使用流）。
    pub(crate) fn send_terminal(self: &Arc<Self>, frame: Frame, accept: bool) -> Result<()> {
        if accept {
            self.accept();
        }
        {
            let mut st = lock(&self.state);
            if st.send_done {
                return Err(st
                    .terminated
                    .clone()
                    .unwrap_or_else(|| Error::invalid_argument("这个方向已经发送过终止帧")));
            }
            st.send_done = true;
        }
        let result = self.push_to_host(&frame);
        self.remove_if_finished();
        result
    }

    fn can_auto_end(&self) -> bool {
        self.auto_end_on_drop && self.is_accepted() && !lock(&self.state).send_done
    }
}

/// 提供者一侧的处理函数结束后的善后：补发终止帧或拒绝这条流。
///
/// - `Ok` -> 接受（如果还没有）并发 `End`；
/// - `Err`：流已经被接受 -> 发 `Error` 帧；还没有被使用过 -> 直接让 `stream_open` 的 `done` 以该错误失败。
pub(crate) fn finish_provider(
    shared: &Arc<StreamShared>,
    cell: &CompletionCell,
    result: Result<()>,
) {
    match result {
        Ok(()) => {
            shared.accept();
            let _ = shared.send_terminal(Frame::End, false);
        }
        Err(err) => {
            if !shared.is_accepted() {
                // 还没有使用过这条流：直接让对端的打开失败（完成权若已被 `cancel` 取走则是空操作）
                cell.complete_err(&err);
                shared.abandon();
                return;
            }
            let _ = shared.send_terminal(Frame::Error(err), false);
        }
    }
    // 处理函数已经返回，没有人再读：之后到达的数据帧直接归还额度并丢弃，直到对端结束
    shared.receiver_gone();
}

/// 流的发送端。
///
/// 提供者一侧：处理函数返回时 SDK 会补发终止帧（`Ok` -> `End`，`Err(e)` -> `Error(e)`），
/// 所以处理函数应当一直运行到流结束，不要把发送端交给后台任务后就返回。
pub struct StreamSender {
    shared: Arc<StreamShared>,
}

impl StreamSender {
    pub(crate) fn new(shared: Arc<StreamShared>) -> Self {
        Self { shared }
    }

    /// 单帧数据的最大字节数。
    pub fn max_frame_size(&self) -> usize {
        self.shared.max_frame.load(Ordering::SeqCst)
    }

    /// 显式接受入站流（使消费者一侧的 `open_stream` 立即完成，适用于进入循环等待事件的长订阅流）。
    pub fn accept(&self) {
        self.shared.accept();
    }

    /// 等待发送方向被关闭（对端离开、取消或实例销毁），便于单向推送流在空闲期及时退出。
    pub async fn closed(&self) {
        loop {
            let notified = self.shared.closed_notify.notified();
            if lock(&self.shared.state).send_done {
                return;
            }
            notified.await;
        }
    }

    /// 发送一个数据帧。额度用完时等待对端归还；超过 `max_frame_size` 返回 `InvalidArgument`。
    /// 流被终止后返回终止原因。
    pub async fn send(&self, data: impl Into<Bytes>) -> Result<()> {
        self.shared.send_data(data.into()).await
    }

    /// 发送任意帧：`Data` 等价于 [`StreamSender::send`]，`End`/`Error` 等价于 `end`/`fail`。
    pub async fn send_frame(&self, frame: Frame) -> Result<()> {
        match frame {
            Frame::Data(data) => self.send(data).await,
            Frame::End => self.end(),
            Frame::Error(err) => self.fail(err),
        }
    }

    /// 正常结束本端的发送方向。
    pub fn end(&self) -> Result<()> {
        self.shared.send_terminal(Frame::End, true)
    }

    /// 以错误终止整条流。
    pub fn fail(&self, error: Error) -> Result<()> {
        self.shared.send_terminal(Frame::Error(error), true)
    }

    /// 指向同一条流的另一个发送端。只用于提供者一侧（丢弃时不补发 `End`），
    /// 让框架在处理函数拿走发送端之后仍能补发首帧或返回值。
    #[cfg(feature = "contract")]
    pub(crate) fn share(&self) -> StreamSender {
        StreamSender::new(self.shared.clone())
    }

    /// 经内核的日志管道输出一条日志。
    #[cfg(feature = "contract")]
    pub(crate) fn log(&self, level: crate::types::LogLevel, message: &str) {
        if let Some(host) = &self.shared.host {
            host.log(level, message);
        }
    }
}

impl Drop for StreamSender {
    fn drop(&mut self) {
        // panic 展开期间不补发：让处理函数外层的 panic 边界决定终止帧
        if !std::thread::panicking() && self.shared.can_auto_end() {
            let _ = self.shared.send_terminal(Frame::End, false);
        }
    }
}

/// 流的接收端。
pub struct StreamReceiver {
    shared: Arc<StreamShared>,
    rx: mpsc::UnboundedReceiver<Frame>,
    finished: bool,
}

impl StreamReceiver {
    pub(crate) fn new(shared: Arc<StreamShared>, rx: mpsc::UnboundedReceiver<Frame>) -> Self {
        Self {
            shared,
            rx,
            finished: false,
        }
    }

    /// 接收下一帧。收到 `End` 或 `Error` 帧之后再调用返回 `None`；流被丢弃而没有终止帧时也返回 `None`。
    /// 每取出一个数据帧就向对端归还 1 点额度。
    pub async fn recv(&mut self) -> Option<Frame> {
        self.shared.accept();
        if self.finished {
            return None;
        }
        let Some(frame) = self.rx.recv().await else {
            self.finished = true;
            return None;
        };
        match &frame {
            Frame::Data(_) => self.shared.grant_to_peer(1),
            Frame::End | Frame::Error(_) => self.finished = true,
        }
        Some(frame)
    }
}

impl Drop for StreamReceiver {
    fn drop(&mut self) {
        // 先置标记再清空通道：此后到达的数据帧由 `on_frame` 直接归还额度
        self.shared.receiver_gone();
        while let Ok(frame) = self.rx.try_recv() {
            if matches!(frame, Frame::Data(_)) {
                self.shared.grant_to_peer(1);
            }
        }
    }
}

/// 一条流在本端的两个端点。
pub struct StreamEnd {
    /// 发送端
    pub tx: StreamSender,
    /// 接收端
    pub rx: StreamReceiver,
}

impl StreamEnd {
    /// 显式接受这条流（提供者一侧）。处理函数在做完参数校验、决定接受之后调用即可让对端的打开成功；
    /// 不调用的话，第一次收发或处理函数返回时会自动接受。
    pub fn accept(&self) {
        self.tx.shared.accept();
    }
}

/// 打开失败或被放弃时把还没有交出去的流摘出流表。
struct OpenCleanup {
    host: Arc<HostInner>,
    shared: Arc<StreamShared>,
    armed: bool,
}

impl Drop for OpenCleanup {
    fn drop(&mut self) {
        if self.armed {
            self.host.remove_stream(&self.shared);
        }
    }
}

/// 插件作为消费者打开一条流。
pub(crate) async fn open_stream(
    host: &Arc<HostInner>,
    service: ServiceRef,
    method: &str,
    payload: Bytes,
    codec: Codec,
    opts: InvokeOpts,
    handles: &[u8],
) -> Result<StreamEnd> {
    let meta = OutMeta::new(&opts);
    let call_id = host.next_call_id();
    let sid = host.next_sid();
    // 参数要等内核的 `done` 才知道，先用 0；`done` 之前对端不会发帧，也不会有额度
    let (shared, rx) = StreamShared::new(host.clone(), sid, 0, 0, None, true);
    // 先登记流表再通知内核：`done` 可能在 `open_stream` 返回前就被调用，随后立刻有帧到达
    host.insert_stream(sid, shared.clone())?;
    let mut cleanup = OpenCleanup {
        host: host.clone(),
        shared: shared.clone(),
        armed: true,
    };
    let (key, done_rx) = outbound_register(host);
    let sent = host.with_api(|api| {
        // 打开请求可以带句柄（与一元调用同一套 handles）；数据帧仍然不带。
        let call = meta.zcall(call_id, method, &payload, codec, handles);
        // SAFETY: `api.host` 与函数表在闸门内有效；`call` 的缓冲借用局部变量，内核在返回前复制；
        // `ZCompletion.ctx` 是完成表的键，重复完成只会查不到表项。
        unsafe { (api.open_stream)(api.host, service.0, call, sid, outbound_completion(key)) }
    });
    if sent.is_none() {
        outbound_unregister(key);
        return Err(Error::unavailable("插件实例已经关闭"));
    }
    let mut cancel = OutboundCancel::new(host.clone(), call_id);
    let outcome = done_rx.await;
    cancel.disarm();
    // 打开流的结果不携带句柄；内核真的塞了也只是随 `Outbound` 一起被释放
    let opened = outcome.map_err(|_| Error::internal("完成回调在交出结果之前被丢弃"))??;
    let params = ZStreamParams::from_le_bytes(&opened.payload)
        .ok_or_else(|| Error::internal("内核返回的流参数长度不是 8 字节"))?;
    shared.set_params(params);
    cleanup.armed = false;
    Ok(StreamEnd {
        tx: StreamSender::new(shared.clone()),
        rx: StreamReceiver::new(shared, rx),
    })
}
