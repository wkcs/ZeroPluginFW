//! 双向流：基于 credit 的背压、取消与 deadline（01 章 6.2 节）。
//!
//! 一条流有两个端点（[`StreamEnd`]），消费者持有一个，提供者持有另一个。
//! 每个方向各有一条无界帧通道和一个额度信号量：
//!
//! - 发送 `Data` 帧要先拿到 1 点额度，没有额度就挂起；
//! - 接收方调用 [`FrameReceiver::grant`] 授予额度；`End` 与 `Error` 帧不占额度；
//! - 任一方离开（两半端点都被丢弃且没有发送过 `End`/`Error`）、或内核取消，另一方立即得知。

use std::any::Any;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::{mpsc, Semaphore};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::error::{ErrorCode, Result, ZpfError};

pub const DEFAULT_INITIAL_CREDIT: u32 = 16;
pub const DEFAULT_MAX_FRAME_SIZE: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Data(Bytes),
    /// 正常结束
    End,
    /// 异常结束
    Error(ZpfError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamLimits {
    /// 每个方向的初始额度
    pub initial_credit: u32,
    /// 单个 `Data` 帧的字节数上限
    pub max_frame_size: usize,
}

impl Default for StreamLimits {
    fn default() -> Self {
        Self {
            initial_credit: DEFAULT_INITIAL_CREDIT,
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
        }
    }
}

/// 两个端点共享的状态。最后一个引用消失时，`keepalive`（通常是在途计数守卫）随之释放，
/// 所以“在途数在流关闭时才减 1”。
struct Shared {
    cancel: CancellationToken,
    reason: Mutex<Option<ZpfError>>,
    /// 流建立时刻与最近一次帧活动相对纳秒偏移，用于无锁计算空闲超时滑动窗口。
    created_at: Instant,
    last_activity_ns: AtomicU64,
    /// 没有显式原因就被取消时（例如上级令牌被取消）使用的错误，由创建方决定
    fallback: Arc<dyn Fn() -> ZpfError + Send + Sync>,
    _keepalive: Box<dyn Any + Send + Sync>,
}

impl Shared {
    /// 记录一次双向帧活动，无锁刷新空闲计时窗口。
    #[inline]
    fn touch(&self) {
        let elapsed_ns = Instant::now()
            .saturating_duration_since(self.created_at)
            .as_nanos();
        let clamped = u64::try_from(elapsed_ns).unwrap_or(u64::MAX);
        self.last_activity_ns.store(clamped, Ordering::Relaxed);
    }

    /// 以 `err` 终止整条流。只有第一次调用的原因会被记录。
    fn abort(&self, err: ZpfError) {
        {
            let mut reason = self.reason.lock().unwrap();
            if reason.is_none() {
                *reason = Some(err);
            }
        }
        self.cancel.cancel();
    }

    fn reason(&self) -> ZpfError {
        self.reason
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| (self.fallback)())
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        // 唤醒仍在等待的 deadline 定时任务
        self.cancel.cancel();
    }
}

/// 一个端点的“在场”标记。该端点的发送半和接收半都被丢弃时，如果它从未发送过
/// `End`/`Error`，就视为它放弃了这条流，终止整条流。
struct EndGuard {
    shared: Arc<Shared>,
    tx_ended: AtomicBool,
}

impl Drop for EndGuard {
    fn drop(&mut self) {
        if !self.tx_ended.load(Ordering::SeqCst) {
            self.shared
                .abort(ZpfError::new(ErrorCode::Cancelled, "对端离开了流"));
        }
    }
}

type ErrorFrameHook = Arc<dyn Fn(&ZpfError) + Send + Sync>;

pub struct FrameSender {
    tx: mpsc::UnboundedSender<Frame>,
    credit: Arc<Semaphore>,
    guard: Arc<EndGuard>,
    max_frame_size: usize,
    on_error_frame: Option<ErrorFrameHook>,
}

impl FrameSender {
    /// 挂载错误帧/主动中止观测回调（例如路由在提供者发送致命 `PluginFault` 时向生命周期编排报告故障）。
    pub fn with_error_hook(mut self, hook: ErrorFrameHook) -> Self {
        self.on_error_frame = Some(hook);
        self
    }

    /// 发送一帧。`Data` 帧会等待额度；流被取消、对端离开、帧过大、流已结束都会返回错误。
    pub async fn send(&mut self, frame: Frame) -> Result<()> {
        if self.guard.tx_ended.load(Ordering::SeqCst) {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                "流的这一方向已经结束",
            ));
        }
        let shared = &self.guard.shared;
        if shared.cancel.is_cancelled() {
            return Err(shared.reason());
        }
        match &frame {
            Frame::Data(bytes) => {
                if bytes.len() > self.max_frame_size {
                    return Err(ZpfError::new(
                        ErrorCode::ResourceExhausted,
                        format!(
                            "帧大小 {} 字节超过上限 {} 字节",
                            bytes.len(),
                            self.max_frame_size
                        ),
                    ));
                }
                let permit = tokio::select! {
                    biased;
                    _ = shared.cancel.cancelled() => return Err(shared.reason()),
                    permit = self.credit.acquire() => permit,
                };
                // 额度信号量只会因为对端丢弃接收半而关闭
                permit
                    .map_err(|_| ZpfError::new(ErrorCode::Cancelled, "对端不再接收这条流"))?
                    .forget();
            }
            Frame::End => {
                self.guard.tx_ended.store(true, Ordering::SeqCst);
            }
            Frame::Error(err) => {
                self.guard.tx_ended.store(true, Ordering::SeqCst);
                if let Some(hook) = &self.on_error_frame {
                    hook(err);
                }
            }
        }
        shared.touch();
        self.tx
            .send(frame)
            .map_err(|_| ZpfError::new(ErrorCode::Cancelled, "对端已离开"))
    }

    /// 以指定错误终止整条流，对端的下一次收发会得到这个错误。
    pub fn abort(&self, err: ZpfError) {
        if let Some(hook) = &self.on_error_frame {
            hook(&err);
        }
        self.guard.shared.abort(err);
    }

    /// 等待整条流被终止（内核取消、deadline、任一方 `abort` 或对端离开），返回终止原因。
    ///
    /// 持有发送半的任务借此在“没有数据要发”时也能得知流已经结束，不必等到下一次发送才发现。
    /// 流被正常结束（双方都发送了 `End`）不会触发它。
    pub async fn aborted(&self) -> ZpfError {
        let shared = &self.guard.shared;
        shared.cancel.cancelled().await;
        shared.reason()
    }
}

pub struct FrameReceiver {
    rx: mpsc::UnboundedReceiver<Frame>,
    /// 对端发送方使用的额度信号量，由本接收方授予
    credit: Arc<Semaphore>,
    guard: Arc<EndGuard>,
    done: bool,
}

impl FrameReceiver {
    /// 授予对端 `n` 帧的发送额度。累计额度饱和在信号量的上限（32 位平台上有可能触顶），不会 panic。
    pub fn grant(&self, n: u32) {
        grant_credit(&self.credit, n);
    }

    /// 取得一个可克隆的额度句柄。接收半通常被一个任务独占（要 `&mut` 调用 `recv`），
    /// 而授予额度的请求来自别的线程（例如 C ABI 回调），所以需要把授予额度的能力单独拿出来。
    pub fn credit_handle(&self) -> CreditHandle {
        CreditHandle {
            credit: self.credit.clone(),
        }
    }

    /// 接收下一帧。收到 `End` 或 `Error` 之后返回 `None`。
    ///
    /// 已缓冲的帧总是先于取消通知被读出。通道在没有 `End` 的情况下关闭，
    /// 或流被取消，都会得到一个 `Frame::Error`。
    pub async fn recv(&mut self) -> Option<Frame> {
        if self.done {
            return None;
        }
        let shared = &self.guard.shared;
        let frame = tokio::select! {
            biased;
            frame = self.rx.recv() => match frame {
                Some(frame) => frame,
                None if shared.cancel.is_cancelled() => Frame::Error(shared.reason()),
                None => Frame::Error(ZpfError::new(ErrorCode::Cancelled, "对端提前关闭了流")),
            },
            _ = shared.cancel.cancelled() => Frame::Error(shared.reason()),
        };
        if matches!(frame, Frame::End | Frame::Error(_)) {
            self.done = true;
        }
        Some(frame)
    }
}

/// 在信号量上饱和地增加额度：累计额度不会超过信号量上限，也不会 panic。
fn grant_credit(credit: &Semaphore, n: u32) {
    let room = Semaphore::MAX_PERMITS.saturating_sub(credit.available_permits());
    credit.add_permits((n as usize).min(room));
}

/// [`FrameReceiver`] 授予额度能力的独立句柄，可以克隆并跨线程使用。
///
/// 接收半被丢弃后信号量已经关闭，此时 `grant` 仍然无害（没有等待者，额度也不会被使用）。
#[derive(Clone)]
pub struct CreditHandle {
    credit: Arc<Semaphore>,
}

impl CreditHandle {
    /// 与 [`FrameReceiver::grant`] 行为一致。
    pub fn grant(&self, n: u32) {
        grant_credit(&self.credit, n);
    }
}

impl Drop for FrameReceiver {
    /// 接收半被丢弃后不会再有人授予额度：关闭信号量，唤醒正在等额度的对端发送方。
    fn drop(&mut self) {
        self.credit.close();
    }
}

/// 流的一个端点：发送半与接收半。两半可以分开交给不同的任务。
pub struct StreamEnd {
    pub tx: FrameSender,
    pub rx: FrameReceiver,
}

/// 路由用来从外部终止流（例如空闲超时或级联取消）的句柄。不延长流的生命周期。
#[derive(Clone)]
pub struct StreamControl {
    shared: Weak<Shared>,
    cancel: CancellationToken,
}

impl StreamControl {
    pub fn abort(&self, err: ZpfError) {
        if let Some(shared) = self.shared.upgrade() {
            shared.abort(err);
        }
    }

    /// 按相邻两帧之间的最大空闲时长 `idle_timeout` 监控流：
    /// 任一方向只要持续发送帧就会自动顺延窗口；连续静默达到 `idle_timeout` 时以 `DeadlineExceeded` 终止流。
    pub fn abort_on_idle(&self, idle_timeout: Duration) {
        let control = self.clone();
        tokio::spawn(async move {
            loop {
                let next_check = {
                    let Some(shared) = control.shared.upgrade() else {
                        return;
                    };
                    let last_ns = shared.last_activity_ns.load(Ordering::Relaxed);
                    let last_at = shared
                        .created_at
                        .checked_add(Duration::from_nanos(last_ns))
                        .unwrap_or(shared.created_at);
                    match last_at.checked_add(idle_timeout) {
                        Some(target) => target,
                        None => return,
                    }
                };
                if Instant::now() >= next_check {
                    let still_expired = control.shared.upgrade().is_some_and(|shared| {
                        let last_ns = shared.last_activity_ns.load(Ordering::Relaxed);
                        shared
                            .created_at
                            .checked_add(Duration::from_nanos(last_ns))
                            .and_then(|t| t.checked_add(idle_timeout))
                            .is_some_and(|target| Instant::now() >= target)
                    });
                    if still_expired {
                        control.abort(ZpfError::new(
                            ErrorCode::DeadlineExceeded,
                            "流空闲超时（超过 deadline）",
                        ));
                        return;
                    }
                    continue;
                }
                tokio::select! {
                    _ = tokio::time::sleep_until(next_check) => {}
                    _ = control.cancel.cancelled() => return,
                }
            }
        });
    }

    /// 将当前到 `deadline` 的剩余预算设为空闲超时阈值（流无帧活动时在 `deadline` 触发；有帧活动时按同样预算续期）。
    pub fn abort_at(&self, deadline: Instant) {
        let budget = deadline.saturating_duration_since(Instant::now());
        self.abort_on_idle(budget);
    }

    /// 当外部取消令牌 `token` 触发时，以 `err` 级联中止整条流；若流先结束则监控任务自动退出。
    pub fn abort_on_cancel(&self, token: CancellationToken, err: ZpfError) {
        let control = self.clone();
        tokio::spawn(async move {
            tokio::select! {
                biased;
                _ = control.cancel.cancelled() => {}
                _ = token.cancelled() => {
                    control.abort(err);
                }
            }
        });
    }
}

/// 创建一条流，返回（消费者端点，提供者端点，控制句柄）。
///
/// `parent` 被取消时整条流随之取消，对端得到 `Cancelled`；`keepalive` 在两个端点都被释放后才会被丢弃。
pub fn pair(
    limits: StreamLimits,
    parent: &CancellationToken,
    keepalive: impl Any + Send + Sync,
) -> (StreamEnd, StreamEnd, StreamControl) {
    pair_with_fallback(
        limits,
        parent,
        Arc::new(|| ZpfError::new(ErrorCode::Cancelled, "流被内核取消")),
        keepalive,
    )
}

/// 与 [`pair`] 相同，但没有显式原因就被取消时，对端得到的错误由 `fallback` 决定。
/// 路由用它把“插件已失败”的取消原因（`PluginFault`）传给流的两端。
pub fn pair_with_fallback(
    limits: StreamLimits,
    parent: &CancellationToken,
    fallback: Arc<dyn Fn() -> ZpfError + Send + Sync>,
    keepalive: impl Any + Send + Sync,
) -> (StreamEnd, StreamEnd, StreamControl) {
    let shared = Arc::new(Shared {
        cancel: parent.child_token(),
        reason: Mutex::new(None),
        created_at: Instant::now(),
        last_activity_ns: AtomicU64::new(0),
        fallback,
        _keepalive: Box::new(keepalive),
    });
    let control = StreamControl {
        shared: Arc::downgrade(&shared),
        cancel: shared.cancel.clone(),
    };

    // 方向 a -> b、b -> a 各一条通道和一个额度信号量
    let (a_to_b_tx, a_to_b_rx) = mpsc::unbounded_channel();
    let (b_to_a_tx, b_to_a_rx) = mpsc::unbounded_channel();
    let credit_a_to_b = Arc::new(Semaphore::new(limits.initial_credit as usize));
    let credit_b_to_a = Arc::new(Semaphore::new(limits.initial_credit as usize));

    let guard_a = Arc::new(EndGuard {
        shared: shared.clone(),
        tx_ended: AtomicBool::new(false),
    });
    let guard_b = Arc::new(EndGuard {
        shared,
        tx_ended: AtomicBool::new(false),
    });

    let a = StreamEnd {
        tx: FrameSender {
            tx: a_to_b_tx,
            credit: credit_a_to_b.clone(),
            guard: guard_a.clone(),
            max_frame_size: limits.max_frame_size,
            on_error_frame: None,
        },
        rx: FrameReceiver {
            rx: b_to_a_rx,
            credit: credit_b_to_a.clone(),
            guard: guard_a,
            done: false,
        },
    };
    let b = StreamEnd {
        tx: FrameSender {
            tx: b_to_a_tx,
            credit: credit_b_to_a,
            guard: guard_b.clone(),
            max_frame_size: limits.max_frame_size,
            on_error_frame: None,
        },
        rx: FrameReceiver {
            rx: a_to_b_rx,
            credit: credit_a_to_b,
            guard: guard_b,
            done: false,
        },
    };
    (a, b, control)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

    use super::*;

    fn limits(credit: u32, max: usize) -> StreamLimits {
        StreamLimits {
            initial_credit: credit,
            max_frame_size: max,
        }
    }

    fn data(s: &str) -> Frame {
        Frame::Data(Bytes::copy_from_slice(s.as_bytes()))
    }

    fn new_pair(l: StreamLimits) -> (StreamEnd, StreamEnd, StreamControl) {
        pair(l, &CancellationToken::new(), ())
    }

    #[tokio::test]
    async fn frames_arrive_in_order_in_both_directions() {
        let (mut a, mut b, _c) = new_pair(limits(8, 1024));
        a.tx.send(data("1")).await.unwrap();
        a.tx.send(data("2")).await.unwrap();
        a.tx.send(Frame::End).await.unwrap();
        b.tx.send(data("x")).await.unwrap();

        assert_eq!(b.rx.recv().await, Some(data("1")));
        assert_eq!(b.rx.recv().await, Some(data("2")));
        assert_eq!(b.rx.recv().await, Some(Frame::End));
        assert_eq!(b.rx.recv().await, None, "End 之后不再有帧");
        assert_eq!(a.rx.recv().await, Some(data("x")));
    }

    #[tokio::test(start_paused = true)]
    async fn sender_blocks_without_credit_until_granted() {
        let (mut a, b, _c) = new_pair(limits(2, 1024));
        a.tx.send(data("1")).await.unwrap();
        a.tx.send(data("2")).await.unwrap();

        let blocked = tokio::time::timeout(Duration::from_millis(50), a.tx.send(data("3"))).await;
        assert!(blocked.is_err(), "额度用完后第三帧应当挂起");

        b.rx.grant(1);
        tokio::time::timeout(Duration::from_millis(50), a.tx.send(data("3")))
            .await
            .expect("授予额度后应当可以发送")
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn end_and_error_frames_do_not_need_credit() {
        let (mut a, _b, _c) = new_pair(limits(0, 1024));
        tokio::time::timeout(Duration::from_millis(50), a.tx.send(Frame::End))
            .await
            .expect("End 不应当等待额度")
            .unwrap();
    }

    #[tokio::test]
    async fn oversized_frame_is_rejected() {
        let (mut a, _b, _c) = new_pair(limits(4, 4));
        a.tx.send(data("1234")).await.unwrap();
        let err = a.tx.send(data("12345")).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::ResourceExhausted);
    }

    #[tokio::test]
    async fn sending_after_end_is_rejected() {
        let (mut a, _b, _c) = new_pair(limits(4, 1024));
        a.tx.send(Frame::End).await.unwrap();
        let err = a.tx.send(data("late")).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument);
    }

    #[tokio::test]
    async fn dropping_an_end_without_end_frame_cancels_the_peer() {
        let (a, mut b, _c) = new_pair(limits(4, 1024));
        drop(a);
        match b.rx.recv().await {
            Some(Frame::Error(e)) => assert_eq!(e.code, ErrorCode::Cancelled),
            other => panic!("期望收到 Cancelled 错误帧，实际是 {other:?}"),
        }
        let err = b.tx.send(data("x")).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::Cancelled);
    }

    #[tokio::test]
    async fn dropping_after_end_does_not_cancel_buffered_frames() {
        let (mut a, mut b, _c) = new_pair(limits(4, 1024));
        a.tx.send(data("1")).await.unwrap();
        a.tx.send(Frame::End).await.unwrap();
        drop(a);
        assert_eq!(b.rx.recv().await, Some(data("1")));
        assert_eq!(b.rx.recv().await, Some(Frame::End));
    }

    #[tokio::test]
    async fn end_halves_can_be_split_across_tasks() {
        let (a, mut b, _c) = new_pair(limits(4, 1024));
        let StreamEnd { mut tx, rx } = a;
        // 只丢弃接收半，不应视为离开
        drop(rx);
        tx.send(data("still-here")).await.unwrap();
        assert_eq!(b.rx.recv().await, Some(data("still-here")));
        tx.send(Frame::End).await.unwrap();
        assert_eq!(b.rx.recv().await, Some(Frame::End));
    }

    #[tokio::test]
    async fn parent_cancellation_aborts_the_stream() {
        let parent = CancellationToken::new();
        let (mut a, mut b, _c) = pair(limits(4, 1024), &parent, ());
        parent.cancel();
        match b.rx.recv().await {
            Some(Frame::Error(e)) => assert_eq!(e.code, ErrorCode::Cancelled),
            other => panic!("期望 Cancelled，实际是 {other:?}"),
        }
        let err = a.tx.send(data("x")).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::Cancelled);
    }

    #[tokio::test]
    async fn explicit_abort_carries_its_error_code() {
        let (a, mut b, _c) = new_pair(limits(4, 1024));
        a.tx.abort(ZpfError::new(ErrorCode::PluginFault, "提供者崩溃"));
        match b.rx.recv().await {
            Some(Frame::Error(e)) => {
                assert_eq!(e.code, ErrorCode::PluginFault);
                assert!(e.retryable);
            }
            other => panic!("期望 PluginFault，实际是 {other:?}"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn deadline_aborts_the_stream_with_deadline_exceeded() {
        let (_a, mut b, control) = new_pair(limits(4, 1024));
        control.abort_at(Instant::now() + Duration::from_secs(5));
        match b.rx.recv().await {
            Some(Frame::Error(e)) => assert_eq!(e.code, ErrorCode::DeadlineExceeded),
            other => panic!("期望 DeadlineExceeded，实际是 {other:?}"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_the_receiver_wakes_a_sender_waiting_for_credit() {
        let (mut a, b, _c) = new_pair(limits(1, 1024));
        a.tx.send(data("1")).await.unwrap();
        let waiting = tokio::spawn(async move { a.tx.send(data("2")).await });
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(!waiting.is_finished(), "额度用完，发送方应当在等待");

        let StreamEnd { tx, rx } = b;
        drop(rx);
        let err = tokio::time::timeout(Duration::from_secs(1), waiting)
            .await
            .expect("接收半被丢弃后发送方必须被唤醒")
            .unwrap()
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Cancelled);
        drop(tx);
    }

    #[tokio::test]
    async fn fallback_error_is_used_when_the_parent_is_cancelled() {
        let parent = CancellationToken::new();
        let (_a, mut b, _c) = pair_with_fallback(
            limits(4, 1024),
            &parent,
            Arc::new(|| ZpfError::new(ErrorCode::PluginFault, "插件已失败")),
            (),
        );
        parent.cancel();
        match b.rx.recv().await {
            Some(Frame::Error(e)) => {
                assert_eq!(e.code, ErrorCode::PluginFault);
                assert!(e.retryable);
            }
            other => panic!("期望 PluginFault，实际是 {other:?}"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn credit_handle_grants_like_the_receiver_and_outlives_it() {
        let (mut a, b, _c) = new_pair(limits(1, 1024));
        let handle = b.rx.credit_handle();
        let clone = handle.clone();
        a.tx.send(data("1")).await.unwrap();
        let blocked = tokio::time::timeout(Duration::from_millis(50), a.tx.send(data("2"))).await;
        assert!(blocked.is_err(), "额度用完后应当挂起");

        // 句柄授予的额度与 `FrameReceiver::grant` 等价；克隆出来的句柄共享同一个信号量
        clone.grant(1);
        tokio::time::timeout(Duration::from_millis(50), a.tx.send(data("2")))
            .await
            .expect("授予额度后可以发送")
            .unwrap();

        // 饱和：反复授予巨量额度不会 panic
        for _ in 0..4 {
            handle.grant(u32::MAX);
            b.rx.grant(u32::MAX);
        }

        // 接收半被丢弃、信号量已关闭之后，授予额度仍然无害，发送方得到取消
        let StreamEnd { tx, rx } = b;
        drop(rx);
        handle.grant(5);
        let err = a.tx.send(data("3")).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::Cancelled);
        drop(tx);
    }

    #[tokio::test]
    async fn aborted_resolves_with_the_termination_reason() {
        let (a, b, _c) = new_pair(limits(4, 1024));
        let pending = tokio::time::timeout(Duration::from_millis(50), b.tx.aborted()).await;
        assert!(pending.is_err(), "流还正常时 aborted 不会完成");
        a.tx.abort(ZpfError::new(ErrorCode::PluginFault, "提供者崩溃"));
        let err = b.tx.aborted().await;
        assert_eq!(err.code, ErrorCode::PluginFault);

        // 对端没有发送 End 就离开，同样会让它完成
        let (a, b, _c) = new_pair(limits(4, 1024));
        drop(a);
        assert_eq!(b.tx.aborted().await.code, ErrorCode::Cancelled);
    }

    struct CountDrop(Arc<AtomicUsize>);
    impl Drop for CountDrop {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn keepalive_is_released_only_after_both_ends_are_gone() {
        let dropped = Arc::new(AtomicUsize::new(0));
        let (a, b, control) = pair(
            limits(4, 1024),
            &CancellationToken::new(),
            CountDrop(dropped.clone()),
        );
        drop(a);
        assert_eq!(dropped.load(Ordering::SeqCst), 0, "还有一个端点存活");
        drop(b);
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
        // 控制句柄不延长流的生命周期，对已关闭的流调用是空操作
        control.abort(ZpfError::new(ErrorCode::Cancelled, "无效果"));
    }

    #[tokio::test(start_paused = true)]
    async fn deadline_timer_does_not_keep_a_finished_stream_alive() {
        let dropped = Arc::new(AtomicUsize::new(0));
        let (a, b, control) = pair(
            limits(4, 1024),
            &CancellationToken::new(),
            CountDrop(dropped.clone()),
        );
        control.abort_at(Instant::now() + Duration::from_secs(3600));
        drop(a);
        drop(b);
        assert_eq!(
            dropped.load(Ordering::SeqCst),
            1,
            "定时任务不应持有流的所有权"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn idle_timeout_resets_when_frames_flow_and_aborts_after_silence() {
        let (mut a, mut b, control) = pair(limits(16, 1024), &CancellationToken::new(), ());
        control.abort_on_idle(Duration::from_millis(100));

        // 每隔 60ms 发一帧，共 5 帧（累计 300ms > 100ms 空闲阈值），流始终保持存活
        for i in 0..5u8 {
            tokio::time::sleep(Duration::from_millis(60)).await;
            a.tx.send(Frame::Data(Bytes::from(vec![i]))).await.unwrap();
            assert_eq!(b.rx.recv().await, Some(Frame::Data(Bytes::from(vec![i]))));
        }

        // 停止发帧后静默超过 100ms，触发空闲超时 DeadlineExceeded
        let frame = b.rx.recv().await.unwrap();
        match frame {
            Frame::Error(e) => assert_eq!(e.code, ErrorCode::DeadlineExceeded),
            other => panic!("期望 DeadlineExceeded，实际 {other:?}"),
        }
    }
}
