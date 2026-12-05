//! 流桥接：在内核的 [`StreamEnd`] 与 ABI 里按 `sid` 收发的帧之间搬运。
//!
//! 两个方向共用同一套机制：内核作为消费者、插件作为提供者（`NativeInstance::open_stream`），
//! 或者插件作为消费者（`ZHostApi.open_stream`）。每条流起两个任务：
//!
//! - **任务 A（内核 -> 插件）**：循环 `rx.recv()`，转成 `ZFrame` 调 `vtable.stream_frame`。
//!   `ZHostApi.stream_grant` 经由 [`CreditHandle`] 授予额度，对端的发送因此被门控。
//! - **任务 B（插件 -> 内核）**：取插件通过 `ZHostApi.stream_frame` 送来的帧，`tx.send(..).await`
//!   （可能因为对端额度而阻塞），**发送成功后**才对数据帧调用 `vtable.stream_grant(sid, 1)`，
//!   把额度还给插件。所以内核一侧排队的帧不会超过 `initial_credit` 个。
//!
//! 两个任务都结束后条目从流表移除。

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};
use std::sync::{Arc, OnceLock};

use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::frame_to_z;
use super::host_api::HostState;
use crate::error::{ErrorCode, Result, ZpfError};
use crate::stream::{CreditHandle, Frame, FrameReceiver, FrameSender, StreamEnd};

/// 插件通过 `ZHostApi.stream_frame` 送来的东西。
pub(crate) enum FromPlugin {
    Frame(Frame),
    /// 插件违反了流协议（超出额度、帧过大、未知帧类型）：任务 B 据此终止这条流
    Violation(ZpfError),
}

/// 流表里的一项，`ZHostApi` 的各个函数通过 `sid` 找到它。
pub(crate) struct StreamEntry {
    to_kernel: mpsc::UnboundedSender<FromPlugin>,
    /// 授予对端额度用。插件作为消费者时，内核侧端点在 `open_stream` 成功之后才有，所以是 `OnceLock`
    credit: OnceLock<CreditHandle>,
    /// 实例销毁时取消，两个任务据此结束
    cancel: CancellationToken,
    /// 插件已发出、内核还没有处理完（没有把额度还回去）的数据帧数
    outstanding: AtomicU32,
    initial_credit: u32,
    max_frame_size: usize,
    /// 插件违反协议之后，后续的帧一律丢弃
    violated: AtomicBool,
    /// 已经通知过插件“流出错了”：错误帧只发一次
    error_sent: AtomicBool,
    /// 还在运行的桥接任务数
    tasks: AtomicU8,
}

impl StreamEntry {
    pub(crate) fn new(
        state: &HostState,
        credit: Option<CreditHandle>,
    ) -> (Arc<Self>, mpsc::UnboundedReceiver<FromPlugin>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let entry = Arc::new(Self {
            to_kernel: tx,
            credit: credit.map(OnceLock::from).unwrap_or_default(),
            cancel: state.root.child_token(),
            outstanding: AtomicU32::new(0),
            initial_credit: state.limits.initial_credit,
            max_frame_size: state.limits.max_frame_size,
            violated: AtomicBool::new(false),
            error_sent: AtomicBool::new(false),
            tasks: AtomicU8::new(0),
        });
        (entry, rx)
    }

    pub(crate) fn set_credit(&self, credit: CreditHandle) {
        let _ = self.credit.set(credit);
    }

    /// `ZHostApi.stream_grant`：授予对端额度。
    pub(crate) fn grant(&self, n: u32) {
        match self.credit.get() {
            Some(credit) => credit.grant(n),
            None => tracing::debug!("流尚未建立，忽略额度"),
        }
    }

    /// `ZHostApi.stream_frame`：把插件的帧交给任务 B。
    ///
    /// 这里同时做协议检查：插件的发送额度等于 `initial_credit`，每个数据帧在内核处理完之前都占用 1 点，
    /// 所以排队的数据帧超过 `initial_credit` 就是插件不守规矩，不能让无界通道被它撑爆。
    pub(crate) fn push_from_plugin(&self, frame: Result<Frame>) {
        if self.violated.load(Ordering::SeqCst) {
            return;
        }
        let item = match frame {
            Err(err) => self.violation(err),
            Ok(Frame::Data(data)) => {
                if data.len() > self.max_frame_size {
                    self.violation(ZpfError::new(
                        ErrorCode::InvalidArgument,
                        format!(
                            "帧大小 {} 字节超过上限 {} 字节",
                            data.len(),
                            self.max_frame_size
                        ),
                    ))
                } else if self.outstanding.fetch_add(1, Ordering::SeqCst) >= self.initial_credit {
                    self.violation(ZpfError::new(
                        ErrorCode::ResourceExhausted,
                        "插件发送的数据帧超出了它的额度",
                    ))
                } else {
                    FromPlugin::Frame(Frame::Data(data))
                }
            }
            Ok(other) => FromPlugin::Frame(other),
        };
        // 任务 B 已经结束时通道关闭，帧没有人需要了
        let _ = self.to_kernel.send(item);
    }

    fn violation(&self, err: ZpfError) -> FromPlugin {
        self.violated.store(true, Ordering::SeqCst);
        FromPlugin::Violation(err)
    }
}

/// 流表条目的清理守卫：在流没有成功交给桥接任务之前被丢弃，就把条目从流表摘掉。
pub(crate) struct StreamSlot {
    state: Arc<HostState>,
    sid: u64,
    entry: Arc<StreamEntry>,
    armed: bool,
}

impl StreamSlot {
    pub(crate) fn new(state: Arc<HostState>, sid: u64, entry: Arc<StreamEntry>) -> Self {
        Self {
            state,
            sid,
            entry,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StreamSlot {
    fn drop(&mut self) {
        if self.armed {
            self.state.remove_stream_entry(self.sid, &self.entry);
        }
    }
}

/// 任务结束守卫：最后一个任务结束时回收流表条目。任务被中止或 panic 时同样会执行。
struct TaskGuard {
    state: Arc<HostState>,
    sid: u64,
    entry: Arc<StreamEntry>,
}

impl Drop for TaskGuard {
    fn drop(&mut self) {
        if self.entry.tasks.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.state.remove_stream_entry(self.sid, &self.entry);
        }
    }
}

/// 为一条已经建立的流启动桥接任务。接管 `slot`：之后由任务负责回收条目。
pub(crate) fn spawn(
    state: Arc<HostState>,
    sid: u64,
    end: StreamEnd,
    entry: Arc<StreamEntry>,
    from_plugin: mpsc::UnboundedReceiver<FromPlugin>,
    mut slot: StreamSlot,
    translate_downstream_fault: bool,
) {
    slot.disarm();
    let StreamEnd { tx, rx } = end;
    entry.tasks.store(2, Ordering::SeqCst);
    let guard_a = TaskGuard {
        state: state.clone(),
        sid,
        entry: entry.clone(),
    };
    let guard_b = TaskGuard {
        state: state.clone(),
        sid,
        entry: entry.clone(),
    };
    state.runtime.spawn(forward_to_plugin(
        state.clone(),
        sid,
        entry.clone(),
        rx,
        translate_downstream_fault,
        guard_a,
    ));
    state.runtime.spawn(forward_to_kernel(
        state.clone(),
        sid,
        entry,
        tx,
        from_plugin,
        translate_downstream_fault,
        guard_b,
    ));
}

/// 任务 A：内核 -> 插件。
async fn forward_to_plugin(
    state: Arc<HostState>,
    sid: u64,
    entry: Arc<StreamEntry>,
    mut rx: FrameReceiver,
    translate_downstream_fault: bool,
    _guard: TaskGuard,
) {
    loop {
        let frame = tokio::select! {
            biased;
            // 实例销毁：插件已经（或即将）不在了，不再向它转发
            _ = entry.cancel.cancelled() => return,
            frame = rx.recv() => frame,
        };
        let Some(frame) = frame else { return };
        match frame {
            Frame::Data(_) => deliver(&state, sid, frame),
            Frame::End => {
                // 任务 B 已经因出错通知过插件时，不再补发 End（错误帧才是终局）
                if !entry.error_sent.load(Ordering::SeqCst) {
                    deliver(&state, sid, frame);
                }
                return;
            }
            Frame::Error(err) => {
                notify_error(&state, sid, &entry, err, translate_downstream_fault);
                return;
            }
        }
    }
}

/// 任务 B：插件 -> 内核。
async fn forward_to_kernel(
    state: Arc<HostState>,
    sid: u64,
    entry: Arc<StreamEntry>,
    mut tx: FrameSender,
    mut from_plugin: mpsc::UnboundedReceiver<FromPlugin>,
    translate_downstream_fault: bool,
    _guard: TaskGuard,
) {
    loop {
        let item = tokio::select! {
            biased;
            _ = entry.cancel.cancelled() => {
                tx.abort(ZpfError::new(ErrorCode::Cancelled, "插件实例已销毁，流被取消"));
                return;
            }
            // 流在没有数据要发的时候被终止（对端离开、deadline、内核取消），也要让插件知道
            err = tx.aborted() => {
                notify_error(&state, sid, &entry, err, translate_downstream_fault);
                return;
            }
            item = from_plugin.recv() => item,
        };
        match item {
            None => {
                tx.abort(ZpfError::new(ErrorCode::Cancelled, "插件放弃了这条流"));
                return;
            }
            Some(FromPlugin::Violation(err)) => {
                // 以错误帧终止这条流（对端按顺序先收到此前的帧），并告诉插件
                let _ = tx.send(Frame::Error(err.clone())).await;
                notify_error(&state, sid, &entry, err, false);
                return;
            }
            Some(FromPlugin::Frame(Frame::Data(data))) => {
                let sent = tokio::select! {
                    biased;
                    _ = entry.cancel.cancelled() => {
                        tx.abort(ZpfError::new(ErrorCode::Cancelled, "插件实例已销毁，流被取消"));
                        return;
                    }
                    sent = tx.send(Frame::Data(data)) => sent,
                };
                // 先减计数再把额度还给插件：插件拿到额度之后发出的下一帧才不会被误判为超额
                entry.outstanding.fetch_sub(1, Ordering::SeqCst);
                match sent {
                    Ok(()) => grant_back(&state, sid, 1),
                    Err(err) => {
                        notify_error(&state, sid, &entry, err, translate_downstream_fault);
                        return;
                    }
                }
            }
            Some(FromPlugin::Frame(terminal)) => {
                // `End` 或插件的 `Error`：转发给对端，这个方向到此结束
                let _ = tx.send(terminal).await;
                return;
            }
        }
    }
}

/// 向插件送一帧。实例正在销毁或已销毁时跳过。
fn deliver(state: &HostState, sid: u64, frame: Frame) {
    let Some(plugin) = state.plugin.acquire() else {
        return;
    };
    let frame = frame_to_z(frame);
    // SAFETY: 持有读锁，实例存活；`stream_frame` 可以在任意线程调用，`frame` 的所有权转移给插件。
    unsafe { (plugin.vtable().stream_frame)(plugin.this(), sid, frame) };
}

/// 把 `n` 点发送额度还给插件。
fn grant_back(state: &HostState, sid: u64, n: u32) {
    let Some(plugin) = state.plugin.acquire() else {
        return;
    };
    // SAFETY: 同 `deliver`。
    unsafe { (plugin.vtable().stream_grant)(plugin.this(), sid, n) };
}

/// 通知插件这条流出错了。错误帧只发一次：A、B 两个任务可能同时观察到同一个终止原因。
/// 即使此前已经向插件转发过 `End`（对端半关闭），错误帧仍然要发，否则插件会一直等不到额度。
fn notify_error(
    state: &HostState,
    sid: u64,
    entry: &StreamEntry,
    err: ZpfError,
    translate_downstream_fault: bool,
) {
    if !entry.error_sent.swap(true, Ordering::SeqCst) {
        let err = if translate_downstream_fault {
            super::host_api::translate_downstream(err)
        } else {
            err
        };
        deliver(state, sid, Frame::Error(err));
    }
}
