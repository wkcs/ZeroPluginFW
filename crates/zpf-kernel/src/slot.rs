//! 实例槽位：路由眼中的“一个运行中的插件实例”。
//!
//! 槽位负责三件事：持有实例、维护**在途数**（正在执行的调用和流）、实现**排空**。
//! 在途计数与“是否还接受新调用”放在同一个 `watch` 通道里原子地修改，
//! 所以“停止接受”和“数在途数”之间不存在竞态。

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::error::{ErrorCode, Result, ZpfError};
use crate::ids::PluginId;
use crate::instance::Instance;

/// 实例编号，进程内唯一。M1 中每个插件只有一个实例，编号在构建内核时分配；
/// M5 的重启与热升级会为每个新实例分配新的编号。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct InstanceId(pub u64);

impl InstanceId {
    pub fn next() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self(NEXT.fetch_add(1, Ordering::Relaxed))
    }
}

impl fmt::Display for InstanceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "#{}", self.0)
    }
}

/// 07 章第 5 节默认资源限额常量。
pub const DEFAULT_MAX_INFLIGHT: usize = 1024;
pub const DEFAULT_MAX_OPEN_STREAMS: usize = 256;
pub const DEFAULT_MAX_PAYLOAD_SIZE: usize = 16 * 1024 * 1024;
pub const DEFAULT_CALL_DEADLINE: Duration = Duration::from_secs(60);

/// 单个插件实例生效的并发、载荷与默认超时限额。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PluginLimits {
    pub max_inflight: usize,
    pub max_open_streams: usize,
    pub max_payload_size: usize,
    pub default_deadline: Option<Duration>,
}

impl Default for PluginLimits {
    fn default() -> Self {
        Self {
            max_inflight: DEFAULT_MAX_INFLIGHT,
            max_open_streams: DEFAULT_MAX_OPEN_STREAMS,
            max_payload_size: DEFAULT_MAX_PAYLOAD_SIZE,
            default_deadline: Some(DEFAULT_CALL_DEADLINE),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Load {
    accepting: bool,
    inflight: usize,
    streams: usize,
}

/// 排空结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrainOutcome {
    /// 在 `drain_timeout` 内自然排空
    Clean,
    /// 超时后发送了取消，并在宽限期内结束；`cancelled` 是发送取消时的在途数
    Forced { cancelled: usize },
    /// 宽限期结束仍有未结束的在途调用
    Stuck { remaining: usize },
}

pub struct InstanceSlot {
    id: InstanceId,
    plugin: PluginId,
    /// 卸载时由内核取走（[`InstanceSlot::release_instance`]）。槽位本身会被注册表条目、
    /// sticky 句柄等继续持有，但实例不应该因此活得比 `Unloaded` 更久。
    instance: Mutex<Option<Arc<dyn Instance>>>,
    limits: PluginLimits,
    load: watch::Sender<Load>,
    cancel: CancellationToken,
    /// 提供者确定离开（停止、卸载、升级提交或故障崩溃）时触发的永久失效信号（M-13）。
    /// 有状态升级过渡态若失败回滚（`reopen`），不会触发此信号，避免误报。
    invalidated: CancellationToken,
    cancel_reason: Mutex<Option<ZpfError>>,
}

impl fmt::Debug for InstanceSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstanceSlot")
            .field("id", &self.id)
            .field("plugin", &self.plugin.to_string())
            .field("inflight", &self.inflight())
            .field("open_streams", &self.open_streams())
            .field("accepting", &self.is_accepting())
            .finish()
    }
}

impl InstanceSlot {
    pub fn new(id: InstanceId, plugin: PluginId, instance: Arc<dyn Instance>) -> Arc<Self> {
        Self::with_limits(
            id,
            plugin,
            instance,
            PluginLimits {
                default_deadline: None,
                ..PluginLimits::default()
            },
        )
    }

    pub fn with_limits(
        id: InstanceId,
        plugin: PluginId,
        instance: Arc<dyn Instance>,
        limits: PluginLimits,
    ) -> Arc<Self> {
        let (load, _) = watch::channel(Load {
            accepting: true,
            inflight: 0,
            streams: 0,
        });
        Arc::new(Self {
            id,
            plugin,
            instance: Mutex::new(Some(instance)),
            limits,
            load,
            cancel: CancellationToken::new(),
            invalidated: CancellationToken::new(),
            cancel_reason: Mutex::new(None),
        })
    }

    pub fn id(&self) -> InstanceId {
        self.id
    }

    pub fn plugin(&self) -> &PluginId {
        &self.plugin
    }

    pub fn limits(&self) -> PluginLimits {
        self.limits
    }

    /// 取得实例。实例已经被 [`InstanceSlot::release_instance`] 释放后返回 `None`。
    pub fn instance(&self) -> Option<Arc<dyn Instance>> {
        self.instance.lock().unwrap().clone()
    }

    /// 懒激活完成时，把槽位内的占位实例原地替换为真实实例，使既有 Sticky 句柄和在途守卫无缝衔接。
    pub fn replace_instance(&self, instance: Arc<dyn Instance>) {
        let old = self.instance.lock().unwrap().replace(instance);
        drop(old);
    }

    /// 卸载：丢弃槽位持有的实例引用。仍在执行中的调用持有各自的引用，会自然结束。
    pub fn release_instance(&self) {
        self.invalidated.cancel();
        let released = self.instance.lock().unwrap().take();
        // 在锁外丢弃，避免实例的 Drop 里重入槽位
        drop(released);
    }

    /// 显式标记此提供者实例已确定退役（通知所有绑定到此实例的 Sticky 句柄与匿名能力对象持有方，M-13）。
    pub fn mark_invalidated(&self) {
        self.invalidated.cancel();
    }

    /// 此实例的 Sticky 句柄与能力对象是否已永久失效。
    pub fn is_invalidated(&self) -> bool {
        self.invalidated.is_cancelled()
    }

    /// 取得永久失效通知令牌。
    pub fn invalidation_token(&self) -> &CancellationToken {
        &self.invalidated
    }

    /// 取消全部在途调用和流用的令牌。
    pub fn cancel_token(&self) -> &CancellationToken {
        &self.cancel
    }

    /// 取消全部在途调用和流，并记录它们应当收到的错误（只有第一次的原因生效）。
    pub fn cancel_with(&self, err: ZpfError) {
        {
            let mut reason = self.cancel_reason.lock().unwrap();
            if reason.is_none() {
                *reason = Some(err);
            }
        }
        self.invalidated.cancel();
        self.cancel.cancel();
    }

    /// 被取消的调用和流收到的错误：[`InstanceSlot::cancel_with`] 记录的原因，没有则是 `Cancelled`。
    pub fn cancel_error(&self) -> ZpfError {
        self.cancel_reason
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| {
                ZpfError::new(
                    ErrorCode::Cancelled,
                    format!("插件 {} 的调用被取消", self.plugin),
                )
            })
    }

    pub fn is_accepting(&self) -> bool {
        self.load.borrow().accepting
    }

    pub fn inflight(&self) -> usize {
        self.load.borrow().inflight
    }

    pub fn open_streams(&self) -> usize {
        self.load.borrow().streams
    }

    /// 登记一次一元调用。槽位已停止接受返回 `Unavailable`；达到 `max_inflight` 返回 `ResourceExhausted`。
    pub fn enter(self: &Arc<Self>) -> Result<InFlightGuard> {
        self.enter_inner(false)
    }

    /// 登记一条双向流（同时计入 `inflight` 与 `open_streams`）。
    pub fn enter_stream(self: &Arc<Self>) -> Result<InFlightGuard> {
        self.enter_inner(true)
    }

    fn enter_inner(self: &Arc<Self>, is_stream: bool) -> Result<InFlightGuard> {
        let mut reject: Option<ZpfError> = None;
        let admitted = self.load.send_if_modified(|load| {
            if !load.accepting {
                reject = Some(ZpfError::new(
                    ErrorCode::Unavailable,
                    format!("插件 {} 正在停止或已离开", self.plugin),
                ));
                return false;
            }
            if load.inflight >= self.limits.max_inflight {
                reject = Some(
                    ZpfError::new(
                        ErrorCode::ResourceExhausted,
                        format!(
                            "插件 {} 的在途调用数已达上限 {}",
                            self.plugin, self.limits.max_inflight
                        ),
                    )
                    .with_retryable(true),
                );
                return false;
            }
            if is_stream && load.streams >= self.limits.max_open_streams {
                reject = Some(
                    ZpfError::new(
                        ErrorCode::ResourceExhausted,
                        format!(
                            "插件 {} 同时打开的流数已达上限 {}",
                            self.plugin, self.limits.max_open_streams
                        ),
                    )
                    .with_retryable(true),
                );
                return false;
            }
            load.inflight += 1;
            if is_stream {
                load.streams += 1;
            }
            true
        });
        if admitted {
            Ok(InFlightGuard {
                slot: self.clone(),
                is_stream,
            })
        } else {
            Err(reject.expect("未准入时必记录原因"))
        }
    }

    /// 不再接受新调用。
    pub fn close(&self) {
        self.load.send_modify(|load| load.accepting = false);
    }

    /// 有状态升级失败回滚（`Stopping -> Active`）：若槽位尚未触发强制取消令牌，原地重新开放接受新调用并返回 `true`。
    pub fn reopen(&self) -> bool {
        if self.cancel.is_cancelled() {
            return false;
        }
        self.load.send_modify(|load| load.accepting = true);
        true
    }

    /// 等待在途数归零，最多等 `timeout`。归零返回 `true`。
    pub async fn wait_idle(&self, timeout: Duration) -> bool {
        let mut rx = self.load.subscribe();
        let waited = tokio::time::timeout(timeout, rx.wait_for(|load| load.inflight == 0)).await;
        matches!(waited, Ok(Ok(_)))
    }

    /// 04 章 4.3 节的排空流程：停止接受新调用，等待在途数归零（最长 `drain_timeout`）；
    /// 超时则取消剩余的调用和流，再给 `grace` 的宽限期。
    pub async fn drain(&self, drain_timeout: Duration, grace: Duration) -> DrainOutcome {
        self.close();
        if self.wait_idle(drain_timeout).await {
            return DrainOutcome::Clean;
        }
        let cancelled = self.inflight();
        self.cancel_with(ZpfError::new(
            ErrorCode::Cancelled,
            format!("插件 {} 排空超时，调用被取消", self.plugin),
        ));
        if self.wait_idle(grace).await {
            DrainOutcome::Forced { cancelled }
        } else {
            DrainOutcome::Stuck {
                remaining: self.inflight(),
            }
        }
    }
}

/// 在途计数守卫。丢弃时在途数（及流计数）减 1。
#[derive(Debug)]
pub struct InFlightGuard {
    slot: Arc<InstanceSlot>,
    is_stream: bool,
}

impl InFlightGuard {
    pub fn slot(&self) -> &Arc<InstanceSlot> {
        &self.slot
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let is_stream = self.is_stream;
        self.slot.load.send_modify(|load| {
            load.inflight -= 1;
            if is_stream {
                load.streams -= 1;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{mock_slot, plugin_id, MockInstance};

    #[tokio::test]
    async fn enter_counts_and_guard_drop_releases() {
        let (_mock, slot) = mock_slot("a");
        assert_eq!(slot.inflight(), 0);
        let g1 = slot.enter().unwrap();
        let g2 = slot.enter().unwrap();
        assert_eq!(slot.inflight(), 2);
        drop(g1);
        assert_eq!(slot.inflight(), 1);
        drop(g2);
        assert_eq!(slot.inflight(), 0);
    }

    #[tokio::test]
    async fn closed_slot_rejects_new_calls_with_unavailable() {
        let (_mock, slot) = mock_slot("a");
        slot.close();
        assert!(!slot.is_accepting());
        let err = slot.enter().expect_err("应当被拒绝");
        assert_eq!(err.code, ErrorCode::Unavailable);
        assert!(err.retryable);
    }

    #[tokio::test]
    async fn close_does_not_affect_calls_already_inside() {
        let (_mock, slot) = mock_slot("a");
        let guard = slot.enter().unwrap();
        slot.close();
        assert_eq!(slot.inflight(), 1);
        drop(guard);
        assert_eq!(slot.inflight(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn drain_of_an_idle_slot_is_clean_and_immediate() {
        let (_mock, slot) = mock_slot("a");
        let outcome = slot
            .drain(Duration::from_secs(10), Duration::from_secs(2))
            .await;
        assert_eq!(outcome, DrainOutcome::Clean);
        assert!(!slot.is_accepting());
        assert!(!slot.cancel_token().is_cancelled(), "自然排空不应触发取消");
    }

    #[tokio::test(start_paused = true)]
    async fn drain_waits_for_inflight_calls_to_finish() {
        let (_mock, slot) = mock_slot("a");
        let guard = slot.enter().unwrap();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(3)).await;
            drop(guard);
        });
        let outcome = slot
            .drain(Duration::from_secs(10), Duration::from_secs(2))
            .await;
        assert_eq!(outcome, DrainOutcome::Clean);
        assert_eq!(slot.inflight(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn drain_timeout_cancels_remaining_work() {
        let (_mock, slot) = mock_slot("a");
        let guard = slot.enter().unwrap();
        let token = slot.cancel_token().clone();
        tokio::spawn(async move {
            token.cancelled().await;
            drop(guard);
        });
        let outcome = slot
            .drain(Duration::from_secs(10), Duration::from_secs(2))
            .await;
        assert_eq!(outcome, DrainOutcome::Forced { cancelled: 1 });
        assert!(slot.cancel_token().is_cancelled());
    }

    #[tokio::test(start_paused = true)]
    async fn drain_reports_stuck_work_after_grace() {
        let (_mock, slot) = mock_slot("a");
        let _guard = slot.enter().unwrap();
        let outcome = slot
            .drain(Duration::from_secs(10), Duration::from_secs(2))
            .await;
        assert_eq!(outcome, DrainOutcome::Stuck { remaining: 1 });
    }

    #[tokio::test]
    async fn cancel_with_records_the_first_reason_only() {
        let (_mock, slot) = mock_slot("a");
        assert_eq!(slot.cancel_error().code, ErrorCode::Cancelled, "默认原因");
        slot.cancel_with(ZpfError::new(ErrorCode::PluginFault, "崩溃"));
        slot.cancel_with(ZpfError::new(ErrorCode::Cancelled, "后来的原因被忽略"));
        assert!(slot.cancel_token().is_cancelled());
        let err = slot.cancel_error();
        assert_eq!(err.code, ErrorCode::PluginFault);
        assert_eq!(err.message, "崩溃");
    }

    #[tokio::test(start_paused = true)]
    async fn forced_drain_records_a_cancelled_reason() {
        let (_mock, slot) = mock_slot("a");
        let _guard = slot.enter().unwrap();
        slot.drain(Duration::from_secs(1), Duration::from_secs(1))
            .await;
        let err = slot.cancel_error();
        assert_eq!(err.code, ErrorCode::Cancelled);
        assert!(err.message.contains("排空超时"));
    }

    #[tokio::test]
    async fn release_instance_drops_the_slots_reference() {
        let (mock, slot) = mock_slot("a");
        assert!(slot.instance().is_some());
        assert_eq!(Arc::strong_count(&mock), 2, "测试持有一份，槽位持有一份");
        slot.release_instance();
        assert!(slot.instance().is_none());
        assert_eq!(Arc::strong_count(&mock), 1);
        slot.release_instance(); // 可以重复调用
    }

    #[test]
    fn instance_ids_are_unique_and_increasing() {
        let a = InstanceId::next();
        let b = InstanceId::next();
        assert!(b > a);
        assert_eq!(a.to_string(), format!("#{}", a.0));
    }

    #[tokio::test]
    async fn limits_enforce_max_inflight_and_max_open_streams() {
        let mock = Arc::new(MockInstance::new("demo.limited"));
        let slot = InstanceSlot::with_limits(
            InstanceId::next(),
            plugin_id("demo.limited"),
            mock as Arc<dyn Instance>,
            PluginLimits {
                max_inflight: 3,
                max_open_streams: 1,
                max_payload_size: 4096,
                default_deadline: Some(Duration::from_secs(60)),
            },
        );
        let s1 = slot.enter_stream().expect("第 1 条流允许打开");
        assert_eq!((slot.inflight(), slot.open_streams()), (1, 1));

        let err_stream = slot
            .enter_stream()
            .expect_err("超出 max_open_streams 应被拒绝");
        assert_eq!(err_stream.code, ErrorCode::ResourceExhausted);
        assert!(err_stream.retryable);

        let u1 = slot.enter().expect("一元调用共享剩余 inflight 配额");
        let u2 = slot.enter().expect("达到 max_inflight = 3");
        assert_eq!((slot.inflight(), slot.open_streams()), (3, 1));

        let err_inflight = slot.enter().expect_err("超出 max_inflight 应被拒绝");
        assert_eq!(err_inflight.code, ErrorCode::ResourceExhausted);
        assert!(err_inflight.retryable);

        drop(s1);
        assert_eq!((slot.inflight(), slot.open_streams()), (2, 0));
        let s2 = slot.enter_stream().expect("释放后可再次打开流");
        drop((u1, u2, s2));
        assert_eq!((slot.inflight(), slot.open_streams()), (0, 0));
    }
}
