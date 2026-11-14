//! 实例池：`serial`（池大小固定为 1）与 `pooled`（默认池大小为 4）共用同一套槽位调度、
//! 线性内存上限（`ResourceLimiter`）与生命周期循环实现。

use std::collections::BTreeSet;
use std::fmt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex as StdMutex};
use std::time::Duration;

use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;
use tokio::sync::{Mutex, Notify};
use wasmtime::component::{Component, HasSelf, Linker};
use wasmtime::{Engine, Store};
use zpf_abi::status;

use crate::bindings::zpf::guest::types::Call;
use crate::bindings::ZpfPlugin;
use crate::state::{
    EpochTracker, HoldGate, HostSlot, InboundScope, OutboundCallIds, PoolRegistrations,
    SharedSlotDeps, State,
};
use crate::streams::StreamHub;
use crate::wasi_policy::WasiPolicy;
use crate::wire::{
    classify_reply, map_empty, read_plugin_ident, short_fingerprint, GuestFail, GuestOk, OpenError,
};

/// 线性内存默认上限：`256MiB`。
pub const DEFAULT_MAX_MEMORY: usize = 256 * 1024 * 1024;
/// `concurrency = "pooled"` 时的默认实例数。
pub const DEFAULT_POOL_SIZE: usize = 4;
/// `concurrency = "pooled"` 时允许的最大实例数上限，防止异常超大值导致容量分配溢出。
pub const MAX_POOL_SIZE: usize = 1024;

/// 并发模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Concurrency {
    #[default]
    Serial,
    Pooled,
}

/// 未武装调用级或插件级 epoch 期限时，给 `Store` 设置的宽裕步长。
const UNARMED_EPOCH_STEP: u64 = u64::MAX / 4;

/// 解析并校验通过后的 `[runtime.wasm]` 选项。
#[derive(Debug, Clone)]
pub(crate) struct WasmOptions {
    pub(crate) max_memory: usize,
    #[allow(dead_code)]
    pub(crate) concurrency: Concurrency,
    /// 生效的池大小：`serial` 固定为 1，`pooled` 缺省为 4 且 `>= 1`。
    pub(crate) pool_size: usize,
    /// 单次调用的 epoch 超时上限。
    pub(crate) epoch_deadline: Option<Duration>,
    /// 单次调用的指令上限（`0` 已归一为 `None`）。
    pub(crate) fuel: Option<u64>,
}

impl Default for WasmOptions {
    fn default() -> Self {
        Self {
            max_memory: DEFAULT_MAX_MEMORY,
            concurrency: Concurrency::Serial,
            pool_size: 1,
            epoch_deadline: None,
            fuel: None,
        }
    }
}

/// 来自 `ZLoadRequest` 的生命周期策略参数（其中 `restart` / `max_restarts` 预留给 Task C4）。
#[derive(Debug, Clone, Copy)]
pub(crate) struct LifecyclePolicy {
    pub(crate) upgrade: u8,
    #[allow(dead_code)]
    pub(crate) restart: u8,
    #[allow(dead_code)]
    pub(crate) max_restarts: u32,
}

impl Default for LifecyclePolicy {
    fn default() -> Self {
        Self {
            upgrade: 0,
            restart: 1,
            max_restarts: 3,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawWasmOptions {
    #[serde(default, deserialize_with = "deserialize_opt_max_memory")]
    max_memory: Option<usize>,
    concurrency: Option<String>,
    pool_size: Option<usize>,
    #[serde(default, with = "humantime_serde")]
    epoch_deadline: Option<Duration>,
    fuel: Option<u64>,
}

impl WasmOptions {
    /// 解析 `ZLoadRequest.options`（`[runtime.wasm]` 透传表 TOML 片段）并结合 `upgrade` 校验冲突。
    pub(crate) fn parse(options_toml: &[u8], upgrade: u8) -> Result<Self, OpenError> {
        let stateful = match upgrade {
            0 => false,
            1 => true,
            other => {
                return Err(OpenError::new(
                    status::INVALID_ARGUMENT,
                    format!("未知的 upgrade 策略编码 {other}"),
                ));
            }
        };

        let text = std::str::from_utf8(options_toml).map_err(|err| {
            OpenError::new(
                status::INVALID_ARGUMENT,
                format!("[runtime.wasm] 选项不是合法 UTF-8: {err}"),
            )
        })?;
        let raw: RawWasmOptions = if text.trim().is_empty() {
            RawWasmOptions::default()
        } else {
            toml::from_str(text).map_err(|err| {
                OpenError::new(
                    status::INVALID_ARGUMENT,
                    format!("解析 [runtime.wasm] 选项失败: {err}"),
                )
            })?
        };

        let concurrency = match raw.concurrency.as_deref() {
            None | Some("serial") => Concurrency::Serial,
            Some("pooled") => Concurrency::Pooled,
            Some(other) => {
                return Err(OpenError::new(
                    status::INVALID_ARGUMENT,
                    format!("未知的 concurrency 模式 `{other}`，期望 `serial` 或 `pooled`"),
                ));
            }
        };

        if stateful && concurrency == Concurrency::Pooled {
            return Err(OpenError::new(
                status::INVALID_ARGUMENT,
                "upgrade = \"stateful\" 与 concurrency = \"pooled\" 冲突：实例池要求插件无状态",
            ));
        }

        let pool_size = match concurrency {
            Concurrency::Serial => 1,
            Concurrency::Pooled => {
                let size = raw.pool_size.unwrap_or(DEFAULT_POOL_SIZE);
                if size == 0 || size > MAX_POOL_SIZE {
                    return Err(OpenError::new(
                        status::INVALID_ARGUMENT,
                        format!(
                            "concurrency = \"pooled\" 时 pool_size 必须在 1..={MAX_POOL_SIZE} 之间，实际是 {size}"
                        ),
                    ));
                }
                size
            }
        };

        Ok(Self {
            max_memory: raw.max_memory.unwrap_or(DEFAULT_MAX_MEMORY),
            concurrency,
            pool_size,
            epoch_deadline: raw.epoch_deadline,
            fuel: raw.fuel.filter(|&f| f > 0),
        })
    }

    /// 计算单次调用生效的 epoch 期限：同时存在调用级 deadline 与 `epoch_deadline` 时取较早者；
    /// 两者都为 `None` 时返回 `None`（不武装 epoch）。
    pub(crate) fn effective_epoch_deadline(
        &self,
        call_deadline: Option<Duration>,
    ) -> Option<Duration> {
        match (call_deadline, self.epoch_deadline) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    /// 判断给定调用级 deadline 下本次调用是否会武装 epoch。
    pub(crate) fn epoch_armed(&self, call_deadline: Option<Duration>) -> bool {
        self.effective_epoch_deadline(call_deadline).is_some()
    }
}

/// 解析正整数或带单位（`B`、`KB`/`KiB`、`MB`/`MiB`、`GB`/`GiB`）的内存体积，0 或非法输入报错。
pub(crate) fn parse_byte_size(raw: &str) -> Result<usize, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("内存大小不能为空".into());
    }
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (number, unit) = s.split_at(split);
    if number.is_empty() {
        return Err(format!("无效的内存大小 `{raw}`"));
    }
    let n: u64 = number
        .parse()
        .map_err(|_| format!("无效的内存大小 `{raw}`"))?;
    if n == 0 {
        return Err("max_memory 必须大于 0".into());
    }
    let multiplier: u64 = match unit.trim() {
        "" | "B" => 1,
        "KB" => 1_000,
        "KiB" => 1 << 10,
        "MB" => 1_000_000,
        "MiB" => 1 << 20,
        "GB" => 1_000_000_000,
        "GiB" => 1 << 30,
        other => return Err(format!("未知的内存大小单位 `{other}`")),
    };
    let bytes = n
        .checked_mul(multiplier)
        .ok_or_else(|| format!("内存大小 `{raw}` 溢出"))?;
    usize::try_from(bytes).map_err(|_| format!("内存大小 `{raw}` 超出本平台地址范围"))
}

fn deserialize_opt_max_memory<'de, D: Deserializer<'de>>(d: D) -> Result<Option<usize>, D::Error> {
    const EXPECTED: &str = "期望正整数或形如 `256MiB` 的内存大小字符串";

    struct MaxMemoryVisitor;

    impl<'de> Visitor<'de> for MaxMemoryVisitor {
        type Value = Option<usize>;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("正整数或形如 `256MiB` 的内存大小字符串")
        }

        fn visit_u64<E: de::Error>(self, v: u64) -> Result<Option<usize>, E> {
            if v == 0 {
                return Err(E::custom("max_memory 必须大于 0"));
            }
            usize::try_from(v)
                .map(Some)
                .map_err(|_| E::custom(format!("内存大小 {v} 超出本平台地址范围")))
        }

        fn visit_i64<E: de::Error>(self, v: i64) -> Result<Option<usize>, E> {
            if v <= 0 {
                return Err(E::custom(format!("max_memory 必须为正整数，实际是 {v}")));
            }
            usize::try_from(v)
                .map(Some)
                .map_err(|_| E::custom(format!("内存大小 {v} 超出本平台地址范围")))
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<Option<usize>, E> {
            parse_byte_size(v).map(Some).map_err(E::custom)
        }

        fn visit_bool<E: de::Error>(self, _: bool) -> Result<Option<usize>, E> {
            Err(E::custom(format!("{EXPECTED}，实际是布尔值")))
        }

        fn visit_f64<E: de::Error>(self, _: f64) -> Result<Option<usize>, E> {
            Err(E::custom(format!("{EXPECTED}，实际是浮点数")))
        }

        fn visit_seq<A: SeqAccess<'de>>(self, _: A) -> Result<Option<usize>, A::Error> {
            Err(de::Error::custom(format!("{EXPECTED}，实际是数组")))
        }

        fn visit_map<A: MapAccess<'de>>(self, _: A) -> Result<Option<usize>, A::Error> {
            Err(de::Error::custom(format!("{EXPECTED}，实际是表")))
        }
    }

    d.deserialize_any(MaxMemoryVisitor)
}

pub(crate) struct SlotInner {
    pub(crate) store: Store<State>,
    pub(crate) guest: ZpfPlugin,
}

pub(crate) struct PoolSlot {
    pub(crate) index: usize,
    pub(crate) inner: Mutex<Option<SlotInner>>,
}

struct SchedulerState {
    /// 当前空闲实例槽位编号集合。`pop_first()` 天然选出编号最小的空闲实例。
    idle: BTreeSet<usize>,
    /// 已因重建生命周期失败而永久退役的损坏槽位集合，绝不再放回 `idle`。
    retired: BTreeSet<usize>,
    /// 池是否已因换实例 `init` / `start` 失败进入不可恢复故障。
    failed: bool,
    /// 当前正在排队等待空闲槽位的调用数。
    waiting: usize,
}

/// 实例槽位调度器：保证任意 `Store` 锁持有前都先取得唯一对应的 [`SlotLease`]。
pub(crate) struct PoolScheduler {
    sched: StdMutex<SchedulerState>,
    /// 测试观测排队人数达到目标值用的条件变量。
    waiter_cv: Condvar,
    /// 面向任意空闲槽位调用方（`acquire_slot`）的单次唤醒通道。
    idle_notify: Notify,
    /// 面向指定槽位等待方（生命周期循环及后续单槽位重建 `acquire_specific_slot`）的广播通道，
    /// 与 `idle_notify` 分离以避免抢走普通排队调用的 `notify_one()` 许可。
    specific_notify: Notify,
    shutdown: Arc<AtomicBool>,
}

/// 占用一个实例槽位的租约。必须在放下槽位 `Store` 锁之后再析构，保证归还到 `idle` 的槽位立即可锁。
pub(crate) struct SlotLease<'a> {
    scheduler: &'a PoolScheduler,
    index: usize,
    retire_and_fail: bool,
}

impl SlotLease<'_> {
    pub(crate) fn index(&self) -> usize {
        self.index
    }

    /// 标记本槽位重建失败：析构时不归还 `idle`，将其记入 `retired` 并使池进入失败态唤醒等待者。
    pub(crate) fn retire_and_fail_pool(&mut self) {
        self.retire_and_fail = true;
    }
}

impl Drop for SlotLease<'_> {
    fn drop(&mut self) {
        let mut sched = self
            .scheduler
            .sched
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if self.retire_and_fail {
            sched.retired.insert(self.index);
            sched.failed = true;
            drop(sched);
            self.scheduler.specific_notify.notify_waiters();
            self.scheduler.idle_notify.notify_waiters();
            return;
        }
        sched.idle.insert(self.index);
        drop(sched);
        self.scheduler.specific_notify.notify_waiters();
        self.scheduler.idle_notify.notify_one();
    }
}

/// 排队等待者的唤醒接力守卫：一旦进入过等待监听但最终未拿走槽位租约（因取消、`deadline` 到期或 future 被丢弃而提前退出），
/// 若此时池中存在空闲槽位，则接力调用 `notify_one()` 唤醒后面的排队者，防止单次通知被吞导致后续请求永久挂死。
struct AcquireRelay<'a> {
    scheduler: &'a PoolScheduler,
    armed: bool,
}

impl AcquireRelay<'_> {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for AcquireRelay<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let has_idle = !self
            .scheduler
            .sched
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .idle
            .is_empty();
        if has_idle {
            self.scheduler.idle_notify.notify_one();
        }
    }
}

struct WaitCounterGuard<'a>(&'a PoolScheduler);

impl Drop for WaitCounterGuard<'_> {
    fn drop(&mut self) {
        let mut sched = self.0.sched.lock().unwrap_or_else(|err| err.into_inner());
        sched.waiting = sched.waiting.saturating_sub(1);
    }
}

pub(crate) enum SlotAcquire<'a> {
    Ready { lease: SlotLease<'a>, waited: bool },
    SelfReentry,
    Cancelled,
    DeadlineExceeded,
    PoolFailed,
}

impl PoolScheduler {
    pub(crate) fn new(pool_size: usize, shutdown: Arc<AtomicBool>) -> Self {
        Self {
            sched: StdMutex::new(SchedulerState {
                idle: (0..pool_size).collect(),
                retired: BTreeSet::new(),
                failed: false,
                waiting: 0,
            }),
            waiter_cv: Condvar::new(),
            idle_notify: Notify::new(),
            specific_notify: Notify::new(),
            shutdown,
        }
    }

    pub(crate) fn wait_queued_waiters(&self, target: usize, timeout: Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        let mut guard = self.sched.lock().unwrap_or_else(|err| err.into_inner());
        loop {
            if guard.waiting >= target {
                return true;
            }
            let now = std::time::Instant::now();
            if now >= deadline {
                return false;
            }
            let (next, _) = self
                .waiter_cv
                .wait_timeout(guard, deadline - now)
                .unwrap_or_else(|err| err.into_inner());
            guard = next;
        }
    }

    #[cfg(test)]
    fn queued_waiters(&self) -> usize {
        self.sched
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .waiting
    }

    #[cfg(test)]
    fn is_idle(&self, index: usize) -> bool {
        self.sched
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .idle
            .contains(&index)
    }

    pub(crate) async fn acquire_slot(
        &self,
        stop: &Arc<AtomicBool>,
        deadline: Option<tokio::time::Instant>,
        mut is_self_reentry: impl FnMut() -> bool,
    ) -> SlotAcquire<'_> {
        let mut waited = false;
        let mut relay = AcquireRelay {
            scheduler: self,
            armed: false,
        };
        loop {
            if stop.load(Ordering::SeqCst) || self.shutdown.load(Ordering::SeqCst) {
                return SlotAcquire::Cancelled;
            }
            let notified = self.idle_notify.notified();
            tokio::pin!(notified);
            // 先登记唤醒监听，再进调度锁检查 `idle`，消除解锁到 `.await` 之间的丢唤醒窗口。
            notified.as_mut().enable();
            relay.armed = true;

            let _waiting_guard = {
                let mut sched = self.sched.lock().unwrap_or_else(|err| err.into_inner());
                if stop.load(Ordering::SeqCst) || self.shutdown.load(Ordering::SeqCst) {
                    drop(sched);
                    return SlotAcquire::Cancelled;
                }
                if sched.failed {
                    drop(sched);
                    relay.disarm();
                    return SlotAcquire::PoolFailed;
                }
                if waited {
                    if let Some(dl) = deadline {
                        if tokio::time::Instant::now() >= dl {
                            drop(sched);
                            return SlotAcquire::DeadlineExceeded;
                        }
                    }
                }
                if let Some(index) = sched.idle.pop_first() {
                    drop(sched);
                    relay.disarm();
                    return SlotAcquire::Ready {
                        lease: SlotLease {
                            scheduler: self,
                            index,
                            retire_and_fail: false,
                        },
                        waited,
                    };
                }
                // 全部实例都在忙：若属于本插件自调用重入，立即拒绝而不排入死锁队列。
                if is_self_reentry() {
                    drop(sched);
                    return SlotAcquire::SelfReentry;
                }
                sched.waiting += 1;
                drop(sched);
                self.waiter_cv.notify_all();
                WaitCounterGuard(self)
            };

            if let Some(dl) = deadline {
                if tokio::time::Instant::now() >= dl {
                    return SlotAcquire::DeadlineExceeded;
                }
            }

            tokio::select! {
                biased;
                () = crate::host_impl::until_stopped(Arc::clone(&self.shutdown), Arc::clone(stop)) => {
                    return SlotAcquire::Cancelled;
                }
                () = wait_deadline(deadline) => {
                    return SlotAcquire::DeadlineExceeded;
                }
                () = &mut notified => {
                    waited = true;
                }
            }
        }
    }

    /// 异步等待并获取指定编号槽位的唯一租约，确保锁 `Store` 前该槽位必已从 `idle` 摘除；
    /// 若该槽位已因重建失败永久退役则返回 `Ok(None)`。
    pub(crate) async fn acquire_specific_slot(
        &self,
        index: usize,
    ) -> Result<Option<SlotLease<'_>>, GuestFail> {
        let never_stop = Arc::new(AtomicBool::new(false));
        loop {
            if self.shutdown.load(Ordering::SeqCst) {
                return Err(GuestFail {
                    code: status::CANCELLED,
                    retryable: false,
                    message: "实例已关闭".into(),
                });
            }
            let notified = self.specific_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            {
                let mut sched = self.sched.lock().unwrap_or_else(|err| err.into_inner());
                if self.shutdown.load(Ordering::SeqCst) {
                    drop(sched);
                    return Err(GuestFail {
                        code: status::CANCELLED,
                        retryable: false,
                        message: "实例已关闭".into(),
                    });
                }
                if sched.retired.contains(&index) {
                    drop(sched);
                    return Ok(None);
                }
                if sched.idle.remove(&index) {
                    drop(sched);
                    return Ok(Some(SlotLease {
                        scheduler: self,
                        index,
                        retire_and_fail: false,
                    }));
                }
            }

            tokio::select! {
                biased;
                () = crate::host_impl::until_stopped(Arc::clone(&self.shutdown), Arc::clone(&never_stop)) => {
                    return Err(GuestFail {
                        code: status::CANCELLED,
                        retryable: false,
                        message: "实例已关闭".into(),
                    });
                }
                () = &mut notified => {}
            }
        }
    }
}

/// Wasm 组件实例池（`serial` 为大小 1 的特例）。
///
/// 编译好的 `Component`、`Linker`、`WasiPolicy`、`WasmOptions`、`LifecyclePolicy` 与 `init_config`
/// 一并保存在池上，供单槽位重建直接复用。
pub(crate) struct Pool {
    engine: Engine,
    component: Component,
    linker: Arc<Linker<State>>,
    policy: WasiPolicy,
    options: WasmOptions,
    #[allow(dead_code)]
    lifecycle: LifecyclePolicy,
    shared_deps: SharedSlotDeps,
    /// 保存 `vt_init` 传入的 `config` 字节副本，供池成员重建时重放 `init(&config)`。
    init_config: StdMutex<Option<Vec<u8>>>,
    /// 标记本池是否已完成 `call_start`，供池成员重建时决定是否重放 `start()`。
    started: AtomicBool,
    slots: Vec<Arc<PoolSlot>>,
    scheduler: PoolScheduler,
    outbound_inflight: Arc<AtomicUsize>,
    host: HostSlot,
    shutdown: Arc<AtomicBool>,
    streams: Arc<StreamHub>,
}

impl Pool {
    pub(crate) async fn open(
        engine: &Engine,
        path: &Path,
        permissions: &[u8],
        options: &[u8],
        lifecycle: LifecyclePolicy,
        hold: Option<Arc<HoldGate>>,
        host: HostSlot,
    ) -> Result<Self, OpenError> {
        let wasm_options = WasmOptions::parse(options, lifecycle.upgrade)?;
        let component = Component::from_file(engine, path).map_err(|err| {
            OpenError::new(
                status::INVALID_ARGUMENT,
                format!("读取组件 {} 失败: {err}", path.display()),
            )
        })?;
        let policy = WasiPolicy::from_permissions(permissions, path)?;
        let mut linker = Linker::new(engine);
        policy
            .add_to_linker(&mut linker)
            .map_err(|err| OpenError::new(status::INTERNAL, format!("链接 WASI 失败: {err}")))?;
        crate::bindings::zpf::guest::host::add_to_linker::<_, HasSelf<State>>(
            &mut linker,
            |state| state,
        )
        .map_err(|err| OpenError::new(status::INTERNAL, format!("链接宿主失败: {err}")))?;
        let linker = Arc::new(linker);

        let outbound_inflight = Arc::new(AtomicUsize::new(0));
        let outbound_ids = Arc::new(OutboundCallIds::default());
        let shutdown = Arc::new(AtomicBool::new(false));
        let streams = Arc::new(StreamHub::new(host.get()));
        let registrations = Arc::new(PoolRegistrations::default());
        let shared_deps = SharedSlotDeps {
            allowed_net: policy.allowed_net(),
            max_memory: wasm_options.max_memory,
            shutdown: Arc::clone(&shutdown),
            outbound_inflight: Arc::clone(&outbound_inflight),
            outbound_ids,
            registrations,
            block: hold,
            host,
            streams: Arc::clone(&streams),
        };

        let mut slots = Vec::with_capacity(wasm_options.pool_size);
        for index in 0..wasm_options.pool_size {
            let inner =
                instantiate_slot_inner(index, engine, &component, &linker, &policy, &shared_deps)
                    .await?;
            slots.push(Arc::new(PoolSlot {
                index,
                inner: Mutex::new(Some(inner)),
            }));
        }

        let scheduler = PoolScheduler::new(wasm_options.pool_size, Arc::clone(&shutdown));
        Ok(Self {
            engine: engine.clone(),
            component,
            linker,
            policy,
            options: wasm_options,
            lifecycle,
            shared_deps,
            init_config: StdMutex::new(None),
            started: AtomicBool::new(false),
            slots,
            scheduler,
            outbound_inflight,
            host,
            shutdown,
            streams,
        })
    }

    pub(crate) fn host(&self) -> HostSlot {
        self.host
    }

    pub(crate) fn shutdown_flag(&self) -> &Arc<AtomicBool> {
        &self.shutdown
    }

    pub(crate) fn streams(&self) -> &Arc<StreamHub> {
        &self.streams
    }

    pub(crate) fn wait_queued_waiters(&self, target: usize, timeout: Duration) -> bool {
        self.scheduler.wait_queued_waiters(target, timeout)
    }

    pub(crate) fn epoch_armed(&self, call_deadline: Option<Duration>) -> bool {
        self.options.epoch_armed(call_deadline)
    }

    pub(crate) async fn http_request_options_count(&self) -> usize {
        let mut total = 0;
        for slot in &self.slots {
            let lease = match self.scheduler.acquire_specific_slot(slot.index).await {
                Ok(Some(lease)) => lease,
                Ok(None) => continue,
                Err(_) => break,
            };
            let mut inner = slot.inner.lock().await;
            if let Some(slot_inner) = inner.as_mut() {
                total += slot_inner.store.data_mut().http_request_options_count();
            }
            drop(inner);
            drop(lease);
        }
        total
    }

    /// 保存 `config` 副本，并按槽位顺序依次获取唯一槽位租约后执行每个成员的 guest `init(&config)`。
    pub(crate) async fn call_init(&self, config: Vec<u8>) -> Result<(), GuestFail> {
        *self
            .init_config
            .lock()
            .unwrap_or_else(|err| err.into_inner()) = Some(config.clone());
        for slot in &self.slots {
            let Some(lease) = self.scheduler.acquire_specific_slot(slot.index).await? else {
                continue;
            };
            let mut inner = slot.inner.lock().await;
            let Some(SlotInner { store, guest }) = inner.as_mut() else {
                continue;
            };
            prepare_lifecycle_entry(store);
            let result = map_empty(
                guest
                    .zpf_guest_plugin()
                    .call_init(&mut *store, &config)
                    .await,
            );
            reset_after_entry(store);
            drop(inner);
            drop(lease);
            result?;
        }
        Ok(())
    }

    /// 按槽位顺序依次获取唯一槽位租约后执行每个成员的 guest `start()`。
    pub(crate) async fn call_start(&self) -> Result<(), GuestFail> {
        for slot in &self.slots {
            let Some(lease) = self.scheduler.acquire_specific_slot(slot.index).await? else {
                continue;
            };
            let mut inner = slot.inner.lock().await;
            let Some(SlotInner { store, guest }) = inner.as_mut() else {
                continue;
            };
            prepare_lifecycle_entry(store);
            let result = map_empty(guest.zpf_guest_plugin().call_start(&mut *store).await);
            reset_after_entry(store);
            drop(inner);
            drop(lease);
            result?;
        }
        self.started.store(true, Ordering::SeqCst);
        Ok(())
    }

    /// 按槽位顺序依次获取唯一槽位租约后执行每个成员的 guest `stop()`。
    pub(crate) async fn call_stop(&self) -> Result<(), GuestFail> {
        self.started.store(false, Ordering::SeqCst);
        for slot in &self.slots {
            let Some(lease) = self.scheduler.acquire_specific_slot(slot.index).await? else {
                continue;
            };
            let mut inner = slot.inner.lock().await;
            let Some(SlotInner { store, guest }) = inner.as_mut() else {
                continue;
            };
            prepare_lifecycle_entry(store);
            let result = map_empty(guest.zpf_guest_plugin().call_stop(&mut *store).await);
            reset_after_entry(store);
            drop(inner);
            drop(lease);
            result?;
        }
        Ok(())
    }

    /// 在同一把调度互斥锁下原子完成“选取最小编号空闲实例”与“满池时的自调用重入判定”。
    pub(crate) async fn acquire_slot(
        &self,
        origin: &[String],
        stop: &Arc<AtomicBool>,
        deadline: Option<tokio::time::Instant>,
    ) -> SlotAcquire<'_> {
        self.scheduler
            .acquire_slot(stop, deadline, || {
                self.is_self_reentry_when_all_busy(origin)
            })
            .await
    }

    pub(crate) async fn run_invoke_on_lease(
        &self,
        lease: SlotLease<'_>,
        call: Call,
        stop: Arc<AtomicBool>,
        scope: InboundScope,
    ) -> Result<GuestOk, GuestFail> {
        let slot = &self.slots[lease.index()];
        let mut inner = slot.inner.lock().await;
        let Some(SlotInner { store, guest }) = inner.as_mut() else {
            drop(inner);
            drop(lease);
            return Err(broken_slot_fault());
        };
        let timer_guard =
            prepare_call_entry(&self.engine, &self.options, store, Arc::clone(&stop), scope);
        let raw = guest
            .zpf_guest_plugin()
            .call_handle_invoke(&mut *store, &call)
            .await;
        let host = self.host;
        self.finish_call_and_maybe_rebuild(
            lease,
            inner,
            timer_guard,
            &stop,
            raw,
            |reply| crate::host_impl::release_handles_via_slot(host, &reply.handles),
            classify_reply,
        )
        .await
    }

    pub(crate) async fn run_stream_on_lease(
        &self,
        lease: SlotLease<'_>,
        call: Call,
        sid: u64,
        stop: Arc<AtomicBool>,
        scope: InboundScope,
    ) -> Result<(), GuestFail> {
        let slot = &self.slots[lease.index()];
        let mut inner = slot.inner.lock().await;
        let Some(SlotInner { store, guest }) = inner.as_mut() else {
            drop(inner);
            drop(lease);
            return Err(broken_slot_fault());
        };
        let timer_guard =
            prepare_call_entry(&self.engine, &self.options, store, Arc::clone(&stop), scope);
        let raw = guest
            .zpf_guest_plugin()
            .call_handle_stream(&mut *store, &call, sid)
            .await;
        self.finish_call_and_maybe_rebuild(lease, inner, timer_guard, &stop, raw, |()| {}, Ok)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn finish_call_and_maybe_rebuild<T, Out>(
        &self,
        mut lease: SlotLease<'_>,
        mut inner: tokio::sync::MutexGuard<'_, Option<SlotInner>>,
        timer_guard: EpochTimerGuard,
        stop: &AtomicBool,
        raw: wasmtime::Result<Result<T, crate::bindings::zpf::guest::types::Error>>,
        release_abandoned_ok: impl FnOnce(&T),
        map_ok: impl FnOnce(T) -> Result<Out, GuestFail>,
    ) -> Result<Out, GuestFail> {
        // 在任何异步重建之前快照执行期状态，杜绝重建期间才迟到的 `vt_cancel` 篡改真实错误码。
        let cancelled_during_exec =
            stop.load(Ordering::SeqCst) || self.shutdown.load(Ordering::SeqCst);
        let deadline_expired = timer_guard.is_deadline_expired()
            || timer_guard
                .effective_deadline()
                .is_some_and(|dl| tokio::time::Instant::now() >= dl);
        let epoch_trap_armed = timer_guard.should_trap_now() || deadline_expired;
        drop(timer_guard);
        if let Some(slot_inner) = inner.as_mut() {
            reset_after_entry(&mut slot_inner.store);
        }

        match raw {
            Ok(guest_res) => {
                // 先放下槽位 `Store` 锁，再释放 `lease` 把健康槽位编号归还进 `idle`。
                drop(inner);
                drop(lease);
                if cancelled_during_exec {
                    if let Ok(val) = &guest_res {
                        release_abandoned_ok(val);
                    }
                    return Err(GuestFail {
                        code: status::CANCELLED,
                        retryable: false,
                        message: "调用被取消".into(),
                    });
                }
                if deadline_expired {
                    if let Ok(val) = &guest_res {
                        release_abandoned_ok(val);
                    }
                    return Err(GuestFail {
                        code: status::DEADLINE_EXCEEDED,
                        retryable: false,
                        message: "调用超过 epoch 期限".into(),
                    });
                }
                match guest_res {
                    Ok(val) => map_ok(val),
                    Err(err) => Err(GuestFail {
                        code: err.code,
                        retryable: err.retryable,
                        message: err.message,
                    }),
                }
            }
            Err(wasm_err) => match classify_limit_trap(&wasm_err, epoch_trap_armed) {
                Some(limit_break) => {
                    match self.rebuild_slot_in_place(lease.index(), &mut inner).await {
                        Ok(()) => {
                            drop(inner);
                            drop(lease);
                            if cancelled_during_exec {
                                Err(GuestFail {
                                    code: status::CANCELLED,
                                    retryable: false,
                                    message: "调用被取消".into(),
                                })
                            } else {
                                Err(match limit_break {
                                    LimitBreak::EpochDeadline => GuestFail {
                                        code: status::DEADLINE_EXCEEDED,
                                        retryable: false,
                                        message: "调用超过 epoch 期限".into(),
                                    },
                                    LimitBreak::OutOfFuel => GuestFail {
                                        code: status::RESOURCE_EXHAUSTED,
                                        retryable: false,
                                        message: "调用耗尽 fuel 指令配额".into(),
                                    },
                                })
                            }
                        }
                        Err(rebuild_fault) => {
                            // 优先级 1：换实例生命周期失败属于致命插件故障，绝不被取消吞掉。
                            lease.retire_and_fail_pool();
                            drop(inner);
                            drop(lease);
                            Err(rebuild_fault)
                        }
                    }
                }
                None => {
                    drop(inner);
                    drop(lease);
                    Err(GuestFail {
                        code: status::PLUGIN_FAULT,
                        retryable: true,
                        message: format!("组件陷阱: {wasm_err}"),
                    })
                }
            },
        }
    }

    /// 在持有本槽位 `SlotLease` 与 `inner` 锁的前提下原地替换已报废的 `Store`（不阻塞其它槽位）。
    async fn rebuild_slot_in_place(
        &self,
        slot_index: usize,
        inner: &mut Option<SlotInner>,
    ) -> Result<(), GuestFail> {
        // 先丢弃报废的旧 Store，确保后续任何步骤失败时都不会残留损坏实例。
        let _ = inner.take();

        let mut fresh = instantiate_slot_inner(
            slot_index,
            &self.engine,
            &self.component,
            &self.linker,
            &self.policy,
            &self.shared_deps,
        )
        .await
        .map_err(|err| GuestFail {
            code: status::PLUGIN_FAULT,
            retryable: true,
            message: format!("重建组件实例失败: {}", err.message),
        })?;

        let saved_config = self
            .init_config
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone();
        if let Some(config) = saved_config {
            prepare_lifecycle_entry(&mut fresh.store);
            let init_res = fresh
                .guest
                .zpf_guest_plugin()
                .call_init(&mut fresh.store, &config)
                .await;
            reset_after_entry(&mut fresh.store);
            if let Err(reason) = lifecycle_step_failure("init", init_res) {
                return Err(GuestFail {
                    code: status::PLUGIN_FAULT,
                    retryable: true,
                    message: reason,
                });
            }
        }

        if self.started.load(Ordering::SeqCst) {
            prepare_lifecycle_entry(&mut fresh.store);
            let start_res = fresh
                .guest
                .zpf_guest_plugin()
                .call_start(&mut fresh.store)
                .await;
            reset_after_entry(&mut fresh.store);
            if let Err(reason) = lifecycle_step_failure("start", start_res) {
                return Err(GuestFail {
                    code: status::PLUGIN_FAULT,
                    retryable: true,
                    message: reason,
                });
            }
        }

        *inner = Some(fresh);
        Ok(())
    }

    /// 仅在调度锁内确认 `idle` 为空（全部实例在忙）时调用。
    ///
    /// - 真实内核路径（`ZHostApi.plugin_id` 非空）：入站 `origin` 含有本插件身份时视为自调用重入；
    /// - 假内核单测路径（`ZHostApi` 为空或 `plugin_id` 为空）：池上有在途出站调用时视为重入。
    fn is_self_reentry_when_all_busy(&self, origin: &[String]) -> bool {
        match read_plugin_ident(self.host) {
            Some((self_name, self_version, self_short_fp)) => {
                origin.chunks_exact(3).any(|triple| {
                    triple[0] == self_name
                        && triple[1] == self_version
                        && short_fingerprint(&triple[2]) == self_short_fp
                })
            }
            None => self.outbound_inflight.load(Ordering::SeqCst) > 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LimitBreak {
    EpochDeadline,
    OutOfFuel,
}

fn classify_limit_trap(err: &wasmtime::Error, epoch_expired: bool) -> Option<LimitBreak> {
    match err.downcast_ref::<wasmtime::Trap>() {
        Some(wasmtime::Trap::Interrupt) if epoch_expired => Some(LimitBreak::EpochDeadline),
        Some(wasmtime::Trap::OutOfFuel) => Some(LimitBreak::OutOfFuel),
        _ => None,
    }
}

fn lifecycle_step_failure(
    step: &str,
    res: wasmtime::Result<Result<(), crate::bindings::zpf::guest::types::Error>>,
) -> Result<(), String> {
    match res {
        Ok(Ok(())) => Ok(()),
        Ok(Err(err)) => Err(format!(
            "换实例时 {step} 返回错误(code={}): {}",
            err.code, err.message
        )),
        Err(trap) => Err(format!("换实例时 {step} 发生组件陷阱: {trap}")),
    }
}

fn broken_slot_fault() -> GuestFail {
    GuestFail {
        code: status::PLUGIN_FAULT,
        retryable: true,
        message: "组件实例重建失败，槽位已不可用".into(),
    }
}

/// 单次 guest 调用的 epoch 定时器守卫。离开作用域时立即取消并清理全部关联定时任务。
struct EpochTimerGuard {
    tracker: Arc<EpochTracker>,
    effective_deadline: Option<tokio::time::Instant>,
}

impl EpochTimerGuard {
    fn is_deadline_expired(&self) -> bool {
        self.tracker.is_deadline_expired()
    }

    fn effective_deadline(&self) -> Option<tokio::time::Instant> {
        self.effective_deadline
    }

    fn should_trap_now(&self) -> bool {
        self.tracker.should_trap_now()
    }
}

impl Drop for EpochTimerGuard {
    fn drop(&mut self) {
        self.tracker.cancel_all();
    }
}

fn configure_new_store(store: &mut Store<State>) {
    store.limiter(|state| state.limiter_mut());
    store
        .set_fuel(u64::MAX)
        .expect("全局 Engine 已开启 consume_fuel");
    store.set_epoch_deadline(UNARMED_EPOCH_STEP);
    store.epoch_deadline_callback(|ctx| {
        if ctx.data().should_trap_epoch() {
            Err(wasmtime::Trap::Interrupt.into())
        } else if ctx.data().is_epoch_armed() {
            Ok(wasmtime::UpdateDeadline::Continue(1))
        } else {
            Ok(wasmtime::UpdateDeadline::Continue(UNARMED_EPOCH_STEP))
        }
    });
}

fn prepare_lifecycle_entry(store: &mut Store<State>) {
    store
        .set_fuel(u64::MAX)
        .expect("全局 Engine 已开启 consume_fuel");
    store.set_epoch_deadline(UNARMED_EPOCH_STEP);
    store.data_mut().disarm_epoch();
    bind_entry(store, fresh_stop(), InboundScope::default());
}

fn prepare_call_entry(
    engine: &Engine,
    options: &WasmOptions,
    store: &mut Store<State>,
    stop: Arc<AtomicBool>,
    mut scope: InboundScope,
) -> EpochTimerGuard {
    let now = tokio::time::Instant::now();
    let effective_deadline_instant =
        match (scope.deadline, options.epoch_deadline.map(|dur| now + dur)) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
    // 将统一生效截止时刻写回 `InboundScope`，使出站传播与异步宿主等待共用同一期限。
    scope.deadline = effective_deadline_instant;
    let effective_deadline = effective_deadline_instant.map(|dl| dl.saturating_duration_since(now));

    let call_fuel = options.fuel.unwrap_or(u64::MAX);
    store
        .set_fuel(call_fuel)
        .expect("全局 Engine 已开启 consume_fuel");
    bind_entry(store, stop, scope);

    let tracker = match effective_deadline {
        Some(dur) => {
            let tracker = EpochTracker::armed(engine.clone(), effective_deadline_instant);
            store.data_mut().set_epoch_tracker(Arc::clone(&tracker));
            store.set_epoch_deadline(1);
            tracker.schedule(dur);
            tracker
        }
        None => {
            let tracker = EpochTracker::unarmed();
            store.data_mut().set_epoch_tracker(Arc::clone(&tracker));
            store.set_epoch_deadline(UNARMED_EPOCH_STEP);
            tracker
        }
    };
    EpochTimerGuard {
        tracker,
        effective_deadline: effective_deadline_instant,
    }
}

fn reset_after_entry(store: &mut Store<State>) {
    store.set_epoch_deadline(UNARMED_EPOCH_STEP);
    store.data_mut().unbind_entry();
}

async fn instantiate_slot_inner(
    slot_index: usize,
    engine: &Engine,
    component: &Component,
    linker: &Linker<State>,
    policy: &WasiPolicy,
    shared_deps: &SharedSlotDeps,
) -> Result<SlotInner, OpenError> {
    shared_deps.registrations.reset_slot(slot_index);
    let wasi = policy.build_wasi_ctx()?;
    let state = State::new(slot_index, wasi, shared_deps.clone());
    let mut store = Store::new(engine, state);
    configure_new_store(&mut store);
    let guest = ZpfPlugin::instantiate_async(&mut store, component, linker)
        .await
        .map_err(|err| OpenError::new(status::INTERNAL, format!("实例化组件失败: {err}")))?;
    Ok(SlotInner { store, guest })
}

async fn wait_deadline(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(dl) => tokio::time::sleep_until(dl).await,
        None => std::future::pending().await,
    }
}

fn fresh_stop() -> Arc<AtomicBool> {
    Arc::new(AtomicBool::new(false))
}

fn bind_entry(store: &mut Store<State>, stop: Arc<AtomicBool>, scope: InboundScope) {
    store.data_mut().bind_entry(stop, scope);
}

#[cfg(test)]
mod tests {
    use std::future::{poll_fn, Future};
    use std::pin::Pin;
    use std::task::Poll;

    use super::*;

    async fn poll_once<F: Future + Unpin>(fut: &mut F) -> Poll<F::Output> {
        poll_fn(|cx| Poll::Ready(Pin::new(&mut *fut).poll(cx))).await
    }

    #[test]
    fn defaults_when_options_empty() {
        let opts = WasmOptions::parse(b"", 0).unwrap();
        assert_eq!(opts.max_memory, DEFAULT_MAX_MEMORY);
        assert_eq!(opts.concurrency, Concurrency::Serial);
        assert_eq!(opts.pool_size, 1);
        assert_eq!(opts.epoch_deadline, None);
        assert_eq!(opts.fuel, None);
    }

    #[test]
    fn pooled_defaults_to_four_and_serial_ignores_pool_size() {
        let pooled = WasmOptions::parse(b"concurrency = \"pooled\"\n", 0).unwrap();
        assert_eq!(pooled.concurrency, Concurrency::Pooled);
        assert_eq!(pooled.pool_size, 4);

        let max_ok = WasmOptions::parse(
            format!("concurrency = \"pooled\"\npool_size = {MAX_POOL_SIZE}\n").as_bytes(),
            0,
        )
        .unwrap();
        assert_eq!(max_ok.pool_size, MAX_POOL_SIZE);

        let too_large = WasmOptions::parse(
            format!(
                "concurrency = \"pooled\"\npool_size = {}\n",
                MAX_POOL_SIZE + 1
            )
            .as_bytes(),
            0,
        )
        .unwrap_err();
        assert_eq!(too_large.status, status::INVALID_ARGUMENT);

        let serial = WasmOptions::parse(b"concurrency = \"serial\"\npool_size = 99\n", 1).unwrap();
        assert_eq!(serial.concurrency, Concurrency::Serial);
        assert_eq!(serial.pool_size, 1);
    }

    #[test]
    fn byte_size_supports_binary_and_decimal_units_and_rejects_zero() {
        assert_eq!(parse_byte_size("4096").unwrap(), 4096);
        assert_eq!(parse_byte_size("64B").unwrap(), 64);
        assert_eq!(parse_byte_size("4KB").unwrap(), 4_000);
        assert_eq!(parse_byte_size("4KiB").unwrap(), 4 * 1024);
        assert_eq!(parse_byte_size("4MB").unwrap(), 4_000_000);
        assert_eq!(parse_byte_size("4MiB").unwrap(), 4 * 1024 * 1024);
        assert_eq!(parse_byte_size("1GB").unwrap(), 1_000_000_000);
        assert_eq!(parse_byte_size("1GiB").unwrap(), 1024 * 1024 * 1024);
        assert!(parse_byte_size("0").is_err());
        assert!(parse_byte_size("0MiB").is_err());
        assert!(parse_byte_size("-1MiB").is_err());
        assert!(parse_byte_size("abc").is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn acquire_specific_slot_waits_for_active_lease_and_keeps_slot_out_of_idle() {
        let shutdown = Arc::new(AtomicBool::new(false));
        let scheduler = PoolScheduler::new(2, Arc::clone(&shutdown));
        let stop = Arc::new(AtomicBool::new(false));

        // 先占住槽位 0，此时 idle 仅剩槽位 1
        let lease0 = match scheduler.acquire_slot(&stop, None, || false).await {
            SlotAcquire::Ready { lease, .. } => lease,
            _ => panic!("首次获取槽位 0 应成功"),
        };
        assert_eq!(lease0.index(), 0);
        assert!(!scheduler.is_idle(0));
        assert!(scheduler.is_idle(1));

        // 发起指定槽位 0 的获取请求：因为槽位 0 仍在途，单步轮询应挂起为 Pending
        let spec_fut = scheduler.acquire_specific_slot(0);
        tokio::pin!(spec_fut);
        assert!(poll_once(&mut spec_fut).await.is_pending());
        assert!(!scheduler.is_idle(0));

        // 期间槽位 1 的获取与归还不会让 spec_fut 误醒成 Ready，也不会丢普通调用的唤醒
        let lease1 = match scheduler.acquire_slot(&stop, None, || false).await {
            SlotAcquire::Ready { lease, .. } => lease,
            _ => panic!("槽位 1 空闲时应立即获取成功"),
        };
        assert_eq!(lease1.index(), 1);
        let any_waiter = scheduler.acquire_slot(&stop, None, || false);
        tokio::pin!(any_waiter);
        assert!(poll_once(&mut any_waiter).await.is_pending());

        drop(lease1);
        assert!(
            poll_once(&mut spec_fut).await.is_pending(),
            "槽位 1 归还不应满足 acquire_specific_slot(0)"
        );
        let lease1_reacquired = match poll_once(&mut any_waiter).await {
            Poll::Ready(SlotAcquire::Ready {
                lease,
                waited: true,
            }) => lease,
            _ => panic!("acquire_specific_slot(0) 不得抢走普通等待者的 notify_one 唤醒"),
        };
        assert_eq!(lease1_reacquired.index(), 1);
        drop(lease1_reacquired);

        // 归还槽位 0 后，spec_fut 立即就绪拿到槽位 0 租约，且期间槽位 0 始终不在 idle 中
        drop(lease0);
        let spec_lease = match poll_once(&mut spec_fut).await {
            Poll::Ready(Ok(Some(lease))) => lease,
            _ => panic!("槽位 0 归还后 acquire_specific_slot(0) 应立即就绪"),
        };
        assert_eq!(spec_lease.index(), 0);
        assert!(
            !scheduler.is_idle(0),
            "生命周期持有 spec_lease 期间槽位 0 绝不能出现在 sched.idle 中"
        );
        drop(spec_lease);
        assert!(scheduler.is_idle(0));
    }

    #[test]
    fn effective_epoch_deadline_and_fuel_options_follow_spec() {
        let unarmed = WasmOptions::parse(b"fuel = 0\n", 0).unwrap();
        assert_eq!(unarmed.fuel, None);
        assert!(!unarmed.epoch_armed(None));
        assert_eq!(unarmed.effective_epoch_deadline(None), None);
        assert!(unarmed.epoch_armed(Some(Duration::from_millis(30))));
        assert_eq!(
            unarmed.effective_epoch_deadline(Some(Duration::from_millis(30))),
            Some(Duration::from_millis(30))
        );

        let armed = WasmOptions::parse(b"epoch_deadline = \"100ms\"\nfuel = 1000\n", 0).unwrap();
        assert_eq!(armed.fuel, Some(1000));
        assert!(armed.epoch_armed(None));
        assert_eq!(
            armed.effective_epoch_deadline(None),
            Some(Duration::from_millis(100))
        );
        assert_eq!(
            armed.effective_epoch_deadline(Some(Duration::from_millis(25))),
            Some(Duration::from_millis(25))
        );
        assert_eq!(
            armed.effective_epoch_deadline(Some(Duration::from_secs(2))),
            Some(Duration::from_millis(100))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn retired_slot_wakes_waiters_with_pool_failed_and_never_reenters_idle() {
        let shutdown = Arc::new(AtomicBool::new(false));
        let scheduler = PoolScheduler::new(1, shutdown);
        let stop1 = Arc::new(AtomicBool::new(false));
        let stop2 = Arc::new(AtomicBool::new(false));

        let mut lease = match scheduler.acquire_slot(&stop1, None, || false).await {
            SlotAcquire::Ready { lease, .. } => lease,
            _ => panic!("首次获取租约应成功"),
        };

        let waiter = scheduler.acquire_slot(&stop2, None, || false);
        tokio::pin!(waiter);
        assert!(poll_once(&mut waiter).await.is_pending());

        lease.retire_and_fail_pool();
        drop(lease);
        assert!(!scheduler.is_idle(0), "损坏退役的槽位绝不能回到 idle");
        assert!(matches!(
            poll_once(&mut waiter).await,
            Poll::Ready(SlotAcquire::PoolFailed)
        ));
        assert!(matches!(scheduler.acquire_specific_slot(0).await, Ok(None)));
    }

    #[tokio::test(start_paused = true)]
    async fn paused_clock_single_poll_relays_wakeup_when_head_waiter_cancels() {
        let shutdown = Arc::new(AtomicBool::new(false));
        let scheduler = PoolScheduler::new(1, shutdown);
        let stop1 = Arc::new(AtomicBool::new(false));
        let stop2 = Arc::new(AtomicBool::new(false));
        let stop3 = Arc::new(AtomicBool::new(false));

        let lease1 = match scheduler.acquire_slot(&stop1, None, || false).await {
            SlotAcquire::Ready { lease, .. } => lease,
            _ => panic!("获取 lease1 失败"),
        };

        // 依次单步 poll w2 和 w3 至 Pending，确定性锁死排队顺序 [w2, w3]
        let w2 = scheduler.acquire_slot(&stop2, None, || false);
        let w3 = scheduler.acquire_slot(&stop3, None, || false);
        tokio::pin!(w2);
        tokio::pin!(w3);
        assert!(poll_once(&mut w2).await.is_pending());
        assert_eq!(scheduler.queued_waiters(), 1);
        assert!(poll_once(&mut w3).await.is_pending());
        assert_eq!(scheduler.queued_waiters(), 2);

        // 在同一暂停时钟步先归还 lease1（notify_one 精准命中队头 w2），再置位 w2 的取消标记
        drop(lease1);
        stop2.store(true, Ordering::SeqCst);

        // 单步轮询 w2：w2 消费了 notify_one 并因取消退出，AcquireRelay::drop 必须接力唤醒 w3
        assert!(matches!(
            poll_once(&mut w2).await,
            Poll::Ready(SlotAcquire::Cancelled)
        ));
        assert_eq!(scheduler.queued_waiters(), 1);

        // 不推进时钟直接单步轮询 w3：w3 必须立即收到接力唤醒并拿到槽位 0
        let lease3 = match poll_once(&mut w3).await {
            Poll::Ready(SlotAcquire::Ready {
                lease,
                waited: true,
            }) => lease,
            _ => panic!("w2 取消退出后 w3 必须经 AcquireRelay 接力唤醒立即就绪"),
        };
        assert_eq!(lease3.index(), 0);
        assert_eq!(scheduler.queued_waiters(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn paused_clock_single_poll_relays_wakeup_when_head_waiter_deadline_expired() {
        let shutdown = Arc::new(AtomicBool::new(false));
        let scheduler = PoolScheduler::new(1, shutdown);
        let stop1 = Arc::new(AtomicBool::new(false));
        let stop2 = Arc::new(AtomicBool::new(false));
        let stop3 = Arc::new(AtomicBool::new(false));

        let lease1 = match scheduler.acquire_slot(&stop1, None, || false).await {
            SlotAcquire::Ready { lease, .. } => lease,
            _ => panic!("获取 lease1 失败"),
        };

        let dl2 = tokio::time::Instant::now() + Duration::from_millis(25);
        let w2 = scheduler.acquire_slot(&stop2, Some(dl2), || false);
        let w3 = scheduler.acquire_slot(&stop3, None, || false);
        tokio::pin!(w2);
        tokio::pin!(w3);
        assert!(poll_once(&mut w2).await.is_pending());
        assert!(poll_once(&mut w3).await.is_pending());
        assert_eq!(scheduler.queued_waiters(), 2);

        // 先归还 lease1 让单次 notify_one 落到队头 w2 身上，再推进暂停时钟越过 w2 的 deadline
        drop(lease1);
        tokio::time::advance(Duration::from_millis(30)).await;

        // 单步轮询 w2：w2 因 deadline 到期退出，AcquireRelay::drop 接力唤醒 w3
        assert!(matches!(
            poll_once(&mut w2).await,
            Poll::Ready(SlotAcquire::DeadlineExceeded)
        ));
        assert_eq!(scheduler.queued_waiters(), 1);

        let lease3 = match poll_once(&mut w3).await {
            Poll::Ready(SlotAcquire::Ready {
                lease,
                waited: true,
            }) => lease,
            _ => panic!("w2 超时退出后 w3 必须经 AcquireRelay 接力唤醒立即就绪"),
        };
        assert_eq!(lease3.index(), 0);
        assert_eq!(scheduler.queued_waiters(), 0);
    }
}
