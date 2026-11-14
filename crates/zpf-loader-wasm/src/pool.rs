//! 实例池：`serial`（池大小固定为 1）与 `pooled`（默认池大小为 4）共用同一套槽位调度、
//! 线性内存上限（`ResourceLimiter`）与生命周期循环实现。

use std::collections::BTreeSet;
use std::fmt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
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
    HoldGate, HostSlot, InboundScope, OutboundCallIds, PoolRegistrations, SharedSlotDeps, State,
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

/// 并发模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Concurrency {
    #[default]
    Serial,
    Pooled,
}

/// 解析并校验通过后的 `[runtime.wasm]` 选项。
#[derive(Debug, Clone)]
pub(crate) struct WasmOptions {
    pub(crate) max_memory: usize,
    #[allow(dead_code)]
    pub(crate) concurrency: Concurrency,
    /// 生效的池大小：`serial` 固定为 1，`pooled` 缺省为 4 且 `>= 1`。
    pub(crate) pool_size: usize,
    /// 预留给 Task C3：单次调用的 epoch 超时上限。
    #[allow(dead_code)]
    pub(crate) epoch_deadline: Option<Duration>,
    /// 预留给 Task C3：单次调用的指令上限（`0` 已归一为 `None`）。
    #[allow(dead_code)]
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
                if size == 0 {
                    return Err(OpenError::new(
                        status::INVALID_ARGUMENT,
                        "concurrency = \"pooled\" 时 pool_size 必须 >= 1",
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
    pub(crate) inner: Mutex<SlotInner>,
}

struct SchedulerState {
    /// 当前空闲实例槽位编号集合。`pop_first()` 天然选出编号最小的空闲实例。
    idle: BTreeSet<usize>,
}

/// 占用一个实例槽位的租约。必须在放下槽位 `Store` 锁之后再析构，保证归还到 `idle` 的槽位立即可锁。
pub(crate) struct SlotLease<'a> {
    pool: &'a Pool,
    index: usize,
}

impl SlotLease<'_> {
    pub(crate) fn index(&self) -> usize {
        self.index
    }
}

impl Drop for SlotLease<'_> {
    fn drop(&mut self) {
        let mut sched = self
            .pool
            .sched
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        sched.idle.insert(self.index);
        drop(sched);
        self.pool.idle_notify.notify_one();
    }
}

/// 排队等待者的唤醒接力守卫：一旦进入过等待监听但最终未拿走槽位租约（因取消、`deadline` 到期或 future 被丢弃而提前退出），
/// 若此时池中存在空闲槽位，则接力调用 `notify_one()` 唤醒后面的排队者，防止单次通知被吞导致后续请求永久挂死。
struct AcquireRelay<'a> {
    pool: &'a Pool,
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
            .pool
            .sched
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .idle
            .is_empty();
        if has_idle {
            self.pool.idle_notify.notify_one();
        }
    }
}

pub(crate) enum SlotAcquire<'a> {
    Ready { lease: SlotLease<'a>, waited: bool },
    SelfReentry,
    Cancelled,
    DeadlineExceeded,
}

/// Wasm 组件实例池（`serial` 为大小 1 的特例）。
///
/// 编译好的 `Component`、`Linker`、`WasiPolicy`、`WasmOptions`、`LifecyclePolicy` 与 `init_config`
/// 一并保存在池上，供后续单槽位重建（Task C3/C4）直接复用。
pub(crate) struct Pool {
    #[allow(dead_code)]
    engine: Engine,
    #[allow(dead_code)]
    component: Component,
    #[allow(dead_code)]
    linker: Arc<Linker<State>>,
    #[allow(dead_code)]
    policy: WasiPolicy,
    #[allow(dead_code)]
    options: WasmOptions,
    #[allow(dead_code)]
    lifecycle: LifecyclePolicy,
    #[allow(dead_code)]
    shared_deps: SharedSlotDeps,
    /// 保存 `vt_init` 传入的 `config` 字节副本，供池成员重建时重放 `init(&config)`。
    init_config: StdMutex<Option<Vec<u8>>>,
    slots: Vec<Arc<PoolSlot>>,
    sched: StdMutex<SchedulerState>,
    idle_notify: Notify,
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
                inner: Mutex::new(inner),
            }));
        }

        let idle = (0..wasm_options.pool_size).collect();
        Ok(Self {
            engine: engine.clone(),
            component,
            linker,
            policy,
            options: wasm_options,
            lifecycle,
            shared_deps,
            init_config: StdMutex::new(None),
            slots,
            sched: StdMutex::new(SchedulerState { idle }),
            idle_notify: Notify::new(),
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

    pub(crate) async fn http_request_options_count(&self) -> usize {
        let mut total = 0;
        for slot in &self.slots {
            let mut inner = slot.inner.lock().await;
            total += inner.store.data_mut().http_request_options_count();
        }
        total
    }

    /// 保存 `config` 副本，并按槽位顺序依次执行每个成员的 guest `init(&config)`。
    pub(crate) async fn call_init(&self, config: Vec<u8>) -> Result<(), GuestFail> {
        *self
            .init_config
            .lock()
            .unwrap_or_else(|err| err.into_inner()) = Some(config.clone());
        for slot in &self.slots {
            let lease = self.mark_slot_busy(slot.index);
            let mut inner = slot.inner.lock().await;
            let SlotInner { store, guest } = &mut *inner;
            bind_entry(store, fresh_stop(), InboundScope::default());
            let result = map_empty(
                guest
                    .zpf_guest_plugin()
                    .call_init(&mut *store, &config)
                    .await,
            );
            unbind_entry(store);
            drop(inner);
            drop(lease);
            result?;
        }
        Ok(())
    }

    /// 按槽位顺序依次执行每个成员的 guest `start()`。
    pub(crate) async fn call_start(&self) -> Result<(), GuestFail> {
        for slot in &self.slots {
            let lease = self.mark_slot_busy(slot.index);
            let mut inner = slot.inner.lock().await;
            let SlotInner { store, guest } = &mut *inner;
            bind_entry(store, fresh_stop(), InboundScope::default());
            let result = map_empty(guest.zpf_guest_plugin().call_start(&mut *store).await);
            unbind_entry(store);
            drop(inner);
            drop(lease);
            result?;
        }
        Ok(())
    }

    /// 按槽位顺序依次执行每个成员的 guest `stop()`。
    pub(crate) async fn call_stop(&self) -> Result<(), GuestFail> {
        for slot in &self.slots {
            let lease = self.mark_slot_busy(slot.index);
            let mut inner = slot.inner.lock().await;
            let SlotInner { store, guest } = &mut *inner;
            bind_entry(store, fresh_stop(), InboundScope::default());
            let result = map_empty(guest.zpf_guest_plugin().call_stop(&mut *store).await);
            unbind_entry(store);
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
        let mut waited = false;
        let mut relay = AcquireRelay {
            pool: self,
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

            {
                let mut sched = self.sched.lock().unwrap_or_else(|err| err.into_inner());
                if stop.load(Ordering::SeqCst) || self.shutdown.load(Ordering::SeqCst) {
                    return SlotAcquire::Cancelled;
                }
                if waited {
                    if let Some(dl) = deadline {
                        if tokio::time::Instant::now() >= dl {
                            return SlotAcquire::DeadlineExceeded;
                        }
                    }
                }
                if let Some(index) = sched.idle.pop_first() {
                    relay.disarm();
                    return SlotAcquire::Ready {
                        lease: SlotLease { pool: self, index },
                        waited,
                    };
                }
                // 全部实例都在忙：若属于本插件自调用重入，立即拒绝而不排入死锁队列。
                if self.is_self_reentry_when_all_busy(origin) {
                    return SlotAcquire::SelfReentry;
                }
            }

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

    pub(crate) async fn run_invoke_on_lease(
        &self,
        lease: SlotLease<'_>,
        call: Call,
        stop: Arc<AtomicBool>,
        scope: InboundScope,
    ) -> Result<GuestOk, GuestFail> {
        let slot = &self.slots[lease.index()];
        let mut inner = slot.inner.lock().await;
        let SlotInner { store, guest } = &mut *inner;
        bind_entry(store, stop, scope);
        let result = guest
            .zpf_guest_plugin()
            .call_handle_invoke(&mut *store, &call)
            .await;
        unbind_entry(store);
        // 先放下槽位 `Store` 锁，再释放 `lease` 把槽位编号归还进 `idle`。
        drop(inner);
        drop(lease);
        match result {
            Ok(Ok(reply)) => classify_reply(reply),
            Ok(Err(err)) => Err(GuestFail {
                code: err.code,
                retryable: err.retryable,
                message: err.message,
            }),
            Err(err) => Err(GuestFail {
                code: status::PLUGIN_FAULT,
                retryable: true,
                message: format!("组件陷阱: {err}"),
            }),
        }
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
        let SlotInner { store, guest } = &mut *inner;
        bind_entry(store, stop, scope);
        let result = guest
            .zpf_guest_plugin()
            .call_handle_stream(&mut *store, &call, sid)
            .await;
        unbind_entry(store);
        drop(inner);
        drop(lease);
        map_empty(result)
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

    fn mark_slot_busy(&self, index: usize) -> Option<SlotLease<'_>> {
        let mut sched = self.sched.lock().unwrap_or_else(|err| err.into_inner());
        sched
            .idle
            .remove(&index)
            .then_some(SlotLease { pool: self, index })
    }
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
    store.limiter(|state| state.limiter_mut());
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

fn unbind_entry(store: &mut Store<State>) {
    store.data_mut().unbind_entry();
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
