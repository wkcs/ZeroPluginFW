//! 每个组件实例槽位的 Store 数据：WASI、HTTP、线性内存上限限制器，以及池级共享上下文。

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use wasmtime::component::ResourceTable;
use wasmtime::ResourceLimiter;
use wasmtime_wasi::{WasiCtx, WasiCtxView, WasiView};
use wasmtime_wasi_http::p2::{WasiHttpCtxView, WasiHttpView};
use wasmtime_wasi_http::WasiHttpCtx;

use crate::streams::StreamHub;
use crate::wasi_policy::PolicyHttpView;

/// 测试专用的阻塞门。guest 调用 `host.log` 且消息是 `hold` 时停在这里，
/// 直到这次调用被 `cancel` 或 `destroy` 取消，或测试调用 [`HoldGate::release`]。
pub struct HoldGate {
    entered: AtomicBool,
    exited: AtomicBool,
    released: AtomicBool,
}

impl HoldGate {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            entered: AtomicBool::new(false),
            exited: AtomicBool::new(false),
            released: AtomicBool::new(false),
        })
    }

    /// 让停在 `hold` 上的 guest 继续执行，不把这次调用标成取消。
    pub fn release(&self) {
        self.released.store(true, Ordering::SeqCst);
    }

    pub fn wait_entered(&self) {
        let start = std::time::Instant::now();
        while !self.entered.load(Ordering::SeqCst) {
            if start.elapsed() > Duration::from_secs(10) {
                panic!("guest 没有进入会阻塞的宿主导入");
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    pub fn has_exited(&self) -> bool {
        self.exited.load(Ordering::SeqCst)
    }

    fn mark_entered(&self) {
        self.entered.store(true, Ordering::SeqCst);
    }

    fn mark_exited(&self) {
        self.exited.store(true, Ordering::SeqCst);
    }
}

/// `ZHostApi` 指针。裸指针本身不是 `Send`，包一层才能放进 wasmtime 的 `Store`。
///
/// # Safety
///
/// 指针在实例存活期间有效，指向的函数表可跨线程调用（`ZHostApi: Sync`）。
/// 空指针表示这只组件没有宿主。
#[derive(Clone, Copy)]
pub(crate) struct HostSlot(*const zpf_abi::ZHostApi);

// SAFETY: 见结构体注释。移动指针不解引用。
unsafe impl Send for HostSlot {}
// SAFETY: 同上。并发读取由宿主函数表自己保证。
unsafe impl Sync for HostSlot {}

impl HostSlot {
    pub(crate) fn new(api: *const zpf_abi::ZHostApi) -> Self {
        Self(api)
    }

    pub(crate) fn get(&self) -> *const zpf_abi::ZHostApi {
        self.0
    }
}

/// 当前入站调用向出站调用传播的上下文（对齐 `zpf-sdk` 的 `CallScope`）。
#[derive(Clone, Default)]
pub(crate) struct InboundScope {
    /// 入站 `ZCall.origin` 的原始字节，出站时原样回传给内核追加本跳
    pub(crate) origin_raw: Vec<u8>,
    pub(crate) traceparent: Option<String>,
    pub(crate) deadline: Option<tokio::time::Instant>,
}

/// 出站宿主调用在途计数守卫，供无 `plugin_id` 的假内核单测判定自调用重入。
pub(crate) struct OutboundInflightGuard(Arc<AtomicUsize>);

impl Drop for OutboundInflightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

type RegKey = (String, BTreeMap<String, String>);

struct RegEntry {
    reg_id: u64,
    /// 是否已经向内核成功调用过 `ZHostApi.unregister(reg_id)`。
    withdrawn_in_kernel: bool,
}

#[derive(Default)]
struct SlotRegState {
    /// 该槽位在每个 `(interface, canonical_attrs)` 下已获取的序号计数（下次请求的 0-based 序号 `k`）。
    ordinals: HashMap<RegKey, usize>,
    /// 该槽位当前有效持有（尚未由本槽位 `unregister`）的注册号集合。
    owned: HashSet<u64>,
}

#[derive(Default)]
struct PoolRegInner {
    entries_by_key: HashMap<RegKey, Vec<RegEntry>>,
    by_id: HashMap<u64, (RegKey, usize)>,
    slots: HashMap<usize, SlotRegState>,
}

/// 池内多实例按槽位序号与归属集合精确跟踪的能力注册表。
///
/// - 同一槽位对相同 `(interface, canonical_attrs)` 第 `k` 次注册会创建第 `k` 条独立记录并拿到不同 `reg_id`；
/// - 池内其它槽位（或后续重建槽位重跑 `init`）执行到相同第 `k` 次时直接复用 `entries_by_key[key][k].reg_id`，
///   并授予该槽位一次本地撤回权；
/// - `unregister_with` 在同一把锁下原子完成归属检查与单次内核撤回，避免多槽位并发 `unregister` 的 TOCTOU 竞态。
#[derive(Default)]
pub(crate) struct PoolRegistrations {
    inner: StdMutex<PoolRegInner>,
}

impl PoolRegistrations {
    pub(crate) fn canonical_key(interface: &str, attributes: &[(String, String)]) -> RegKey {
        let mut merged = BTreeMap::new();
        for (k, v) in attributes {
            merged.insert(k.clone(), v.clone());
        }
        (interface.to_string(), merged)
    }

    /// 新建或重建某个槽位时清空该槽位原有的序号计数与持有集合，保留池级记录表供重放 `init` 复用。
    pub(crate) fn reset_slot(&self, slot_index: usize) {
        self.inner
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .slots
            .remove(&slot_index);
    }

    /// 若池级已存在当前槽位接下来要取的第 `k` 条同键记录，则推进本槽位序号、记入本槽位持有集并复用该 `reg_id`。
    pub(crate) fn try_reuse_for_slot(&self, slot_index: usize, key: &RegKey) -> Option<u64> {
        let mut inner = self.inner.lock().unwrap_or_else(|err| err.into_inner());
        let k = inner
            .slots
            .get(&slot_index)
            .and_then(|s| s.ordinals.get(key))
            .copied()
            .unwrap_or(0);
        let reg_id = inner
            .entries_by_key
            .get(key)
            .and_then(|list| list.get(k))
            .map(|entry| entry.reg_id)?;
        let slot_state = inner.slots.entry(slot_index).or_default();
        slot_state.ordinals.insert(key.clone(), k + 1);
        slot_state.owned.insert(reg_id);
        Some(reg_id)
    }

    /// 记录首个执行到第 `k` 次同键注册的槽位从宿主拿到的新 `reg_id`。
    pub(crate) fn record_new_for_slot(&self, slot_index: usize, key: RegKey, reg_id: u64) {
        let mut inner = self.inner.lock().unwrap_or_else(|err| err.into_inner());
        let idx = {
            let list = inner.entries_by_key.entry(key.clone()).or_default();
            let idx = list.len();
            list.push(RegEntry {
                reg_id,
                withdrawn_in_kernel: false,
            });
            idx
        };
        inner.by_id.insert(reg_id, (key.clone(), idx));
        let slot_state = inner.slots.entry(slot_index).or_default();
        *slot_state.ordinals.entry(key).or_insert(0) += 1;
        slot_state.owned.insert(reg_id);
    }

    /// 在互斥锁保护下原子完成归属检查、至多一次内核撤回调用及本槽位持有集移除。
    pub(crate) fn unregister_with<E>(
        &self,
        slot_index: usize,
        reg_id: u64,
        not_owned_err: impl FnOnce() -> E,
        call_kernel: impl FnOnce(u64) -> Result<(), E>,
    ) -> Result<(), E> {
        let mut inner = self.inner.lock().unwrap_or_else(|err| err.into_inner());
        if inner.by_id.is_empty() {
            drop(inner);
            return call_kernel(reg_id);
        }
        let Some((key, idx)) = inner.by_id.get(&reg_id).cloned() else {
            return Err(not_owned_err());
        };
        let owns = inner
            .slots
            .get(&slot_index)
            .is_some_and(|s| s.owned.contains(&reg_id));
        if !owns {
            return Err(not_owned_err());
        }
        let already_withdrawn = inner
            .entries_by_key
            .get(&key)
            .and_then(|list| list.get(idx))
            .is_some_and(|entry| entry.withdrawn_in_kernel);
        if already_withdrawn {
            if let Some(slot_state) = inner.slots.get_mut(&slot_index) {
                slot_state.owned.remove(&reg_id);
            }
            return Ok(());
        }
        call_kernel(reg_id)?;
        if let Some(entry) = inner
            .entries_by_key
            .get_mut(&key)
            .and_then(|list| list.get_mut(idx))
        {
            entry.withdrawn_in_kernel = true;
        }
        if let Some(slot_state) = inner.slots.get_mut(&slot_index) {
            slot_state.owned.remove(&reg_id);
        }
        Ok(())
    }
}

/// 单个 wasm `Store` 的线性内存上限限制器（默认 `256MiB`）。
pub struct MemoryLimiter {
    max_memory: usize,
}

impl MemoryLimiter {
    pub fn new(max_memory: usize) -> Self {
        Self { max_memory }
    }
}

impl ResourceLimiter for MemoryLimiter {
    fn memory_growing(
        &mut self,
        _current: usize,
        desired: usize,
        _maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        Ok(desired <= self.max_memory)
    }

    fn table_growing(
        &mut self,
        _current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        Ok(maximum.is_none_or(|max| desired <= max))
    }
}

/// 池内各槽位共享的出站 `ZCall.call_id` 命名空间隔离表。
///
/// 池内多个独立 wasm 实例拥有各自的线性内存，它们内部的静态调用号计数器往往从同一个初值递增，
/// 但它们共用同一个内核插件实例（同一张 `ZHostApi`）。若直接透传原始 `id`，两个槽位并发发起出站
/// `invoke` / `stream-open` 时会在内核完成表上发生 `call_id` 冲突。
#[derive(Default)]
pub(crate) struct OutboundCallIds {
    inner: StdMutex<OutboundCallIdsInner>,
}

#[derive(Default)]
struct OutboundCallIdsInner {
    in_use: HashSet<u64>,
    by_slot_guest: HashMap<(usize, u64), u64>,
    next_fallback: u64,
}

pub(crate) struct OutboundCallIdGuard {
    table: Arc<OutboundCallIds>,
    slot_index: usize,
    guest_id: u64,
    host_id: u64,
}

impl OutboundCallIdGuard {
    pub(crate) fn host_id(&self) -> u64 {
        self.host_id
    }
}

impl Drop for OutboundCallIdGuard {
    fn drop(&mut self) {
        let mut inner = self
            .table
            .inner
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        inner.in_use.remove(&self.host_id);
        if inner.by_slot_guest.get(&(self.slot_index, self.guest_id)) == Some(&self.host_id) {
            inner
                .by_slot_guest
                .remove(&(self.slot_index, self.guest_id));
        }
    }
}

impl OutboundCallIds {
    pub(crate) fn allocate(
        self: &Arc<Self>,
        slot_index: usize,
        guest_id: u64,
    ) -> OutboundCallIdGuard {
        let mut inner = self.inner.lock().unwrap_or_else(|err| err.into_inner());
        let preferred = ((slot_index as u64) << 48) ^ guest_id;
        let host_id = if !inner.in_use.contains(&preferred) {
            preferred
        } else {
            loop {
                inner.next_fallback = inner.next_fallback.wrapping_add(1).max(1);
                let candidate = (1u64 << 62) ^ inner.next_fallback;
                if !inner.in_use.contains(&candidate) {
                    break candidate;
                }
            }
        };
        inner.in_use.insert(host_id);
        inner.by_slot_guest.insert((slot_index, guest_id), host_id);
        OutboundCallIdGuard {
            table: Arc::clone(self),
            slot_index,
            guest_id,
            host_id,
        }
    }

    pub(crate) fn resolve_for_cancel(&self, slot_index: usize, guest_id: u64) -> Option<u64> {
        self.inner
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .by_slot_guest
            .get(&(slot_index, guest_id))
            .copied()
    }
}

/// 构造单个实例槽位所需的池级共享依赖。
#[derive(Clone)]
pub(crate) struct SharedSlotDeps {
    pub(crate) allowed_net: Arc<BTreeSet<String>>,
    pub(crate) max_memory: usize,
    pub(crate) shutdown: Arc<AtomicBool>,
    pub(crate) outbound_inflight: Arc<AtomicUsize>,
    pub(crate) outbound_ids: Arc<OutboundCallIds>,
    pub(crate) registrations: Arc<PoolRegistrations>,
    pub(crate) block: Option<Arc<HoldGate>>,
    pub(crate) host: HostSlot,
    pub(crate) streams: Arc<StreamHub>,
}

/// 单次 guest 入口的独立 epoch 期限跟踪器。
///
/// - 每个 `Store` 每次调用拥有独立的 `EpochTracker`，隔离其它 `Store` 的全局 `Engine::increment_epoch()`；
/// - `deadline_expired` 为**单向不可逆**事实标记：一旦入站自身的生效期限到达（无论来自后台定时器还是宿主等待），
///   整次调用生命周期内绝不清除，供出口兜底拒绝 guest 吞掉超时返回 `Ok` 的绕过行为；
/// - `trap_armed_now` 控制字节码检查点是否立即触发 `Trap::Interrupt`：仅当**入站调用自身**已取消或已临近/超过期限
///   且刚从异步宿主导入返回时，至多给予一次短暂栈展开窗口完成析构，避免误杀健康实例，也绝不缩短未到期的长预算。
pub(crate) struct EpochTracker {
    engine: Option<wasmtime::Engine>,
    /// 入站生效截止墙钟时刻，保证到达 `dl` 的第一纳秒起 `is_deadline_expired()` 即恒为 `true`。
    deadline_instant: Option<tokio::time::Instant>,
    armed: AtomicBool,
    /// 单向不可逆：入站生效期限已到期。
    deadline_expired: AtomicBool,
    /// 字节码检查点当前是否应立即触发 `Trap::Interrupt`。
    trap_armed_now: AtomicBool,
    grace_granted: AtomicBool,
    generation: AtomicUsize,
    timers: StdMutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl EpochTracker {
    pub(crate) fn unarmed() -> Arc<Self> {
        Arc::new(Self {
            engine: None,
            deadline_instant: None,
            armed: AtomicBool::new(false),
            deadline_expired: AtomicBool::new(false),
            trap_armed_now: AtomicBool::new(false),
            grace_granted: AtomicBool::new(false),
            generation: AtomicUsize::new(0),
            timers: StdMutex::new(Vec::new()),
        })
    }

    pub(crate) fn armed(
        engine: wasmtime::Engine,
        deadline_instant: Option<tokio::time::Instant>,
    ) -> Arc<Self> {
        Arc::new(Self {
            engine: Some(engine),
            deadline_instant,
            armed: AtomicBool::new(true),
            deadline_expired: AtomicBool::new(false),
            trap_armed_now: AtomicBool::new(false),
            grace_granted: AtomicBool::new(false),
            generation: AtomicUsize::new(0),
            timers: StdMutex::new(Vec::new()),
        })
    }

    pub(crate) fn schedule(self: &Arc<Self>, dur: Duration) {
        let Some(engine) = self.engine.clone() else {
            return;
        };
        let gen_id = self.generation.load(Ordering::SeqCst);
        if dur.is_zero() {
            self.deadline_expired.store(true, Ordering::SeqCst);
            self.trap_armed_now.store(true, Ordering::SeqCst);
            engine.increment_epoch();
        }
        let me = Arc::clone(self);
        let handle = crate::load::epoch_timer_runtime().spawn(async move {
            if !dur.is_zero() {
                tokio::time::sleep(dur).await;
            }
            if !me.armed.load(Ordering::SeqCst) {
                return;
            }
            // 原定 `dl` 到达时的事实标记始终准点置位，不受任何字节码栈展开宽限推迟。
            me.deadline_expired.store(true, Ordering::SeqCst);
            if me.generation.load(Ordering::SeqCst) != gen_id {
                return;
            }
            me.trap_armed_now.store(true, Ordering::SeqCst);
            engine.increment_epoch();
            // 消除 `epoch_deadline_callback` 刚读完 `trap_armed_now == false` 准备返回 `Continue(1)` 时
            // 恰好遇上本次 `increment_epoch()` 的纳秒级 TOCTOU 窗口：只要调用尚未退出销毁守卫，
            // 每 2ms 补发一次推进，确保必能跨过 `Continue(1)` 设定的目标步长。
            let mut retry = tokio::time::interval(Duration::from_millis(2));
            retry.tick().await;
            while me.armed.load(Ordering::SeqCst) && me.generation.load(Ordering::SeqCst) == gen_id
            {
                retry.tick().await;
                if me.armed.load(Ordering::SeqCst) && me.generation.load(Ordering::SeqCst) == gen_id
                {
                    engine.increment_epoch();
                }
            }
        });
        self.timers
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .push(handle);
    }

    pub(crate) fn mark_deadline_expired(&self) {
        self.deadline_expired.store(true, Ordering::SeqCst);
    }

    /// 仅推迟字节码 `trap_armed_now` 至多一次 `grace` 窗口以允许已终止的入站调用完成栈展开析构；
    /// **绝不取消或推迟**原定在 `dl` 时刻置位 `deadline_expired = true` 的事实判定，也绝不砍短大于 `grace` 的原预算。
    pub(crate) fn grant_unwind_grace(self: &Arc<Self>, grace: Duration, inbound_cancelled: bool) {
        if !self.armed.load(Ordering::SeqCst) {
            return;
        }
        if !inbound_cancelled {
            if let Some(dl) = self.deadline_instant {
                if dl.saturating_duration_since(tokio::time::Instant::now()) > grace {
                    return;
                }
            }
        }
        if self
            .grace_granted
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        let Some(engine) = self.engine.clone() else {
            return;
        };
        let next_gen = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        self.trap_armed_now.store(false, Ordering::SeqCst);
        let me = Arc::clone(self);
        self.timers
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .push(crate::load::epoch_timer_runtime().spawn(async move {
                tokio::time::sleep(grace).await;
                if !me.armed.load(Ordering::SeqCst)
                    || me.generation.load(Ordering::SeqCst) != next_gen
                {
                    return;
                }
                if !inbound_cancelled {
                    me.deadline_expired.store(true, Ordering::SeqCst);
                }
                me.trap_armed_now.store(true, Ordering::SeqCst);
                engine.increment_epoch();
                let mut retry = tokio::time::interval(Duration::from_millis(2));
                retry.tick().await;
                while me.armed.load(Ordering::SeqCst)
                    && me.generation.load(Ordering::SeqCst) == next_gen
                {
                    retry.tick().await;
                    if me.armed.load(Ordering::SeqCst)
                        && me.generation.load(Ordering::SeqCst) == next_gen
                    {
                        engine.increment_epoch();
                    }
                }
            }));
    }

    pub(crate) fn cancel_all(&self) {
        self.armed.store(false, Ordering::SeqCst);
        self.generation.fetch_add(1, Ordering::SeqCst);
        let mut timers = self.timers.lock().unwrap_or_else(|err| err.into_inner());
        for handle in timers.drain(..) {
            handle.abort();
        }
    }

    pub(crate) fn is_armed(&self) -> bool {
        self.armed.load(Ordering::SeqCst)
    }

    pub(crate) fn is_deadline_expired(&self) -> bool {
        self.deadline_expired.load(Ordering::SeqCst)
            || self
                .deadline_instant
                .is_some_and(|dl| tokio::time::Instant::now() >= dl)
    }

    pub(crate) fn should_trap_now(&self) -> bool {
        self.trap_armed_now.load(Ordering::SeqCst)
    }
}

/// 实例的宿主状态：WASI、HTTP、内存限制器，以及这次调用的取消标记与传播上下文。
pub struct State {
    slot_index: usize,
    table: ResourceTable,
    wasi: WasiCtx,
    http: WasiHttpCtx,
    limiter: MemoryLimiter,
    allowed_net: Arc<BTreeSet<String>>,
    /// `destroy` 置位后，阻塞中的宿主导入应当返回。
    shutdown: Arc<AtomicBool>,
    /// 当前 guest 入口的取消标记。入口结束就换掉，不能留到下一次。
    call_stop: Arc<AtomicBool>,
    /// 当前入口独立的 epoch 期限跟踪器。
    epoch_tracker: Arc<EpochTracker>,
    /// 当前入站调用的传播作用域。非调用入口（init/start/stop）或离开入口后为空。
    inbound_scope: InboundScope,
    /// 整个池当前正在等待内核完成的出站调用数（`invoke` / `stream_open`）。
    outbound_inflight: Arc<AtomicUsize>,
    /// 池级出站 `call_id` 映射表。
    outbound_ids: Arc<OutboundCallIds>,
    /// 池级去重注册表。
    registrations: Arc<PoolRegistrations>,
    /// 测试专用。有它时，`log("hold")` 会停到这次调用被取消。
    block: Option<Arc<HoldGate>>,
    host: HostSlot,
    /// 与 `Pool` 共享。帧和额度不经过 `Store` 锁，避免读流时把自己卡住。
    streams: Arc<StreamHub>,
}

impl State {
    pub(crate) fn new(slot_index: usize, wasi: WasiCtx, deps: SharedSlotDeps) -> Self {
        Self {
            slot_index,
            table: ResourceTable::new(),
            wasi,
            http: WasiHttpCtx::new(),
            limiter: MemoryLimiter::new(deps.max_memory),
            allowed_net: deps.allowed_net,
            shutdown: deps.shutdown,
            call_stop: Arc::new(AtomicBool::new(false)),
            epoch_tracker: EpochTracker::unarmed(),
            inbound_scope: InboundScope::default(),
            outbound_inflight: deps.outbound_inflight,
            outbound_ids: deps.outbound_ids,
            registrations: deps.registrations,
            block: deps.block,
            host: deps.host,
            streams: deps.streams,
        }
    }

    pub(crate) fn limiter_mut(&mut self) -> &mut MemoryLimiter {
        &mut self.limiter
    }

    pub(crate) fn denied_http(&mut self) -> PolicyHttpView<'_> {
        PolicyHttpView {
            inner: WasiHttpCtxView {
                ctx: &mut self.http,
                table: &mut self.table,
                hooks: Default::default(),
            },
            allowed_net: None,
        }
    }

    pub(crate) fn filtered_http(&mut self) -> PolicyHttpView<'_> {
        PolicyHttpView {
            inner: WasiHttpCtxView {
                ctx: &mut self.http,
                table: &mut self.table,
                hooks: Default::default(),
            },
            allowed_net: Some(&self.allowed_net),
        }
    }

    pub(crate) fn http_request_options_count(&mut self) -> usize {
        use wasmtime_wasi_http::p2::types::HostRequestOptions;
        self.table
            .iter_mut()
            .filter(|entry| (**entry).is::<HostRequestOptions>())
            .count()
    }

    pub(crate) fn stream_hub(&self) -> Arc<StreamHub> {
        Arc::clone(&self.streams)
    }

    pub(crate) fn slot_index(&self) -> usize {
        self.slot_index
    }

    pub(crate) fn registrations(&self) -> &PoolRegistrations {
        &self.registrations
    }

    /// 装上这次入口的取消标记与入站传播上下文。
    pub(crate) fn bind_entry(&mut self, stop: Arc<AtomicBool>, scope: InboundScope) {
        self.call_stop = stop;
        self.inbound_scope = scope;
    }

    /// 入口结束。丢掉这次的标记与入站上下文，避免串到下一次入口。
    pub(crate) fn unbind_entry(&mut self) {
        self.call_stop = Arc::new(AtomicBool::new(false));
        self.disarm_epoch();
        self.inbound_scope = InboundScope::default();
    }

    pub(crate) fn set_epoch_tracker(&mut self, tracker: Arc<EpochTracker>) {
        self.epoch_tracker = tracker;
    }

    pub(crate) fn disarm_epoch(&mut self) {
        self.epoch_tracker.cancel_all();
        self.epoch_tracker = EpochTracker::unarmed();
    }

    pub(crate) fn mark_inbound_deadline_expired(&self) {
        self.epoch_tracker.mark_deadline_expired();
    }

    /// 出站 `Host::invoke` / `Host::stream_open` 出口：仅当入站调用已取消或入站生效截止时刻**已经到达**时，
    /// 授予 `25ms` 短析构窗口；`now < dl` 时绝不因出站短超时触发宽限。
    pub(crate) fn maybe_grant_outbound_unwind_grace(&self) {
        const OUTBOUND_UNWIND_GRACE: Duration = Duration::from_millis(25);
        let stopped = self.call_stopped();
        let expired = self.is_deadline_expired()
            || self
                .inbound_scope
                .deadline
                .is_some_and(|dl| tokio::time::Instant::now() >= dl);
        if expired {
            self.mark_inbound_deadline_expired();
        }
        if stopped || expired {
            self.epoch_tracker
                .grant_unwind_grace(OUTBOUND_UNWIND_GRACE, stopped);
        }
    }

    /// 流读写出口：奇数 `sid`（guest 打开的出站流）与出站调用一致仅在入站已取消/已到期时给 `25ms`；
    /// 偶数 `sid`（内核打开的入站流本身）在被对端/内核终止或入站到期时，推迟字节码 `trap_armed_now` 供流完成落盘析构，
    /// 同时**绝不取消或推迟**原定在 `dl` 时刻置位 `deadline_expired = true` 的事实判定与墙钟校验。
    pub(crate) fn maybe_grant_stream_unwind_grace(&self, sid: u64, peer_terminated: bool) {
        const OUTBOUND_UNWIND_GRACE: Duration = Duration::from_millis(25);
        const INBOUND_STREAM_UNWIND_GRACE: Duration = Duration::from_millis(150);
        let stopped = self.call_stopped();
        let expired = self.is_deadline_expired()
            || self
                .inbound_scope
                .deadline
                .is_some_and(|dl| tokio::time::Instant::now() >= dl);
        if expired {
            self.mark_inbound_deadline_expired();
        }
        if sid.is_multiple_of(2) {
            if stopped || expired || peer_terminated {
                self.epoch_tracker
                    .grant_unwind_grace(INBOUND_STREAM_UNWIND_GRACE, stopped);
            }
        } else if stopped || expired {
            self.epoch_tracker
                .grant_unwind_grace(OUTBOUND_UNWIND_GRACE, stopped);
        }
    }

    pub(crate) fn is_epoch_armed(&self) -> bool {
        self.epoch_tracker.is_armed()
    }

    pub(crate) fn is_deadline_expired(&self) -> bool {
        self.epoch_tracker.is_deadline_expired()
    }

    pub(crate) fn should_trap_epoch(&self) -> bool {
        self.epoch_tracker.should_trap_now()
    }

    pub(crate) fn inbound_scope(&self) -> &InboundScope {
        &self.inbound_scope
    }

    pub(crate) fn enter_outbound(&self) -> OutboundInflightGuard {
        self.outbound_inflight.fetch_add(1, Ordering::SeqCst);
        OutboundInflightGuard(Arc::clone(&self.outbound_inflight))
    }

    pub(crate) fn alloc_outbound_call_id(&self, guest_id: u64) -> OutboundCallIdGuard {
        self.outbound_ids.allocate(self.slot_index, guest_id)
    }

    pub(crate) fn resolve_outbound_call_id(&self, guest_id: u64) -> Option<u64> {
        self.outbound_ids
            .resolve_for_cancel(self.slot_index, guest_id)
    }

    pub(crate) fn call_stopped(&self) -> bool {
        self.shutdown.load(Ordering::SeqCst) || self.call_stop.load(Ordering::SeqCst)
    }

    pub(crate) fn shutdown_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.shutdown)
    }

    pub(crate) fn call_stop_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.call_stop)
    }

    pub(crate) fn host_api(&self) -> *const zpf_abi::ZHostApi {
        self.host.get()
    }

    /// 测试门：`log("hold")` 停到这次调用被取消，或测试放开这道门。没有测试门时立刻返回。
    pub(crate) async fn block_if_hold(&mut self, message: &str) {
        let Some(gate) = self.block.clone() else {
            return;
        };
        if message != "hold" {
            return;
        }
        gate.mark_entered();
        let inbound_dl = self.inbound_scope.deadline;
        loop {
            if self.call_stopped() || gate.released.load(Ordering::SeqCst) {
                gate.mark_exited();
                return;
            }
            if self.is_deadline_expired()
                || inbound_dl.is_some_and(|dl| tokio::time::Instant::now() >= dl)
            {
                self.mark_inbound_deadline_expired();
                gate.mark_exited();
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

impl WasiView for State {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

impl WasiHttpView for State {
    fn http(&mut self) -> WasiHttpCtxView<'_> {
        WasiHttpCtxView {
            ctx: &mut self.http,
            table: &mut self.table,
            hooks: Default::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Barrier;

    use super::*;

    #[test]
    fn rebuilt_slot_and_multi_slot_init_unregister_keep_first_local_withdrawal_ok() {
        let regs = PoolRegistrations::default();
        let key = PoolRegistrations::canonical_key("test.echo/echo@1.0.0", &[]);
        let kernel_calls = AtomicUsize::new(0);
        let call_unreg = |slot: usize, id: u64| {
            regs.unregister_with(
                slot,
                id,
                || "NOT_FOUND",
                |_| {
                    kernel_calls.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                },
            )
        };

        // 1. 模拟 init 内 register + unregister：槽位 0 注册并撤回后，槽位 1 跑 init 复用 42 再撤回也应首次成功、二次 NOT_FOUND
        assert_eq!(regs.try_reuse_for_slot(0, &key), None);
        regs.record_new_for_slot(0, key.clone(), 42);
        assert_eq!(call_unreg(0, 42), Ok(()));
        assert_eq!(call_unreg(0, 42), Err("NOT_FOUND"));

        assert_eq!(regs.try_reuse_for_slot(1, &key), Some(42));
        assert_eq!(
            call_unreg(1, 42),
            Ok(()),
            "槽位 1 在 init 中复用已被槽位 0 撤回的注册号后，首次 unregister 必须成功"
        );
        assert_eq!(call_unreg(1, 42), Err("NOT_FOUND"));

        // 2. 重建槽位 0 后重跑 init 拿到 42：stop 时首次 unregister 成功（不二次调内核），二次返回 NOT_FOUND
        regs.reset_slot(0);
        assert_eq!(regs.try_reuse_for_slot(0, &key), Some(42));
        assert_eq!(
            call_unreg(0, 42),
            Ok(()),
            "重建槽位首次 unregister 应本地成功"
        );
        assert_eq!(call_unreg(0, 42), Err("NOT_FOUND"));
        assert_eq!(kernel_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn concurrent_two_slot_unregister_calls_kernel_only_once_and_rolls_back_on_error() {
        let regs = PoolRegistrations::default();
        let key = PoolRegistrations::canonical_key("test.echo/echo@1.0.0", &[]);
        regs.record_new_for_slot(0, key.clone(), 77);
        assert_eq!(regs.try_reuse_for_slot(1, &key), Some(77));

        // 内核报错时回滚，不消耗本槽位持有权也不误置 withdrawn_in_kernel
        assert_eq!(
            regs.unregister_with(0, 77, || "NOT_FOUND", |_| Err("TRANSIENT_ERR")),
            Err("TRANSIENT_ERR")
        );

        let barrier = Barrier::new(2);
        let kernel_calls = AtomicUsize::new(0);

        std::thread::scope(|scope| {
            let run = |slot: usize| {
                let regs = &regs;
                let barrier = &barrier;
                let kernel_calls = &kernel_calls;
                scope.spawn(move || {
                    barrier.wait();
                    regs.unregister_with(
                        slot,
                        77,
                        || "NOT_FOUND",
                        |_| {
                            std::thread::sleep(Duration::from_millis(20));
                            let prev = kernel_calls.fetch_add(1, Ordering::SeqCst);
                            if prev == 0 {
                                Ok(())
                            } else {
                                Err("NOT_FOUND")
                            }
                        },
                    )
                })
            };
            let t0 = run(0);
            let t1 = run(1);
            assert_eq!(t0.join().unwrap(), Ok(()));
            assert_eq!(t1.join().unwrap(), Ok(()));
        });

        assert_eq!(
            kernel_calls.load(Ordering::SeqCst),
            1,
            "并发撤回同一注册号时底层内核 unregister 必须只被调用 1 次"
        );
        assert_eq!(
            regs.unregister_with(0, 77, || "NOT_FOUND", |_| unreachable!()),
            Err("NOT_FOUND")
        );
        assert_eq!(
            regs.unregister_with(1, 77, || "NOT_FOUND", |_| unreachable!()),
            Err("NOT_FOUND")
        );
    }
}
