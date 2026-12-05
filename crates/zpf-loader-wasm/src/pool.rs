//! 实例池：`serial`（池大小固定为 1）与 `pooled`（默认池大小为 4）共用同一套生命周期循环、
//! 单次调用 `epoch` / `fuel` 守卫与单槽位原地重建实现。

use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use tokio::sync::Mutex;
use wasmtime::component::{Component, HasSelf, Linker};
use wasmtime::{Engine, Store};
use zpf_abi::status;

use crate::bindings::zpf::guest::types::Call;
use crate::bindings::ZpfPlugin;
use crate::epoch::{EpochTimerGuard, EpochTracker, UNARMED_EPOCH_STEP};
pub(crate) use crate::options::LifecyclePolicy;
use crate::options::{RestartTracker, WasmOptions};
pub(crate) use crate::scheduler::SlotAcquire;
use crate::scheduler::{PoolScheduler, SlotLease};
use crate::state::{
    HoldGate, HostSlot, InboundScope, OutboundCallIds, PoolRegistrations, SharedSlotDeps, State,
};
use crate::streams::StreamHub;
use crate::wasi_policy::WasiPolicy;
use crate::wire::{
    classify_reply, map_empty, read_plugin_ident, short_fingerprint, GuestFail, GuestOk, OpenError,
};

pub(crate) struct SlotInner {
    pub(crate) store: Store<State>,
    pub(crate) guest: ZpfPlugin,
}

pub(crate) struct PoolSlot {
    pub(crate) index: usize,
    pub(crate) inner: Mutex<Option<SlotInner>>,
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
    restart_tracker: Arc<RestartTracker>,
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
        path: &Path,
        permissions: &[u8],
        options: &[u8],
        lifecycle: LifecyclePolicy,
        hold: Option<Arc<HoldGate>>,
        host: HostSlot,
    ) -> Result<Self, OpenError> {
        let restart_mode = lifecycle.restart_mode()?;
        let wasm_options = WasmOptions::parse(options, lifecycle.upgrade)?;
        let fuel_enabled = wasm_options.fuel.is_some();
        let engine = crate::load::engine_for(fuel_enabled);
        let policy = WasiPolicy::from_permissions(permissions, path)?;
        let component = crate::cache::load_or_compile_component(
            engine,
            fuel_enabled,
            path,
            policy.plugin_data_dir(),
        )?;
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

        let restart_tracker = Arc::new(RestartTracker::new(restart_mode, lifecycle.max_restarts));
        let outbound_inflight = Arc::new(AtomicUsize::new(0));
        let outbound_ids = Arc::new(OutboundCallIds::default());
        let shutdown = Arc::new(AtomicBool::new(false));
        let streams = Arc::new(StreamHub::new(host.get(), Arc::clone(&restart_tracker)));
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
            let inner = instantiate_slot_inner(
                index,
                engine,
                fuel_enabled,
                &component,
                &linker,
                &policy,
                &shared_deps,
            )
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
            restart_tracker,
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

    pub(crate) fn update_grants(&self, new_permissions: &[u8]) -> u32 {
        self.policy.update_grants(new_permissions)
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
            let Some(mut lease) = self.scheduler.acquire_specific_slot(slot.index).await? else {
                continue;
            };
            let mut inner = slot.inner.lock().await;
            let Some(SlotInner { store, guest }) = inner.as_mut() else {
                continue;
            };
            prepare_lifecycle_entry(store, self.options.fuel.is_some());
            let raw = guest
                .zpf_guest_plugin()
                .call_init(&mut *store, &config)
                .await;
            reset_after_entry(store);
            if raw.is_err() {
                let _ = inner.take();
                self.restart_tracker.mark_failed();
                lease.retire_and_fail_pool();
            }
            let result = map_empty(raw);
            drop(inner);
            drop(lease);
            result?;
        }
        Ok(())
    }

    /// 按槽位顺序依次获取唯一槽位租约后执行每个成员的 guest `start()`。
    pub(crate) async fn call_start(&self) -> Result<(), GuestFail> {
        for slot in &self.slots {
            let Some(mut lease) = self.scheduler.acquire_specific_slot(slot.index).await? else {
                continue;
            };
            let mut inner = slot.inner.lock().await;
            let Some(SlotInner { store, guest }) = inner.as_mut() else {
                continue;
            };
            prepare_lifecycle_entry(store, self.options.fuel.is_some());
            let raw = guest.zpf_guest_plugin().call_start(&mut *store).await;
            reset_after_entry(store);
            if raw.is_err() {
                let _ = inner.take();
                self.restart_tracker.mark_failed();
                lease.retire_and_fail_pool();
            }
            let result = map_empty(raw);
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
            let Some(mut lease) = self.scheduler.acquire_specific_slot(slot.index).await? else {
                continue;
            };
            let mut inner = slot.inner.lock().await;
            let Some(SlotInner { store, guest }) = inner.as_mut() else {
                continue;
            };
            prepare_lifecycle_entry(store, self.options.fuel.is_some());
            let raw = guest.zpf_guest_plugin().call_stop(&mut *store).await;
            reset_after_entry(store);
            if raw.is_err() {
                let _ = inner.take();
                self.restart_tracker.mark_failed();
                lease.retire_and_fail_pool();
            }
            let result = map_empty(raw);
            drop(inner);
            drop(lease);
            result?;
        }
        Ok(())
    }

    /// 在健康未退役的槽位上执行 guest 的 `export-state`，原样交回导出的状态字节。
    ///
    /// - 若池内已无任何健康未退役的槽位（或目标槽位无健康 `Store`），立即返回消息包含 `实例已损坏` 的错误，绝不进入 wasm；
    /// - 若 guest 在 `export-state` 内部发生虚拟机 trap，立即销毁并退役该损坏 `Store`、将池标为失败并返回 `PluginFault`。
    pub async fn export_state(&self) -> Result<Vec<u8>, GuestFail> {
        const CORRUPTED_MSG: &str = "组件实例已损坏，拒绝调用 export-state";
        let mut lease = self.acquire_state_lease(CORRUPTED_MSG).await?;
        let slot = &self.slots[lease.index()];
        let mut inner = slot.inner.lock().await;
        let Some(SlotInner { store, guest }) = inner.as_mut() else {
            lease.retire_and_fail_pool();
            drop(inner);
            drop(lease);
            return Err(GuestFail::new(status::PLUGIN_FAULT, false, CORRUPTED_MSG));
        };
        prepare_lifecycle_entry(store, self.options.fuel.is_some());
        let raw = guest
            .zpf_guest_plugin()
            .call_export_state(&mut *store)
            .await;
        reset_after_entry(store);
        self.finish_state_call(lease, inner, raw, "export-state")
    }

    /// 在健康未退役的槽位上执行 guest 的 `import-state` 导入状态字节。
    ///
    /// - 若池内已无任何健康未退役的槽位（或目标槽位无健康 `Store`），立即返回消息包含 `实例已损坏` 的错误，绝不进入 wasm；
    /// - 若 guest 在 `import-state` 内部发生虚拟机 trap，立即销毁并退役该损坏 `Store`、将池标为失败并返回 `PluginFault`。
    pub async fn import_state(&self, state: Vec<u8>) -> Result<(), GuestFail> {
        const CORRUPTED_MSG: &str = "组件实例已损坏，拒绝调用 import-state";
        let mut lease = self.acquire_state_lease(CORRUPTED_MSG).await?;
        let slot = &self.slots[lease.index()];
        let mut inner = slot.inner.lock().await;
        let Some(SlotInner { store, guest }) = inner.as_mut() else {
            lease.retire_and_fail_pool();
            drop(inner);
            drop(lease);
            return Err(GuestFail::new(status::PLUGIN_FAULT, false, CORRUPTED_MSG));
        };
        prepare_lifecycle_entry(store, self.options.fuel.is_some());
        let raw = guest
            .zpf_guest_plugin()
            .call_import_state(&mut *store, &state)
            .await;
        reset_after_entry(store);
        self.finish_state_call(lease, inner, raw, "import-state")
    }

    async fn acquire_state_lease(&self, corrupted_msg: &str) -> Result<SlotLease<'_>, GuestFail> {
        self.scheduler.acquire_healthy_slot(corrupted_msg).await
    }

    fn finish_state_call<T>(
        &self,
        mut lease: SlotLease<'_>,
        mut inner: tokio::sync::MutexGuard<'_, Option<SlotInner>>,
        raw: wasmtime::Result<Result<T, crate::bindings::zpf::guest::types::Error>>,
        op: &str,
    ) -> Result<T, GuestFail> {
        match raw {
            Ok(Ok(val)) => {
                drop(inner);
                drop(lease);
                Ok(val)
            }
            Ok(Err(err)) => {
                drop(inner);
                drop(lease);
                Err(GuestFail::from_guest_error(err))
            }
            Err(wasm_err) => {
                let _ = inner.take();
                self.restart_tracker.mark_failed();
                lease.retire_and_fail_pool();
                drop(inner);
                drop(lease);
                Err(GuestFail::new(
                    status::PLUGIN_FAULT,
                    false,
                    format!("执行 {op} 期间组件发生 trap，实例已损坏: {wasm_err}"),
                ))
            }
        }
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
        let timer_guard = prepare_call_entry(
            &self.engine,
            &self.options,
            store,
            Arc::clone(&stop),
            scope,
            &call.handles,
        );
        let raw = guest
            .zpf_guest_plugin()
            .call_handle_invoke(&mut *store, &call)
            .await;
        let host = self.host;
        let res = self
            .finish_call_and_maybe_rebuild(
                lease,
                inner,
                timer_guard,
                &stop,
                raw,
                |reply| crate::host_impl::release_handles_via_slot(host, &reply.handles),
                |reply| classify_reply(reply, host),
            )
            .await;
        if res.is_ok() {
            self.restart_tracker.on_call_succeeded();
        }
        res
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
        let timer_guard = prepare_call_entry(
            &self.engine,
            &self.options,
            store,
            Arc::clone(&stop),
            scope,
            &call.handles,
        );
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

        match raw {
            Ok(guest_res) => {
                if let Some(slot_inner) = inner.as_mut() {
                    reset_after_entry(&mut slot_inner.store);
                }
                // 先放下槽位 `Store` 锁，再释放 `lease` 把健康槽位编号归还进 `idle`。
                drop(inner);
                drop(lease);
                if cancelled_during_exec {
                    if let Ok(val) = &guest_res {
                        release_abandoned_ok(val);
                    }
                    return Err(GuestFail::new(status::CANCELLED, false, "调用被取消"));
                }
                if deadline_expired {
                    if let Ok(val) = &guest_res {
                        release_abandoned_ok(val);
                    }
                    return Err(GuestFail::new(
                        status::DEADLINE_EXCEEDED,
                        false,
                        "调用超过 epoch 期限",
                    ));
                }
                match guest_res {
                    Ok(val) => map_ok(val),
                    Err(err) => Err(GuestFail::from_guest_error(err)),
                }
            }
            Err(wasm_err) => {
                // 旧 Store 已因 wasm trap（含普通 trap、epoch、fuel）报废：
                // 必须在持有 SlotLease 与 slot.inner 锁、调用 inner.take() 销毁旧 Store 的同一时刻
                // （异步 rebuild_slot_in_place 与 drop(lease) 之前）取出尚未移交的残留入站 own 句柄并释放。
                let unclaimed_inbound = if let Some(slot_inner) = inner.as_mut() {
                    let unclaimed = slot_inner.store.data_mut().take_unclaimed_inbound_handles();
                    reset_after_entry(&mut slot_inner.store);
                    unclaimed
                } else {
                    Vec::new()
                };
                let _ = inner.take();
                crate::host_impl::release_handles_via_slot(self.host, &unclaimed_inbound);

                match classify_limit_trap(&wasm_err, epoch_trap_armed) {
                    Some(limit_break) => {
                        // epoch 或 fuel 打断：原地换实例，既不增加连续 trap 计数，也不清零连续 trap 计数。
                        match self.rebuild_slot_in_place(lease.index(), &mut inner).await {
                            Ok(()) => {
                                drop(inner);
                                drop(lease);
                                if cancelled_during_exec {
                                    Err(GuestFail::new(status::CANCELLED, false, "调用被取消"))
                                } else {
                                    Err(match limit_break {
                                        LimitBreak::EpochDeadline => GuestFail::new(
                                            status::DEADLINE_EXCEEDED,
                                            false,
                                            "调用超过 epoch 期限",
                                        ),
                                        LimitBreak::OutOfFuel => GuestFail::new(
                                            status::RESOURCE_EXHAUSTED,
                                            false,
                                            "调用耗尽 fuel 指令配额",
                                        ),
                                    })
                                }
                            }
                            Err(rebuild_fault) => {
                                // 优先级 1：换实例生命周期失败属于致命插件故障，绝不被取消吞掉。
                                self.restart_tracker.mark_failed();
                                lease.retire_and_fail_pool();
                                drop(inner);
                                drop(lease);
                                Err(rebuild_fault)
                            }
                        }
                    }
                    None => {
                        // 普通 guest trap（非 epoch、非 fuel）：原子预扣一次重启额度，严禁调用 export-state。
                        if self.restart_tracker.try_reserve_restart() {
                            match self.rebuild_slot_in_place(lease.index(), &mut inner).await {
                                Ok(()) => {
                                    drop(inner);
                                    drop(lease);
                                    Err(GuestFail::non_fatal_plugin_fault(format!(
                                        "组件 trap，已重建实例: {wasm_err}"
                                    )))
                                }
                                Err(rebuild_fault) => {
                                    self.restart_tracker.mark_failed();
                                    lease.retire_and_fail_pool();
                                    drop(inner);
                                    drop(lease);
                                    Err(rebuild_fault)
                                }
                            }
                        } else {
                            // restart == never、池已失败或连续 trap 已达 max_restarts：退役槽位并返回致命故障。
                            self.restart_tracker.mark_failed();
                            lease.retire_and_fail_pool();
                            drop(inner);
                            drop(lease);
                            Err(GuestFail::new(
                                status::PLUGIN_FAULT,
                                true,
                                format!("组件 trap，不再重建实例: {wasm_err}"),
                            ))
                        }
                    }
                }
            }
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

        let fuel_enabled = self.options.fuel.is_some();
        let mut fresh = instantiate_slot_inner(
            slot_index,
            &self.engine,
            fuel_enabled,
            &self.component,
            &self.linker,
            &self.policy,
            &self.shared_deps,
        )
        .await
        .map_err(|err| {
            GuestFail::new(
                status::PLUGIN_FAULT,
                true,
                format!("重建组件实例失败: {}", err.message),
            )
        })?;

        let saved_config = self
            .init_config
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone();
        if let Some(config) = saved_config {
            prepare_lifecycle_entry(&mut fresh.store, fuel_enabled);
            let init_res = fresh
                .guest
                .zpf_guest_plugin()
                .call_init(&mut fresh.store, &config)
                .await;
            reset_after_entry(&mut fresh.store);
            if let Err(reason) = lifecycle_step_failure("init", init_res) {
                return Err(GuestFail::new(status::PLUGIN_FAULT, true, reason));
            }
        }

        if self.started.load(Ordering::SeqCst) {
            prepare_lifecycle_entry(&mut fresh.store, fuel_enabled);
            let start_res = fresh
                .guest
                .zpf_guest_plugin()
                .call_start(&mut fresh.store)
                .await;
            reset_after_entry(&mut fresh.store);
            if let Err(reason) = lifecycle_step_failure("start", start_res) {
                return Err(GuestFail::new(status::PLUGIN_FAULT, true, reason));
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
    GuestFail::new(status::PLUGIN_FAULT, true, "组件实例重建失败，槽位已不可用")
}

fn configure_new_store(store: &mut Store<State>, fuel_enabled: bool) {
    store.limiter(|state| state.limiter_mut());
    if fuel_enabled {
        store
            .set_fuel(u64::MAX)
            .expect("fuel 引擎已开启 consume_fuel");
    }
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

fn prepare_lifecycle_entry(store: &mut Store<State>, fuel_enabled: bool) {
    if fuel_enabled {
        store
            .set_fuel(u64::MAX)
            .expect("fuel 引擎已开启 consume_fuel");
    }
    store.set_epoch_deadline(UNARMED_EPOCH_STEP);
    store.data_mut().disarm_epoch();
    bind_entry(store, fresh_stop(), InboundScope::default(), &[]);
}

fn prepare_call_entry(
    engine: &Engine,
    options: &WasmOptions,
    store: &mut Store<State>,
    stop: Arc<AtomicBool>,
    mut scope: InboundScope,
    inbound_handles: &[u64],
) -> EpochTimerGuard {
    let now = tokio::time::Instant::now();
    let effective_deadline_instant = options.resolve_deadline_instant(now, scope.deadline);
    // 将统一生效截止时刻写回 `InboundScope`，使出站传播与异步宿主等待共用同一期限。
    scope.deadline = effective_deadline_instant;
    let effective_deadline = effective_deadline_instant.map(|dl| dl.saturating_duration_since(now));

    if let Some(call_fuel) = options.fuel {
        store
            .set_fuel(call_fuel)
            .expect("fuel 引擎已开启 consume_fuel");
    }
    bind_entry(store, stop, scope, inbound_handles);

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
    EpochTimerGuard::new(tracker, effective_deadline_instant)
}

fn reset_after_entry(store: &mut Store<State>) {
    store.set_epoch_deadline(UNARMED_EPOCH_STEP);
    store.data_mut().unbind_entry();
}

async fn instantiate_slot_inner(
    slot_index: usize,
    engine: &Engine,
    fuel_enabled: bool,
    component: &Component,
    linker: &Linker<State>,
    policy: &WasiPolicy,
    shared_deps: &SharedSlotDeps,
) -> Result<SlotInner, OpenError> {
    shared_deps.registrations.reset_slot(slot_index);
    let wasi = policy.build_wasi_ctx()?;
    let state = State::new(slot_index, wasi, shared_deps.clone());
    let mut store = Store::new(engine, state);
    configure_new_store(&mut store, fuel_enabled);
    let guest = ZpfPlugin::instantiate_async(&mut store, component, linker)
        .await
        .map_err(|err| OpenError::new(status::INTERNAL, format!("实例化组件失败: {err}")))?;
    Ok(SlotInner { store, guest })
}

fn fresh_stop() -> Arc<AtomicBool> {
    Arc::new(AtomicBool::new(false))
}

fn bind_entry(
    store: &mut Store<State>,
    stop: Arc<AtomicBool>,
    scope: InboundScope,
    inbound_handles: &[u64],
) {
    store.data_mut().bind_entry(stop, scope, inbound_handles);
}
