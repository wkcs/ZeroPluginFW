//! 插件 -> 内核方向：`HostState` 与 `ZHostApi` 里的 `extern "C"` 函数。
//!
//! 所有这些函数都由插件在任意线程调用，因此：
//!
//! - **panic 不能穿过 FFI 边界**：每个函数体都包在 `catch_unwind` 里。同步函数在 panic 时返回 `INTERNAL`；
//!   带 `done` 的函数在 panic 时以 `INTERNAL` 完成 `done`（`done` 必须恰好调用一次）。
//! - **`done` 恰好调用一次**：用 [`DoneCell`] 保证，执行任务、实例销毁清理、panic 兜底谁先到谁调用。
//! - **字符串参数是借用的**（`release == None`），只在函数返回前有效，需要保留就复制；
//!   按值传入的 `ZCall`、`ZFrame` 则转移了所有权，用 [`RawCall`]、[`RawFrame`] 包起来，任何路径都会释放。

use std::collections::HashMap;
use std::ffi::c_void;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use tokio::runtime::Handle;
use tokio_util::sync::CancellationToken;
use zpf_abi::{
    codec, ZBytes, ZCall, ZCompletion, ZFrame, ZHostApi, ZLoaderVTable, ZResult, ZStreamParams,
};

use super::completion::DoneCell;
use super::instance::{cancelled_result, PluginGate};
use super::stream_bridge::{self, StreamEntry, StreamSlot};
use super::{
    invalid, lock, zresult_err, zresult_internal, zresult_ok, zresult_reply, ParsedCall, RawCall,
    RawFrame,
};
use crate::error::{ErrorCode, Result, ZpfError};
use crate::host::{HostCtx, ServiceRef};
use crate::router::BindMode;
use crate::stream::StreamLimits;

/// 一个插件发起、尚未完成的出站调用（`invoke` 或 `open_stream` 的打开阶段）。
struct Outbound {
    cancel: CancellationToken,
    cell: Arc<DoneCell>,
}

/// 一个实例的宿主状态。`Arc<HostState>` 的原始指针就是 `ZHostApi.host`。
pub(crate) struct HostState {
    pub(crate) host: HostCtx,
    /// 宿主运行时：插件线程没有运行时上下文，出站调用与流桥接任务都 spawn 到这里
    pub(crate) runtime: Handle,
    pub(crate) plugin: PluginGate,
    /// `ZHostApi.plugin_id` 借用这段内存，所以必须活得和函数表一样久
    pub(crate) plugin_id: String,
    pub(crate) limits: StreamLimits,
    closed: AtomicBool,
    /// 全部出站调用与流的取消令牌的父令牌，实例销毁时一次性取消
    pub(crate) root: CancellationToken,
    calls: Mutex<HashMap<u64, Outbound>>,
    streams: Mutex<HashMap<u64, Arc<StreamEntry>>>,
}

impl HostState {
    pub(crate) fn new(host: HostCtx, runtime: Handle) -> Self {
        let plugin_id = host.plugin_id().to_string();
        let limits = host.stream_limits();
        Self {
            host,
            runtime,
            plugin: PluginGate::new(),
            plugin_id,
            limits,
            closed: AtomicBool::new(false),
            root: CancellationToken::new(),
            calls: Mutex::new(HashMap::new()),
            streams: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    fn ensure_open(&self) -> Result<()> {
        if self.is_closed() {
            Err(ZpfError::new(ErrorCode::Unavailable, "插件实例已经关闭"))
        } else {
            Ok(())
        }
    }

    /// 实例销毁的前半段：置 `closed`、取消出站调用与流，并**同步**以 `CANCELLED` 完成所有还在等待的 `done`。
    ///
    /// `closed` 必须先于取表置位，而插入出站调用时在持有表锁的情况下检查 `closed`：
    /// 于是任何出站调用要么被这里取走并完成，要么被拒绝，不会在 `destroy` 之后才完成 `done`。
    pub(crate) fn close_and_cancel_all(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.root.cancel();
        let calls: Vec<Outbound> = lock(&self.calls).drain().map(|(_, call)| call).collect();
        for call in calls {
            call.cancel.cancel();
            call.cell.complete_with(&self.plugin, || {
                cancelled_result("插件实例已销毁，调用被取消")
            });
        }
        // 流的取消令牌是 root 的子令牌，已经随之取消；桥接任务会自行结束并终止对端
        let streams = std::mem::take(&mut *lock(&self.streams));
        drop(streams);
    }

    fn insert_call(&self, call_id: u64, cell: &Arc<DoneCell>) -> Result<CancellationToken> {
        let mut calls = lock(&self.calls);
        self.ensure_open()?;
        if calls.contains_key(&call_id) {
            return Err(invalid(format!("call_id {call_id} 已有未完成的调用")));
        }
        let cancel = self.root.child_token();
        calls.insert(
            call_id,
            Outbound {
                cancel: cancel.clone(),
                cell: cell.clone(),
            },
        );
        Ok(cancel)
    }

    /// 只移除属于 `cell` 的那一项：`call_id` 被插件复用时不能误删后来者。
    fn remove_call(&self, call_id: u64, cell: &Arc<DoneCell>) {
        let mut calls = lock(&self.calls);
        if calls
            .get(&call_id)
            .is_some_and(|c| Arc::ptr_eq(&c.cell, cell))
        {
            calls.remove(&call_id);
        }
    }

    fn cancel_call(&self, call_id: u64) {
        let token = lock(&self.calls).get(&call_id).map(|c| c.cancel.clone());
        if let Some(token) = token {
            token.cancel();
        }
    }

    pub(crate) fn insert_stream(&self, sid: u64, entry: Arc<StreamEntry>) -> Result<()> {
        let mut streams = lock(&self.streams);
        self.ensure_open()?;
        if streams.contains_key(&sid) {
            return Err(invalid(format!("sid {sid} 已被占用")));
        }
        streams.insert(sid, entry);
        Ok(())
    }

    /// 只在表里的条目就是 `entry` 时才移除。
    pub(crate) fn remove_stream_entry(&self, sid: u64, entry: &Arc<StreamEntry>) {
        let mut streams = lock(&self.streams);
        if streams.get(&sid).is_some_and(|e| Arc::ptr_eq(e, entry)) {
            streams.remove(&sid);
        }
    }

    #[cfg(test)]
    pub(crate) fn stream_count(&self) -> usize {
        lock(&self.streams).len()
    }

    #[cfg(test)]
    pub(crate) fn call_count(&self) -> usize {
        lock(&self.calls).len()
    }

    fn stream(&self, sid: u64) -> Option<Arc<StreamEntry>> {
        lock(&self.streams).get(&sid).cloned()
    }
}

/// 出站调用的完成守卫：无论任务正常结束、panic 还是被运行时丢弃，`done` 都会被调用。
struct OutboundGuard {
    state: Arc<HostState>,
    call_id: u64,
    cell: Arc<DoneCell>,
}

impl OutboundGuard {
    /// 用 `make` 的结果完成。返回 `false` 表示完成权已被别人（实例销毁）拿走。
    fn finish(self, make: impl FnOnce() -> ZResult) -> bool {
        // 先从表里摘掉再完成：插件可能在 `done` 里立刻复用同一个 `call_id`
        self.state.remove_call(self.call_id, &self.cell);
        self.cell.complete_with(&self.state.plugin, make)
    }
}

impl Drop for OutboundGuard {
    fn drop(&mut self) {
        if self.cell.is_pending() {
            self.state.remove_call(self.call_id, &self.cell);
            self.cell.complete_with(&self.state.plugin, || {
                zresult_internal("宿主任务异常终止，调用未能完成")
            });
        }
    }
}

/// 遗留事项 I-4：下游的 `PluginFault` 不原样交给调用方插件，否则健康的中间插件会被误判为故障。
/// 转成可重试的 `Unavailable`，消息里注明来源。
pub(crate) fn translate_downstream(err: ZpfError) -> ZpfError {
    if err.code == ErrorCode::PluginFault {
        ZpfError {
            code: ErrorCode::Unavailable,
            message: format!("下游插件故障: {}", err.message),
            details: None,
            retryable: true,
            fatal: false,
        }
    } else {
        err
    }
}

// ---------------------------------------------------------------------------
// 取回宿主状态
// ---------------------------------------------------------------------------

/// # Safety
///
/// `host` 必须是创建实例时放进 `ZHostApi.host` 的 `Arc<HostState>` 原始指针，
/// 且实例仍然存活（ABI 约定：销毁之后插件不再调用宿主函数）。
unsafe fn state_ref<'a>(host: *mut c_void) -> &'a HostState {
    unsafe { &*host.cast::<HostState>() }
}

/// # Safety
///
/// 同 [`state_ref`]。
unsafe fn state_arc(host: *mut c_void) -> Arc<HostState> {
    let raw = host.cast::<HostState>().cast_const();
    // `Arc::into_raw` 的那一份引用计数留给 `NativeInstance::drop` 回收，这里另取一份
    unsafe {
        Arc::increment_strong_count(raw);
        Arc::from_raw(raw)
    }
}

// ---------------------------------------------------------------------------
// panic 防线
// ---------------------------------------------------------------------------

#[cfg(test)]
thread_local! {
    /// 测试开关：让当前线程上的宿主函数在入口处 panic，用来验证 panic 不会穿过 FFI 边界。
    static INJECT_PANIC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(crate) fn set_inject_panic(on: bool) {
    INJECT_PANIC.with(|flag| flag.set(on));
}

fn maybe_inject_panic() {
    #[cfg(test)]
    if INJECT_PANIC.with(std::cell::Cell::get) {
        panic!("测试注入的 panic");
    }
}

/// 同步且有返回值的宿主函数：错误转成失败结果，panic 转成 `INTERNAL`。
fn guard_result(name: &str, f: impl FnOnce() -> Result<ZResult>) -> ZResult {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        maybe_inject_panic();
        f()
    }));
    match outcome {
        Ok(Ok(result)) => result,
        Ok(Err(err)) => zresult_err(&err),
        Err(_) => {
            tracing::error!("宿主函数 {name} panic，已拦截");
            zresult_internal(&format!("宿主函数 {name} 内部错误"))
        }
    }
}

/// 没有返回值的宿主函数：panic 只记日志。
fn guard_unit(name: &str, f: impl FnOnce()) {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        maybe_inject_panic();
        f();
    }));
    if outcome.is_err() {
        tracing::error!("宿主函数 {name} panic，已拦截");
    }
}

/// 带 `done` 的宿主函数：错误与 panic 都会让 `done` 以相应的失败结果完成。
/// 如果 `f` 已经把 `cell` 交给了后台任务，兜底的完成是空操作（完成权已经不在这里）。
fn guard_done(name: &str, state: &HostState, cell: &Arc<DoneCell>, f: impl FnOnce() -> Result<()>) {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        maybe_inject_panic();
        f()
    }));
    match outcome {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            cell.complete_with(&state.plugin, || zresult_err(&err));
        }
        Err(_) => {
            tracing::error!("宿主函数 {name} panic，已拦截");
            cell.complete_with(&state.plugin, || {
                zresult_internal(&format!("宿主函数 {name} 内部错误"))
            });
        }
    }
}

// ---------------------------------------------------------------------------
// 参数解析
// ---------------------------------------------------------------------------

/// 把借用的 `ZBytes` 当作 UTF-8 字符串。
fn str_arg<'a>(bytes: &'a ZBytes, what: &str) -> Result<&'a str> {
    // SAFETY: 字符串参数是借用的，在宿主函数返回前有效；返回值的生命周期不会超过这次调用。
    let slice = unsafe { bytes.as_slice() };
    std::str::from_utf8(slice).map_err(|_| invalid(format!("{what} 不是 UTF-8")))
}

fn handle_payload(handle: u64) -> ZResult {
    zresult_ok(Bytes::copy_from_slice(&handle.to_le_bytes()), codec::RAW)
}

// ---------------------------------------------------------------------------
// ZHostApi 的各个函数
// ---------------------------------------------------------------------------

unsafe extern "C" fn host_register(host: *mut c_void, interface: ZBytes, attrs: ZBytes) -> ZResult {
    guard_result("register", || {
        // SAFETY: `host` 由我们在创建实例时放入，见 `state_ref`。
        let state = unsafe { state_ref(host) };
        state.ensure_open()?;
        let interface = str_arg(&interface, "interface")?;
        // SAFETY: 借用的缓冲，在本函数返回前有效。
        let items = super::decode_list(unsafe { attrs.as_slice() }, "attrs")?;
        if items.len() % 2 != 0 {
            return Err(invalid("attrs 的项数必须是偶数（键值成对）"));
        }
        let pairs: Vec<(&str, &str)> = items.chunks_exact(2).map(|kv| (kv[0], kv[1])).collect();
        let id = state.host.register(interface, &pairs)?;
        Ok(handle_payload(id))
    })
}

unsafe extern "C" fn host_register_anonymous(host: *mut c_void, token: u64) -> ZResult {
    guard_result("register_anonymous", || {
        // SAFETY: 同 `host_register`。
        let state = unsafe { state_ref(host) };
        state.ensure_open()?;
        // token 为 0、实例已经被路由回收等情况由路由给出错误
        let handle = state.host.register_anonymous(token)?;
        Ok(handle_payload(handle.0))
    })
}

unsafe extern "C" fn host_lookup_one(
    host: *mut c_void,
    req: ZBytes,
    selector: ZBytes,
    mode: u8,
) -> ZResult {
    guard_result("lookup_one", || {
        // SAFETY: 同 `host_register`。
        let state = unsafe { state_ref(host) };
        state.ensure_open()?;
        let req = str_arg(&req, "req")?;
        let selector = str_arg(&selector, "selector")?;
        let service = state
            .host
            .lookup_one(req, Some(selector), bind_mode(mode)?)?;
        Ok(handle_payload(service.0))
    })
}

fn bind_mode(mode: u8) -> Result<BindMode> {
    match mode {
        0 => Ok(BindMode::Rebindable),
        1 => Ok(BindMode::Sticky),
        other => Err(invalid(format!("未知的绑定模式 {other}"))),
    }
}

unsafe extern "C" fn host_lookup_all(host: *mut c_void, req: ZBytes, selector: ZBytes) -> ZResult {
    guard_result("lookup_all", || {
        // SAFETY: 同 `host_register`。
        let state = unsafe { state_ref(host) };
        state.ensure_open()?;
        let req = str_arg(&req, "req")?;
        let selector = str_arg(&selector, "selector")?;
        let set = state.host.lookup_all(req, Some(selector))?;
        // M1 只返回当前成员的 sticky 句柄快照（不支持 watch）
        let mut handles: Vec<ServiceRef> = Vec::new();
        for member in set.members() {
            match state.host.bind_member(&member) {
                Ok(handle) => handles.push(handle),
                Err(err) => {
                    // 回收已经创建的句柄，免得半途失败留下没人持有的句柄
                    for handle in handles {
                        let _ = state.host.release(handle);
                    }
                    return Err(err);
                }
            }
        }
        let mut payload = Vec::with_capacity(handles.len() * 8);
        for handle in &handles {
            payload.extend_from_slice(&handle.0.to_le_bytes());
        }
        Ok(zresult_ok(Bytes::from(payload), codec::RAW))
    })
}

unsafe extern "C" fn host_invoke(host: *mut c_void, handle: u64, call: ZCall, done: ZCompletion) {
    // 先把所有权接管下来：之后任何路径（解析失败、panic）都会释放缓冲、完成 `done`
    let call = RawCall(call);
    let cell = DoneCell::new(done);
    // SAFETY: 同 `host_register`。
    let state = unsafe { state_arc(host) };
    guard_done("invoke", &state, &cell, || {
        state.ensure_open()?;
        let parsed = call.parse()?;
        spawn_invoke(&state, handle, parsed, cell.clone())
    });
}

fn spawn_invoke(
    state: &Arc<HostState>,
    handle: u64,
    parsed: ParsedCall,
    cell: Arc<DoneCell>,
) -> Result<()> {
    let ParsedCall {
        call_id,
        method,
        payload,
        codec,
        opts,
    } = parsed;
    let cancel = state.insert_call(call_id, &cell)?;
    let guard = OutboundGuard {
        state: state.clone(),
        call_id,
        cell,
    };
    let task_state = state.clone();
    state.runtime.spawn(async move {
        let result = tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(ZpfError::new(ErrorCode::Cancelled, "调用被取消")),
            // 取消时丢弃这个 Future，路由会把取消传给提供者
            result = task_state.host.invoke(ServiceRef(handle), &method, payload, codec, opts) => result,
        };
        // 路由已经把应答里的句柄转给了本实例；如果应答没能交给插件（完成权已被实例销毁拿走、
        // 或实例已经销毁），这些句柄没有人知道，在这里回收，免得留在表里直到实例卸载
        let transferred = result
            .as_ref()
            .map(|reply| reply.handles.clone())
            .unwrap_or_default();
        let delivered = guard.finish(|| match result {
            Ok(reply) => zresult_reply(reply),
            Err(err) => zresult_err(&translate_downstream(err)),
        });
        if !delivered {
            for handle in transferred {
                let _ = task_state.host.release(ServiceRef(handle));
            }
        }
    });
    Ok(())
}

unsafe extern "C" fn host_cancel(host: *mut c_void, call_id: u64) {
    guard_unit("cancel", || {
        // SAFETY: 同 `host_register`。
        unsafe { state_ref(host) }.cancel_call(call_id);
    });
}

unsafe extern "C" fn host_open_stream(
    host: *mut c_void,
    handle: u64,
    call: ZCall,
    sid: u64,
    done: ZCompletion,
) {
    let call = RawCall(call);
    let cell = DoneCell::new(done);
    // SAFETY: 同 `host_register`。
    let state = unsafe { state_arc(host) };
    guard_done("open_stream", &state, &cell, || {
        state.ensure_open()?;
        // 插件分配奇数 sid；0 与偶数留给内核
        if sid.is_multiple_of(2) {
            return Err(invalid(format!("插件分配的 sid 必须是奇数，收到 {sid}")));
        }
        let parsed = call.parse()?;
        spawn_open_stream(&state, handle, parsed, sid, cell.clone())
    });
}

fn spawn_open_stream(
    state: &Arc<HostState>,
    handle: u64,
    parsed: ParsedCall,
    sid: u64,
    cell: Arc<DoneCell>,
) -> Result<()> {
    let ParsedCall {
        call_id,
        method,
        payload,
        codec,
        opts,
    } = parsed;
    // 先登记流表：插件拿到 `done` 之前不会发帧，但登记在前可以让重复 sid 立刻被拒绝
    let (entry, from_plugin) = StreamEntry::new(state, None);
    state.insert_stream(sid, entry.clone())?;
    let slot = StreamSlot::new(state.clone(), sid, entry.clone());
    let cancel = state.insert_call(call_id, &cell)?;
    let guard = OutboundGuard {
        state: state.clone(),
        call_id,
        cell,
    };
    let task_state = state.clone();
    state.runtime.spawn(async move {
        let opened = tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(ZpfError::new(ErrorCode::Cancelled, "打开流被取消")),
            opened = task_state.host.open_stream(ServiceRef(handle), &method, payload, codec, opts) => opened,
        };
        let end = match opened {
            Ok(end) => end,
            Err(err) => {
                // 先回收流表条目再完成：插件收到失败后立刻复用同一个 sid 不能被当成重复
                drop(slot);
                guard.finish(|| zresult_err(&translate_downstream(err)));
                return;
            }
        };
        entry.set_credit(end.rx.credit_handle());
        let params = ZStreamParams {
            initial_credit: task_state.limits.initial_credit,
            max_frame_size: u32::try_from(task_state.limits.max_frame_size).unwrap_or(u32::MAX),
        };
        // 先让插件知道流已经建立，再开始搬运帧：插件在拿到 `done` 之前不一定认识这个 sid
        let completed = guard.finish(|| {
            zresult_ok(Bytes::copy_from_slice(&params.to_le_bytes()), codec::RAW)
        });
        if completed && !task_state.is_closed() {
            stream_bridge::spawn(task_state, sid, end, entry, from_plugin, slot, true);
        }
        // 否则 `end` 与 `slot` 在这里丢弃：对端得到“对端离开”的取消，流表条目被回收
    });
    Ok(())
}

unsafe extern "C" fn host_stream_frame(host: *mut c_void, sid: u64, frame: ZFrame) {
    // 帧的所有权已经转移给我们：无论后面走哪条路径都会释放数据缓冲
    let frame = RawFrame(frame);
    guard_unit("stream_frame", || {
        // SAFETY: 同 `host_register`。
        let state = unsafe { state_ref(host) };
        match state.stream(sid) {
            Some(entry) => entry.push_from_plugin(frame.to_frame()),
            // 流已经结束或从未存在：迟到的帧是正常现象，丢弃即可
            None => tracing::debug!("丢弃发往未知流 {sid} 的帧"),
        }
    });
}

unsafe extern "C" fn host_stream_grant(host: *mut c_void, sid: u64, credit: u32) {
    guard_unit("stream_grant", || {
        // SAFETY: 同 `host_register`。
        let state = unsafe { state_ref(host) };
        match state.stream(sid) {
            Some(entry) => entry.grant(credit),
            None => tracing::debug!("丢弃发往未知流 {sid} 的额度"),
        }
    });
}

unsafe extern "C" fn host_release_handle(host: *mut c_void, handle: u64) -> ZResult {
    guard_result("release_handle", || {
        // SAFETY: 同 `host_register`。
        let state = unsafe { state_ref(host) };
        state.host.release(ServiceRef(handle))?;
        Ok(ZResult::ok(ZBytes::EMPTY, codec::RAW))
    })
}

unsafe extern "C" fn host_register_loader(
    host: *mut c_void,
    kind: ZBytes,
    this: *mut c_void,
    vtable: *const ZLoaderVTable,
) -> ZResult {
    guard_result("register_loader", || {
        // SAFETY: 同 `host_register`；`kind` 是借用的（`release == None`），不要对它调用 `release`。
        let state = unsafe { state_ref(host) };
        state.ensure_open()?;
        let kind = str_arg(&kind, "kind")?;
        state
            .host
            .loaders()
            .register(state.host.instance_id(), kind, this, vtable)?;
        Ok(ZResult::ok(ZBytes::EMPTY, codec::RAW))
    })
}

unsafe extern "C" fn host_unregister(host: *mut c_void, registration: u64) -> ZResult {
    guard_result("unregister", || {
        // SAFETY: 同 `host_register`。
        let state = unsafe { state_ref(host) };
        state.ensure_open()?;
        state.host.unregister(registration)?;
        Ok(ZResult::ok(ZBytes::EMPTY, codec::RAW))
    })
}

unsafe extern "C" fn host_log(host: *mut c_void, level: u32, message: ZBytes) {
    guard_unit("log", || {
        // SAFETY: 同 `host_register`；`message` 是借用的，在返回前有效。
        let state = unsafe { state_ref(host) };
        let message = String::from_utf8_lossy(unsafe { message.as_slice() });
        if let Some(detail) = message.strip_prefix("[audit:dangerous-option] ") {
            state
                .host
                .emit_audit(crate::kernel::AuditEvent::DangerousOption(
                    detail.to_string(),
                ));
        }
        let plugin = state.plugin_id.as_str();
        match level {
            0 => tracing::trace!(target: "zpf::plugin", plugin, "{message}"),
            1 => tracing::debug!(target: "zpf::plugin", plugin, "{message}"),
            2 => tracing::info!(target: "zpf::plugin", plugin, "{message}"),
            3 => tracing::warn!(target: "zpf::plugin", plugin, "{message}"),
            _ => tracing::error!(target: "zpf::plugin", plugin, "{message}"),
        }
    });
}

/// 构造一份 `ZHostApi`。`host` 是 `Arc<HostState>` 的原始指针；
/// `plugin_id` 借用 `HostState.plugin_id`，随 `HostState` 存活。
pub(crate) fn build_host_api(host: *mut c_void, plugin_id: &str, worker_threads: u32) -> ZHostApi {
    ZHostApi {
        size: std::mem::size_of::<ZHostApi>(),
        host,
        plugin_id: ZBytes::borrowed(plugin_id.as_bytes()),
        worker_threads,
        _pad: 0,
        register: host_register,
        register_anonymous: host_register_anonymous,
        lookup_one: host_lookup_one,
        lookup_all: host_lookup_all,
        invoke: host_invoke,
        cancel: host_cancel,
        open_stream: host_open_stream,
        stream_frame: host_stream_frame,
        stream_grant: host_stream_grant,
        release_handle: host_release_handle,
        log: host_log,
        register_loader: host_register_loader,
        unregister: host_unregister,
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::c_void;
    use std::sync::Arc;

    use zpf_abi::{codec, status, ZBytes, ZInstance, ZLoadRequest, ZLoaderVTable};

    use super::super::NativeResult;
    use super::{build_host_api, HostState};
    use crate::host::HostCtx;
    use crate::loader::LoaderTable;
    use crate::manifest::Manifest;
    use crate::registry::Registry;
    use crate::router::{Caller, Router};
    use crate::slot::InstanceId;
    use crate::stream::StreamLimits;
    use crate::testutil::manifest_toml;

    unsafe extern "C" fn unused_load(
        _this: *mut c_void,
        _req: *const ZLoadRequest,
        _out: *mut ZInstance,
    ) -> u32 {
        status::OK
    }

    static LOADER_VT: ZLoaderVTable = ZLoaderVTable {
        size: std::mem::size_of::<ZLoaderVTable>(),
        load: unused_load,
    };

    /// 直接拿 `build_host_api` 造出的函数表。`host_raw` 是多出来的那份 `Arc`，丢弃时收回。
    struct Fixture {
        table: Arc<LoaderTable>,
        state: Arc<HostState>,
        api: zpf_abi::ZHostApi,
        host_raw: *const HostState,
        _rt: tokio::runtime::Runtime,
    }

    impl Fixture {
        fn new() -> Self {
            let table = Arc::new(LoaderTable::new());
            let registry = Arc::new(Registry::new());
            let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
            let router = Arc::new(Router::new(registry.clone(), StreamLimits::default(), tx));
            let manifest = Arc::new(
                Manifest::parse(&manifest_toml("test.loader", "1.0.0", ""), "t.toml").unwrap(),
            );
            let host = HostCtx::new(
                Caller {
                    plugin: manifest.identity(),
                    instance: InstanceId::next(),
                },
                manifest,
                registry,
                router,
            )
            .with_loaders(table.clone());
            let rt = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            let state = Arc::new(HostState::new(host, rt.handle().clone()));
            let host_raw = Arc::into_raw(state.clone());
            let api = build_host_api(host_raw.cast_mut().cast::<c_void>(), &state.plugin_id, 0);
            Self {
                table,
                state,
                api,
                host_raw,
                _rt: rt,
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            // SAFETY: `host_raw` 来自 `Arc::into_raw`，这里收回放进函数表的那一份。
            unsafe { drop(Arc::from_raw(self.host_raw)) };
        }
    }

    fn text(result: &NativeResult) -> String {
        String::from_utf8_lossy(&result.payload).into_owned()
    }

    /// 走 `ZHostApi.register_loader` 函数指针，不经过 `LoaderTable::register`。
    fn register(
        fix: &Fixture,
        kind: &[u8],
        this: *mut c_void,
        vtable: *const ZLoaderVTable,
    ) -> NativeResult {
        let kind = ZBytes::borrowed(kind);
        assert!(kind.release.is_none());
        // SAFETY: `api.host` 是本夹具放进去的 `HostState`，调用期间仍然存活。
        NativeResult::from_raw(unsafe {
            (fix.api.register_loader)(fix.api.host, kind, this, vtable)
        })
    }

    #[test]
    fn register_loader_rejects_blank_kind() {
        let fix = Fixture::new();
        let this = std::ptr::null_mut();
        for kind in [b"".as_slice(), b"   ".as_slice(), b" \t\n".as_slice()] {
            let result = register(&fix, kind, this, &LOADER_VT);
            assert_eq!(
                result.code,
                status::INVALID_ARGUMENT,
                "{kind:?} {}",
                text(&result)
            );
        }
        assert!(fix.table.get("").is_none());
    }

    #[test]
    fn register_loader_rejects_duplicate_kind() {
        let fix = Fixture::new();
        let mut token = 1u8;
        let this = &mut token as *mut u8 as *mut c_void;
        let first = register(&fix, b"wasm", this, &LOADER_VT);
        assert_eq!(first.code, status::OK, "{}", text(&first));
        let second = register(&fix, b"wasm", this, &LOADER_VT);
        assert_eq!(second.code, status::INVALID_ARGUMENT, "{}", text(&second));
        assert!(
            text(&second).contains("wasm"),
            "重复登记的消息应带上 kind: {}",
            text(&second)
        );
    }

    #[test]
    fn register_loader_rejects_null_or_short_vtable() {
        let fix = Fixture::new();
        let this = std::ptr::null_mut();
        let null = register(&fix, b"wasm", this, std::ptr::null());
        assert_eq!(null.code, status::INCOMPATIBLE, "{}", text(&null));

        let short = ZLoaderVTable {
            size: 1,
            load: unused_load,
        };
        let short_result = register(&fix, b"js", this, &short);
        assert_eq!(
            short_result.code,
            status::INCOMPATIBLE,
            "{}",
            text(&short_result)
        );
        assert!(fix.table.get("wasm").is_none());
        assert!(fix.table.get("js").is_none());
    }

    #[test]
    fn register_loader_keeps_a_borrowed_kind_and_stores_the_vtable() {
        let fix = Fixture::new();
        let raw = *b"wasm";
        let kind = ZBytes {
            ptr: raw.as_ptr(),
            len: raw.len(),
            owner: std::ptr::null_mut(),
            release: None,
        };
        let mut token = 7u8;
        let this = &mut token as *mut u8 as *mut c_void;
        // SAFETY: 同 `register`。`kind` 是借用的，实现不得对它调用 `release`。
        let result = NativeResult::from_raw(unsafe {
            (fix.api.register_loader)(fix.api.host, kind, this, &LOADER_VT)
        });
        assert_eq!(result.code, status::OK, "{}", text(&result));
        assert_eq!(result.codec, codec::RAW);
        assert!(result.payload.is_empty(), "成功结果应是空的 RAW");
        assert_eq!(&raw, b"wasm", "借用的 kind 在返回后仍然可读");
        let registration = fix.table.get("wasm").expect("应当登记进 HostState 上的表");
        assert!(std::ptr::eq(registration.vtable, &LOADER_VT));
        assert_eq!(registration.this, this);
    }

    #[test]
    fn register_loader_on_a_closed_host_is_unavailable() {
        let fix = Fixture::new();
        fix.state.close_and_cancel_all();
        let result = register(&fix, b"wasm", std::ptr::null_mut(), &LOADER_VT);
        assert_eq!(result.code, status::UNAVAILABLE, "{}", text(&result));
        assert!(fix.table.get("wasm").is_none());
    }
}
