//! C ABI 入口：把 [`Plugin`] 包装成 `zpf_abi` 的实例函数表。
//!
//! 本文件里所有 `extern "C"` 函数都遵守同样的规则：
//!
//! - **panic 不能穿过 FFI 边界**：函数体包在 `catch_unwind` 里；panic 以 `PLUGIN_FAULT` 完成对应的 `done`；
//! - **不阻塞**：入口只做解析、登记和 spawn，真正的处理在运行时的任务里；
//!   `stream_frame`、`stream_grant`、`cancel` 立即返回；
//! - **`done` 恰好调用一次**：见 [`crate::completion`]。
//!
//! # 运行时与 `destroy`
//!
//! - `create` 时如果当前线程处在 tokio 运行时里（静态链接、与宿主共享同一份 tokio），复用宿主运行时；
//!   否则按 `ZHostApi.worker_threads`（0 用 2）自建多线程运行时（动态库带着自己的一份 tokio 时就是这种情况）。
//! - `destroy` 先置 `closed`、完成并中止全部在途任务、终止全部流，再取闸门写锁
//!   （等正在进行的内核调用返回，之后不再有任何线程能调用内核），最后关闭自建运行时
//!   （`shutdown_timeout(2s)`）。因此 `destroy` 返回后不会再有线程调用内核。
//! - **共享宿主运行时时的限制**：被中止的任务要等调度器下一次轮询它们才会真正结束，
//!   `destroy` 无法等它们排空；它们此后既不能调用内核（闸门已关），也不会再被唤醒执行用户逻辑
//!   （只是 Future 被丢弃）。处理函数里正在执行的同步代码段（没有 `.await`）会在 `destroy` 返回后继续跑完。
//! - 如果 `destroy` 本身就在某个 tokio 运行时的上下文里被调用，关闭自建运行时的等待会放到一个临时线程上做
//!   （tokio 禁止在运行时上下文中阻塞式关闭运行时），调用方线程会被阻塞最多 2 秒。

use std::collections::HashMap;
use std::ffi::c_void;
use std::future::Future;
use std::marker::PhantomData;
use std::mem::size_of;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use futures_util::FutureExt;
use tokio::runtime::{Builder, Handle, Runtime};
use tokio::task::AbortHandle;
use zpf_abi::{
    status, StaticPlugin, ZBytes, ZCall, ZCompletion, ZFrame, ZHostApi, ZInstance, ZInstanceVTable,
    ZPluginEntry, ZStreamParams, ABI_MAJOR, ABI_MINOR,
};

use crate::completion::{CompletionCell, CompletionGuard};
use crate::error::{Error, Result};
use crate::host::{CallScope, HostContext, HostInner, CALL_SCOPE};
use crate::plugin::Plugin;
use crate::stream::{finish_provider, StreamEnd, StreamReceiver, StreamSender, StreamShared};
use crate::types::{Call, Codec, LogLevel, Metadata};
use crate::wire::{lock, panic_error, ParsedCall, RawCall, RawFrame};

/// 自建运行时关闭时最多等待多久。
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);
/// 自建运行时的线程数上限，防止配置里的离谱数值耗尽资源。
const MAX_WORKER_THREADS: usize = 256;
const DEFAULT_WORKER_THREADS: usize = 2;

// ---------------------------------------------------------------------------
// 测试用的 panic 注入
// ---------------------------------------------------------------------------

#[cfg(test)]
thread_local! {
    /// 测试开关：让当前线程上的入口函数在入口处 panic，用来验证 panic 不会穿过 FFI 边界。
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

// ---------------------------------------------------------------------------
// 在途任务表
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum TaskKey {
    /// 内核发起的调用（`invoke`、`stream_open`），键是 `call_id`，用于 `cancel`
    Call(u64),
    /// 生命周期回调（`init`、`start`、`stop`）
    Life(u64),
}

struct TaskEntry {
    cell: Arc<CompletionCell>,
    abort: AbortHandle,
    finished: Arc<AtomicBool>,
}

#[derive(Default)]
struct Tasks {
    map: Mutex<HashMap<TaskKey, TaskEntry>>,
    next_life: AtomicU64,
}

/// 任务结束（正常、panic、被中止、被运行时丢弃）时把自己从表里摘掉。
struct TaskCleanup {
    tasks: Arc<Tasks>,
    key: TaskKey,
    finished: Arc<AtomicBool>,
}

impl Drop for TaskCleanup {
    fn drop(&mut self) {
        // 先置标记再拿锁：登记方在插入之后会检查它，覆盖“任务在登记之前就结束了”的竞争
        self.finished.store(true, Ordering::SeqCst);
        let mut map = lock(&self.tasks.map);
        if map
            .get(&self.key)
            .is_some_and(|e| Arc::ptr_eq(&e.finished, &self.finished))
        {
            map.remove(&self.key);
        }
    }
}

impl Tasks {
    fn next_life_key(&self) -> TaskKey {
        TaskKey::Life(self.next_life.fetch_add(1, Ordering::Relaxed))
    }

    /// 在运行时里启动一个任务并登记，使 `cancel` 与 `destroy` 能找到它。
    ///
    /// 任何拒绝（实例已关闭、`call_id` 重复）都先以相应的错误完成 `guard` 对应的 `done`，再丢弃守卫。
    /// 返回 `false` 表示任务没有登记成功。
    fn spawn(
        self: &Arc<Self>,
        host: &HostInner,
        runtime: &Handle,
        key: TaskKey,
        guard: CompletionGuard,
        fut: impl Future<Output = ()> + Send + 'static,
    ) -> bool {
        let cell = guard.cell().clone();
        if host.is_closed() {
            cell.complete_err(&Error::unavailable("插件实例已经关闭"));
            return false;
        }
        let finished = Arc::new(AtomicBool::new(false));
        let cleanup = TaskCleanup {
            tasks: self.clone(),
            key,
            finished: finished.clone(),
        };
        // 不能持锁 spawn：运行时已经关闭时 Future 会在 spawn 内部被立即丢弃，清理逻辑要拿同一把锁
        let handle = runtime.spawn(async move {
            let _guard = guard;
            let _cleanup = cleanup;
            fut.await;
        });
        let mut map = lock(&self.map);
        // `destroy` 先置 `closed` 再取表：在持锁时再检查一次，要么被 `destroy` 清走，要么在这里被拒绝
        let rejected = if host.is_closed() {
            Some(Error::unavailable("插件实例已经关闭"))
        } else if map.contains_key(&key) {
            Some(Error::invalid_argument("call_id 已有未完成的调用"))
        } else {
            None
        };
        if let Some(err) = rejected {
            drop(map);
            // 先完成再中止：任务里的守卫随后发现完成权已被取走，什么也不做
            cell.complete_err(&err);
            handle.abort();
            return false;
        }
        map.insert(
            key,
            TaskEntry {
                cell,
                abort: handle.abort_handle(),
                finished: finished.clone(),
            },
        );
        // 任务可能在插入之前就已经结束了：它的清理没有找到表项，这里补做
        if finished.load(Ordering::SeqCst) {
            map.remove(&key);
        }
        true
    }

    /// 内核的 `cancel`：抢到完成权就以 `CANCELLED` 完成并中止任务。
    ///
    /// 完成权已经被取走的情况（处理函数刚好完成，或者流已经被接受）不中止任务：
    /// 前者马上就会结束，后者的生命周期由流自己决定。
    fn cancel(&self, call_id: u64) {
        let target = lock(&self.map)
            .get(&TaskKey::Call(call_id))
            .map(|e| (e.cell.clone(), e.abort.clone()));
        if let Some((cell, abort)) = target {
            if cell.complete_err(&Error::cancelled("调用被取消")) {
                abort.abort();
            }
        }
    }

    /// 实例销毁：以 `CANCELLED` 完成全部还在等待的 `done`，并中止所有任务。
    fn shutdown_all(&self) {
        let entries: Vec<TaskEntry> = lock(&self.map).drain().map(|(_, e)| e).collect();
        for entry in entries {
            entry
                .cell
                .complete_err(&Error::cancelled("插件实例已销毁，调用被取消"));
            entry.abort.abort();
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        lock(&self.map).len()
    }
}

// ---------------------------------------------------------------------------
// 实例
// ---------------------------------------------------------------------------

/// 实例的共享状态，任务里持有它的 `Arc`。
struct Shared<P: Plugin> {
    host: Arc<HostInner>,
    runtime: Handle,
    tasks: Arc<Tasks>,
    /// `init` 成功之后才有
    plugin: Mutex<Option<Arc<P>>>,
}

/// `ZInstance.this` 指向的对象。
///
/// 自建的运行时放在这里而不是 `Shared` 里：任务持有 `Shared`，如果最后一个引用恰好在运行时自己的线程上释放，
/// 会在运行时内部丢弃运行时，tokio 对此会 panic。
struct Instance<P: Plugin> {
    shared: Arc<Shared<P>>,
    owned_runtime: Option<Runtime>,
}

/// 运行一个用户的 Future，panic 转成 `PLUGIN_FAULT`。
async fn run_guarded<T>(fut: impl Future<Output = Result<T>>) -> Result<T> {
    match AssertUnwindSafe(fut).catch_unwind().await {
        Ok(result) => result,
        Err(payload) => Err(panic_error(&*payload)),
    }
}

fn complete_unit(cell: &CompletionCell, result: &Result<()>) {
    match result {
        Ok(()) => cell.complete_ok(&[], Codec::Raw),
        Err(err) => cell.complete_err(err),
    };
}

/// 拆开解析后的入站调用：处理函数看到的 [`Call`] 与要传播给出站调用的作用域。
fn split_call(parsed: ParsedCall) -> (u64, Call, Arc<CallScope>) {
    let ParsedCall {
        call_id,
        method,
        payload,
        codec,
        caller,
        origin_raw,
        origin,
        traceparent,
        headers,
        deadline,
        handles,
        object_id,
    } = parsed;
    let scope = Arc::new(CallScope {
        origin_raw,
        traceparent: traceparent.clone(),
        deadline,
    });
    let call = Call {
        method,
        payload,
        codec,
        meta: Metadata {
            caller,
            origin,
            traceparent,
            deadline,
            headers,
        },
        handles,
        object_id,
    };
    (call_id, call, scope)
}

impl<P: Plugin> Shared<P> {
    fn plugin(&self) -> Option<Arc<P>> {
        lock(&self.plugin).clone()
    }

    fn not_initialized() -> Error {
        Error::unavailable("插件尚未初始化")
    }

    fn init(self: &Arc<Self>, config: Bytes, cell: Arc<CompletionCell>) {
        let shared = self.clone();
        let guard = CompletionGuard::new(cell.clone());
        self.tasks.spawn(
            &self.host,
            &self.runtime,
            self.tasks.next_life_key(),
            guard,
            async move {
                let ctx = HostContext::new(shared.host.clone(), config);
                match run_guarded(P::init(&ctx)).await {
                    Ok(plugin) => {
                        let mut slot = lock(&shared.plugin);
                        if slot.is_some() {
                            drop(slot);
                            cell.complete_err(&Error::internal("插件被重复初始化"));
                        } else {
                            *slot = Some(Arc::new(plugin));
                            drop(slot);
                            cell.complete_ok(&[], Codec::Raw);
                        }
                    }
                    Err(err) => {
                        cell.complete_err(&err);
                    }
                }
            },
        );
    }

    fn lifecycle<F, Fut>(self: &Arc<Self>, cell: Arc<CompletionCell>, run: F)
    where
        F: FnOnce(Arc<P>) -> Fut + Send + 'static,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        let Some(plugin) = self.plugin() else {
            cell.complete_err(&Self::not_initialized());
            return;
        };
        let guard = CompletionGuard::new(cell.clone());
        self.tasks.spawn(
            &self.host,
            &self.runtime,
            self.tasks.next_life_key(),
            guard,
            async move {
                let result = run_guarded(run(plugin)).await;
                complete_unit(&cell, &result);
            },
        );
    }

    fn invoke(self: &Arc<Self>, raw: RawCall, cell: Arc<CompletionCell>) {
        let parsed = match raw.parse(&self.host) {
            Ok(parsed) => parsed,
            Err(err) => {
                cell.complete_err(&err);
                return;
            }
        };
        // 解析完就释放内核的缓冲，不必等到处理函数结束
        drop(raw);
        let Some(plugin) = self.plugin() else {
            cell.complete_err(&Self::not_initialized());
            return;
        };
        let (call_id, call, scope) = split_call(parsed);
        let host_ctx = HostContext::new(self.host.clone(), Bytes::new());
        let guard = CompletionGuard::new(cell.clone());
        self.tasks.spawn(
            &self.host,
            &self.runtime,
            TaskKey::Call(call_id),
            guard,
            async move {
                let result = run_guarded(CALL_SCOPE.scope(scope, async move {
                    if call.method == "$export_state" && call.object_id == 0 {
                        let bytes = plugin.export_state().await?;
                        Ok(crate::types::Reply::new(bytes, crate::types::Codec::Raw))
                    } else if call.method == "$import_state" && call.object_id == 0 {
                        plugin.import_state(call.payload).await?;
                        Ok(crate::types::Reply::new(
                            bytes::Bytes::new(),
                            crate::types::Codec::Raw,
                        ))
                    } else if call.method == crate::ext::HOOK_HANDLE_METHOD && call.object_id == 0 {
                        if let Some(reply) = host_ctx.try_dispatch_hook(&call).await? {
                            Ok(reply)
                        } else {
                            plugin.invoke(call).await
                        }
                    } else {
                        plugin.invoke(call).await
                    }
                }))
                .await;
                cell.complete_reply(result);
            },
        );
    }

    fn stream_open(
        self: &Arc<Self>,
        raw: RawCall,
        sid: u64,
        params: ZStreamParams,
        cell: Arc<CompletionCell>,
    ) {
        let parsed = match raw.parse(&self.host) {
            Ok(parsed) => parsed,
            Err(err) => {
                cell.complete_err(&err);
                return;
            }
        };
        drop(raw);
        let Some(plugin) = self.plugin() else {
            cell.complete_err(&Self::not_initialized());
            return;
        };
        let (shared, rx) = StreamShared::new(
            self.host.clone(),
            sid,
            params.initial_credit,
            params.max_frame_size as usize,
            Some(cell.clone()),
            false,
        );
        // 先登记流表再启动处理函数：接受之后内核可能立刻发来帧与额度
        if let Err(err) = self.host.insert_stream(sid, shared.clone()) {
            cell.complete_err(&err);
            return;
        }
        let (call_id, call, scope) = split_call(parsed);
        let guard = CompletionGuard::new(cell.clone());
        let stream = shared.clone();
        let spawned = self.tasks.spawn(
            &self.host,
            &self.runtime,
            TaskKey::Call(call_id),
            guard,
            async move {
                // 处理函数在接受之前就被中止（`cancel`、销毁）时，把没有用过的流摘出流表
                let _abandon = AbandonUnaccepted(stream.clone());
                let end = StreamEnd {
                    tx: StreamSender::new(stream.clone()),
                    rx: StreamReceiver::new(stream.clone(), rx),
                };
                let result =
                    run_guarded(CALL_SCOPE.scope(scope, plugin.open_stream(call, end))).await;
                finish_provider(&stream, &cell, result);
            },
        );
        if !spawned {
            self.host.remove_stream(&shared);
        }
    }
}

/// 丢弃时如果流还没有被接受就放弃它。
struct AbandonUnaccepted(Arc<StreamShared>);

impl Drop for AbandonUnaccepted {
    fn drop(&mut self) {
        if !self.0.is_accepted() {
            self.0.abandon();
        }
    }
}

impl<P: Plugin> Instance<P> {
    /// 销毁：见模块文档。
    fn destroy(self) {
        let Instance {
            shared,
            owned_runtime,
        } = self;
        // 1. 拒绝新的出站调用与新任务
        shared.host.close();
        // 2. 完成并中止在途任务
        shared.tasks.shutdown_all();
        // 3. 终止全部流：卡在额度上的发送端醒来，接收端读到错误
        shared
            .host
            .terminate_all_streams(&Error::cancelled("插件实例已销毁，流被取消"));
        // 4. 等正在进行的内核调用返回并永久关闭闸门：此后不再有任何线程调用内核
        shared.host.finalize();
        // 5. 释放插件对象（闸门已关，它的 Drop 里调用 HostContext 只会得到 Unavailable）
        let plugin = lock(&shared.plugin).take();
        drop(plugin);
        drop(shared);
        // 6. 关闭自建的运行时
        if let Some(runtime) = owned_runtime {
            shutdown_runtime(runtime);
        }
    }
}

fn shutdown_runtime(runtime: Runtime) {
    if Handle::try_current().is_ok() {
        // 处在运行时上下文里：`shutdown_timeout` 会 panic，改到临时线程上等
        let _ = std::thread::spawn(move || runtime.shutdown_timeout(SHUTDOWN_TIMEOUT)).join();
    } else {
        runtime.shutdown_timeout(SHUTDOWN_TIMEOUT);
    }
}

// ---------------------------------------------------------------------------
// extern "C" 入口
// ---------------------------------------------------------------------------

/// # Safety
///
/// `this` 必须是 `create` 交出的指针，且实例尚未 `destroy`。
/// ABI 约定 `destroy` 之后不再使用 `this`，且 `destroy` 与其他调用不并发，所以引用在调用期间有效。
unsafe fn instance<'a, P: Plugin>(this: *mut c_void) -> &'a Instance<P> {
    unsafe { &*this.cast::<Instance<P>>() }
}

/// 没有 `done` 的入口：panic 只被拦截。
fn guard_unit(f: impl FnOnce()) {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        maybe_inject_panic();
        f();
    }));
    drop(outcome);
}

/// 带 `done` 的入口：panic 以 `PLUGIN_FAULT` 完成它（如果还没有完成）。
fn guard_done(cell: &Arc<CompletionCell>, f: impl FnOnce()) {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        maybe_inject_panic();
        f();
    }));
    if let Err(payload) = outcome {
        cell.complete_err(&panic_error(&*payload));
    }
}

fn new_cell<P: Plugin>(this: *mut c_void, done: ZCompletion) -> Arc<CompletionCell> {
    // SAFETY: 见 `instance`。
    let inst = unsafe { instance::<P>(this) };
    CompletionCell::new(done, inst.shared.host.clone())
}

unsafe extern "C" fn ext_init<P: Plugin>(this: *mut c_void, mut config: ZBytes, done: ZCompletion) {
    let cell = new_cell::<P>(this, done);
    guard_done(&cell, || {
        let config = crate::wire::take_bytes(&mut config);
        // SAFETY: 见 `instance`。
        unsafe { instance::<P>(this) }
            .shared
            .init(config, cell.clone());
    });
    // panic 时 `config` 可能还没有被接管：`release` 幂等，补一次
    // SAFETY: `config` 的所有权已转移给我们，`release` 幂等。
    unsafe { config.release() };
}

unsafe extern "C" fn ext_start<P: Plugin>(this: *mut c_void, done: ZCompletion) {
    let cell = new_cell::<P>(this, done);
    guard_done(&cell, || {
        // SAFETY: 见 `instance`。
        unsafe { instance::<P>(this) }
            .shared
            .lifecycle(cell.clone(), |plugin| async move { plugin.start().await });
    });
}

unsafe extern "C" fn ext_stop<P: Plugin>(this: *mut c_void, done: ZCompletion) {
    let cell = new_cell::<P>(this, done);
    guard_done(&cell, || {
        // SAFETY: 见 `instance`。
        unsafe { instance::<P>(this) }
            .shared
            .lifecycle(cell.clone(), |plugin| async move { plugin.stop().await });
    });
}

unsafe extern "C" fn ext_invoke<P: Plugin>(this: *mut c_void, call: ZCall, done: ZCompletion) {
    // 先接管所有权：之后任何路径（解析失败、panic）都会释放内核的缓冲
    let raw = RawCall(call);
    let cell = new_cell::<P>(this, done);
    guard_done(&cell, || {
        // SAFETY: 见 `instance`。
        unsafe { instance::<P>(this) }
            .shared
            .invoke(raw, cell.clone());
    });
}

unsafe extern "C" fn ext_cancel<P: Plugin>(this: *mut c_void, call_id: u64) {
    guard_unit(|| {
        // SAFETY: 见 `instance`。
        unsafe { instance::<P>(this) }.shared.tasks.cancel(call_id);
    });
}

unsafe extern "C" fn ext_stream_open<P: Plugin>(
    this: *mut c_void,
    call: ZCall,
    sid: u64,
    params: ZStreamParams,
    done: ZCompletion,
) {
    let raw = RawCall(call);
    let cell = new_cell::<P>(this, done);
    guard_done(&cell, || {
        // SAFETY: 见 `instance`。
        unsafe { instance::<P>(this) }
            .shared
            .stream_open(raw, sid, params, cell.clone());
    });
}

unsafe extern "C" fn ext_stream_frame<P: Plugin>(this: *mut c_void, sid: u64, frame: ZFrame) {
    // 帧的所有权已经转移给我们：无论后面走哪条路径都会释放数据缓冲
    let raw = RawFrame(frame);
    guard_unit(|| {
        // SAFETY: 见 `instance`。
        let host = &unsafe { instance::<P>(this) }.shared.host;
        match raw.to_frame() {
            Ok(frame) => match host.stream(sid) {
                Some(stream) => stream.on_frame(frame),
                // 流已经结束或从未存在：迟到的帧是正常现象，丢弃即可
                None => host.log(LogLevel::Debug, &format!("丢弃发往未知流 {sid} 的帧")),
            },
            Err(err) => host.log(LogLevel::Warn, &format!("流 {sid} 收到无效的帧: {err}")),
        }
    });
}

unsafe extern "C" fn ext_stream_grant<P: Plugin>(this: *mut c_void, sid: u64, credit: u32) {
    guard_unit(|| {
        // SAFETY: 见 `instance`。
        let host = &unsafe { instance::<P>(this) }.shared.host;
        match host.stream(sid) {
            Some(stream) => stream.add_credit(credit),
            None => host.log(LogLevel::Debug, &format!("丢弃发往未知流 {sid} 的额度")),
        }
    });
}

unsafe extern "C" fn ext_destroy<P: Plugin>(this: *mut c_void) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `this` 来自 `create` 里的 `Box::into_raw`；`destroy` 只会被调用一次，
        // 之后内核不再使用 `this`（ABI 约定），所以这里可以取回所有权。
        let instance = unsafe { Box::from_raw(this.cast::<Instance<P>>()) };
        instance.destroy();
    }));
}

/// 每个插件类型一份的函数表。用关联常量而不是 `static`，因为 `static` 不能依赖泛型参数。
struct Vtable<P>(PhantomData<P>);

impl<P: Plugin> Vtable<P> {
    const TABLE: ZInstanceVTable = ZInstanceVTable {
        size: size_of::<ZInstanceVTable>(),
        init: ext_init::<P>,
        start: ext_start::<P>,
        stop: ext_stop::<P>,
        invoke: ext_invoke::<P>,
        cancel: ext_cancel::<P>,
        stream_open: ext_stream_open::<P>,
        stream_frame: ext_stream_frame::<P>,
        stream_grant: ext_stream_grant::<P>,
        destroy: ext_destroy::<P>,
        update_grants: None,
    };
}

/// `ZPluginEntry.create` 的泛型实现，供 [`entry_v1`] 与 [`static_plugin`] 取地址。
///
/// # Safety
///
/// `host` 必须指向有效的 `ZHostApi` 且在实例存活期间保持有效（ABI 约定）；`out` 必须可写。
pub unsafe extern "C" fn create<P: Plugin>(host: *const ZHostApi, out: *mut ZInstance) -> u32 {
    catch_unwind(AssertUnwindSafe(|| {
        maybe_inject_panic();
        // SAFETY: 参数约定同本函数的 Safety 说明。
        unsafe { create_inner::<P>(host, out) }
    }))
    .unwrap_or(status::PLUGIN_FAULT)
}

unsafe fn create_inner<P: Plugin>(host: *const ZHostApi, out: *mut ZInstance) -> u32 {
    if host.is_null() || out.is_null() {
        return status::INVALID_ARGUMENT;
    }
    // SAFETY: `host` 非空，调用方保证有效。
    let api = unsafe { &*host };
    if api.size < size_of::<ZHostApi>() {
        return status::INCOMPATIBLE;
    }
    // 复用宿主运行时，或者自建
    let (runtime, owned_runtime) = match Handle::try_current() {
        Ok(handle) => (handle, None),
        Err(_) => {
            let threads = match api.worker_threads {
                0 => DEFAULT_WORKER_THREADS,
                n => (n as usize).min(MAX_WORKER_THREADS),
            };
            match Builder::new_multi_thread()
                .worker_threads(threads)
                .thread_name("zpf-sdk-worker")
                .enable_all()
                .build()
            {
                Ok(rt) => (rt.handle().clone(), Some(rt)),
                Err(_) => return status::INTERNAL,
            }
        }
    };
    // SAFETY: `host` 有效且在实例存活期间保持有效；`destroy` 里先 `finalize` 再返回。
    let host = unsafe { HostInner::new(host) };
    let instance = Box::new(Instance::<P> {
        shared: Arc::new(Shared {
            host,
            runtime,
            tasks: Arc::new(Tasks::default()),
            plugin: Mutex::new(None),
        }),
        owned_runtime,
    });
    // SAFETY: `out` 非空且可写（调用方保证）；`Vtable::TABLE` 是常量表达式，`&` 被提升为 `'static`。
    unsafe {
        out.write(ZInstance {
            this: Box::into_raw(instance).cast::<c_void>(),
            vtable: &Vtable::<P>::TABLE,
        });
    }
    status::OK
}

fn entry_for<P: Plugin>() -> ZPluginEntry {
    ZPluginEntry {
        size: size_of::<ZPluginEntry>(),
        abi_major: ABI_MAJOR,
        abi_minor: ABI_MINOR,
        _pad: 0,
        create: create::<P>,
    }
}

/// 构造静态插件的描述（清单文本加入口）。
///
/// 是 `const fn`，可以直接初始化 `static`：
/// `pub static PLUGIN: StaticPlugin = static_plugin::<MyPlugin>(include_str!("../zpf.toml"));`
pub const fn static_plugin<P: Plugin>(manifest: &'static str) -> StaticPlugin {
    StaticPlugin {
        manifest,
        entry: ZPluginEntry {
            size: size_of::<ZPluginEntry>(),
            abi_major: ABI_MAJOR,
            abi_minor: ABI_MINOR,
            _pad: 0,
            create: create::<P>,
        },
    }
}

/// 动态库入口 `zpf_plugin_entry_v1` 的泛型实现：填写 `out` 并返回状态码。
/// 宏生成的导出函数只是调用它（泛型函数不能直接 `#[no_mangle]` 导出）。
///
/// # Safety
///
/// `out` 必须指向可写的 `ZPluginEntry`（可以是未初始化内存）。
pub unsafe extern "C" fn entry_v1<P: Plugin>(out: *mut ZPluginEntry) -> u32 {
    if out.is_null() {
        return status::INVALID_ARGUMENT;
    }
    // SAFETY: `out` 非空且可写（调用方保证）；用 `write` 避免丢弃未初始化的旧值。
    unsafe { out.write(entry_for::<P>()) };
    status::OK
}

#[cfg(test)]
pub(crate) fn task_count<P: Plugin>(this: *mut c_void) -> usize {
    // SAFETY: 测试里 `this` 来自 `create`，且尚未销毁。
    unsafe { instance::<P>(this) }.shared.tasks.len()
}

#[cfg(test)]
pub(crate) fn stream_count<P: Plugin>(this: *mut c_void) -> usize {
    // SAFETY: 同 `task_count`。
    unsafe { instance::<P>(this) }.shared.host.stream_count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::fake_kernel::{wait_until, Harness, Probe};

    /// 用线束的 `ZHostApi` 造一个 `HostInner`（只用到完成回调的闸门，不会调用 `api` 里的函数）。
    fn host_of(h: &Harness) -> Arc<HostInner> {
        // SAFETY: `h` 活得比返回的 `HostInner` 久（测试里先丢弃 `HostInner`），`api` 因此有效。
        unsafe { HostInner::new(h.api()) }
    }

    fn pending_cell(h: &Harness, host: &Arc<HostInner>) -> (Arc<Probe>, Arc<CompletionCell>) {
        let probe = h.probe();
        let cell = CompletionCell::new(probe.completion(), host.clone());
        (probe, cell)
    }

    #[test]
    fn 完成守卫_没有完成时丢弃以_internal_兜底() {
        let h = Harness::new("t.guard-drop@1.0.0", 0);
        let host = host_of(&h);
        let (probe, cell) = pending_cell(&h, &host);
        drop(CompletionGuard::new(cell));
        let out = probe.wait();
        assert_eq!(out.code, status::INTERNAL);
        assert!(out.text().contains("插件没有完成这次调用"));
        assert_eq!(probe.count(), 1);
    }

    #[test]
    fn 完成守卫_已经完成时丢弃不重复完成() {
        let h = Harness::new("t.guard-done@1.0.0", 0);
        let host = host_of(&h);
        let (probe, cell) = pending_cell(&h, &host);
        let guard = CompletionGuard::new(cell.clone());
        assert!(cell.complete_ok(b"ok", Codec::Raw));
        // 完成权只能被取走一次
        assert!(!cell.complete_ok(b"again", Codec::Raw));
        assert!(!cell.complete_err(&Error::internal("again")));
        drop(guard);
        assert_eq!(probe.count(), 1);
        assert_eq!(probe.wait().text(), "ok");
    }

    #[test]
    fn 完成守卫_闸门关闭后不再调用内核() {
        let h = Harness::new("t.guard-gate@1.0.0", 0);
        let host = host_of(&h);
        let (probe, cell) = pending_cell(&h, &host);
        host.finalize();
        // 完成权被取走（返回 true），但闸门已关，不会真的调用内核
        assert!(cell.complete_ok(b"x", Codec::Raw));
        assert_eq!(probe.count(), 0);
    }

    #[test]
    fn 任务被运行时丢弃时守卫兜底且任务表不残留() {
        let h = Harness::new("t.guard-rt-drop@1.0.0", 0);
        let host = host_of(&h);
        let tasks = Arc::new(Tasks::default());
        let rt = Builder::new_multi_thread()
            .worker_threads(1)
            .build()
            .unwrap();
        let handle = rt.handle().clone();
        // 运行时关闭之后 spawn 的任务会在 spawn 内部被立即丢弃，永远不会被轮询
        drop(rt);
        let (probe, cell) = pending_cell(&h, &host);
        let spawned = tasks.spawn(
            &host,
            &handle,
            TaskKey::Call(1),
            CompletionGuard::new(cell),
            std::future::pending::<()>(),
        );
        assert!(spawned);
        let out = probe.wait();
        assert_eq!(out.code, status::INTERNAL);
        assert_eq!(probe.count(), 1);
        wait_until("任务表清空", || tasks.len() == 0);
    }

    #[test]
    fn 实例关闭后_spawn_被拒绝并以_unavailable_完成() {
        let h = Harness::new("t.spawn-closed@1.0.0", 0);
        let host = host_of(&h);
        let tasks = Arc::new(Tasks::default());
        let rt = Builder::new_multi_thread()
            .worker_threads(1)
            .build()
            .unwrap();
        host.close();
        let (probe, cell) = pending_cell(&h, &host);
        let spawned = tasks.spawn(
            &host,
            rt.handle(),
            TaskKey::Call(1),
            CompletionGuard::new(cell),
            std::future::pending::<()>(),
        );
        assert!(!spawned);
        assert_eq!(probe.wait().code, status::UNAVAILABLE);
        assert_eq!(tasks.len(), 0);
    }

    #[test]
    fn 重复的_call_id_被拒绝而已有任务不受影响() {
        let h = Harness::new("t.spawn-dup@1.0.0", 0);
        let host = host_of(&h);
        let tasks = Arc::new(Tasks::default());
        let rt = Builder::new_multi_thread()
            .worker_threads(1)
            .build()
            .unwrap();
        let (first_probe, first_cell) = pending_cell(&h, &host);
        assert!(tasks.spawn(
            &host,
            rt.handle(),
            TaskKey::Call(1),
            CompletionGuard::new(first_cell),
            std::future::pending::<()>(),
        ));
        let (second_probe, second_cell) = pending_cell(&h, &host);
        assert!(!tasks.spawn(
            &host,
            rt.handle(),
            TaskKey::Call(1),
            CompletionGuard::new(second_cell),
            std::future::pending::<()>(),
        ));
        assert_eq!(second_probe.wait().code, status::INVALID_ARGUMENT);
        assert_eq!(first_probe.count(), 0, "已有任务没有被误伤");
        assert_eq!(tasks.len(), 1);

        tasks.cancel(1);
        assert_eq!(first_probe.wait().code, status::CANCELLED);
        assert_eq!(second_probe.count(), 1);
        wait_until("任务表清空", || tasks.len() == 0);
    }
}
