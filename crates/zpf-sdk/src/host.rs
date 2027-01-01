//! 插件 -> 内核方向：对 `ZHostApi` 的受保护访问，以及面向插件代码的 [`HostContext`]。
//!
//! # 为什么需要“闸门”
//!
//! `ZHostApi` 的指针只在实例存活期间有效，而插件的任务可能跑在任意线程上（甚至是宿主共享的运行时里，
//! 没法等它们全部退出）。ABI 要求 `destroy` 返回之后不再调用内核，所以所有对内核的调用
//! （`ZHostApi` 的各函数，以及完成回调 `ZCompletion::complete`）都先通过 [`HostInner::enter`]
//! 取得闸门的读锁；`destroy` 在最后取写锁，等正在进行的调用返回后把闸门永久关闭。
//! 这样不论还有多少任务在运行，`destroy` 返回之后都不会再碰内核。

use std::any::Any;
use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::{offset_of, size_of};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, RwLockReadGuard, TryLockError, Weak};

use bytes::Bytes;
use tokio::sync::oneshot;
use tokio::time::Instant;
use zpf_abi::handle::BORROW_FLAG;
use zpf_abi::{status, ZBytes, ZCall, ZCompletion, ZHostApi, ZLoaderVTable, ZResult};

use crate::error::{Error, Result};
use crate::stream::{StreamEnd, StreamShared};
use crate::types::{Arg, BindMode, Codec, Handle, InvokeOpts, LogLevel, Reply, ServiceRef};
use crate::wire::{encode_handles, encode_list, le_u64, lock, take_reply, take_result};

// ---------------------------------------------------------------------------
// 入站调用的上下文（task_local）
// ---------------------------------------------------------------------------

/// 入站调用传播给出站调用的信息。
pub(crate) struct CallScope {
    /// 入站 `origin` 的原始编码，出站时逐字节回传（内核会追加调用方）
    pub(crate) origin_raw: Bytes,
    pub(crate) traceparent: Option<String>,
    pub(crate) deadline: Option<Instant>,
}

tokio::task_local! {
    /// 处理函数的 Future 在这个作用域里运行，`HostContext::invoke` 自动读取。
    /// 注意：`tokio::spawn` 出去的子任务不会继承它，需要时请在子任务里重新 `scope`（或不依赖传播）。
    pub(crate) static CALL_SCOPE: Arc<CallScope>;
}

fn current_scope() -> Option<Arc<CallScope>> {
    CALL_SCOPE.try_with(Arc::clone).ok()
}

/// 出站调用要填进 `ZCall` 的元数据。
pub(crate) struct OutMeta {
    origin: Bytes,
    traceparent: String,
    headers: Vec<u8>,
    deadline_ms: u64,
}

impl OutMeta {
    /// 合并入站作用域与调用选项：
    /// origin 原样回传；traceparent 显式指定优先；deadline 取两者中较早的，换算成剩余毫秒。
    pub(crate) fn new(opts: &InvokeOpts) -> Self {
        let scope = current_scope();
        let origin = scope
            .as_ref()
            .map(|s| s.origin_raw.clone())
            .unwrap_or_default();
        let traceparent = opts
            .traceparent
            .clone()
            .or_else(|| scope.as_ref().and_then(|s| s.traceparent.clone()))
            .unwrap_or_default();
        let inbound_deadline = scope.as_ref().and_then(|s| s.deadline);
        let deadline = match (inbound_deadline, opts.deadline) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        // 0 表示“未显式指定 deadline”，DEADLINE_NONE 表示“显式豁免默认 deadline”；
        // 已经到期或不足 1ms 的剩余时间向上取 1，且避开 DEADLINE_NONE 哨兵值。
        let deadline_ms = match deadline {
            Some(d) => {
                let remaining = d.saturating_duration_since(Instant::now()).as_millis();
                u64::try_from(remaining)
                    .unwrap_or(zpf_abi::DEADLINE_NONE - 1)
                    .clamp(1, zpf_abi::DEADLINE_NONE - 1)
            }
            None if opts.no_deadline => zpf_abi::DEADLINE_NONE,
            None => 0,
        };
        let headers = encode_list(
            opts.headers
                .iter()
                .flat_map(|(k, v)| [k.as_bytes(), v.as_bytes()]),
        );
        Self {
            origin,
            traceparent,
            headers,
            deadline_ms,
        }
    }

    /// 构造借用形式的 `ZCall`。借用的缓冲必须活过随后对内核的调用（内核在返回前就复制了）。
    /// `handles` 是已编码的句柄参数（见 [`encode_args`]）。
    pub(crate) fn zcall<'a>(
        &'a self,
        call_id: u64,
        method: &'a str,
        payload: &'a Bytes,
        codec: Codec,
        handles: &'a [u8],
    ) -> ZCall {
        ZCall {
            call_id,
            method: ZBytes::borrowed(method.as_bytes()),
            payload: ZBytes::borrowed(payload),
            codec: codec.to_u8(),
            _pad: [0; 7],
            // 插件发起时 `caller` 被内核忽略
            caller: ZBytes::EMPTY,
            origin: ZBytes::borrowed(&self.origin),
            traceparent: ZBytes::borrowed(self.traceparent.as_bytes()),
            headers: ZBytes::borrowed(&self.headers),
            handles: ZBytes::borrowed(handles),
            deadline_ms: self.deadline_ms,
            // 目标由句柄决定，内核忽略插件填写的值
            object_id: 0,
        }
    }
}

/// 把出站调用的句柄参数编码成 `ZCall.handles`：`own` 解除 `Drop` 释放（所有权交给内核），
/// `borrow` 置位最高位。
fn encode_args(args: Vec<Arg<'_>>) -> Vec<u8> {
    encode_handles(args.into_iter().map(|arg| match arg {
        Arg::Own(handle) => handle.into_wire(),
        Arg::Borrow(handle) => handle.id() | BORROW_FLAG,
    }))
}

// ---------------------------------------------------------------------------
// 出站完成表
// ---------------------------------------------------------------------------

/// 出站调用（或打开流）的成功结果。句柄已经收养，没有人接手时随之释放。
pub(crate) struct Outbound {
    pub(crate) payload: Bytes,
    pub(crate) codec: u8,
    pub(crate) handles: Vec<Handle>,
}

type OutcomeTx = oneshot::Sender<Result<Outbound>>;

struct OutboundEntry {
    tx: OutcomeTx,
    /// 收养应答里的句柄用；实例已经不在时句柄由内核在卸载时回收
    host: Weak<HostInner>,
}

fn outbound_table() -> &'static Mutex<HashMap<usize, OutboundEntry>> {
    static TABLE: OnceLock<Mutex<HashMap<usize, OutboundEntry>>> = OnceLock::new();
    TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

static NEXT_OUTBOUND_KEY: AtomicUsize = AtomicUsize::new(1);

/// 登记一次出站调用的等待端，返回（键，接收端）。
///
/// `ZCompletion.ctx` 放的是这个键而不是指针：即使内核有 bug 重复完成，也只是查不到表项，
/// 不会造成释放后使用。键单调递增，不复用。
pub(crate) fn outbound_register(
    host: &Arc<HostInner>,
) -> (usize, oneshot::Receiver<Result<Outbound>>) {
    let (tx, rx) = oneshot::channel();
    let key = NEXT_OUTBOUND_KEY.fetch_add(1, Ordering::Relaxed);
    lock(outbound_table()).insert(
        key,
        OutboundEntry {
            tx,
            host: Arc::downgrade(host),
        },
    );
    (key, rx)
}

pub(crate) fn outbound_unregister(key: usize) {
    // 在锁外丢弃发送端
    let removed = lock(outbound_table()).remove(&key);
    drop(removed);
}

/// 交给内核的完成回调。
unsafe extern "C" fn outbound_complete(ctx: *mut c_void, result: ZResult) {
    // 无论如何先接管结果缓冲：复制并释放，重复完成也不会泄漏内核的内存
    let (outcome, ids) = take_reply(result);
    // panic 不能穿过 FFI 边界回到内核里
    let _ = catch_unwind(AssertUnwindSafe(move || {
        let entry = lock(outbound_table()).remove(&(ctx as usize));
        let Some(entry) = entry else {
            // 重复完成：内核的 bug，句柄不是这次交给我们的，不能碰
            return;
        };
        let handles: Vec<Handle> = match entry.host.upgrade() {
            Some(host) => ids
                .into_iter()
                .map(|id| Handle::adopt(host.clone(), id))
                .collect(),
            None => Vec::new(),
        };
        // 失败结果里的句柄、等待方已经离开（调用被取消）时送不出去的句柄，都在这里随丢弃而释放
        let _ = entry.tx.send(outcome.map(|(payload, codec)| Outbound {
            payload,
            codec,
            handles,
        }));
    }));
}

pub(crate) fn outbound_completion(key: usize) -> ZCompletion {
    ZCompletion {
        ctx: key as *mut c_void,
        complete: outbound_complete,
    }
}

// ---------------------------------------------------------------------------
// HostInner
// ---------------------------------------------------------------------------

struct ApiPtr(*const ZHostApi);

// SAFETY: `ZHostApi` 只含函数指针与不透明指针，ABI 约定内核保证它在实例存活期间有效且可以跨线程使用
// （`ZHostApi: Send + Sync`）；是否仍然存活由 `HostInner` 的闸门控制。
unsafe impl Send for ApiPtr {}
unsafe impl Sync for ApiPtr {}

type RegisterLoaderFn =
    unsafe extern "C" fn(*mut c_void, ZBytes, *mut c_void, *const ZLoaderVTable) -> ZResult;

type UnregisterFn = unsafe extern "C" fn(*mut c_void, u64) -> ZResult;

/// 一个插件实例与内核之间的全部共享状态。
pub(crate) struct HostInner {
    api: ApiPtr,
    pub(crate) plugin_id: String,
    /// `destroy` 已经开始：拒绝新的出站调用与新流
    closed: AtomicBool,
    /// 闸门：`true` 表示已经永久关闭（`destroy` 完成）。读锁期间可以安全使用 `api`。
    gate: RwLock<bool>,
    next_call_id: AtomicU64,
    /// 插件分配奇数 sid：1、3、5……
    next_sid: AtomicU64,
    streams: Mutex<HashMap<u64, Arc<StreamShared>>>,
    /// 实例级 Hook 回调分发表（由 `HostContext::register_hook_handler` 登记，入站 `zpf-hook-handle` 自动分发）。
    hook_dispatcher: crate::ext::HookDispatcher,
    /// 契约特性下的对象表。同一个实例只有这一张，token 从 1 递增。
    #[cfg(feature = "contract")]
    object_table: OnceLock<Arc<dyn Any + Send + Sync>>,
}

impl HostInner {
    /// # Safety
    ///
    /// `api` 必须指向有效的 `ZHostApi`，且在随后的 `finalize` 返回之前保持有效。
    pub(crate) unsafe fn new(api: *const ZHostApi) -> Arc<Self> {
        // SAFETY: 调用方保证 `api` 有效；`plugin_id` 是借用的 UTF-8，这里立即复制。
        let plugin_id =
            String::from_utf8_lossy(unsafe { (*api).plugin_id.as_slice() }).into_owned();
        Arc::new(Self {
            api: ApiPtr(api),
            plugin_id,
            closed: AtomicBool::new(false),
            gate: RwLock::new(false),
            next_call_id: AtomicU64::new(1),
            next_sid: AtomicU64::new(1),
            streams: Mutex::new(HashMap::new()),
            hook_dispatcher: crate::ext::HookDispatcher::default(),
            #[cfg(feature = "contract")]
            object_table: OnceLock::new(),
        })
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// 标记 `destroy` 开始。之后新的出站调用被拒绝。
    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }

    /// 永久关闭闸门：等正在进行的内核调用返回，之后所有 `with_gate`/`with_api` 都返回 `None`。
    pub(crate) fn finalize(&self) {
        let mut guard = self
            .gate
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = true;
    }

    /// 取得闸门读锁；已关闭或 `destroy` 正在等写锁时返回 `None`。
    ///
    /// 用 `try_read` 而不是 `read`：`destroy` 在等写锁时，新的访问者宁可放弃也不要排队，
    /// 这样即使内核在一次回调里重入插件，也不会因为写者优先而死锁。
    fn enter(&self) -> Option<RwLockReadGuard<'_, bool>> {
        let guard = match self.gate.try_read() {
            Ok(g) => g,
            Err(TryLockError::Poisoned(p)) => p.into_inner(),
            Err(TryLockError::WouldBlock) => return None,
        };
        if *guard {
            None
        } else {
            Some(guard)
        }
    }

    /// 在闸门打开期间执行 `f`（用于完成回调）。不检查 `closed`：
    /// `destroy` 开始之后，在途调用仍然要以 `CANCELLED` 完成。
    pub(crate) fn with_gate<R>(&self, f: impl FnOnce() -> R) -> Option<R> {
        let guard = self.enter()?;
        let r = f();
        drop(guard);
        Some(r)
    }

    /// 在闸门打开且实例未关闭时调用内核；否则返回 `None`。
    pub(crate) fn with_api<R>(&self, f: impl FnOnce(&ZHostApi) -> R) -> Option<R> {
        if self.is_closed() {
            return None;
        }
        let guard = self.enter()?;
        // SAFETY: 闸门读锁期间 `finalize` 取不到写锁，`new` 的调用方保证 `api` 在 `finalize` 返回前有效。
        let api = unsafe { &*self.api.0 };
        let r = f(api);
        drop(guard);
        Some(r)
    }

    fn closed_error() -> Error {
        Error::unavailable("插件实例已经关闭")
    }

    // ----- 同步函数 -----

    fn call_sync(&self, f: impl FnOnce(&ZHostApi) -> ZResult) -> Result<(Bytes, u8)> {
        let raw = self.with_api(f).ok_or_else(Self::closed_error)?;
        take_result(raw)
    }

    fn register(&self, interface: &str, attrs: &[(&str, &str)]) -> Result<u64> {
        let attrs = encode_list(attrs.iter().flat_map(|(k, v)| [k.as_bytes(), v.as_bytes()]));
        let (payload, _) = self.call_sync(|api| {
            // SAFETY: `api.host` 与函数表由内核提供且在闸门内有效；两个参数都是借用的，内核在返回前复制。
            unsafe {
                (api.register)(
                    api.host,
                    ZBytes::borrowed(interface.as_bytes()),
                    ZBytes::borrowed(&attrs),
                )
            }
        })?;
        le_u64(&payload, "注册号")
    }

    /// `ZHostApi.size` 至少要盖住 `field` 处那个函数指针，否则字段还不在宿主声明的 ABI 里。
    fn slot_covered<F>(api: &ZHostApi, field: usize) -> bool {
        api.size >= field + size_of::<F>()
    }

    fn register_loader(
        &self,
        kind: &str,
        this: *mut c_void,
        vtable: *const ZLoaderVTable,
    ) -> Result<()> {
        let field = offset_of!(ZHostApi, register_loader);
        self.call_sync(|api| {
            if !Self::slot_covered::<RegisterLoaderFn>(api, field) {
                // 不够长时不能读、也不能调用函数指针：旧宿主的分配可能就到 size 为止。
                return ZResult::err(
                    status::INCOMPATIBLE,
                    false,
                    ZBytes::borrowed("宿主函数表过短，ABI 不包含 register_loader".as_bytes()),
                );
            }
            // SAFETY: `&&` 短路，空指针不会被解引用。非空时调用方保证至少能读 `size`。
            let vtable_ok =
                !vtable.is_null() && unsafe { (*vtable).size } >= size_of::<ZLoaderVTable>();
            if !vtable_ok {
                return ZResult::err(
                    status::INVALID_ARGUMENT,
                    false,
                    ZBytes::borrowed("加载器函数表为空或过小".as_bytes()),
                );
            }
            // SAFETY: 闸门内 `api` 有效；`kind` 借用（`release == None`），内核在返回前复制；
            // `vtable` 非空且 size 已检查。
            unsafe {
                (api.register_loader)(api.host, ZBytes::borrowed(kind.as_bytes()), this, vtable)
            }
        })
        .map(|_| ())
    }

    fn unregister(&self, registration: u64) -> Result<()> {
        let field = offset_of!(ZHostApi, unregister);
        self.call_sync(|api| {
            if !Self::slot_covered::<UnregisterFn>(api, field) {
                return ZResult::err(
                    status::INCOMPATIBLE,
                    false,
                    ZBytes::borrowed("宿主函数表过短，ABI 不包含 unregister".as_bytes()),
                );
            }
            // SAFETY: 同 `register`；`size` 已经盖住这个函数指针。
            unsafe { (api.unregister)(api.host, registration) }
        })
        .map(|_| ())
    }

    fn lookup_one(&self, req: &str, selector: &str, mode: BindMode) -> Result<ServiceRef> {
        let (payload, _) = self.call_sync(|api| {
            // SAFETY: 同 `register`。
            unsafe {
                (api.lookup_one)(
                    api.host,
                    ZBytes::borrowed(req.as_bytes()),
                    ZBytes::borrowed(selector.as_bytes()),
                    mode.to_u8(),
                )
            }
        })?;
        le_u64(&payload, "句柄").map(ServiceRef)
    }

    fn lookup_all(&self, req: &str, selector: &str) -> Result<Vec<ServiceRef>> {
        let (payload, _) = self.call_sync(|api| {
            // SAFETY: 同 `register`。
            unsafe {
                (api.lookup_all)(
                    api.host,
                    ZBytes::borrowed(req.as_bytes()),
                    ZBytes::borrowed(selector.as_bytes()),
                )
            }
        })?;
        if payload.len() % 8 != 0 {
            return Err(Error::internal("内核返回的句柄列表长度不是 8 的倍数"));
        }
        payload
            .chunks_exact(8)
            .map(|c| le_u64(c, "句柄").map(ServiceRef))
            .collect()
    }

    fn register_anonymous(self: &Arc<Self>, token: u64) -> Result<Handle> {
        let (payload, _) = self.call_sync(|api| {
            // SAFETY: 同 `register`。
            unsafe { (api.register_anonymous)(api.host, token) }
        })?;
        let id = le_u64(&payload, "句柄")?;
        Ok(Handle::adopt(self.clone(), id))
    }

    fn release(&self, service: ServiceRef) -> Result<()> {
        self.call_sync(|api| {
            // SAFETY: 同 `register`。
            unsafe { (api.release_handle)(api.host, service.0) }
        })
        .map(|_| ())
    }

    /// [`Handle`] 的 `Drop` 用：尽力释放，忽略一切错误（实例已关闭、句柄已被内核删除）。
    /// 不阻塞：闸门用 `try_read`，内核的 `release_handle` 是同步的表操作。
    pub(crate) fn release_quietly(&self, handle: u64) {
        let _ = self.release(ServiceRef(handle));
    }

    pub(crate) fn log(&self, level: LogLevel, message: &str) {
        let _ = self.with_api(|api| {
            // SAFETY: 同 `register`；`message` 借用，内核在返回前复制。
            unsafe { (api.log)(api.host, level as u32, ZBytes::borrowed(message.as_bytes())) }
        });
    }

    // ----- 异步调用 -----

    pub(crate) fn next_call_id(&self) -> u64 {
        self.next_call_id.fetch_add(1, Ordering::Relaxed)
    }

    pub(crate) fn next_sid(&self) -> u64 {
        self.next_sid.fetch_add(2, Ordering::Relaxed)
    }

    /// 通知内核取消一个插件发起的调用。已经完成或实例已关闭时无害。
    pub(crate) fn cancel_outbound(&self, call_id: u64) {
        let _ = self.with_api(|api| {
            // SAFETY: 同 `register`。
            unsafe { (api.cancel)(api.host, call_id) }
        });
    }

    /// `handles` 是已编码的句柄参数：`own` 已经交给内核，之后无论成败都不回收。
    async fn invoke(
        self: &Arc<Self>,
        service: ServiceRef,
        method: &str,
        payload: Bytes,
        codec: Codec,
        opts: InvokeOpts,
        handles: Vec<u8>,
    ) -> Result<Reply> {
        let meta = OutMeta::new(&opts);
        let call_id = self.next_call_id();
        let (key, rx) = outbound_register(self);
        let sent = self.with_api(|api| {
            let call = meta.zcall(call_id, method, &payload, codec, &handles);
            // SAFETY: 同 `register`；`call` 的缓冲都是借用的，活到本次调用返回；
            // `ZCompletion.ctx` 是完成表的键，内核恰好调用一次，重复调用查不到表项而被忽略。
            unsafe { (api.invoke)(api.host, service.0, call, outbound_completion(key)) }
        });
        if sent.is_none() {
            outbound_unregister(key);
            return Err(Self::closed_error());
        }
        // 等待期间 Future 被丢弃（调用方取消、处理函数被中止）就通知内核取消
        let mut guard = OutboundCancel::new(self.clone(), call_id);
        let outcome = rx.await;
        guard.disarm();
        let Outbound {
            payload,
            codec,
            handles,
        } = outcome.map_err(|_| Error::internal("完成回调在交出结果之前被丢弃"))??;
        Ok(Reply {
            payload,
            codec: Codec::from_u8(codec)
                .map_err(|e| Error::internal(format!("内核应答无效: {}", e.message)))?,
            handles,
        })
    }

    // ----- 流表 -----

    pub(crate) fn insert_stream(&self, sid: u64, shared: Arc<StreamShared>) -> Result<()> {
        let mut streams = lock(&self.streams);
        // 在持有表锁时检查 `closed`：`destroy` 先置位再清表，新流要么被清走要么被拒绝
        if self.is_closed() {
            return Err(Self::closed_error());
        }
        if streams.contains_key(&sid) {
            return Err(Error::invalid_argument(format!("sid {sid} 已被占用")));
        }
        streams.insert(sid, shared);
        Ok(())
    }

    /// 只在表里的条目就是 `shared` 时才移除（`sid` 被复用时不能误删后来者）。
    pub(crate) fn remove_stream(&self, shared: &Arc<StreamShared>) {
        let mut streams = lock(&self.streams);
        if streams
            .get(&shared.sid())
            .is_some_and(|s| Arc::ptr_eq(s, shared))
        {
            streams.remove(&shared.sid());
        }
    }

    pub(crate) fn stream(&self, sid: u64) -> Option<Arc<StreamShared>> {
        lock(&self.streams).get(&sid).cloned()
    }

    /// 用 `err` 终止并清空全部流（实例销毁时）。
    pub(crate) fn terminate_all_streams(&self, err: &Error) {
        let streams: Vec<Arc<StreamShared>> = lock(&self.streams).drain().map(|(_, s)| s).collect();
        for stream in streams {
            stream.terminate(err.clone());
        }
    }

    #[cfg(test)]
    pub(crate) fn stream_count(&self) -> usize {
        lock(&self.streams).len()
    }
}

/// 出站调用的取消守卫：等待期间被丢弃（调用方取消、处理函数被中止）就通知内核取消。
pub(crate) struct OutboundCancel {
    host: Arc<HostInner>,
    call_id: u64,
    armed: bool,
}

impl OutboundCancel {
    pub(crate) fn new(host: Arc<HostInner>, call_id: u64) -> Self {
        Self {
            host,
            call_id,
            armed: true,
        }
    }

    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for OutboundCancel {
    fn drop(&mut self) {
        if self.armed {
            self.host.cancel_outbound(self.call_id);
        }
    }
}

// ---------------------------------------------------------------------------
// HostContext
// ---------------------------------------------------------------------------

/// 插件代码用来访问内核的上下文，可以克隆并保存（例如放进插件结构体）。
///
/// 实例销毁之后，所有方法都返回 `Unavailable`（不会再调用内核）。
#[derive(Clone)]
pub struct HostContext {
    inner: Arc<HostInner>,
    config: Bytes,
}

impl HostContext {
    pub(crate) fn new(inner: Arc<HostInner>, config: Bytes) -> Self {
        Self { inner, config }
    }

    /// 本插件的标识（`PluginId` 的 Display 形式）。
    pub fn plugin_id(&self) -> &str {
        &self.inner.plugin_id
    }

    /// `init` 时内核交来的配置（TOML 文本；没有配置时为空）。
    pub fn config(&self) -> &Bytes {
        &self.config
    }

    /// 注册一个能力，返回注册号。`attrs` 是该能力的属性键值对。
    pub fn register(&self, interface: &str, attrs: &[(&str, &str)]) -> Result<u64> {
        self.inner.register(interface, attrs)
    }

    /// 注册一个能力并绑定到指定层级效应作用域；若绑定失败则立即自动 `unregister` 回滚。
    pub async fn register_scoped(
        &self,
        scope: &crate::ext::ScopeHandle,
        interface: &str,
        attrs: &[(&str, &str)],
    ) -> Result<u64> {
        let id = self.register(interface, attrs)?;
        if let Err(err) = scope.bind_registration(id).await {
            let _ = self.unregister(id);
            return Err(err);
        }
        Ok(id)
    }

    /// 在本插件实例根作用域下创建一个受管层级效应作用域（`zpf.kernel/scope@^2`）。
    pub async fn scope_root(&self, label: Option<&str>) -> Result<crate::ext::ScopeHandle> {
        crate::ext::ScopeHandle::root(self, label).await
    }

    /// 返回内核扩展总线（`zpf.kernel/ext@^2`）客户端。
    pub fn ext(&self) -> crate::ext::ExtClient {
        crate::ext::ExtClient::new(self.clone())
    }

    /// 登记一个命名异步 Hook 处理器，用于自动响应入站 `zpf-hook-handle` 调用。
    pub fn register_hook_handler<F, Fut>(&self, name: impl Into<String>, f: F)
    where
        F: Fn(crate::ext::HookRequest) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Result<crate::ext::HookOutcome>> + Send + 'static,
    {
        self.inner.hook_dispatcher.register_handler(name, f);
    }

    /// 注销指定名称的异步 Hook 处理器。
    pub fn unregister_hook_handler(&self, name: &str) -> bool {
        self.inner.hook_dispatcher.unregister_handler(name)
    }

    pub(crate) fn hook_dispatcher(&self) -> &crate::ext::HookDispatcher {
        &self.inner.hook_dispatcher
    }

    /// 尝试将入站 `zpf-hook-handle` 调用分发至本上下文已登记的 Hook 处理器；未命中返回 `Ok(None)`。
    pub async fn try_dispatch_hook(&self, call: &crate::types::Call) -> Result<Option<Reply>> {
        self.inner.hook_dispatcher.try_dispatch(call).await
    }

    /// 登记一种加载器。`kind` 以借用传给内核；`this` 与 `vtable` 在登记有效期间必须保持有效。
    ///
    /// 宿主 `ZHostApi.size` 盖不住 `register_loader` 时返回 `Incompatible`（消息含「ABI」），
    /// 不调用函数指针。`vtable` 为空，或 `size` 小于 [`ZLoaderVTable`](crate::abi::ZLoaderVTable)
    /// 时返回 `InvalidArgument`（消息含「函数表」），也不调用函数指针。成功时忽略内核返回的载荷
    /// （包括空载荷）。
    pub fn register_loader(
        &self,
        kind: &str,
        this: *mut c_void,
        vtable: *const ZLoaderVTable,
    ) -> Result<()> {
        self.inner.register_loader(kind, this, vtable)
    }

    /// 撤回一条 [`register`](Self::register) 或 [`register_loader`](Self::register_loader) 的注册号。
    ///
    /// 宿主 `ZHostApi.size` 盖不住 `unregister` 时返回 `Incompatible`（消息含「ABI」），
    /// 不调用函数指针。
    pub fn unregister(&self, registration: u64) -> Result<()> {
        self.inner.unregister(registration)
    }

    /// 查找一个提供者，返回句柄。`selector` 为空字符串表示不加属性筛选。
    pub fn lookup_one(&self, req: &str, selector: &str, mode: BindMode) -> Result<ServiceRef> {
        self.inner.lookup_one(req, selector, mode)
    }

    /// M1：返回当前全部成员的 sticky 句柄快照（不支持 watch）。
    pub fn lookup_all(&self, req: &str, selector: &str) -> Result<Vec<ServiceRef>> {
        self.inner.lookup_all(req, selector)
    }

    /// 登记一个匿名服务（能力对象），`token` 由提供者自己解释，不能为 0。
    ///
    /// 之后在这个句柄上的调用抵达本插件时 [`Call::object_id`](crate::Call::object_id) 等于 `token`；
    /// 句柄的最后一份引用消失时本插件收到一次 `$release`。返回的 [`Handle`] 若没有放进应答
    /// （或作为 `own` 参数转移）就被丢弃，会被释放。
    pub fn register_anonymous(&self, token: u64) -> Result<Handle> {
        self.inner.register_anonymous(token)
    }

    /// 本插件实例的对象表。克隆出去的上下文、以及这个实例上的每个 `serve_*`，拿到的是同一张表。
    ///
    /// token 从 1 递增，在实例内唯一。`$release` 和对象方法都按这张表查找，包括别的接口返回的 `own<R>`。
    #[cfg(feature = "contract")]
    pub fn object_table(&self) -> crate::contract::ObjectTable {
        crate::contract::ObjectTable::new(self)
    }

    /// [`crate::contract::ObjectTable`] 用来取出（或创建）实例唯一的表状态。
    #[cfg(feature = "contract")]
    pub(crate) fn object_table_slot(&self) -> &OnceLock<Arc<dyn Any + Send + Sync>> {
        &self.inner.object_table
    }

    /// 通过句柄发起一元调用。
    ///
    /// 在处理函数的 Future 里调用时，自动带上入站调用的 `origin`、`traceparent` 与 deadline
    /// （出站 deadline 取入站剩余时间与 `opts.deadline` 中较早者）；在处理函数之外调用则没有这些。
    /// 丢弃返回的 Future 会通知内核取消这次调用。
    ///
    /// 内核已经把下游的 `PLUGIN_FAULT` 转成了 `UNAVAILABLE`，这里原样返回错误，不再改写。
    pub async fn invoke(
        &self,
        service: ServiceRef,
        method: &str,
        payload: Bytes,
        codec: Codec,
        opts: InvokeOpts,
    ) -> Result<Reply> {
        self.inner
            .invoke(service, method, payload, codec, opts, Vec::new())
            .await
    }

    /// 带句柄参数的一元调用，其余同 [`HostContext::invoke`]。
    ///
    /// - [`Arg::Own`]：句柄随调用转移给被调用方。调用失败时**不归还**：内核可能已经完成了转移，
    ///   SDK 无法区分，所以统一视为已经交出；
    /// - [`Arg::Borrow`]：被调用方只在本次调用期间能使用，调用结束后原句柄照常可用。
    ///
    /// 应答里的句柄（[`Reply::handles`]）已经由 SDK 收养。
    pub async fn invoke_with_handles(
        &self,
        service: ServiceRef,
        method: &str,
        payload: Bytes,
        codec: Codec,
        opts: InvokeOpts,
        handles: Vec<Arg<'_>>,
    ) -> Result<Reply> {
        let handles = encode_args(handles);
        self.inner
            .invoke(service, method, payload, codec, opts, handles)
            .await
    }

    /// 打开一条流，成功后返回本端的收发端点。
    pub async fn open_stream(
        &self,
        service: ServiceRef,
        method: &str,
        payload: Bytes,
        codec: Codec,
        opts: InvokeOpts,
    ) -> Result<StreamEnd> {
        self.open_stream_with_handles(service, method, payload, codec, opts, Vec::new())
            .await
    }

    /// 带句柄参数的打开流。句柄只出现在打开请求里，数据帧仍然不带句柄。
    ///
    /// [`Arg::Own`] 在调用发出前就交给内核，失败也不归还；[`Arg::Borrow`] 不转移调用方的句柄。
    pub async fn open_stream_with_handles(
        &self,
        service: ServiceRef,
        method: &str,
        payload: Bytes,
        codec: Codec,
        opts: InvokeOpts,
        handles: Vec<Arg<'_>>,
    ) -> Result<StreamEnd> {
        let handles = encode_args(handles);
        crate::stream::open_stream(&self.inner, service, method, payload, codec, opts, &handles)
            .await
    }

    pub(crate) fn adopt_raw_handle(&self, id: u64) -> Handle {
        Handle::adopt(self.inner.clone(), id)
    }

    pub(crate) async fn open_stream_raw_handles(
        &self,
        service: ServiceRef,
        method: &str,
        payload: Bytes,
        codec: Codec,
        opts: InvokeOpts,
        wire_handles: &[u8],
    ) -> Result<StreamEnd> {
        crate::stream::open_stream(
            &self.inner,
            service,
            method,
            payload,
            codec,
            opts,
            wire_handles,
        )
        .await
    }

    /// 查找动态活集合（01 章第 4.3 节），支持查询单调递增版本号、原子快照与 `watch` 增删事件流。
    pub async fn lookup_live_set(
        &self,
        req: &str,
        selector: &str,
    ) -> Result<crate::live::LiveServiceSet> {
        crate::live::LiveServiceSet::lookup(self, req, selector).await
    }

    /// 异步等待指定 `Sticky` 句柄或匿名能力对象的提供者离开（M-13）。
    pub async fn wait_handle_invalidated(&self, service: ServiceRef) -> Result<()> {
        crate::live::wait_handle_invalidated(self, service).await
    }

    /// 释放一个句柄。
    pub fn release(&self, service: ServiceRef) -> Result<()> {
        self.inner.release(service)
    }

    /// 输出日志（经内核的日志管道）。
    pub fn log(&self, level: LogLevel, message: &str) {
        self.inner.log(level, message);
    }

    /// ADR-011 结构化日志输出：优先发往 `zpf.log/sink@^1`；未安装或不可达时自动经 `ZHostApi.log` 回退。
    pub async fn emit_log(
        &self,
        level: LogLevel,
        target: &str,
        message: &str,
        fields: &[(&str, &str)],
    ) {
        crate::live::emit_structured_log(self, level, target, message, fields).await;
    }
}

impl std::fmt::Debug for HostContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostContext")
            .field("plugin_id", &self.inner.plugin_id)
            .finish_non_exhaustive()
    }
}
