//! `NativeInstance`：内核 -> 插件方向，以及实例的销毁顺序。

use std::any::Any;
use std::ffi::c_void;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard};

use async_trait::async_trait;
use bytes::Bytes;
use tokio::sync::oneshot;
use zpf_abi::{ZCompletion, ZInstanceVTable, ZStreamParams};

use super::completion;
use super::host_api::HostState;
use super::stream_bridge::{self, StreamEntry, StreamSlot};
use super::{
    build_zcall, codec_from_u8, decode_reply_handles, lenient_reply_handles, owned_bytes,
    zresult_err, NativeResult,
};
use crate::error::{ErrorCode, Result, ZpfError};
use crate::host::ServiceRef;
use crate::instance::{Call, Instance, Reply};
use crate::stream::StreamEnd;

/// 对插件实例的受保护访问：**所有**对 `vtable` 的调用都要先 [`PluginGate::acquire`]，
/// 销毁时 [`PluginGate::destroy`] 取得写锁，等正在进行的调用返回之后再销毁并清空。
///
/// 桥接任务、取消回调等是异步的，可能在实例销毁之后才运行；有了这道闸，
/// 它们要么在销毁之前完整地调用完，要么拿不到实例（直接跳过），不会碰到已经销毁的 `this`。
pub(crate) struct LoadedPlugin {
    this: *mut c_void,
    vtable: ZInstanceVTable,
}

// SAFETY: ABI 约定 `ZInstance`（`this` + `vtable`）可跨线程并发访问。
unsafe impl Send for LoadedPlugin {}
unsafe impl Sync for LoadedPlugin {}

pub(crate) struct PluginGate {
    inner: RwLock<Option<LoadedPlugin>>,
}

/// 一次受保护的访问，持有读锁。不要把它带过 `.await`。
pub(crate) struct PluginRef<'a> {
    guard: RwLockReadGuard<'a, Option<LoadedPlugin>>,
}

impl PluginGate {
    pub(crate) fn new() -> Self {
        Self {
            inner: RwLock::new(None),
        }
    }

    pub(crate) fn set(&self, this: *mut c_void, vtable: ZInstanceVTable) {
        *self.inner.write().unwrap_or_else(PoisonError::into_inner) =
            Some(LoadedPlugin { this, vtable });
    }

    /// 取得访问权。实例尚未创建、正在销毁或已销毁时返回 `None`。
    ///
    /// 用 `try_read` 而不是 `read`：销毁线程在等写锁时，新的读者宁可跳过也不要排队，
    /// 这样即使插件在一次回调里重入内核、又触发了对它自己的调用，也不会因为写者优先而死锁。
    pub(crate) fn acquire(&self) -> Option<PluginRef<'_>> {
        let guard = self.inner.try_read().ok()?;
        guard.is_some().then_some(PluginRef { guard })
    }

    /// 销毁插件实例（只会执行一次）。持有写锁调用 `vtable.destroy`，
    /// 所以销毁期间没有任何线程能再进入插件，销毁之后也拿不到实例。
    pub(crate) fn destroy(&self) {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let Some(instance) = guard.take() else {
            return;
        };
        // SAFETY: `instance` 是 `create` 交出的实例，函数表已在装入时通过 `read_compat` 拷贝；
        // 持有写锁，没有别的线程在调用它；`take` 之后不会再有第二次 `destroy`。
        let outcome = catch_unwind(AssertUnwindSafe(|| unsafe {
            (instance.vtable.destroy)(instance.this)
        }));
        if outcome.is_err() {
            tracing::error!("插件的 destroy panic，已拦截");
        }
    }
}

impl PluginRef<'_> {
    pub(crate) fn this(&self) -> *mut c_void {
        self.guard.as_ref().map_or(std::ptr::null_mut(), |i| i.this)
    }

    pub(crate) fn vtable(&self) -> &ZInstanceVTable {
        &self
            .guard
            .as_ref()
            .expect("acquire 已经确认实例存在")
            .vtable
    }
}

/// 把一个已经创建好的 C ABI 插件实例适配成 [`Instance`]。
pub struct NativeInstance {
    state: Arc<HostState>,
    /// `Arc::into_raw(state.clone())`，放在 `ZHostApi.host` 里交给插件；`Drop` 里回收。
    host_raw: *const HostState,
    /// `Box::into_raw(Box<ZHostApi>)`，`Drop` 里回收。
    api: *mut zpf_abi::ZHostApi,
    next_call_id: AtomicU64,
    next_sid: AtomicU64,
    /// 尚未收到插件回调的 `ZCompletion` 数量（用于 `unload_safe` 物理卸载安全检查）。
    pending_completions: Arc<std::sync::atomic::AtomicUsize>,
    /// 动态库句柄之类必须活得比实例久的东西。放在最后：字段按声明顺序析构，晚于 `Drop::drop` 的全部工作。
    _keepalive: Option<Arc<dyn Any + Send + Sync>>,
}

// SAFETY: 两个裸指针分别是 `Arc<HostState>` 的原始指针和 `Box<ZHostApi>`，
// 前者的目标是 `Send + Sync` 的，后者是只读的函数表（`ZHostApi: Send + Sync`）；
// 插件实例本身通过 `PluginGate` 访问，ABI 约定 `ZInstance` 可以跨线程并发使用（`invoke` 可并发）。
unsafe impl Send for NativeInstance {}
unsafe impl Sync for NativeInstance {}

impl NativeInstance {
    pub(crate) fn new(
        state: Arc<HostState>,
        host_raw: *const HostState,
        api: *mut zpf_abi::ZHostApi,
        keepalive: Option<Arc<dyn Any + Send + Sync>>,
    ) -> Self {
        Self {
            state,
            host_raw,
            api,
            next_call_id: AtomicU64::new(1),
            // 内核分配偶数 sid，插件分配奇数 sid，两边互不冲突
            next_sid: AtomicU64::new(2),
            pending_completions: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            _keepalive: keepalive,
        }
    }

    /// 测试用：查看宿主状态（流表、出站调用表的大小等）。
    #[cfg(test)]
    pub(crate) fn host_state(&self) -> &Arc<HostState> {
        &self.state
    }

    /// 向插件发起一次异步操作：登记完成处理器、调用 `start`，返回等待句柄。
    ///
    /// 这是同步函数，读锁在返回前释放，所以不会被带过 `.await`。
    /// `call_id` 不为空时，等待被放弃会通知插件取消；若提供者在取消后迟到完成并附带应答句柄，自动回收这些孤儿句柄（收口 M2-1）。
    fn dispatch(
        &self,
        call_id: Option<u64>,
        start: impl FnOnce(&ZInstanceVTable, *mut c_void, ZCompletion),
    ) -> Result<Pending> {
        if self.state.is_closed() {
            return Err(unavailable("插件实例已经关闭"));
        }
        let plugin = self
            .state
            .plugin
            .acquire()
            .ok_or_else(|| unavailable("插件实例已经销毁"))?;
        let (tx, rx) = oneshot::channel();
        let cleanup_state = self.state.clone();
        let state_for_late = self.state.clone();
        let (key, done) = completion::register_tracked(
            Some(self.pending_completions.clone()),
            Box::new(move |result| {
                if let Err(unclaimed) = tx.send(result) {
                    for h in lenient_reply_handles(&unclaimed.handles) {
                        let _ = cleanup_state.host.release(ServiceRef(h));
                    }
                }
            }),
            Some(Box::new(move |late_result| {
                for h in lenient_reply_handles(&late_result.handles) {
                    let _ = state_for_late.host.release(ServiceRef(h));
                }
            })),
        );
        start(plugin.vtable(), plugin.this(), done);
        Ok(Pending {
            rx,
            guard: PendingGuard {
                key,
                call_id,
                state: self.state.clone(),
                armed: true,
            },
        })
    }

    /// 把路由转到本实例名下、却没能交给插件的句柄还给路由（从本实例名下删除）。
    ///
    /// 只用在“`ZCall` 还没有交给插件”的失败路径上：之后句柄的归属就是插件的了，
    /// 由插件释放，或在实例卸载时由内核回收。`Call.handles` 里 `own` 是原编号，
    /// `borrow` 是本次调用的临时编号，两者都可以直接释放（临时条目随后被路由的守卫删除时找不到，无害）。
    fn give_back_handles(&self, handles: &[u64]) {
        for handle in handles {
            // 已经被卸载流程回收时返回 `NotFound`，忽略
            let _ = self.state.host.release(ServiceRef(*handle));
        }
    }

    /// 丢弃插件应答里的句柄：它们登记在本实例名下，应答被拒绝或调用失败时没有人会接手，
    /// 不回收就会一直留到实例卸载。只回收合法的 `own` 编号。
    fn discard_reply_handles(&self, raw: &[u8]) {
        self.give_back_handles(&lenient_reply_handles(raw));
    }

    async fn lifecycle(
        &self,
        what: &str,
        start: impl FnOnce(&ZInstanceVTable, *mut c_void, ZCompletion),
    ) -> Result<()> {
        let pending = self.dispatch(None, start)?;
        pending
            .wait()
            .await?
            .into_result()
            .map(|_| ())
            .map_err(|e| ZpfError {
                message: format!("{what}: {}", e.message),
                ..e
            })
    }
}

fn unavailable(message: &str) -> ZpfError {
    ZpfError::new(ErrorCode::Unavailable, message)
}

/// 等待插件完成的句柄。
struct Pending {
    rx: oneshot::Receiver<NativeResult>,
    guard: PendingGuard,
}

impl Pending {
    async fn wait(mut self) -> Result<NativeResult> {
        let result = (&mut self.rx).await;
        // 完成回调已经执行过，之后即使被丢弃也不需要再通知插件取消
        self.guard.armed = false;
        result.map_err(|_| ZpfError::new(ErrorCode::Internal, "完成回调在交出结果之前被丢弃"))
    }
}

/// 放弃等待时的善后：将完成表项转为已取消等待清理态（之后插件迟到的 `done` 会自动回收应答句柄并扣减计数），
/// 如果操作确实还没完成，通知插件取消。
struct PendingGuard {
    key: usize,
    call_id: Option<u64>,
    state: Arc<HostState>,
    armed: bool,
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        // `cancel_entry` 返回 `false` 说明插件恰好刚刚完成，不用取消
        if completion::cancel_entry(self.key) {
            if let Some(call_id) = self.call_id {
                if let Some(plugin) = self.state.plugin.acquire() {
                    // SAFETY: 持有读锁，实例存活；`cancel` 可以在任意线程调用（ABI 约定）。
                    unsafe { (plugin.vtable().cancel)(plugin.this(), call_id) };
                }
            }
        }
    }
}

#[async_trait]
impl Instance for NativeInstance {
    async fn init(&self, config: Bytes) -> Result<()> {
        self.lifecycle("init", |vt, this, done| {
            // SAFETY: `this` 与 `vt` 来自持有读锁的 `PluginRef`；`config` 的所有权转移给插件。
            unsafe { (vt.init)(this, owned_bytes(config), done) }
        })
        .await
    }

    async fn start(&self) -> Result<()> {
        self.lifecycle("start", |vt, this, done| {
            // SAFETY: 同 `init`。
            unsafe { (vt.start)(this, done) }
        })
        .await
    }

    async fn stop(&self) -> Result<()> {
        self.lifecycle("stop", |vt, this, done| {
            // SAFETY: 同 `init`。
            unsafe { (vt.stop)(this, done) }
        })
        .await
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        let call_id = self.next_call_id.fetch_add(1, Ordering::Relaxed);
        // 句柄在路由里已经转到本实例名下：构造 `ZCall` 之前（`dispatch` 里实例已关闭、已销毁）失败时要还回去
        let handles = call.handles.clone();
        // 丢弃这个 Future（调用方取消、deadline、排空超时）时，`Pending` 里的守卫会通知插件取消
        let pending = match self.dispatch(Some(call_id), |vt, this, done| {
            let zcall = build_zcall(call_id, call);
            // SAFETY: 同 `init`；`zcall` 与 `done` 的所有权转移给插件。
            unsafe { (vt.invoke)(this, zcall, done) }
        }) {
            Ok(pending) => pending,
            Err(err) => {
                self.give_back_handles(&handles);
                return Err(err);
            }
        };
        let mut result = pending.wait().await?;
        let raw_handles = std::mem::take(&mut result.handles);
        let (payload, codec) = match result.into_result() {
            Ok(ok) => ok,
            Err(err) => {
                // 失败应答里的句柄没有人接手
                self.discard_reply_handles(&raw_handles);
                return Err(err);
            }
        };
        let codec = match codec_from_u8(codec) {
            Ok(codec) => codec,
            Err(e) => {
                self.discard_reply_handles(&raw_handles);
                return Err(ZpfError::new(
                    ErrorCode::Internal,
                    format!("插件应答无效: {}", e.message),
                ));
            }
        };
        match decode_reply_handles(&raw_handles) {
            Ok(handles) => Ok(Reply {
                payload,
                codec,
                handles,
            }),
            Err(why) => {
                // 协议违规：已经解析得出的合法句柄也一并回收，提供者由路由登记为故障
                self.discard_reply_handles(&raw_handles);
                Err(ZpfError::new(
                    ErrorCode::PluginFault,
                    format!("插件 {} 的应答无效: {why}", self.state.plugin_id),
                ))
            }
        }
    }

    async fn open_stream(&self, call: Call, end: StreamEnd) -> Result<()> {
        let call_id = self.next_call_id.fetch_add(1, Ordering::Relaxed);
        // 打开请求可以携带句柄。还没交给插件就失败时归还：
        // own 从本实例名下删掉；borrow 临时条目若在这里提前删掉，流结束时路由再删一次也无害。
        let handles = call.handles.clone();
        let sid = self.next_sid.fetch_add(2, Ordering::Relaxed);
        let limits = self.state.limits;
        let params = ZStreamParams {
            initial_credit: limits.initial_credit,
            max_frame_size: u32::try_from(limits.max_frame_size).unwrap_or(u32::MAX),
        };
        // 先登记流表再通知插件：插件接受之后可能立刻发来额度和帧
        let (entry, from_plugin) = StreamEntry::new(&self.state, Some(end.rx.credit_handle()));
        if let Err(err) = self.state.insert_stream(sid, entry.clone()) {
            self.give_back_handles(&handles);
            return Err(err);
        }
        // 失败或被放弃（deadline、调用方取消）时把条目摘出流表
        let slot = StreamSlot::new(self.state.clone(), sid, entry.clone());

        let pending = match self.dispatch(Some(call_id), |vt, this, done| {
            let zcall = build_zcall(call_id, call);
            // SAFETY: 同 `init`；`zcall`、`done` 的所有权转移给插件，`params` 按值传递。
            unsafe { (vt.stream_open)(this, zcall, sid, params, done) }
        }) {
            Ok(pending) => pending,
            Err(err) => {
                self.give_back_handles(&handles);
                return Err(err);
            }
        };
        let mut result = pending.wait().await?;
        // 流的打开应答不携带句柄；插件塞了也只能回收，不影响流本身
        let raw_handles = std::mem::take(&mut result.handles);
        if !raw_handles.is_empty() {
            tracing::warn!("插件 {} 的流打开应答带有句柄，已回收", self.state.plugin_id);
            self.discard_reply_handles(&raw_handles);
        }
        result.into_result()?;

        // 插件接受了这条流：从现在起由桥接任务负责，流表条目也由它们回收
        stream_bridge::spawn(
            self.state.clone(),
            sid,
            end,
            entry,
            from_plugin,
            slot,
            false,
        );
        Ok(())
    }

    async fn export_state(&self) -> Result<Bytes> {
        let rep = self
            .invoke(Call {
                method: crate::instance::EXPORT_STATE_METHOD.to_string(),
                payload: Bytes::new(),
                codec: crate::instance::Codec::Raw,
                meta: crate::instance::Metadata::default(),
                handles: Vec::new(),
                object_id: 0,
            })
            .await?;
        for h in rep.handles {
            let _ = self.state.host.release(ServiceRef(h));
        }
        Ok(rep.payload)
    }

    async fn import_state(&self, state: Bytes) -> Result<()> {
        let rep = self
            .invoke(Call {
                method: crate::instance::IMPORT_STATE_METHOD.to_string(),
                payload: state,
                codec: crate::instance::Codec::Raw,
                meta: crate::instance::Metadata::default(),
                handles: Vec::new(),
                object_id: 0,
            })
            .await?;
        for h in rep.handles {
            let _ = self.state.host.release(ServiceRef(h));
        }
        Ok(())
    }

    fn has_pending_completions(&self) -> bool {
        self.pending_completions.load(Ordering::Acquire) > 0
    }

    fn veto_physical_unload(&self) {
        if let Some(lib) = self
            ._keepalive
            .as_ref()
            .and_then(|k| k.downcast_ref::<crate::boot::dynamic::UnloadableLibrary>())
        {
            lib.veto();
        }
    }

    fn update_grants(&self, grants: Bytes) -> Option<Result<crate::kernel::GrantOutcome>> {
        let plugin = self.state.plugin.acquire()?;
        let func = plugin.vtable().update_grants?;
        let raw_grants = owned_bytes(grants);
        let outcome = catch_unwind(AssertUnwindSafe(|| unsafe {
            func(plugin.this(), raw_grants)
        }));
        match outcome {
            Err(_) => Some(Err(ZpfError::new(
                ErrorCode::PluginFault,
                "插件 update_grants panic",
            ))),
            Ok(zpf_abi::grant_outcome::APPLIED) => Some(Ok(crate::kernel::GrantOutcome::Applied)),
            Ok(zpf_abi::grant_outcome::RESTART_REQUIRED) => {
                Some(Ok(crate::kernel::GrantOutcome::RestartRequired))
            }
            Ok(code) => {
                let err_code = ErrorCode::from_u32(code).unwrap_or(ErrorCode::InvalidArgument);
                Some(Err(ZpfError::new(
                    err_code,
                    format!("update_grants 返回非法状态码 {code}"),
                )))
            }
        }
    }
}

impl Drop for NativeInstance {
    /// 销毁顺序（顺序很重要，每一步都是为了让后面的步骤安全）：
    ///
    /// 1. 置 `closed`：新的入站调用立即被拒绝；
    /// 2. 取消全部出站调用与流，并**同步**以 `CANCELLED` 完成插件还在等待的 `done`：
    ///    `destroy` 之后插件可能已经释放了 `done.ctx`，那之后再调用它就是释放后使用；
    /// 3. `vtable.destroy`（持有写锁，等进行中的 `vtable` 调用返回）；
    /// 4. 若仍有未完成的 `ZCompletion`，自动否决物理 `dlclose` 退回逻辑卸载，随后清理完成表残余条目；
    /// 5. 回收 `Arc<HostState>` 和 `Box<ZHostApi>`。
    fn drop(&mut self) {
        self.state.close_and_cancel_all();
        self.state.plugin.destroy();
        if self.has_pending_completions() {
            self.veto_physical_unload();
        }
        completion::purge_for_counter(&self.pending_completions);
        // SAFETY: `host_raw` 来自 `Arc::into_raw(state.clone())`，`api` 来自 `Box::into_raw`，
        // 各只回收这一次。`destroy` 已经返回，按 ABI 约定插件不会再使用这两个指针。
        unsafe {
            drop(Arc::from_raw(self.host_raw));
            drop(Box::from_raw(self.api));
        }
    }
}

/// 以 `CANCELLED` 完成时的结果。
pub(crate) fn cancelled_result(message: &str) -> zpf_abi::ZResult {
    zresult_err(&ZpfError::new(ErrorCode::Cancelled, message))
}
