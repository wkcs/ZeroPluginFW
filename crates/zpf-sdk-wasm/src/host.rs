//! Wasm 组件插件侧的 [`HostContext`] 与入站调用作用域传播。

use std::any::Any;
use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use bytes::Bytes;
use zpf_abi::handle::BORROW_FLAG;

use crate::backend::{GuestBackend, WireOutMeta};
use crate::error::{Error, Result};
use crate::stream::{open_host_stream, StreamEnd};
use crate::types::{Arg, BindMode, Codec, Handle, InvokeOpts, LogLevel, Reply, ServiceRef};

pub(crate) fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// 入站调用作用域（用于在出站调用中自动携带 `origin`、`traceparent` 与剩余 `deadline`）。
#[derive(Clone, Default)]
pub(crate) struct InboundCallScope {
    pub(crate) origin: Vec<String>,
    pub(crate) traceparent: Option<String>,
    pub(crate) deadline: Option<Instant>,
}

thread_local! {
    static SCOPE_STACK: RefCell<Vec<InboundCallScope>> = const { RefCell::new(Vec::new()) };
}

#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) struct ScopeGuard;

impl Drop for ScopeGuard {
    fn drop(&mut self) {
        SCOPE_STACK.with(|s| {
            let _ = s.borrow_mut().pop();
        });
    }
}

#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) fn push_inbound_scope(scope: InboundCallScope) -> ScopeGuard {
    SCOPE_STACK.with(|s| s.borrow_mut().push(scope));
    ScopeGuard
}

fn current_scope() -> Option<InboundCallScope> {
    SCOPE_STACK.with(|s| s.borrow().last().cloned())
}

pub(crate) fn build_wire_meta(opts: &InvokeOpts) -> Option<WireOutMeta> {
    let scope = current_scope();
    let origin = scope.as_ref().map(|s| s.origin.clone()).unwrap_or_default();
    let traceparent = opts
        .traceparent
        .clone()
        .or_else(|| scope.as_ref().and_then(|s| s.traceparent.clone()));
    let inbound_deadline = scope.as_ref().and_then(|s| s.deadline);
    let effective_deadline = match (inbound_deadline, opts.deadline) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    let deadline_ms = match effective_deadline {
        Some(d) => {
            let rem = d.saturating_duration_since(Instant::now()).as_millis();
            Some(
                u64::try_from(rem)
                    .unwrap_or(zpf_abi::DEADLINE_NONE - 1)
                    .clamp(1, zpf_abi::DEADLINE_NONE - 1),
            )
        }
        None if opts.no_deadline => Some(zpf_abi::DEADLINE_NONE),
        None => None,
    };
    let headers: Vec<(String, String)> = opts
        .headers
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    if origin.is_empty() && traceparent.is_none() && deadline_ms.is_none() && headers.is_empty() {
        None
    } else {
        Some(WireOutMeta {
            caller: String::new(),
            origin,
            traceparent,
            deadline_ms,
            headers,
        })
    }
}

fn encode_handle_args(args: Vec<Arg<'_>>) -> Vec<u64> {
    args.into_iter()
        .map(|arg| match arg {
            Arg::Own(h) => h.into_wire(),
            Arg::Borrow(h) => (h.id() & !BORROW_FLAG) | BORROW_FLAG,
        })
        .collect()
}

/// Wasm 插件实例内部共享宿主桥接状态。
pub struct HostInner {
    pub(crate) backend: Arc<dyn GuestBackend>,
    pub(crate) plugin_id: String,
    closed: AtomicBool,
    next_call_id: AtomicU64,
    hook_dispatcher: crate::ext::HookDispatcher,
    #[cfg(feature = "contract")]
    object_table: OnceLock<Arc<dyn Any + Send + Sync>>,
}

impl HostInner {
    pub(crate) fn new(backend: Arc<dyn GuestBackend>, plugin_id: impl Into<String>) -> Arc<Self> {
        Arc::new(Self {
            backend,
            plugin_id: plugin_id.into(),
            closed: AtomicBool::new(false),
            next_call_id: AtomicU64::new(1),
            hook_dispatcher: crate::ext::HookDispatcher::default(),
            #[cfg(feature = "contract")]
            object_table: OnceLock::new(),
        })
    }

    pub(crate) fn ensure_open(&self) -> Result<()> {
        if self.closed.load(Ordering::SeqCst) {
            Err(Error::unavailable("Wasm 插件实例已关闭"))
        } else {
            Ok(())
        }
    }

    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub(crate) fn mark_closed(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }

    pub(crate) fn next_call_id(&self) -> u64 {
        self.next_call_id.fetch_add(1, Ordering::Relaxed)
    }

    pub(crate) fn release_quietly(&self, handle: u64) {
        if !self.closed.load(Ordering::SeqCst) {
            self.backend.release(handle & !BORROW_FLAG);
        }
    }
}

/// Wasm 插件代码访问宿主内核的上下文（与 `zpf_sdk::HostContext` 同构）。
#[derive(Clone)]
pub struct HostContext {
    pub(crate) inner: Arc<HostInner>,
    config: Bytes,
}

impl HostContext {
    /// 使用自定义宿主后端创建上下文（主要用于宿主目标单元测试）。
    pub fn with_backend(
        backend: Arc<dyn GuestBackend>,
        plugin_id: impl Into<String>,
        config: impl Into<Bytes>,
    ) -> Self {
        Self {
            inner: HostInner::new(backend, plugin_id),
            config: config.into(),
        }
    }

    /// 本插件的标识。
    pub fn plugin_id(&self) -> &str {
        &self.inner.plugin_id
    }

    /// `init` 时宿主传入的配置字节。
    pub fn config(&self) -> &Bytes {
        &self.config
    }

    /// 注册一个能力，返回注册号。
    pub fn register(&self, interface: &str, attrs: &[(&str, &str)]) -> Result<u64> {
        self.inner.ensure_open()?;
        self.inner.backend.register(interface, attrs)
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

    /// 撤回一条注册号。
    pub fn unregister(&self, registration: u64) -> Result<()> {
        self.inner.ensure_open()?;
        self.inner.backend.unregister(registration)
    }

    /// 查找一个提供者，返回句柄。`selector` 为空字符串表示不加筛选。
    pub fn lookup_one(&self, req: &str, selector: &str, _mode: BindMode) -> Result<ServiceRef> {
        self.inner.ensure_open()?;
        let sel = (!selector.is_empty()).then_some(selector);
        self.inner.backend.lookup_one(req, sel).map(ServiceRef)
    }

    /// 查找全部匹配提供者的句柄快照。
    pub fn lookup_all(&self, req: &str, selector: &str) -> Result<Vec<ServiceRef>> {
        self.inner.ensure_open()?;
        let sel = (!selector.is_empty()).then_some(selector);
        let list = self.inner.backend.lookup_all(req, sel)?;
        Ok(list.into_iter().map(ServiceRef).collect())
    }

    /// 登记一个匿名服务（能力对象），`token` 不能为 0。
    pub fn register_anonymous(&self, token: u64) -> Result<Handle> {
        if token == 0 {
            return Err(Error::invalid_argument("匿名能力对象的 token 不能为 0"));
        }
        self.inner.ensure_open()?;
        let id = self.inner.backend.register_anonymous(token)?;
        Ok(Handle::adopt(Arc::clone(&self.inner), id))
    }

    /// 本插件实例唯一的对象表。
    #[cfg(feature = "contract")]
    pub fn object_table(&self) -> crate::contract::ObjectTable {
        crate::contract::ObjectTable::new(self)
    }

    #[cfg(feature = "contract")]
    pub(crate) fn object_table_slot(&self) -> &OnceLock<Arc<dyn Any + Send + Sync>> {
        &self.inner.object_table
    }

    /// 发起一元调用。
    pub async fn invoke(
        &self,
        service: ServiceRef,
        method: &str,
        payload: Bytes,
        codec: Codec,
        opts: InvokeOpts,
    ) -> Result<Reply> {
        self.invoke_with_handles(service, method, payload, codec, opts, Vec::new())
            .await
    }

    /// 带句柄参数的一元调用。
    pub async fn invoke_with_handles(
        &self,
        service: ServiceRef,
        method: &str,
        payload: Bytes,
        codec: Codec,
        opts: InvokeOpts,
        handles: Vec<Arg<'_>>,
    ) -> Result<Reply> {
        let raw_handles = encode_handle_args(handles);
        self.inner.ensure_open()?;
        let call_id = self.inner.next_call_id();
        let meta = build_wire_meta(&opts);
        let wire_rep = self.inner.backend.invoke(
            service.0,
            call_id,
            method,
            &payload,
            codec,
            &raw_handles,
            meta.as_ref(),
        )?;
        let adopted = wire_rep
            .handles
            .into_iter()
            .map(|id| Handle::adopt(Arc::clone(&self.inner), id & !BORROW_FLAG))
            .collect();
        Ok(Reply {
            payload: wire_rep.payload,
            codec: wire_rep.codec,
            handles: adopted,
        })
    }

    /// 打开一条流。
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

    /// 带句柄参数的打开流（`zpf:guest@1` 的 `stream-open` 不支持携带句柄参数，非空时返回 `InvalidArgument`）。
    pub async fn open_stream_with_handles(
        &self,
        service: ServiceRef,
        method: &str,
        payload: Bytes,
        codec: Codec,
        opts: InvokeOpts,
        handles: Vec<Arg<'_>>,
    ) -> Result<StreamEnd> {
        if !handles.is_empty() {
            return Err(Error::invalid_argument(
                "zpf:guest@1 stream-open 当前不支持随流打开请求传递句柄参数",
            ));
        }
        self.inner.ensure_open()?;
        open_host_stream(&self.inner, service, method, payload, codec, opts)
    }

    /// 释放一个句柄。
    pub fn release(&self, service: ServiceRef) -> Result<()> {
        self.inner.ensure_open()?;
        self.inner.backend.release(service.0);
        Ok(())
    }

    /// 输出日志。
    pub fn log(&self, level: LogLevel, message: &str) {
        if !self.inner.closed.load(Ordering::SeqCst) {
            self.inner.backend.log(level, message);
        }
    }
}

impl std::fmt::Debug for HostContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostContext")
            .field("plugin_id", &self.inner.plugin_id)
            .finish_non_exhaustive()
    }
}
