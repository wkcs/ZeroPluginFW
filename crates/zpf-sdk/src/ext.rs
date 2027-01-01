//! 插件侧扩展总线（`zpf.kernel/ext@2.0.0`）、层级效应作用域（`zpf.kernel/scope@2.0.0`）
//! 与 `zpf-hook-handle` 自动分发封装（ADR-022）。
//!
//! 底层完全基于既有 C ABI 原语与零外部依赖的确定性 CBOR 编解码器实现，
//! 不引入额外外部 crate 依赖，关闭 `contract` 特性时也可独立使用。

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;

use crate::error::{Error, ErrorCode, Result};
use crate::host::HostContext;
use crate::stream::StreamEnd;
use crate::types::{Arg, BindMode, Call, Codec, Frame, Handle, InvokeOpts, Reply, ServiceRef};
use crate::wire::lock;

const SCOPE_INTERFACE_REQ: &str = "zpf.kernel/scope@^2";
const EXT_INTERFACE_REQ: &str = "zpf.kernel/ext@^2";

/// `zpf:kernel/hook-handler@2.0.0` 约定的固定回调方法名。
pub const HOOK_HANDLE_METHOD: &str = "zpf-hook-handle";

/// 句柄槽位 CBOR 标签号（ADR-006，与 `zpf-codec` 一致）。
const HANDLE_TAG: u64 = 40101;

// ---------------------------------------------------------------------------
// 公开 DTO（与 `zpf:kernel@2.0.0` 契约严格对齐）
// ---------------------------------------------------------------------------

/// Hook 点调度模式（对应 `zpf:kernel/ext@2.0.0.hook-mode`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookMode {
    Observe,
    Transform,
    Gate,
    Collect,
}

impl HookMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::Transform => "transform",
            Self::Gate => "gate",
            Self::Collect => "collect",
        }
    }

    fn parse(raw: &str) -> Result<Self> {
        match raw {
            "observe" => Ok(Self::Observe),
            "transform" => Ok(Self::Transform),
            "gate" => Ok(Self::Gate),
            "collect" => Ok(Self::Collect),
            other => Err(Error::invalid_argument(format!(
                "未知的 hook-mode `{other}`（支持 observe、transform、gate、collect）"
            ))),
        }
    }
}

/// 处理器失败时的容错策略（对应 `zpf:kernel/ext@2.0.0.fail-policy`）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum FailPolicy {
    #[default]
    Open,
    Closed,
}

impl FailPolicy {
    fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Closed => "closed",
        }
    }

    fn parse(raw: &str) -> Result<Self> {
        match raw {
            "open" => Ok(Self::Open),
            "closed" => Ok(Self::Closed),
            other => Err(Error::invalid_argument(format!(
                "未知的 fail-policy `{other}`（支持 open、closed）"
            ))),
        }
    }
}

/// 门控裁决枚举（对应 `zpf:kernel/ext@2.0.0.decision`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Decision {
    Allow = 0,
    Defer = 1,
    Ask = 2,
    Deny = 3,
}

impl Decision {
    fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Ask => "ask",
            Self::Defer => "defer",
            Self::Deny => "deny",
        }
    }

    fn parse(raw: &str) -> Result<Self> {
        match raw {
            "allow" => Ok(Self::Allow),
            "ask" => Ok(Self::Ask),
            "defer" => Ok(Self::Defer),
            "deny" => Ok(Self::Deny),
            other => Err(Error::invalid_argument(format!(
                "未知的 decision `{other}`（支持 allow、ask、defer、deny）"
            ))),
        }
    }
}

/// 门控裁决详情（对应 `zpf:kernel/ext@2.0.0.decision-outcome`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionOutcome {
    pub kind: Decision,
    pub reason: Option<String>,
}

/// Hook 点声明描述（对应 `zpf:kernel/ext@2.0.0.hook-point`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookPointSpec {
    pub id: String,
    pub mode: HookMode,
    pub payload_type: String,
    pub matcher_field: Option<String>,
    pub timeout_ms: Option<u64>,
    pub fail: FailPolicy,
    pub aliases: Vec<String>,
    pub doc: String,
}

impl HookPointSpec {
    /// 以最简字段构造 Hook 点声明。
    pub fn new(id: impl Into<String>, mode: HookMode) -> Self {
        Self {
            id: id.into(),
            mode,
            payload_type: String::new(),
            matcher_field: None,
            timeout_ms: None,
            fail: FailPolicy::Open,
            aliases: Vec::new(),
            doc: String::new(),
        }
    }
}

/// Hook 订阅描述（对应 `zpf:kernel/ext@2.0.0.subscription`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionSpec {
    pub point: String,
    pub handler: String,
    pub matcher: Option<String>,
    pub filter: Vec<(String, String)>,
    pub priority: i32,
    pub timeout_ms: Option<u64>,
}

impl SubscriptionSpec {
    /// 构造默认优先级为 100 的 Hook 订阅。
    pub fn new(point: impl Into<String>, handler: impl Into<String>) -> Self {
        Self {
            point: point.into(),
            handler: handler.into(),
            matcher: None,
            filter: Vec::new(),
            priority: 100,
            timeout_ms: None,
        }
    }
}

/// 已登记订阅的查询结果（对应 `zpf:kernel/ext@2.0.0.subscription-info`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionInfo {
    pub id: u64,
    pub subscriber: String,
    pub sub: SubscriptionSpec,
    pub dormant: bool,
}

/// 已登记扩展贡献的查询结果（对应 `zpf:kernel/ext@2.0.0.contribution-info`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContributionInfo {
    pub id: u64,
    pub owner: String,
    pub point: String,
    pub descriptor: Vec<u8>,
}

/// 触发 Hook 时的调用上下文（对应 `zpf:kernel/ext@2.0.0.fire-context`）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FireContext {
    pub attrs: Vec<(String, String)>,
    pub await_observers: bool,
}

/// Hook 回调执行产出（对应 `zpf:kernel/ext@2.0.0.hook-outcome`）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HookOutcome {
    pub decision: Option<DecisionOutcome>,
    pub replace: Option<Vec<u8>>,
    pub patch: Option<String>,
    pub updated_input: Option<Vec<u8>>,
    pub context: Vec<Vec<u8>>,
    pub halt: Option<String>,
    pub message: Option<String>,
}

impl HookOutcome {
    /// 返回空产出。
    pub fn empty() -> Self {
        Self::default()
    }

    /// 构造 `Allow` 门控产出。
    pub fn allow() -> Self {
        Self {
            decision: Some(DecisionOutcome {
                kind: Decision::Allow,
                reason: None,
            }),
            ..Self::default()
        }
    }

    /// 构造 `Deny` 门控产出。
    pub fn deny(reason: impl Into<String>) -> Self {
        Self {
            decision: Some(DecisionOutcome {
                kind: Decision::Deny,
                reason: Some(reason.into()),
            }),
            ..Self::default()
        }
    }
}

/// 入站 `zpf-hook-handle` 解码后的请求载荷。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookRequest {
    pub point: String,
    pub handler: String,
    pub payload: Vec<u8>,
    pub ctx: FireContext,
}

/// 扩展点与 Hook 总线变更事件（对应 `zpf:kernel/ext@2.0.0.ext-event`）。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExtEvent {
    PointDeclared(HookPointSpec),
    PointRemoved(String),
    Subscribed(u64, String),
    Unsubscribed(u64),
    Contributed(u64, String),
    Withdrawn(u64),
    /// 未知扩展事件分支（ADR-015 `@open` 前向兼容，载荷已拒绝携带 Tag `40101` 句柄）。
    Unknown {
        tag: String,
        payload: Option<Vec<u8>>,
    },
}

// ---------------------------------------------------------------------------
// ScopeHandle（层级效应作用域句柄）
// ---------------------------------------------------------------------------

type ScopeCleanup = Box<dyn FnOnce() + Send + 'static>;

#[derive(Default)]
struct ScopeCleanups {
    items: Vec<(u64, ScopeCleanup)>,
    disposed: bool,
    next_id: u64,
}

impl ScopeCleanups {
    fn add(&mut self, cleanup: ScopeCleanup) -> u64 {
        self.next_id += 1;
        let id = self.next_id;
        self.items.push((id, cleanup));
        id
    }

    fn remove(&mut self, id: u64) {
        if id == 0 {
            return;
        }
        if let Some(idx) = self.items.iter().position(|(item_id, _)| *item_id == id) {
            let _ = self.items.remove(idx);
        }
    }
}

fn run_scope_cleanups(cleanups: &Mutex<ScopeCleanups>) {
    let items = {
        let mut guard = lock(cleanups);
        if guard.disposed {
            return;
        }
        guard.disposed = true;
        std::mem::take(&mut guard.items)
    };
    // 在锁外按 LIFO 逆序执行本地清理回调，避免重入死锁。
    for (_, cleanup) in items.into_iter().rev() {
        cleanup();
    }
}

/// 内核层级效应作用域句柄（对应 `zpf:kernel/scope@2.0.0.scope`）。
///
/// 丢弃 [`ScopeHandle`] 时，会先按 LIFO 触发本作用域及未释放子作用域的本地清理回调，
/// 再由底层 [`Handle`] 向内核发送 `$release`，按 LIFO 递归撤销关联的 Hook 点、订阅、贡献与受管注册能力。
pub struct ScopeHandle {
    ctx: HostContext,
    handle: Handle,
    local_cleanups: Arc<Mutex<ScopeCleanups>>,
    parent_detach: Option<(Arc<Mutex<ScopeCleanups>>, u64)>,
}

impl std::fmt::Debug for ScopeHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScopeHandle")
            .field("handle", &self.handle)
            .finish_non_exhaustive()
    }
}

impl Drop for ScopeHandle {
    fn drop(&mut self) {
        if let Some((parent_cleanups, entry_id)) = self.parent_detach.take() {
            lock(&parent_cleanups).remove(entry_id);
        }
        run_scope_cleanups(&self.local_cleanups);
    }
}

impl ScopeHandle {
    pub(crate) async fn root(ctx: &HostContext, label: Option<&str>) -> Result<Self> {
        let svc = ctx.lookup_one(SCOPE_INTERFACE_REQ, "", BindMode::Rebindable)?;
        let payload = encode_scope_root_args(label);
        let res = ctx
            .invoke(svc, "root", payload, Codec::Cbor, InvokeOpts::default())
            .await;
        let _ = ctx.release(svc);
        let reply = res?;
        let handle = take_scope_handle_from_reply(reply)?;
        Ok(Self {
            ctx: ctx.clone(),
            handle,
            local_cleanups: Arc::default(),
            parent_detach: None,
        })
    }

    pub(crate) fn add_local_cleanup(&self, cleanup: impl FnOnce() + Send + 'static) -> u64 {
        let mut guard = lock(&self.local_cleanups);
        if guard.disposed {
            drop(guard);
            cleanup();
            return 0;
        }
        guard.add(Box::new(cleanup))
    }

    fn cleanups_arc(&self) -> Arc<Mutex<ScopeCleanups>> {
        Arc::clone(&self.local_cleanups)
    }

    #[cfg(test)]
    pub(crate) fn local_cleanup_count(&self) -> usize {
        lock(&self.local_cleanups).items.len()
    }

    /// 在当前作用域下创建一个嵌套子作用域。
    pub async fn child(&self, label: &str) -> Result<ScopeHandle> {
        let payload = encode_scope_child_args(label);
        let reply = self
            .ctx
            .invoke(
                self.handle.service(),
                "scope.child",
                payload,
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await?;
        let handle = take_scope_handle_from_reply(reply)?;
        let child_cleanups: Arc<Mutex<ScopeCleanups>> = Arc::default();
        let child_for_parent = Arc::clone(&child_cleanups);
        let parent_entry_id = {
            let mut guard = lock(&self.local_cleanups);
            if guard.disposed {
                drop(guard);
                run_scope_cleanups(&child_for_parent);
                0
            } else {
                guard.add(Box::new(move || {
                    run_scope_cleanups(&child_for_parent);
                }))
            }
        };
        Ok(Self {
            ctx: self.ctx.clone(),
            handle,
            local_cleanups: child_cleanups,
            parent_detach: (parent_entry_id != 0)
                .then(|| (Arc::clone(&self.local_cleanups), parent_entry_id)),
        })
    }

    /// 查询当前作用域的全局唯一编号。
    pub async fn id(&self) -> Result<u64> {
        let reply = self
            .ctx
            .invoke(
                self.handle.service(),
                "scope.id",
                Bytes::from_static(&[0xa0]),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await?;
        decode_u64(&reply.payload)
    }

    /// 查询当前作用域的标签。
    pub async fn label(&self) -> Result<String> {
        let reply = self
            .ctx
            .invoke(
                self.handle.service(),
                "scope.label",
                Bytes::from_static(&[0xa0]),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await?;
        decode_text(&reply.payload)
    }

    /// 将本实例已注册的能力编号绑定到当前作用域；作用域释放时自动 `unregister`。
    pub async fn bind_registration(&self, reg_id: u64) -> Result<()> {
        let payload = encode_scope_bind_registration_args(reg_id);
        let reply = self
            .ctx
            .invoke(
                self.handle.service(),
                "scope.bind-registration",
                payload,
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await?;
        decode_unit_result(&reply.payload)
    }

    /// 返回底层作用域对象的 [`ServiceRef`]。
    pub fn as_service_ref(&self) -> ServiceRef {
        self.handle.service()
    }

    /// 借用底层 [`Handle`]（用于随 `ExtClient` 请求传递 `Arg::Borrow`）。
    pub fn handle(&self) -> &Handle {
        &self.handle
    }
}

fn take_scope_handle_from_reply(mut reply: Reply) -> Result<Handle> {
    let idx = decode_handle_slot(&reply.payload)? as usize;
    if idx >= reply.handles.len() {
        return Err(Error::internal(format!(
            "scope 应答句柄下标 {idx} 超出返回句柄数量 {}",
            reply.handles.len()
        )));
    }
    Ok(reply.handles.remove(idx))
}

// ---------------------------------------------------------------------------
// HookDispatcher（命名与匿名 Hook 回调分发器）
// ---------------------------------------------------------------------------

/// Hook 异步回调返回的装箱 Future 类型。
pub type BoxHookFuture = Pin<Box<dyn Future<Output = Result<HookOutcome>> + Send + 'static>>;

/// Hook 异步回调闭包类型。
pub type HookHandlerFn = Arc<dyn Fn(HookRequest) -> BoxHookFuture + Send + Sync>;

struct SubHandlerEntry {
    name: String,
    handler: HookHandlerFn,
    seq: u64,
    scope_detach: Option<ScopeCleanup>,
}

#[derive(Default)]
struct HookDispatcherState {
    handlers: HashMap<String, HookHandlerFn>,
    explicit_handlers: HashMap<String, HookHandlerFn>,
    auto_subs: HashMap<u64, SubHandlerEntry>,
    next_entry_seq: u64,
}

impl HookDispatcherState {
    fn latest_sub_handler(&self, name: &str) -> Option<HookHandlerFn> {
        self.auto_subs
            .values()
            .filter(|entry| entry.name == name)
            .max_by_key(|entry| entry.seq)
            .map(|entry| Arc::clone(&entry.handler))
    }

    fn restore_handler_after_removal(&mut self, name: &str) {
        // 统一优先切回剩余同 name 活跃订阅中最近注册的一条，其次恢复显式处理器，否则删除键。
        if let Some(remaining) = self.latest_sub_handler(name) {
            self.handlers.insert(name.to_string(), remaining);
        } else if let Some(explicit) = self.explicit_handlers.get(name).cloned() {
            self.handlers.insert(name.to_string(), explicit);
        } else {
            self.handlers.remove(name);
        }
    }
}

/// 插件实例内的 Hook 回调分发表（挂在 `HostInner` 上跨 `HostContext` 克隆共享）。
#[derive(Default)]
pub struct HookDispatcher {
    state: Mutex<HookDispatcherState>,
    next_seq: AtomicU64,
}

impl HookDispatcher {
    /// 登记一个命名 Hook 处理器（供静态 `[[hooks]]` 或显式 `subscribe` 回调分发）。
    pub fn register_handler<F, Fut>(&self, name: impl Into<String>, f: F)
    where
        F: Fn(HookRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<HookOutcome>> + Send + 'static,
    {
        let boxed: HookHandlerFn = Arc::new(move |req| Box::pin(f(req)));
        let name = name.into();
        let mut st = lock(&self.state);
        st.explicit_handlers.insert(name.clone(), boxed.clone());
        st.handlers.insert(name, boxed);
    }

    /// 注销指定名称的 Hook 处理器，返回是否原本存在。
    pub fn unregister_handler(&self, name: &str) -> bool {
        let mut st = lock(&self.state);
        let removed_explicit = st.explicit_handlers.remove(name).is_some();
        let removed_active = st.handlers.remove(name).is_some();
        removed_explicit || removed_active
    }

    /// 检查是否已登记指定名称的处理器。
    pub fn has_handler(&self, name: &str) -> bool {
        lock(&self.state).handlers.contains_key(name)
    }

    pub(crate) fn is_empty(&self) -> bool {
        lock(&self.state).handlers.is_empty()
    }

    pub(crate) fn next_auto_handler_name(&self) -> String {
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed) + 1;
        format!("__zpf_sdk_hook_{seq}")
    }

    pub(crate) fn install_subscription_handler(&self, name: &str, handler: HookHandlerFn) {
        lock(&self.state).handlers.insert(name.to_string(), handler);
    }

    pub(crate) fn rollback_subscription_handler(&self, name: &str, installed: &HookHandlerFn) {
        let mut st = lock(&self.state);
        let matches_current = st
            .handlers
            .get(name)
            .is_some_and(|cur| Arc::ptr_eq(cur, installed));
        if !matches_current {
            return;
        }
        st.restore_handler_after_removal(name);
    }

    pub(crate) fn bind_subscription_handler(
        &self,
        sub_id: u64,
        handler_name: String,
        handler: HookHandlerFn,
    ) {
        let mut st = lock(&self.state);
        st.next_entry_seq += 1;
        let seq = st.next_entry_seq;
        st.auto_subs.insert(
            sub_id,
            SubHandlerEntry {
                name: handler_name,
                handler,
                seq,
                scope_detach: None,
            },
        );
    }

    pub(crate) fn attach_subscription_scope_detach(&self, sub_id: u64, detach: ScopeCleanup) {
        if let Some(entry) = lock(&self.state).auto_subs.get_mut(&sub_id) {
            entry.scope_detach = Some(detach);
        }
    }

    pub(crate) fn cleanup_subscription_handler(&self, sub_id: u64) {
        let scope_detach = {
            let mut st = lock(&self.state);
            let Some(removed) = st.auto_subs.remove(&sub_id) else {
                return;
            };
            let matches_current = st
                .handlers
                .get(&removed.name)
                .is_some_and(|cur| Arc::ptr_eq(cur, &removed.handler));
            if matches_current {
                st.restore_handler_after_removal(&removed.name);
            }
            removed.scope_detach
        };
        // 在锁外摘除作用域里的清理条目，避免与 ScopeHandle::drop 反向加锁死锁。
        if let Some(detach) = scope_detach {
            detach();
        }
    }

    /// 根据入站 `zpf-hook-handle` 调用尝试分发至已注册的闭包；未命中返回 `Ok(None)`。
    pub(crate) async fn try_dispatch(&self, call: &Call) -> Result<Option<Reply>> {
        if call.method != HOOK_HANDLE_METHOD || call.object_id != 0 || self.is_empty() {
            return Ok(None);
        }
        let req = decode_hook_handle_args(&call.payload)?;
        let handler = lock(&self.state).handlers.get(&req.handler).cloned();
        let Some(handler) = handler else {
            return Ok(None);
        };
        let outcome = handler(req).await;
        let payload = encode_hook_outcome_result(&outcome);
        Ok(Some(Reply::new(payload, Codec::Cbor)))
    }
}

// ---------------------------------------------------------------------------
// ExtClient 与 ExtWatch（zpf.kernel/ext@2.0.0 客户端）
// ---------------------------------------------------------------------------

/// 内核内置 `zpf.kernel/ext@2.0.0` 客户端封装。
#[derive(Clone)]
pub struct ExtClient {
    ctx: HostContext,
}

impl ExtClient {
    pub(crate) fn new(ctx: HostContext) -> Self {
        Self { ctx }
    }

    async fn invoke_ext(
        &self,
        method: &str,
        payload: Bytes,
        opts: InvokeOpts,
        scope: Option<&ScopeHandle>,
    ) -> Result<Reply> {
        let svc = self
            .ctx
            .lookup_one(EXT_INTERFACE_REQ, "", BindMode::Rebindable)?;
        let res = match scope {
            Some(s) => {
                self.ctx
                    .invoke_with_handles(
                        svc,
                        method,
                        payload,
                        Codec::Cbor,
                        opts,
                        vec![Arg::Borrow(s.handle())],
                    )
                    .await
            }
            None => {
                self.ctx
                    .invoke(svc, method, payload, Codec::Cbor, opts)
                    .await
            }
        };
        let _ = self.ctx.release(svc);
        res
    }

    /// 声明一个 Hook 点。
    pub async fn declare_point(
        &self,
        point: &HookPointSpec,
        scope: Option<&ScopeHandle>,
    ) -> Result<()> {
        let payload = encode_declare_point_args(point, scope.map(|_| 0));
        let reply = self
            .invoke_ext("declare-point", payload, InvokeOpts::default(), scope)
            .await?;
        decode_unit_result(&reply.payload)
    }

    /// 订阅指定 Hook 点（回调处理名由 `sub.handler` 指定）。
    pub async fn subscribe(
        &self,
        sub: &SubscriptionSpec,
        scope: Option<&ScopeHandle>,
    ) -> Result<u64> {
        let payload = encode_subscribe_args(sub, scope.map(|_| 0));
        let reply = self
            .invoke_ext("subscribe", payload, InvokeOpts::default(), scope)
            .await?;
        decode_u64_result(&reply.payload)
    }

    /// 登记异步回调并订阅指定 Hook 点；若 `sub.handler` 为空则自动生成唯一处理器名。
    ///
    /// 若向内核订阅失败，仅在当前槽位仍指向本次安装闭包时恢复先前处理器（或移除）。
    /// 若传入 `scope`，作用域丢弃时会自动清理本条订阅对应的本地回调。
    pub async fn subscribe_with_fn<F, Fut>(
        &self,
        mut sub: SubscriptionSpec,
        scope: Option<&ScopeHandle>,
        f: F,
    ) -> Result<u64>
    where
        F: Fn(HookRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<HookOutcome>> + Send + 'static,
    {
        if sub.handler.is_empty() {
            sub.handler = self.ctx.hook_dispatcher().next_auto_handler_name();
        }
        let handler_name = sub.handler.clone();
        let handler_arc: HookHandlerFn = Arc::new(move |req| Box::pin(f(req)));
        self.ctx
            .hook_dispatcher()
            .install_subscription_handler(&handler_name, Arc::clone(&handler_arc));
        match self.subscribe(&sub, scope).await {
            Ok(id) => {
                self.ctx
                    .hook_dispatcher()
                    .bind_subscription_handler(id, handler_name, handler_arc);
                if let Some(s) = scope {
                    let ctx = self.ctx.clone();
                    let entry_id = s.add_local_cleanup(move || {
                        ctx.hook_dispatcher().cleanup_subscription_handler(id);
                    });
                    if entry_id != 0 {
                        let scope_cleanups = s.cleanups_arc();
                        self.ctx.hook_dispatcher().attach_subscription_scope_detach(
                            id,
                            Box::new(move || {
                                lock(&scope_cleanups).remove(entry_id);
                            }),
                        );
                    }
                }
                Ok(id)
            }
            Err(err) => {
                self.ctx
                    .hook_dispatcher()
                    .rollback_subscription_handler(&handler_name, &handler_arc);
                Err(err)
            }
        }
    }

    /// 取消一条 Hook 订阅（若由 `subscribe_with_fn` 自动登记处理器，则同步清理本地表项）。
    pub async fn unsubscribe(&self, id: u64) -> Result<()> {
        let payload = encode_id_args(id);
        let reply = self
            .invoke_ext("unsubscribe", payload, InvokeOpts::default(), None)
            .await?;
        decode_unit_result(&reply.payload)?;
        self.ctx.hook_dispatcher().cleanup_subscription_handler(id);
        Ok(())
    }

    /// 触发指定 Hook 点（默认豁免内核超时，遵循 `@timeout(none)`）。
    pub async fn fire(
        &self,
        point: &str,
        payload: &[u8],
        ctx: &FireContext,
    ) -> Result<HookOutcome> {
        self.fire_with_opts(point, payload, ctx, InvokeOpts::default().no_deadline())
            .await
    }

    /// 以自定义 [`InvokeOpts`] 触发指定 Hook 点。
    pub async fn fire_with_opts(
        &self,
        point: &str,
        payload: &[u8],
        ctx: &FireContext,
        opts: InvokeOpts,
    ) -> Result<HookOutcome> {
        let wire = encode_fire_args(point, payload, ctx);
        let reply = self.invoke_ext("fire", wire, opts, None).await?;
        decode_hook_outcome_result(&reply.payload)
    }

    /// 声明一个扩展点。
    pub async fn declare_extension_point(
        &self,
        id: &str,
        schema: Option<&str>,
        doc: &str,
        scope: Option<&ScopeHandle>,
    ) -> Result<()> {
        let payload = encode_declare_extension_point_args(id, schema, doc, scope.map(|_| 0));
        let reply = self
            .invoke_ext(
                "declare-extension-point",
                payload,
                InvokeOpts::default(),
                scope,
            )
            .await?;
        decode_unit_result(&reply.payload)
    }

    /// 向扩展点提交贡献条目，返回贡献 ID。
    pub async fn contribute(
        &self,
        point: &str,
        descriptor: &[u8],
        scope: Option<&ScopeHandle>,
    ) -> Result<u64> {
        let payload = encode_contribute_args(point, descriptor, scope.map(|_| 0));
        let reply = self
            .invoke_ext("contribute", payload, InvokeOpts::default(), scope)
            .await?;
        decode_u64_result(&reply.payload)
    }

    /// 撤回一条已提交的扩展贡献。
    pub async fn withdraw(&self, id: u64) -> Result<()> {
        let payload = encode_id_args(id);
        let reply = self
            .invoke_ext("withdraw", payload, InvokeOpts::default(), None)
            .await?;
        decode_unit_result(&reply.payload)
    }

    /// 列出已声明的 Hook 点（可按前缀过滤）。
    pub async fn list_points(&self, prefix: Option<&str>) -> Result<Vec<HookPointSpec>> {
        let payload = encode_opt_prefix_args(prefix);
        let reply = self
            .invoke_ext("list-points", payload, InvokeOpts::default(), None)
            .await?;
        decode_hook_point_list(&reply.payload)
    }

    /// 列出指定 Hook 点的全部订阅。
    pub async fn list_subscriptions(&self, point: &str) -> Result<Vec<SubscriptionInfo>> {
        let payload = encode_point_args(point);
        let reply = self
            .invoke_ext("list-subscriptions", payload, InvokeOpts::default(), None)
            .await?;
        decode_subscription_info_list(&reply.payload)
    }

    /// 列出指定扩展点的全部贡献。
    pub async fn list_contributions(&self, point: &str) -> Result<Vec<ContributionInfo>> {
        let payload = encode_point_args(point);
        let reply = self
            .invoke_ext("list-contributions", payload, InvokeOpts::default(), None)
            .await?;
        decode_contribution_info_list(&reply.payload)
    }

    /// 打开扩展总线变更事件流（默认豁免超时 `@timeout(none)`）。
    pub async fn watch(&self, prefix: Option<&str>) -> Result<ExtWatch> {
        let svc = self
            .ctx
            .lookup_one(EXT_INTERFACE_REQ, "", BindMode::Rebindable)?;
        let payload = encode_opt_prefix_args(prefix);
        let opts = InvokeOpts::default().no_deadline();
        let opened = self
            .ctx
            .open_stream(svc, "watch", payload, Codec::Cbor, opts)
            .await;
        let _ = self.ctx.release(svc);
        let end = opened?;
        Ok(ExtWatch { end })
    }
}

/// [`ExtClient::watch`] 返回的扩展总线事件流读取器。
pub struct ExtWatch {
    end: StreamEnd,
}

impl ExtWatch {
    /// 读取下一条扩展事件；流正常结束返回 `Ok(None)`。
    pub async fn next(&mut self) -> Result<Option<ExtEvent>> {
        match self.end.rx.recv().await {
            None | Some(Frame::End) => Ok(None),
            Some(Frame::Error(err)) => Err(err),
            Some(Frame::Data(bytes)) => decode_ext_event(&bytes).map(Some),
        }
    }
}

// ---------------------------------------------------------------------------
// 零依赖最小确定性 CBOR 编解码（RFC 8949 第 4.2 节，与 zpf-kernel::cbor_wire 逐字节一致）
// ---------------------------------------------------------------------------

fn write_head(out: &mut Vec<u8>, major: u8, arg: u64) {
    let m = major << 5;
    if arg < 24 {
        out.push(m | arg as u8);
    } else if arg <= u64::from(u8::MAX) {
        out.push(m | 24);
        out.push(arg as u8);
    } else if arg <= u64::from(u16::MAX) {
        out.push(m | 25);
        out.extend_from_slice(&(arg as u16).to_be_bytes());
    } else if arg <= u64::from(u32::MAX) {
        out.push(m | 26);
        out.extend_from_slice(&(arg as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&arg.to_be_bytes());
    }
}

fn text_bytes(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() + 2);
    write_head(&mut out, 3, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
    out
}

fn u64_bytes(v: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(9);
    write_head(&mut out, 0, v);
    out
}

fn i32_bytes(v: i32) -> Vec<u8> {
    let mut out = Vec::with_capacity(9);
    if v >= 0 {
        write_head(&mut out, 0, v as u64);
    } else {
        write_head(&mut out, 1, (-1_i64 - i64::from(v)) as u64);
    }
    out
}

fn bool_bytes(v: bool) -> Vec<u8> {
    vec![if v { 0xf5 } else { 0xf4 }]
}

fn null_bytes() -> Vec<u8> {
    vec![0xf6]
}

fn byte_string_bytes(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len() + 5);
    write_head(&mut out, 2, b.len() as u64);
    out.extend_from_slice(b);
    out
}

fn opt_text_bytes(opt: Option<&str>) -> Vec<u8> {
    match opt {
        Some(s) => text_bytes(s),
        None => null_bytes(),
    }
}

fn opt_u64_bytes(opt: Option<u64>) -> Vec<u8> {
    match opt {
        Some(v) => u64_bytes(v),
        None => null_bytes(),
    }
}

fn opt_bytes_val(opt: Option<&[u8]>) -> Vec<u8> {
    match opt {
        Some(b) => byte_string_bytes(b),
        None => null_bytes(),
    }
}

fn opt_handle_slot_bytes(slot: Option<u32>) -> Vec<u8> {
    match slot {
        Some(idx) => {
            let mut out = Vec::with_capacity(8);
            write_head(&mut out, 6, HANDLE_TAG);
            write_head(&mut out, 0, u64::from(idx));
            out
        }
        None => null_bytes(),
    }
}

fn sorted_map_bytes(mut entries: Vec<(Vec<u8>, Vec<u8>)>) -> Vec<u8> {
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out = Vec::new();
    write_head(&mut out, 5, entries.len() as u64);
    for (k, v) in entries {
        out.extend_from_slice(&k);
        out.extend_from_slice(&v);
    }
    out
}

fn encode_string_list_bytes(items: &[String]) -> Vec<u8> {
    let mut out = Vec::new();
    write_head(&mut out, 4, items.len() as u64);
    for item in items {
        out.extend_from_slice(&text_bytes(item));
    }
    out
}

fn encode_kv_list_bytes(items: &[(String, String)]) -> Vec<u8> {
    let mut out = Vec::new();
    write_head(&mut out, 4, items.len() as u64);
    for (k, v) in items {
        let rec = sorted_map_bytes(vec![
            (text_bytes("key"), text_bytes(k)),
            (text_bytes("value"), text_bytes(v)),
        ]);
        out.extend_from_slice(&rec);
    }
    out
}

fn encode_bytes_list_bytes(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    write_head(&mut out, 4, items.len() as u64);
    for item in items {
        out.extend_from_slice(&byte_string_bytes(item));
    }
    out
}

fn encode_kernel_error_bytes(err: &Error) -> Vec<u8> {
    let details = match &err.details {
        Some(b) => byte_string_bytes(b),
        None => null_bytes(),
    };
    sorted_map_bytes(vec![
        (text_bytes("code"), u64_bytes(u64::from(err.code.as_u32()))),
        (text_bytes("message"), text_bytes(&err.message)),
        (text_bytes("details"), details),
        (text_bytes("retryable"), bool_bytes(err.retryable)),
    ])
}

fn encode_hook_point_bytes(p: &HookPointSpec) -> Vec<u8> {
    sorted_map_bytes(vec![
        (text_bytes("id"), text_bytes(&p.id)),
        (text_bytes("mode"), text_bytes(p.mode.as_str())),
        (text_bytes("payload-type"), text_bytes(&p.payload_type)),
        (
            text_bytes("matcher-field"),
            opt_text_bytes(p.matcher_field.as_deref()),
        ),
        (text_bytes("timeout-ms"), opt_u64_bytes(p.timeout_ms)),
        (text_bytes("fail"), text_bytes(p.fail.as_str())),
        (text_bytes("aliases"), encode_string_list_bytes(&p.aliases)),
        (text_bytes("doc"), text_bytes(&p.doc)),
    ])
}

fn encode_subscription_bytes(sub: &SubscriptionSpec) -> Vec<u8> {
    sorted_map_bytes(vec![
        (text_bytes("point"), text_bytes(&sub.point)),
        (text_bytes("handler"), text_bytes(&sub.handler)),
        (
            text_bytes("matcher"),
            opt_text_bytes(sub.matcher.as_deref()),
        ),
        (text_bytes("filter"), encode_kv_list_bytes(&sub.filter)),
        (text_bytes("priority"), i32_bytes(sub.priority)),
        (text_bytes("timeout-ms"), opt_u64_bytes(sub.timeout_ms)),
    ])
}

fn encode_fire_context_bytes(ctx: &FireContext) -> Vec<u8> {
    sorted_map_bytes(vec![
        (text_bytes("attrs"), encode_kv_list_bytes(&ctx.attrs)),
        (
            text_bytes("await-observers"),
            bool_bytes(ctx.await_observers),
        ),
    ])
}

fn encode_decision_outcome_bytes(d: &DecisionOutcome) -> Vec<u8> {
    sorted_map_bytes(vec![
        (text_bytes("kind"), text_bytes(d.kind.as_str())),
        (text_bytes("reason"), opt_text_bytes(d.reason.as_deref())),
    ])
}

fn encode_hook_outcome_bytes(outcome: &HookOutcome) -> Vec<u8> {
    let decision = match &outcome.decision {
        Some(d) => encode_decision_outcome_bytes(d),
        None => null_bytes(),
    };
    sorted_map_bytes(vec![
        (text_bytes("decision"), decision),
        (
            text_bytes("replace"),
            opt_bytes_val(outcome.replace.as_deref()),
        ),
        (
            text_bytes("patch"),
            opt_text_bytes(outcome.patch.as_deref()),
        ),
        (
            text_bytes("updated-input"),
            opt_bytes_val(outcome.updated_input.as_deref()),
        ),
        (
            text_bytes("context"),
            encode_bytes_list_bytes(&outcome.context),
        ),
        (text_bytes("halt"), opt_text_bytes(outcome.halt.as_deref())),
        (
            text_bytes("message"),
            opt_text_bytes(outcome.message.as_deref()),
        ),
    ])
}

pub(crate) fn encode_hook_outcome_result(res: &Result<HookOutcome>) -> Bytes {
    let map = match res {
        Ok(outcome) => {
            sorted_map_bytes(vec![(text_bytes("ok"), encode_hook_outcome_bytes(outcome))])
        }
        Err(e) => sorted_map_bytes(vec![(text_bytes("err"), encode_kernel_error_bytes(e))]),
    };
    Bytes::from(map)
}

fn encode_scope_root_args(label: Option<&str>) -> Bytes {
    Bytes::from(sorted_map_bytes(vec![(
        text_bytes("label"),
        opt_text_bytes(label),
    )]))
}

fn encode_scope_child_args(label: &str) -> Bytes {
    Bytes::from(sorted_map_bytes(vec![(
        text_bytes("label"),
        text_bytes(label),
    )]))
}

fn encode_scope_bind_registration_args(reg_id: u64) -> Bytes {
    Bytes::from(sorted_map_bytes(vec![(
        text_bytes("registration"),
        u64_bytes(reg_id),
    )]))
}

fn encode_declare_point_args(p: &HookPointSpec, scope_slot: Option<u32>) -> Bytes {
    Bytes::from(sorted_map_bytes(vec![
        (text_bytes("p"), encode_hook_point_bytes(p)),
        (text_bytes("s"), opt_handle_slot_bytes(scope_slot)),
    ]))
}

fn encode_subscribe_args(sub: &SubscriptionSpec, scope_slot: Option<u32>) -> Bytes {
    Bytes::from(sorted_map_bytes(vec![
        (text_bytes("sub"), encode_subscription_bytes(sub)),
        (text_bytes("s"), opt_handle_slot_bytes(scope_slot)),
    ]))
}

fn encode_id_args(id: u64) -> Bytes {
    Bytes::from(sorted_map_bytes(vec![(text_bytes("id"), u64_bytes(id))]))
}

fn encode_fire_args(point: &str, payload: &[u8], ctx: &FireContext) -> Bytes {
    Bytes::from(sorted_map_bytes(vec![
        (text_bytes("point"), text_bytes(point)),
        (text_bytes("payload"), byte_string_bytes(payload)),
        (text_bytes("ctx"), encode_fire_context_bytes(ctx)),
    ]))
}

fn encode_declare_extension_point_args(
    id: &str,
    schema: Option<&str>,
    doc: &str,
    scope_slot: Option<u32>,
) -> Bytes {
    Bytes::from(sorted_map_bytes(vec![
        (text_bytes("id"), text_bytes(id)),
        (text_bytes("schema"), opt_text_bytes(schema)),
        (text_bytes("doc"), text_bytes(doc)),
        (text_bytes("s"), opt_handle_slot_bytes(scope_slot)),
    ]))
}

fn encode_contribute_args(point: &str, descriptor: &[u8], scope_slot: Option<u32>) -> Bytes {
    Bytes::from(sorted_map_bytes(vec![
        (text_bytes("point"), text_bytes(point)),
        (text_bytes("descriptor"), byte_string_bytes(descriptor)),
        (text_bytes("s"), opt_handle_slot_bytes(scope_slot)),
    ]))
}

fn encode_opt_prefix_args(prefix: Option<&str>) -> Bytes {
    Bytes::from(sorted_map_bytes(vec![(
        text_bytes("prefix"),
        opt_text_bytes(prefix),
    )]))
}

fn encode_point_args(point: &str) -> Bytes {
    Bytes::from(sorted_map_bytes(vec![(
        text_bytes("point"),
        text_bytes(point),
    )]))
}

// ---------------------------------------------------------------------------
// CBOR 解码器
// ---------------------------------------------------------------------------

/// CBOR 最大嵌套深度上限，防止恶意构造深层嵌套载荷引发栈溢出。
const MAX_CBOR_DEPTH: usize = 64;

#[derive(Debug, Clone)]
enum CVal {
    Uint(u64),
    NegInt(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<CVal>),
    Map(Vec<(String, CVal)>),
    Tag(u64, Box<CVal>),
    Bool(bool),
    Null,
    Simple(#[allow(dead_code)] u8),
    Float,
}

fn read_head(input: &[u8], pos: &mut usize) -> Result<(u8, u8, u64)> {
    if *pos >= input.len() {
        return Err(Error::invalid_argument("CBOR 载荷意外截断"));
    }
    let b = input[*pos];
    *pos += 1;
    let major = b >> 5;
    let info = b & 0x1f;
    let arg = match info {
        0..=23 => u64::from(info),
        24 => {
            let end = pos
                .checked_add(1)
                .filter(|&e| e <= input.len())
                .ok_or_else(|| Error::invalid_argument("CBOR u8 长度截断"))?;
            let v = input[*pos];
            *pos = end;
            u64::from(v)
        }
        25 => {
            let end = pos
                .checked_add(2)
                .filter(|&e| e <= input.len())
                .ok_or_else(|| Error::invalid_argument("CBOR u16 长度截断"))?;
            let v = u16::from_be_bytes([input[*pos], input[*pos + 1]]);
            *pos = end;
            u64::from(v)
        }
        26 => {
            let end = pos
                .checked_add(4)
                .filter(|&e| e <= input.len())
                .ok_or_else(|| Error::invalid_argument("CBOR u32 长度截断"))?;
            let v = u32::from_be_bytes([
                input[*pos],
                input[*pos + 1],
                input[*pos + 2],
                input[*pos + 3],
            ]);
            *pos = end;
            u64::from(v)
        }
        27 => {
            let end = pos
                .checked_add(8)
                .filter(|&e| e <= input.len())
                .ok_or_else(|| Error::invalid_argument("CBOR u64 长度截断"))?;
            let mut arr = [0u8; 8];
            arr.copy_from_slice(&input[*pos..end]);
            *pos = end;
            u64::from_be_bytes(arr)
        }
        _ => return Err(Error::invalid_argument("不支持不定长或保留 CBOR 头")),
    };
    Ok((major, info, arg))
}

fn read_val(input: &[u8], pos: &mut usize, depth: usize) -> Result<CVal> {
    if depth > MAX_CBOR_DEPTH {
        return Err(Error::invalid_argument("CBOR 嵌套深度超出上限"));
    }
    let (major, info, arg) = read_head(input, pos)?;
    match major {
        0 => Ok(CVal::Uint(arg)),
        1 => Ok(CVal::NegInt(arg)),
        2 => {
            let len =
                usize::try_from(arg).map_err(|_| Error::invalid_argument("CBOR 字节串长度溢出"))?;
            let end = pos
                .checked_add(len)
                .filter(|&e| e <= input.len())
                .ok_or_else(|| Error::invalid_argument("CBOR 字节串内容截断"))?;
            let out = input[*pos..end].to_vec();
            *pos = end;
            Ok(CVal::Bytes(out))
        }
        3 => {
            let len =
                usize::try_from(arg).map_err(|_| Error::invalid_argument("CBOR 字符串长度溢出"))?;
            let end = pos
                .checked_add(len)
                .filter(|&e| e <= input.len())
                .ok_or_else(|| Error::invalid_argument("CBOR 字符串内容截断"))?;
            let s = std::str::from_utf8(&input[*pos..end])
                .map_err(|_| Error::invalid_argument("CBOR 字符串不是合法 UTF-8"))?
                .to_string();
            *pos = end;
            Ok(CVal::Text(s))
        }
        4 => {
            let len =
                usize::try_from(arg).map_err(|_| Error::invalid_argument("CBOR 数组长度溢出"))?;
            let mut items = Vec::with_capacity(len.min(256));
            for _ in 0..len {
                items.push(read_val(input, pos, depth + 1)?);
            }
            Ok(CVal::Array(items))
        }
        5 => {
            let len =
                usize::try_from(arg).map_err(|_| Error::invalid_argument("CBOR Map 长度溢出"))?;
            let mut entries = Vec::with_capacity(len.min(64));
            for _ in 0..len {
                let k = match read_val(input, pos, depth + 1)? {
                    CVal::Text(s) => s,
                    _ => return Err(Error::invalid_argument("CBOR Map 键必须是字符串")),
                };
                let v = read_val(input, pos, depth + 1)?;
                entries.push((k, v));
            }
            Ok(CVal::Map(entries))
        }
        6 => {
            let inner = read_val(input, pos, depth + 1)?;
            Ok(CVal::Tag(arg, Box::new(inner)))
        }
        7 => match info {
            20 => Ok(CVal::Bool(false)),
            21 => Ok(CVal::Bool(true)),
            22 => Ok(CVal::Null),
            24 => {
                let v = u8::try_from(arg)
                    .map_err(|_| Error::invalid_argument("CBOR simple 值超出 u8 范围"))?;
                if v < 32 {
                    return Err(Error::invalid_argument("CBOR 1 字节 simple 值必须 >= 32"));
                }
                Ok(CVal::Simple(v))
            }
            25..=27 => Ok(CVal::Float),
            _ => Err(Error::invalid_argument("不支持的 CBOR simple 值")),
        },
        _ => Err(Error::invalid_argument("不支持的 CBOR 主类型")),
    }
}

fn parse_full(bytes: &[u8]) -> Result<CVal> {
    let mut pos = 0;
    let val = read_val(bytes, &mut pos, 0)?;
    if pos != bytes.len() {
        return Err(Error::invalid_argument("CBOR 载荷末尾存在多余字节"));
    }
    Ok(val)
}

fn map_get<'a>(entries: &'a [(String, CVal)], key: &str) -> Option<&'a CVal> {
    entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn require_str(entries: &[(String, CVal)], key: &str) -> Result<String> {
    match map_get(entries, key) {
        Some(CVal::Text(s)) => Ok(s.clone()),
        Some(_) => Err(Error::invalid_argument(format!(
            "字段 `{key}` 必须是字符串"
        ))),
        None => Err(Error::invalid_argument(format!("缺少必需字段 `{key}`"))),
    }
}

fn opt_str(entries: &[(String, CVal)], key: &str) -> Result<Option<String>> {
    match map_get(entries, key) {
        None | Some(CVal::Null) => Ok(None),
        Some(CVal::Text(s)) => Ok(Some(s.clone())),
        Some(_) => Err(Error::invalid_argument(format!(
            "字段 `{key}` 必须是字符串或 null"
        ))),
    }
}

fn require_u64(entries: &[(String, CVal)], key: &str) -> Result<u64> {
    match map_get(entries, key) {
        Some(CVal::Uint(v)) => Ok(*v),
        Some(_) => Err(Error::invalid_argument(format!(
            "字段 `{key}` 必须是无符号整数"
        ))),
        None => Err(Error::invalid_argument(format!("缺少必需字段 `{key}`"))),
    }
}

fn opt_u64(entries: &[(String, CVal)], key: &str) -> Result<Option<u64>> {
    match map_get(entries, key) {
        None | Some(CVal::Null) => Ok(None),
        Some(CVal::Uint(v)) => Ok(Some(*v)),
        Some(_) => Err(Error::invalid_argument(format!(
            "字段 `{key}` 必须是无符号整数或 null"
        ))),
    }
}

fn require_i32(entries: &[(String, CVal)], key: &str) -> Result<i32> {
    let raw: i128 = match map_get(entries, key) {
        Some(CVal::Uint(v)) => i128::from(*v),
        Some(CVal::NegInt(n)) => -1_i128 - i128::from(*n),
        Some(_) => {
            return Err(Error::invalid_argument(format!(
                "字段 `{key}` 必须是 s32 整数"
            )))
        }
        None => return Err(Error::invalid_argument(format!("缺少必需字段 `{key}`"))),
    };
    i32::try_from(raw)
        .map_err(|_| Error::invalid_argument(format!("字段 `{key}` 超出 i32 范围: {raw}")))
}

fn require_bool(entries: &[(String, CVal)], key: &str) -> Result<bool> {
    match map_get(entries, key) {
        Some(CVal::Bool(b)) => Ok(*b),
        Some(_) => Err(Error::invalid_argument(format!(
            "字段 `{key}` 必须是布尔值"
        ))),
        None => Err(Error::invalid_argument(format!("缺少必需字段 `{key}`"))),
    }
}

fn decode_bytes_val(val: &CVal, key: &str) -> Result<Vec<u8>> {
    match val {
        CVal::Bytes(b) => Ok(b.clone()),
        CVal::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                let CVal::Uint(u) = item else {
                    return Err(Error::invalid_argument(format!(
                        "字段 `{key}[{idx}]` 必须是 u8 整数"
                    )));
                };
                let b = u8::try_from(*u).map_err(|_| {
                    Error::invalid_argument(format!("字段 `{key}[{idx}]` 超出 u8 范围: {u}"))
                })?;
                out.push(b);
            }
            Ok(out)
        }
        _ => Err(Error::invalid_argument(format!(
            "字段 `{key}` 必须是字节串或 u8 数组"
        ))),
    }
}

fn require_bytes(entries: &[(String, CVal)], key: &str) -> Result<Vec<u8>> {
    let Some(val) = map_get(entries, key) else {
        return Err(Error::invalid_argument(format!("缺少必需字段 `{key}`")));
    };
    decode_bytes_val(val, key)
}

fn opt_bytes(entries: &[(String, CVal)], key: &str) -> Result<Option<Vec<u8>>> {
    match map_get(entries, key) {
        None | Some(CVal::Null) => Ok(None),
        Some(val) => decode_bytes_val(val, key).map(Some),
    }
}

fn decode_string_list(entries: &[(String, CVal)], key: &str) -> Result<Vec<String>> {
    let Some(CVal::Array(items)) = map_get(entries, key) else {
        return Err(Error::invalid_argument(format!(
            "字段 `{key}` 必须是字符串数组"
        )));
    };
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let CVal::Text(s) = item else {
            return Err(Error::invalid_argument(format!(
                "字段 `{key}[{idx}]` 必须是字符串"
            )));
        };
        out.push(s.clone());
    }
    Ok(out)
}

fn decode_kv_list(entries: &[(String, CVal)], key: &str) -> Result<Vec<(String, String)>> {
    let Some(CVal::Array(items)) = map_get(entries, key) else {
        return Err(Error::invalid_argument(format!(
            "字段 `{key}` 必须是 key-value 数组"
        )));
    };
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let CVal::Map(pair) = item else {
            return Err(Error::invalid_argument(format!(
                "字段 `{key}[{idx}]` 必须是 Map"
            )));
        };
        let k = require_str(pair, "key")?;
        let v = require_str(pair, "value")?;
        out.push((k, v));
    }
    Ok(out)
}

fn decode_bytes_list(entries: &[(String, CVal)], key: &str) -> Result<Vec<Vec<u8>>> {
    let Some(CVal::Array(items)) = map_get(entries, key) else {
        return Err(Error::invalid_argument(format!(
            "字段 `{key}` 必须是字节串数组"
        )));
    };
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        out.push(decode_bytes_val(item, &format!("{key}[{idx}]"))?);
    }
    Ok(out)
}

fn decode_u64(bytes: &[u8]) -> Result<u64> {
    match parse_full(bytes)? {
        CVal::Uint(v) => Ok(v),
        _ => Err(Error::internal("期望无符号整数 u64")),
    }
}

fn decode_text(bytes: &[u8]) -> Result<String> {
    match parse_full(bytes)? {
        CVal::Text(s) => Ok(s),
        _ => Err(Error::internal("期望 UTF-8 字符串")),
    }
}

fn decode_handle_slot(bytes: &[u8]) -> Result<u32> {
    match parse_full(bytes)? {
        CVal::Tag(tag, inner) if tag == HANDLE_TAG => match *inner {
            CVal::Uint(idx) => u32::try_from(idx)
                .map_err(|_| Error::internal(format!("句柄槽位下标超出 u32 范围: {idx}"))),
            _ => Err(Error::internal("句柄槽位标签载荷必须是 u32 整数")),
        },
        CVal::Tag(tag, _) => Err(Error::internal(format!(
            "句柄槽位标签应为 {HANDLE_TAG}，实际为 {tag}"
        ))),
        _ => Err(Error::internal(format!(
            "句柄应答载荷必须携带 CBOR 标签 {HANDLE_TAG}"
        ))),
    }
}

fn decode_kernel_error(val: &CVal) -> Result<Error> {
    let CVal::Map(entries) = val else {
        return Err(Error::internal("kernel-error 必须是 Map"));
    };
    let code_u32 = u32::try_from(require_u64(entries, "code")?)
        .map_err(|_| Error::internal("kernel-error.code 超出 u32 范围"))?;
    let message = require_str(entries, "message")?;
    let retryable = require_bool(entries, "retryable")?;
    let details = opt_bytes(entries, "details")?.map(Bytes::from);
    let code = ErrorCode::from_u32(code_u32).unwrap_or(ErrorCode::Internal);
    let mut err = Error::new(code, message).with_retryable(retryable);
    if let Some(d) = details {
        err = err.with_details(d);
    }
    Ok(err)
}

fn decode_unit_result(bytes: &[u8]) -> Result<()> {
    let CVal::Map(entries) = parse_full(bytes)? else {
        return Err(Error::internal("result 必须是单键 Map"));
    };
    if entries.len() != 1 {
        return Err(Error::internal("result Map 必须恰好包含 1 个键"));
    }
    match entries[0].0.as_str() {
        "ok" => match entries[0].1 {
            CVal::Null => Ok(()),
            _ => Err(Error::internal("result.ok 必须是 null")),
        },
        "err" => Err(decode_kernel_error(&entries[0].1)?),
        other => Err(Error::internal(format!("未知的 result 分支 `{other}`"))),
    }
}

fn decode_u64_result(bytes: &[u8]) -> Result<u64> {
    let CVal::Map(entries) = parse_full(bytes)? else {
        return Err(Error::internal("result 必须是单键 Map"));
    };
    if entries.len() != 1 {
        return Err(Error::internal("result Map 必须恰好包含 1 个键"));
    }
    match entries[0].0.as_str() {
        "ok" => match entries[0].1 {
            CVal::Uint(v) => Ok(v),
            _ => Err(Error::internal("result.ok 必须是 u64")),
        },
        "err" => Err(decode_kernel_error(&entries[0].1)?),
        other => Err(Error::internal(format!("未知的 result 分支 `{other}`"))),
    }
}

fn decode_hook_point_val(val: &CVal) -> Result<HookPointSpec> {
    let CVal::Map(entries) = val else {
        return Err(Error::invalid_argument("hook-point 必须是 Map"));
    };
    Ok(HookPointSpec {
        id: require_str(entries, "id")?,
        mode: HookMode::parse(&require_str(entries, "mode")?)?,
        payload_type: require_str(entries, "payload-type")?,
        matcher_field: opt_str(entries, "matcher-field")?,
        timeout_ms: opt_u64(entries, "timeout-ms")?,
        fail: FailPolicy::parse(&require_str(entries, "fail")?)?,
        aliases: decode_string_list(entries, "aliases")?,
        doc: require_str(entries, "doc")?,
    })
}

fn decode_subscription_val(val: &CVal) -> Result<SubscriptionSpec> {
    let CVal::Map(entries) = val else {
        return Err(Error::invalid_argument("subscription 必须是 Map"));
    };
    Ok(SubscriptionSpec {
        point: require_str(entries, "point")?,
        handler: require_str(entries, "handler")?,
        matcher: opt_str(entries, "matcher")?,
        filter: decode_kv_list(entries, "filter")?,
        priority: require_i32(entries, "priority")?,
        timeout_ms: opt_u64(entries, "timeout-ms")?,
    })
}

fn decode_fire_context_val(val: &CVal) -> Result<FireContext> {
    let CVal::Map(entries) = val else {
        return Err(Error::invalid_argument("fire-context 必须是 Map"));
    };
    Ok(FireContext {
        attrs: decode_kv_list(entries, "attrs")?,
        await_observers: require_bool(entries, "await-observers")?,
    })
}

fn decode_decision_outcome_val(val: &CVal) -> Result<DecisionOutcome> {
    let CVal::Map(entries) = val else {
        return Err(Error::invalid_argument("decision-outcome 必须是 Map"));
    };
    Ok(DecisionOutcome {
        kind: Decision::parse(&require_str(entries, "kind")?)?,
        reason: opt_str(entries, "reason")?,
    })
}

fn decode_hook_outcome_val(val: &CVal) -> Result<HookOutcome> {
    let CVal::Map(entries) = val else {
        return Err(Error::invalid_argument("hook-outcome 必须是 Map"));
    };
    let decision = match map_get(entries, "decision") {
        None | Some(CVal::Null) => None,
        Some(v) => Some(decode_decision_outcome_val(v)?),
    };
    Ok(HookOutcome {
        decision,
        replace: opt_bytes(entries, "replace")?,
        patch: opt_str(entries, "patch")?,
        updated_input: opt_bytes(entries, "updated-input")?,
        context: decode_bytes_list(entries, "context")?,
        halt: opt_str(entries, "halt")?,
        message: opt_str(entries, "message")?,
    })
}

pub(crate) fn decode_hook_outcome_result(bytes: &[u8]) -> Result<HookOutcome> {
    let CVal::Map(entries) = parse_full(bytes)? else {
        return Err(Error::internal(
            "result<hook-outcome, kernel-error> 必须是 Map",
        ));
    };
    if entries.len() != 1 {
        return Err(Error::internal("result Map 必须恰好包含 1 个键"));
    }
    match entries[0].0.as_str() {
        "ok" => decode_hook_outcome_val(&entries[0].1),
        "err" => Err(decode_kernel_error(&entries[0].1)?),
        other => Err(Error::internal(format!("未知的 result 分支 `{other}`"))),
    }
}

fn decode_hook_point_list(bytes: &[u8]) -> Result<Vec<HookPointSpec>> {
    let CVal::Array(items) = parse_full(bytes)? else {
        return Err(Error::internal("list<hook-point> 必须是数组"));
    };
    items.iter().map(decode_hook_point_val).collect()
}

fn decode_subscription_info_list(bytes: &[u8]) -> Result<Vec<SubscriptionInfo>> {
    let CVal::Array(items) = parse_full(bytes)? else {
        return Err(Error::internal("list<subscription-info> 必须是数组"));
    };
    let mut out = Vec::with_capacity(items.len());
    for item in &items {
        let CVal::Map(entries) = item else {
            return Err(Error::internal("subscription-info 必须是 Map"));
        };
        let sub_val =
            map_get(entries, "sub").ok_or_else(|| Error::internal("subscription-info 缺少 sub"))?;
        out.push(SubscriptionInfo {
            id: require_u64(entries, "id")?,
            subscriber: require_str(entries, "subscriber")?,
            sub: decode_subscription_val(sub_val)?,
            dormant: require_bool(entries, "dormant")?,
        });
    }
    Ok(out)
}

fn decode_contribution_info_list(bytes: &[u8]) -> Result<Vec<ContributionInfo>> {
    let CVal::Array(items) = parse_full(bytes)? else {
        return Err(Error::internal("list<contribution-info> 必须是数组"));
    };
    let mut out = Vec::with_capacity(items.len());
    for item in &items {
        let CVal::Map(entries) = item else {
            return Err(Error::internal("contribution-info 必须是 Map"));
        };
        out.push(ContributionInfo {
            id: require_u64(entries, "id")?,
            owner: require_str(entries, "owner")?,
            point: require_str(entries, "point")?,
            descriptor: require_bytes(entries, "descriptor")?,
        });
    }
    Ok(out)
}

fn decode_tuple_u64_string(val: &CVal, label: &str) -> Result<(u64, String)> {
    let CVal::Array(items) = val else {
        return Err(Error::internal(format!("{label} 必须是 2 元素数组")));
    };
    if items.len() != 2 {
        return Err(Error::internal(format!("{label} 数组长度必须为 2")));
    }
    let CVal::Uint(id) = items[0] else {
        return Err(Error::internal(format!("{label}[0] 必须是 u64")));
    };
    let CVal::Text(ref s) = items[1] else {
        return Err(Error::internal(format!("{label}[1] 必须是字符串")));
    };
    Ok((id, s.clone()))
}

fn ensure_no_handle_tag(val: &CVal) -> Result<()> {
    match val {
        CVal::Tag(tag, _) if *tag == HANDLE_TAG => Err(Error::invalid_argument(format!(
            "未知 ext-event 分支载荷禁止携带句柄标签 {HANDLE_TAG}（ADR-015）"
        ))),
        CVal::Tag(_, inner) => ensure_no_handle_tag(inner),
        CVal::Array(items) => {
            for item in items {
                ensure_no_handle_tag(item)?;
            }
            Ok(())
        }
        CVal::Map(entries) => {
            for (_, v) in entries {
                ensure_no_handle_tag(v)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

pub(crate) fn decode_ext_event(bytes: &[u8]) -> Result<ExtEvent> {
    let mut pos = 0;
    let (major, _info, arg) = read_head(bytes, &mut pos)?;
    match major {
        3 => {
            let len =
                usize::try_from(arg).map_err(|_| Error::invalid_argument("CBOR 字符串长度溢出"))?;
            let end = pos
                .checked_add(len)
                .filter(|&e| e <= bytes.len())
                .ok_or_else(|| Error::invalid_argument("CBOR 字符串内容截断"))?;
            let tag = std::str::from_utf8(&bytes[pos..end])
                .map_err(|_| Error::invalid_argument("CBOR 字符串不是合法 UTF-8"))?
                .to_string();
            if end != bytes.len() {
                return Err(Error::invalid_argument("CBOR 载荷末尾存在多余字节"));
            }
            if matches!(
                tag.as_str(),
                "point-declared"
                    | "point-removed"
                    | "subscribed"
                    | "unsubscribed"
                    | "contributed"
                    | "withdrawn"
            ) {
                return Err(Error::invalid_argument(format!(
                    "已知 ext-event 分支 `{tag}` 必须携带载荷"
                )));
            }
            Ok(ExtEvent::Unknown { tag, payload: None })
        }
        5 => {
            if arg != 1 {
                return Err(Error::internal("ext-event 必须恰好包含 1 个分支键"));
            }
            let CVal::Text(tag) = read_val(bytes, &mut pos, 1)? else {
                return Err(Error::invalid_argument("CBOR Map 键必须是字符串"));
            };
            let val_start = pos;
            let val = read_val(bytes, &mut pos, 1)?;
            let val_end = pos;
            if pos != bytes.len() {
                return Err(Error::invalid_argument("CBOR 载荷末尾存在多余字节"));
            }
            match tag.as_str() {
                "point-declared" => Ok(ExtEvent::PointDeclared(decode_hook_point_val(&val)?)),
                "point-removed" => match val {
                    CVal::Text(s) => Ok(ExtEvent::PointRemoved(s)),
                    _ => Err(Error::internal("point-removed 载荷必须是字符串")),
                },
                "subscribed" => {
                    let (id, sub) = decode_tuple_u64_string(&val, "subscribed")?;
                    Ok(ExtEvent::Subscribed(id, sub))
                }
                "unsubscribed" => match val {
                    CVal::Uint(id) => Ok(ExtEvent::Unsubscribed(id)),
                    _ => Err(Error::internal("unsubscribed 载荷必须是 u64")),
                },
                "contributed" => {
                    let (id, point) = decode_tuple_u64_string(&val, "contributed")?;
                    Ok(ExtEvent::Contributed(id, point))
                }
                "withdrawn" => match val {
                    CVal::Uint(id) => Ok(ExtEvent::Withdrawn(id)),
                    _ => Err(Error::internal("withdrawn 载荷必须是 u64")),
                },
                _ => {
                    ensure_no_handle_tag(&val)?;
                    Ok(ExtEvent::Unknown {
                        tag,
                        payload: Some(bytes[val_start..val_end].to_vec()),
                    })
                }
            }
        }
        _ => Err(Error::internal(
            "ext-event 必须是单键 Map 或无载荷字符串分支",
        )),
    }
}

pub(crate) fn decode_hook_handle_args(bytes: &[u8]) -> Result<HookRequest> {
    let CVal::Map(entries) = parse_full(bytes)? else {
        return Err(Error::invalid_argument(
            "zpf-hook-handle 请求载荷必须是 Map",
        ));
    };
    let point = require_str(&entries, "point")?;
    let handler = require_str(&entries, "handler")?;
    let payload = require_bytes(&entries, "payload")?;
    let ctx_val =
        map_get(&entries, "ctx").ok_or_else(|| Error::invalid_argument("缺少必需字段 `ctx`"))?;
    let ctx = decode_fire_context_val(ctx_val)?;
    Ok(HookRequest {
        point,
        handler,
        payload,
        ctx,
    })
}

// ---------------------------------------------------------------------------
// 测试辅助编码器（供 crates/zpf-sdk/src/tests/ext.rs 使用）
// ---------------------------------------------------------------------------

#[cfg(test)]
pub(crate) fn encode_hook_point_list(list: &[HookPointSpec]) -> Vec<u8> {
    let mut out = Vec::new();
    write_head(&mut out, 4, list.len() as u64);
    for item in list {
        out.extend_from_slice(&encode_hook_point_bytes(item));
    }
    out
}

#[cfg(test)]
pub(crate) fn encode_subscription_info_list(list: &[SubscriptionInfo]) -> Vec<u8> {
    let mut out = Vec::new();
    write_head(&mut out, 4, list.len() as u64);
    for item in list {
        let rec = sorted_map_bytes(vec![
            (text_bytes("id"), u64_bytes(item.id)),
            (text_bytes("subscriber"), text_bytes(&item.subscriber)),
            (text_bytes("sub"), encode_subscription_bytes(&item.sub)),
            (text_bytes("dormant"), bool_bytes(item.dormant)),
        ]);
        out.extend_from_slice(&rec);
    }
    out
}

#[cfg(test)]
pub(crate) fn encode_contribution_info_list(list: &[ContributionInfo]) -> Vec<u8> {
    let mut out = Vec::new();
    write_head(&mut out, 4, list.len() as u64);
    for item in list {
        let rec = sorted_map_bytes(vec![
            (text_bytes("id"), u64_bytes(item.id)),
            (text_bytes("owner"), text_bytes(&item.owner)),
            (text_bytes("point"), text_bytes(&item.point)),
            (
                text_bytes("descriptor"),
                byte_string_bytes(&item.descriptor),
            ),
        ]);
        out.extend_from_slice(&rec);
    }
    out
}

#[cfg(test)]
pub(crate) fn encode_ext_event(ev: &ExtEvent) -> Vec<u8> {
    match ev {
        ExtEvent::PointDeclared(p) => sorted_map_bytes(vec![(
            text_bytes("point-declared"),
            encode_hook_point_bytes(p),
        )]),
        ExtEvent::PointRemoved(id) => {
            sorted_map_bytes(vec![(text_bytes("point-removed"), text_bytes(id))])
        }
        ExtEvent::Subscribed(id, subscriber) => {
            let mut tuple = Vec::new();
            write_head(&mut tuple, 4, 2);
            tuple.extend_from_slice(&u64_bytes(*id));
            tuple.extend_from_slice(&text_bytes(subscriber));
            sorted_map_bytes(vec![(text_bytes("subscribed"), tuple)])
        }
        ExtEvent::Unsubscribed(id) => {
            sorted_map_bytes(vec![(text_bytes("unsubscribed"), u64_bytes(*id))])
        }
        ExtEvent::Contributed(id, point) => {
            let mut tuple = Vec::new();
            write_head(&mut tuple, 4, 2);
            tuple.extend_from_slice(&u64_bytes(*id));
            tuple.extend_from_slice(&text_bytes(point));
            sorted_map_bytes(vec![(text_bytes("contributed"), tuple)])
        }
        ExtEvent::Withdrawn(id) => {
            sorted_map_bytes(vec![(text_bytes("withdrawn"), u64_bytes(*id))])
        }
        ExtEvent::Unknown { tag, payload: None } => text_bytes(tag),
        ExtEvent::Unknown {
            tag,
            payload: Some(raw),
        } => sorted_map_bytes(vec![(text_bytes(tag), raw.clone())]),
    }
}

#[cfg(test)]
pub(crate) fn encode_hook_handle_args(
    point: &str,
    handler: &str,
    payload: &[u8],
    ctx: &FireContext,
) -> Vec<u8> {
    sorted_map_bytes(vec![
        (text_bytes("point"), text_bytes(point)),
        (text_bytes("handler"), text_bytes(handler)),
        (text_bytes("payload"), byte_string_bytes(payload)),
        (text_bytes("ctx"), encode_fire_context_bytes(ctx)),
    ])
}

#[cfg(test)]
pub(crate) fn decode_subscribe_args_for_test(
    bytes: &[u8],
) -> Result<(SubscriptionSpec, Option<u32>)> {
    let CVal::Map(entries) = parse_full(bytes)? else {
        return Err(Error::invalid_argument("subscribe 参数必须是 Map"));
    };
    let sub_val =
        map_get(&entries, "sub").ok_or_else(|| Error::invalid_argument("缺少 sub 参数"))?;
    let sub = decode_subscription_val(sub_val)?;
    let slot = match map_get(&entries, "s") {
        None | Some(CVal::Null) => None,
        Some(CVal::Tag(tag, inner)) if *tag == HANDLE_TAG => match inner.as_ref() {
            CVal::Uint(idx) => Some(u32::try_from(*idx).unwrap()),
            _ => return Err(Error::invalid_argument("句柄下标无效")),
        },
        _ => return Err(Error::invalid_argument("s 字段无效")),
    };
    Ok((sub, slot))
}
