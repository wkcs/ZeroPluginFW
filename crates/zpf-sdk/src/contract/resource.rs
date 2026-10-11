//! 资源与句柄：生成的资源类型 `R` 的积木。
//!
//! # 分层
//!
//! - [`OwnSlot`]：持有一个内核句柄的槽。序列化为 `own`（随调用或应答转移），反序列化时从解码作用域
//!   取回句柄；转移之后槽变成“已转移”，再用返回 `InvalidArgument`。
//! - [`BorrowSlot`]：`&OwnSlot` 的 `borrow` 序列化形式（调用期间借出，原句柄不受影响）。
//! - [`RemoteObject`]：`HostContext` + [`OwnSlot`]，即远端对象的代理。
//! - [`Resource<T>`]：生成的 `R` 的内部表示，`Remote(RemoteObject)` 或 `Local { resource, object: Arc<T> }`
//!   （`T` 是资源 trait 对象，例如 `dyn SessionResource`）。本地对象还可以带上 `on_release` 回调。
//!   序列化为 `own`，反序列化总是得到 `Remote`。
//! - [`Borrowed<'a, R>`]：`&'a R` 的 `borrow` 序列化包装，`R` 通过 [`AsResource`] 暴露内部的 [`Resource`]。
//! - [`LocalObject`]：类型擦除后的本地对象（资源名 + `Arc<T>` + 可选的释放回调），[`LocalRegistrar`] 把它登记为匿名服务；
//!   [`ObjectTable`] 是这个 [`HostContext`] 唯一的登记器兼对象表（服务端用它按 token 找回对象）。
//!
//! # 转移是事务性的
//!
//! 序列化只往作用域里放 `Arc` 引用，**不改变**任何槽。编码整体成功、本地对象全部登记成功之后，
//! 框架才把 `own` 槽标记为已转移（[`prepare`]）。所以编码失败、登记失败时调用方的对象原样可用。
//! 本地转发把 `own` 收成代理时同样推迟提交（[`LocalTransfer`]）：整棵参数树构造成功之后，
//! 才武装返回的句柄并标记调用方的槽。中途失败时调用方的对象保持可用，句柄也不会被释放。

use std::any::Any;
use std::cell::RefCell;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use zpf_codec::handle_scope;
use zpf_codec::serde::{ser, Deserialize, Deserializer, Serialize, Serializer};

use crate::error::{Error, Result};
use crate::host::HostContext;
use crate::types::{Arg, Handle, ServiceRef};
use crate::wire::lock;

const TRANSFERRED: &str = "句柄已经随调用或应答转移，不能再使用";

// ---------------------------------------------------------------------------
// 作用域里的条目（crate 内部）
// ---------------------------------------------------------------------------

/// 编码作用域里的条目。
pub(crate) enum OutEntry {
    /// 转移所有权
    Own(Arc<HandleCell>),
    /// 借出
    Borrow(Arc<HandleCell>),
    /// 本地对象：编码结束后由登记器登记为匿名服务
    Local { object: LocalObject, borrow: bool },
}

/// 解码作用域里的条目：收到的一个句柄与收到它的上下文。
pub(crate) struct Inbound {
    pub(crate) ctx: HostContext,
    pub(crate) handle: Handle,
}

/// 槽里的句柄。`transferred` 置位后由 [`Handle::alias`] 出去的那一份负责释放。
pub(crate) struct HandleCell {
    handle: Handle,
    transferred: AtomicBool,
    /// 本地参数树还没提交：这份别名先不负责释放。提交后清掉，丢弃时才释放。
    pending: AtomicBool,
    /// 借出的观察句柄：编号与调用方相同，但丢弃时不释放。不能再序列化，否则会把调用方的句柄交出去。
    view: bool,
}

impl Drop for HandleCell {
    fn drop(&mut self) {
        if *self.transferred.get_mut() || *self.pending.get_mut() {
            self.handle.disarm();
        }
    }
}

// ---------------------------------------------------------------------------
// OwnSlot / BorrowSlot
// ---------------------------------------------------------------------------

/// 持有一个内核句柄的槽：序列化为 `own`，反序列化取回收到的句柄。
///
/// 转移之后 [`OwnSlot::handle`] 返回 `None`、[`OwnSlot::service`] 与再次序列化返回
/// `InvalidArgument`；丢弃已转移的槽不会释放句柄（它已经归对方）。
pub struct OwnSlot {
    cell: Arc<HandleCell>,
}

impl OwnSlot {
    /// 把句柄放进槽。
    pub fn new(handle: Handle) -> Self {
        Self::from_cell(handle, false)
    }

    /// 观察句柄：丢弃时不释放，序列化直接失败。
    pub(crate) fn viewing(handle: Handle) -> Self {
        Self::from_cell(handle, true)
    }

    fn from_cell(handle: Handle, view: bool) -> Self {
        Self {
            cell: Arc::new(HandleCell {
                handle,
                transferred: AtomicBool::new(false),
                pending: AtomicBool::new(false),
                view,
            }),
        }
    }

    /// 槽里的句柄；已经转移时为 `None`。
    pub fn handle(&self) -> Option<&Handle> {
        (!self.is_transferred()).then_some(&self.cell.handle)
    }

    /// 发起调用用的目标；已经转移时返回 `InvalidArgument`。
    pub fn service(&self) -> Result<ServiceRef> {
        self.handle()
            .map(Handle::service)
            .ok_or_else(|| Error::invalid_argument(TRANSFERRED))
    }

    /// 是否已经随调用或应答转移。
    pub fn is_transferred(&self) -> bool {
        self.cell.transferred.load(Ordering::Acquire)
    }

    /// 以 `borrow` 形式序列化这个槽。
    pub fn borrow(&self) -> BorrowSlot<'_> {
        BorrowSlot(self)
    }
}

impl std::fmt::Debug for OwnSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnSlot")
            .field("handle", &self.cell.handle.id())
            .field("transferred", &self.is_transferred())
            .finish()
    }
}

impl Serialize for OwnSlot {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        self.cell.ensure_movable()?;
        handle_scope::serialize(OutEntry::Own(self.cell.clone()), s)
    }
}

impl<'de> Deserialize<'de> for OwnSlot {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let Inbound { handle, .. } = handle_scope::deserialize(d)?;
        Ok(OwnSlot::new(handle))
    }
}

/// [`OwnSlot`] 的 `borrow` 序列化形式：被调用方只在本次调用期间能使用，原句柄不受影响。
#[derive(Debug, Clone, Copy)]
pub struct BorrowSlot<'a>(&'a OwnSlot);

impl Serialize for BorrowSlot<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        self.0.cell.ensure_movable()?;
        handle_scope::serialize(OutEntry::Borrow(self.0.cell.clone()), s)
    }
}

impl HandleCell {
    fn unmovable_reason(&self) -> Option<&'static str> {
        if self.view {
            Some("借来的代理不能转移或再次借出，否则会释放调用方的句柄")
        } else if self.pending.load(Ordering::Acquire) {
            Some("句柄还在本地参数的构造事务里，不能再转移")
        } else if self.transferred.load(Ordering::Acquire) {
            Some(TRANSFERRED)
        } else {
            None
        }
    }

    fn ensure_movable<E: ser::Error>(&self) -> std::result::Result<(), E> {
        match self.unmovable_reason() {
            Some(reason) => Err(E::custom(reason)),
            None => Ok(()),
        }
    }

    /// 把槽标成已转移，并返回负责释放的那一份句柄。
    fn take_owned_handle(&self) -> Result<Handle> {
        if let Some(reason) = self.unmovable_reason() {
            return Err(Error::invalid_argument(reason));
        }
        if self
            .transferred
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(Error::invalid_argument(TRANSFERRED));
        }
        Ok(self.handle.alias())
    }
}

// ---------------------------------------------------------------------------
// RemoteObject
// ---------------------------------------------------------------------------

/// 远端对象的代理：发起调用用的上下文与句柄槽。序列化为 `own`。
#[derive(Debug)]
pub struct RemoteObject {
    ctx: HostContext,
    slot: OwnSlot,
}

impl RemoteObject {
    /// 用一个句柄构造代理。
    pub fn new(ctx: HostContext, handle: Handle) -> Self {
        Self {
            ctx,
            slot: OwnSlot::new(handle),
        }
    }

    /// 发起调用用的上下文。
    pub fn ctx(&self) -> &HostContext {
        &self.ctx
    }

    /// 句柄槽。
    pub fn slot(&self) -> &OwnSlot {
        &self.slot
    }

    /// 句柄；已经转移时为 `None`。
    pub fn handle(&self) -> Option<&Handle> {
        self.slot.handle()
    }

    /// 发起调用用的目标；已经转移时返回 `InvalidArgument`。
    pub fn service(&self) -> Result<ServiceRef> {
        self.slot.service()
    }

    /// 观察代理：句柄丢弃时不释放。
    pub(crate) fn viewing(ctx: HostContext, handle: Handle) -> Self {
        Self {
            ctx,
            slot: OwnSlot::viewing(handle),
        }
    }

    fn from_cell(ctx: HostContext, cell: Arc<HandleCell>) -> Self {
        Self {
            ctx,
            slot: OwnSlot { cell },
        }
    }
}

impl Serialize for RemoteObject {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        self.slot.serialize(s)
    }
}

impl<'de> Deserialize<'de> for RemoteObject {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let Inbound { ctx, handle } = handle_scope::deserialize(d)?;
        Ok(RemoteObject::new(ctx, handle))
    }
}

// ---------------------------------------------------------------------------
// Resource / AsResource / Borrowed
// ---------------------------------------------------------------------------

/// 生成的资源类型 `R` 的内部表示：远端代理或本地对象。
///
/// `T` 是资源 trait 对象（例如 `dyn SessionResource`）。序列化为 `own`（`Remote` 转移句柄；
/// `Local` 由框架在编码结束后登记为匿名服务），反序列化总是得到 `Remote`。
pub enum Resource<T: ?Sized> {
    /// 远端对象的代理
    Remote(RemoteObject),
    /// 本地对象
    Local {
        /// 资源名（WIT 原名，kebab），对象表用它把方法调用分派到正确的 trait
        resource: &'static str,
        /// 对象本身
        object: Arc<T>,
        /// `$release` 时调用。跟资源名无关，所以别的接口返回的 `own<R>` 也能跑到 `on_release`。
        release: Option<ReleaseHook>,
    },
}

impl<T: ?Sized + Send + Sync + 'static> Resource<T> {
    /// 包装一个本地对象。释放时没有回调。
    pub fn local(resource: &'static str, object: Arc<T>) -> Self {
        Resource::Local {
            resource,
            object,
            release: None,
        }
    }

    /// 包装一个本地对象，并在 `$release` 时调用 `release`。
    ///
    /// 生成的 `R::local` 把资源 trait 的 `on_release` 放进这个回调。回调随对象进入实例唯一的
    /// [`ObjectTable`]，所以收到释放的可以是另一个接口的 `serve_*`。
    pub fn local_with_release<F, Fut>(resource: &'static str, object: Arc<T>, release: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        Resource::Local {
            resource,
            object,
            release: Some(ReleaseHook::from_fn(release)),
        }
    }

    /// 包装一个远端句柄。
    pub fn remote(ctx: HostContext, handle: Handle) -> Self {
        Resource::Remote(RemoteObject::new(ctx, handle))
    }

    /// 远端代理；本地对象为 `None`。
    pub fn as_remote(&self) -> Option<&RemoteObject> {
        match self {
            Resource::Remote(r) => Some(r),
            Resource::Local { .. } => None,
        }
    }

    /// 本地对象；远端代理为 `None`。
    pub fn as_local(&self) -> Option<&Arc<T>> {
        match self {
            Resource::Remote(_) => None,
            Resource::Local { object, .. } => Some(object),
        }
    }

    /// 远端代理的句柄；本地对象或已经转移时为 `None`。
    pub fn handle(&self) -> Option<&Handle> {
        self.as_remote().and_then(RemoteObject::handle)
    }

    /// 远端代理的调用目标；本地对象或已经转移时为 `None`。
    pub fn service(&self) -> Option<ServiceRef> {
        self.handle().map(Handle::service)
    }

    /// 不取得所有权的代理。
    ///
    /// 远端句柄编号不变，丢弃时不释放调用方的那一份，也不能再序列化进另一次调用。
    /// 本地对象只是多一个 `Arc` 引用，不登记匿名服务。句柄已经转移时返回 `InvalidArgument`。
    pub fn borrowed_proxy(&self) -> Result<Self> {
        match self {
            Resource::Remote(remote) => {
                let handle = remote
                    .handle()
                    .ok_or_else(|| Error::invalid_argument(TRANSFERRED))?
                    .view();
                Ok(Resource::Remote(RemoteObject::viewing(
                    remote.ctx().clone(),
                    handle,
                )))
            }
            Resource::Local {
                resource,
                object,
                release,
            } => Ok(Resource::Local {
                resource,
                object: Arc::clone(object),
                release: release.clone(),
            }),
        }
    }

    /// 取得所有权的代理。
    ///
    /// 远端句柄从调用方转移走：原代理变为已转移，返回的代理负责释放，也可以再序列化。
    /// 本地对象只是多一个 `Arc` 引用，不登记匿名服务，调用方的本地对象仍可使用。
    /// 句柄已经转移，或这是借来的观察代理时，返回 `InvalidArgument`。
    ///
    /// 构造一整棵本地参数时不要直接调用它：后面的字段失败会把已经武装的句柄释放掉，
    /// 而调用方的槽仍标着已转移。那种路径用 [`LocalTransfer`]。
    pub fn transferred_proxy(&self) -> Result<Self> {
        match self {
            Resource::Remote(remote) => {
                let handle = remote.slot.cell.take_owned_handle()?;
                Ok(Resource::Remote(RemoteObject::new(
                    remote.ctx().clone(),
                    handle,
                )))
            }
            Resource::Local {
                resource,
                object,
                release,
            } => Ok(Resource::Local {
                resource,
                object: Arc::clone(object),
                release: release.clone(),
            }),
        }
    }

    /// 以 `borrow` 形式序列化（[`Borrowed`] 使用）。
    pub fn serialize_borrowed<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        match self {
            Resource::Remote(r) => r.slot().borrow().serialize(s),
            Resource::Local {
                resource,
                object,
                release,
            } => handle_scope::serialize(
                OutEntry::Local {
                    object: LocalObject::new(resource, object.clone()).with_hook(release.clone()),
                    borrow: true,
                },
                s,
            ),
        }
    }
}

impl<T: ?Sized> std::fmt::Debug for Resource<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Resource::Remote(r) => f.debug_tuple("Remote").field(r).finish(),
            Resource::Local { resource, .. } => f
                .debug_struct("Local")
                .field("resource", resource)
                .finish_non_exhaustive(),
        }
    }
}

impl<T: ?Sized + Send + Sync + 'static> Serialize for Resource<T> {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        match self {
            Resource::Remote(r) => r.serialize(s),
            Resource::Local {
                resource,
                object,
                release,
            } => handle_scope::serialize(
                OutEntry::Local {
                    object: LocalObject::new(resource, object.clone()).with_hook(release.clone()),
                    borrow: false,
                },
                s,
            ),
        }
    }
}

impl<'de, T: ?Sized + Send + Sync + 'static> Deserialize<'de> for Resource<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        RemoteObject::deserialize(d).map(Resource::Remote)
    }
}

/// 生成的资源类型实现它，暴露内部的 [`Resource`]（[`Borrowed`] 据此以 `borrow` 形式序列化）。
pub trait AsResource {
    /// 资源 trait 对象类型。
    type Object: ?Sized + Send + Sync + 'static;
    /// 内部表示。
    fn as_resource(&self) -> &Resource<Self::Object>;
}

impl<T: ?Sized + Send + Sync + 'static> AsResource for Resource<T> {
    type Object = T;
    fn as_resource(&self) -> &Resource<T> {
        self
    }
}

struct PendingOwn {
    source: Arc<HandleCell>,
    dest: Arc<HandleCell>,
}

/// 本地参数树的 own 转移事务。
///
/// [`Resource::transferred_proxy`] 立刻标记源槽并返回已武装的代理。本地转发不能这么做：
/// 参数树按字段用 `?` 构造，后面的字段失败时，前面的代理会被丢弃并释放句柄，调用方的槽却
/// 已经标成已转移，被调用方也拿不到这份句柄。
///
/// [`stage`](Self::stage) 只克隆一份尚未负责释放的别名，源槽保持原样。[`build`](Self::build)
/// 在闭包成功返回后才把源槽标成已转移，并让返回的代理开始负责释放。闭包失败时什么都不提交。
pub struct LocalTransfer {
    pending: RefCell<Vec<PendingOwn>>,
}

impl LocalTransfer {
    /// 构造 `body`。成功后才提交里面预备的 own；失败则源句柄保持未转移，也未被释放。
    pub fn build<T>(body: impl FnOnce(&LocalTransfer) -> Result<T>) -> Result<T> {
        let tx = LocalTransfer {
            pending: RefCell::new(Vec::new()),
        };
        let value = body(&tx)?;
        tx.commit()?;
        Ok(value)
    }

    /// 预备一份 own 代理。远端句柄先不标记已转移，返回的代理在提交前丢弃不会释放。
    ///
    /// 本地对象只增加一个 `Arc` 引用，不登记匿名服务。观察代理或已经转移的句柄返回
    /// `InvalidArgument`。
    pub fn stage<T: ?Sized + Send + Sync + 'static>(
        &self,
        src: &Resource<T>,
    ) -> Result<Resource<T>> {
        match src {
            Resource::Remote(remote) => {
                if let Some(reason) = remote.slot.cell.unmovable_reason() {
                    return Err(Error::invalid_argument(reason));
                }
                let dest = Arc::new(HandleCell {
                    handle: remote.slot.cell.handle.alias(),
                    transferred: AtomicBool::new(false),
                    pending: AtomicBool::new(true),
                    view: false,
                });
                self.pending.borrow_mut().push(PendingOwn {
                    source: Arc::clone(&remote.slot.cell),
                    dest: Arc::clone(&dest),
                });
                Ok(Resource::Remote(RemoteObject::from_cell(
                    remote.ctx().clone(),
                    dest,
                )))
            }
            Resource::Local {
                resource,
                object,
                release,
            } => Ok(Resource::Local {
                resource,
                object: Arc::clone(object),
                release: release.clone(),
            }),
        }
    }

    /// 整棵树已经造好：源槽标成已转移，预备的代理开始负责释放。
    fn commit(self) -> Result<()> {
        let pending = self.pending.into_inner();
        let mut committed: Vec<Arc<HandleCell>> = Vec::new();
        for item in &pending {
            if item
                .source
                .transferred
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                for cell in &committed {
                    cell.transferred.store(false, Ordering::Release);
                }
                return Err(Error::invalid_argument(TRANSFERRED));
            }
            committed.push(Arc::clone(&item.source));
        }
        for item in &pending {
            item.dest.pending.store(false, Ordering::Release);
        }
        Ok(())
    }
}

/// `&'a R` 的可序列化包装：以 `borrow` 形式写出（只用于客户端参数里嵌套位置的 `borrow<R>`）。
pub struct Borrowed<'a, R: ?Sized>(pub &'a R);

impl<R: ?Sized> Clone for Borrowed<'_, R> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<R: ?Sized> Copy for Borrowed<'_, R> {}

impl<'a, R: ?Sized> From<&'a R> for Borrowed<'a, R> {
    fn from(r: &'a R) -> Self {
        Borrowed(r)
    }
}

impl<R: ?Sized + std::fmt::Debug> std::fmt::Debug for Borrowed<'_, R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Borrowed").field(&self.0).finish()
    }
}

impl<R: AsResource + ?Sized> Serialize for Borrowed<'_, R> {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        self.0.as_resource().serialize_borrowed(s)
    }
}

// ---------------------------------------------------------------------------
// 本地对象与登记
// ---------------------------------------------------------------------------

/// `$release` 时调用的回调。不依赖资源 trait，所以任何 `serve_*` 都能跑到原来的 `on_release`。
///
/// 由 [`Resource::local_with_release`] 装上。外面只需要能随 [`Resource`] 一起克隆，不必自己构造。
#[derive(Clone)]
pub struct ReleaseHook {
    call: Arc<dyn Fn() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>,
}

impl ReleaseHook {
    fn from_fn<F, Fut>(release: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        Self {
            call: Arc::new(move || Box::pin(release()) as Pin<Box<dyn Future<Output = ()> + Send>>),
        }
    }

    async fn call(&self) {
        (self.call)().await;
    }
}

/// 类型擦除后的本地对象：资源名、`Arc<T>`（`T` 是资源 trait 对象），以及可选的释放回调。
/// 克隆只复制引用。
#[derive(Clone)]
pub struct LocalObject {
    resource: &'static str,
    object: Arc<dyn Any + Send + Sync>,
    release: Option<ReleaseHook>,
}

impl LocalObject {
    /// 擦除 `object` 的类型。没有释放回调。
    pub fn new<T: ?Sized + Send + Sync + 'static>(resource: &'static str, object: Arc<T>) -> Self {
        Self {
            resource,
            object: Arc::new(object),
            release: None,
        }
    }

    pub(crate) fn with_hook(mut self, release: Option<ReleaseHook>) -> Self {
        self.release = release;
        self
    }

    /// 资源名。
    pub fn resource(&self) -> &'static str {
        self.resource
    }

    /// 还原为 `Arc<T>`；`T` 与构造时不同则为 `None`。
    pub fn downcast<T: ?Sized + Send + Sync + 'static>(&self) -> Option<Arc<T>> {
        self.object.downcast_ref::<Arc<T>>().cloned()
    }

    /// 调用登记时附上的 `on_release`。没有回调时什么也不做。
    ///
    /// 调用方应当已经把对象从表里移出，这里不再持有表的锁。
    pub async fn release(self) {
        if let Some(hook) = self.release {
            hook.call().await;
        }
    }
}

impl std::fmt::Debug for LocalObject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalObject")
            .field("resource", &self.resource)
            .finish_non_exhaustive()
    }
}

/// 把本地对象登记为匿名服务（框架在编码结束后按下标顺序调用）。
pub trait LocalRegistrar: Send + Sync {
    /// 登记一个对象，返回 token 与匿名服务的句柄。失败时**不得**留下任何表项。
    fn register(&self, object: LocalObject) -> Result<(u64, Handle)>;
    /// 撤销一次成功的登记：同一次编码里后面的对象登记失败时回滚。随后框架丢弃（释放）对应的句柄。
    fn unregister(&self, token: u64);
}

/// 一个插件实例里那张对象表的状态。挂在 [`HostContext`] 上，不随 `ObjectTable` 句柄复制。
struct TableState {
    next: AtomicU64,
    objects: Mutex<HashMap<u64, LocalObject>>,
}

/// 服务端的对象表：同一个 [`HostContext`]（插件实例）只有一张，token 从 1 递增。
///
/// 生成的 `XxxServer` 通过 [`HostContext::object_table`] 拿到它：编码应答时作为 [`LocalRegistrar`]，
/// 分派对象方法时按 `object_id`（即 token）找回对象，收到 `$release` 时移除。两个 `serve_*` 不会各自从 1 编号。
pub struct ObjectTable {
    ctx: HostContext,
    state: Arc<TableState>,
}

impl ObjectTable {
    /// 这个插件实例的对象表。同一个上下文上再次调用得到的是同一张表，不是从 1 重新编号的空表。
    pub fn new(ctx: &HostContext) -> Self {
        let state = ctx
            .object_table_slot()
            .get_or_init(|| {
                Arc::new(TableState {
                    next: AtomicU64::new(1),
                    objects: Mutex::new(HashMap::new()),
                }) as Arc<dyn Any + Send + Sync>
            })
            .clone();
        let state = state
            .downcast::<TableState>()
            .expect("插件实例的对象表状态类型不符");
        Self {
            ctx: ctx.clone(),
            state,
        }
    }

    /// 按 token 找对象（克隆引用，不持有表的锁）。
    pub fn get(&self, token: u64) -> Option<LocalObject> {
        lock(&self.state.objects).get(&token).cloned()
    }

    /// 移除并返回对象（`$release` 时调用）。
    pub fn remove(&self, token: u64) -> Option<LocalObject> {
        lock(&self.state.objects).remove(&token)
    }

    /// 表里的对象个数。
    pub fn len(&self) -> usize {
        lock(&self.state.objects).len()
    }

    /// 表是否为空。
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl std::fmt::Debug for ObjectTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ObjectTable")
            .field("len", &self.len())
            .finish_non_exhaustive()
    }
}

impl LocalRegistrar for ObjectTable {
    fn register(&self, object: LocalObject) -> Result<(u64, Handle)> {
        let token = self.state.next.fetch_add(1, Ordering::Relaxed);
        // 句柄交出去之前没有人能在它上面发起调用，所以先登记、成功后再放进表。
        // 登记失败时 token 已经消耗，但表里没有这一条。
        let handle = self.ctx.register_anonymous(token)?;
        lock(&self.state.objects).insert(token, object);
        Ok((token, handle))
    }

    fn unregister(&self, token: u64) {
        // 对象在锁外丢弃
        let removed = lock(&self.state.objects).remove(&token);
        drop(removed);
    }
}

// ---------------------------------------------------------------------------
// 编码结束后的处理：登记本地对象、提交 own 转移
// ---------------------------------------------------------------------------

/// 条目来自请求还是应答（决定错误码与是否允许 `borrow`）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Side {
    /// 出站调用的参数：调用方的问题是 `InvalidArgument`
    Request,
    /// 应答：提供者自身的问题，一律 `Internal`，且不允许 `borrow`
    Reply,
}

/// 准备好随调用或应答交出的一个句柄，顺序与载荷里的下标一致。
pub(crate) enum Prepared {
    /// 转移：槽已经标记为已转移，这一份负责（交给内核或在失败时释放）
    Own(Option<Handle>),
    /// 借出远端句柄
    Borrow(Arc<HandleCell>),
    /// 借出临时登记的本地对象；调用结束后随丢弃释放
    BorrowLocal(Handle),
}

impl Prepared {
    /// 转成出站调用的句柄参数。`Own` 只能交出一次。
    pub(crate) fn as_arg(&mut self) -> Arg<'_> {
        match self {
            Prepared::Own(h) => Arg::Own(h.take().expect("每个 own 句柄只交出一次")),
            Prepared::Borrow(cell) => Arg::Borrow(&cell.handle),
            Prepared::BorrowLocal(h) => Arg::Borrow(h),
        }
    }

    /// 转成应答里的句柄。应答一侧在 [`prepare`] 里已经拒绝了 `borrow`。
    pub(crate) fn into_reply_handle(self) -> Handle {
        match self {
            Prepared::Own(Some(h)) => h,
            _ => unreachable!("应答一侧的 prepare 只产生 own 句柄"),
        }
    }
}

/// 处理编码作用域收集到的条目：检查、按下标顺序登记本地对象、提交 `own` 转移。
///
/// 任何一步失败都不留痕迹：已经登记的本地对象被撤销（表项移除、句柄释放），`own` 槽保持未转移。
pub(crate) fn prepare(
    entries: Vec<OutEntry>,
    registrar: Option<&dyn LocalRegistrar>,
    side: Side,
    what: &str,
) -> Result<Vec<Prepared>> {
    let fail = |message: String| match side {
        Side::Request => Error::invalid_argument(format!("{what}：{message}")),
        Side::Reply => Error::internal(format!("{what}：{message}")),
    };

    for entry in &entries {
        match entry {
            OutEntry::Own(cell) | OutEntry::Borrow(cell)
                if cell.transferred.load(Ordering::Acquire) =>
            {
                return Err(fail(TRANSFERRED.to_string()));
            }
            OutEntry::Borrow(_) | OutEntry::Local { borrow: true, .. } if side == Side::Reply => {
                return Err(fail("应答里不能带 borrow 句柄".to_string()));
            }
            OutEntry::Local { object, .. } if registrar.is_none() => {
                return Err(fail(format!(
                    "本地对象（资源 {}）需要登记器才能传递",
                    object.resource()
                )));
            }
            _ => {}
        }
    }

    // 登记本地对象
    let mut tokens: Vec<u64> = Vec::new();
    let mut locals: Vec<Option<Handle>> = entries.iter().map(|_| None).collect();
    let rollback = |tokens: &[u64]| {
        if let Some(registrar) = registrar {
            for token in tokens.iter().rev() {
                registrar.unregister(*token);
            }
        }
    };
    for (i, entry) in entries.iter().enumerate() {
        let (OutEntry::Local { object, .. }, Some(registrar)) = (entry, registrar) else {
            continue;
        };
        match registrar.register(object.clone()) {
            Ok((token, handle)) => {
                tokens.push(token);
                locals[i] = Some(handle);
            }
            Err(e) => {
                // 先撤销表项再释放句柄：随后到达的 `$release` 找不到对象，被忽略
                rollback(&tokens);
                drop(locals);
                let message = format!(
                    "本地对象（资源 {}）登记失败：{}",
                    object.resource(),
                    e.message
                );
                return Err(match side {
                    Side::Request => Error {
                        message: format!("{what}：{message}"),
                        ..e
                    },
                    Side::Reply => Error::internal(format!("{what}：{message}")),
                });
            }
        }
    }

    // 提交 own 转移
    let mut committed: Vec<&Arc<HandleCell>> = Vec::new();
    for entry in &entries {
        let OutEntry::Own(cell) = entry else { continue };
        if cell
            .transferred
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            // 同一个槽被写出两次，或被并发转移
            for c in committed {
                c.transferred.store(false, Ordering::Release);
            }
            rollback(&tokens);
            drop(locals);
            return Err(fail(TRANSFERRED.to_string()));
        }
        committed.push(cell);
    }

    Ok(entries
        .into_iter()
        .zip(locals)
        .map(|(entry, local)| match entry {
            OutEntry::Own(cell) => Prepared::Own(Some(cell.handle.alias())),
            OutEntry::Borrow(cell) => Prepared::Borrow(cell),
            OutEntry::Local { borrow: false, .. } => Prepared::Own(local),
            OutEntry::Local { borrow: true, .. } => {
                Prepared::BorrowLocal(local.expect("本地对象已经登记"))
            }
        })
        .collect())
}
