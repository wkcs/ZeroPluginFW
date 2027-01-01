//! 路由：ServiceRef 绑定表、调用与流的转发、在途计数、deadline 与取消（01 章第 5、6 节）。
//!
//! 一次调用的流程：
//! 1. 校验请求头与调用链深度，检查 deadline 是否已过；
//! 2. 解析 ServiceRef：`Rebindable` 按原查询从注册表快照重新挑选，`Sticky` 取绑定的实例；
//! 3. 在目标槽位登记在途数（槽位已停止接受则返回 `Unavailable`，`Rebindable` 会重新挑选）；
//! 4. 填写 `caller`、`origin`、`traceparent`，调用 [`Instance::invoke`]；
//! 5. 完成、超时、被取消，或消费者丢弃 Future 时释放在途数。
//!    **丢弃 `invoke` 的 Future 就是向提供者发送取消**。
//!
//! 句柄编号全局递增，但每个句柄记录了所有者，别的插件拿到同一个整数也无法使用。
//!
//! 能力对象（01 章第 7 节）：匿名服务是绑定表里的一种目标 [`Target::Anonymous`]。
//! - `own` 的转移就是把条目的所有者改成接收方，编号不变；
//! - `borrow` 在被调用方名下插入一个临时条目（目标的克隆）。一元调用结束时，
//!   或流的两个端点都释放时，由 [`BorrowLease`] 删除；
//! - 一个匿名对象的全部引用（持有者的条目、borrow 临时条目、对象上进行中的调用和流）共享一个
//!   [`AnonGuard`]，最后一份引用消失时向提供者发送一次 `$release`。
//!
//! 绑定表的锁里只做查找和修改，从不丢弃条目：条目里的槽位与匿名对象守卫在 `Drop` 时
//! 可能释放实例或发起 `$release`，所以被删除的条目总是先搬出临界区再丢弃。

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use tokio::runtime::Handle;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::acl;
use crate::error::{ErrorCode, Result, ZpfError};
use crate::grants::KernelPermissions;
use crate::ids::PluginId;
use crate::instance::{validate_headers, Call, Codec, Metadata, Reply};
use crate::registry::{Entry, Query, Registry};
use crate::slot::{InFlightGuard, InstanceId, InstanceSlot};
use crate::stream::{self, StreamEnd, StreamLimits};

/// `Rebindable` 句柄在槽位恰好停止时重新挑选提供者的最大次数。
const REBIND_ATTEMPTS: usize = 3;

/// 内核保留的方法名：匿名服务的最后一份引用消失时，内核以它通知提供者（`object_id = token`）。
/// 以 `$` 开头的方法名都归内核保留，插件不能发起。
pub const RELEASE_METHOD: &str = "$release";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindMode {
    /// 绑定到“满足查询条件的某个提供者”，提供者离开时按原查询重新挑选。
    Rebindable,
    /// 绑定到某个具体的提供者实例，该实例离开后句柄永久失效。
    Sticky,
}

/// 发起调用的插件实例。由 `HostCtx` 构造，所以不可伪造。
#[derive(Debug, Clone)]
pub struct Caller {
    pub(crate) plugin: PluginId,
    pub(crate) instance: InstanceId,
}

#[derive(Debug, Clone, Default)]
pub struct InvokeOpts {
    pub deadline: Option<Instant>,
    /// 显式豁免目标槽位的默认超时（如契约标注 `@timeout(none)`）
    pub no_deadline: bool,
    pub headers: std::collections::BTreeMap<String, String>,
    /// 缺省时由内核生成
    pub traceparent: Option<String>,
    /// 调用方正在处理的入站调用的 `origin` 链，由 SDK 在发起出站调用时带上。
    /// M1 不校验其真实性。
    pub origin: Vec<PluginId>,
    /// 随请求传递的句柄（调用方名下的编号）。打开流的请求同样可以携带；数据帧不行。
    pub handles: Vec<HandleArg>,
}

/// 请求里的一个句柄参数。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandleArg {
    /// 转移所有权：调用开始后句柄归被调用方，调用方的编号随即不可用
    Own(u64),
    /// 借出：被调用方得到一个只在本次调用期间有效的临时编号，调用方的句柄不受影响
    Borrow(u64),
}

impl HandleArg {
    pub fn id(self) -> u64 {
        match self {
            Self::Own(id) | Self::Borrow(id) => id,
        }
    }
}

#[derive(Clone)]
enum Target {
    Rebindable(Query),
    Sticky(Arc<InstanceSlot>, Option<(String, String)>),
    /// 匿名服务。同一个对象的所有条目（含 borrow 临时条目）共享同一个守卫。
    Anonymous(Arc<AnonGuard>),
}

impl Target {
    fn pkg_iface(&self) -> Option<(String, String)> {
        match self {
            Self::Rebindable(q) => Some((q.req.package.clone(), q.req.interface.clone())),
            Self::Sticky(_, info) => info.clone(),
            Self::Anonymous(_) => None,
        }
    }
}

struct Binding {
    owner: InstanceId,
    target: Target,
    /// borrow 临时条目：只能使用，不能转移，也不能放进应答；调用结束时由内核删除
    borrowed: bool,
    /// `true` 表示句柄只能归原所有者持有（如 `zpf:kernel/scope`）：
    /// 禁止 `Own` 转移与普通应答转出，仅允许 `Borrow` 给已登记的内核内置元服务。
    owner_only: bool,
}

#[derive(Default)]
struct Bindings {
    map: HashMap<u64, Binding>,
    /// 已经卸载的所有者。它们不能再创建句柄，否则卸载之后创建的句柄没有人回收，
    /// 还会让 sticky 句柄一直持有提供者槽位。句柄也不能再转移给它们。
    closed_owners: HashSet<InstanceId>,
    /// 实例的槽位，`register_anonymous` 用它找到提供者自己
    slots: HashMap<InstanceId, Weak<InstanceSlot>>,
    /// 每个调用方实例的生效内核权限 `(KernelPermissions, is_kernel_internal)`。
    caller_acl: HashMap<InstanceId, (KernelPermissions, bool)>,
    /// 内核内置元服务实例集合：允许作为 `owner_only` 句柄的 `Borrow` 接收方，
    /// 也允许在应答中将 `owner_only` 句柄移交给调用方并保持 `owner_only = true`。
    kernel_builtin_instances: HashSet<InstanceId>,
}

/// 匿名对象的生命周期守卫。
///
/// 最后一份引用消失时（`Drop`），如果提供者还在接受调用，就在内核的运行时上发送一次
/// `$release`（一元调用，`object_id = token`，空载荷，`Raw`，没有 deadline）。
/// `$release` 在丢弃守卫的那一刻就登记了在途数，所以提供者排空时会等它送达。
/// `Drop` 可能发生在任意线程上，只做登记与 spawn，不碰绑定表。
struct AnonGuard {
    slot: Arc<InstanceSlot>,
    token: u64,
    runtime: Option<Handle>,
}

impl Drop for AnonGuard {
    fn drop(&mut self) {
        // 提供者已经停止接受调用（排空、失败或卸载）：对象随提供者消失，不发送
        let Ok(inflight) = self.slot.enter() else {
            return;
        };
        let Some(instance) = self.slot.instance() else {
            return;
        };
        let Some(runtime) = &self.runtime else {
            tracing::debug!(
                "内核不在 tokio 运行时内创建，跳过插件 {} 对象 {} 的 {RELEASE_METHOD}",
                self.slot.plugin(),
                self.token
            );
            return;
        };
        let call = Call {
            method: RELEASE_METHOD.to_string(),
            payload: Bytes::new(),
            codec: Codec::Raw,
            meta: Metadata {
                traceparent: Some(new_traceparent()),
                ..Metadata::default()
            },
            handles: Vec::new(),
            object_id: self.token,
        };
        let slot = self.slot.clone();
        let token = self.token;
        runtime.spawn(async move {
            let result = tokio::select! {
                biased;
                result = instance.invoke(call) => result.map(drop),
                _ = slot.cancel_token().cancelled() => Err(slot.cancel_error()),
            };
            drop(inflight);
            if let Err(e) = result {
                tracing::debug!(
                    "插件 {} 处理对象 {token} 的 {RELEASE_METHOD} 失败: {e}",
                    slot.plugin()
                );
            }
        });
    }
}

/// 一次调用借出的临时条目。丢弃时删除它们。
///
/// 一元调用在 `invoke` 结束（含失败、超时、取消、Future 被丢弃）时丢掉它。
/// 流把它放进端点的 keepalive：打开返回只表示提供者接受了流，处理函数还要继续用这些编号，
/// 所以要跟在途数一样活到两个端点都释放。
struct BorrowLease {
    bindings: Arc<Mutex<Bindings>>,
    temps: Vec<u64>,
}

impl Drop for BorrowLease {
    fn drop(&mut self) {
        if self.temps.is_empty() {
            return;
        }
        let removed: Vec<Binding> = {
            let mut bindings = self.bindings.lock().unwrap_or_else(PoisonError::into_inner);
            self.temps
                .iter()
                .filter_map(|h| bindings.map.remove(h))
                .collect()
        };
        drop(removed);
    }
}

struct InboundCancelSlot {
    token: CancellationToken,
    active: usize,
}

type InboundCancelMap = HashMap<(InstanceId, String), InboundCancelSlot>;

/// 活跃入站调用的取消树守卫：正常完成时 `disarm()`；若因上游丢弃 Future、超时或排空被析构，
/// 在释放锁后立即调用 `token.cancel()` 向全部关联在途下游调用与流级联传播取消。
struct InboundCancelGuard {
    table: Arc<Mutex<InboundCancelMap>>,
    key: (InstanceId, String),
    token: CancellationToken,
    cancel_on_drop: bool,
}

impl InboundCancelGuard {
    fn disarm(&mut self) {
        self.cancel_on_drop = false;
    }
}

impl Drop for InboundCancelGuard {
    fn drop(&mut self) {
        let should_cancel = {
            let mut map = self.table.lock().unwrap_or_else(PoisonError::into_inner);
            let mut last = false;
            if let Some(entry) = map.get_mut(&self.key) {
                entry.active = entry.active.saturating_sub(1);
                if entry.active == 0 {
                    map.remove(&self.key);
                    last = true;
                }
            }
            self.cancel_on_drop && last
        };
        if should_cancel {
            self.token.cancel();
        }
    }
}

type UpgradeGateKey = (String, String, String);

struct UpgradeGate {
    tx: tokio::sync::watch::Sender<bool>,
    deadline: Instant,
}

/// 有状态升级切换门控守卫：在旧实例撤回能力至新实例激活（或失败回滚）期间排队发往该接口的新调用。
pub(crate) struct UpgradeGateGuard {
    gates: Arc<Mutex<HashMap<UpgradeGateKey, Arc<UpgradeGate>>>>,
    keys: Vec<UpgradeGateKey>,
    gate: Arc<UpgradeGate>,
    released: bool,
}

impl UpgradeGateGuard {
    pub(crate) fn release(mut self) {
        self.release_inner();
    }

    fn release_inner(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        {
            let mut map = self.gates.lock().unwrap_or_else(PoisonError::into_inner);
            for key in &self.keys {
                if map
                    .get(key)
                    .is_some_and(|existing| Arc::ptr_eq(existing, &self.gate))
                {
                    map.remove(key);
                }
            }
        }
        let _ = self.gate.tx.send_replace(true);
    }
}

impl Drop for UpgradeGateGuard {
    fn drop(&mut self) {
        self.release_inner();
    }
}

pub struct Router {
    registry: Arc<Registry>,
    limits: StreamLimits,
    bindings: Arc<Mutex<Bindings>>,
    active_inbound: Arc<Mutex<InboundCancelMap>>,
    upgrade_gates: Arc<Mutex<HashMap<UpgradeGateKey, Arc<UpgradeGate>>>>,
    audit_tx: Mutex<Option<tokio::sync::broadcast::Sender<crate::kernel::AuditEvent>>>,
    next_handle: AtomicU64,
    /// 提供者返回 fatal 的 `PluginFault` 时，把实例编号送给生命周期编排去标记 `Failed`
    faults: mpsc::UnboundedSender<InstanceId>,
    /// 创建路由时所在的运行时，`$release` 在它上面发送
    runtime: Option<Handle>,
}

struct Prepared {
    slot: Arc<InstanceSlot>,
    guard: InFlightGuard,
    call: Call,
    deadline: Option<Instant>,
    explicit_idle_timeout: Option<Duration>,
    parent_cancel: Option<CancellationToken>,
    lease: BorrowLease,
    /// 目标是匿名对象时持有它，调用（或流）进行期间对象不会被释放
    object: Option<Arc<AnonGuard>>,
}

/// 解析好的调用目标：已登记在途数的槽位，以及目标为匿名对象时的守卫。
struct Admitted {
    slot: Arc<InstanceSlot>,
    guard: InFlightGuard,
    object: Option<Arc<AnonGuard>>,
}

impl Router {
    pub(crate) fn new(
        registry: Arc<Registry>,
        limits: StreamLimits,
        faults: mpsc::UnboundedSender<InstanceId>,
    ) -> Self {
        Self {
            registry,
            limits,
            bindings: Arc::new(Mutex::new(Bindings::default())),
            active_inbound: Arc::new(Mutex::new(HashMap::new())),
            upgrade_gates: Arc::new(Mutex::new(HashMap::new())),
            audit_tx: Mutex::new(None),
            next_handle: AtomicU64::new(1),
            faults,
            runtime: Handle::try_current().ok(),
        }
    }

    pub(crate) fn set_audit_sender(
        &self,
        tx: tokio::sync::broadcast::Sender<crate::kernel::AuditEvent>,
    ) {
        *self.audit_tx.lock().unwrap_or_else(PoisonError::into_inner) = Some(tx);
    }

    pub(crate) fn emit_audit(&self, ev: crate::kernel::AuditEvent) {
        let sender = self
            .audit_tx
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(tx) = sender {
            let _ = tx.send(ev);
        }
    }

    /// 为有状态升级切换窗口安装门控，排队发往 `keys`（`(publisher, package, interface)`）的 `Rebindable` 新调用。
    pub(crate) fn install_upgrade_gate(
        &self,
        keys: Vec<UpgradeGateKey>,
        switch_timeout: Duration,
    ) -> UpgradeGateGuard {
        let (tx, _) = tokio::sync::watch::channel(false);
        let gate = Arc::new(UpgradeGate {
            tx,
            deadline: Instant::now() + switch_timeout,
        });
        {
            let mut map = self
                .upgrade_gates
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for key in &keys {
                map.insert(key.clone(), gate.clone());
            }
        }
        UpgradeGateGuard {
            gates: self.upgrade_gates.clone(),
            keys,
            gate,
            released: false,
        }
    }

    /// 统计由指定实例提供的、当前仍在绑定表中存活的匿名服务引用数（04 章第 7 节 `unload_safe` 物理卸载检查）。
    pub(crate) fn anonymous_object_count_of(&self, provider: InstanceId) -> usize {
        let bindings = self.lock_bindings();
        bindings
            .map
            .values()
            .filter(|b| matches!(&b.target, Target::Anonymous(g) if g.slot.id() == provider))
            .count()
    }

    /// 内核配置的流参数。`NativeInstance` 把它作为 `stream_open` 的参数告知插件。
    pub(crate) fn limits(&self) -> StreamLimits {
        self.limits
    }

    /// `Drop` 路径（借出的回收）也会加锁，不能因为别处 panic 留下的中毒状态再 panic。
    fn lock_bindings(&self) -> MutexGuard<'_, Bindings> {
        self.bindings.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// 登记实例的槽位，之后这个实例才能 [`Router::register_anonymous`]。
    pub(crate) fn attach_slot(&self, slot: &Arc<InstanceSlot>) {
        let mut bindings = self.lock_bindings();
        if !bindings.closed_owners.contains(&slot.id()) {
            bindings.slots.insert(slot.id(), Arc::downgrade(slot));
        }
    }

    /// 提供者（`caller`）登记一个匿名服务，返回新句柄（所有者是 `caller` 的实例）。
    ///
    /// `token` 由提供者自己解释，不能为 0（`object_id = 0` 表示调用接口本身）。
    /// 实例没有登记槽位或已经卸载时返回 `Unavailable`。
    pub(crate) fn register_anonymous(&self, caller: &Caller, token: u64) -> Result<u64> {
        if token == 0 {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                "匿名服务的 token 不能为 0",
            ));
        }
        let mut bindings = self.lock_bindings();
        if bindings.closed_owners.contains(&caller.instance) {
            return Err(ZpfError::new(ErrorCode::Unavailable, "调用方实例已经卸载"));
        }
        let Some(slot) = bindings.slots.get(&caller.instance).and_then(Weak::upgrade) else {
            return Err(ZpfError::new(
                ErrorCode::Unavailable,
                "调用方实例没有运行中的槽位，不能登记匿名服务",
            ));
        };
        let object = Arc::new(AnonGuard {
            slot,
            token,
            runtime: self.runtime.clone(),
        });
        let handle = self.next_handle.fetch_add(1, Ordering::Relaxed);
        bindings.map.insert(
            handle,
            Binding {
                owner: caller.instance,
                target: Target::Anonymous(object),
                borrowed: false,
                owner_only: false,
            },
        );
        Ok(handle)
    }

    /// 标记某个实例为内核内置元服务（如 `zpf.kernel/scope`、`zpf.kernel/ext`）。
    ///
    /// 内置元服务可接收 `owner_only` 句柄的 `Borrow`，并在应答中将 `owner_only` 句柄移交给调用方。
    pub(crate) fn mark_kernel_builtin(&self, instance: InstanceId) {
        let mut bindings = self.lock_bindings();
        if !bindings.closed_owners.contains(&instance) {
            bindings.kernel_builtin_instances.insert(instance);
        }
    }

    /// 为指定槽位（例如内置 `zpf.kernel/registry`）创建一个直接归 `owner` 持有的匿名对象句柄。
    pub(crate) fn register_anonymous_for_owner(
        &self,
        provider_slot: &Arc<InstanceSlot>,
        owner: InstanceId,
        token: u64,
    ) -> Result<u64> {
        if token == 0 {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                "匿名服务的 token 不能为 0",
            ));
        }
        let object = Arc::new(AnonGuard {
            slot: provider_slot.clone(),
            token,
            runtime: self.runtime.clone(),
        });
        self.insert(owner, Target::Anonymous(object))
    }

    /// 为内核内置元服务创建一个 `owner_only = true` 的匿名能力对象句柄（如 `zpf:kernel/scope`）。
    ///
    /// 禁止经 `Own` 转移或由非内置服务通过应答转出，仅允许 `Borrow` 给已登记的内核内置元服务。
    pub(crate) fn register_owner_only_anonymous(
        &self,
        provider_slot: &Arc<InstanceSlot>,
        owner: InstanceId,
        token: u64,
    ) -> Result<u64> {
        if token == 0 {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                "匿名服务的 token 不能为 0",
            ));
        }
        // 在锁内先检查 owner 是否已卸载，避免拒绝路径构造并丢弃 AnonGuard 触发幽灵 `$release`
        let mut bindings = self.lock_bindings();
        if bindings.closed_owners.contains(&owner) {
            return Err(ZpfError::new(ErrorCode::Unavailable, "调用方实例已经卸载"));
        }
        let object = Arc::new(AnonGuard {
            slot: provider_slot.clone(),
            token,
            runtime: self.runtime.clone(),
        });
        let handle = self.next_handle.fetch_add(1, Ordering::Relaxed);
        bindings.map.insert(
            handle,
            Binding {
                owner,
                target: Target::Anonymous(object),
                borrowed: false,
                owner_only: true,
            },
        );
        Ok(handle)
    }

    /// 供内核内置元服务解析调用方传入的匿名句柄（如 `borrow<scope>` 临时句柄），
    /// 并校验其归属 `callee` 且确实由 `expected_provider_slot` 签发。
    pub(crate) fn resolve_borrowed_anonymous_token(
        &self,
        callee: InstanceId,
        handle: u64,
        expected_provider_slot: InstanceId,
    ) -> Result<u64> {
        let bindings = self.lock_bindings();
        let Some(b) = bindings.map.get(&handle) else {
            return Err(invalid_handle(handle));
        };
        if b.owner != callee {
            return Err(invalid_handle(handle));
        }
        match &b.target {
            Target::Anonymous(guard) if guard.slot.id() == expected_provider_slot => {
                Ok(guard.token)
            }
            _ => Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                format!("句柄 {handle} 不是预期的内核作用域句柄"),
            )),
        }
    }

    /// 取得 `owner` 名下指定 `Sticky` 句柄或匿名能力对象句柄的提供者失效通知令牌（M-13）。
    ///
    /// - 句柄不存在或不属于 `owner`：返回 `NotFound`；
    /// - `Rebindable` 句柄会随提供者切换自动重绑，不绑定具体实例：返回 `InvalidArgument`。
    pub(crate) fn invalidation_token(
        &self,
        owner: InstanceId,
        handle: u64,
    ) -> Result<CancellationToken> {
        let bindings = self.lock_bindings();
        let Some(binding) = bindings.map.get(&handle) else {
            return Err(invalid_handle(handle));
        };
        if binding.owner != owner {
            return Err(invalid_handle(handle));
        }
        match &binding.target {
            Target::Sticky(slot, _) => Ok(slot.invalidation_token().clone()),
            Target::Anonymous(guard) => Ok(guard.slot.invalidation_token().clone()),
            Target::Rebindable(_) => Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                format!(
                    "句柄 {handle} 为 rebindable 模式，仅 sticky 句柄与能力对象支持实例失效通知"
                ),
            )),
        }
    }

    /// 登记或更新实例的内核级权限与是否属于内核内部上下文。
    pub(crate) fn set_caller_acl(
        &self,
        instance: InstanceId,
        perms: KernelPermissions,
        is_kernel_internal: bool,
    ) {
        let mut bindings = self.lock_bindings();
        if !bindings.closed_owners.contains(&instance) {
            bindings
                .caller_acl
                .insert(instance, (perms, is_kernel_internal));
        }
    }

    /// 为 `caller` 创建一个 ServiceRef。当前没有任何匹配的提供者时返回 `NotFound`。
    pub(crate) fn bind(&self, caller: &Caller, query: Query, mode: BindMode) -> Result<u64> {
        let entry = self.registry.lookup_one(&query).ok_or_else(|| {
            ZpfError::new(
                ErrorCode::NotFound,
                format!("找不到匹配 `{}` 的提供者", query.req),
            )
        })?;
        let target = match mode {
            BindMode::Rebindable => Target::Rebindable(query),
            BindMode::Sticky => Target::Sticky(
                entry.slot.clone(),
                Some((
                    entry.interface.package.clone(),
                    entry.interface.interface.clone(),
                )),
            ),
        };
        self.insert(caller.instance, target)
    }

    /// 绑定到某个具体的提供者（用于 ServiceSet 的成员），总是 `Sticky`。
    pub(crate) fn bind_entry(&self, caller: &Caller, entry: &Arc<Entry>) -> Result<u64> {
        self.insert(
            caller.instance,
            Target::Sticky(
                entry.slot.clone(),
                Some((
                    entry.interface.package.clone(),
                    entry.interface.interface.clone(),
                )),
            ),
        )
    }

    fn insert(&self, owner: InstanceId, target: Target) -> Result<u64> {
        let mut bindings = self.lock_bindings();
        if bindings.closed_owners.contains(&owner) {
            // 先放锁再丢弃：目标可能持有槽位的最后一份引用
            drop(bindings);
            drop(target);
            return Err(ZpfError::new(ErrorCode::Unavailable, "调用方实例已经卸载"));
        }
        let handle = self.next_handle.fetch_add(1, Ordering::Relaxed);
        bindings.map.insert(
            handle,
            Binding {
                owner,
                target,
                borrowed: false,
                owner_only: false,
            },
        );
        Ok(handle)
    }

    /// 释放一个句柄。句柄不存在或不属于该实例时返回 `NotFound`。
    ///
    /// borrow 临时条目也可以由被调用方提前释放；调用结束时内核会删除剩下的。
    pub(crate) fn release(&self, owner: InstanceId, handle: u64) -> Result<()> {
        let removed = {
            let mut bindings = self.lock_bindings();
            match bindings.map.get(&handle) {
                Some(b) if b.owner == owner => bindings.map.remove(&handle),
                _ => None,
            }
        };
        // 在锁外丢弃：sticky 句柄持有槽位，槽位的最后一份引用会触发实例的 Drop；
        // 匿名对象的最后一份引用会发送 `$release`
        removed.map(drop).ok_or_else(|| invalid_handle(handle))
    }

    /// 实例卸载（或失败）时回收它持有的全部句柄，返回回收的个数，
    /// 并禁止这个所有者之后再创建句柄、接收句柄。可以重复调用。
    pub(crate) fn release_owner(&self, owner: InstanceId) -> usize {
        let removed: Vec<Binding> = {
            let mut bindings = self.lock_bindings();
            bindings.closed_owners.insert(owner);
            bindings.slots.remove(&owner);
            bindings.caller_acl.remove(&owner);
            bindings.kernel_builtin_instances.remove(&owner);
            let handles: Vec<u64> = bindings
                .map
                .iter()
                .filter(|(_, b)| b.owner == owner)
                .map(|(h, _)| *h)
                .collect();
            handles
                .into_iter()
                .filter_map(|h| bindings.map.remove(&h))
                .collect()
        };
        let count = removed.len();
        drop(removed);
        count
    }

    /// 当前存活的句柄总数，用于泄漏测试。
    #[cfg(test)]
    pub(crate) fn handle_count(&self) -> usize {
        self.lock_bindings().map.len()
    }

    /// 在同一个临界区里校验并传递请求携带的句柄，返回被调用方名下的编号（顺序与 `args` 一致）。
    ///
    /// 全部句柄都存在、属于调用方、互不重复（`own` 的还不能是 borrow 临时条目）才会传递；
    /// `owner_only` 违例（试图 `own` 转移或借给非内核内置元服务）返回 `PermissionDenied`；
    /// 其余不满足项返回 `InvalidArgument`，什么也不改。被调用方已经卸载时返回 `Unavailable`。
    /// 校验与转移在同一把锁内完成，所以并发地 `own` 同一个句柄只有一次成功。
    fn pass_handles(
        &self,
        caller: &Caller,
        callee: InstanceId,
        args: &[HandleArg],
    ) -> Result<(Vec<u64>, BorrowLease)> {
        let mut lease = BorrowLease {
            bindings: Arc::clone(&self.bindings),
            temps: Vec::new(),
        };
        if args.is_empty() {
            return Ok((Vec::new(), lease));
        }
        let mut passed = Vec::with_capacity(args.len());
        {
            let mut bindings = self.lock_bindings();
            let mut seen = HashSet::with_capacity(args.len());
            for arg in args {
                let id = arg.id();
                if !seen.insert(id) {
                    return Err(ZpfError::new(
                        ErrorCode::InvalidArgument,
                        format!("同一个句柄 {id} 在一次调用里出现了多次"),
                    ));
                }
                match bindings.map.get(&id) {
                    Some(b) if b.owner == caller.instance => {
                        if b.borrowed && matches!(arg, HandleArg::Own(_)) {
                            return Err(ZpfError::new(
                                ErrorCode::InvalidArgument,
                                format!("句柄 {id} 是借来的，不能转移"),
                            ));
                        }
                        if b.owner_only {
                            match arg {
                                HandleArg::Own(_) => {
                                    return Err(ZpfError::new(
                                        ErrorCode::PermissionDenied,
                                        format!("句柄 {id} 为 owner-only（如作用域句柄），禁止转移所有权"),
                                    ));
                                }
                                HandleArg::Borrow(_)
                                    if !bindings.kernel_builtin_instances.contains(&callee) =>
                                {
                                    return Err(ZpfError::new(
                                        ErrorCode::PermissionDenied,
                                        format!(
                                            "句柄 {id} 为 owner-only，仅允许借给内核内置元服务"
                                        ),
                                    ));
                                }
                                HandleArg::Borrow(_) => {}
                            }
                        }
                    }
                    _ => {
                        return Err(ZpfError::new(
                            ErrorCode::InvalidArgument,
                            format!("句柄参数 {id} 不存在或不属于调用方"),
                        ))
                    }
                }
            }
            if bindings.closed_owners.contains(&callee) {
                return Err(ZpfError::new(
                    ErrorCode::Unavailable,
                    "被调用方实例已经卸载，不能接收句柄",
                ));
            }
            for arg in args {
                match *arg {
                    HandleArg::Own(id) => {
                        if let Some(b) = bindings.map.get_mut(&id) {
                            b.owner = callee;
                        }
                        passed.push(id);
                    }
                    HandleArg::Borrow(id) => {
                        let (target, owner_only) = {
                            let src = &bindings.map[&id];
                            (src.target.clone(), src.owner_only)
                        };
                        let temp = self.next_handle.fetch_add(1, Ordering::Relaxed);
                        bindings.map.insert(
                            temp,
                            Binding {
                                owner: callee,
                                target,
                                borrowed: true,
                                owner_only,
                            },
                        );
                        lease.temps.push(temp);
                        passed.push(temp);
                    }
                }
            }
        }
        Ok((passed, lease))
    }

    /// 把应答携带的句柄从被调用方转移给调用方（编号不变）。
    ///
    /// 任何一个不归被调用方所有（或是 borrow 临时条目、或重复）→ `PluginFault`；
    /// 非内核内置服务转出 `owner_only` 句柄 → `PermissionDenied`；
    /// 调用方或被调用方已经卸载 → `Unavailable`。出错时应答里被调用方名下的句柄全部丢弃。
    fn adopt_reply(&self, caller: &Caller, callee: &InstanceSlot, reply: Reply) -> Result<Reply> {
        if reply.handles.is_empty() {
            return Ok(reply);
        }
        let callee_id = callee.id();
        let (outcome, dropped) = {
            let mut bindings = self.lock_bindings();
            let is_kernel_builtin = bindings.kernel_builtin_instances.contains(&callee_id);
            let movable =
                |b: Option<&Binding>| b.is_some_and(|b| b.owner == callee_id && !b.borrowed);
            let mut seen = HashSet::with_capacity(reply.handles.len());
            let bad = reply
                .handles
                .iter()
                .copied()
                .find(|id| !seen.insert(*id) || !movable(bindings.map.get(id)));
            let err = if bindings.closed_owners.contains(&callee_id) {
                Some(ZpfError::new(
                    ErrorCode::Unavailable,
                    format!("插件 {} 已经卸载", callee.plugin()),
                ))
            } else if let Some(id) = bad {
                Some(ZpfError::new(
                    ErrorCode::PluginFault,
                    format!("插件 {} 的应答携带了不属于它的句柄 {id}", callee.plugin()),
                ))
            } else if !is_kernel_builtin {
                reply
                    .handles
                    .iter()
                    .copied()
                    .find(|id| bindings.map.get(id).is_some_and(|b| b.owner_only))
                    .map(|id| {
                        ZpfError::new(
                            ErrorCode::PermissionDenied,
                            format!(
                                "插件 {} 不能通过应答转出 owner-only 句柄 {id}",
                                callee.plugin()
                            ),
                        )
                    })
            } else {
                None
            };
            let err = err.or_else(|| {
                if bindings.closed_owners.contains(&caller.instance) {
                    Some(ZpfError::new(ErrorCode::Unavailable, "调用方实例已经卸载"))
                } else {
                    None
                }
            });
            match err {
                None => {
                    for id in &reply.handles {
                        if let Some(b) = bindings.map.get_mut(id) {
                            // 保留原 owner_only 标志：内置服务移交后句柄仍锁定归属
                            b.owner = caller.instance;
                        }
                    }
                    (Ok(()), Vec::new())
                }
                Some(e) => {
                    let ids: Vec<u64> = reply
                        .handles
                        .iter()
                        .copied()
                        .filter(|id| movable(bindings.map.get(id)))
                        .collect();
                    let dropped: Vec<Binding> = ids
                        .into_iter()
                        .filter_map(|id| bindings.map.remove(&id))
                        .collect();
                    (Err(e), dropped)
                }
            }
        };
        drop(dropped);
        outcome.map(|()| reply)
    }

    fn reclaim_passed_own_handles(&self, callee: InstanceId, passed: &[u64], temps: &[u64]) {
        for &h in passed {
            if !temps.contains(&h) {
                let _ = self.release(callee, h);
            }
        }
    }

    /// 一元调用。
    pub(crate) async fn invoke(
        &self,
        caller: &Caller,
        handle: u64,
        method: &str,
        payload: Bytes,
        codec: Codec,
        opts: InvokeOpts,
    ) -> Result<Reply> {
        let prepared = self
            .prepare(caller, handle, method, payload, codec, opts, false)
            .await?;
        self.invoke_prepared_slot(caller, method, prepared).await
    }

    /// 直接调用指定目标槽位（供内核内置元服务如 `HookBus.fire` 回调订阅者槽位使用）。
    ///
    /// 与 [`Router::invoke`] 共享同一套校验、在途准入、deadline、`traceparent` 级联取消、
    /// 载荷上限校验、`adopt_reply` 与故障上报管线；跳过绑定表查找与目标接口 ACL
    /// （由调用方自行完成订阅权限与生命周期校验）。
    pub(crate) async fn invoke_slot(
        &self,
        caller: &Caller,
        slot: &Arc<InstanceSlot>,
        method: &str,
        payload: Bytes,
        codec: Codec,
        opts: InvokeOpts,
    ) -> Result<Reply> {
        self.invoke_slot_inner(caller, slot, method, payload, codec, opts, false)
            .await
    }

    /// 直接调用指定目标槽位并脱离上游入站调用的级联取消（如 `Observe` 后台派发），
    /// 同时完整保留 `origin` 链以维持 `MAX_CALL_DEPTH` 环路熔断。
    ///
    /// 使用独立内核方法而非在公开 `InvokeOpts` 上新增 `pub(crate)` 字段，以避免破坏外部调用方的
    /// `InvokeOpts { ..Default::default() }` 结构体更新语法（E0451），并防止外部误用或绕过级联取消。
    pub(crate) async fn invoke_slot_detached(
        &self,
        caller: &Caller,
        slot: &Arc<InstanceSlot>,
        method: &str,
        payload: Bytes,
        codec: Codec,
        opts: InvokeOpts,
    ) -> Result<Reply> {
        self.invoke_slot_inner(caller, slot, method, payload, codec, opts, true)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn invoke_slot_inner(
        &self,
        caller: &Caller,
        slot: &Arc<InstanceSlot>,
        method: &str,
        payload: Bytes,
        codec: Codec,
        opts: InvokeOpts,
        detach_parent_cancel: bool,
    ) -> Result<Reply> {
        let parent_cancel =
            self.validate_invoke_common(caller, method, &opts, detach_parent_cancel)?;
        let guard = slot.enter()?;
        let prepared = self.finish_prepare(
            caller,
            slot.clone(),
            guard,
            None,
            method,
            payload,
            codec,
            opts,
            false,
            parent_cancel,
        )?;
        self.invoke_prepared_slot(caller, method, prepared).await
    }

    async fn invoke_prepared_slot(
        &self,
        caller: &Caller,
        method: &str,
        prepared: Prepared,
    ) -> Result<Reply> {
        let Prepared {
            slot,
            guard,
            call,
            deadline,
            explicit_idle_timeout: _,
            parent_cancel,
            lease,
            object,
        } = prepared;
        let max_payload_size = slot.limits().max_payload_size;
        let Some(instance) = slot.instance() else {
            self.reclaim_passed_own_handles(slot.id(), &call.handles, &lease.temps);
            return Err(unavailable_released(&slot));
        };
        let mut inbound_guard = call
            .meta
            .traceparent
            .as_deref()
            .map(|tp| self.register_inbound_scope(slot.id(), tp));
        let result = tokio::select! {
            // 同时就绪时优先采用提供者的结果，不要把已经完成的调用误报成超时或取消
            biased;
            result = instance.invoke(call) => {
                if let Some(g) = &mut inbound_guard {
                    g.disarm();
                }
                result
            }
            _ = sleep_until_opt(deadline) => Err(ZpfError::new(
                ErrorCode::DeadlineExceeded,
                format!("调用 `{method}` 超过 deadline"),
            )),
            _ = cancelled_opt(parent_cancel.as_ref()) => Err(ZpfError::new(
                ErrorCode::Cancelled,
                format!("上游调用已取消，级联取消 `{method}`"),
            )),
            _ = slot.cancel_token().cancelled() => Err(slot.cancel_error()),
        };
        drop(inbound_guard);
        // 仍然持有在途数时转移应答里的句柄：提供者排空结束之前它名下的条目不会被回收
        let result = result.and_then(|reply| {
            let adopted = self.adopt_reply(caller, &slot, reply)?;
            if adopted.payload.len() > max_payload_size {
                for h in &adopted.handles {
                    let _ = self.release(caller.instance, *h);
                }
                return Err(ZpfError::new(
                    ErrorCode::ResourceExhausted,
                    format!(
                        "调用 `{method}` 的应答载荷 {} 字节超过上限 {} 字节",
                        adopted.payload.len(),
                        max_payload_size
                    ),
                ));
            }
            Ok(adopted)
        });
        drop(lease);
        // 先让上面被丢弃的 Future 通知提供者取消，再释放在途数
        drop(guard);
        drop(object);
        self.report_fault(&slot, &result);
        result
    }

    /// 打开一条双向流，返回消费者一侧的端点。
    ///
    /// 在途数与打开流计数从流打开计到两个端点都被释放；流建立后按相邻帧最大空闲间隔监控超时。
    pub(crate) async fn open_stream(
        &self,
        caller: &Caller,
        handle: u64,
        method: &str,
        payload: Bytes,
        codec: Codec,
        opts: InvokeOpts,
    ) -> Result<StreamEnd> {
        let Prepared {
            slot,
            guard,
            call,
            deadline,
            explicit_idle_timeout,
            parent_cancel,
            lease,
            object,
        } = self
            .prepare(caller, handle, method, payload, codec, opts, true)
            .await?;
        let Some(instance) = slot.instance() else {
            self.reclaim_passed_own_handles(slot.id(), &call.handles, &lease.temps);
            return Err(unavailable_released(&slot));
        };
        let fallback = {
            let slot = slot.clone();
            Arc::new(move || slot.cancel_error())
        };
        // 在途数、匿名对象、borrow 租约都跟随整条流，两个端点都释放后才放开。
        // `open_stream` 的返回是接受，不是处理函数结束；租约若在这里丢掉，
        // 处理函数随后通过借来的编号调用会找不到条目。
        // 丢弃顺序与一元调用相同：先租约，再在途数，再匿名对象。
        let (consumer, mut provider, control) = stream::pair_with_fallback(
            self.limits,
            slot.cancel_token(),
            fallback,
            (lease, guard, object),
        );
        {
            let faults = self.faults.clone();
            let provider_id = slot.id();
            provider.tx = provider.tx.with_error_hook(Arc::new(move |err| {
                if err.code == ErrorCode::PluginFault && err.fatal {
                    let _ = faults.send(provider_id);
                }
            }));
        }
        if let Some(idle_timeout) = explicit_idle_timeout {
            control.abort_on_idle(idle_timeout);
        }
        if let Some(parent) = parent_cancel.clone() {
            control.abort_on_cancel(
                parent,
                ZpfError::new(ErrorCode::Cancelled, "上游调用已取消，级联终止流"),
            );
        }
        let opened = tokio::select! {
            biased;
            opened = instance.open_stream(call, provider) => opened,
            _ = sleep_until_opt(deadline) => Err(ZpfError::new(
                ErrorCode::DeadlineExceeded,
                format!("打开流 `{method}` 超过 deadline"),
            )),
            _ = cancelled_opt(parent_cancel.as_ref()) => Err(ZpfError::new(
                ErrorCode::Cancelled,
                format!("上游调用已取消，级联取消打开流 `{method}`"),
            )),
            _ = slot.cancel_token().cancelled() => Err(slot.cancel_error()),
        };
        match opened {
            Ok(()) => Ok(consumer),
            Err(e) => {
                self.report_fault(&slot, &Err::<(), _>(e.clone()));
                Err(e)
            }
        }
    }

    fn validate_invoke_common(
        &self,
        caller: &Caller,
        method: &str,
        opts: &InvokeOpts,
        detach_parent_cancel: bool,
    ) -> Result<Option<CancellationToken>> {
        if method.starts_with('$') {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                format!("方法名 `{method}` 以 `$` 开头，由内核保留"),
            ));
        }
        validate_headers(&opts.headers)?;
        if let Some(tp) = &opts.traceparent {
            validate_traceparent(tp)?;
        }
        acl::check_depth(opts.origin.len())?;
        let now = Instant::now();
        if opts.deadline.is_some_and(|d| d <= now) {
            return Err(ZpfError::new(
                ErrorCode::DeadlineExceeded,
                "发起调用时 deadline 已经过期",
            ));
        }
        let parent_cancel = if detach_parent_cancel {
            None
        } else {
            self.lookup_parent_cancel(caller.instance, opts)
        };
        if parent_cancel
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
        {
            return Err(ZpfError::new(
                ErrorCode::Cancelled,
                format!("上游调用已取消，级联取消 `{method}`"),
            ));
        }
        Ok(parent_cancel)
    }

    #[allow(clippy::too_many_arguments)]
    async fn prepare(
        &self,
        caller: &Caller,
        handle: u64,
        method: &str,
        payload: Bytes,
        codec: Codec,
        opts: InvokeOpts,
        is_stream: bool,
    ) -> Result<Prepared> {
        let parent_cancel = self.validate_invoke_common(caller, method, &opts, false)?;
        let Admitted {
            slot,
            guard,
            object,
        } = self
            .admit(
                caller,
                handle,
                method,
                is_stream,
                opts.deadline,
                parent_cancel.as_ref(),
            )
            .await?;
        self.finish_prepare(
            caller,
            slot,
            guard,
            object,
            method,
            payload,
            codec,
            opts,
            is_stream,
            parent_cancel,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_prepare(
        &self,
        caller: &Caller,
        slot: Arc<InstanceSlot>,
        guard: InFlightGuard,
        object: Option<Arc<AnonGuard>>,
        method: &str,
        payload: Bytes,
        codec: Codec,
        opts: InvokeOpts,
        is_stream: bool,
        parent_cancel: Option<CancellationToken>,
    ) -> Result<Prepared> {
        let now = Instant::now();
        let limits = slot.limits();
        if payload.len() > limits.max_payload_size {
            return Err(ZpfError::new(
                ErrorCode::ResourceExhausted,
                format!(
                    "调用 `{method}` 的请求载荷 {} 字节超过上限 {} 字节",
                    payload.len(),
                    limits.max_payload_size
                ),
            ));
        }
        let (deadline, explicit_idle_timeout, meta_deadline) = if is_stream {
            match opts.deadline {
                Some(dl) => (Some(dl), Some(dl.saturating_duration_since(now)), None),
                None if opts.no_deadline => (None, None, None),
                None => (
                    limits.default_deadline.map(|d| now + d),
                    limits.default_deadline,
                    None,
                ),
            }
        } else {
            let effective = match opts.deadline {
                Some(dl) => Some(dl),
                None if opts.no_deadline => None,
                None => limits.default_deadline.map(|d| now + d),
            };
            (effective, None, effective)
        };
        // 拿到在途数之后才传递句柄：提供者排空结束之前，转给它的句柄不会无人回收
        let (handles, lease) = self.pass_handles(caller, slot.id(), &opts.handles)?;
        if !handles.is_empty() {
            self.emit_audit(crate::kernel::AuditEvent::HandleTransferred(format!(
                "from={} to={} method={} count={}",
                caller.plugin.name,
                slot.plugin().name,
                method,
                handles.len()
            )));
        }
        let mut origin = opts.origin;
        origin.push(caller.plugin.clone());
        let call = Call {
            method: method.to_string(),
            payload,
            codec,
            meta: Metadata {
                caller: Some(caller.plugin.clone()),
                origin,
                traceparent: Some(opts.traceparent.unwrap_or_else(new_traceparent)),
                deadline: meta_deadline,
                headers: opts.headers,
            },
            handles,
            object_id: object.as_ref().map_or(0, |o| o.token),
        };
        Ok(Prepared {
            slot,
            guard,
            call,
            deadline,
            explicit_idle_timeout,
            parent_cancel,
            lease,
            object,
        })
    }

    fn register_inbound_scope(
        &self,
        instance: InstanceId,
        traceparent: &str,
    ) -> InboundCancelGuard {
        let key = (instance, traceparent.to_string());
        let token = {
            let mut map = self
                .active_inbound
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let entry = map.entry(key.clone()).or_insert_with(|| InboundCancelSlot {
                token: CancellationToken::new(),
                active: 0,
            });
            entry.active += 1;
            entry.token.clone()
        };
        InboundCancelGuard {
            table: self.active_inbound.clone(),
            key,
            token,
            cancel_on_drop: true,
        }
    }

    fn lookup_parent_cancel(
        &self,
        caller: InstanceId,
        opts: &InvokeOpts,
    ) -> Option<CancellationToken> {
        let map = self
            .active_inbound
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(tp) = &opts.traceparent {
            if let Some(slot) = map.get(&(caller, tp.clone())) {
                return Some(slot.token.clone());
            }
        }
        if !opts.origin.is_empty() {
            let mut matched: Option<&CancellationToken> = None;
            for ((inst, _), slot) in map.iter() {
                if *inst == caller {
                    if matched.is_some() {
                        return None;
                    }
                    matched = Some(&slot.token);
                }
            }
            if let Some(token) = matched {
                return Some(token.clone());
            }
        }
        None
    }

    /// 解析句柄、执行方法级内核 ACL 检查，并在目标槽位登记在途数（以及流的 `open_streams` 计数）。
    /// 若 `Rebindable` 目标正处于有状态蓝绿升级切换窗口，按 `switch_timeout` 在门控上等待后自动重绑。
    async fn admit(
        &self,
        caller: &Caller,
        handle: u64,
        method: &str,
        is_stream: bool,
        caller_deadline: Option<Instant>,
        parent_cancel: Option<&CancellationToken>,
    ) -> Result<Admitted> {
        let enter_slot = |slot: &Arc<InstanceSlot>| {
            if is_stream {
                slot.enter_stream()
            } else {
                slot.enter()
            }
        };
        let (target, caller_perms, is_kernel_internal) = {
            let bindings = self.lock_bindings();
            let (perms, internal) = bindings
                .caller_acl
                .get(&caller.instance)
                .cloned()
                .unwrap_or((KernelPermissions::default(), false));
            match bindings.map.get(&handle) {
                Some(b) if b.owner == caller.instance => (b.target.clone(), perms, internal),
                _ => return Err(invalid_handle(handle)),
            }
        };
        let target_iface = target.pkg_iface();
        if let Err(err) = acl::check_target_invocation(
            &caller.plugin.name,
            &caller_perms,
            is_kernel_internal,
            target_iface.as_ref(),
            method,
        ) {
            self.emit_audit(crate::kernel::AuditEvent::AclDenied(err.message.clone()));
            return Err(err);
        }
        match target {
            Target::Sticky(slot, _) => {
                let guard = enter_slot(&slot)?;
                Ok(Admitted {
                    slot,
                    guard,
                    object: None,
                })
            }
            Target::Anonymous(object) => {
                let guard = enter_slot(&object.slot)?;
                Ok(Admitted {
                    slot: object.slot.clone(),
                    guard,
                    object: Some(object),
                })
            }
            Target::Rebindable(query) => {
                let gate_key = (
                    query.publisher.clone(),
                    query.req.package.clone(),
                    query.req.interface.clone(),
                );
                loop {
                    let mut last = None;
                    for _ in 0..REBIND_ATTEMPTS {
                        let Some(entry) = self.registry.lookup_one(&query) else {
                            break;
                        };
                        match enter_slot(&entry.slot) {
                            Ok(guard) => {
                                return Ok(Admitted {
                                    slot: entry.slot.clone(),
                                    guard,
                                    object: None,
                                })
                            }
                            // 只在槽位正在离开（Unavailable）时重新挑选提供者；若该提供者仅达到并发上限（ResourceExhausted），直接返回错误而不盲目重绑
                            Err(e) if e.code != ErrorCode::Unavailable => return Err(e),
                            Err(e) => last = Some(e),
                        }
                    }

                    let active_gate = {
                        let map = self
                            .upgrade_gates
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner);
                        map.get(&gate_key).filter(|g| !*g.tx.borrow()).cloned()
                    };
                    let Some(gate) = active_gate else {
                        return Err(last.unwrap_or_else(|| {
                            ZpfError::new(
                                ErrorCode::Unavailable,
                                format!("`{}` 当前没有可用的提供者", query.req),
                            )
                        }));
                    };

                    let mut rx = gate.tx.subscribe();
                    let (wait_until, hit_caller_deadline) = match caller_deadline {
                        Some(cd) if cd <= gate.deadline => (cd, true),
                        _ => (gate.deadline, false),
                    };
                    if Instant::now() >= wait_until {
                        if hit_caller_deadline {
                            return Err(ZpfError::new(
                                ErrorCode::DeadlineExceeded,
                                format!("调用 `{method}` 在等待有状态升级切换期间超过 deadline"),
                            ));
                        }
                        return Err(ZpfError::new(
                            ErrorCode::Unavailable,
                            format!("`{}` 有状态升级切换等待超时", query.req),
                        ));
                    }

                    tokio::select! {
                        biased;
                        waited = tokio::time::timeout_at(wait_until, rx.wait_for(|&done| done)) => {
                            match waited {
                                Ok(_) => continue,
                                Err(_) if hit_caller_deadline => {
                                    return Err(ZpfError::new(
                                        ErrorCode::DeadlineExceeded,
                                        format!("调用 `{method}` 在等待有状态升级切换期间超过 deadline"),
                                    ));
                                }
                                Err(_) => {
                                    return Err(ZpfError::new(
                                        ErrorCode::Unavailable,
                                        format!("`{}` 有状态升级切换等待超时", query.req),
                                    ));
                                }
                            }
                        }
                        _ = cancelled_opt(parent_cancel) => {
                            return Err(ZpfError::new(
                                ErrorCode::Cancelled,
                                format!("上游调用已取消，级联取消 `{method}`"),
                            ));
                        }
                    }
                }
            }
        }
    }

    fn report_fault<T>(&self, slot: &InstanceSlot, result: &Result<T>) {
        if let Err(e) = result {
            if e.code == ErrorCode::PluginFault && e.fatal {
                tracing::warn!("插件 {} 报告 PluginFault: {}", slot.plugin(), e.message);
                // 接收端已关闭只意味着内核正在关闭，忽略即可
                let _ = self.faults.send(slot.id());
            }
        }
    }
}

/// 校验 W3C Trace Context 的 `traceparent`：`版本-trace_id-parent_id-标志`，小写十六进制，
/// trace_id 与 parent_id 不能全为 0，版本不能是 `ff`。
fn validate_traceparent(tp: &str) -> Result<()> {
    let parts: Vec<&str> = tp.split('-').collect();
    let hex = |s: &str, len: usize| {
        s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    };
    let nonzero = |s: &str| s.bytes().any(|b| b != b'0');
    let ok = matches!(parts.as_slice(), [ver, trace, parent, flags]
        if hex(ver, 2) && *ver != "ff"
            && hex(trace, 32) && nonzero(trace)
            && hex(parent, 16) && nonzero(parent)
            && hex(flags, 2));
    if ok {
        Ok(())
    } else {
        Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("traceparent `{tp}` 不符合 W3C Trace Context 格式"),
        ))
    }
}

fn unavailable_released(slot: &InstanceSlot) -> ZpfError {
    ZpfError::new(
        ErrorCode::Unavailable,
        format!("插件 {} 已经卸载", slot.plugin()),
    )
}

fn invalid_handle(handle: u64) -> ZpfError {
    ZpfError::new(ErrorCode::NotFound, format!("无效的句柄 {handle}"))
}

async fn sleep_until_opt(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

async fn cancelled_opt(token: Option<&CancellationToken>) {
    match token {
        Some(token) => token.cancelled().await,
        None => std::future::pending().await,
    }
}

/// 生成 W3C Trace Context 格式的 `traceparent`。M1 只保证格式合法、同一进程内不重复。
fn new_traceparent() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(1);
    let trace_id = nanos.wrapping_add(u128::from(seq)).max(1);
    format!("00-{trace_id:032x}-{seq:016x}-01")
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering::SeqCst;
    use std::time::Duration;

    use tokio::sync::oneshot;

    use super::*;
    use crate::ids::InterfaceReq;
    use crate::instance::Instance;
    use crate::registry::Registry;
    use crate::selector::Selector;
    use crate::slot::{DrainOutcome, PluginLimits};
    use crate::stream::Frame;
    use crate::testutil::{fp, mock_slot_from, plugin_id, MockInstance};

    struct Harness {
        registry: Arc<Registry>,
        router: Router,
        faults: mpsc::UnboundedReceiver<InstanceId>,
    }

    fn harness_with(limits: StreamLimits) -> Harness {
        let registry = Arc::new(Registry::new());
        let (tx, faults) = mpsc::unbounded_channel();
        Harness {
            router: Router::new(registry.clone(), limits, tx),
            registry,
            faults,
        }
    }

    fn harness() -> Harness {
        harness_with(StreamLimits::default())
    }

    fn caller(name: &str) -> Caller {
        Caller {
            plugin: plugin_id(name),
            instance: InstanceId::next(),
        }
    }

    fn query() -> Query {
        Query {
            publisher: fp(),
            req: InterfaceReq::parse("test.echo/echo@^1").unwrap(),
            selector: Selector::default(),
        }
    }

    /// 发布一个提供 `test.echo/echo@1.0.0` 的插件。
    fn publish(h: &Harness, mock: MockInstance) -> (Arc<MockInstance>, Arc<InstanceSlot>) {
        let (mock, slot) = mock_slot_from(mock);
        h.registry
            .register(
                slot.id(),
                crate::ids::InterfaceId::parse("test.echo/echo@1.0.0").unwrap(),
                Default::default(),
            )
            .unwrap();
        h.registry.publish(&slot);
        h.router.attach_slot(&slot);
        (mock, slot)
    }

    /// 以某个提供者实例的身份发起调用。
    fn as_caller(slot: &InstanceSlot) -> Caller {
        Caller {
            plugin: slot.plugin().clone(),
            instance: slot.id(),
        }
    }

    /// 注册表里属于 `slot` 的那个条目，用于创建直接指向它的 sticky 句柄。
    fn member(h: &Harness, slot: &InstanceSlot) -> Arc<Entry> {
        h.registry
            .lookup_all(&query())
            .into_iter()
            .find(|e| e.instance_id() == slot.id())
            .expect("提供者已发布")
    }

    async fn call_with(
        h: &Harness,
        c: &Caller,
        handle: u64,
        method: &str,
        handles: Vec<HandleArg>,
    ) -> Result<Reply> {
        let opts = InvokeOpts {
            handles,
            ..Default::default()
        };
        h.router
            .invoke(c, handle, method, Bytes::new(), Codec::Raw, opts)
            .await
    }

    /// 提供者登记一个 `token` 的匿名服务，并在一次 `echo` 应答里交给 `c`，返回 `c` 名下的编号。
    async fn hand_out(
        h: &Harness,
        mock: &MockInstance,
        slot: &InstanceSlot,
        c: &Caller,
        token: u64,
    ) -> u64 {
        let object = h
            .router
            .register_anonymous(&as_caller(slot), token)
            .unwrap();
        mock.reply_handles.lock().unwrap().push(object);
        let target = h.router.bind_entry(c, &member(h, slot)).unwrap();
        let reply = call_with(h, c, target, "echo", vec![]).await.unwrap();
        assert_eq!(reply.handles, vec![object], "编号不变，所有者变成调用方");
        h.router.release(c.instance, target).unwrap();
        object
    }

    fn last_object_id(mock: &MockInstance) -> u64 {
        mock.last_call.lock().unwrap().as_ref().unwrap().object_id
    }

    /// 让出若干次，让后台任务（`$release`）有机会执行。不推进时间，暂停时钟的测试里也可以用。
    async fn settle() {
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
    }

    /// 等到提供者收到 `n` 次 `$release`，再确认没有多余的，返回收到的 `object_id`（已排序）。
    async fn wait_releases(mock: &MockInstance, n: usize) -> Vec<u64> {
        for _ in 0..2000 {
            if mock.releases().len() >= n {
                break;
            }
            tokio::task::yield_now().await;
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        settle().await;
        let mut seen = mock.releases();
        seen.sort_unstable();
        assert_eq!(seen.len(), n, "期望恰好 {n} 次 $release，实际是 {seen:?}");
        seen
    }

    /// 与 Kernel 停止一个插件时相同的顺序：先从注册表移除，再关闭槽位。
    fn leave(h: &Harness, slot: &Arc<InstanceSlot>) {
        h.registry.withdraw(slot.id());
        slot.close();
    }

    async fn call(
        h: &Harness,
        c: &Caller,
        handle: u64,
        method: &str,
        payload: &str,
    ) -> Result<Reply> {
        h.router
            .invoke(
                c,
                handle,
                method,
                Bytes::copy_from_slice(payload.as_bytes()),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await
    }

    fn text(reply: &Reply) -> String {
        String::from_utf8(reply.payload.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn unary_call_reaches_the_provider() {
        let h = harness();
        publish(&h, MockInstance::new("p1"));
        let c = caller("consumer");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        let reply = call(&h, &c, handle, "echo", "hi").await.unwrap();
        assert_eq!(text(&reply), "p1:hi");
        assert_eq!(reply.codec, Codec::Raw);
    }

    #[tokio::test]
    async fn bind_without_any_provider_is_not_found() {
        let h = harness();
        let err = h
            .router
            .bind(&caller("c"), query(), BindMode::Rebindable)
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::NotFound);
    }

    #[tokio::test]
    async fn handles_are_private_to_their_owner_and_can_be_released() {
        let h = harness();
        publish(&h, MockInstance::new("p1"));
        let (owner, thief) = (caller("owner"), caller("thief"));
        let handle = h
            .router
            .bind(&owner, query(), BindMode::Rebindable)
            .unwrap();

        let err = call(&h, &thief, handle, "echo", "x").await.unwrap_err();
        assert_eq!(err.code, ErrorCode::NotFound, "别的插件不能使用这个句柄");
        assert_eq!(
            h.router.release(thief.instance, handle).unwrap_err().code,
            ErrorCode::NotFound
        );

        h.router.release(owner.instance, handle).unwrap();
        assert_eq!(h.router.handle_count(), 0);
        let err = call(&h, &owner, handle, "echo", "x").await.unwrap_err();
        assert_eq!(err.code, ErrorCode::NotFound, "释放后句柄失效");
    }

    #[tokio::test]
    async fn release_owner_reclaims_all_handles_of_an_instance() {
        let h = harness();
        publish(&h, MockInstance::new("p1"));
        let (a, b) = (caller("a"), caller("b"));
        for _ in 0..3 {
            h.router.bind(&a, query(), BindMode::Rebindable).unwrap();
        }
        h.router.bind(&b, query(), BindMode::Sticky).unwrap();
        assert_eq!(h.router.release_owner(a.instance), 3);
        assert_eq!(h.router.handle_count(), 1);
    }

    #[tokio::test]
    async fn rebindable_handle_moves_to_another_provider_and_recovers() {
        let h = harness();
        let (_m1, s1) = publish(&h, MockInstance::new("p1"));
        let (_m2, _s2) = publish(&h, MockInstance::new("p2"));
        let c = caller("c");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        assert_eq!(
            text(&call(&h, &c, handle, "echo", "").await.unwrap()),
            "p1:"
        );

        leave(&h, &s1);
        assert_eq!(
            text(&call(&h, &c, handle, "echo", "").await.unwrap()),
            "p2:",
            "重新绑定到 p2"
        );
    }

    #[tokio::test]
    async fn rebindable_handle_is_unavailable_without_providers_then_recovers() {
        let h = harness();
        let (_m1, s1) = publish(&h, MockInstance::new("p1"));
        let c = caller("c");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();

        leave(&h, &s1);
        let err = call(&h, &c, handle, "echo", "").await.unwrap_err();
        assert_eq!(err.code, ErrorCode::Unavailable);
        assert!(err.retryable);

        publish(&h, MockInstance::new("p3"));
        assert_eq!(
            text(&call(&h, &c, handle, "echo", "").await.unwrap()),
            "p3:",
            "新提供者出现后自动恢复"
        );
    }

    #[tokio::test]
    async fn rebindable_reports_unavailable_when_the_only_candidate_just_closed() {
        let h = harness();
        let (_m1, s1) = publish(&h, MockInstance::new("p1"));
        publish(&h, MockInstance::new("p2"));
        let c = caller("c");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        // 槽位已关闭但还留在注册表快照里（竞态窗口）：`lookup-one` 仍会选中它（优先级相同时
        // 先激活的在前），重新挑选 REBIND_ATTEMPTS 次都落在它身上，最终返回可重试的 Unavailable。
        // 调用方再试一次时，注册表通常已经撤回了它。
        s1.close();
        let err = call(&h, &c, handle, "echo", "").await.unwrap_err();
        assert_eq!(err.code, ErrorCode::Unavailable);
    }

    #[tokio::test]
    async fn sticky_handle_never_rebinds_after_its_provider_leaves() {
        let h = harness();
        let (_m1, s1) = publish(&h, MockInstance::new("p1"));
        publish(&h, MockInstance::new("p2"));
        let c = caller("c");
        let sticky = h.router.bind(&c, query(), BindMode::Sticky).unwrap();
        assert_eq!(
            text(&call(&h, &c, sticky, "echo", "").await.unwrap()),
            "p1:"
        );

        leave(&h, &s1);
        for _ in 0..3 {
            let err = call(&h, &c, sticky, "echo", "").await.unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::Unavailable,
                "sticky 句柄永久失效，不会改绑 p2"
            );
        }
    }

    #[tokio::test]
    async fn bind_entry_creates_a_sticky_handle_for_a_service_set_member() {
        let h = harness();
        publish(&h, MockInstance::new("p1"));
        let (_m2, s2) = publish(&h, MockInstance::new("p2"));
        let c = caller("c");
        let members = h.registry.lookup_all(&query());
        let p2 = members.iter().find(|e| e.plugin.name == "p2").unwrap();
        let handle = h.router.bind_entry(&c, p2).unwrap();
        assert_eq!(
            text(&call(&h, &c, handle, "echo", "").await.unwrap()),
            "p2:"
        );
        leave(&h, &s2);
        assert_eq!(
            call(&h, &c, handle, "echo", "").await.unwrap_err().code,
            ErrorCode::Unavailable
        );
    }

    #[tokio::test(start_paused = true)]
    async fn inflight_count_covers_the_whole_call() {
        let h = Arc::new(harness());
        let (_m, slot) = publish(
            &h,
            MockInstance::new("p1").with_delay(Duration::from_secs(5)),
        );
        let c = caller("c");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        let task = {
            let h = h.clone();
            let c = c.clone();
            tokio::spawn(async move { call(&h, &c, handle, "sleep", "").await })
        };
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(slot.inflight(), 1);
        task.await.unwrap().unwrap();
        assert_eq!(slot.inflight(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn deadline_exceeded_cancels_the_provider() {
        let h = harness();
        let (mock, slot) = publish(
            &h,
            MockInstance::new("p1").with_delay(Duration::from_secs(60)),
        );
        let c = caller("c");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        let opts = InvokeOpts {
            deadline: Some(Instant::now() + Duration::from_secs(2)),
            ..Default::default()
        };
        let err = h
            .router
            .invoke(&c, handle, "sleep", Bytes::new(), Codec::Raw, opts)
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::DeadlineExceeded);
        assert_eq!(
            mock.cancelled.load(SeqCst),
            1,
            "提供者的 Future 被丢弃，即收到取消"
        );
        assert_eq!(slot.inflight(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn expired_deadline_is_rejected_before_reaching_the_provider() {
        let h = harness();
        let (mock, _slot) = publish(&h, MockInstance::new("p1"));
        let c = caller("c");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        let opts = InvokeOpts {
            deadline: Some(Instant::now()),
            ..Default::default()
        };
        let err = h
            .router
            .invoke(&c, handle, "echo", Bytes::new(), Codec::Raw, opts)
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::DeadlineExceeded);
        assert_eq!(mock.invoked.load(SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_the_call_future_cancels_the_provider() {
        let h = Arc::new(harness());
        let (mock, slot) = publish(
            &h,
            MockInstance::new("p1").with_delay(Duration::from_secs(60)),
        );
        let c = caller("c");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        let task = {
            let h = h.clone();
            let c = c.clone();
            tokio::spawn(async move { call(&h, &c, handle, "sleep", "").await })
        };
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(slot.inflight(), 1);
        task.abort();
        let _ = task.await;
        assert_eq!(mock.cancelled.load(SeqCst), 1);
        assert_eq!(slot.inflight(), 0, "取消后在途数归零");
    }

    #[tokio::test(start_paused = true)]
    async fn forced_drain_ends_inflight_calls_with_cancelled() {
        let h = Arc::new(harness());
        let (mock, slot) = publish(
            &h,
            MockInstance::new("p1").with_delay(Duration::from_secs(600)),
        );
        let c = caller("c");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        let task = {
            let h = h.clone();
            let c = c.clone();
            tokio::spawn(async move { call(&h, &c, handle, "sleep", "").await })
        };
        tokio::time::sleep(Duration::from_secs(1)).await;
        h.registry.withdraw(slot.id());
        let outcome = slot
            .drain(Duration::from_secs(10), Duration::from_secs(2))
            .await;
        assert_eq!(outcome, DrainOutcome::Forced { cancelled: 1 });
        let err = task.await.unwrap().unwrap_err();
        assert_eq!(err.code, ErrorCode::Cancelled);
        assert!(err.message.contains("排空超时"), "{}", err.message);
        assert_eq!(mock.cancelled.load(SeqCst), 1);
    }

    #[tokio::test]
    async fn reserved_headers_are_rejected_before_reaching_the_provider() {
        let h = harness();
        let (mock, _slot) = publish(&h, MockInstance::new("p1"));
        let c = caller("c");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        let opts = InvokeOpts {
            headers: [("zpf-secret".to_string(), "1".to_string())].into(),
            ..Default::default()
        };
        let err = h
            .router
            .invoke(&c, handle, "echo", Bytes::new(), Codec::Raw, opts)
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert_eq!(mock.invoked.load(SeqCst), 0);
    }

    #[tokio::test]
    async fn call_chain_that_is_too_deep_is_denied() {
        let h = harness();
        publish(&h, MockInstance::new("p1"));
        let c = caller("c");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        let opts = InvokeOpts {
            origin: vec![plugin_id("x"); acl::MAX_CALL_DEPTH],
            ..Default::default()
        };
        let err = h
            .router
            .invoke(&c, handle, "echo", Bytes::new(), Codec::Raw, opts)
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied);
    }

    #[tokio::test]
    async fn kernel_fills_caller_origin_and_traceparent() {
        let h = harness();
        let (mock, _slot) = publish(&h, MockInstance::new("p1"));
        let c = caller("middle");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        let opts = InvokeOpts {
            origin: vec![plugin_id("first")],
            headers: [("x-tenant".to_string(), "t1".to_string())].into(),
            ..Default::default()
        };
        h.router
            .invoke(&c, handle, "echo", Bytes::new(), Codec::Cbor, opts)
            .await
            .unwrap();
        let seen = mock.last_call.lock().unwrap().clone().unwrap();
        assert_eq!(seen.meta.caller.as_ref().unwrap().name, "middle");
        let chain: Vec<&str> = seen.meta.origin.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(chain, ["first", "middle"], "调用方被追加到链尾");
        let tp = seen.meta.traceparent.unwrap();
        assert_eq!(tp.len(), 55, "00-<32>-<16>-01");
        assert!(tp.starts_with("00-") && tp.ends_with("-01"));
        assert_eq!(seen.meta.headers["x-tenant"], "t1");
        assert_eq!(seen.codec, Codec::Cbor);
    }

    #[tokio::test]
    async fn invalid_traceparent_is_rejected_before_reaching_the_provider() {
        let h = harness();
        let (mock, _slot) = publish(&h, MockInstance::new("p1"));
        let c = caller("c");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        for bad in [
            "",
            "garbage",
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
            "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7",
        ] {
            let opts = InvokeOpts {
                traceparent: Some(bad.to_string()),
                ..Default::default()
            };
            let err = h
                .router
                .invoke(&c, handle, "echo", Bytes::new(), Codec::Raw, opts)
                .await
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidArgument, "{bad}");
        }
        assert_eq!(mock.invoked.load(SeqCst), 0);
    }

    #[tokio::test]
    async fn closed_owner_cannot_create_handles() {
        let h = harness();
        let (_m, slot) = publish(&h, MockInstance::new("p1"));
        let c = caller("gone");
        h.router.bind(&c, query(), BindMode::Sticky).unwrap();
        assert_eq!(h.router.release_owner(c.instance), 1);

        let err = h.router.bind(&c, query(), BindMode::Sticky).unwrap_err();
        assert_eq!(err.code, ErrorCode::Unavailable);
        let members = h.registry.lookup_all(&query());
        let err = h.router.bind_entry(&c, &members[0]).unwrap_err();
        assert_eq!(err.code, ErrorCode::Unavailable);
        assert_eq!(h.router.handle_count(), 0, "卸载之后没有残留句柄");
        drop(slot);
        // 重复回收是安全的
        assert_eq!(h.router.release_owner(c.instance), 0);
    }

    #[tokio::test]
    async fn caller_supplied_traceparent_is_preserved() {
        let h = harness();
        let (mock, _slot) = publish(&h, MockInstance::new("p1"));
        let c = caller("c");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        let tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_string();
        let opts = InvokeOpts {
            traceparent: Some(tp.clone()),
            ..Default::default()
        };
        h.router
            .invoke(&c, handle, "echo", Bytes::new(), Codec::Raw, opts)
            .await
            .unwrap();
        let seen = mock.last_call.lock().unwrap().clone().unwrap();
        assert_eq!(seen.meta.traceparent, Some(tp));
    }

    #[tokio::test]
    async fn plugin_fault_is_reported_but_other_errors_are_not() {
        let mut h = harness();
        publish(
            &h,
            MockInstance::new("p1").with_fail_code(ErrorCode::InvalidArgument),
        );
        let c = caller("c");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        let err = call(&h, &c, handle, "fail", "").await.unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert!(h.faults.try_recv().is_err(), "普通错误不触发故障上报");

        let (_m, bad) = publish(
            &h,
            MockInstance::new("p0").with_fail_code(ErrorCode::PluginFault),
        );
        // 用 sticky 句柄直接指向 p0
        let members = h.registry.lookup_all(&query());
        let p0 = members.iter().find(|e| e.plugin.name == "p0").unwrap();
        let handle = h.router.bind_entry(&c, p0).unwrap();
        let err = call(&h, &c, handle, "fail", "").await.unwrap_err();
        assert_eq!(err.code, ErrorCode::PluginFault);
        assert_eq!(h.faults.try_recv().unwrap(), bad.id());
        assert!(h.faults.try_recv().is_err());
    }

    async fn open(
        h: &Harness,
        c: &Caller,
        handle: u64,
        method: &str,
        payload: &str,
        opts: InvokeOpts,
    ) -> Result<StreamEnd> {
        h.router
            .open_stream(
                c,
                handle,
                method,
                Bytes::copy_from_slice(payload.as_bytes()),
                Codec::Raw,
                opts,
            )
            .await
    }

    fn data_text(frame: Option<Frame>) -> String {
        match frame {
            Some(Frame::Data(b)) => String::from_utf8(b.to_vec()).unwrap(),
            other => panic!("期望数据帧，实际是 {other:?}"),
        }
    }

    #[tokio::test]
    async fn stream_delivers_all_frames_then_end() {
        let h = harness();
        let (_m, slot) = publish(&h, MockInstance::new("p1"));
        let c = caller("c");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        let mut end = open(&h, &c, handle, "count", "3", InvokeOpts::default())
            .await
            .unwrap();
        assert_eq!(slot.inflight(), 1, "流打开期间计入在途数");
        for expected in ["0", "1", "2"] {
            assert_eq!(data_text(end.rx.recv().await), expected);
        }
        assert_eq!(end.rx.recv().await, Some(Frame::End));
        drop(end);
        tokio::task::yield_now().await;
        assert_eq!(slot.inflight(), 0, "流关闭后在途数归零");
    }

    #[tokio::test]
    async fn stream_is_bidirectional() {
        let h = harness();
        publish(&h, MockInstance::new("p1"));
        let c = caller("c");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        let mut end = open(&h, &c, handle, "echo", "", InvokeOpts::default())
            .await
            .unwrap();
        end.tx
            .send(Frame::Data(Bytes::from_static(b"ping")))
            .await
            .unwrap();
        assert_eq!(data_text(end.rx.recv().await), "ping");
        end.tx.send(Frame::End).await.unwrap();
        assert_eq!(end.rx.recv().await, Some(Frame::End));
    }

    #[tokio::test(start_paused = true)]
    async fn stream_backpressure_follows_credit() {
        let h = harness_with(StreamLimits {
            initial_credit: 2,
            max_frame_size: 1024,
        });
        publish(&h, MockInstance::new("p1"));
        let c = caller("c");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        let mut end = open(&h, &c, handle, "count", "5", InvokeOpts::default())
            .await
            .unwrap();
        assert_eq!(data_text(end.rx.recv().await), "0");
        assert_eq!(data_text(end.rx.recv().await), "1");
        let stalled = tokio::time::timeout(Duration::from_millis(100), end.rx.recv()).await;
        assert!(stalled.is_err(), "额度用完，提供者的第三帧被挂起");

        end.rx.grant(10);
        for expected in ["2", "3", "4"] {
            assert_eq!(data_text(end.rx.recv().await), expected);
        }
        assert_eq!(end.rx.recv().await, Some(Frame::End));
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_the_consumer_end_cancels_the_provider_and_releases_inflight() {
        let h = harness_with(StreamLimits {
            initial_credit: 1,
            max_frame_size: 1024,
        });
        let (_m, slot) = publish(&h, MockInstance::new("p1"));
        let c = caller("c");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        let mut end = open(&h, &c, handle, "count", "1000", InvokeOpts::default())
            .await
            .unwrap();
        assert_eq!(data_text(end.rx.recv().await), "0");
        drop(end);
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(slot.inflight(), 0, "提供者的后台任务发现取消后退出");
    }

    #[tokio::test(start_paused = true)]
    async fn stream_deadline_ends_the_stream_with_deadline_exceeded() {
        let h = harness_with(StreamLimits {
            initial_credit: 1,
            max_frame_size: 1024,
        });
        publish(&h, MockInstance::new("p1"));
        let c = caller("c");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        let opts = InvokeOpts {
            deadline: Some(Instant::now() + Duration::from_secs(5)),
            ..Default::default()
        };
        let mut end = open(&h, &c, handle, "count", "1000", opts).await.unwrap();
        assert_eq!(data_text(end.rx.recv().await), "0");
        match end.rx.recv().await {
            Some(Frame::Error(e)) => assert_eq!(e.code, ErrorCode::DeadlineExceeded),
            other => panic!("期望 DeadlineExceeded，实际是 {other:?}"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn forced_drain_cancels_open_streams() {
        let h = harness_with(StreamLimits {
            initial_credit: 1,
            max_frame_size: 1024,
        });
        let (_m, slot) = publish(&h, MockInstance::new("p1"));
        let c = caller("c");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        let mut end = open(&h, &c, handle, "count", "1000", InvokeOpts::default())
            .await
            .unwrap();
        assert_eq!(data_text(end.rx.recv().await), "0");
        h.registry.withdraw(slot.id());
        // 消费者没有读完也没有释放端点，排空超时后被强制取消
        let drain = tokio::spawn({
            let slot = slot.clone();
            async move {
                slot.drain(Duration::from_secs(1), Duration::from_secs(1))
                    .await
            }
        });
        match end.rx.recv().await {
            Some(Frame::Error(e)) => assert_eq!(e.code, ErrorCode::Cancelled),
            other => panic!("期望 Cancelled，实际是 {other:?}"),
        }
        drop(end);
        let outcome = drain.await.unwrap();
        assert!(
            matches!(outcome, DrainOutcome::Forced { .. }),
            "{outcome:?}"
        );
    }

    #[tokio::test]
    async fn opening_an_unknown_stream_method_fails_and_releases_inflight() {
        let h = harness();
        let (_m, slot) = publish(&h, MockInstance::new("p1"));
        let c = caller("c");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        let err = open(&h, &c, handle, "nope", "", InvokeOpts::default())
            .await
            .err()
            .expect("应当失败");
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert_eq!(slot.inflight(), 0);
    }

    #[tokio::test]
    async fn own_argument_moves_the_handle_to_the_callee() {
        let h = harness();
        let (m1, s1) = publish(&h, MockInstance::new("p1"));
        let (_m2, s2) = publish(&h, MockInstance::new("p2"));
        let c = caller("c");
        let target = h.router.bind_entry(&c, &member(&h, &s1)).unwrap();
        let x = h.router.bind_entry(&c, &member(&h, &s2)).unwrap();

        let reply = call_with(&h, &c, target, "echo", vec![HandleArg::Own(x)])
            .await
            .unwrap();
        assert!(reply.handles.is_empty());
        assert_eq!(m1.last_handles(), vec![x], "own 传递的是原编号");
        assert_eq!(last_object_id(&m1), 0, "普通目标的 object_id 是 0");
        assert_eq!(h.router.handle_count(), 2, "转移不增减条目");

        // 调用方的编号随即不可用
        assert_eq!(
            call(&h, &c, x, "echo", "").await.unwrap_err().code,
            ErrorCode::NotFound
        );
        assert_eq!(
            call_with(&h, &c, target, "echo", vec![HandleArg::Own(x)])
                .await
                .unwrap_err()
                .code,
            ErrorCode::InvalidArgument
        );
        assert_eq!(
            h.router.release(c.instance, x).unwrap_err().code,
            ErrorCode::NotFound
        );
        // 被调用方可以使用、也可以释放
        let p1 = as_caller(&s1);
        assert_eq!(text(&call(&h, &p1, x, "echo", "y").await.unwrap()), "p2:y");
        h.router.release(p1.instance, x).unwrap();
        assert_eq!(h.router.handle_count(), 1);
    }

    #[tokio::test]
    async fn invalid_handle_arguments_reject_the_call_without_transferring_anything() {
        let h = harness();
        let (m1, s1) = publish(&h, MockInstance::new("p1"));
        let (c, other) = (caller("c"), caller("other"));
        let target = h.router.bind_entry(&c, &member(&h, &s1)).unwrap();
        let x = h.router.bind_entry(&c, &member(&h, &s1)).unwrap();
        let foreign = h.router.bind_entry(&other, &member(&h, &s1)).unwrap();
        use HandleArg::{Borrow, Own};
        for args in [
            vec![Own(x), Own(foreign)],
            vec![Own(x), Borrow(foreign)],
            vec![Own(x), Own(9_999_999)],
            vec![Own(x), Own(x)],
            vec![Borrow(x), Own(x)],
            vec![Own(x), Borrow(x)],
            vec![Borrow(x), Borrow(x)],
        ] {
            let err = call_with(&h, &c, target, "echo", args.clone())
                .await
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidArgument, "{args:?}");
        }
        assert_eq!(m1.invoked.load(SeqCst), 0, "请求不会抵达提供者");
        assert_eq!(s1.inflight(), 0);
        assert_eq!(h.router.handle_count(), 3, "没有转移，也没有临时条目");
        assert_eq!(text(&call(&h, &c, x, "echo", "").await.unwrap()), "p1:");
        assert_eq!(
            text(&call(&h, &other, foreign, "echo", "").await.unwrap()),
            "p1:"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn borrow_gives_the_callee_a_temporary_handle_for_the_duration_of_the_call() {
        let h = harness();
        let (m1, s1) = publish(
            &h,
            MockInstance::new("p1").with_delay(Duration::from_secs(5)),
        );
        let (_m2, s2) = publish(&h, MockInstance::new("p2"));
        let c = caller("c");
        let p1 = as_caller(&s1);
        let target = h.router.bind_entry(&c, &member(&h, &s1)).unwrap();
        let x = h.router.bind_entry(&c, &member(&h, &s2)).unwrap();

        let (result, temp) = tokio::join!(
            call_with(&h, &c, target, "sleep", vec![HandleArg::Borrow(x)]),
            async {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let got = m1.last_handles();
                assert_eq!(got.len(), 1);
                let temp = got[0];
                assert_ne!(temp, x, "borrow 得到新的临时编号");
                assert_eq!(h.router.handle_count(), 3);
                assert_eq!(
                    text(&call(&h, &p1, temp, "echo", "b").await.unwrap()),
                    "p2:b",
                    "调用期间被调用方可以使用借来的句柄"
                );
                assert_eq!(
                    text(&call(&h, &c, x, "echo", "a").await.unwrap()),
                    "p2:a",
                    "借出方的句柄不受影响"
                );
                temp
            }
        );
        result.unwrap();
        assert_eq!(h.router.handle_count(), 2, "调用结束后临时条目被删除");
        assert_eq!(
            call(&h, &p1, temp, "echo", "").await.unwrap_err().code,
            ErrorCode::NotFound
        );
        assert_eq!(text(&call(&h, &c, x, "echo", "").await.unwrap()), "p2:");
    }

    /// 最近一次调用借到的临时句柄已经被内核删除，条目数回到 `base`。
    async fn assert_borrow_reclaimed(
        h: &Harness,
        mock: &MockInstance,
        callee: &Caller,
        base: usize,
    ) {
        assert_eq!(h.router.handle_count(), base);
        let temp = mock.last_handles()[0];
        assert_eq!(
            call(h, callee, temp, "echo", "").await.unwrap_err().code,
            ErrorCode::NotFound
        );
    }

    #[tokio::test(start_paused = true)]
    async fn borrow_is_reclaimed_when_the_call_fails_times_out_or_is_cancelled() {
        let h = Arc::new(harness());
        let (m1, s1) = publish(
            &h,
            MockInstance::new("p1").with_delay(Duration::from_secs(60)),
        );
        let (_m2, s2) = publish(&h, MockInstance::new("p2"));
        let c = caller("c");
        let p1 = as_caller(&s1);
        let target = h.router.bind_entry(&c, &member(&h, &s1)).unwrap();
        let x = h.router.bind_entry(&c, &member(&h, &s2)).unwrap();
        let base = h.router.handle_count();
        let borrow = || vec![HandleArg::Borrow(x)];

        let err = call_with(&h, &c, target, "fail", borrow())
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Internal);
        assert_borrow_reclaimed(&h, &m1, &p1, base).await;

        let opts = InvokeOpts {
            deadline: Some(Instant::now() + Duration::from_secs(2)),
            handles: borrow(),
            ..Default::default()
        };
        let err = h
            .router
            .invoke(&c, target, "sleep", Bytes::new(), Codec::Raw, opts)
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::DeadlineExceeded);
        assert_borrow_reclaimed(&h, &m1, &p1, base).await;

        let task = {
            let (h, c) = (h.clone(), c.clone());
            let args = borrow();
            tokio::spawn(async move { call_with(&h, &c, target, "sleep", args).await })
        };
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(h.router.handle_count(), base + 1);
        task.abort();
        let _ = task.await;
        assert_borrow_reclaimed(&h, &m1, &p1, base).await;

        // 不经过任务，直接丢弃调用的 Future
        let dropped = tokio::time::timeout(
            Duration::from_secs(1),
            call_with(&h, &c, target, "sleep", borrow()),
        )
        .await;
        assert!(dropped.is_err());
        assert_borrow_reclaimed(&h, &m1, &p1, base).await;

        assert_eq!(m1.cancelled.load(SeqCst), 3);
        assert_eq!(s1.inflight(), 0);
        assert_eq!(text(&call(&h, &c, x, "echo", "").await.unwrap()), "p2:");
    }

    #[tokio::test(start_paused = true)]
    async fn the_callee_cannot_transfer_or_return_a_borrowed_handle() {
        let mut h = harness();
        let (m1, s1) = publish(
            &h,
            MockInstance::new("p1").with_delay(Duration::from_secs(5)),
        );
        let (_m2, s2) = publish(&h, MockInstance::new("p2"));
        let c = caller("c");
        let p1 = as_caller(&s1);
        let target = h.router.bind_entry(&c, &member(&h, &s1)).unwrap();
        let x = h.router.bind_entry(&c, &member(&h, &s2)).unwrap();
        let onward = h.router.bind_entry(&p1, &member(&h, &s2)).unwrap();

        let (result, ()) = tokio::join!(
            call_with(&h, &c, target, "sleep", vec![HandleArg::Borrow(x)]),
            async {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let temp = m1.last_handles()[0];
                let err = call_with(&h, &p1, onward, "echo", vec![HandleArg::Own(temp)])
                    .await
                    .unwrap_err();
                assert_eq!(err.code, ErrorCode::InvalidArgument, "借来的句柄不能转移");
                call_with(&h, &p1, onward, "echo", vec![HandleArg::Borrow(temp)])
                    .await
                    .expect("借来的句柄可以再借出");
                // 提供者试图把借来的句柄放进应答
                m1.reply_handles.lock().unwrap().push(temp);
            }
        );
        let err = result.unwrap_err();
        assert_eq!(err.code, ErrorCode::PluginFault, "{}", err.message);
        assert_eq!(h.faults.try_recv().unwrap(), s1.id());
        assert_eq!(h.router.handle_count(), 3, "临时条目照常删除");
        assert_eq!(text(&call(&h, &c, x, "echo", "").await.unwrap()), "p2:");
    }

    #[tokio::test]
    async fn open_stream_passes_request_handles() {
        let h = harness();
        let (keep, done) = oneshot::channel::<()>();
        let (m1, s1) = publish(&h, MockInstance::new("p1").with_stream_hold(done));
        let c = caller("c");
        let target = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        let owned = h.router.bind(&c, query(), BindMode::Sticky).unwrap();
        let borrowed = h.router.bind(&c, query(), BindMode::Sticky).unwrap();

        let opts = InvokeOpts {
            handles: vec![HandleArg::Own(owned)],
            ..Default::default()
        };
        open(&h, &c, target, "count", "1", opts).await.unwrap();
        assert_eq!(m1.last_handles(), vec![owned], "own 传递的是原编号");
        assert_eq!(
            call(&h, &c, owned, "echo", "").await.unwrap_err().code,
            ErrorCode::NotFound,
            "own 转移后调用方不能再用"
        );

        let opts = InvokeOpts {
            handles: vec![HandleArg::Borrow(borrowed)],
            ..Default::default()
        };
        // 消费者端点在语句结束时丢掉；hold 的处理函数仍持有提供者端点
        open(&h, &c, target, "hold", "", opts).await.unwrap();
        let temps = m1.last_handles();
        assert_eq!(temps.len(), 1);
        assert_ne!(temps[0], borrowed, "borrow 交给提供者的是临时编号");
        assert_eq!(
            text(&call(&h, &c, borrowed, "echo", "").await.unwrap()),
            "p1:",
            "borrow 不转移调用方的句柄"
        );
        assert_eq!(h.router.handle_count(), 4, "处理函数还在运行，临时条目仍在");
        drop(keep);
        settle().await;
        assert_eq!(h.router.handle_count(), 3, "处理函数结束后临时条目已删除");
        assert_eq!(s1.inflight(), 0);
    }

    #[tokio::test]
    async fn borrowed_proxy_stays_usable_until_stream_handler_returns() {
        let h = harness();
        let (keep, done) = oneshot::channel::<()>();
        let (m1, s1) = publish(&h, MockInstance::new("p1").with_stream_hold(done));
        let (_m2, s2) = publish(&h, MockInstance::new("p2"));
        let c = caller("c");
        let p1 = as_caller(&s1);
        let target = h.router.bind_entry(&c, &member(&h, &s1)).unwrap();
        let borrowed = h.router.bind_entry(&c, &member(&h, &s2)).unwrap();
        let base = h.router.handle_count();

        let opts = InvokeOpts {
            handles: vec![HandleArg::Borrow(borrowed)],
            ..Default::default()
        };
        // 返回值是消费者端点：丢掉它只表示调用方不再读流，处理函数仍持有另一端
        let end = open(&h, &c, target, "hold", "", opts).await.unwrap();
        drop(end);
        let temp = m1.last_handles()[0];
        assert_ne!(temp, borrowed, "borrow 交给提供者的是临时编号");
        assert_eq!(
            h.router.handle_count(),
            base + 1,
            "流已接受且处理函数还在运行，临时条目仍在"
        );
        assert_eq!(
            text(&call(&h, &p1, temp, "echo", "via").await.unwrap()),
            "p2:via",
            "接受之后、处理函数返回之前，借来的代理仍然可用"
        );
        assert_eq!(
            text(&call(&h, &c, borrowed, "echo", "own").await.unwrap()),
            "p2:own",
            "借出方的句柄不受影响"
        );

        drop(keep);
        settle().await;
        assert_eq!(
            h.router.handle_count(),
            base,
            "处理函数返回后临时条目已删除"
        );
        assert_eq!(
            call(&h, &p1, temp, "echo", "").await.unwrap_err().code,
            ErrorCode::NotFound
        );
        assert_eq!(s1.inflight(), 0);
        assert_eq!(
            text(&call(&h, &c, borrowed, "echo", "").await.unwrap()),
            "p2:"
        );
    }

    #[tokio::test]
    async fn anonymous_service_is_handed_out_in_a_reply_and_routed_with_its_token() {
        let h = harness();
        let (m1, s1) = publish(&h, MockInstance::new("p1"));
        let c = caller("c");
        let p1 = as_caller(&s1);
        let object = h.router.register_anonymous(&p1, 7).unwrap();
        assert_eq!(
            text(&call(&h, &p1, object, "echo", "self").await.unwrap()),
            "p1:self",
            "提供者自己也可以调用"
        );
        assert_eq!(last_object_id(&m1), 7);

        m1.reply_handles.lock().unwrap().push(object);
        let target = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        let reply = call(&h, &c, target, "echo", "").await.unwrap();
        assert_eq!(reply.handles, vec![object]);
        assert_eq!(last_object_id(&m1), 0);
        assert_eq!(
            call(&h, &p1, object, "echo", "").await.unwrap_err().code,
            ErrorCode::NotFound,
            "提供者交出之后不再持有"
        );

        assert_eq!(
            text(&call(&h, &c, object, "echo", "obj").await.unwrap()),
            "p1:obj"
        );
        assert_eq!(last_object_id(&m1), 7);
        // 流方法也可以打在匿名服务上
        let mut end = open(&h, &c, object, "count", "1", InvokeOpts::default())
            .await
            .unwrap();
        assert_eq!(last_object_id(&m1), 7);
        assert_eq!(data_text(end.rx.recv().await), "0");
        assert_eq!(end.rx.recv().await, Some(Frame::End));
        drop(end);
        settle().await;
        assert!(m1.releases().is_empty());
        assert_eq!(h.router.handle_count(), 2);
    }

    #[tokio::test]
    async fn reply_carrying_a_handle_the_provider_does_not_own_is_a_plugin_fault() {
        let mut h = harness();
        let (m1, s1) = publish(&h, MockInstance::new("p1"));
        let (c, other) = (caller("c"), caller("other"));
        let p1 = as_caller(&s1);
        let object = h.router.register_anonymous(&p1, 7).unwrap();
        let mine = h.router.bind_entry(&p1, &member(&h, &s1)).unwrap();
        let foreign = h
            .router
            .bind(&other, query(), BindMode::Rebindable)
            .unwrap();
        let target = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();

        m1.reply_handles
            .lock()
            .unwrap()
            .extend([object, mine, foreign]);
        let err = call(&h, &c, target, "echo", "").await.unwrap_err();
        assert_eq!(err.code, ErrorCode::PluginFault, "{}", err.message);
        assert_eq!(h.faults.try_recv().unwrap(), s1.id());
        assert_eq!(h.router.handle_count(), 2, "应答里提供者名下的句柄全部丢弃");
        for (who, handle) in [(&p1, object), (&p1, mine), (&c, object)] {
            assert_eq!(
                call(&h, who, handle, "echo", "").await.unwrap_err().code,
                ErrorCode::NotFound
            );
        }
        assert_eq!(
            text(&call(&h, &other, foreign, "echo", "").await.unwrap()),
            "p1:",
            "别人的句柄不受影响"
        );
        assert_eq!(
            wait_releases(&m1, 1).await,
            vec![7],
            "被丢弃的对象照常收到 $release"
        );

        // 应答里重复的编号同样是 PluginFault
        let twice = h.router.register_anonymous(&p1, 8).unwrap();
        m1.reply_handles.lock().unwrap().extend([twice, twice]);
        let err = call(&h, &c, target, "echo", "").await.unwrap_err();
        assert_eq!(err.code, ErrorCode::PluginFault);
        assert_eq!(h.faults.try_recv().unwrap(), s1.id());
        assert_eq!(h.router.handle_count(), 2);
        assert_eq!(wait_releases(&m1, 2).await, vec![7, 8]);
    }

    #[tokio::test(start_paused = true)]
    async fn release_is_sent_once_after_the_last_reference_including_borrows_is_gone() {
        let h = harness();
        let (m1, s1) = publish(&h, MockInstance::new("p1"));
        let (m2, s2) = publish(
            &h,
            MockInstance::new("p2").with_delay(Duration::from_secs(5)),
        );
        let c = caller("c");
        let object = hand_out(&h, &m1, &s1, &c, 7).await;
        let target = h.router.bind_entry(&c, &member(&h, &s2)).unwrap();

        let (result, ()) = tokio::join!(
            call_with(&h, &c, target, "sleep", vec![HandleArg::Borrow(object)]),
            async {
                tokio::time::sleep(Duration::from_secs(1)).await;
                h.router.release(c.instance, object).unwrap();
                settle().await;
                assert!(m1.releases().is_empty(), "borrow 临时条目还在，不发送");
                let temp = m2.last_handles()[0];
                call(&h, &as_caller(&s2), temp, "echo", "")
                    .await
                    .expect("借来的句柄在调用期间仍然有效");
                assert_eq!(last_object_id(&m1), 7);
            }
        );
        result.unwrap();
        assert_eq!(wait_releases(&m1, 1).await, vec![7]);
        assert_eq!(h.router.handle_count(), 1);
    }

    #[tokio::test]
    async fn release_owner_of_the_holder_sends_release_for_each_object() {
        let h = harness();
        let (m1, s1) = publish(&h, MockInstance::new("p1"));
        let c = caller("c");
        hand_out(&h, &m1, &s1, &c, 7).await;
        hand_out(&h, &m1, &s1, &c, 8).await;
        assert_eq!(h.router.release_owner(c.instance), 2);
        assert_eq!(wait_releases(&m1, 2).await, vec![7, 8]);
        assert_eq!(h.router.handle_count(), 0);
    }

    #[tokio::test]
    async fn ownership_follows_own_transfers_and_the_final_holder_triggers_release() {
        let h = harness();
        let (m1, s1) = publish(&h, MockInstance::new("p1"));
        let (m2, s2) = publish(&h, MockInstance::new("p2"));
        let c = caller("c");
        let p2 = as_caller(&s2);
        let object = hand_out(&h, &m1, &s1, &c, 7).await;
        let target = h.router.bind_entry(&c, &member(&h, &s2)).unwrap();

        call_with(&h, &c, target, "echo", vec![HandleArg::Own(object)])
            .await
            .unwrap();
        assert_eq!(m2.last_handles(), vec![object]);
        settle().await;
        assert!(m1.releases().is_empty(), "转移不是释放");
        assert_eq!(
            h.router.release(c.instance, object).unwrap_err().code,
            ErrorCode::NotFound
        );

        assert_eq!(
            text(&call(&h, &p2, object, "echo", "z").await.unwrap()),
            "p1:z"
        );
        assert_eq!(last_object_id(&m1), 7);
        h.router.release(p2.instance, object).unwrap();
        assert_eq!(wait_releases(&m1, 1).await, vec![7]);
    }

    #[tokio::test]
    async fn unloaded_provider_makes_its_objects_unavailable_and_gets_no_release() {
        let h = harness();
        let (m1, s1) = publish(&h, MockInstance::new("p1"));
        let c = caller("c");
        let p1 = as_caller(&s1);
        let a = hand_out(&h, &m1, &s1, &c, 7).await;
        let b = hand_out(&h, &m1, &s1, &c, 8).await;
        h.router.register_anonymous(&p1, 9).unwrap();

        // 停止接受调用（排空开始）之后释放：不发送
        leave(&h, &s1);
        h.router.release(c.instance, b).unwrap();
        // 卸载：回收提供者名下的条目，同样不发送
        assert_eq!(h.router.release_owner(s1.id()), 1);
        s1.release_instance();

        assert_eq!(
            call(&h, &c, a, "echo", "").await.unwrap_err().code,
            ErrorCode::Unavailable
        );
        let err = open(&h, &c, a, "count", "1", InvokeOpts::default())
            .await
            .err()
            .unwrap();
        assert_eq!(err.code, ErrorCode::Unavailable);
        h.router
            .release(c.instance, a)
            .expect("持有者释放失效的对象不报错");
        settle().await;
        assert!(m1.releases().is_empty());
        assert_eq!(
            h.router.register_anonymous(&p1, 10).unwrap_err().code,
            ErrorCode::Unavailable,
            "卸载之后不能再登记"
        );
        assert_eq!(h.router.handle_count(), 0);
        assert_eq!(s1.inflight(), 0);
    }

    #[tokio::test]
    async fn register_anonymous_needs_an_attached_instance_and_a_nonzero_token() {
        let h = harness();
        let err = h
            .router
            .register_anonymous(&caller("stranger"), 1)
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Unavailable, "没有槽位的实例不能登记");
        let (_m, s1) = publish(&h, MockInstance::new("p1"));
        let err = h.router.register_anonymous(&as_caller(&s1), 0).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument, "0 表示接口本身");
        assert_eq!(h.router.handle_count(), 0);
    }

    #[tokio::test]
    async fn methods_starting_with_a_dollar_are_reserved_for_the_kernel() {
        let h = harness();
        let (m1, s1) = publish(&h, MockInstance::new("p1"));
        let c = caller("c");
        let object = hand_out(&h, &m1, &s1, &c, 7).await;
        for method in [RELEASE_METHOD, "$other"] {
            let err = call(&h, &c, object, method, "").await.unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidArgument, "{method}");
            let err = open(&h, &c, object, method, "", InvokeOpts::default())
                .await
                .err()
                .unwrap();
            assert_eq!(err.code, ErrorCode::InvalidArgument, "{method}");
        }
        settle().await;
        assert!(m1.releases().is_empty());
        assert_eq!(s1.inflight(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn handle_count_returns_to_baseline_after_a_mix_of_calls() {
        let h = harness();
        let (m1, s1) = publish(
            &h,
            MockInstance::new("p1").with_delay(Duration::from_secs(60)),
        );
        let c = caller("c");
        let p1 = as_caller(&s1);
        let target = h.router.bind_entry(&c, &member(&h, &s1)).unwrap();
        let base = h.router.handle_count();
        for round in 0..4u64 {
            let object = hand_out(&h, &m1, &s1, &c, 100 + round).await;
            let x = h.router.bind_entry(&c, &member(&h, &s1)).unwrap();
            let args = vec![HandleArg::Borrow(object), HandleArg::Own(x)];
            match round {
                0 => {
                    call_with(&h, &c, target, "echo", args).await.unwrap();
                }
                1 => {
                    let err = call_with(&h, &c, target, "fail", args).await.unwrap_err();
                    assert_eq!(err.code, ErrorCode::Internal);
                }
                2 => {
                    let opts = InvokeOpts {
                        deadline: Some(Instant::now() + Duration::from_secs(1)),
                        handles: args,
                        ..Default::default()
                    };
                    let err = h
                        .router
                        .invoke(&c, target, "sleep", Bytes::new(), Codec::Raw, opts)
                        .await
                        .unwrap_err();
                    assert_eq!(err.code, ErrorCode::DeadlineExceeded);
                }
                _ => {
                    let dropped = tokio::time::timeout(
                        Duration::from_secs(1),
                        call_with(&h, &c, target, "sleep", args),
                    )
                    .await;
                    assert!(dropped.is_err());
                }
            }
            let got = m1.last_handles();
            assert_eq!(got.len(), 2);
            assert_eq!(got[1], x, "own 已经归提供者，不论调用的结局");
            assert_eq!(
                h.router.release(p1.instance, got[0]).unwrap_err().code,
                ErrorCode::NotFound,
                "borrow 临时条目已被内核删除"
            );
            h.router.release(p1.instance, x).unwrap();
            h.router.release(c.instance, object).unwrap();
            assert_eq!(h.router.handle_count(), base, "第 {round} 轮");
        }
        assert_eq!(wait_releases(&m1, 4).await, vec![100, 101, 102, 103]);
        assert_eq!(s1.inflight(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_calls_transferring_the_same_own_handle_succeed_exactly_once() {
        let h = Arc::new(harness());
        let (m1, s1) = publish(&h, MockInstance::new("p1"));
        let c = caller("c");
        let p1 = as_caller(&s1);
        let target = h.router.bind_entry(&c, &member(&h, &s1)).unwrap();
        const ROUNDS: u64 = 200;
        for round in 0..ROUNDS {
            let object = hand_out(&h, &m1, &s1, &c, round + 1).await;
            let barrier = Arc::new(tokio::sync::Barrier::new(2));
            let tasks: Vec<_> = (0..2)
                .map(|_| {
                    let (h, c, barrier) = (h.clone(), c.clone(), barrier.clone());
                    tokio::spawn(async move {
                        barrier.wait().await;
                        call_with(&h, &c, target, "echo", vec![HandleArg::Own(object)]).await
                    })
                })
                .collect();
            let (mut ok, mut rejected) = (0, 0);
            for task in tasks {
                match task.await.unwrap() {
                    Ok(_) => ok += 1,
                    Err(e) => {
                        assert_eq!(e.code, ErrorCode::InvalidArgument, "{}", e.message);
                        rejected += 1;
                    }
                }
            }
            assert_eq!((ok, rejected), (1, 1), "第 {round} 轮");
            h.router.release(p1.instance, object).unwrap();
            assert_eq!(h.router.handle_count(), 1);
        }
        let seen = wait_releases(&m1, ROUNDS as usize).await;
        assert_eq!(seen, (1..=ROUNDS).collect::<Vec<_>>());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn racing_release_and_transfer_release_the_object_exactly_once() {
        let h = Arc::new(harness());
        let (m1, s1) = publish(&h, MockInstance::new("p1"));
        let c = caller("c");
        let p1 = as_caller(&s1);
        let target = h.router.bind_entry(&c, &member(&h, &s1)).unwrap();
        const ROUNDS: u64 = 200;
        for round in 0..ROUNDS {
            let object = hand_out(&h, &m1, &s1, &c, round + 1).await;
            let barrier = Arc::new(std::sync::Barrier::new(2));
            let releaser = {
                let (h, c, barrier) = (h.clone(), c.clone(), barrier.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    h.router.release(c.instance, object).is_ok()
                })
            };
            barrier.wait();
            let transferred = call_with(&h, &c, target, "echo", vec![HandleArg::Own(object)])
                .await
                .is_ok();
            let released = releaser.join().unwrap();
            assert!(transferred ^ released, "第 {round} 轮：两者恰好一个成功");
            if transferred {
                h.router.release(p1.instance, object).unwrap();
            }
            assert_eq!(h.router.handle_count(), 1);
        }
        let seen = wait_releases(&m1, ROUNDS as usize).await;
        assert_eq!(seen, (1..=ROUNDS).collect::<Vec<_>>());
    }

    #[tokio::test(start_paused = true)]
    async fn holder_unloaded_during_a_call_on_its_object_releases_after_the_call() {
        let h = harness();
        let (m1, s1) = publish(
            &h,
            MockInstance::new("p1").with_delay(Duration::from_secs(5)),
        );
        let c = caller("c");
        let object = hand_out(&h, &m1, &s1, &c, 7).await;
        let (result, ()) = tokio::join!(call(&h, &c, object, "sleep", ""), async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert_eq!(h.router.release_owner(c.instance), 1);
            settle().await;
            assert!(m1.releases().is_empty(), "对象上还有进行中的调用");
        });
        result.expect("持有者卸载不打断已经开始的调用");
        assert_eq!(wait_releases(&m1, 1).await, vec![7]);
        assert_eq!(h.router.handle_count(), 0);
        assert_eq!(s1.inflight(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn reply_handles_for_a_caller_unloaded_during_the_call_are_dropped() {
        let h = harness();
        let (m1, s1) = publish(
            &h,
            MockInstance::new("p1").with_delay(Duration::from_secs(5)),
        );
        let c = caller("c");
        let target = h.router.bind_entry(&c, &member(&h, &s1)).unwrap();
        let object = h.router.register_anonymous(&as_caller(&s1), 7).unwrap();
        m1.reply_handles.lock().unwrap().push(object);
        let (result, ()) = tokio::join!(call(&h, &c, target, "sleep", ""), async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert_eq!(h.router.release_owner(c.instance), 1);
        });
        assert_eq!(result.unwrap_err().code, ErrorCode::Unavailable);
        assert_eq!(wait_releases(&m1, 1).await, vec![7]);
        assert_eq!(h.router.handle_count(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn release_counts_as_inflight_so_draining_waits_for_it() {
        let h = harness();
        let (m1, s1) = publish(&h, MockInstance::new("p1"));
        let c = caller("c");
        let object = hand_out(&h, &m1, &s1, &c, 7).await;
        h.router.release(c.instance, object).unwrap();
        // `$release` 已经登记在途数，排空必须等它送达
        let outcome = s1
            .drain(Duration::from_secs(10), Duration::from_secs(1))
            .await;
        assert_eq!(outcome, DrainOutcome::Clean);
        assert_eq!(m1.releases(), vec![7]);
    }

    #[test]
    fn without_a_runtime_release_is_skipped_quietly() {
        let h = harness();
        let (m1, s1) = publish(&h, MockInstance::new("p1"));
        let object = h.router.register_anonymous(&as_caller(&s1), 7).unwrap();
        h.router.release(s1.id(), object).unwrap();
        assert!(m1.releases().is_empty());
        assert_eq!(s1.inflight(), 0, "没有发送，也不残留在途数");
    }

    #[tokio::test]
    async fn traceparents_are_unique_and_well_formed() {
        let a = new_traceparent();
        let b = new_traceparent();
        assert_ne!(a, b);
        for tp in [&a, &b] {
            let parts: Vec<&str> = tp.split('-').collect();
            assert_eq!(parts.len(), 4);
            assert_eq!(
                (parts[0], parts[1].len(), parts[2].len(), parts[3]),
                ("00", 32, 16, "01")
            );
            assert!(tp.chars().all(|c| c.is_ascii_hexdigit() || c == '-'));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn default_deadline_applies_unless_no_deadline_is_set() {
        let h = harness();
        let mock = Arc::new(MockInstance::new("demo.slow").with_delay(Duration::from_secs(10)));
        let slot = InstanceSlot::with_limits(
            InstanceId::next(),
            plugin_id("demo.slow"),
            mock.clone() as Arc<dyn Instance>,
            PluginLimits {
                default_deadline: Some(Duration::from_secs(3)),
                ..PluginLimits::default()
            },
        );
        h.registry
            .register(
                slot.id(),
                crate::ids::InterfaceId::parse("test.echo/echo@1.0.0").unwrap(),
                Default::default(),
            )
            .unwrap();
        h.registry.publish(&slot);
        h.router.attach_slot(&slot);

        let c = caller("demo.caller");
        let target = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();

        // 未指定 deadline 时自动套用槽位 3s 默认超时
        let err = h
            .router
            .invoke(
                &c,
                target,
                "sleep",
                Bytes::new(),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await
            .expect_err("应触发默认 deadline");
        assert_eq!(err.code, ErrorCode::DeadlineExceeded);

        // `no_deadline = true`（对应 @timeout(none)）豁免默认超时，10s 后正常返回
        let ok = h
            .router
            .invoke(
                &c,
                target,
                "sleep",
                Bytes::from_static(b"approved"),
                Codec::Raw,
                InvokeOpts {
                    no_deadline: true,
                    ..InvokeOpts::default()
                },
            )
            .await
            .expect("no_deadline 应豁免默认超时");
        assert_eq!(ok.payload, Bytes::from_static(b"demo.slow:approved"));
    }

    #[tokio::test]
    async fn max_payload_size_rejects_oversized_request_and_reply_without_leaking_handles() {
        let h = harness();
        let mock = Arc::new(MockInstance::new("demo.tiny"));
        let slot = InstanceSlot::with_limits(
            InstanceId::next(),
            plugin_id("demo.tiny"),
            mock.clone() as Arc<dyn Instance>,
            PluginLimits {
                max_payload_size: 16,
                default_deadline: None,
                ..PluginLimits::default()
            },
        );
        h.registry
            .register(
                slot.id(),
                crate::ids::InterfaceId::parse("test.echo/echo@1.0.0").unwrap(),
                Default::default(),
            )
            .unwrap();
        h.registry.publish(&slot);
        h.router.attach_slot(&slot);

        let c = caller("demo.caller");
        let target = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();

        // 1. 请求载荷超过 16 字节：在进入实例之前拒绝
        let req_err = h
            .router
            .invoke(
                &c,
                target,
                "echo",
                Bytes::from(vec![b'x'; 17]),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await
            .expect_err("超大请求载荷应返回 ResourceExhausted");
        assert_eq!(req_err.code, ErrorCode::ResourceExhausted);
        assert!(mock.last_call.lock().unwrap().is_none());

        // 2. 请求载荷合法（12 字节），但应答拼上 `"demo.tiny:"` 后为 22 字节超过 16 字节，
        //    且提供者在应答里附带了匿名能力句柄：拒绝应答的同时必须把该句柄释放干净（触发 $release）
        let anon = h.router.register_anonymous(&as_caller(&slot), 42).unwrap();
        mock.reply_handles.lock().unwrap().push(anon);
        let reply_err = h
            .router
            .invoke(
                &c,
                target,
                "echo",
                Bytes::from_static(b"twelve-bytes"),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await
            .expect_err("超大应答载荷应返回 ResourceExhausted");
        assert_eq!(reply_err.code, ErrorCode::ResourceExhausted);
        assert_eq!(wait_releases(&mock, 1).await, vec![42]);
        assert_eq!(h.router.handle_count(), 1, "只剩 target 自身一个绑定");
    }

    #[tokio::test]
    async fn cancelling_upstream_call_cascades_to_downstream_invoke_and_stream() {
        struct RelayInstance {
            router: Arc<Router>,
            self_id: Mutex<Option<Caller>>,
            leaf_handle: u64,
            downstream_entered: tokio::sync::Notify,
            downstream_invoke_result: Mutex<Option<ErrorCode>>,
            downstream_stream_error: Mutex<Option<ErrorCode>>,
        }

        #[async_trait::async_trait]
        impl crate::instance::Instance for RelayInstance {
            async fn init(&self, _: Bytes) -> Result<()> {
                Ok(())
            }
            async fn start(&self) -> Result<()> {
                Ok(())
            }
            async fn stop(&self) -> Result<()> {
                Ok(())
            }
            async fn invoke(&self, call: Call) -> Result<Reply> {
                let me = self.self_id.lock().unwrap().clone().unwrap();
                let tp = call.meta.traceparent.clone();
                let origin = call.meta.origin.clone();
                let mut stream = self
                    .router
                    .open_stream(
                        &me,
                        self.leaf_handle,
                        "echo",
                        Bytes::new(),
                        Codec::Raw,
                        InvokeOpts {
                            traceparent: tp.clone(),
                            origin: origin.clone(),
                            ..InvokeOpts::default()
                        },
                    )
                    .await?;
                let router = self.router.clone();
                let leaf = self.leaf_handle;
                let entered = &self.downstream_entered;
                // 在独立任务里持有下游调用与流（模拟尚未在中间层代码里手动转发取消的情形），
                // 验证内核路由层直接沿 traceparent 取消树级联终止下游调用与流！
                let (done_tx, done_rx) = oneshot::channel();
                tokio::spawn(async move {
                    let invoke_fut = router.invoke(
                        &me,
                        leaf,
                        "sleep",
                        Bytes::new(),
                        Codec::Raw,
                        InvokeOpts {
                            traceparent: tp,
                            origin,
                            ..InvokeOpts::default()
                        },
                    );
                    let stream_fut = async {
                        match stream.rx.recv().await {
                            Some(Frame::Error(e)) => e.code,
                            other => panic!("期望流收到级联取消错误帧，实际: {other:?}"),
                        }
                    };
                    let (inv_res, stream_code) = tokio::join!(invoke_fut, stream_fut);
                    let _ = done_tx.send((inv_res.unwrap_err().code, stream_code));
                });
                // 稍等让下游任务进入 router.invoke
                tokio::time::sleep(Duration::from_millis(20)).await;
                entered.notify_one();
                let (inv_code, stream_code) = done_rx.await.unwrap();
                *self.downstream_invoke_result.lock().unwrap() = Some(inv_code);
                *self.downstream_stream_error.lock().unwrap() = Some(stream_code);
                Err(ZpfError::new(inv_code, "downstream cancelled"))
            }
            async fn open_stream(&self, _: Call, _: StreamEnd) -> Result<()> {
                unreachable!()
            }
        }

        let registry = Arc::new(Registry::new());
        let (tx, _faults) = mpsc::unbounded_channel();
        let router = Arc::new(Router::new(registry.clone(), StreamLimits::default(), tx));

        // 下游提供者 demo.c：一元调用挂起 60s，流打开后保持静默挂起
        let leaf_mock = Arc::new(MockInstance::new("demo.c").with_delay(Duration::from_secs(60)));
        let leaf_slot = InstanceSlot::new(
            InstanceId::next(),
            plugin_id("demo.c"),
            leaf_mock.clone() as Arc<dyn Instance>,
        );
        registry
            .register(
                leaf_slot.id(),
                crate::ids::InterfaceId::parse("test.leaf/svc@1.0.0").unwrap(),
                Default::default(),
            )
            .unwrap();
        registry.publish(&leaf_slot);
        router.attach_slot(&leaf_slot);

        let relay_id = InstanceId::next();
        let relay_caller = Caller {
            plugin: plugin_id("demo.b"),
            instance: relay_id,
        };
        let leaf_query = Query {
            publisher: fp(),
            req: InterfaceReq::parse("test.leaf/svc@^1").unwrap(),
            selector: Selector::default(),
        };
        let leaf_handle = router
            .bind(&relay_caller, leaf_query, BindMode::Rebindable)
            .unwrap();

        let relay = Arc::new(RelayInstance {
            router: router.clone(),
            self_id: Mutex::new(Some(relay_caller.clone())),
            leaf_handle,
            downstream_entered: tokio::sync::Notify::new(),
            downstream_invoke_result: Mutex::new(None),
            downstream_stream_error: Mutex::new(None),
        });
        let relay_slot = InstanceSlot::new(
            relay_id,
            relay_caller.plugin.clone(),
            relay.clone() as Arc<dyn Instance>,
        );
        registry
            .register(
                relay_slot.id(),
                crate::ids::InterfaceId::parse("test.mid/svc@1.0.0").unwrap(),
                Default::default(),
            )
            .unwrap();
        registry.publish(&relay_slot);
        router.attach_slot(&relay_slot);

        let entry_caller = caller("demo.a");
        let mid_query = Query {
            publisher: fp(),
            req: InterfaceReq::parse("test.mid/svc@^1").unwrap(),
            selector: Selector::default(),
        };
        let mid_handle = router
            .bind(&entry_caller, mid_query, BindMode::Rebindable)
            .unwrap();

        // demo.a 发起对 demo.b 的调用，待 demo.b 已派生对 demo.c 的调用和流后，直接丢弃上游 Future！
        let router_for_a = router.clone();
        let upstream_task = tokio::spawn(async move {
            router_for_a
                .invoke(
                    &entry_caller,
                    mid_handle,
                    "work",
                    Bytes::new(),
                    Codec::Raw,
                    InvokeOpts::default(),
                )
                .await
        });
        relay.downstream_entered.notified().await;
        assert_eq!(leaf_slot.inflight(), 2, "demo.c 上同时有 1 个调用和 1 条流");
        assert_eq!(leaf_slot.open_streams(), 1);

        // 取消上游 demo.a -> demo.b 的 Future
        upstream_task.abort();
        let _ = upstream_task.await;

        // 验证 demo.b 后台任务里的下游 invoke 与 stream 在百毫秒内收到内核级联 Cancelled！
        for _ in 0..100 {
            if leaf_slot.inflight() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(leaf_slot.inflight(), 0, "下游在途调用与流应已被级联回收");
        assert_eq!(leaf_slot.open_streams(), 0);
        assert_eq!(
            leaf_mock.cancelled.load(SeqCst),
            1,
            "最末端提供者收到取消信号"
        );
    }

    #[tokio::test]
    async fn owner_only_handle_blocks_own_and_non_kernel_borrow_but_allows_kernel_borrow() {
        let h = harness();
        let (_mk, kernel_slot) = publish(&h, MockInstance::new("zpf.kernel"));
        h.router.mark_kernel_builtin(kernel_slot.id());
        let (_ma, slot_a) = publish(&h, MockInstance::new("test.a"));
        let (_mb, slot_b) = publish(&h, MockInstance::new("test.b"));
        let caller_a = as_caller(&slot_a);
        let target_b = h
            .router
            .bind_entry(&caller_a, &member(&h, &slot_b))
            .unwrap();

        // 由内核内置服务创建归属 slot_a 的 owner-only 句柄
        let scope_h = h
            .router
            .register_owner_only_anonymous(&kernel_slot, slot_a.id(), 42)
            .unwrap();

        // 1) 经 Own 传给普通插件 B 必须被拒绝
        let err_own = h
            .router
            .invoke(
                &caller_a,
                target_b,
                "echo",
                Bytes::new(),
                Codec::Raw,
                InvokeOpts {
                    handles: vec![HandleArg::Own(scope_h)],
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err_own.code, ErrorCode::PermissionDenied);

        // 2) 经 Borrow 传给普通插件 B 必须被拒绝
        let err_borrow_b = h
            .router
            .invoke(
                &caller_a,
                target_b,
                "echo",
                Bytes::new(),
                Codec::Raw,
                InvokeOpts {
                    handles: vec![HandleArg::Borrow(scope_h)],
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err_borrow_b.code, ErrorCode::PermissionDenied);

        // 3) 经 Borrow 传给内核内置槽位放行，且内置槽位可还原 token == 42
        let (passed, lease) = h
            .router
            .pass_handles(&caller_a, kernel_slot.id(), &[HandleArg::Borrow(scope_h)])
            .unwrap();
        let token = h
            .router
            .resolve_borrowed_anonymous_token(kernel_slot.id(), passed[0], kernel_slot.id())
            .unwrap();
        assert_eq!(token, 42);

        // 4) 借出的 owner-only 临时句柄也不能再转借给普通插件 B
        let err_reborrow = h
            .router
            .pass_handles(
                &as_caller(&kernel_slot),
                slot_b.id(),
                &[HandleArg::Borrow(passed[0])],
            )
            .err()
            .expect("借出的 owner-only 临时句柄不得再借给普通插件");
        assert_eq!(err_reborrow.code, ErrorCode::PermissionDenied);

        // 5) 非预期签发槽位或非持有方解析必须失败
        assert_eq!(
            h.router
                .resolve_borrowed_anonymous_token(kernel_slot.id(), passed[0], slot_b.id())
                .unwrap_err()
                .code,
            ErrorCode::InvalidArgument
        );
        assert_eq!(
            h.router
                .resolve_borrowed_anonymous_token(slot_b.id(), passed[0], kernel_slot.id())
                .unwrap_err()
                .code,
            ErrorCode::NotFound
        );
        assert_eq!(
            h.router
                .resolve_borrowed_anonymous_token(caller_a.instance, target_b, kernel_slot.id())
                .unwrap_err()
                .code,
            ErrorCode::InvalidArgument
        );
        drop(lease);
    }

    #[tokio::test]
    async fn owner_only_handle_reply_transfer_is_restricted_to_kernel_builtins() {
        let h = harness();
        let (mk, kernel_slot) = publish(&h, MockInstance::new("zpf.kernel"));
        h.router.mark_kernel_builtin(kernel_slot.id());
        let (ma, slot_a) = publish(&h, MockInstance::new("test.a"));
        let (_mb, slot_b) = publish(&h, MockInstance::new("test.b"));
        let caller_a = as_caller(&slot_a);
        let caller_b = as_caller(&slot_b);

        // token == 0 拒绝；已卸载所有者拒绝
        assert_eq!(
            h.router
                .register_owner_only_anonymous(&kernel_slot, slot_a.id(), 0)
                .unwrap_err()
                .code,
            ErrorCode::InvalidArgument
        );
        let closed = caller("closed");
        h.router.release_owner(closed.instance);
        assert_eq!(
            h.router
                .register_owner_only_anonymous(&kernel_slot, closed.instance, 1)
                .unwrap_err()
                .code,
            ErrorCode::Unavailable
        );

        // 内置服务签发 owner-only 句柄并通过应答移交给插件 A，移交后仍保持 owner-only
        let scope_h = h
            .router
            .register_owner_only_anonymous(&kernel_slot, kernel_slot.id(), 99)
            .unwrap();
        mk.reply_handles.lock().unwrap().push(scope_h);
        let to_kernel = h
            .router
            .bind_entry(&caller_a, &member(&h, &kernel_slot))
            .unwrap();
        let reply = call(&h, &caller_a, to_kernel, "echo", "").await.unwrap();
        assert_eq!(reply.handles, vec![scope_h]);

        // 插件 A 仍不能通过 Own 将其转给插件 B
        let to_b = h
            .router
            .bind_entry(&caller_a, &member(&h, &slot_b))
            .unwrap();
        let err_own = call_with(&h, &caller_a, to_b, "echo", vec![HandleArg::Own(scope_h)])
            .await
            .unwrap_err();
        assert_eq!(err_own.code, ErrorCode::PermissionDenied);

        // 普通插件 A 试图通过应答把 owner-only 句柄转出给调用方 B 必须被拒绝
        ma.reply_handles.lock().unwrap().push(scope_h);
        let to_a = h
            .router
            .bind_entry(&caller_b, &member(&h, &slot_a))
            .unwrap();
        let err_reply = call(&h, &caller_b, to_a, "echo", "").await.unwrap_err();
        assert_eq!(err_reply.code, ErrorCode::PermissionDenied);
        assert_eq!(
            call(&h, &caller_b, scope_h, "echo", "")
                .await
                .unwrap_err()
                .code,
            ErrorCode::NotFound,
            "插件 B 不能获得 owner-only 句柄"
        );
        // 出错时被调用方名下的该句柄被丢弃并触发 $release
        assert_eq!(wait_releases(&mk, 1).await, vec![99]);
    }

    #[tokio::test]
    async fn invoke_slot_propagates_origin_depth_and_cancel() {
        let h = harness();
        let (_mk, caller_slot) = publish(&h, MockInstance::new("zpf.kernel"));
        let (target_mock, target_slot) = publish(&h, MockInstance::new("test.sub"));
        let caller_k = as_caller(&caller_slot);

        // 1) 超过 MAX_CALL_DEPTH（32）必须拒绝，复用 acl::check_depth（PermissionDenied）
        let mut deep_origin = Vec::new();
        for i in 0..acl::MAX_CALL_DEPTH {
            deep_origin.push(PluginId {
                name: format!("test.p{i}"),
                version: semver::Version::new(1, 0, 0),
                publisher: String::new(),
            });
        }
        let opts = InvokeOpts {
            origin: deep_origin,
            ..Default::default()
        };
        let err = h
            .router
            .invoke_slot(
                &caller_k,
                &target_slot,
                "zpf-hook-handle",
                Bytes::new(),
                Codec::Cbor,
                opts,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied);
        assert_eq!(target_mock.invoked.load(SeqCst), 0);

        // 2) 正常 invoke_slot 追加 caller 到 origin 链尾并透传 traceparent/headers
        let tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_string();
        let reply = h
            .router
            .invoke_slot(
                &caller_k,
                &target_slot,
                "zpf-hook-handle",
                Bytes::from_static(b"ok"),
                Codec::Cbor,
                InvokeOpts {
                    origin: vec![plugin_id("test.root")],
                    traceparent: Some(tp.clone()),
                    headers: [("x-hook".to_string(), "1".to_string())].into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(text(&reply), "test.sub:ok");
        let seen = target_mock.last_call.lock().unwrap().clone().unwrap();
        let chain: Vec<&str> = seen.meta.origin.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(chain, ["test.root", "zpf.kernel"]);
        assert_eq!(seen.meta.traceparent, Some(tp));
        assert_eq!(seen.meta.headers["x-hook"], "1");
        assert_eq!(seen.codec, Codec::Cbor);

        // 3) 取消与 deadline 传播：deadline、parent_cancel 与槽位取消均终止调用并释放在途数
        let (slow_mock, slow_slot) = publish(
            &h,
            MockInstance::new("test.slow").with_delay(Duration::from_secs(60)),
        );
        let err = h
            .router
            .invoke_slot(
                &caller_k,
                &slow_slot,
                "sleep",
                Bytes::new(),
                Codec::Cbor,
                InvokeOpts {
                    deadline: Some(Instant::now() + Duration::from_millis(30)),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::DeadlineExceeded);
        assert_eq!(slow_mock.cancelled.load(SeqCst), 1);
        assert_eq!(slow_slot.inflight(), 0);

        let parent_tp = "00-11111111111111111111111111111111-2222222222222222-01".to_string();
        let inbound_guard = h
            .router
            .register_inbound_scope(caller_k.instance, &parent_tp);
        let router_slot = slow_slot.clone();
        let parent_cancel_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            drop(inbound_guard);
        });
        let err = h
            .router
            .invoke_slot(
                &caller_k,
                &router_slot,
                "sleep",
                Bytes::new(),
                Codec::Cbor,
                InvokeOpts {
                    traceparent: Some(parent_tp),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        parent_cancel_task.await.unwrap();
        assert_eq!(err.code, ErrorCode::Cancelled);
        assert_eq!(slow_mock.cancelled.load(SeqCst), 2);
        assert_eq!(slow_slot.inflight(), 0);

        let cancel_slot_ref = slow_slot.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            cancel_slot_ref.cancel_with(ZpfError::new(ErrorCode::Cancelled, "主动取消"));
        });
        let err = h
            .router
            .invoke_slot(
                &caller_k,
                &slow_slot,
                "sleep",
                Bytes::new(),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Cancelled);
        assert_eq!(slow_mock.cancelled.load(SeqCst), 3);
        assert_eq!(slow_slot.inflight(), 0);
    }

    #[tokio::test]
    async fn invoke_slot_detach_parent_cancel_preserves_origin_without_cancelling() {
        let h = harness();
        let (_mk, caller_slot) = publish(&h, MockInstance::new("zpf.kernel"));
        let (target_mock, target_slot) = publish(
            &h,
            MockInstance::new("test.bg").with_delay(Duration::from_millis(60)),
        );
        let caller_k = as_caller(&caller_slot);

        let parent_tp = "00-22222222222222222222222222222222-3333333333333333-01".to_string();
        let inbound_guard = h
            .router
            .register_inbound_scope(caller_k.instance, &parent_tp);
        let cancel_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            drop(inbound_guard);
        });

        // invoke_slot_detached 时即使入站取消已触发且 origin 非空，也不取消下游调用，
        // 且仍完整透传 origin 链并追加 caller。
        let reply = h
            .router
            .invoke_slot_detached(
                &caller_k,
                &target_slot,
                "zpf-hook-handle",
                Bytes::from_static(b"bg"),
                Codec::Cbor,
                InvokeOpts {
                    origin: vec![plugin_id("test.root")],
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        cancel_task.await.unwrap();
        assert_eq!(text(&reply), "test.bg:bg");
        assert_eq!(target_mock.cancelled.load(SeqCst), 0);
        let seen = target_mock.last_call.lock().unwrap().clone().unwrap();
        let chain: Vec<&str> = seen.meta.origin.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(chain, ["test.root", "zpf.kernel"]);
        assert_eq!(target_slot.inflight(), 0);
    }
}
