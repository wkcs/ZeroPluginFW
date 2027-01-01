//! 能力注册表（01 章第 4 节）。
//!
//! - 读路径无锁：已发布的能力保存在 `ArcSwap` 持有的不可变快照中；
//! - 写路径用一把互斥锁串行化，每次变更后原子地替换快照；
//! - 插件在 `init` 阶段注册能力，此时能力处于“待发布”状态，对查找不可见；
//!   插件进入 `Active` 时由生命周期编排调用 [`Registry::publish`] 一次性发布；
//! - 停止前调用 [`Registry::withdraw`]，能力从快照中原子移除；
//!   [`Registry::unregister`] 只撤回其中一条注册。

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use tokio::sync::broadcast;

use crate::error::{ErrorCode, Result, ZpfError};
use crate::ids::{InterfaceId, InterfaceReq, PluginId};
use crate::selector::{Selector, PROVIDER_KEY};
use crate::slot::{InstanceId, InstanceSlot};

/// 内核保留的属性：优先级，整数，默认 0。
pub const PRIORITY_KEY: &str = "zpf.priority";
/// 保留属性：提供者构建时所用契约的结构指纹（64 位小写十六进制）。只在注册路径上被消费，不进入注册表条目。
pub const FINGERPRINT_KEY: &str = "zpf.fingerprint";
/// 保留属性：契约类型树的 JSON。只在注册路径上被消费，不进入注册表条目。
pub const CONTRACT_TREE_KEY: &str = "zpf.contract-tree";
const FINGERPRINT_LEN: usize = 64;
const RESERVED_PREFIX: &str = "zpf.";
const EVENT_CAPACITY: usize = 256;

/// 校验 `zpf.fingerprint` 的取值：64 位小写十六进制。
pub(crate) fn validate_fingerprint(value: &str) -> Result<()> {
    let valid = value.len() == FINGERPRINT_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if valid {
        Ok(())
    } else {
        Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!(
                "`{FINGERPRINT_KEY}` 必须是 {FINGERPRINT_LEN} 位小写十六进制，实际是 `{value}`"
            ),
        ))
    }
}

/// 注册编号，注册表内唯一。
pub type RegistrationId = u64;

/// 接口的规范化键（01 章 3.2 节）：不同发布者的同名包互不冲突，不同 major 视为不同接口。
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct InterfaceKey {
    pub publisher: String,
    pub package: String,
    pub interface: String,
    pub major: u64,
}

impl InterfaceKey {
    pub fn new(publisher: &str, id: &InterfaceId) -> Self {
        let owner_pub = if id.package == crate::manifest::KERNEL_PACKAGE {
            ""
        } else {
            publisher
        };
        Self {
            publisher: owner_pub.to_string(),
            package: id.package.clone(),
            interface: id.interface.clone(),
            major: id.major(),
        }
    }
}

/// 一条已发布的能力。
#[derive(Debug)]
pub struct Entry {
    pub reg_id: RegistrationId,
    pub key: InterfaceKey,
    /// 提供者声明的精确接口标识
    pub interface: InterfaceId,
    pub plugin: PluginId,
    pub slot: Arc<InstanceSlot>,
    /// 属性，已包含内核填写的 `zpf.provider`
    pub attrs: BTreeMap<String, String>,
    pub priority: i64,
    /// 进入 `Active` 的先后序号，越小越早
    pub activated: u64,
}

impl Entry {
    pub fn instance_id(&self) -> InstanceId {
        self.slot.id()
    }
}

/// 一次查询：发布者（已由 ACL 层从包名解析）、接口范围、选择器。
#[derive(Debug, Clone)]
pub struct Query {
    pub publisher: String,
    pub req: InterfaceReq,
    pub selector: Selector,
}

impl Query {
    pub fn matches(&self, entry: &Entry) -> bool {
        entry.key.publisher == self.publisher
            && self.req.matches(&entry.interface)
            && self.selector.matches(&entry.plugin.name, &entry.attrs)
    }
}

#[derive(Debug, Clone)]
pub enum RegistryEvent {
    Added(Arc<Entry>),
    Removed(Arc<Entry>),
}

struct Pending {
    id: RegistrationId,
    owner_publisher: Option<String>,
    interface: InterfaceId,
    attrs: BTreeMap<String, String>,
    priority: i64,
}

enum InstancePubState {
    /// 懒激活预发布态：静态 `[[provides]]` 已进入快照，但插件真正激活期间（`init`/`start`）
    /// 调用的 `register` 暂存到 `pending`，在 `promote_prepublished` 时原子替换。
    Prepublished {
        activated: u64,
        reg_ids: HashSet<RegistrationId>,
    },
    /// 正式 Active 态：运行期 `register` 立即进入快照并广播事件。
    Active {
        slot: std::sync::Weak<InstanceSlot>,
        activated: u64,
    },
}

#[derive(Default)]
struct Snapshot {
    version: u64,
    entries: Vec<Arc<Entry>>,
}

#[derive(Default)]
struct Inner {
    pending: HashMap<InstanceId, Vec<Pending>>,
    published: Vec<Arc<Entry>>,
    published_instances: HashMap<InstanceId, InstancePubState>,
    withdrawn_instances: HashSet<InstanceId>,
    next_reg: RegistrationId,
    next_activation: u64,
    version: u64,
}

fn sanitize_attrs(mut attrs: BTreeMap<String, String>) -> Result<(BTreeMap<String, String>, i64)> {
    let mut priority = 0i64;
    for (key, value) in &attrs {
        if key == FINGERPRINT_KEY {
            validate_fingerprint(value)?;
        } else if key == CONTRACT_TREE_KEY {
            // 内容由 ContractRegistry 解释，这里不检查
        } else if key == PRIORITY_KEY {
            priority = value.parse().map_err(|_| {
                ZpfError::new(
                    ErrorCode::InvalidArgument,
                    format!("`{PRIORITY_KEY}` 必须是整数，实际是 `{value}`"),
                )
            })?;
        } else if key.starts_with(RESERVED_PREFIX) {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                format!("属性 `{key}` 使用了内核保留前缀 `{RESERVED_PREFIX}`"),
            ));
        }
    }
    attrs.remove(FINGERPRINT_KEY);
    attrs.remove(CONTRACT_TREE_KEY);
    Ok((attrs, priority))
}

pub struct Registry {
    inner: Mutex<Inner>,
    snapshot: ArcSwap<Snapshot>,
    builtins: ArcSwap<Vec<Arc<Entry>>>,
    events: broadcast::Sender<RegistryEvent>,
}

impl Default for Registry {
    fn default() -> Self {
        Self::new()
    }
}

impl Registry {
    pub fn new() -> Self {
        let (events, _) = broadcast::channel(EVENT_CAPACITY);
        Self {
            inner: Mutex::new(Inner::default()),
            snapshot: ArcSwap::from_pointee(Snapshot::default()),
            builtins: ArcSwap::from_pointee(Vec::new()),
            events,
        }
    }

    fn store_snapshot(&self, inner: &mut Inner) {
        inner.version += 1;
        self.snapshot.store(Arc::new(Snapshot {
            version: inner.version,
            entries: inner.published.clone(),
        }));
    }

    /// 登记一项内核内置元契约能力（如 `zpf.kernel/lifecycle@1.0.0`、`zpf.kernel/registry@1.0.0`）。
    /// 内置能力可被 `lookup_one` / `lookup_all` 查找，但不进入普通插件发布的 [`Registry::list`] 快照。
    pub(crate) fn register_builtin(&self, slot: &Arc<InstanceSlot>, interface: InterfaceId) {
        let mut inner = self.inner.lock().unwrap();
        inner.next_reg += 1;
        let reg_id = inner.next_reg;
        drop(inner);

        let mut attrs = BTreeMap::new();
        attrs.insert(PROVIDER_KEY.to_string(), slot.plugin().name.clone());
        let entry = Arc::new(Entry {
            reg_id,
            key: InterfaceKey::new("", &interface),
            interface,
            plugin: slot.plugin().clone(),
            slot: slot.clone(),
            attrs,
            priority: 0,
            activated: 0,
        });
        let mut current = self.builtins.load().as_ref().clone();
        current.push(entry);
        self.builtins.store(Arc::new(current));
    }

    /// 注册一项能力：
    /// - 实例尚未发布（`init`/`start`）或处于懒激活预发布激活中时进入“待发布”队列；
    /// - 实例已处于 `Active` 时立即写入快照并广播 `Added` 事件；
    /// - 实例已撤回（`Stopping`/`Failed`/`Unloaded`）时返回 `Unavailable`。
    ///
    /// 属性键以 `zpf.` 开头的归内核保留，插件只能设置 `zpf.priority`（整数）、
    /// `zpf.fingerprint`（64 位小写十六进制）与 `zpf.contract-tree`。后两者由 `HostCtx::register`
    /// 取走并交给 `ContractRegistry` 校验；这里即使收到也只做格式检查，**不保存**，
    /// 所以它们不会出现在注册表条目或查找结果里。
    #[cfg(test)]
    pub(crate) fn register(
        &self,
        instance: InstanceId,
        interface: InterfaceId,
        attrs: BTreeMap<String, String>,
    ) -> Result<RegistrationId> {
        self.register_owned(instance, None, interface, attrs)
    }

    pub(crate) fn register_owned(
        &self,
        instance: InstanceId,
        owner_publisher: Option<String>,
        interface: InterfaceId,
        attrs: BTreeMap<String, String>,
    ) -> Result<RegistrationId> {
        let (mut attrs, priority) = sanitize_attrs(attrs)?;
        let mut inner = self.inner.lock().unwrap();
        if inner.withdrawn_instances.contains(&instance) {
            return Err(ZpfError::new(
                ErrorCode::Unavailable,
                "插件实例已停止发布能力，不能再注册",
            ));
        }
        if let Some(InstancePubState::Active { slot, activated }) =
            inner.published_instances.get(&instance)
        {
            let Some(slot) = slot.upgrade() else {
                return Err(ZpfError::new(
                    ErrorCode::Unavailable,
                    "插件实例槽位已释放，不能再注册",
                ));
            };
            if !slot.is_accepting() {
                return Err(ZpfError::new(
                    ErrorCode::Unavailable,
                    "插件实例槽位已关闭，不能再注册",
                ));
            }
            let activated = *activated;
            inner.next_reg += 1;
            let id = inner.next_reg;
            attrs.insert(PROVIDER_KEY.to_string(), slot.plugin().name.clone());
            let key_pub = owner_publisher
                .as_deref()
                .unwrap_or(&slot.plugin().publisher);
            let entry = Arc::new(Entry {
                reg_id: id,
                key: InterfaceKey::new(key_pub, &interface),
                interface,
                plugin: slot.plugin().clone(),
                slot,
                attrs,
                priority,
                activated,
            });
            inner.published.push(entry.clone());
            self.store_snapshot(&mut inner);
            let _ = self.events.send(RegistryEvent::Added(entry));
            return Ok(id);
        }
        inner.next_reg += 1;
        let id = inner.next_reg;
        inner.pending.entry(instance).or_default().push(Pending {
            id,
            owner_publisher,
            interface,
            attrs,
            priority,
        });
        Ok(id)
    }

    /// 懒激活插件在启动期预发布清单中静态声明的 `[[provides]]`。
    /// 预发布条目立即可被查找；待首次调用触发激活完成后由 [`Registry::promote_prepublished`] 转正。
    pub(crate) fn prepublish_with_owner(
        &self,
        slot: &Arc<InstanceSlot>,
        provides: &[crate::manifest::Provide],
        manifest: Option<&crate::manifest::Manifest>,
    ) -> Result<usize> {
        let mut prepared = Vec::with_capacity(provides.len());
        for p in provides {
            let interface = p
                .id()
                .map_err(|m| ZpfError::new(ErrorCode::InvalidArgument, m))?;
            let owner_pub = manifest
                .and_then(|m| crate::acl::resolve_interface_owner_publisher(m, &interface).ok());
            let (attrs, priority) = sanitize_attrs(p.attributes.clone())?;
            prepared.push((owner_pub, interface, attrs, priority));
        }
        let mut inner = self.inner.lock().unwrap();
        if inner.published_instances.contains_key(&slot.id()) {
            return Ok(0);
        }
        inner.next_activation += 1;
        let activated = inner.next_activation;
        let mut reg_ids = HashSet::with_capacity(prepared.len());
        let mut added = Vec::with_capacity(prepared.len());
        for (owner_pub, interface, mut attrs, priority) in prepared {
            inner.next_reg += 1;
            let id = inner.next_reg;
            reg_ids.insert(id);
            attrs.insert(PROVIDER_KEY.to_string(), slot.plugin().name.clone());
            let key_pub = owner_pub.as_deref().unwrap_or(&slot.plugin().publisher);
            let entry = Arc::new(Entry {
                reg_id: id,
                key: InterfaceKey::new(key_pub, &interface),
                interface,
                plugin: slot.plugin().clone(),
                slot: slot.clone(),
                attrs,
                priority,
                activated,
            });
            inner.published.push(entry.clone());
            added.push(entry);
        }
        inner.published_instances.insert(
            slot.id(),
            InstancePubState::Prepublished { activated, reg_ids },
        );
        if !added.is_empty() {
            self.store_snapshot(&mut inner);
        }
        for entry in &added {
            let _ = self.events.send(RegistryEvent::Added(entry.clone()));
        }
        Ok(added.len())
    }

    /// 将懒激活插件从预发布态转正为正式 `Active` 态：
    /// - 若插件在 `init`/`start` 期间显式调用了 `register`（`pending` 非空），在同一临界区内用正式注册
    ///   替换预发布占位条目并单次更新快照，读路径不存在任何空窗；
    /// - 若 `pending` 为空，保留原有预发布条目并直接转正。
    pub(crate) fn promote_prepublished(&self, slot: &Arc<InstanceSlot>) -> usize {
        let mut inner = self.inner.lock().unwrap();
        let Some(InstancePubState::Prepublished { activated, reg_ids }) =
            inner.published_instances.remove(&slot.id())
        else {
            return 0;
        };
        let pending = inner.pending.remove(&slot.id()).unwrap_or_default();
        inner.published_instances.insert(
            slot.id(),
            InstancePubState::Active {
                slot: Arc::downgrade(slot),
                activated,
            },
        );
        if pending.is_empty() {
            return reg_ids.len();
        }
        let (removed, kept): (Vec<_>, Vec<_>) = inner
            .published
            .drain(..)
            .partition(|e| e.instance_id() == slot.id() && reg_ids.contains(&e.reg_id));
        inner.published = kept;
        let mut added = Vec::with_capacity(pending.len());
        for p in pending {
            let mut attrs = p.attrs;
            attrs.insert(PROVIDER_KEY.to_string(), slot.plugin().name.clone());
            let key_pub = p
                .owner_publisher
                .as_deref()
                .unwrap_or(&slot.plugin().publisher);
            let entry = Arc::new(Entry {
                reg_id: p.id,
                key: InterfaceKey::new(key_pub, &p.interface),
                interface: p.interface,
                plugin: slot.plugin().clone(),
                slot: slot.clone(),
                attrs,
                priority: p.priority,
                activated,
            });
            inner.published.push(entry.clone());
            added.push(entry);
        }
        self.store_snapshot(&mut inner);
        for entry in &removed {
            let _ = self.events.send(RegistryEvent::Removed(entry.clone()));
        }
        for entry in &added {
            let _ = self.events.send(RegistryEvent::Added(entry.clone()));
        }
        added.len()
    }

    /// 发布该实例的全部待发布能力，返回发布的条数。对已经发布的实例是空操作，返回 0。
    ///
    /// 事件在持锁时发送：事件顺序与快照的变化顺序一致，订阅者不会先看到 `Removed` 再看到 `Added`。
    /// 广播通道的发送不会阻塞。
    pub(crate) fn publish(&self, slot: &Arc<InstanceSlot>) -> usize {
        let added = {
            let mut inner = self.inner.lock().unwrap();
            if inner.published_instances.contains_key(&slot.id()) {
                return 0;
            }
            let pending = inner.pending.remove(&slot.id()).unwrap_or_default();
            inner.next_activation += 1;
            let activated = inner.next_activation;
            inner.published_instances.insert(
                slot.id(),
                InstancePubState::Active {
                    slot: Arc::downgrade(slot),
                    activated,
                },
            );
            let mut added = Vec::with_capacity(pending.len());
            for p in pending {
                let mut attrs = p.attrs;
                attrs.insert(PROVIDER_KEY.to_string(), slot.plugin().name.clone());
                let key_pub = p
                    .owner_publisher
                    .as_deref()
                    .unwrap_or(&slot.plugin().publisher);
                let entry = Arc::new(Entry {
                    reg_id: p.id,
                    key: InterfaceKey::new(key_pub, &p.interface),
                    interface: p.interface,
                    plugin: slot.plugin().clone(),
                    slot: slot.clone(),
                    attrs,
                    priority: p.priority,
                    activated,
                });
                inner.published.push(entry.clone());
                added.push(entry);
            }
            if !added.is_empty() {
                self.store_snapshot(&mut inner);
            }
            for entry in &added {
                // 没有订阅者时发送失败是正常的
                let _ = self.events.send(RegistryEvent::Added(entry.clone()));
            }
            added.len()
        };
        added
    }

    /// 判断指定注册号当前是否归属于 `instance`（同时覆盖待发布与已发布状态）。
    pub(crate) fn owns_registration(&self, instance: InstanceId, id: RegistrationId) -> bool {
        let inner = self.inner.lock().unwrap();
        let in_pending = inner
            .pending
            .get(&instance)
            .is_some_and(|list| list.iter().any(|p| p.id == id));
        if in_pending {
            return true;
        }
        inner
            .published
            .iter()
            .any(|e| e.reg_id == id && e.instance_id() == instance)
    }

    /// 撤回该实例名下的一条注册。
    ///
    /// 待发布表和已发布索引都会删掉这一条，查找不再返回它；同实例的其他注册保留。
    /// 找不到该注册号，或它属于别的实例时返回 `NotFound`。重复撤回同样返回 `NotFound`。
    pub(crate) fn unregister(&self, instance: InstanceId, id: RegistrationId) -> Result<()> {
        let mut inner = self.inner.lock().unwrap();
        let mut found_pending = false;
        if let Some(pending) = inner.pending.get_mut(&instance) {
            let before = pending.len();
            pending.retain(|item| item.id != id);
            found_pending = pending.len() != before;
        }
        if found_pending {
            if inner
                .pending
                .get(&instance)
                .is_some_and(|pending| pending.is_empty())
            {
                inner.pending.remove(&instance);
            }
            return Ok(());
        }

        let Some(pos) = inner
            .published
            .iter()
            .position(|entry| entry.reg_id == id && entry.instance_id() == instance)
        else {
            return Err(ZpfError::new(
                ErrorCode::NotFound,
                format!("注册号 {id} 不存在，或不属于实例 {instance}"),
            ));
        };
        let removed = inner.published.remove(pos);
        self.store_snapshot(&mut inner);
        let _ = self.events.send(RegistryEvent::Removed(removed));
        Ok(())
    }

    /// 移除该实例的全部能力（待发布的和已发布的）。可以重复调用。
    pub(crate) fn withdraw(&self, instance: InstanceId) -> Vec<Arc<Entry>> {
        let removed = {
            let mut inner = self.inner.lock().unwrap();
            inner.pending.remove(&instance);
            if inner.published_instances.remove(&instance).is_some() {
                inner.withdrawn_instances.insert(instance);
            }
            let (removed, kept): (Vec<_>, Vec<_>) = inner
                .published
                .drain(..)
                .partition(|e| e.instance_id() == instance);
            inner.published = kept;
            if !removed.is_empty() {
                self.store_snapshot(&mut inner);
            }
            for entry in &removed {
                let _ = self.events.send(RegistryEvent::Removed(entry.clone()));
            }
            removed
        };
        removed
    }

    /// 有状态升级回滚（`Stopping -> Active`）：在同一临界区内恢复此前 [`Registry::withdraw`] 撤回的全部能力条目。
    pub(crate) fn restore_withdrawn(&self, slot: &Arc<InstanceSlot>, entries: Vec<Arc<Entry>>) {
        let mut inner = self.inner.lock().unwrap();
        inner.withdrawn_instances.remove(&slot.id());
        let activated = entries.first().map(|e| e.activated).unwrap_or_else(|| {
            inner.next_activation += 1;
            inner.next_activation
        });
        inner.published_instances.insert(
            slot.id(),
            InstancePubState::Active {
                slot: Arc::downgrade(slot),
                activated,
            },
        );
        if !entries.is_empty() {
            inner.published.extend(entries.iter().cloned());
            self.store_snapshot(&mut inner);
            for entry in &entries {
                let _ = self.events.send(RegistryEvent::Added(entry.clone()));
            }
        }
    }

    /// 当前已发布能力快照的单调递增版本号（初始为 0，每次快照变更递增 1）。
    pub fn version(&self) -> u64 {
        self.snapshot.load().version
    }

    /// 在同一次无锁快照读取中返回 `(version, 匹配提供者列表)`，不存在版本号与成员列表之间的撕裂。
    pub fn lookup_all_with_version(&self, query: &Query) -> (u64, Vec<Arc<Entry>>) {
        let snapshot = self.snapshot.load();
        let builtins = self.builtins.load();
        let mut found: Vec<Arc<Entry>> = snapshot
            .entries
            .iter()
            .chain(builtins.iter())
            .filter(|e| query.matches(e))
            .cloned()
            .collect();
        found.sort_by_key(|e| (Reverse(e.priority), e.activated, e.reg_id));
        (snapshot.version, found)
    }

    /// 全部匹配的提供者，按 `zpf.priority` 降序、进入 `Active` 的先后升序排列。
    /// 规则是确定性的：相同输入总是得到相同顺序。
    pub fn lookup_all(&self, query: &Query) -> Vec<Arc<Entry>> {
        self.lookup_all_with_version(query).1
    }

    /// 最匹配的一个提供者。
    pub fn lookup_one(&self, query: &Query) -> Option<Arc<Entry>> {
        self.lookup_all(query).into_iter().next()
    }

    /// 全部已发布能力的只读快照，用于调试和管理界面。
    pub fn list(&self) -> Vec<Arc<Entry>> {
        self.snapshot.load().entries.clone()
    }

    /// 还没有发布的注册条数。插件初始化失败后应当为 0，用于检查没有残留。
    pub fn pending_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap()
            .pending
            .values()
            .map(Vec::len)
            .sum()
    }

    pub fn watch(&self) -> broadcast::Receiver<RegistryEvent> {
        self.events.subscribe()
    }
}

/// `lookup-all` 的结果：一个活的集合。成员变化通过 [`ServiceSet::watch`] 推送，
/// [`ServiceSet::members`] 每次返回当时的快照，迭代期间集合变化不影响已取得的快照。
#[derive(Clone)]
pub struct ServiceSet {
    registry: Arc<Registry>,
    query: Query,
}

impl ServiceSet {
    pub fn new(registry: Arc<Registry>, query: Query) -> Self {
        Self { registry, query }
    }

    pub fn query(&self) -> &Query {
        &self.query
    }

    /// 当前注册表快照的单调递增版本号。
    pub fn version(&self) -> u64 {
        self.registry.version()
    }

    /// 原子取得当前 `(version, members)` 快照。
    pub fn snapshot(&self) -> (u64, Vec<Arc<Entry>>) {
        self.registry.lookup_all_with_version(&self.query)
    }

    pub fn members(&self) -> Vec<Arc<Entry>> {
        self.registry.lookup_all(&self.query)
    }

    pub fn watch(&self) -> ServiceSetWatch {
        ServiceSetWatch {
            rx: self.registry.watch(),
            query: self.query.clone(),
        }
    }

    /// 先订阅再取快照，保证“快照 + 之后的事件”不会漏掉任何变化。
    /// 订阅与取快照之间发生的变化可能同时出现在快照和事件里，持有者按 `reg_id` 去重即可。
    pub fn watch_with_snapshot(&self) -> (Vec<Arc<Entry>>, ServiceSetWatch) {
        let watch = self.watch();
        (self.members(), watch)
    }

    /// 先订阅再原子取得 `(version, members)` 快照，兼具零漏事件与单调版本号保证。
    pub fn watch_with_version(&self) -> (u64, Vec<Arc<Entry>>, ServiceSetWatch) {
        let watch = self.watch();
        let (version, members) = self.snapshot();
        (version, members, watch)
    }
}

/// 只包含与集合查询相匹配的成员变化事件。
pub struct ServiceSetWatch {
    rx: broadcast::Receiver<RegistryEvent>,
    query: Query,
}

impl ServiceSetWatch {
    /// 等待下一个成员变化事件；注册表被销毁后返回 `None`。
    /// 订阅者落后太多导致事件丢失时，会记录警告并继续接收后面的事件，
    /// 持有者应当用 [`ServiceSet::members`] 重新取一次快照。
    pub async fn next(&mut self) -> Option<RegistryEvent> {
        loop {
            match self.rx.recv().await {
                Ok(event) => {
                    let entry = match &event {
                        RegistryEvent::Added(e) | RegistryEvent::Removed(e) => e,
                    };
                    if self.query.matches(entry) {
                        return Some(event);
                    }
                }
                Err(broadcast::error::RecvError::Lagged(missed)) => {
                    tracing::warn!("ServiceSet 订阅落后，丢失了 {missed} 个事件");
                }
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::slot::InstanceSlot;
    use crate::testutil::{fp, fp2, mock_slot, plugin_id, MockInstance};

    fn attrs(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn iface(s: &str) -> InterfaceId {
        InterfaceId::parse(s).unwrap()
    }

    fn query(publisher: &str, req: &str, selector: &str) -> Query {
        Query {
            publisher: publisher.to_string(),
            req: InterfaceReq::parse(req).unwrap(),
            selector: Selector::parse(selector).unwrap(),
        }
    }

    /// 注册并立即发布一个提供 `test.echo/echo@<version>` 的插件。
    fn provider(
        reg: &Registry,
        name: &str,
        version: &str,
        attr_pairs: &[(&str, &str)],
    ) -> Arc<InstanceSlot> {
        let (_mock, slot) = mock_slot(name);
        reg.register(
            slot.id(),
            iface(&format!("test.echo/echo@{version}")),
            attrs(attr_pairs),
        )
        .unwrap();
        reg.publish(&slot);
        slot
    }

    #[test]
    fn registered_capabilities_are_invisible_until_published() {
        let reg = Registry::new();
        let (_mock, slot) = mock_slot("a");
        reg.register(slot.id(), iface("test.echo/echo@1.0.0"), attrs(&[]))
            .unwrap();
        let q = query(&fp(), "test.echo/echo@^1", "");
        assert!(reg.lookup_one(&q).is_none(), "待发布的能力不可见");
        assert_eq!(reg.publish(&slot), 1);
        assert_eq!(reg.lookup_one(&q).unwrap().plugin.name, "a");
    }

    #[test]
    fn reserved_attributes_are_rejected_except_priority() {
        let reg = Registry::new();
        let id = InstanceId::next();
        let err = reg
            .register(
                id,
                iface("test.echo/echo@1.0.0"),
                attrs(&[("zpf.provider", "x")]),
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        let err = reg
            .register(
                id,
                iface("test.echo/echo@1.0.0"),
                attrs(&[("zpf.priority", "high")]),
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert!(reg
            .register(
                id,
                iface("test.echo/echo@1.0.0"),
                attrs(&[("zpf.priority", "-3")])
            )
            .is_ok());
    }

    #[test]
    fn publish_is_idempotent() {
        let reg = Registry::new();
        let slot = provider(&reg, "a", "1.0.0", &[]);
        let mut rx = reg.watch();
        assert_eq!(reg.publish(&slot), 0, "重复发布是空操作");
        assert_eq!(reg.list().len(), 1);
        assert!(rx.try_recv().is_err(), "重复发布不产生事件");
    }

    #[test]
    fn pending_count_tracks_unpublished_registrations() {
        let reg = Registry::new();
        let (_m, slot) = mock_slot("a");
        assert_eq!(reg.pending_count(), 0);
        reg.register(slot.id(), iface("test.echo/echo@1.0.0"), attrs(&[]))
            .unwrap();
        reg.register(slot.id(), iface("test.echo/echo@1.1.0"), attrs(&[]))
            .unwrap();
        assert_eq!(reg.pending_count(), 2);
        reg.withdraw(slot.id());
        assert_eq!(reg.pending_count(), 0, "撤回会清掉待发布的注册");
        reg.register(slot.id(), iface("test.echo/echo@1.0.0"), attrs(&[]))
            .unwrap();
        reg.publish(&slot);
        assert_eq!(reg.pending_count(), 0, "发布之后不再是待发布");
    }

    #[test]
    fn events_follow_the_order_of_snapshot_changes() {
        let reg = Registry::new();
        let mut rx = reg.watch();
        let a = provider(&reg, "a", "1.0.0", &[]);
        let _b = provider(&reg, "b", "1.0.0", &[]);
        reg.withdraw(a.id());
        let mut seen = Vec::new();
        while let Ok(event) = rx.try_recv() {
            seen.push(match event {
                RegistryEvent::Added(e) => format!("+{}", e.plugin.name),
                RegistryEvent::Removed(e) => format!("-{}", e.plugin.name),
            });
        }
        assert_eq!(seen, ["+a", "+b", "-a"]);
    }

    #[tokio::test]
    async fn watch_with_snapshot_does_not_miss_changes() {
        let reg = Arc::new(Registry::new());
        let q = query(&fp(), "test.echo/echo@^1", "");
        let set = ServiceSet::new(reg.clone(), q);
        provider(&reg, "a", "1.0.0", &[]);
        let (snapshot, mut watch) = set.watch_with_snapshot();
        assert_eq!(snapshot.len(), 1);
        provider(&reg, "b", "1.0.0", &[]);
        match watch.next().await {
            Some(RegistryEvent::Added(e)) => assert_eq!(e.plugin.name, "b"),
            other => panic!("期望 b 的 Added 事件，实际是 {other:?}"),
        }
    }

    #[test]
    fn register_after_publish_is_immediately_visible_and_rejected_after_withdraw() {
        let reg = Registry::new();
        let mut rx = reg.watch();
        let slot = provider(&reg, "demo.bridge", "1.0.0", &[("tool", "a")]);
        assert!(matches!(rx.try_recv(), Ok(RegistryEvent::Added(_))));

        // Active 阶段继续注册第二条同接口不同属性能力：立即可见并推送 Added 事件
        let reg2 = reg
            .register(
                slot.id(),
                iface("test.echo/echo@1.0.0"),
                attrs(&[("tool", "b")]),
            )
            .expect("Active 阶段应允许继续动态注册能力");
        assert_eq!(
            reg.pending_count(),
            0,
            "动态注册直接进入已发布快照，不进 pending"
        );

        match rx.try_recv() {
            Ok(RegistryEvent::Added(e)) => {
                assert_eq!(e.reg_id, reg2);
                assert_eq!(e.attrs.get("tool").map(String::as_str), Some("b"));
                assert_eq!(
                    e.attrs.get("zpf.provider").map(String::as_str),
                    Some("demo.bridge")
                );
            }
            other => panic!("期望收到动态注册的 Added 事件，实际: {other:?}"),
        }

        let found_b = reg.lookup_all(&query(&fp(), "test.echo/echo@^1", "tool=b"));
        assert_eq!(found_b.len(), 1);
        assert_eq!(found_b[0].reg_id, reg2);

        // 动态 unregister 立即生效
        reg.unregister(slot.id(), reg2).unwrap();
        assert!(reg
            .lookup_all(&query(&fp(), "test.echo/echo@^1", "tool=b"))
            .is_empty());

        // 实例停止 withdraw 后再尝试注册，必须返回 Unavailable 防止泄漏
        reg.withdraw(slot.id());
        let err = reg
            .register(
                slot.id(),
                iface("test.echo/echo@1.0.0"),
                attrs(&[("tool", "c")]),
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Unavailable);
    }

    #[test]
    fn lookup_orders_by_priority_then_activation_then_registration() {
        let reg = Registry::new();
        provider(&reg, "first", "1.0.0", &[]);
        provider(&reg, "high", "1.0.0", &[("zpf.priority", "5")]);
        provider(&reg, "second", "1.0.0", &[]);
        provider(&reg, "low", "1.0.0", &[("zpf.priority", "-1")]);
        let names: Vec<String> = reg
            .lookup_all(&query(&fp(), "test.echo/echo@^1", ""))
            .iter()
            .map(|e| e.plugin.name.clone())
            .collect();
        assert_eq!(names, ["high", "first", "second", "low"]);
        let one = reg
            .lookup_one(&query(&fp(), "test.echo/echo@^1", ""))
            .unwrap();
        assert_eq!(one.plugin.name, "high");
    }

    #[test]
    fn selector_filters_by_attributes_and_provider_name() {
        let reg = Registry::new();
        provider(&reg, "openai", "1.0.0", &[("vendor", "openai")]);
        provider(&reg, "claude", "1.0.0", &[("vendor", "anthropic")]);
        let by_attr = reg.lookup_all(&query(&fp(), "test.echo/echo@^1", "vendor=anthropic"));
        assert_eq!(by_attr.len(), 1);
        assert_eq!(by_attr[0].plugin.name, "claude");
        let by_name = reg.lookup_all(&query(&fp(), "test.echo/echo@^1", "zpf.provider=openai"));
        assert_eq!(by_name.len(), 1);
        assert_eq!(by_name[0].plugin.name, "openai");
        assert_eq!(
            by_name[0].attrs["zpf.provider"], "openai",
            "内核自动填写 zpf.provider"
        );
    }

    #[test]
    fn version_range_and_major_isolation() {
        let reg = Registry::new();
        provider(&reg, "v1", "1.3.0", &[]);
        provider(&reg, "v2", "2.0.0", &[]);
        let ones = reg.lookup_all(&query(&fp(), "test.echo/echo@^1.2", ""));
        assert_eq!(ones.len(), 1);
        assert_eq!(ones[0].plugin.name, "v1");
        assert!(reg
            .lookup_all(&query(&fp(), "test.echo/echo@^1.4", ""))
            .is_empty());
        let twos = reg.lookup_all(&query(&fp(), "test.echo/echo@^2", ""));
        assert_eq!(twos[0].plugin.name, "v2");
        assert_eq!(twos[0].key.major, 2);
    }

    #[test]
    fn same_package_from_different_publishers_does_not_collide() {
        let reg = Registry::new();
        provider(&reg, "mine", "1.0.0", &[]);
        let mock = Arc::new(MockInstance::new("theirs"));
        let other = PluginId {
            publisher: fp2(),
            ..plugin_id("theirs")
        };
        let slot = InstanceSlot::new(InstanceId::next(), other, mock);
        reg.register(slot.id(), iface("test.echo/echo@1.0.0"), attrs(&[]))
            .unwrap();
        reg.publish(&slot);
        let mine = reg.lookup_all(&query(&fp(), "test.echo/echo@^1", ""));
        let theirs = reg.lookup_all(&query(&fp2(), "test.echo/echo@^1", ""));
        assert_eq!(mine.len(), 1);
        assert_eq!(mine[0].plugin.name, "mine");
        assert_eq!(theirs.len(), 1);
        assert_eq!(theirs[0].plugin.name, "theirs");
    }

    #[test]
    fn withdraw_removes_entries_and_is_idempotent() {
        let reg = Registry::new();
        let a = provider(&reg, "a", "1.0.0", &[]);
        provider(&reg, "b", "1.0.0", &[]);
        let q = query(&fp(), "test.echo/echo@^1", "");
        assert_eq!(reg.lookup_all(&q).len(), 2);
        assert_eq!(reg.withdraw(a.id()).len(), 1);
        assert_eq!(reg.lookup_all(&q).len(), 1);
        assert!(reg.withdraw(a.id()).is_empty());
        assert_eq!(reg.list().len(), 1);
    }

    #[test]
    fn unregister_removes_only_that_registration() {
        let reg = Registry::new();
        let (_mock, slot) = mock_slot("a");
        let a = reg
            .register(slot.id(), iface("test.echo/alpha@1.0.0"), attrs(&[]))
            .unwrap();
        let b = reg
            .register(slot.id(), iface("test.echo/beta@1.0.0"), attrs(&[]))
            .unwrap();
        reg.publish(&slot);

        reg.unregister(slot.id(), a).unwrap();
        let listed = reg.list();
        assert!(
            listed
                .iter()
                .all(|e| e.interface.to_string() != "test.echo/alpha@1.0.0"),
            "撤回后列表不再包含第一条"
        );
        assert!(
            reg.lookup_all(&query(&fp(), "test.echo/alpha@^1", ""))
                .is_empty(),
            "撤回后查找不再返回第一条"
        );
        assert!(listed.iter().any(|e| e.reg_id == b), "第二条仍在列表中");
        assert_eq!(
            reg.lookup_one(&query(&fp(), "test.echo/beta@^1", ""))
                .unwrap()
                .reg_id,
            b
        );

        assert_eq!(
            reg.unregister(slot.id(), a).unwrap_err().code,
            ErrorCode::NotFound,
            "重复撤回同一注册号"
        );
        let other = InstanceId::next();
        assert_ne!(other, slot.id());
        assert_eq!(
            reg.unregister(other, b).unwrap_err().code,
            ErrorCode::NotFound,
            "别的实例不能撤回这条注册"
        );
        assert!(
            reg.list().iter().any(|e| e.reg_id == b),
            "错误的实例撤回后第二条仍在"
        );
    }

    #[test]
    fn unregister_one_pending_keeps_the_other() {
        let reg = Registry::new();
        let (_mock, slot) = mock_slot("a");
        let dropped = reg
            .register(slot.id(), iface("test.echo/alpha@1.0.0"), attrs(&[]))
            .unwrap();
        let kept = reg
            .register(slot.id(), iface("test.echo/beta@1.0.0"), attrs(&[]))
            .unwrap();
        assert_eq!(reg.pending_count(), 2);

        reg.unregister(slot.id(), dropped).unwrap();
        assert_eq!(reg.pending_count(), 1, "另一条待发布记录还在");

        assert_eq!(reg.publish(&slot), 1);
        assert!(
            reg.list().iter().all(|e| e.reg_id != dropped),
            "列表不返回被撤回的那条"
        );
        assert!(
            reg.lookup_all(&query(&fp(), "test.echo/alpha@^1", ""))
                .is_empty(),
            "查找不返回被撤回的那条"
        );
        assert_eq!(
            reg.lookup_one(&query(&fp(), "test.echo/beta@^1", ""))
                .unwrap()
                .reg_id,
            kept
        );
        assert_eq!(
            reg.unregister(slot.id(), dropped).unwrap_err().code,
            ErrorCode::NotFound,
            "发布之后再撤回同一注册号"
        );
    }

    #[test]
    fn unregister_last_pending_publishes_nothing() {
        let reg = Registry::new();
        let (_mock, slot) = mock_slot("a");
        let id = reg
            .register(slot.id(), iface("test.echo/echo@1.0.0"), attrs(&[]))
            .unwrap();
        reg.unregister(slot.id(), id).unwrap();
        assert_eq!(reg.pending_count(), 0);
        assert_eq!(reg.publish(&slot), 0, "最后一条待发布记录已被撤回");
    }

    #[test]
    fn unregister_pending_of_another_instance_is_not_found() {
        let reg = Registry::new();
        let (_owner, owner) = mock_slot("owner");
        let (_other, other) = mock_slot("other");
        let id = reg
            .register(owner.id(), iface("test.echo/echo@1.0.0"), attrs(&[]))
            .unwrap();

        assert_eq!(
            reg.unregister(other.id(), id).unwrap_err().code,
            ErrorCode::NotFound,
            "注册号只在另一个实例的待发布表里"
        );
        assert_eq!(reg.publish(&owner), 1, "原实例的这条记录仍能发布");
        assert_eq!(
            reg.lookup_one(&query(&fp(), "test.echo/echo@^1", ""))
                .unwrap()
                .reg_id,
            id
        );
    }

    #[tokio::test]
    async fn unregister_published_entry_emits_removed() {
        let reg = Registry::new();
        let (_mock, slot) = mock_slot("a");
        let id = reg
            .register(slot.id(), iface("test.echo/echo@1.0.0"), attrs(&[]))
            .unwrap();
        reg.publish(&slot);
        // 先订阅再撤回，否则 Removed 已经发出，接收端看不到。
        let mut rx = reg.watch();
        reg.unregister(slot.id(), id).unwrap();
        match rx.recv().await.unwrap() {
            RegistryEvent::Removed(entry) => assert_eq!(entry.reg_id, id),
            other => panic!("期望 Removed，实际是 {other:?}"),
        }
    }

    #[test]
    fn withdraw_drops_pending_registrations() {
        let reg = Registry::new();
        let (_mock, slot) = mock_slot("a");
        reg.register(slot.id(), iface("test.echo/echo@1.0.0"), attrs(&[]))
            .unwrap();
        reg.withdraw(slot.id());
        assert_eq!(reg.publish(&slot), 0, "待发布的注册已被丢弃");
    }

    #[test]
    fn existing_snapshot_is_unaffected_by_later_changes() {
        let reg = Registry::new();
        let a = provider(&reg, "a", "1.0.0", &[]);
        let before = reg.list();
        reg.withdraw(a.id());
        provider(&reg, "b", "1.0.0", &[]);
        assert_eq!(before.len(), 1);
        assert_eq!(before[0].plugin.name, "a", "旧快照保持不变");
    }

    #[tokio::test]
    async fn watch_reports_added_and_removed() {
        let reg = Registry::new();
        let mut rx = reg.watch();
        let a = provider(&reg, "a", "1.0.0", &[]);
        reg.withdraw(a.id());
        match rx.recv().await.unwrap() {
            RegistryEvent::Added(e) => assert_eq!(e.plugin.name, "a"),
            other => panic!("期望 Added，实际是 {other:?}"),
        }
        match rx.recv().await.unwrap() {
            RegistryEvent::Removed(e) => assert_eq!(e.plugin.name, "a"),
            other => panic!("期望 Removed，实际是 {other:?}"),
        }
    }

    #[tokio::test]
    async fn service_set_is_live_and_filters_events_by_query() {
        let reg = Arc::new(Registry::new());
        let set = ServiceSet::new(reg.clone(), query(&fp(), "test.echo/echo@^1", "vendor=x"));
        assert!(set.members().is_empty(), "集合初始可以为空");
        let mut watch = set.watch();

        provider(&reg, "ignored", "1.0.0", &[("vendor", "y")]);
        let a = provider(&reg, "a", "1.0.0", &[("vendor", "x")]);
        match watch.next().await.unwrap() {
            RegistryEvent::Added(e) => assert_eq!(e.plugin.name, "a", "不匹配的事件被过滤"),
            other => panic!("期望 Added，实际是 {other:?}"),
        }
        let snapshot = set.members();
        assert_eq!(snapshot.len(), 1);

        reg.withdraw(a.id());
        match watch.next().await.unwrap() {
            RegistryEvent::Removed(e) => assert_eq!(e.plugin.name, "a"),
            other => panic!("期望 Removed，实际是 {other:?}"),
        }
        assert!(set.members().is_empty());
        assert_eq!(snapshot.len(), 1, "已取得的快照不受影响");
    }

    #[test]
    fn contract_attributes_are_accepted_but_never_stored() {
        let reg = Registry::new();
        let fingerprint = "ab".repeat(32);
        let slot = provider(
            &reg,
            "a",
            "1.0.0",
            &[
                ("zpf.fingerprint", fingerprint.as_str()),
                ("zpf.contract-tree", "{}"),
                ("vendor", "x"),
            ],
        );
        let entry = reg.list().remove(0);
        assert_eq!(entry.instance_id(), slot.id());
        assert!(
            !entry.attrs.contains_key("zpf.fingerprint"),
            "{:?}",
            entry.attrs
        );
        assert!(
            !entry.attrs.contains_key("zpf.contract-tree"),
            "{:?}",
            entry.attrs
        );
        assert_eq!(entry.attrs["vendor"], "x");
    }

    #[test]
    fn malformed_fingerprint_is_rejected_by_the_registry_too() {
        let reg = Registry::new();
        let id = InstanceId::next();
        for value in ["", "ABCD", &"g".repeat(64), &"a".repeat(63)] {
            let err = reg
                .register(
                    id,
                    iface("test.echo/echo@1.0.0"),
                    attrs(&[("zpf.fingerprint", value)]),
                )
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidArgument, "`{value}`");
        }
        assert_eq!(reg.pending_count(), 0);
    }
}
