//! `Kernel` 门面与生命周期编排（04 章第 1、3、4 节）。
//!
//! - **启动**：先把每个插件从 `Discovered` 推进到 `Resolved`（依赖或加载器不满足的直接 `Failed`），
//!   再按依赖图的拓扑分层逐层并行启动（装入、`init`、`start`）。一层全部结束后，
//!   这一层成功的插件按节点序依次发布能力并进入 `Active`，所以 `lookup-one` 的“先激活者优先”
//!   在多次运行之间是确定的。
//!   某个插件失败时，只有**必须依赖**它的下游被跳过（停在 `Resolved` 并记录原因）：
//!   必需的能力依赖只在存活的提供者少于 `min` 个时才阻塞，无关插件照常启动。
//! - **停止**：按分层逆序并行。每个插件先从注册表移除能力，再排空在途调用（超时则取消），
//!   然后调用 `stop`，最后卸载实例并回收句柄。
//! - **故障**：提供者返回 fatal 的 `PluginFault` 时，路由通知这里把它从 `Active` 标记为 `Failed`。
//!   重启策略在 M5。
//!
//! `start` 与 `shutdown` 把编排放到独立的任务里执行：调用方丢弃它们返回的 Future 不会让
//! 编排停在半途。持有 [`Kernel`] 的一方在退出前必须调用 [`Kernel::shutdown`]，
//! 丢弃 `Kernel` 本身不会停止插件。
//!
//! 每次状态迁移都会通过 [`Kernel::subscribe`] 广播一个 [`LifecycleEvent`]。

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use tokio::sync::{broadcast, mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;

use crate::acl;
use crate::cbor_wire;
use crate::contract::{ContractRegistry, NoContracts};
use crate::error::{ErrorCode, Result, ZpfError};
use crate::ext::{ExtRegistry, FailPolicy, HookMode, HookPointSpec, SubscriptionSpec};
use crate::ext_svc::ExtSystemService;
use crate::grants::{effective_permissions_toml, paths_for, KernelPermissions};
use crate::graph::{Graph, GraphError};
use crate::host::{HostCtx, PluginFactory};
use crate::ids::{short_fingerprint, InterfaceId, InterfaceReq, PluginId};
use crate::instance::{Call, Instance, Reply};
use crate::lifecycle_svc::LifecycleSystemService;
use crate::loader::LoaderTable;
use crate::loopback::{LoopbackApprover, LoopbackController};
use crate::manifest::{ActivationMode, FailPolicyDecl, HookModeDecl, LoaderKind, Manifest, When};
use crate::profile::{AppProfile, PluginRequest};
use crate::registry::Registry;
use crate::registry_svc::RegistrySystemService;
use crate::resolve::{resolve, ResolvedPlugin};
use crate::router::{Caller, Router};
use crate::scope::ScopeTree;
use crate::scope_svc::ScopeSystemService;
use crate::security::SecurityPolicy;
use crate::selector::Selector;
use crate::slot::{DrainOutcome, InstanceId, InstanceSlot, PluginLimits};
use crate::source::{dir_from_spec, Candidate, DirSource};
use crate::state::{LifecycleEvent, PluginState, StateMachine};
use crate::stream::{StreamEnd, StreamLimits};
use crate::tty_svc::{TtyEvent, TtyHub, TtySize, TtySystemService};

const EVENT_CAPACITY: usize = 1024;
const FAULT_REASON: &str = "运行期故障: 提供者返回了 PluginFault";
const SYNTHETIC_HOST_MANIFEST: &str = "schema = 1\n[plugin]\nname = \"zpf.host\"\nversion = \"1.0.0\"\npublisher = \"ed25519:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n[runtime]\nloader = \"none\"\n";
/// 有状态蓝绿热升级切换窗口排队上限（04 章第 6.2 节默认 5 秒）。
const DEFAULT_SWITCH_TIMEOUT: Duration = Duration::from_secs(5);
/// 有状态升级 `export_state` / `import_state` 默认超时（04 章第 2 节默认 10 秒）。
const STATE_TRANSFER_TIMEOUT: Duration = Duration::from_secs(10);
/// 故障自动重启统计时间窗口（04 章第 8 节默认 5 分钟）。
const RESTART_WINDOW: Duration = Duration::from_secs(300);
/// 默认单窗口最大自动重启次数。
const DEFAULT_MAX_RESTARTS: u32 = 5;

pub(crate) type KernelInnerHandle = Inner;

/// 运行期卸载策略（04 章第 4.2 节）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnloadPolicy {
    /// 存在活跃硬依赖方时拒绝卸载并返回依赖方列表（默认）。
    Block,
    /// 递归先停止并卸载全部活跃硬依赖下游，再卸载目标插件。
    Cascade,
    /// 存在活跃硬依赖方时拒绝卸载；能力依赖方自动分离。
    Detach,
}

/// 运行期授权调整结果（ADR-016）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantOutcome {
    /// 目标运行时支持在线生效，新授权已原地应用。
    Applied,
    /// 新授权已保存，需要重启目标插件后生效。
    RestartRequired,
}

/// 安全与管理审计事件（07 章第 7 节，对应 `zpf:kernel/types.audit-event`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditEvent {
    TrustDecision(String),
    EffectivePermissions(String),
    AclDenied(String),
    ManagementOp(String),
    GrantsUpdated(String),
    HandleTransferred(String),
    DangerousOption(String),
    LoopbackCapture(String),
}

/// 运行期包获取与解包钩子：允许上层宿主（如 `zpf-cli` 或示例宿主）在不破坏微内核依赖闭包的前提下，
/// 将 `.zpk` 验签解包、CAS 入库或签名目录索引接入 `lifecycle.install` / `lifecycle.upgrade`。
pub trait RuntimePackageResolver: Send + Sync {
    /// 将 `spec` 解析为本地已校验的插件根目录路径；返回 `Ok(None)` 时交由内核内置目录/`dir:` 来源逻辑处理。
    fn resolve_package_dir(&self, spec: &str) -> Result<Option<PathBuf>>;
}

#[derive(Clone)]
pub(crate) struct RuntimeInstallContext {
    pub(crate) profile: AppProfile,
    pub(crate) config_dir: PathBuf,
    pub(crate) static_plugins: Vec<&'static zpf_abi::StaticPlugin>,
}

fn compat_slot_key(v: &semver::Version) -> (u8, u64) {
    if v.major >= 1 {
        (1, v.major)
    } else if v.minor >= 1 {
        (2, v.minor)
    } else {
        (3, v.patch)
    }
}

/// 一个待启动的插件：清单、启动配置，以及装入后的构造入口。
#[derive(Clone)]
pub struct PluginSpec {
    pub manifest: Manifest,
    pub config: Bytes,
    /// `loader = "none"` 的只有契约的包没有代码，不需要工厂
    pub factory: Option<Arc<dyn PluginFactory>>,
    /// 单插件并发/载荷/默认超时限额覆盖；`None` 时采用 [`KernelConfig::plugin_limits`]
    pub limits: Option<PluginLimits>,
    /// 内核级生效权限（`kernel.manage`、`host.stdio`、`host.tty`、`hooks.*`）
    pub kernel_perms: KernelPermissions,
    /// 仅由受信任宿主代码为官方 `zpf.loopback` 宿主侧插件置位，外部动态加载不会自动启用。
    pub(crate) is_loopback_provider: bool,
}

impl PluginSpec {
    pub fn new(manifest: Manifest, factory: Arc<dyn PluginFactory>) -> Self {
        Self {
            manifest,
            config: Bytes::new(),
            factory: Some(factory),
            limits: None,
            kernel_perms: KernelPermissions::default(),
            is_loopback_provider: false,
        }
    }

    /// 只有契约、没有代码的包。
    pub fn contract_only(manifest: Manifest) -> Self {
        Self {
            manifest,
            config: Bytes::new(),
            factory: None,
            limits: None,
            kernel_perms: KernelPermissions::default(),
            is_loopback_provider: false,
        }
    }

    pub fn with_config(mut self, config: Bytes) -> Self {
        self.config = config;
        self
    }

    pub fn with_limits(mut self, limits: PluginLimits) -> Self {
        self.limits = Some(limits);
        self
    }

    pub fn with_kernel_permissions(mut self, perms: KernelPermissions) -> Self {
        self.kernel_perms = perms;
        self
    }

    /// 宿主专用：标记该插件为受信任的官方 `zpf.loopback` 宿主侧提供者（ADR-021）。
    ///
    /// 外部动态加载或普通插件即使在清单中声明 `name = "zpf.loopback"` 也不会获得该标记；
    /// 内核仅在 `is_loopback_provider && manifest.plugin.name == "zpf.loopback"` 同时成立时，
    /// 才允许其 `HostCtx` 调用回环门禁、读取生效安全模式或写入回环审计。
    pub fn with_loopback_provider(mut self) -> Self {
        self.is_loopback_provider = true;
        self
    }
}

#[derive(Debug, Clone)]
pub struct KernelConfig {
    /// 排空在途调用的默认等待时长，可被清单的 `[runtime.lifecycle] drain_timeout` 覆盖
    pub drain_timeout: Duration,
    /// 排空超时、发出取消之后的宽限期
    pub drain_grace: Duration,
    /// `init`、`start`、`stop` 以及装入的超时
    pub callback_timeout: Duration,
    pub limits: StreamLimits,
    /// 插件实例默认并发、一元载荷与默认 deadline 限额（可被 `PluginSpec::limits` 按插件覆盖）
    pub plugin_limits: PluginLimits,
    /// 宿主预置的公共契约包名集合；ACL 校验通过后将这些包的 `publisher` 归一化为空串，使 `schema = 1` 与 `schema = 2` 插件共享同一命名空间。
    pub host_contract_packages: BTreeSet<String>,
}

impl Default for KernelConfig {
    fn default() -> Self {
        Self {
            drain_timeout: Duration::from_secs(30),
            drain_grace: Duration::from_secs(2),
            callback_timeout: Duration::from_secs(30),
            limits: StreamLimits::default(),
            plugin_limits: PluginLimits::default(),
            host_contract_packages: BTreeSet::new(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum KernelError {
    #[error("重复的插件 {0}")]
    Duplicate(String),
    #[error(transparent)]
    Cycle(#[from] GraphError),
}

/// 某个插件当前的状态与最近一次原因，用于诊断。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginStatus {
    pub name: String,
    pub state: PluginState,
    pub reason: Option<String>,
}

#[derive(Default)]
pub struct KernelBuilder {
    config: KernelConfig,
    plugins: Vec<PluginSpec>,
    rejected: Vec<(String, String)>,
    contracts: Option<Arc<dyn ContractRegistry>>,
    host_requires: Vec<(String, InterfaceReq)>,
    install_ctx: Option<RuntimeInstallContext>,
    package_resolver: Option<Arc<dyn RuntimePackageResolver>>,
    security_policy: Option<SecurityPolicy>,
    loopback_approver: Option<Arc<dyn LoopbackApprover>>,
}

impl KernelBuilder {
    pub fn config(mut self, config: KernelConfig) -> Self {
        self.config = config;
        self
    }

    pub fn plugin(mut self, spec: PluginSpec) -> Self {
        self.plugins.push(spec);
        self
    }

    /// 设置注册时校验契约指纹用的 [`ContractRegistry`]；不设置时用 [`NoContracts`]（不校验）。
    pub fn contracts(mut self, contracts: Arc<dyn ContractRegistry>) -> Self {
        self.contracts = Some(contracts);
        self
    }

    /// 设置嵌入式宿主 `Kernel::host_context()` 允许查找的接口列表（对应应用配置 `[host].requires`）。
    pub fn with_host_requires(mut self, host_requires: Vec<(String, InterfaceReq)>) -> Self {
        self.host_requires = host_requires;
        self
    }

    /// 注入运行期包获取与解包钩子（例如验证 `.zpk` 签名并解包到 CAS）。
    pub fn with_package_resolver(mut self, resolver: Arc<dyn RuntimePackageResolver>) -> Self {
        self.package_resolver = Some(resolver);
        self
    }

    /// 设置内核生效安全策略（未设置时默认 `SecurityPolicy::permissive_default()`）。
    pub fn with_security_policy(mut self, policy: SecurityPolicy) -> Self {
        self.security_policy = Some(policy);
        self
    }

    /// 注册宿主侧一次性回环捕获审批回调（`permissive` 模式下每次打开监听必经此回调确认，ADR-021）。
    pub fn with_loopback_approver(mut self, approver: Arc<dyn LoopbackApprover>) -> Self {
        self.loopback_approver = Some(approver);
        self
    }

    pub(crate) fn with_install_context(mut self, ctx: RuntimeInstallContext) -> Self {
        self.install_ctx = Some(ctx);
        self
    }

    /// 登记一个在装入前就失败的插件（例如清单校验失败、找不到动态库）。
    /// 它不参与启动，但会作为 `Failed` 出现在事件和状态里。
    pub fn reject(mut self, name: impl Into<String>, reason: impl Into<String>) -> Self {
        self.rejected.push((name.into(), reason.into()));
        self
    }

    /// 构建依赖图。有环或有同一兼容主版本槽位的重复插件时拒绝，不会启动任何东西。
    ///
    /// 必须在 tokio 运行时内调用。路由在这里捕获 `Handle::try_current()`，
    /// 供最后一份 `own` 引用丢弃时发送 `$release`。不在运行时内创建时，
    /// `$release` 只记一条 `tracing::debug!`，不会发给提供者。
    pub fn build(self) -> std::result::Result<Kernel, KernelError> {
        let mut seen = HashSet::new();
        for spec in &self.plugins {
            let id = spec.manifest.identity();
            let compat = compat_slot_key(&id.version);
            if !seen.insert((id.publisher.clone(), id.name.clone(), compat)) {
                return Err(KernelError::Duplicate(id.to_string()));
            }
        }
        let manifests: Vec<&Manifest> = self.plugins.iter().map(|s| &s.manifest).collect();
        let graph = Graph::build(&manifests);
        let layers = graph.layers()?;
        let mut unsatisfied: BTreeMap<usize, String> = BTreeMap::new();
        for u in &graph.unsatisfied {
            unsatisfied
                .entry(u.node)
                .and_modify(|m| {
                    m.push('；');
                    m.push_str(&u.message);
                })
                .or_insert_with(|| u.message.clone());
        }

        let registry = Arc::new(Registry::new());
        let loaders = Arc::new(LoaderTable::new());
        let scopes = Arc::new(ScopeTree::new(registry.clone()));
        let (fault_tx, fault_rx) = mpsc::unbounded_channel();
        let router = Arc::new(Router::new(registry.clone(), self.config.limits, fault_tx));
        let default_plugin_limits = self.config.plugin_limits;
        let nodes: Vec<Arc<Node>> = self
            .plugins
            .into_iter()
            .map(|spec| Arc::new(Node::from_spec(spec, default_plugin_limits)))
            .collect();
        let mut rejected = Vec::new();
        let mut rejected_events = Vec::new();
        for (name, reason) in self.rejected {
            let (machine, event) = StateMachine::failed_on_arrival(name, reason.clone());
            rejected.push((machine, reason));
            rejected_events.push(event);
        }
        let synthetic_manifest = Arc::new(
            Manifest::parse(SYNTHETIC_HOST_MANIFEST, "<synthetic-host>")
                .expect("内置合成宿主清单合法"),
        );
        let (events, _) = broadcast::channel(EVENT_CAPACITY);
        let (audit_events, _) = broadcast::channel(EVENT_CAPACITY);
        router.set_audit_sender(audit_events.clone());
        let ext_audit_tx = audit_events.clone();
        let ext = Arc::new(ExtRegistry::new(
            router.clone(),
            scopes.clone(),
            Some(Arc::new(move |ev| {
                let _ = ext_audit_tx.send(ev);
            })),
        ));
        let host_contract_packages = Arc::new(self.config.host_contract_packages.clone());
        let policy = self
            .security_policy
            .unwrap_or_else(SecurityPolicy::permissive_default);
        let inner = Arc::new(Inner {
            cfg: self.config,
            registry,
            router,
            contracts: self.contracts.unwrap_or_else(|| Arc::new(NoContracts)),
            loaders,
            ext,
            scopes,
            host_requires: Arc::new(self.host_requires),
            host_contract_packages,
            synthetic_manifest,
            host_instance_id: InstanceId::next(),
            kernel_instance_id: InstanceId::next(),
            security_policy: policy.clone(),
            loopback_controller: OnceLock::new(),
            stdio_owner: Mutex::new(None),
            tty_owner: Mutex::new(None),
            tty_hub: TtyHub::new(),
            nodes: RwLock::new(nodes),
            graph,
            layers,
            unsatisfied,
            events,
            audit_events,
            rejected,
            rejected_events: Mutex::new(rejected_events),
            fault_rx: Mutex::new(Some(fault_rx)),
            fault_task: Mutex::new(None),
            phase: tokio::sync::Mutex::new(Phase::NotStarted),
            mgmt_lock: tokio::sync::Mutex::new(()),
            install_ctx: Mutex::new(self.install_ctx),
            package_resolver: self.package_resolver,
            staged_specs: Mutex::new(HashMap::new()),
            builtin_lifecycle_slot: OnceLock::new(),
            builtin_registry_slot: OnceLock::new(),
            builtin_tty_slot: OnceLock::new(),
            builtin_scope_slot: OnceLock::new(),
            builtin_ext_slot: OnceLock::new(),
        });
        let _ = inner
            .loopback_controller
            .set(Arc::new(LoopbackController::new(
                Arc::downgrade(&inner),
                policy,
                self.loopback_approver,
            )));

        let kernel_plugin_id = PluginId {
            name: "zpf.kernel".to_string(),
            version: semver::Version::new(1, 0, 0),
            publisher: String::new(),
        };
        let builtin_limits = PluginLimits {
            default_deadline: None,
            ..inner.cfg.plugin_limits
        };

        let lifecycle_svc = Arc::new(LifecycleSystemService {
            inner: Arc::downgrade(&inner),
        });
        let lifecycle_slot = InstanceSlot::with_limits(
            InstanceId::next(),
            kernel_plugin_id.clone(),
            lifecycle_svc,
            builtin_limits,
        );
        inner.router.attach_slot(&lifecycle_slot);
        inner.router.mark_kernel_builtin(lifecycle_slot.id());
        inner.registry.register_builtin(
            &lifecycle_slot,
            InterfaceId::parse("zpf.kernel/lifecycle@1.0.0").expect("内置接口标识必须合法"),
        );
        let _ = inner.builtin_lifecycle_slot.set(lifecycle_slot);

        let registry_svc = Arc::new(RegistrySystemService::new(Arc::downgrade(&inner)));
        let registry_slot = InstanceSlot::with_limits(
            InstanceId::next(),
            kernel_plugin_id.clone(),
            registry_svc,
            builtin_limits,
        );
        inner.router.attach_slot(&registry_slot);
        inner.router.mark_kernel_builtin(registry_slot.id());
        inner.registry.register_builtin(
            &registry_slot,
            InterfaceId::parse("zpf.kernel/registry@1.0.0").expect("内置接口标识必须合法"),
        );
        let _ = inner.builtin_registry_slot.set(registry_slot);

        let tty_svc = Arc::new(TtySystemService {
            inner: Arc::downgrade(&inner),
        });
        let tty_slot = InstanceSlot::with_limits(
            InstanceId::next(),
            kernel_plugin_id,
            tty_svc,
            builtin_limits,
        );
        inner.router.attach_slot(&tty_slot);
        inner.router.mark_kernel_builtin(tty_slot.id());
        inner.registry.register_builtin(
            &tty_slot,
            InterfaceId::parse("zpf.kernel/tty@1.0.0").expect("内置接口标识必须合法"),
        );
        let _ = inner.builtin_tty_slot.set(tty_slot);

        let kernel_plugin_id_v2 = PluginId {
            name: "zpf.kernel".to_string(),
            version: semver::Version::new(2, 0, 0),
            publisher: String::new(),
        };

        let scope_svc = Arc::new(ScopeSystemService::new(Arc::downgrade(&inner)));
        let scope_slot = InstanceSlot::with_limits(
            InstanceId::next(),
            kernel_plugin_id_v2.clone(),
            scope_svc,
            builtin_limits,
        );
        inner.router.attach_slot(&scope_slot);
        inner.router.mark_kernel_builtin(scope_slot.id());
        inner.registry.register_builtin(
            &scope_slot,
            InterfaceId::parse("zpf.kernel/scope@2.0.0").expect("内置接口标识必须合法"),
        );
        let _ = inner.builtin_scope_slot.set(scope_slot);

        let ext_svc = Arc::new(ExtSystemService::new(Arc::downgrade(&inner)));
        let ext_slot = InstanceSlot::with_limits(
            InstanceId::next(),
            kernel_plugin_id_v2,
            ext_svc,
            builtin_limits,
        );
        inner.router.attach_slot(&ext_slot);
        inner.router.mark_kernel_builtin(ext_slot.id());
        inner.registry.register_builtin(
            &ext_slot,
            InterfaceId::parse("zpf.kernel/ext@2.0.0").expect("内置接口标识必须合法"),
        );
        let _ = inner.builtin_ext_slot.set(ext_slot);

        Ok(Kernel { inner })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    NotStarted,
    Running,
    Stopped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RestartMode {
    Never,
    OnFailure,
    Always,
}

struct NodeRuntime {
    instance_id: InstanceId,
    machine: StateMachine,
    reason: Option<String>,
    slot: Option<Arc<InstanceSlot>>,
    lazy: Option<Arc<LazyInstance>>,
    /// 在 `Loaded`/`Initialized` 期间收到的 `PluginFault`，进入 `Active` 后立刻处理
    fault_pending: bool,
    /// 已通过 `upgrade` 或重装退役的历史节点，不再出现在 `status()` 或活跃节点查找中
    retired: bool,
    /// 统计窗口内的自动重启时间戳
    restart_timestamps: Vec<Instant>,
    /// 递增代次：用于作废旧的后台退避重启定时任务
    restart_generation: u64,
}

pub(crate) struct Node {
    pub(crate) manifest: Arc<Manifest>,
    config: Bytes,
    factory: Option<Arc<dyn PluginFactory>>,
    limits: PluginLimits,
    kernel_perms: KernelPermissions,
    is_loopback_provider: bool,
    pending_grants: Mutex<Option<Bytes>>,
    runtime: Mutex<NodeRuntime>,
}

impl Node {
    fn from_spec(spec: PluginSpec, default_limits: PluginLimits) -> Self {
        let name = spec.manifest.plugin.name.clone();
        Self {
            manifest: Arc::new(spec.manifest),
            config: spec.config,
            factory: spec.factory,
            limits: spec.limits.unwrap_or(default_limits),
            kernel_perms: spec.kernel_perms,
            is_loopback_provider: spec.is_loopback_provider,
            pending_grants: Mutex::new(None),
            runtime: Mutex::new(NodeRuntime {
                instance_id: InstanceId::next(),
                machine: StateMachine::new(name),
                reason: None,
                slot: None,
                lazy: None,
                fault_pending: false,
                retired: false,
                restart_timestamps: Vec::new(),
                restart_generation: 0,
            }),
        }
    }

    pub(crate) fn instance_id(&self) -> InstanceId {
        self.runtime.lock().unwrap().instance_id
    }
}

pub(crate) struct Inner {
    cfg: KernelConfig,
    registry: Arc<Registry>,
    router: Arc<Router>,
    contracts: Arc<dyn ContractRegistry>,
    loaders: Arc<LoaderTable>,
    ext: Arc<ExtRegistry>,
    scopes: Arc<ScopeTree>,
    host_requires: Arc<Vec<(String, InterfaceReq)>>,
    host_contract_packages: Arc<BTreeSet<String>>,
    synthetic_manifest: Arc<Manifest>,
    host_instance_id: InstanceId,
    kernel_instance_id: InstanceId,
    security_policy: SecurityPolicy,
    loopback_controller: OnceLock<Arc<LoopbackController>>,
    stdio_owner: Mutex<Option<(InstanceId, String)>>,
    tty_owner: Mutex<Option<(InstanceId, String)>>,
    tty_hub: TtyHub,
    pub(crate) nodes: RwLock<Vec<Arc<Node>>>,
    graph: Graph,
    layers: Vec<Vec<usize>>,
    unsatisfied: BTreeMap<usize, String>,
    events: broadcast::Sender<LifecycleEvent>,
    audit_events: broadcast::Sender<AuditEvent>,
    rejected: Vec<(StateMachine, String)>,
    rejected_events: Mutex<Vec<LifecycleEvent>>,
    fault_rx: Mutex<Option<mpsc::UnboundedReceiver<InstanceId>>>,
    fault_task: Mutex<Option<JoinHandle<()>>>,
    /// 同时充当串行化 `start` 与 `shutdown` 的锁
    phase: tokio::sync::Mutex<Phase>,
    /// 串行化运行期动态管理操作（`install` / `unload` / `upgrade` / `restart` / `update-grants`）
    mgmt_lock: tokio::sync::Mutex<()>,
    install_ctx: Mutex<Option<RuntimeInstallContext>>,
    package_resolver: Option<Arc<dyn RuntimePackageResolver>>,
    staged_specs: Mutex<HashMap<String, PluginSpec>>,
    builtin_lifecycle_slot: OnceLock<Arc<InstanceSlot>>,
    builtin_registry_slot: OnceLock<Arc<InstanceSlot>>,
    builtin_tty_slot: OnceLock<Arc<InstanceSlot>>,
    builtin_scope_slot: OnceLock<Arc<InstanceSlot>>,
    builtin_ext_slot: OnceLock<Arc<InstanceSlot>>,
}

#[derive(Clone)]
pub struct Kernel {
    inner: Arc<Inner>,
}

impl Kernel {
    pub fn builder() -> KernelBuilder {
        KernelBuilder::default()
    }

    /// 订阅生命周期事件。要看到启动期的全部事件，需要在 [`Kernel::start`] 之前订阅。
    pub fn subscribe(&self) -> broadcast::Receiver<LifecycleEvent> {
        self.inner.events.subscribe()
    }

    /// 订阅安全与管理审计事件（对应 `zpf.kernel/lifecycle.audit`）。
    pub fn subscribe_audit(&self) -> broadcast::Receiver<AuditEvent> {
        self.inner.audit_events.subscribe()
    }

    pub fn registry(&self) -> &Arc<Registry> {
        &self.inner.registry
    }

    /// 获取内核级动态扩展与 HookBus 注册表（`zpf.kernel/ext@2.0.0`）。
    pub fn ext(&self) -> &Arc<ExtRegistry> {
        &self.inner.ext
    }

    /// 获取内核层级效应作用域树（`zpf.kernel/scope@2.0.0`）。
    pub fn scopes(&self) -> &Arc<ScopeTree> {
        &self.inner.scopes
    }

    /// 获取当前内核生效的安全策略。
    pub fn security_policy(&self) -> &SecurityPolicy {
        &self.inner.security_policy
    }

    /// 当前持有 `host.tty` 独占权限的活跃插件名称。
    pub fn tty_owner(&self) -> Option<String> {
        self.inner
            .tty_owner
            .lock()
            .unwrap()
            .as_ref()
            .map(|(_, name)| name.clone())
    }

    /// 当前宿主记录的终端尺寸。
    pub fn tty_size(&self) -> TtySize {
        self.inner.tty_hub.size()
    }

    /// 通知终端窗口尺寸变化（例如宿主捕获到 `SIGWINCH`），向 `host.tty` 持有插件推送 `resize` 事件。
    pub fn notify_tty_resize(&self, cols: u16, rows: u16) {
        self.inner.tty_hub.notify_resize(cols, rows);
    }

    /// 向 `host.tty` 持有插件转发终端中断信号（例如 `SIGINT` / Ctrl-C）。
    pub fn notify_tty_interrupt(&self) {
        self.inner.tty_hub.notify_event(TtyEvent::Interrupt);
    }

    /// 向 `host.tty` 持有插件转发终端挂断信号（例如 `SIGHUP`）。
    pub fn notify_tty_hangup(&self) {
        self.inner.tty_hub.notify_event(TtyEvent::Hangup);
    }

    /// 预登记一个运行期可按 `locator` 动态安装或热升级的 [`PluginSpec`]（供嵌入式宿主与测试使用）。
    pub fn stage_runtime_spec(&self, locator: impl Into<String>, spec: PluginSpec) {
        self.inner
            .staged_specs
            .lock()
            .unwrap()
            .insert(locator.into(), spec);
    }

    /// 获取嵌入式宿主的受控调用上下文（受应用配置 `[host].requires` 约束，02 章第 3 节 & 07 章第 4 节）。
    pub fn host_context(&self) -> HostCtx {
        HostCtx::new(
            Caller {
                plugin: PluginId {
                    name: "host".to_string(),
                    version: semver::Version::new(1, 0, 0),
                    publisher: String::new(),
                },
                instance: self.inner.host_instance_id,
            },
            self.inner.synthetic_manifest.clone(),
            self.inner.registry.clone(),
            self.inner.router.clone(),
        )
        .with_host_requires(self.inner.host_requires.clone())
        .with_host_contract_packages(self.inner.host_contract_packages.clone())
        .with_kernel_permissions(KernelPermissions::default())
        .with_contracts(self.inner.contracts.clone())
        .with_loaders(self.inner.loaders.clone())
        .with_loopback_controller(self.inner.loopback_controller())
    }

    /// 获取内核自身内部特权上下文（唯一允许查找与调用 `zpf.kernel/loader`、`zpf.kernel/source`、`zpf.kernel/hook-handler` 的上下文，07 章第 4 节）。
    pub fn kernel_internal_context(&self) -> HostCtx {
        HostCtx::new(
            Caller {
                plugin: PluginId {
                    name: "zpf.kernel".to_string(),
                    version: semver::Version::new(1, 0, 0),
                    publisher: String::new(),
                },
                instance: self.inner.kernel_instance_id,
            },
            self.inner.synthetic_manifest.clone(),
            self.inner.registry.clone(),
            self.inner.router.clone(),
        )
        .into_kernel_internal()
        .with_host_contract_packages(self.inner.host_contract_packages.clone())
        .with_contracts(self.inner.contracts.clone())
        .with_loaders(self.inner.loaders.clone())
        .with_loopback_controller(self.inner.loopback_controller())
    }

    pub fn state(&self, name: &str) -> Option<PluginState> {
        self.status()
            .into_iter()
            .find(|s| s.name == name)
            .map(|s| s.state)
    }

    /// 全部未退役插件的状态，先是参与运行的插件（按节点序），然后是被拒绝的插件。
    pub fn status(&self) -> Vec<PluginStatus> {
        self.inner.status_snapshot()
    }

    /// 运行期动态安装插件（04 章第 5 节）。
    pub async fn install(&self, spec: &str) -> Result<()> {
        self.inner.runtime_install("host", spec).await
    }

    /// 直接以 [`PluginSpec`] 在运行期动态安装插件。
    pub async fn install_spec(&self, spec: PluginSpec) -> Result<()> {
        self.inner.runtime_install_specs("host", vec![spec]).await
    }

    /// 运行期卸载插件（04 章第 4.2 节）。
    pub async fn unload(&self, plugin: &str, policy: UnloadPolicy) -> Result<()> {
        self.inner.runtime_unload("host", plugin, policy).await
    }

    /// 运行期同兼容主版本蓝绿热升级（04 章第 6 节）。
    pub async fn upgrade(&self, plugin: &str, spec: &str) -> Result<()> {
        self.inner.runtime_upgrade("host", plugin, spec).await
    }

    /// 直接以 [`PluginSpec`] 执行蓝绿热升级。
    pub async fn upgrade_with_spec(&self, plugin: &str, spec: PluginSpec) -> Result<()> {
        self.inner
            .runtime_upgrade_with_spec("host", plugin, spec)
            .await
    }

    /// 手动重启插件（04 章第 8 节）。
    pub async fn restart(&self, plugin: &str) -> Result<()> {
        self.inner.runtime_restart("host", plugin).await
    }

    /// 运行期在线调整目标插件的权限授予（ADR-016）。
    pub async fn update_grants(&self, plugin: &str, grants: Bytes) -> Result<GrantOutcome> {
        self.inner
            .runtime_update_grants_from_caller("host", plugin, grants)
            .await
    }

    /// 启动全部插件。只能调用一次。单个插件失败不会让它返回错误，请用 [`Kernel::status`] 查看。
    ///
    /// 编排在独立任务里进行，丢弃这个 Future 不会中断启动。
    pub async fn start(&self) -> Result<()> {
        let inner = self.inner.clone();
        tokio::spawn(async move { inner.run_start().await })
            .await
            .unwrap_or_else(|e| {
                Err(ZpfError::new(
                    ErrorCode::Internal,
                    format!("启动编排任务异常: {e}"),
                ))
            })
    }

    /// 按依赖逆序停止全部插件。内核没有启动，或已经停止时什么也不做。
    ///
    /// 编排在独立任务里进行，丢弃这个 Future 不会中断停止。
    pub async fn shutdown(&self) {
        let inner = self.inner.clone();
        if let Err(e) = tokio::spawn(async move { inner.run_shutdown().await }).await {
            tracing::error!("停止编排任务异常: {e}");
        }
    }
}

impl Inner {
    pub(crate) fn router(&self) -> &Arc<Router> {
        &self.router
    }

    pub(crate) fn registry(&self) -> &Arc<Registry> {
        &self.registry
    }

    pub(crate) fn builtin_registry_slot(&self) -> Result<Arc<InstanceSlot>> {
        self.builtin_registry_slot
            .get()
            .cloned()
            .ok_or_else(|| ZpfError::new(ErrorCode::Internal, "内置 registry 服务槽位未初始化"))
    }

    pub(crate) fn scopes(&self) -> &Arc<ScopeTree> {
        &self.scopes
    }

    pub(crate) fn ext(&self) -> &Arc<ExtRegistry> {
        &self.ext
    }

    pub(crate) fn loopback_controller(&self) -> Arc<LoopbackController> {
        self.loopback_controller
            .get()
            .expect("loopback_controller 已在 KernelBuilder::build 中初始化")
            .clone()
    }

    pub(crate) fn has_loopback_capture_permission(&self, caller: &PluginId) -> bool {
        if caller.name == "zpf.kernel" && caller.publisher.is_empty() {
            return true;
        }
        self.nodes_snapshot().into_iter().any(|node| {
            let rt = node.runtime.lock().unwrap();
            let state = rt.machine.state();
            // `PluginState` 无 `Starting` 变体，此处以 `Initialized | Active` 覆盖启动中与活跃态，
            // 排除 `Discovered` / `Resolved` / `Loaded` / `Stopping` / `Stopped` / `Unloaded` / `Failed`。
            node.manifest.identity() == *caller
                && !rt.retired
                && matches!(state, PluginState::Initialized | PluginState::Active)
                && node.kernel_perms.loopback_capture
        })
    }

    pub(crate) fn builtin_scope_slot(&self) -> Result<Arc<InstanceSlot>> {
        self.builtin_scope_slot
            .get()
            .cloned()
            .ok_or_else(|| ZpfError::new(ErrorCode::Internal, "内置 scope 服务槽位未初始化"))
    }

    pub(crate) fn builtin_ext_slot(&self) -> Result<Arc<InstanceSlot>> {
        self.builtin_ext_slot
            .get()
            .cloned()
            .ok_or_else(|| ZpfError::new(ErrorCode::Internal, "内置 ext 服务槽位未初始化"))
    }

    /// 按实例 ID 查找当前存活节点的槽位（供内置 `zpf.kernel/ext` 服务订阅回调使用）。
    pub(crate) fn node_slot_by_instance(&self, inst_id: InstanceId) -> Option<Arc<InstanceSlot>> {
        let nodes = self.nodes_snapshot();
        for node in nodes {
            let rt = node.runtime.lock().unwrap();
            if !rt.retired && rt.instance_id == inst_id {
                return rt.slot.clone();
            }
        }
        None
    }

    /// 根据入站调用元数据中的 `caller` 身份解析 `Caller`、生效 `KernelPermissions` 与是否内核内部上下文。
    pub(crate) fn caller_ext_context(
        &self,
        caller: Option<&PluginId>,
    ) -> Result<(Caller, KernelPermissions, bool)> {
        let Some(pid) = caller else {
            return Err(ZpfError::new(
                ErrorCode::PermissionDenied,
                "调用缺少可信的调用方身份标识",
            ));
        };
        if pid.name == "host" && pid.publisher.is_empty() {
            return Ok((
                Caller {
                    plugin: pid.clone(),
                    instance: self.host_instance_id,
                },
                KernelPermissions::full_host(),
                false,
            ));
        }
        if pid.name == "zpf.kernel" && pid.publisher.is_empty() {
            return Ok((
                Caller {
                    plugin: pid.clone(),
                    instance: self.kernel_instance_id,
                },
                KernelPermissions::full_host(),
                true,
            ));
        }
        let nodes = self.nodes_snapshot();
        for node in nodes {
            if node.manifest.identity() != *pid {
                continue;
            }
            let rt = node.runtime.lock().unwrap();
            if rt.retired {
                continue;
            }
            let inst_id = rt.instance_id;
            drop(rt);
            return Ok((
                Caller {
                    plugin: pid.clone(),
                    instance: inst_id,
                },
                node.kernel_perms.clone(),
                false,
            ));
        }
        Err(ZpfError::new(
            ErrorCode::Unavailable,
            format!("调用方插件 `{pid}` 当前不存在或已退役"),
        ))
    }

    /// 根据入站调用元数据中的 `caller` 身份还原其真实的 [`HostCtx`] 与是否具备全局只读可见性（`kernel.manage` 或内核内部上下文）。
    pub(crate) fn caller_host_ctx(&self, caller: Option<&PluginId>) -> Result<(HostCtx, bool)> {
        let Some(pid) = caller else {
            return Err(ZpfError::new(
                ErrorCode::PermissionDenied,
                "调用缺少可信的调用方身份标识",
            ));
        };
        if pid.name == "host" && pid.publisher.is_empty() {
            let ctx = HostCtx::new(
                Caller {
                    plugin: pid.clone(),
                    instance: self.host_instance_id,
                },
                self.synthetic_manifest.clone(),
                self.registry.clone(),
                self.router.clone(),
            )
            .with_host_requires(self.host_requires.clone())
            .with_host_contract_packages(self.host_contract_packages.clone())
            .with_contracts(self.contracts.clone())
            .with_loaders(self.loaders.clone())
            .with_loopback_controller(self.loopback_controller());
            return Ok((ctx, false));
        }
        if pid.name == "zpf.kernel" && pid.publisher.is_empty() {
            let ctx = HostCtx::new(
                Caller {
                    plugin: pid.clone(),
                    instance: self.kernel_instance_id,
                },
                self.synthetic_manifest.clone(),
                self.registry.clone(),
                self.router.clone(),
            )
            .into_kernel_internal()
            .with_host_contract_packages(self.host_contract_packages.clone())
            .with_contracts(self.contracts.clone())
            .with_loaders(self.loaders.clone())
            .with_loopback_controller(self.loopback_controller());
            return Ok((ctx, true));
        }
        let nodes = self.nodes_snapshot();
        for node in nodes {
            if node.manifest.identity() != *pid {
                continue;
            }
            let rt = node.runtime.lock().unwrap();
            if rt.retired {
                continue;
            }
            let inst_id = rt.instance_id;
            drop(rt);
            let ctx = HostCtx::new(
                Caller {
                    plugin: pid.clone(),
                    instance: inst_id,
                },
                node.manifest.clone(),
                self.registry.clone(),
                self.router.clone(),
            )
            .with_host_contract_packages(self.host_contract_packages.clone())
            .with_contracts(self.contracts.clone())
            .with_loaders(self.loaders.clone())
            .with_loopback_controller(self.loopback_controller())
            .with_loopback_provider(
                node.is_loopback_provider && node.manifest.plugin.name == acl::LOOPBACK_PACKAGE,
            );
            return Ok((ctx, node.kernel_perms.kernel_manage));
        }
        Err(ZpfError::new(
            ErrorCode::Unavailable,
            format!("调用方插件 `{pid}` 当前不存在或已退役"),
        ))
    }

    pub(crate) fn subscribe_lifecycle(&self) -> broadcast::Receiver<LifecycleEvent> {
        self.events.subscribe()
    }

    pub(crate) fn subscribe_audit(&self) -> broadcast::Receiver<AuditEvent> {
        self.audit_events.subscribe()
    }

    pub(crate) fn emit_audit(&self, event: AuditEvent) {
        let _ = self.audit_events.send(event);
    }

    fn nodes_snapshot(&self) -> Vec<Arc<Node>> {
        self.nodes
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn node(&self, idx: usize) -> Arc<Node> {
        self.nodes.read().unwrap_or_else(PoisonError::into_inner)[idx].clone()
    }

    fn push_node(&self, spec: PluginSpec) -> usize {
        let node = Arc::new(Node::from_spec(spec, self.cfg.plugin_limits));
        let mut guard = self.nodes.write().unwrap_or_else(PoisonError::into_inner);
        let idx = guard.len();
        guard.push(node);
        idx
    }

    pub(crate) fn status_snapshot(&self) -> Vec<PluginStatus> {
        let nodes = self.nodes_snapshot();
        let mut out: Vec<PluginStatus> = nodes
            .iter()
            .filter_map(|n| {
                let rt = n.runtime.lock().unwrap();
                if rt.retired {
                    return None;
                }
                Some(PluginStatus {
                    name: n.manifest.plugin.name.clone(),
                    state: rt.machine.state(),
                    reason: rt.reason.clone(),
                })
            })
            .collect();
        out.extend(self.rejected.iter().map(|(m, reason)| PluginStatus {
            name: m.plugin().to_string(),
            state: m.state(),
            reason: Some(reason.clone()),
        }));
        out
    }

    async fn ensure_running(&self) -> Result<()> {
        let phase = *self.phase.lock().await;
        if phase != Phase::Running {
            return Err(ZpfError::new(
                ErrorCode::Unavailable,
                format!("内核当前处于 {phase:?} 阶段，无法执行运行期动态生命周期操作"),
            ));
        }
        Ok(())
    }

    async fn run_start(self: &Arc<Self>) -> Result<()> {
        let inner = self;
        let mut phase = inner.phase.lock().await;
        if *phase != Phase::NotStarted {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                "内核已经启动过，不能重复启动",
            ));
        }
        *phase = Phase::Running;
        inner.spawn_fault_watcher();
        inner.emit_rejected();

        let initial_len = inner.nodes_snapshot().len();
        // 阶段一：Discovered -> Resolved，不满足的直接 Failed
        // `unavailable` 累计失败和被跳过的节点，用来判断后面的节点能否启动
        let mut unavailable: BTreeSet<usize> = BTreeSet::new();
        for node in 0..initial_len {
            let problem = inner
                .unsatisfied
                .get(&node)
                .cloned()
                .or_else(|| inner.loader_problem(node));
            match problem {
                Some(reason) => {
                    inner.fail(node, reason);
                    unavailable.insert(node);
                }
                None => inner.transition(node, PluginState::Resolved, None),
            }
        }

        // 阶段二：逐层并行启动
        for layer in &inner.layers {
            let mut set: JoinSet<(usize, std::result::Result<(), String>)> = JoinSet::new();
            let mut task_nodes: HashMap<tokio::task::Id, usize> = HashMap::new();
            let mut lazy_nodes: Vec<usize> = Vec::new();
            for &node in layer {
                if unavailable.contains(&node) || inner.state_of(node) != PluginState::Resolved {
                    continue;
                }
                if let Some(culprit) = inner.graph.blocked_by(node, &unavailable) {
                    inner.skip(node, culprit);
                    unavailable.insert(node);
                    continue;
                }
                let is_lazy = inner.node(node).manifest.runtime.lifecycle.activation
                    == ActivationMode::Lazy
                    && !inner.graph.has_live_hard_dependents(node, &unavailable);
                if is_lazy {
                    lazy_nodes.push(node);
                    continue;
                }
                // 在按节点序单线程派发阶段先抢占 `host.stdio` 独占权限，确保同层冲突判定完全确定可复现
                if let Err(reason) = inner.try_acquire_stdio(node) {
                    inner.fail(node, reason);
                    unavailable.insert(node);
                    continue;
                }
                let inner = inner.clone();
                let handle = set.spawn(async move { (node, inner.start_node(node).await) });
                task_nodes.insert(handle.id(), node);
            }
            let mut ready: Vec<(usize, bool)> =
                lazy_nodes.into_iter().map(|node| (node, true)).collect();
            while let Some(joined) = set.join_next().await {
                match joined {
                    Ok((node, Ok(()))) => ready.push((node, false)),
                    Ok((node, Err(_))) => {
                        unavailable.insert(node);
                    }
                    Err(e) => {
                        // 插件代码 panic：只让它自己失败
                        if let Some(&node) = task_nodes.get(&e.id()) {
                            inner.fail(node, format!("启动期间 panic: {e}"));
                            unavailable.insert(node);
                        }
                    }
                }
            }
            // 任务完成的先后顺序不确定，按节点序统一发布/预发布，让“先激活者优先”可复现
            ready.sort_unstable_by_key(|&(node, _)| node);
            for (node, is_lazy) in ready {
                let ok = if is_lazy {
                    inner.prepare_lazy_node(node)
                } else {
                    inner.activate(node)
                };
                if !ok {
                    unavailable.insert(node);
                }
            }
        }
        Ok(())
    }

    async fn run_shutdown(self: &Arc<Self>) {
        let inner = self;
        let mut phase = inner.phase.lock().await;
        if *phase != Phase::Running {
            return;
        }
        *phase = Phase::Stopped;

        let nodes = inner.nodes_snapshot();
        let active_indices: Vec<usize> = (0..nodes.len())
            .filter(|&i| {
                let rt = nodes[i].runtime.lock().unwrap();
                !rt.retired && rt.machine.state() != PluginState::Unloaded
            })
            .collect();
        let shutdown_layers: Vec<Vec<usize>> = if active_indices.is_empty() {
            Vec::new()
        } else {
            let manifests: Vec<&Manifest> = active_indices
                .iter()
                .map(|&i| nodes[i].manifest.as_ref())
                .collect();
            match Graph::build(&manifests).layers() {
                Ok(local_layers) => local_layers
                    .into_iter()
                    .map(|l| l.into_iter().map(|pos| active_indices[pos]).collect())
                    .collect(),
                Err(_) => active_indices.into_iter().map(|i| vec![i]).collect(),
            }
        };

        for layer in shutdown_layers.into_iter().rev() {
            let mut set = JoinSet::new();
            for node in layer {
                let lazy = {
                    let n = inner.node(node);
                    let mut rt = n.runtime.lock().unwrap();
                    rt.restart_generation += 1;
                    rt.lazy.take()
                };
                if let Some(lazy) = lazy {
                    if let Some(mut rx) = lazy.seal_for_shutdown() {
                        let _ = rx.wait_for(Option::is_some).await;
                    }
                }
                match inner.state_of(node) {
                    PluginState::Active => {
                        let inner = inner.clone();
                        set.spawn(async move { inner.stop_node(node).await });
                    }
                    PluginState::Failed => inner.unload_failed(node),
                    PluginState::Resolved => inner.unload_resolved(node),
                    _ => {}
                }
            }
            while let Some(joined) = set.join_next().await {
                if let Err(e) = joined {
                    tracing::error!("停止插件时任务异常: {e}");
                }
            }
        }
        // 先同步回收宿主与内核自身根作用域（触发清理回调与移除事件），再关闭全部内置服务槽位避免长驻流阻滞停机
        inner.scopes.dispose_instance(inner.host_instance_id);
        inner.scopes.dispose_instance(inner.kernel_instance_id);
        for slot in [
            inner.builtin_lifecycle_slot.get(),
            inner.builtin_registry_slot.get(),
            inner.builtin_tty_slot.get(),
            inner.builtin_scope_slot.get(),
            inner.builtin_ext_slot.get(),
        ]
        .into_iter()
        .flatten()
        {
            slot.close();
            slot.cancel_with(ZpfError::new(ErrorCode::Cancelled, "内核已关闭"));
            slot.release_instance();
        }
        inner.router.release_owner(inner.host_instance_id);
        inner.router.release_owner(inner.kernel_instance_id);
        if let Some(task) = inner.fault_task.lock().unwrap().take() {
            task.abort();
        }
    }

    // =========================================================================
    // M5 运行期动态热插拔、蓝绿升级、退避重启与授权调整
    // =========================================================================

    fn parse_spec_name_version(spec: &str) -> Result<(String, semver::VersionReq)> {
        if let Some((name, ver_str)) = spec.split_once('@') {
            let req = semver::VersionReq::parse(ver_str).map_err(|e| {
                ZpfError::new(
                    ErrorCode::InvalidArgument,
                    format!("无效的版本约束 `{ver_str}`: {e}"),
                )
            })?;
            Ok((name.to_string(), req))
        } else {
            Ok((spec.to_string(), semver::VersionReq::STAR))
        }
    }

    fn build_spec_from_dir(&self, dir: &Path) -> Result<PluginSpec> {
        let manifest_path = dir.join("zpf.toml");
        let text = std::fs::read_to_string(&manifest_path).map_err(|e| {
            ZpfError::new(
                ErrorCode::NotFound,
                format!("无法读取插件清单 {}: {e}", manifest_path.display()),
            )
        })?;
        let manifest = Manifest::parse(&text, &manifest_path.display().to_string())
            .map_err(|e| ZpfError::new(ErrorCode::InvalidArgument, format!("插件清单无效: {e}")))?;
        let ctx_opt = self.install_ctx.lock().unwrap().clone();
        let (profile, config_dir, static_plugins) = match ctx_opt {
            Some(ctx) => (ctx.profile, ctx.config_dir, ctx.static_plugins),
            None => (
                AppProfile::parse("schema = 1\n[app]\nname = \"runtime\"\n", "<runtime>")
                    .expect("默认运行期 AppProfile 必须合法"),
                PathBuf::from("."),
                Vec::new(),
            ),
        };
        let resolved = ResolvedPlugin {
            root: Some(dir.to_path_buf()),
            manifest,
            loader_override: None,
            config: None,
            explicit: true,
        };
        crate::boot::launch::plugin_spec(
            &resolved,
            &static_plugins,
            &profile,
            &config_dir,
            self.cfg.plugin_limits,
        )
        .map_err(|reason| ZpfError::new(ErrorCode::Incompatible, reason))
    }

    /// 将 `spec` 解析为一个或多个需要安装的 `PluginSpec`（`for_upgrade_of` 为 `Some` 时仅解析目标包本身）。
    fn resolve_specs_for_locator(
        &self,
        spec: &str,
        for_upgrade_of: Option<&str>,
    ) -> Result<Vec<PluginSpec>> {
        if let Some(staged) = self.staged_specs.lock().unwrap().get(spec).cloned() {
            return Ok(vec![staged]);
        }

        if let Some(resolver) = &self.package_resolver {
            if let Some(dir) = resolver.resolve_package_dir(spec)? {
                return Ok(vec![self.build_spec_from_dir(&dir)?]);
            }
        }

        let dir_candidate_raw = spec.strip_prefix("dir:").unwrap_or(spec);
        let raw_path = Path::new(dir_candidate_raw);
        if raw_path.join("zpf.toml").is_file() {
            return Ok(vec![self.build_spec_from_dir(raw_path)?]);
        }
        if let Some(ctx) = self.install_ctx.lock().unwrap().clone() {
            let rel_path = ctx.config_dir.join(dir_candidate_raw);
            if rel_path.join("zpf.toml").is_file() {
                return Ok(vec![self.build_spec_from_dir(&rel_path)?]);
            }

            // 从应用配置声明的 `dir:` 目录来源中扫描解析
            let (req_name, req_ver) = Self::parse_spec_name_version(spec)?;
            if let Some(expected_name) = for_upgrade_of {
                if req_name != expected_name {
                    return Err(ZpfError::new(
                        ErrorCode::InvalidArgument,
                        format!("升级目标插件 `{expected_name}` 与请求包名 `{req_name}` 不一致"),
                    ));
                }
            }
            let mut sources = Vec::new();
            for cat in &ctx.profile.sources.catalogs {
                if let Ok(dir) = dir_from_spec(cat, &ctx.config_dir) {
                    if let Ok(scanned) = DirSource::scan(&dir) {
                        sources.push(scanned);
                    }
                }
            }
            if !sources.is_empty() {
                if for_upgrade_of.is_some() {
                    // 仅查找最高版本的目标插件候选
                    let mut best: Option<Candidate> = None;
                    for src in &sources {
                        for cand in &src.candidates {
                            if cand.manifest.plugin.name == req_name
                                && req_ver.matches(&cand.manifest.plugin.version)
                                && best.as_ref().is_none_or(|b| {
                                    cand.manifest.plugin.version > b.manifest.plugin.version
                                })
                            {
                                best = Some(cand.clone());
                            }
                        }
                    }
                    if let Some(cand) = best {
                        let resolved = ResolvedPlugin {
                            root: cand.root,
                            manifest: cand.manifest,
                            loader_override: None,
                            config: None,
                            explicit: true,
                        };
                        let built = crate::boot::launch::plugin_spec(
                            &resolved,
                            &ctx.static_plugins,
                            &ctx.profile,
                            &ctx.config_dir,
                            self.cfg.plugin_limits,
                        )
                        .map_err(|r| ZpfError::new(ErrorCode::Incompatible, r))?;
                        return Ok(vec![built]);
                    }
                } else {
                    let Some(target_pub) = sources
                        .iter()
                        .flat_map(|s| s.candidates.iter())
                        .find(|c| {
                            c.manifest.plugin.name == req_name
                                && req_ver.matches(&c.manifest.plugin.version)
                        })
                        .map(|c| c.manifest.plugin.publisher.clone())
                    else {
                        return Err(ZpfError::new(
                            ErrorCode::NotFound,
                            format!("来源中找不到满足 `{req_name}@{req_ver}` 的候选包"),
                        ));
                    };

                    // 把当前已经 Active 的节点作为锁定候选放入最优先合成来源，再用 resolve 求解新增依赖
                    let mut locked_source = DirSource::default();
                    let active_nodes = self.active_nodes_snapshot(None);
                    for (_, n) in &active_nodes {
                        locked_source.candidates.push(Candidate {
                            root: None,
                            manifest: (*n.manifest).clone(),
                        });
                    }
                    let mut all_sources = Vec::with_capacity(sources.len() + 1);
                    all_sources.push(locked_source);
                    all_sources.extend(sources);

                    let mut requests: Vec<PluginRequest> = active_nodes
                        .iter()
                        .map(|(_, n)| PluginRequest {
                            name: n.manifest.plugin.name.clone(),
                            short_fp: None,
                            publisher: n.manifest.plugin.publisher.clone(),
                            req: semver::VersionReq::parse(&format!(
                                "={}",
                                n.manifest.plugin.version
                            ))
                            .expect("精确版本要求合法"),
                            config: None,
                            loader_override: None,
                        })
                        .collect();
                    requests.push(PluginRequest {
                        name: req_name.clone(),
                        short_fp: None,
                        publisher: target_pub,
                        req: req_ver,
                        config: None,
                        loader_override: None,
                    });
                    match resolve(&requests, &all_sources) {
                        Ok(resolved_list) => {
                            let mut new_specs = Vec::new();
                            for rp in resolved_list {
                                let already_active = active_nodes.iter().any(|(_, n)| {
                                    n.manifest.plugin.name == rp.manifest.plugin.name
                                        && n.manifest.plugin.publisher
                                            == rp.manifest.plugin.publisher
                                        && compat_slot_key(&n.manifest.plugin.version)
                                            == compat_slot_key(&rp.manifest.plugin.version)
                                });
                                if already_active {
                                    continue;
                                }
                                let built = crate::boot::launch::plugin_spec(
                                    &rp,
                                    &ctx.static_plugins,
                                    &ctx.profile,
                                    &ctx.config_dir,
                                    self.cfg.plugin_limits,
                                )
                                .map_err(|r| ZpfError::new(ErrorCode::Incompatible, r))?;
                                new_specs.push(built);
                            }
                            if !new_specs.is_empty() {
                                return Ok(new_specs);
                            }
                        }
                        Err(e) => {
                            // 检查是否是与某个锁定在 Active 的插件发生版本冲突
                            for (_, active_n) in &active_nodes {
                                let aname = &active_n.manifest.plugin.name;
                                if e.to_string().contains(aname) && aname != &req_name {
                                    return Err(ZpfError::new(
                                        ErrorCode::Incompatible,
                                        format!(
                                            "增量解析冲突（{e}）：需要先升级插件 `{aname}`（当前锁定在运行中版本 {}）",
                                            active_n.manifest.plugin.version
                                        ),
                                    ));
                                }
                            }
                            return Err(ZpfError::new(
                                ErrorCode::Incompatible,
                                format!("无法解析 `{spec}`: {e}"),
                            ));
                        }
                    }
                }
            }
        }

        Err(ZpfError::new(
            ErrorCode::NotFound,
            format!("找不到插件包 `{spec}`"),
        ))
    }

    /// 返回全部处于 `Active`（或懒激活 `Resolved`）的未退役节点 `(node_idx, Arc<Node>)`。
    fn active_nodes_snapshot(&self, exclude_node: Option<usize>) -> Vec<(usize, Arc<Node>)> {
        let nodes = self.nodes_snapshot();
        nodes
            .into_iter()
            .enumerate()
            .filter(|(idx, n)| {
                if Some(*idx) == exclude_node {
                    return false;
                }
                let rt = n.runtime.lock().unwrap();
                !rt.retired
                    && (rt.machine.state() == PluginState::Active
                        || (rt.machine.state() == PluginState::Resolved && rt.lazy.is_some()))
            })
            .collect()
    }

    /// 校验一组待安装/待升级清单的硬依赖、启动期能力依赖与加载器是否被当前活跃节点（加同批新节点）满足。
    /// 若与已锁定的活跃插件版本冲突，明确提示“需要先升级插件 X”（04 章第 5 节）。
    fn validate_incremental_dependencies(
        &self,
        new_manifests: &[&Manifest],
        exclude_old_node: Option<usize>,
    ) -> Result<()> {
        let active = self.active_nodes_snapshot(exclude_old_node);

        for m in new_manifests {
            // 1. 硬依赖检查（锁定当前 Active 版本）
            for (dep_name, dep_spec) in &m.dependencies {
                let dep_pub = m.dep_publisher(dep_spec);
                let in_batch = new_manifests.iter().any(|cand| {
                    cand.plugin.name == *dep_name
                        && cand.plugin.publisher == dep_pub
                        && dep_spec.req().matches(&cand.plugin.version)
                });
                if in_batch {
                    continue;
                }
                let active_same_pkg: Vec<&Arc<Node>> = active
                    .iter()
                    .map(|(_, n)| n)
                    .filter(|n| {
                        n.manifest.plugin.name == *dep_name
                            && n.manifest.plugin.publisher == dep_pub
                    })
                    .collect();
                if active_same_pkg
                    .iter()
                    .any(|n| dep_spec.req().matches(&n.manifest.plugin.version))
                {
                    continue;
                }
                if let Some(conflict_node) = active_same_pkg.first() {
                    return Err(ZpfError::new(
                        ErrorCode::Incompatible,
                        format!(
                            "插件 `{}` 要求硬依赖 `{dep_name}` 满足 `{}`，与当前运行中锁定的版本 `{}` 冲突；需要先升级插件 `{dep_name}`",
                            m.plugin.name,
                            dep_spec.req(),
                            conflict_node.manifest.plugin.version
                        ),
                    ));
                }
                if !dep_spec.optional() {
                    return Err(ZpfError::new(
                        ErrorCode::NotFound,
                        format!(
                            "插件 `{}` 缺少必需的硬依赖 `{dep_name}`（要求 `{}`）",
                            m.plugin.name,
                            dep_spec.req()
                        ),
                    ));
                }
            }

            // 2. 契约依赖若指向某个当前已 Active 的同名包但版本不满足，也提示冲突
            for (c_name, c_spec) in &m.contracts {
                let c_pub = m.dep_publisher(c_spec);
                let active_same_pkg: Vec<&Arc<Node>> = active
                    .iter()
                    .map(|(_, n)| n)
                    .filter(|n| {
                        n.manifest.plugin.name == *c_name && n.manifest.plugin.publisher == c_pub
                    })
                    .collect();
                if !active_same_pkg.is_empty()
                    && !active_same_pkg
                        .iter()
                        .any(|n| c_spec.req().matches(&n.manifest.plugin.version))
                {
                    let conflict_ver = &active_same_pkg[0].manifest.plugin.version;
                    return Err(ZpfError::new(
                        ErrorCode::Incompatible,
                        format!(
                            "插件 `{}` 要求契约包 `{c_name}` 满足 `{}`，与当前运行中锁定的版本 `{conflict_ver}` 冲突；需要先升级插件 `{c_name}`",
                            m.plugin.name,
                            c_spec.req()
                        ),
                    ));
                }
            }

            // 3. 启动期必需能力依赖（`when = "start"` 且 `!optional`）
            for r in &m.requires {
                if r.when != When::Start || r.optional {
                    continue;
                }
                let need = r.effective_min() as usize;
                if need == 0 {
                    continue;
                }
                let req = r
                    .req()
                    .map_err(|e| ZpfError::new(ErrorCode::InvalidArgument, e))?;
                let selector = Selector::parse(r.selector.as_deref().unwrap_or(""))
                    .map_err(|e| ZpfError::new(ErrorCode::InvalidArgument, e))?;
                let mut publisher = acl::resolve_lookup_publisher(m, &req)?;
                if self.cfg.host_contract_packages.contains(&req.package) {
                    publisher.clear();
                }
                let mut available = self
                    .registry
                    .lookup_all(&crate::registry::Query {
                        publisher: publisher.clone(),
                        req: req.clone(),
                        selector: selector.clone(),
                    })
                    .into_iter()
                    .filter(|e| {
                        exclude_old_node.is_none_or(|old_idx| {
                            e.instance_id() != self.node(old_idx).instance_id()
                        })
                    })
                    .count();
                for cand in new_manifests {
                    if cand.plugin.name == m.plugin.name
                        && cand.plugin.publisher == m.plugin.publisher
                    {
                        continue;
                    }
                    let matched_in_batch = cand.provides.iter().any(|p| {
                        p.id().ok().is_some_and(|id| {
                            req.matches(&id) && selector.matches(&cand.plugin.name, &p.attributes)
                        })
                    });
                    if matched_in_batch {
                        available += 1;
                    }
                }
                if available < need {
                    return Err(ZpfError::new(
                        ErrorCode::NotFound,
                        format!(
                            "插件 `{}` 的启动期能力依赖 `{req}` 提供者不足（需要 {need} 个，当前 {available} 个）",
                            m.plugin.name
                        ),
                    ));
                }
            }

            // 4. 非 native 加载器检查
            if matches!(
                m.runtime.loader,
                LoaderKind::Wasm | LoaderKind::Js | LoaderKind::Proc | LoaderKind::Exec
            ) {
                let kind = m.runtime.loader.as_str();
                let loader_req =
                    InterfaceReq::parse("zpf.kernel/loader@^1").expect("常量接口标识合法");
                let has_active_loader = self.loaders.get(kind).is_some()
                    || active.iter().any(|(_, n)| {
                        n.manifest.provides.iter().any(|p| {
                            p.id().ok().is_some_and(|id| loader_req.matches(&id))
                                && p.attributes.get("kind").map(String::as_str) == Some(kind)
                        })
                    })
                    || new_manifests.iter().any(|cand| {
                        cand.provides.iter().any(|p| {
                            p.id().ok().is_some_and(|id| loader_req.matches(&id))
                                && p.attributes.get("kind").map(String::as_str) == Some(kind)
                        })
                    });
                if !has_active_loader {
                    return Err(ZpfError::new(
                        ErrorCode::NotFound,
                        format!(
                            "找不到 kind = `{kind}` 的运行中加载器（插件 `{}`）",
                            m.plugin.name
                        ),
                    ));
                }
            }
        }

        Ok(())
    }

    pub(crate) async fn runtime_install(self: &Arc<Self>, caller: &str, spec: &str) -> Result<()> {
        self.ensure_running().await?;
        let _mgmt = self.mgmt_lock.lock().await;
        let specs = self.resolve_specs_for_locator(spec, None)?;
        self.runtime_install_specs_locked(caller, specs).await
    }

    async fn runtime_install_specs(
        self: &Arc<Self>,
        caller: &str,
        specs: Vec<PluginSpec>,
    ) -> Result<()> {
        self.ensure_running().await?;
        let _mgmt = self.mgmt_lock.lock().await;
        self.runtime_install_specs_locked(caller, specs).await
    }

    async fn runtime_install_specs_locked(
        self: &Arc<Self>,
        caller: &str,
        specs: Vec<PluginSpec>,
    ) -> Result<()> {
        if specs.is_empty() {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                "待安装插件列表为空",
            ));
        }

        // 检查与当前未卸载节点是否存在同兼容主版本槽位冲突
        let existing_nodes = self.nodes_snapshot();
        for spec in &specs {
            let id = spec.manifest.identity();
            let compat = compat_slot_key(&id.version);
            for existing in &existing_nodes {
                let rt = existing.runtime.lock().unwrap();
                if rt.retired || rt.machine.state() == PluginState::Unloaded {
                    continue;
                }
                let ex_id = existing.manifest.identity();
                if ex_id.publisher == id.publisher
                    && ex_id.name == id.name
                    && compat_slot_key(&ex_id.version) == compat
                {
                    if ex_id.version == id.version && rt.machine.state() == PluginState::Active {
                        return Err(ZpfError::new(
                            ErrorCode::InvalidArgument,
                            format!("插件 `{id}` 已经处于运行状态"),
                        ));
                    }
                    return Err(ZpfError::new(
                        ErrorCode::Incompatible,
                        format!(
                            "插件 `{}` 当前已有同兼容主版本实例 `{}`（状态 {:?}），需要先升级插件 `{}`（使用 lifecycle.upgrade）或先卸载旧实例",
                            id.name,
                            ex_id,
                            rt.machine.state(),
                            id.name
                        ),
                    ));
                }
            }
        }

        let refs: Vec<&Manifest> = specs.iter().map(|s| &s.manifest).collect();
        self.validate_incremental_dependencies(&refs, None)?;
        let batch_graph = Graph::build(&refs);
        let batch_layers = batch_graph.layers().map_err(|e| {
            ZpfError::new(
                ErrorCode::InvalidArgument,
                format!("新增插件存在依赖环: {e}"),
            )
        })?;

        // 把此前已 Unloaded 的同名同兼容槽位历史节点标为 retired，使新节点成为唯一权威状态
        for spec in &specs {
            let id = spec.manifest.identity();
            let compat = compat_slot_key(&id.version);
            for existing in &existing_nodes {
                let ex_id = existing.manifest.identity();
                if ex_id.publisher == id.publisher
                    && ex_id.name == id.name
                    && compat_slot_key(&ex_id.version) == compat
                {
                    let mut rt = existing.runtime.lock().unwrap();
                    if rt.machine.state() == PluginState::Unloaded {
                        rt.retired = true;
                    }
                }
            }
        }

        let mut global_indices = Vec::with_capacity(specs.len());
        let mut installed_names = Vec::with_capacity(specs.len());
        for spec in specs {
            installed_names.push(spec.manifest.identity().to_string());
            let idx = self.push_node(spec);
            self.transition(idx, PluginState::Resolved, None);
            if let Some(problem) = self.loader_problem(idx) {
                self.fail(idx, problem.clone());
                return Err(ZpfError::new(ErrorCode::Incompatible, problem));
            }
            global_indices.push(idx);
        }

        for layer in batch_layers {
            for local_pos in layer {
                let node = global_indices[local_pos];
                let is_lazy = self.node(node).manifest.runtime.lifecycle.activation
                    == ActivationMode::Lazy
                    && !batch_graph.has_live_hard_dependents(local_pos, &BTreeSet::new());
                if is_lazy {
                    if !self.prepare_lazy_node(node) {
                        let reason = self
                            .node(node)
                            .runtime
                            .lock()
                            .unwrap()
                            .reason
                            .clone()
                            .unwrap_or_else(|| "预发布失败".into());
                        return Err(ZpfError::new(ErrorCode::PluginFault, reason));
                    }
                } else {
                    if let Err(reason) = self.start_node(node).await {
                        return Err(ZpfError::new(ErrorCode::PluginFault, reason));
                    }
                    if !self.activate(node) {
                        let reason = self
                            .node(node)
                            .runtime
                            .lock()
                            .unwrap()
                            .reason
                            .clone()
                            .unwrap_or_else(|| format!("激活插件 `{}` 失败", self.name_of(node)));
                        return Err(ZpfError::new(ErrorCode::PluginFault, reason));
                    }
                }
            }
        }

        self.emit_audit(AuditEvent::ManagementOp(format!(
            "caller={caller} op=install plugins=[{}]",
            installed_names.join(",")
        )));
        Ok(())
    }

    /// 按插件标识查找当前活跃/未卸载且未退役的目标节点下标（支持 `name`、`name@version`、`name@version#shortfp`）。
    fn find_live_node(&self, selector: &str) -> Result<usize> {
        let nodes = self.nodes_snapshot();
        let mut matches = Vec::new();
        for (idx, n) in nodes.iter().enumerate() {
            let rt = n.runtime.lock().unwrap();
            if rt.retired || rt.machine.state() == PluginState::Unloaded {
                continue;
            }
            let id = n.manifest.identity();
            let exact_display = id.to_string();
            let name_ver = format!("{}@{}", id.name, id.version);
            let name_short = format!("{}#{}", id.name, short_fingerprint(&id.publisher));
            if selector == id.name
                || selector == name_ver
                || selector == exact_display
                || selector == name_short
            {
                matches.push(idx);
            }
        }
        match matches.as_slice() {
            [] => Err(ZpfError::new(
                ErrorCode::NotFound,
                format!("找不到运行中或待卸载的插件 `{selector}`"),
            )),
            [single] => Ok(*single),
            _ => Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                format!("插件标识 `{selector}` 匹配到多个并存版本实例，请指定 `名称@版本` 消歧"),
            )),
        }
    }

    /// 查找直接硬依赖（含加载器依赖）`target_node` 的全部当前存活节点下标。
    fn direct_live_hard_dependents(&self, target_node: usize) -> Vec<usize> {
        let target = self.node(target_node);
        let target_id = target.manifest.identity();
        let loader_req = InterfaceReq::parse("zpf.kernel/loader@^1").expect("常量接口标识合法");
        let provided_loader_kinds: Vec<&str> = target
            .manifest
            .provides
            .iter()
            .filter(|p| p.id().ok().is_some_and(|id| loader_req.matches(&id)))
            .filter_map(|p| p.attributes.get("kind").map(String::as_str))
            .collect();

        let mut out = Vec::new();
        for (idx, cand) in self.active_nodes_snapshot(Some(target_node)) {
            let hard_dep = cand.manifest.dependencies.iter().any(|(dep_name, spec)| {
                !spec.optional()
                    && *dep_name == target_id.name
                    && cand.manifest.dep_publisher(spec) == target_id.publisher
                    && spec.req().matches(&target_id.version)
            });
            let loader_dep = provided_loader_kinds.contains(&cand.manifest.runtime.loader.as_str());
            if hard_dep || loader_dep {
                out.push(idx);
            }
        }
        out
    }

    /// 递归收集全部传递硬依赖下游（按下游在前、`target_node` 在后的卸载顺序排列）。
    fn cascade_unload_order(&self, target_node: usize) -> Vec<usize> {
        fn visit(inner: &Inner, cur: usize, visited: &mut HashSet<usize>, order: &mut Vec<usize>) {
            if !visited.insert(cur) {
                return;
            }
            for dep in inner.direct_live_hard_dependents(cur) {
                visit(inner, dep, visited, order);
            }
            order.push(cur);
        }
        let mut visited = HashSet::new();
        let mut order = Vec::new();
        visit(self, target_node, &mut visited, &mut order);
        order
    }

    pub(crate) async fn runtime_unload(
        self: &Arc<Self>,
        caller: &str,
        plugin: &str,
        policy: UnloadPolicy,
    ) -> Result<()> {
        self.ensure_running().await?;
        let _mgmt = self.mgmt_lock.lock().await;
        let target = self.find_live_node(plugin)?;
        let direct_deps = self.direct_live_hard_dependents(target);

        match policy {
            UnloadPolicy::Block | UnloadPolicy::Detach => {
                if !direct_deps.is_empty() {
                    let dep_names: Vec<String> =
                        direct_deps.iter().map(|&i| self.name_of(i)).collect();
                    return Err(ZpfError::new(
                        ErrorCode::Incompatible,
                        format!(
                            "拒绝卸载插件 `{}`（策略 {:?}）：存在处于运行态的硬依赖方 [{}]",
                            self.name_of(target),
                            policy,
                            dep_names.join(", ")
                        ),
                    ));
                }
                self.unload_single_node(target).await;
            }
            UnloadPolicy::Cascade => {
                let order = self.cascade_unload_order(target);
                for idx in order {
                    self.unload_single_node(idx).await;
                }
            }
        }

        self.emit_audit(AuditEvent::ManagementOp(format!(
            "caller={caller} op=unload plugin={plugin} policy={policy:?}"
        )));
        Ok(())
    }

    async fn unload_single_node(self: &Arc<Self>, node: usize) {
        let lazy = {
            let n = self.node(node);
            let mut rt = n.runtime.lock().unwrap();
            rt.restart_generation += 1;
            rt.lazy.take()
        };
        if let Some(lazy) = lazy {
            if let Some(mut rx) = lazy.seal_for_shutdown() {
                let _ = rx.wait_for(Option::is_some).await;
            }
        }
        match self.state_of(node) {
            PluginState::Active => self.stop_node(node).await,
            PluginState::Failed => self.unload_failed(node),
            PluginState::Resolved => self.unload_resolved(node),
            _ => {}
        }
    }

    pub(crate) async fn runtime_upgrade(
        self: &Arc<Self>,
        caller: &str,
        plugin: &str,
        spec: &str,
    ) -> Result<()> {
        self.ensure_running().await?;
        let _mgmt = self.mgmt_lock.lock().await;
        let old_node = self.find_live_node(plugin)?;
        let old_name = self.name_of(old_node);
        let mut specs = self.resolve_specs_for_locator(spec, Some(&old_name))?;
        if specs.len() != 1 {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                format!(
                    "热升级 `{old_name}` 必须精确解析到 1 个目标包，实际 {} 个",
                    specs.len()
                ),
            ));
        }
        let new_spec = specs.remove(0);
        self.runtime_upgrade_locked(caller, old_node, new_spec)
            .await
    }

    async fn runtime_upgrade_with_spec(
        self: &Arc<Self>,
        caller: &str,
        plugin: &str,
        new_spec: PluginSpec,
    ) -> Result<()> {
        self.ensure_running().await?;
        let _mgmt = self.mgmt_lock.lock().await;
        let old_node = self.find_live_node(plugin)?;
        self.runtime_upgrade_locked(caller, old_node, new_spec)
            .await
    }

    async fn runtime_upgrade_locked(
        self: &Arc<Self>,
        caller: &str,
        old_node: usize,
        new_spec: PluginSpec,
    ) -> Result<()> {
        let old = self.node(old_node);
        let old_id = old.manifest.identity();
        let new_id = new_spec.manifest.identity();

        if new_id.name != old_id.name || new_id.publisher != old_id.publisher {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                format!("升级包身份 `{new_id}` 与目标插件 `{old_id}` 的名称或发布者不一致"),
            ));
        }
        if compat_slot_key(&new_id.version) != compat_slot_key(&old_id.version) {
            return Err(ZpfError::new(
                ErrorCode::Incompatible,
                format!(
                    "插件 `{}` 从 {} 到 {} 跨越了兼容主版本边界，不属于蓝绿热升级（请使用 install 共存安装）",
                    old_id.name, old_id.version, new_id.version
                ),
            ));
        }

        let old_state = self.state_of(old_node);
        if old_state != PluginState::Active {
            return Err(ZpfError::new(
                ErrorCode::Unavailable,
                format!(
                    "插件 `{}` 当前处于 {old_state:?} 状态，只有 Active 插件可执行蓝绿热升级",
                    old_id.name
                ),
            ));
        }

        self.validate_incremental_dependencies(&[&new_spec.manifest], Some(old_node))?;
        if let Some(problem) = self.check_spec_loader(&new_spec) {
            return Err(ZpfError::new(ErrorCode::Incompatible, problem));
        }

        let mode = new_spec
            .manifest
            .runtime
            .lifecycle
            .upgrade
            .clone()
            .or_else(|| old.manifest.runtime.lifecycle.upgrade.clone())
            .unwrap_or_else(|| "stateless".to_string());

        let outcome = match mode.as_str() {
            "stateless" => self.upgrade_stateless(old_node, new_spec).await,
            "stateful" => self.upgrade_stateful(old_node, new_spec).await,
            other => Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                format!("未知的升级模式 `{other}`（支持 stateless、stateful）"),
            )),
        };

        match &outcome {
            Ok(()) => self.emit_audit(AuditEvent::ManagementOp(format!(
                "caller={caller} op=upgrade mode={mode} plugin={} from={} to={} outcome=ok",
                old_id.name, old_id.version, new_id.version
            ))),
            Err(e) => self.emit_audit(AuditEvent::ManagementOp(format!(
                "caller={caller} op=upgrade mode={mode} plugin={} from={} to={} outcome=rolled_back reason={}",
                old_id.name, old_id.version, new_id.version, e.message
            ))),
        }
        outcome
    }

    fn check_spec_loader(&self, spec: &PluginSpec) -> Option<String> {
        let name = &spec.manifest.plugin.name;
        match spec.manifest.runtime.loader {
            LoaderKind::Native if spec.factory.is_none() => {
                Some(format!("插件 {name} 是 native 插件，但没有提供装入入口"))
            }
            LoaderKind::Native | LoaderKind::ContractOnly => None,
            LoaderKind::Wasm | LoaderKind::Js | LoaderKind::Proc | LoaderKind::Exec
                if spec.factory.is_some() =>
            {
                None
            }
            other => Some(format!(
                "找不到加载器: 插件 {name} 需要 {} 加载器",
                other.as_str()
            )),
        }
    }

    /// 04 章第 6.1 节无状态蓝绿升级：先完整启动并发布新实例，再排空销毁旧实例。
    async fn upgrade_stateless(
        self: &Arc<Self>,
        old_node: usize,
        new_spec: PluginSpec,
    ) -> Result<()> {
        let old = self.node(old_node);
        let old_inst_id = old.instance_id();
        let new_node = self.push_node(new_spec);
        self.transition(new_node, PluginState::Resolved, None);

        if let Err(reason) = self
            .start_node_allowing_stdio(new_node, Some(old_inst_id))
            .await
        {
            self.node(new_node).runtime.lock().unwrap().retired = true;
            self.unload_failed(new_node);
            let _ = self.try_acquire_stdio_allowing(old_node, None);
            return Err(ZpfError::new(
                ErrorCode::PluginFault,
                format!("无状态热升级失败（旧实例保持继续服务）: {reason}"),
            ));
        }

        if !self.activate(new_node) {
            let msg = match self.node(new_node).runtime.lock().unwrap().reason.clone() {
                Some(reason) => {
                    format!("无状态热升级新实例激活失败（旧实例保持继续服务）: {reason}")
                }
                None => "无状态热升级新实例激活后立即发生故障（旧实例保持继续服务）".to_string(),
            };
            self.node(new_node).runtime.lock().unwrap().retired = true;
            self.unload_failed(new_node);
            let _ = self.try_acquire_stdio_allowing(old_node, None);
            return Err(ZpfError::new(ErrorCode::PluginFault, msg));
        }

        // 新实例已进入 Active 并发布能力，现在让旧实例进入 Stopping、撤回能力并排空销毁
        {
            let mut old_rt = old.runtime.lock().unwrap();
            old_rt.restart_generation += 1;
            old_rt.retired = true;
        }
        self.stop_node(old_node).await;
        Ok(())
    }

    /// 04 章第 6.2 & 6.3 节有状态蓝绿升级：`load`+`init` -> 门控排队与排空旧实例 -> `export_state` -> `import_state` -> `start` -> 原子切换放行；
    /// 任一步失败自动执行 `Stopping -> Active` 回滚。
    async fn upgrade_stateful(
        self: &Arc<Self>,
        old_node: usize,
        new_spec: PluginSpec,
    ) -> Result<()> {
        let old = self.node(old_node);
        let old_inst_id = old.instance_id();
        let plugin_name = old.manifest.plugin.name.clone();

        // 第一阶段：装入新实例并完成 init（暂不 start，不影响旧实例继续处理流量）
        let new_node = self.push_node(new_spec);
        self.transition(new_node, PluginState::Resolved, None);
        let new_instance = match self.load_and_init_node(new_node, Some(old_inst_id)).await {
            Ok(inst) => inst,
            Err(reason) => {
                self.node(new_node).runtime.lock().unwrap().retired = true;
                self.unload_failed(new_node);
                let _ = self.try_acquire_stdio_allowing(old_node, None);
                return Err(ZpfError::new(
                    ErrorCode::PluginFault,
                    format!("插件 `{plugin_name}` 有状态升级在装入/init 阶段失败: {reason}"),
                ));
            }
        };

        // 第二阶段：挂上切换窗口门控，将旧实例迁入 Stopping、撤回能力并等待在途调用自然排空
        let gate_keys = self.collect_upgrade_gate_keys(&old, &self.node(new_node));
        let mut gate = Some(
            self.router
                .install_upgrade_gate(gate_keys, DEFAULT_SWITCH_TIMEOUT),
        );

        old.runtime.lock().unwrap().restart_generation += 1;
        if !self.transition_if(old_node, PluginState::Active, PluginState::Stopping, None) {
            if let Some(g) = gate.take() {
                g.release();
            }
            let reason = self.fail(new_node, "旧实例在切换瞬间已离开 Active 状态".into());
            self.node(new_node).runtime.lock().unwrap().retired = true;
            self.unload_failed(new_node);
            return Err(ZpfError::new(ErrorCode::Unavailable, reason));
        }

        let old_slot_opt = old.runtime.lock().unwrap().slot.clone();
        let mut saved_entries = Some(self.registry.withdraw(old_inst_id));

        let mut rollback = |why: String| -> Result<()> {
            if let (Some(old_slot), Some(entries)) = (&old_slot_opt, saved_entries.take()) {
                let _ = old_slot.reopen();
                self.registry.restore_withdrawn(old_slot, entries);
            }
            self.transition(
                old_node,
                PluginState::Active,
                Some(format!("升级失败回滚: {why}")),
            );
            if let Some(g) = gate.take() {
                g.release();
            }
            if self.state_of(new_node) != PluginState::Failed {
                self.fail(new_node, why.clone());
            }
            self.node(new_node).runtime.lock().unwrap().retired = true;
            self.unload_failed(new_node);
            let _ = self.try_acquire_stdio_allowing(old_node, None);
            Err(ZpfError::new(
                ErrorCode::PluginFault,
                format!("插件 `{plugin_name}` 有状态升级失败并已回滚到旧版本: {why}"),
            ))
        };

        if let Some(old_slot) = &old_slot_opt {
            old_slot.close();
            let drain_timeout = old
                .manifest
                .runtime
                .lifecycle
                .drain_timeout
                .unwrap_or(self.cfg.drain_timeout);
            if !old_slot.wait_idle(drain_timeout).await {
                return rollback(format!("旧实例在 {drain_timeout:?} 内未能排空在途调用"));
            }
        }

        // 第三阶段：export_state -> import_state -> start
        let exported =
            if let Some(old_inst) = old_slot_opt.as_deref().and_then(InstanceSlot::instance) {
                match tokio::time::timeout(STATE_TRANSFER_TIMEOUT, old_inst.export_state()).await {
                    Ok(Ok(bytes)) => bytes,
                    Ok(Err(e)) => return rollback(format!("export_state 失败: {e}")),
                    Err(_) => {
                        return rollback(format!("export_state 超时（{STATE_TRANSFER_TIMEOUT:?}）"))
                    }
                }
            } else {
                Bytes::new()
            };

        if let Some(inst) = &new_instance {
            match tokio::time::timeout(STATE_TRANSFER_TIMEOUT, inst.import_state(exported)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return rollback(format!("import_state 失败: {e}")),
                Err(_) => {
                    return rollback(format!("import_state 超时（{STATE_TRANSFER_TIMEOUT:?}）"))
                }
            }
            if let Err(reason) = self.run_callback("start", inst.start()).await {
                return rollback(reason);
            }
        }

        // 第四阶段：原子提交新实例、放行排队调用，随后停止并卸载旧实例
        if !self.activate(new_node) {
            let reason = self
                .node(new_node)
                .runtime
                .lock()
                .unwrap()
                .reason
                .clone()
                .unwrap_or_else(|| "新实例进入 Active 时检测到挂起故障".into());
            return rollback(reason);
        }
        old.runtime.lock().unwrap().retired = true;
        if let Some(g) = gate.take() {
            g.release();
        }

        // 旧实例已在第二阶段排空完毕，执行 stop 并销毁制品
        if let Some(old_slot) = &old_slot_opt {
            old_slot.mark_invalidated();
            if let Some(old_inst) = old_slot.instance() {
                if let Err(reason) = self.run_stop(old_inst).await {
                    tracing::warn!("插件 {}: {reason}", old_slot.plugin());
                }
            }
        }
        self.transition(old_node, PluginState::Stopped, None);
        self.transition(old_node, PluginState::Unloaded, None);
        self.release_stdio(old_inst_id);
        self.scopes.dispose_instance(old_inst_id);
        self.router.release_owner(old_inst_id);
        self.loaders.remove_owner(old_inst_id);
        self.check_unload_safe_veto(&old, old_slot_opt.as_ref(), old_inst_id);
        self.release_slot(old_node);
        Ok(())
    }

    fn collect_upgrade_gate_keys(
        &self,
        old_node: &Node,
        new_node: &Node,
    ) -> Vec<(String, String, String)> {
        let mut set = BTreeSet::new();
        for entry in self.registry.list() {
            if entry.instance_id() == old_node.instance_id() {
                set.insert((
                    entry.key.publisher.clone(),
                    entry.key.package.clone(),
                    entry.key.interface.clone(),
                ));
            }
        }
        for m in [old_node.manifest.as_ref(), new_node.manifest.as_ref()] {
            for p in &m.provides {
                if let Ok(id) = p.id() {
                    if let Ok(owner_pub) = acl::resolve_interface_owner_publisher(m, &id) {
                        set.insert((owner_pub, id.package, id.interface));
                    }
                }
            }
        }
        set.into_iter().collect()
    }

    /// 供有状态升级第一阶段使用：仅执行装入与 `init`，把节点推进到 `Initialized`。
    async fn load_and_init_node(
        self: &Arc<Self>,
        node: usize,
        allow_stdio_from: Option<InstanceId>,
    ) -> std::result::Result<Option<Arc<dyn Instance>>, String> {
        if let Err(reason) = self.try_acquire_stdio_allowing(node, allow_stdio_from) {
            return Err(self.fail(node, reason));
        }
        let n = self.node(node);
        let inst_id = n.instance_id();
        let mut instance: Option<Arc<dyn Instance>> = None;
        if let Some(factory) = &n.factory {
            let host = HostCtx::new(
                Caller {
                    plugin: n.manifest.identity(),
                    instance: inst_id,
                },
                n.manifest.clone(),
                self.registry.clone(),
                self.router.clone(),
            )
            .with_host_contract_packages(self.host_contract_packages.clone())
            .with_kernel_permissions(n.kernel_perms.clone())
            .with_contracts(self.contracts.clone())
            .with_loaders(self.loaders.clone())
            .with_loopback_controller(self.loopback_controller())
            .with_loopback_provider(
                n.is_loopback_provider && n.manifest.plugin.name == acl::LOOPBACK_PACKAGE,
            );
            let created = self
                .run_callback("装入", async {
                    instance = Some(factory.create(host).await?);
                    Ok(())
                })
                .await;
            if let Err(reason) = created {
                return Err(self.fail(node, reason));
            }
        }
        let slot = instance
            .clone()
            .map(|inst| InstanceSlot::with_limits(inst_id, n.manifest.identity(), inst, n.limits));
        if let Some(slot) = &slot {
            self.router.attach_slot(slot);
        }
        n.runtime.lock().unwrap().slot = slot;
        self.transition(node, PluginState::Loaded, None);

        if let Some(inst) = &instance {
            if let Err(reason) = self.run_callback("init", inst.init(n.config.clone())).await {
                return Err(self.fail(node, reason));
            }
        }
        self.transition(node, PluginState::Initialized, None);
        Ok(instance)
    }

    pub(crate) async fn runtime_restart(
        self: &Arc<Self>,
        caller: &str,
        plugin: &str,
    ) -> Result<()> {
        self.ensure_running().await?;
        let _mgmt = self.mgmt_lock.lock().await;
        let node = self.find_live_node(plugin)?;
        {
            let n = self.node(node);
            let mut rt = n.runtime.lock().unwrap();
            rt.restart_generation += 1;
            rt.restart_timestamps.clear();
        }

        let current_state = self.state_of(node);
        match current_state {
            PluginState::Active => {
                // 先优雅排空停止到 Stopped，再换新实例 ID 重新装入启动
                let n = self.node(node);
                let old_id = n.instance_id();
                if self.transition_if(node, PluginState::Active, PluginState::Stopping, None) {
                    let slot = n.runtime.lock().unwrap().slot.clone();
                    self.registry.withdraw(old_id);
                    if let Some(slot) = &slot {
                        let drain_timeout = n
                            .manifest
                            .runtime
                            .lifecycle
                            .drain_timeout
                            .unwrap_or(self.cfg.drain_timeout);
                        let _ = slot.drain(drain_timeout, self.cfg.drain_grace).await;
                        if let Some(inst) = slot.instance() {
                            let _ = self.run_stop(inst).await;
                        }
                    }
                    self.transition(node, PluginState::Stopped, None);
                    self.release_stdio(old_id);
                    self.scopes.dispose_instance(old_id);
                    self.router.release_owner(old_id);
                    self.loaders.remove_owner(old_id);
                    self.check_unload_safe_veto(&n, slot.as_ref(), old_id);
                    self.release_slot(node);
                    // 从 Stopped -> Unloaded 不可逆，为复用状态机合法边，先迁往 Failed? 不：`Stopped -> Initialized` 是合法边，或把旧节点退役并克隆新节点！
                }
                // 若节点处于 Stopped，重新装入全新实例并执行 `Stopped -> Initialized -> Active`
                self.recreate_from_stopped_or_failed(node, false)
                    .await
                    .map_err(|r| ZpfError::new(ErrorCode::PluginFault, r))?;
            }
            PluginState::Failed => {
                self.recreate_from_stopped_or_failed(node, true)
                    .await
                    .map_err(|r| ZpfError::new(ErrorCode::PluginFault, r))?;
            }
            other => {
                return Err(ZpfError::new(
                    ErrorCode::Unavailable,
                    format!("插件 `{plugin}` 当前处于 {other:?} 状态，不支持 restart"),
                ));
            }
        }

        self.emit_audit(AuditEvent::ManagementOp(format!(
            "caller={caller} op=restart plugin={plugin}"
        )));
        Ok(())
    }

    /// 为处于 `Failed`（迁移 `Failed -> Loaded -> Initialized -> Active`）或 `Stopped`
    /// （装入新实例后迁移 `Stopped -> Initialized -> Active`）的节点分配新 `InstanceId` 并重建实例。
    async fn recreate_from_stopped_or_failed(
        self: &Arc<Self>,
        node: usize,
        from_failed: bool,
    ) -> std::result::Result<(), String> {
        let n = self.node(node);
        // 先确保旧实例槽位已被释放，随后轮换全新的 InstanceId
        self.release_slot(node);
        let new_inst_id = {
            let mut rt = n.runtime.lock().unwrap();
            let fresh = InstanceId::next();
            rt.instance_id = fresh;
            rt.fault_pending = false;
            fresh
        };

        if let Err(reason) = self.try_acquire_stdio(node) {
            return Err(self.fail(node, reason));
        }

        let mut instance: Option<Arc<dyn Instance>> = None;
        if let Some(factory) = &n.factory {
            let host = HostCtx::new(
                Caller {
                    plugin: n.manifest.identity(),
                    instance: new_inst_id,
                },
                n.manifest.clone(),
                self.registry.clone(),
                self.router.clone(),
            )
            .with_host_contract_packages(self.host_contract_packages.clone())
            .with_permissions_override(n.pending_grants.lock().unwrap().clone())
            .with_kernel_permissions(n.kernel_perms.clone())
            .with_contracts(self.contracts.clone())
            .with_loaders(self.loaders.clone())
            .with_loopback_controller(self.loopback_controller())
            .with_loopback_provider(
                n.is_loopback_provider && n.manifest.plugin.name == acl::LOOPBACK_PACKAGE,
            );

            let created = self
                .run_callback("装入", async {
                    instance = Some(factory.create(host).await?);
                    Ok(())
                })
                .await;
            if let Err(reason) = created {
                if !from_failed {
                    return Err(self.fail(node, reason));
                }
                n.runtime.lock().unwrap().reason = Some(reason.clone());
                self.release_stdio(new_inst_id);
                return Err(reason);
            }
        }

        // 若有待重启生效的权限更新（ADR-016 `RestartRequired`），在 init 前下发给新实例
        if let (Some(inst), Some(grants)) =
            (instance.as_ref(), n.pending_grants.lock().unwrap().clone())
        {
            let _ = inst.update_grants(grants);
        }

        let slot = instance.clone().map(|inst| {
            InstanceSlot::with_limits(new_inst_id, n.manifest.identity(), inst, n.limits)
        });
        if let Some(slot) = &slot {
            self.router.attach_slot(slot);
        }
        n.runtime.lock().unwrap().slot = slot;

        if from_failed {
            self.transition(node, PluginState::Loaded, None);
        }

        if let Some(inst) = &instance {
            if let Err(reason) = self.run_callback("init", inst.init(n.config.clone())).await {
                return Err(self.fail(node, reason));
            }
        }
        self.transition(node, PluginState::Initialized, None);

        if let Some(inst) = &instance {
            if let Err(reason) = self.run_callback("start", inst.start()).await {
                return Err(self.fail(node, reason));
            }
        }

        if !self.activate(node) {
            let reason = self
                .node(node)
                .runtime
                .lock()
                .unwrap()
                .reason
                .clone()
                .unwrap_or_else(|| "重启激活后立即发生故障".into());
            return Err(reason);
        }
        Ok(())
    }

    pub(crate) async fn runtime_update_grants_from_caller(
        self: &Arc<Self>,
        caller_name: &str,
        target_plugin: &str,
        grants_bytes: Bytes,
    ) -> Result<GrantOutcome> {
        self.ensure_running().await?;
        let _mgmt = self.mgmt_lock.lock().await;
        let target_idx = self.find_live_node(target_plugin)?;
        let target_node = self.node(target_idx);

        // 支持 TOML 文本字节或 CBOR Map 编码的新授权表（ADR-016）
        let new_grants_table = parse_grants_payload(&grants_bytes)?;

        let (config_dir, data_dir, workspace, publisher_trust) = {
            let guard = self.install_ctx.lock().unwrap();
            match guard.as_ref() {
                Some(ctx) => {
                    let pub_key = target_node.manifest.plugin.publisher.as_str();
                    let trust = ctx
                        .profile
                        .publishers
                        .values()
                        .find(|e| e.key == pub_key)
                        .and_then(|e| e.trust.clone());
                    (
                        ctx.config_dir.clone(),
                        ctx.profile.app.data_dir.clone(),
                        ctx.profile.app.workspace.clone(),
                        trust,
                    )
                }
                None => (PathBuf::from("."), None, None, None),
            }
        };
        let paths = paths_for(
            &config_dir,
            data_dir.as_deref(),
            workspace.as_deref(),
            &target_node.manifest.plugin.name,
        )
        .map_err(|m| ZpfError::new(ErrorCode::InvalidArgument, m))?;

        let caller_perms = KernelPermissions {
            kernel_manage: true,
            ..Default::default()
        };
        if let Err(err) = acl::check_update_grants_with_context(
            caller_name,
            &caller_perms,
            &target_node.manifest,
            &new_grants_table,
            Some(&paths),
            publisher_trust.as_deref(),
            acl::detect_host_proc_enforcement(),
        ) {
            self.emit_audit(AuditEvent::AclDenied(err.message.clone()));
            return Err(err);
        }

        let (effective_toml, warnings) = effective_permissions_toml(
            &target_node.manifest.permissions,
            &new_grants_table,
            &paths,
        )?;
        for w in warnings {
            tracing::warn!(plugin = %target_node.manifest.identity(), "{w}");
        }
        let effective_bytes = Bytes::from(effective_toml.clone());

        let is_inproc_native = target_node.manifest.runtime.loader == LoaderKind::Native;
        let fallback_outcome = if is_inproc_native {
            // ADR-016 第 2 节：进程内 native 权限为“仅声明”，未实现 update_grants 入口时只更新内核记录并返回 Applied
            GrantOutcome::Applied
        } else {
            GrantOutcome::RestartRequired
        };

        let slot = target_node.runtime.lock().unwrap().slot.clone();
        let outcome = match slot.as_deref().and_then(InstanceSlot::instance) {
            Some(inst) => match inst.update_grants(effective_bytes.clone()) {
                Some(Ok(out)) => {
                    *target_node.pending_grants.lock().unwrap() = Some(effective_bytes);
                    out
                }
                Some(Err(e)) => return Err(e),
                None => {
                    *target_node.pending_grants.lock().unwrap() = Some(effective_bytes);
                    fallback_outcome
                }
            },
            None => {
                *target_node.pending_grants.lock().unwrap() = Some(effective_bytes);
                fallback_outcome
            }
        };

        self.emit_audit(AuditEvent::GrantsUpdated(format!(
            "caller={caller_name} plugin={} outcome={outcome:?} effective_len={}",
            target_node.manifest.plugin.name,
            effective_toml.len()
        )));
        Ok(outcome)
    }

    fn parse_restart_policy(manifest: &Manifest) -> (RestartMode, u32, Duration, Duration) {
        let lc = &manifest.runtime.lifecycle;
        let mode = match lc.restart.as_deref().unwrap_or("on-failure") {
            "never" => RestartMode::Never,
            "always" => RestartMode::Always,
            _ => RestartMode::OnFailure,
        };
        let max_restarts = lc.max_restarts.unwrap_or(DEFAULT_MAX_RESTARTS);
        let (min_backoff, max_backoff) = lc
            .restart_backoff
            .as_deref()
            .and_then(parse_backoff_range)
            .unwrap_or((Duration::from_secs(1), Duration::from_secs(30)));
        (mode, max_restarts, min_backoff, max_backoff)
    }

    fn schedule_auto_restart_if_needed(self: &Arc<Self>, node: usize, faulted_inst: InstanceId) {
        let n = self.node(node);
        // Wasm 加载器内部已按 ZLoadRequest.{restart, max_restarts} 完成单次 trap 重建，上报到内核时预算已尽
        if n.manifest.runtime.loader == LoaderKind::Wasm {
            return;
        }
        let (mode, max_restarts, min_backoff, max_backoff) =
            Self::parse_restart_policy(&n.manifest);
        if mode == RestartMode::Never || max_restarts == 0 {
            return;
        }

        let now = Instant::now();
        let (attempt_idx, gen) = {
            let mut rt = n.runtime.lock().unwrap();
            if rt.retired
                || rt.instance_id != faulted_inst
                || rt.machine.state() != PluginState::Failed
            {
                return;
            }
            rt.restart_timestamps
                .retain(|&ts| now.saturating_duration_since(ts) <= RESTART_WINDOW);
            if rt.restart_timestamps.len() >= max_restarts as usize {
                let exhausted = format!(
                    "已达到统计窗口内最大自动重启次数上限（{max_restarts} 次），保持 Failed"
                );
                tracing::warn!(plugin = %n.manifest.plugin.name, "{exhausted}");
                rt.reason = Some(exhausted);
                return;
            }
            let idx = rt.restart_timestamps.len() as u32;
            rt.restart_timestamps.push(now);
            rt.restart_generation += 1;
            (idx, rt.restart_generation)
        };

        let factor = 1u32.checked_shl(attempt_idx.min(16)).unwrap_or(u32::MAX);
        let delay = min_backoff.saturating_mul(factor).min(max_backoff);
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            let Some(inner) = weak.upgrade() else {
                return;
            };
            if *inner.phase.lock().await != Phase::Running {
                return;
            }
            let _mgmt = inner.mgmt_lock.lock().await;
            let still_valid = {
                let n = inner.node(node);
                let rt = n.runtime.lock().unwrap();
                !rt.retired
                    && rt.restart_generation == gen
                    && rt.instance_id == faulted_inst
                    && rt.machine.state() == PluginState::Failed
            };
            if !still_valid {
                return;
            }
            if let Err(reason) = inner.recreate_from_stopped_or_failed(node, true).await {
                let cur_inst = inner.node(node).instance_id();
                inner.schedule_auto_restart_if_needed(node, cur_inst);
                tracing::warn!("自动退避重启失败: {reason}");
            } else {
                inner.emit_audit(AuditEvent::ManagementOp(format!(
                    "caller=kernel op=auto-restart plugin={} attempt={}",
                    inner.name_of(node),
                    attempt_idx + 1
                )));
            }
        });
    }

    // =========================================================================
    // 节点级基础生命周期操作
    // =========================================================================

    fn state_of(&self, node: usize) -> PluginState {
        self.node(node).runtime.lock().unwrap().machine.state()
    }

    fn name_of(&self, node: usize) -> String {
        self.node(node).manifest.plugin.name.clone()
    }

    /// 执行一次状态迁移并广播事件。非法迁移是内核自身的 bug，只记录错误。
    fn transition(&self, node: usize, to: PluginState, reason: Option<String>) {
        let n = self.node(node);
        let mut rt = n.runtime.lock().unwrap();
        self.transition_locked(&mut rt, to, reason);
    }

    /// 只有节点当前恰好处于 `from` 时才迁移，检查与迁移在同一把锁里。返回是否由本次调用完成了迁移。
    /// 并发的 `stop` 与故障处理靠它决定谁先到、谁来做后续的副作用。
    fn transition_if(
        &self,
        node: usize,
        from: PluginState,
        to: PluginState,
        reason: Option<String>,
    ) -> bool {
        let n = self.node(node);
        let mut rt = n.runtime.lock().unwrap();
        rt.machine.state() == from && self.transition_locked(&mut rt, to, reason)
    }

    /// 在已经持有节点锁时迁移。事件在锁内发送（广播发送不会阻塞），
    /// 同一个节点的事件顺序因此与迁移顺序一致。
    fn transition_locked(
        &self,
        rt: &mut NodeRuntime,
        to: PluginState,
        reason: Option<String>,
    ) -> bool {
        let event = match rt.machine.transition(to, reason.clone()) {
            Ok(event) => {
                rt.reason = reason;
                event
            }
            Err(e) => {
                tracing::error!("内核 bug: {e}");
                return false;
            }
        };
        match &event.reason {
            Some(reason) => tracing::info!(
                "插件 {} {:?} -> {:?}: {reason}",
                event.plugin,
                event.from,
                event.to
            ),
            None => tracing::info!("插件 {} {:?} -> {:?}", event.plugin, event.from, event.to),
        }
        // 没有订阅者时发送失败是正常的
        let _ = self.events.send(event);
        true
    }

    /// 清理插件已经留下的痕迹，再迁移到 `Failed`（用于启动阶段的失败）。返回原因，方便直接 `Err(...)`。
    fn fail(&self, node: usize, reason: String) -> String {
        self.cleanup_failed(node, &reason);
        self.transition(node, PluginState::Failed, Some(reason.clone()));
        reason
    }

    /// 已经 `Active` 的插件发生故障：只有赢得 `Active -> Failed` 的一方才做清理。
    fn fail_active(self: &Arc<Self>, node: usize, reason: String) -> bool {
        let faulted_inst = self.node(node).instance_id();
        if !self.transition_if(
            node,
            PluginState::Active,
            PluginState::Failed,
            Some(reason.clone()),
        ) {
            return false;
        }
        self.cleanup_failed(node, &reason);
        self.schedule_auto_restart_if_needed(node, faulted_inst);
        true
    }

    pub(crate) fn tty_hub(&self) -> &TtyHub {
        &self.tty_hub
    }

    pub(crate) fn is_tty_owner_plugin(&self, plugin_name: &str) -> bool {
        self.tty_owner
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|(_, holder)| holder == plugin_name)
    }

    /// 抢占 `host.stdio` 与 `host.tty` 全局独占权限（07 章第 3.2 节）。同一实例重复获取幂等成功；被其他活跃实例持有时失败。
    fn try_acquire_stdio(&self, node: usize) -> std::result::Result<(), String> {
        self.try_acquire_stdio_allowing(node, None)
    }

    fn try_acquire_stdio_allowing(
        &self,
        node: usize,
        allow_takeover_from: Option<InstanceId>,
    ) -> std::result::Result<(), String> {
        let n = self.node(node);
        let inst_id = n.instance_id();
        let mut acquired_stdio_now = false;

        if n.kernel_perms.host_stdio {
            let mut guard = self.stdio_owner.lock().unwrap();
            match guard.as_ref() {
                None => {
                    *guard = Some((inst_id, n.manifest.plugin.name.clone()));
                    acquired_stdio_now = true;
                }
                Some((id, _)) if *id == inst_id => {}
                Some((id, _)) if Some(*id) == allow_takeover_from => {
                    *guard = Some((inst_id, n.manifest.plugin.name.clone()));
                    acquired_stdio_now = true;
                }
                Some((_, holder)) => {
                    return Err(format!(
                        "PermissionDenied: 全局独占权限 `host.stdio` 已被活跃插件 `{holder}` 持有"
                    ));
                }
            }
        }

        if n.kernel_perms.host_tty {
            let mut guard = self.tty_owner.lock().unwrap();
            match guard.as_ref() {
                None => {
                    *guard = Some((inst_id, n.manifest.plugin.name.clone()));
                }
                Some((id, _)) if *id == inst_id => {}
                Some((id, _)) if Some(*id) == allow_takeover_from => {
                    *guard = Some((inst_id, n.manifest.plugin.name.clone()));
                }
                Some((_, holder)) => {
                    let holder_name = holder.clone();
                    drop(guard);
                    if acquired_stdio_now {
                        let mut sguard = self.stdio_owner.lock().unwrap();
                        if sguard.as_ref().is_some_and(|(id, _)| *id == inst_id) {
                            *sguard = None;
                        }
                    }
                    return Err(format!(
                        "PermissionDenied: 全局独占权限 `host.tty` 已被活跃插件 `{holder_name}` 持有"
                    ));
                }
            }
        }

        Ok(())
    }

    fn release_stdio(&self, instance_id: InstanceId) {
        {
            let mut guard = self.stdio_owner.lock().unwrap();
            if guard.as_ref().is_some_and(|(id, _)| *id == instance_id) {
                *guard = None;
            }
        }
        {
            let mut guard = self.tty_owner.lock().unwrap();
            if guard.as_ref().is_some_and(|(id, _)| *id == instance_id) {
                *guard = None;
            }
        }
    }

    fn cleanup_failed(&self, node: usize, reason: &str) {
        let n = self.node(node);
        let inst_id = n.instance_id();
        let slot = n.runtime.lock().unwrap().slot.clone();
        self.registry.withdraw(inst_id);
        if let Some(slot) = slot {
            slot.close();
            slot.cancel_with(ZpfError::new(
                ErrorCode::PluginFault,
                format!("插件 {} 已失败: {reason}", slot.plugin()),
            ));
        }
        self.release_stdio(inst_id);
        self.scopes.dispose_instance(inst_id);
        self.router.release_owner(inst_id);
        self.loaders.remove_owner(inst_id);
    }

    /// wasm / js / proc 已经挂上延迟工厂时，kind 缺失留到 `create` 再失败。
    /// 没有工厂的非 native 加载器在这里拒绝。
    fn loader_problem(&self, node: usize) -> Option<String> {
        let n = self.node(node);
        let name = &n.manifest.plugin.name;
        match n.manifest.runtime.loader {
            LoaderKind::Native if n.factory.is_none() => {
                Some(format!("插件 {name} 是 native 插件，但没有提供装入入口"))
            }
            LoaderKind::Native | LoaderKind::ContractOnly => None,
            LoaderKind::Wasm | LoaderKind::Js | LoaderKind::Proc | LoaderKind::Exec
                if n.factory.is_some() =>
            {
                None
            }
            other => Some(format!(
                "找不到加载器: 插件 {name} 需要 {} 加载器",
                other.as_str()
            )),
        }
    }

    /// 跳过一个无法启动的节点：停在 `Resolved`，记录原因。
    fn skip(&self, node: usize, culprit: usize) {
        let reason = format!("因上游插件 {} 不可用而跳过", self.name_of(culprit));
        tracing::warn!("插件 {}: {reason}", self.name_of(node));
        self.node(node).runtime.lock().unwrap().reason = Some(reason);
    }

    fn emit_rejected(&self) {
        let events = std::mem::take(&mut *self.rejected_events.lock().unwrap());
        for event in events {
            tracing::warn!(
                "插件 {} 在装入前失败: {}",
                event.plugin,
                event.reason.as_deref().unwrap_or("")
            );
            let _ = self.events.send(event);
        }
    }

    /// 带超时地执行一个生命周期回调。
    async fn run_callback(
        &self,
        what: &str,
        fut: impl Future<Output = Result<()>>,
    ) -> std::result::Result<(), String> {
        let timeout = self.cfg.callback_timeout;
        match tokio::time::timeout(timeout, fut).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(format!("{what}失败: {e}")),
            Err(_) => Err(format!("{what}超时（{timeout:?}）")),
        }
    }

    /// `stop` 回调在独立任务里执行：它 panic 或超时都只会变成一条警告，
    /// 不会让插件卡在 `Stopping`。
    async fn run_stop(&self, instance: Arc<dyn Instance>) -> std::result::Result<(), String> {
        let timeout = self.cfg.callback_timeout;
        let mut task = tokio::spawn(async move { instance.stop().await });
        match tokio::time::timeout(timeout, &mut task).await {
            Ok(Ok(Ok(()))) => Ok(()),
            Ok(Ok(Err(e))) => Err(format!("stop失败: {e}")),
            Ok(Err(e)) => Err(format!("stop 回调异常: {e}")),
            Err(_) => {
                task.abort();
                Err(format!("stop超时（{timeout:?}）"))
            }
        }
    }

    /// `Resolved -> Loaded -> Initialized`，之后由 `activate` 发布并进入 `Active`。失败时已经迁移到 `Failed`。
    async fn start_node(self: &Arc<Self>, node: usize) -> std::result::Result<(), String> {
        self.start_node_allowing_stdio(node, None).await
    }

    async fn start_node_allowing_stdio(
        self: &Arc<Self>,
        node: usize,
        allow_stdio_from: Option<InstanceId>,
    ) -> std::result::Result<(), String> {
        let instance = self.load_and_init_node(node, allow_stdio_from).await?;
        if let Some(instance) = &instance {
            if let Err(reason) = self.run_callback("start", instance.start()).await {
                return Err(self.fail(node, reason));
            }
        }
        // 发布能力并进入 Active 由 `activate` 在整层结束后（或升级切换时）统一完成
        Ok(())
    }

    /// 将插件清单中的静态 `hook_points`、`hooks`、`extension_points`、`contributes` 发布到 `ExtRegistry`
    /// 并绑定到该实例根作用域。任一项因权限或格式失败时立即回滚该实例作用域并返回错误，避免半发布残留。
    fn publish_manifest_ext(&self, node: usize, slot: &Arc<InstanceSlot>) -> Result<()> {
        let n = self.node(node);
        let m = &n.manifest;
        if m.hook_points.is_empty()
            && m.hooks.is_empty()
            && m.extension_points.is_empty()
            && m.contributes.is_empty()
        {
            return Ok(());
        }

        let inst_id = n.instance_id();
        let caller = Caller {
            plugin: m.identity(),
            instance: inst_id,
        };
        let root_scope = self.scopes.root_of(inst_id);
        let perms = &n.kernel_perms;

        let res: Result<()> = (|| {
            for hp in &m.hook_points {
                let spec = HookPointSpec {
                    id: hp.id.clone(),
                    mode: match hp.mode {
                        HookModeDecl::Observe => HookMode::Observe,
                        HookModeDecl::Transform => HookMode::Transform,
                        HookModeDecl::Gate => HookMode::Gate,
                        HookModeDecl::Collect => HookMode::Collect,
                    },
                    payload_type: hp.payload.clone(),
                    matcher_field: hp.matcher_field.clone(),
                    timeout_ms: hp.timeout.map(duration_to_timeout_ms),
                    fail: match hp.fail {
                        FailPolicyDecl::Open => FailPolicy::Open,
                        FailPolicyDecl::Closed => FailPolicy::Closed,
                    },
                    aliases: hp.aliases.clone(),
                    doc: hp.doc.clone(),
                };
                self.ext
                    .declare_point(&caller, root_scope, spec, false, perms)?;
            }

            for h in &m.hooks {
                let sub = SubscriptionSpec {
                    point: h.point.clone(),
                    handler: h.handler.clone(),
                    matcher: h.matcher.clone(),
                    filter: h
                        .filter
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect(),
                    priority: h.priority,
                    timeout_ms: h.timeout.map(duration_to_timeout_ms),
                };
                self.ext
                    .subscribe_slot(&caller, root_scope, slot.clone(), sub, false, perms)?;
            }

            for ep in &m.extension_points {
                self.ext.declare_extension_point(
                    &caller,
                    root_scope,
                    ep.id.clone(),
                    ep.schema.clone(),
                    ep.doc.clone(),
                    false,
                    perms,
                )?;
            }

            for c in &m.contributes {
                let json_val = toml_value_to_json(&c.descriptor)?;
                let descriptor = cbor_wire::encode_json_value_canonical(&json_val);
                self.ext
                    .contribute(&caller, root_scope, &c.point, descriptor)?;
            }
            Ok(())
        })();

        if let Err(err) = res {
            self.scopes.dispose_instance(inst_id);
            return Err(err);
        }
        Ok(())
    }

    /// 发布能力并进入 `Active`。返回 `false` 表示插件在此之前已经失败，或在发布后
    /// 立刻被报告了故障（此时已经转入 `Failed`）。
    fn activate(self: &Arc<Self>, node: usize) -> bool {
        if self.state_of(node) != PluginState::Initialized {
            return false;
        }
        let n = self.node(node);
        let slot = n.runtime.lock().unwrap().slot.clone();
        if let Some(slot) = &slot {
            if let Err(e) = self.publish_manifest_ext(node, slot) {
                self.fail(node, format!("发布静态扩展清单失败: {e}"));
                return false;
            }
            self.registry.publish(slot);
        }
        self.transition(node, PluginState::Active, None);
        let faulted = std::mem::take(&mut n.runtime.lock().unwrap().fault_pending);
        if faulted {
            self.fail_active(node, FAULT_REASON.to_string());
            return false;
        }
        true
    }

    fn check_unload_safe_veto(
        &self,
        n: &Node,
        slot: Option<&Arc<InstanceSlot>>,
        inst_id: InstanceId,
    ) {
        if !n.manifest.runtime.unload_safe {
            return;
        }
        if let Some(inst) = slot.map(Arc::as_ref).and_then(InstanceSlot::instance) {
            if self.router.anonymous_object_count_of(inst_id) > 0 || inst.has_pending_completions()
            {
                inst.veto_physical_unload();
            }
        }
    }

    /// `Active -> Stopping -> Stopped -> Unloaded`。
    async fn stop_node(self: &Arc<Self>, node: usize) {
        let n = self.node(node);
        let inst_id = n.instance_id();
        if !self.transition_if(node, PluginState::Active, PluginState::Stopping, None) {
            // 在读到 Active 之后、迁移之前，故障处理抢先把它标成了 Failed：按失败的插件卸载
            if self.state_of(node) == PluginState::Failed {
                self.unload_failed(node);
            }
            return;
        }
        let slot = n.runtime.lock().unwrap().slot.clone();
        // 先从快照移除，新的查找看不到它；再排空在途调用
        self.registry.withdraw(inst_id);
        if let Some(slot) = &slot {
            slot.mark_invalidated();
            let drain_timeout = n
                .manifest
                .runtime
                .lifecycle
                .drain_timeout
                .unwrap_or(self.cfg.drain_timeout);
            match slot.drain(drain_timeout, self.cfg.drain_grace).await {
                DrainOutcome::Clean => {}
                DrainOutcome::Forced { cancelled } => tracing::warn!(
                    "插件 {} 排空超时，已取消 {cancelled} 个在途调用或流",
                    slot.plugin()
                ),
                DrainOutcome::Stuck { remaining } => tracing::error!(
                    "插件 {} 宽限期结束后仍有 {remaining} 个在途调用或流未结束",
                    slot.plugin()
                ),
            }
            if let Some(instance) = slot.instance() {
                if let Err(reason) = self.run_stop(instance).await {
                    tracing::warn!("插件 {}: {reason}", slot.plugin());
                }
            }
        }
        self.transition(node, PluginState::Stopped, None);
        self.transition(node, PluginState::Unloaded, None);
        self.release_stdio(inst_id);
        self.scopes.dispose_instance(inst_id);
        self.router.release_owner(inst_id);
        self.loaders.remove_owner(inst_id);
        self.check_unload_safe_veto(&n, slot.as_ref(), inst_id);
        self.release_slot(node);
    }

    fn unload_failed(&self, node: usize) {
        let n = self.node(node);
        let inst_id = n.instance_id();
        let slot = n.runtime.lock().unwrap().slot.clone();
        self.transition(node, PluginState::Unloaded, None);
        self.release_stdio(inst_id);
        self.scopes.dispose_instance(inst_id);
        self.router.release_owner(inst_id);
        self.loaders.remove_owner(inst_id);
        self.check_unload_safe_veto(&n, slot.as_ref(), inst_id);
        self.release_slot(node);
    }

    fn unload_resolved(&self, node: usize) {
        let n = self.node(node);
        let inst_id = n.instance_id();
        let reason = n.runtime.lock().unwrap().reason.clone();
        self.registry.withdraw(inst_id);
        if let Some(slot) = n.runtime.lock().unwrap().slot.clone() {
            slot.close();
        }
        self.transition(node, PluginState::Unloaded, reason);
        self.release_stdio(inst_id);
        self.scopes.dispose_instance(inst_id);
        self.router.release_owner(inst_id);
        self.loaders.remove_owner(inst_id);
        self.release_slot(node);
    }

    /// 卸载收尾：让槽位放掉实例（槽位可能还被 sticky 句柄、注册表条目引用），并清掉节点上的引用。
    fn release_slot(&self, node: usize) {
        let n = self.node(node);
        let slot = {
            let mut rt = n.runtime.lock().unwrap();
            rt.lazy = None;
            rt.slot.take()
        };
        if let Some(slot) = slot {
            slot.release_instance();
        }
    }

    /// 为懒激活节点创建占位槽位并预发布静态 `[[provides]]`，节点保持在 `Resolved` 状态。
    fn prepare_lazy_node(self: &Arc<Self>, node: usize) -> bool {
        if self.state_of(node) != PluginState::Resolved {
            return false;
        }
        let n = self.node(node);
        let inst_id = n.instance_id();
        let lazy = Arc::new(LazyInstance::new(Arc::downgrade(self), node));
        let slot = InstanceSlot::with_limits(
            inst_id,
            n.manifest.identity(),
            lazy.clone() as Arc<dyn Instance>,
            n.limits,
        );
        self.router.attach_slot(&slot);
        {
            let mut rt = n.runtime.lock().unwrap();
            rt.slot = Some(slot.clone());
            rt.lazy = Some(lazy);
        }
        if let Err(e) =
            self.registry
                .prepublish_with_owner(&slot, &n.manifest.provides, Some(&n.manifest))
        {
            self.fail(node, format!("预发布静态能力失败: {e}"));
            return false;
        }
        if let Err(e) = self.publish_manifest_ext(node, &slot) {
            self.fail(node, format!("预发布静态扩展清单失败: {e}"));
            return false;
        }
        true
    }

    /// 首次调用触发的单飞激活：`Resolved -> Loaded -> Initialized -> Active`。
    async fn activate_lazy_node(self: &Arc<Self>, node: usize) -> Result<Arc<dyn Instance>> {
        let n = self.node(node);
        let inst_id = n.instance_id();
        let name = self.name_of(node);
        if self.state_of(node) != PluginState::Resolved {
            return Err(ZpfError::new(
                ErrorCode::Unavailable,
                format!("插件 {name} 当前不处于可懒激活状态"),
            ));
        }
        let Some(slot) = n.runtime.lock().unwrap().slot.clone() else {
            return Err(ZpfError::new(
                ErrorCode::Unavailable,
                format!("插件 {name} 的槽位不存在"),
            ));
        };
        let Some(factory) = &n.factory else {
            let reason = self.fail(node, format!("懒激活插件 {name} 缺少装入工厂"));
            return Err(ZpfError::new(ErrorCode::Unavailable, reason));
        };
        if let Err(reason) = self.try_acquire_stdio(node) {
            let msg = self.fail(node, reason);
            return Err(ZpfError::new(
                ErrorCode::Unavailable,
                format!("懒激活插件 {name} 失败: {msg}"),
            ));
        }

        let host = HostCtx::new(
            Caller {
                plugin: n.manifest.identity(),
                instance: inst_id,
            },
            n.manifest.clone(),
            self.registry.clone(),
            self.router.clone(),
        )
        .with_host_contract_packages(self.host_contract_packages.clone())
        .with_permissions_override(n.pending_grants.lock().unwrap().clone())
        .with_kernel_permissions(n.kernel_perms.clone())
        .with_contracts(self.contracts.clone())
        .with_loaders(self.loaders.clone())
        .with_loopback_controller(self.loopback_controller())
        .with_loopback_provider(
            n.is_loopback_provider && n.manifest.plugin.name == acl::LOOPBACK_PACKAGE,
        );

        let mut real_opt: Option<Arc<dyn Instance>> = None;
        if let Err(reason) = self
            .run_callback("装入", async {
                real_opt = Some(factory.create(host).await?);
                Ok(())
            })
            .await
        {
            let msg = self.fail(node, reason);
            return Err(ZpfError::new(
                ErrorCode::Unavailable,
                format!("懒激活插件 {name} 失败: {msg}"),
            ));
        }
        let real = real_opt.expect("装入成功后必有实例");
        self.transition(node, PluginState::Loaded, None);

        if let Err(reason) = self.run_callback("init", real.init(n.config.clone())).await {
            let msg = self.fail(node, reason);
            return Err(ZpfError::new(
                ErrorCode::Unavailable,
                format!("懒激活插件 {name} 失败: {msg}"),
            ));
        }
        self.transition(node, PluginState::Initialized, None);

        if let Err(reason) = self.run_callback("start", real.start()).await {
            let msg = self.fail(node, reason);
            return Err(ZpfError::new(
                ErrorCode::Unavailable,
                format!("懒激活插件 {name} 失败: {msg}"),
            ));
        }

        // 在 `init` 与 `start` 全部完成后才替换槽位实例并转正注册表，
        // 保证不会有任何并发调用在 `start` 返回之前进入真实实例。
        slot.replace_instance(real.clone());
        self.registry.promote_prepublished(&slot);
        {
            let mut rt = n.runtime.lock().unwrap();
            rt.lazy = None;
        }
        self.transition(node, PluginState::Active, None);

        let faulted = std::mem::take(&mut n.runtime.lock().unwrap().fault_pending);
        if faulted {
            self.fail_active(node, FAULT_REASON.to_string());
            return Err(ZpfError::new(ErrorCode::PluginFault, FAULT_REASON));
        }
        Ok(real)
    }

    /// 路由报告某个实例返回了 `PluginFault`。
    ///
    /// - `Active`：转入 `Failed`、撤回能力并按重启策略触发指数退避重启；
    /// - `Loaded`/`Initialized`（能力刚发布、还没进入 `Active`）：记下来，进入 `Active` 时处理；
    /// - 其他状态（正在停止、已经失败或卸载）：忽略。
    fn on_fault(self: &Arc<Self>, instance: InstanceId) {
        let nodes = self.nodes_snapshot();
        let Some(node) = nodes.iter().position(|n| n.instance_id() == instance) else {
            return;
        };
        let n = &nodes[node];
        let failed_now = {
            let mut rt = n.runtime.lock().unwrap();
            if rt.instance_id != instance {
                return;
            }
            match rt.machine.state() {
                PluginState::Active => {
                    // 先撤回能力并停止接受调用，再对外报告 `Failed`：订阅者看到事件之后立刻发起的
                    // 调用不会再被路由到已经失败的实例（两个操作都是幂等的，`cleanup_failed` 会再做一遍）
                    self.registry.withdraw(instance);
                    if let Some(slot) = &rt.slot {
                        slot.close();
                    }
                    self.transition_locked(&mut rt, PluginState::Failed, Some(FAULT_REASON.into()))
                }
                PluginState::Loaded | PluginState::Initialized => {
                    rt.fault_pending = true;
                    false
                }
                _ => false,
            }
        };
        if failed_now {
            self.cleanup_failed(node, FAULT_REASON);
            self.schedule_auto_restart_if_needed(node, instance);
        }
    }

    fn spawn_fault_watcher(self: &Arc<Self>) {
        let Some(mut rx) = self.fault_rx.lock().unwrap().take() else {
            return;
        };
        // 只持有弱引用：内核被销毁后，发送端随之关闭，任务自然结束
        let weak = Arc::downgrade(self);
        let task = tokio::spawn(async move {
            while let Some(instance) = rx.recv().await {
                let Some(inner) = weak.upgrade() else { break };
                inner.on_fault(instance);
            }
        });
        *self.fault_task.lock().unwrap() = Some(task);
    }
}

fn duration_to_timeout_ms(d: Duration) -> u64 {
    if d.is_zero() {
        0
    } else {
        u64::try_from(d.as_millis()).unwrap_or(u64::MAX).max(1)
    }
}

fn toml_value_to_json(val: &toml::Value) -> Result<serde_json::Value> {
    match val {
        toml::Value::String(s) => Ok(serde_json::Value::String(s.clone())),
        toml::Value::Integer(i) => Ok(serde_json::Value::Number((*i).into())),
        toml::Value::Float(f) => serde_json::Number::from_f64(*f)
            .map(serde_json::Value::Number)
            .ok_or_else(|| {
                ZpfError::new(
                    ErrorCode::InvalidArgument,
                    format!("清单贡献描述项包含非有限浮点数 {f}，无法编码为确定性 CBOR"),
                )
            }),
        toml::Value::Boolean(b) => Ok(serde_json::Value::Bool(*b)),
        toml::Value::Datetime(dt) => Ok(serde_json::Value::String(dt.to_string())),
        toml::Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(toml_value_to_json(item)?);
            }
            Ok(serde_json::Value::Array(out))
        }
        toml::Value::Table(tbl) => {
            let mut map = serde_json::Map::with_capacity(tbl.len());
            for (k, v) in tbl {
                map.insert(k.clone(), toml_value_to_json(v)?);
            }
            Ok(serde_json::Value::Object(map))
        }
    }
}

fn parse_backoff_range(raw: &str) -> Option<(Duration, Duration)> {
    let (lo_s, hi_s) = raw.split_once("..")?;
    let lo = parse_duration_simple(lo_s.trim())?;
    let hi = parse_duration_simple(hi_s.trim())?;
    Some((lo, hi.max(lo)))
}

fn parse_duration_simple(s: &str) -> Option<Duration> {
    if let Some(v) = s.strip_suffix("ms") {
        v.trim().parse::<u64>().ok().map(Duration::from_millis)
    } else if let Some(v) = s.strip_suffix("us") {
        v.trim().parse::<u64>().ok().map(Duration::from_micros)
    } else if let Some(v) = s.strip_suffix("ns") {
        v.trim().parse::<u64>().ok().map(Duration::from_nanos)
    } else if let Some(v) = s.strip_suffix('s') {
        v.trim().parse::<u64>().ok().map(Duration::from_secs)
    } else if let Some(v) = s.strip_suffix('m') {
        v.trim()
            .parse::<u64>()
            .ok()
            .map(|m| Duration::from_secs(m.saturating_mul(60)))
    } else if let Some(v) = s.strip_suffix('h') {
        v.trim()
            .parse::<u64>()
            .ok()
            .map(|h| Duration::from_secs(h.saturating_mul(3600)))
    } else {
        None
    }
}

fn parse_grants_payload(bytes: &[u8]) -> Result<toml::Table> {
    if bytes.is_empty() {
        return Ok(toml::Table::new());
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        if let Ok(table) = toml::from_str::<toml::Table>(text) {
            return Ok(table);
        }
    }
    let mut rest = bytes;
    let cv: ciborium::value::Value = ciborium::de::from_reader(&mut rest).map_err(|e| {
        ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("无法解析 grants（需为有效 TOML 字节或 CBOR Map）: {e}"),
        )
    })?;
    cbor_value_to_toml_table(&cv)
}

fn cbor_value_to_toml_table(cv: &ciborium::value::Value) -> Result<toml::Table> {
    let ciborium::value::Value::Map(entries) = cv else {
        return Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            "grants CBOR 顶层必须是 Map",
        ));
    };
    let mut table = toml::Table::new();
    for (k, v) in entries {
        let ciborium::value::Value::Text(key) = k else {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                "grants CBOR Map 的键必须是字符串",
            ));
        };
        table.insert(key.clone(), cbor_value_to_toml(v)?);
    }
    Ok(table)
}

fn cbor_value_to_toml(cv: &ciborium::value::Value) -> Result<toml::Value> {
    use ciborium::value::Value as C;
    match cv {
        C::Bool(b) => Ok(toml::Value::Boolean(*b)),
        C::Integer(i) => {
            let n = i64::try_from(i128::from(*i)).map_err(|_| {
                ZpfError::new(ErrorCode::InvalidArgument, "grants 中的整数超出 i64 范围")
            })?;
            Ok(toml::Value::Integer(n))
        }
        C::Text(s) => Ok(toml::Value::String(s.clone())),
        C::Array(items) => {
            let mut arr = Vec::with_capacity(items.len());
            for item in items {
                arr.push(cbor_value_to_toml(item)?);
            }
            Ok(toml::Value::Array(arr))
        }
        C::Map(_) => Ok(toml::Value::Table(cbor_value_to_toml_table(cv)?)),
        _ => Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            "grants CBOR 包含不支持的值类型",
        )),
    }
}

type LazyOutcomeRx = watch::Receiver<Option<Result<Arc<dyn Instance>>>>;

/// 懒激活插件在首次调用前的占位实例：单飞触发后台激活任务并将调用转发给真实实例。
struct LazyInstance {
    kernel: std::sync::Weak<Inner>,
    node: usize,
    activation: Mutex<Option<LazyOutcomeRx>>,
}

impl LazyInstance {
    fn new(kernel: std::sync::Weak<Inner>, node: usize) -> Self {
        Self {
            kernel,
            node,
            activation: Mutex::new(None),
        }
    }

    /// 关闭阶段封存：若尚未触发激活，直接填入关闭错误阻止新激活并返回 `None`；
    /// 若已经触发激活，返回完成通知接收端供 `run_shutdown` 等待激活落地。
    fn seal_for_shutdown(&self) -> Option<LazyOutcomeRx> {
        let mut guard = self.activation.lock().unwrap();
        if let Some(rx) = guard.as_ref() {
            return Some(rx.clone());
        }
        let (tx, rx) = watch::channel(Some(Err(ZpfError::new(
            ErrorCode::Unavailable,
            "内核正在关闭，取消懒激活",
        ))));
        drop(tx);
        *guard = Some(rx);
        None
    }

    async fn ensure_active(&self) -> Result<Arc<dyn Instance>> {
        let mut rx = {
            let mut guard = self.activation.lock().unwrap();
            if let Some(rx) = guard.as_ref() {
                rx.clone()
            } else {
                let (tx, rx) = watch::channel(None);
                *guard = Some(rx.clone());
                let weak = self.kernel.clone();
                let node = self.node;
                tokio::spawn(async move {
                    let outcome = match weak.upgrade() {
                        None => Err(ZpfError::new(ErrorCode::Unavailable, "内核已关闭")),
                        Some(inner) => {
                            let name = inner.name_of(node).to_string();
                            let task_inner = inner.clone();
                            match tokio::spawn(
                                async move { task_inner.activate_lazy_node(node).await },
                            )
                            .await
                            {
                                Ok(res) => res,
                                Err(e) => {
                                    let reason = format!("懒激活期间 panic: {e}");
                                    inner.fail(node, reason.clone());
                                    Err(ZpfError::new(
                                        ErrorCode::Unavailable,
                                        format!("懒激活插件 {name} 失败: {reason}"),
                                    ))
                                }
                            }
                        }
                    };
                    let _ = tx.send(Some(outcome));
                });
                rx
            }
        };
        let _ = rx.wait_for(Option::is_some).await;
        let cloned = rx.borrow().clone();
        cloned.unwrap_or_else(|| {
            Err(ZpfError::new(
                ErrorCode::Internal,
                "懒激活任务异常退出而未产生结果",
            ))
        })
    }
}

#[async_trait]
impl Instance for LazyInstance {
    async fn init(&self, _config: Bytes) -> Result<()> {
        Ok(())
    }

    async fn start(&self) -> Result<()> {
        Ok(())
    }

    async fn stop(&self) -> Result<()> {
        Ok(())
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        let real = self.ensure_active().await?;
        real.invoke(call).await
    }

    async fn open_stream(&self, call: Call, end: StreamEnd) -> Result<()> {
        let real = self.ensure_active().await?;
        real.open_stream(call, end).await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering::SeqCst;
    use std::sync::Mutex as StdMutex;

    use bytes::Bytes;

    use super::*;
    use crate::instance::Codec;
    use crate::router::{BindMode, InvokeOpts};
    use crate::testutil::{looks_up, manifest_toml, registers, MockFactory, MockInstance};
    use PluginState::*;

    type Log = Arc<StdMutex<Vec<String>>>;

    fn new_log() -> Log {
        Arc::new(StdMutex::new(Vec::new()))
    }

    fn position(log: &Log, entry: &str) -> usize {
        log.lock()
            .unwrap()
            .iter()
            .position(|e| e == entry)
            .unwrap_or_else(|| panic!("日志里没有 {entry}: {:?}", log.lock().unwrap()))
    }

    fn manifest(name: &str, extra: &str) -> Manifest {
        Manifest::parse(&manifest_toml(name, "1.0.0", extra), "t.toml").unwrap()
    }

    fn spec(name: &str, extra: &str, factory: &Arc<MockFactory>) -> PluginSpec {
        PluginSpec::new(manifest(name, extra), factory.clone())
    }

    fn mock_factory(name: &str, log: &Log) -> Arc<MockFactory> {
        Arc::new(MockFactory::new(MockInstance::new(name).with_log(log)))
    }

    const DEP_A: &str = "[dependencies]\n\"test.a\" = \"^1\"";
    const PROVIDES_ECHO: &str = "[[provides]]\ninterface = \"test.echo/echo@1.0.0\"";
    const REQUIRES_ECHO: &str =
        "[contracts]\n\"test.echo\" = \"^1\"\n[[requires]]\ninterface = \"test.echo/echo@^1\"";
    const REQUIRES_ECHO_LAZY: &str = "[contracts]\n\"test.echo\" = \"^1\"\n[[requires]]\ninterface = \"test.echo/echo@^1\"\nwhen = \"lazy\"";

    fn states(kernel: &Kernel) -> Vec<(String, PluginState)> {
        kernel
            .status()
            .into_iter()
            .map(|s| (s.name, s.state))
            .collect()
    }

    fn reason_of(kernel: &Kernel, name: &str) -> String {
        kernel
            .status()
            .into_iter()
            .find(|s| s.name == name)
            .and_then(|s| s.reason)
            .unwrap_or_default()
    }

    fn drain_events(rx: &mut broadcast::Receiver<LifecycleEvent>) -> Vec<LifecycleEvent> {
        let mut out = Vec::new();
        while let Ok(e) = rx.try_recv() {
            out.push(e);
        }
        out
    }

    #[tokio::test]
    async fn single_plugin_walks_the_happy_path_and_emits_events() {
        let log = new_log();
        let f = mock_factory("test.a", &log);
        let kernel = Kernel::builder()
            .plugin(spec("test.a", "", &f))
            .build()
            .unwrap();
        let mut rx = kernel.subscribe();
        kernel.start().await.unwrap();
        assert_eq!(kernel.state("test.a"), Some(Active));

        kernel.shutdown().await;
        assert_eq!(kernel.state("test.a"), Some(Unloaded));

        let path: Vec<(PluginState, PluginState)> = drain_events(&mut rx)
            .into_iter()
            .map(|e| (e.from, e.to))
            .collect();
        assert_eq!(
            path,
            [
                (Discovered, Resolved),
                (Resolved, Loaded),
                (Loaded, Initialized),
                (Initialized, Active),
                (Active, Stopping),
                (Stopping, Stopped),
                (Stopped, Unloaded),
            ]
        );
        assert_eq!(
            *log.lock().unwrap(),
            ["init:test.a", "start:test.a", "stop:test.a"]
        );
    }

    #[tokio::test]
    async fn hard_dependencies_start_first_and_stop_last() {
        let log = new_log();
        let (fa, fb, fc) = (
            mock_factory("test.a", &log),
            mock_factory("test.b", &log),
            mock_factory("test.c", &log),
        );
        let kernel = Kernel::builder()
            .plugin(spec("test.c", "[dependencies]\n\"test.b\" = \"^1\"", &fc))
            .plugin(spec("test.b", DEP_A, &fb))
            .plugin(spec("test.a", "", &fa))
            .build()
            .unwrap();
        kernel.start().await.unwrap();
        assert!(position(&log, "start:test.a") < position(&log, "init:test.b"));
        assert!(position(&log, "start:test.b") < position(&log, "init:test.c"));

        kernel.shutdown().await;
        assert!(position(&log, "stop:test.c") < position(&log, "stop:test.b"));
        assert!(position(&log, "stop:test.b") < position(&log, "stop:test.a"));
        assert!(states(&kernel).iter().all(|(_, s)| *s == Unloaded));
    }

    #[tokio::test]
    async fn independent_plugins_all_become_active() {
        let log = new_log();
        let fs: Vec<_> = ["test.a", "test.b", "test.c"]
            .iter()
            .map(|n| mock_factory(n, &log))
            .collect();
        let mut builder = Kernel::builder();
        for (n, f) in ["test.a", "test.b", "test.c"].iter().zip(&fs) {
            builder = builder.plugin(spec(n, "", f));
        }
        let kernel = builder.build().unwrap();
        kernel.start().await.unwrap();
        assert!(states(&kernel).iter().all(|(_, s)| *s == Active));
    }

    #[tokio::test]
    async fn failure_only_affects_downstream_plugins() {
        let log = new_log();
        let mut bad = MockInstance::new("test.a").with_log(&log);
        bad.fail_init = true;
        let fa = Arc::new(MockFactory::new(bad));
        let (fb, fc) = (mock_factory("test.b", &log), mock_factory("test.c", &log));
        let kernel = Kernel::builder()
            .plugin(spec("test.a", "", &fa))
            .plugin(spec("test.b", DEP_A, &fb))
            .plugin(spec("test.c", "", &fc))
            .build()
            .unwrap();
        kernel.start().await.unwrap();

        assert_eq!(kernel.state("test.a"), Some(Failed));
        assert!(reason_of(&kernel, "test.a").contains("init"));
        assert_eq!(kernel.state("test.b"), Some(Resolved), "下游停在 Resolved");
        assert!(
            reason_of(&kernel, "test.b").contains("test.a"),
            "并记录原因"
        );
        assert_eq!(kernel.state("test.c"), Some(Active), "无关插件照常启动");
        assert!(!log.lock().unwrap().contains(&"init:test.b".to_string()));
    }

    #[tokio::test]
    async fn transitive_downstream_is_skipped_too() {
        let log = new_log();
        let mut bad = MockInstance::new("test.a").with_log(&log);
        bad.fail_start = true;
        let fa = Arc::new(MockFactory::new(bad));
        let (fb, fc) = (mock_factory("test.b", &log), mock_factory("test.c", &log));
        let kernel = Kernel::builder()
            .plugin(spec("test.a", "", &fa))
            .plugin(spec("test.b", DEP_A, &fb))
            .plugin(spec("test.c", "[dependencies]\n\"test.b\" = \"^1\"", &fc))
            .build()
            .unwrap();
        kernel.start().await.unwrap();
        assert_eq!(kernel.state("test.b"), Some(Resolved));
        assert_eq!(kernel.state("test.c"), Some(Resolved));
    }

    #[tokio::test]
    async fn optional_dependency_failure_does_not_block_dependents() {
        let log = new_log();
        let mut bad = MockInstance::new("test.a").with_log(&log);
        bad.fail_init = true;
        let fa = Arc::new(MockFactory::new(bad));
        let fb = mock_factory("test.b", &log);
        let optional = "[dependencies]\n\"test.a\" = { version = \"^1\", optional = true }";
        let kernel = Kernel::builder()
            .plugin(spec("test.a", "", &fa))
            .plugin(spec("test.b", optional, &fb))
            .build()
            .unwrap();
        kernel.start().await.unwrap();
        assert_eq!(kernel.state("test.a"), Some(Failed));
        assert_eq!(kernel.state("test.b"), Some(Active));
    }

    /// 两个提供者实现同一个契约，消费者要求 `min` 个。
    async fn run_with_two_providers(fail: &[bool; 2], requires: &str) -> Kernel {
        let log = new_log();
        let mut builder = Kernel::builder();
        for (i, name) in ["test.p1", "test.p2"].into_iter().enumerate() {
            let mut mock = MockInstance::new(name).with_log(&log);
            mock.fail_start = fail[i];
            let factory =
                Arc::new(MockFactory::new(mock).with_init(registers("test.echo/echo@1.0.0")));
            let extra = format!("[contracts]\n\"test.echo\" = \"^1\"\n{PROVIDES_ECHO}");
            builder = builder.plugin(spec(name, &extra, &factory));
        }
        let consumer = mock_factory("test.consumer", &log);
        let kernel = builder
            .plugin(spec("test.consumer", requires, &consumer))
            .build()
            .unwrap();
        kernel.start().await.unwrap();
        kernel
    }

    #[tokio::test]
    async fn a_consumer_survives_when_another_provider_of_the_capability_is_alive() {
        let kernel = run_with_two_providers(&[true, false], REQUIRES_ECHO).await;
        assert_eq!(kernel.state("test.p1"), Some(Failed));
        assert_eq!(kernel.state("test.p2"), Some(Active));
        assert_eq!(kernel.state("test.consumer"), Some(Active));
    }

    #[tokio::test]
    async fn a_consumer_is_skipped_when_every_provider_failed() {
        let kernel = run_with_two_providers(&[true, true], REQUIRES_ECHO).await;
        assert_eq!(kernel.state("test.consumer"), Some(Resolved));
        assert!(reason_of(&kernel, "test.consumer").contains("test.p"));
    }

    #[tokio::test]
    async fn min_requires_that_many_live_providers() {
        let requires = format!("{REQUIRES_ECHO}\ncardinality = \"many\"\nmin = 2");
        let kernel = run_with_two_providers(&[true, false], &requires).await;
        assert_eq!(
            kernel.state("test.consumer"),
            Some(Resolved),
            "只剩 1 个，不足 2 个"
        );
        let kernel = run_with_two_providers(&[false, false], &requires).await;
        assert_eq!(kernel.state("test.consumer"), Some(Active));
    }

    #[tokio::test]
    async fn start_requirement_orders_startup_and_is_satisfied_during_init() {
        let log = new_log();
        let provider = Arc::new(
            MockFactory::new(MockInstance::new("test.echo").with_log(&log))
                .with_init(registers("test.echo/echo@1.0.0")),
        );
        // init 里查找 echo：只有提供者已经是 Active 才会成功
        let consumer = Arc::new(
            MockFactory::new(MockInstance::new("test.consumer").with_log(&log))
                .with_init(looks_up("test.echo/echo@^1")),
        );
        let kernel = Kernel::builder()
            .plugin(spec("test.consumer", REQUIRES_ECHO, &consumer))
            .plugin(spec("test.echo", PROVIDES_ECHO, &provider))
            .build()
            .unwrap();
        kernel.start().await.unwrap();
        assert_eq!(kernel.state("test.echo"), Some(Active));
        assert_eq!(kernel.state("test.consumer"), Some(Active));
        assert!(position(&log, "start:test.echo") < position(&log, "init:test.consumer"));
    }

    #[tokio::test]
    async fn lazy_requirement_does_not_wait_for_the_provider() {
        let log = new_log();
        let consumer = mock_factory("test.consumer", &log);
        let kernel = Kernel::builder()
            .plugin(spec("test.consumer", REQUIRES_ECHO_LAZY, &consumer))
            .build()
            .unwrap();
        kernel.start().await.unwrap();
        assert_eq!(
            kernel.state("test.consumer"),
            Some(Active),
            "lazy 依赖不阻止启动"
        );
    }

    #[tokio::test]
    async fn dependency_cycle_is_rejected_at_build() {
        let log = new_log();
        let (fa, fb) = (mock_factory("test.a", &log), mock_factory("test.b", &log));
        let err = Kernel::builder()
            .plugin(spec("test.a", "[dependencies]\n\"test.b\" = \"^1\"", &fa))
            .plugin(spec("test.b", DEP_A, &fb))
            .build()
            .err()
            .expect("应当拒绝");
        assert!(matches!(err, KernelError::Cycle(_)), "{err}");
        assert!(err.to_string().contains("test.a"));
    }

    #[tokio::test]
    async fn duplicate_plugins_are_rejected_at_build() {
        let log = new_log();
        let f = mock_factory("test.a", &log);
        let err = Kernel::builder()
            .plugin(spec("test.a", "", &f))
            .plugin(spec("test.a", "", &f))
            .build()
            .err()
            .expect("应当拒绝");
        assert!(matches!(err, KernelError::Duplicate(_)), "{err}");
    }

    #[tokio::test]
    async fn unsatisfied_dependency_fails_the_plugin_with_a_reason() {
        let log = new_log();
        let f = mock_factory("test.b", &log);
        let kernel = Kernel::builder()
            .plugin(spec("test.b", DEP_A, &f))
            .build()
            .unwrap();
        kernel.start().await.unwrap();
        assert_eq!(kernel.state("test.b"), Some(Failed));
        assert!(reason_of(&kernel, "test.b").contains("test.a"));
        assert!(log.lock().unwrap().is_empty(), "不满足依赖的插件不会被装入");
    }

    #[tokio::test]
    async fn non_native_loader_fails_with_loader_not_found() {
        let log = new_log();
        let f = mock_factory("test.w", &log);
        let text = manifest_toml("test.w", "1.0.0", "").replace("\"native\"", "\"wasm\"");
        let m = Manifest::parse(&text, "t.toml").unwrap();
        let kernel = Kernel::builder()
            .plugin(PluginSpec::new(m, f.clone()))
            .build()
            .unwrap();
        kernel.start().await.unwrap();
        assert_eq!(kernel.state("test.w"), Some(Failed));
        assert!(reason_of(&kernel, "test.w").contains("加载器"));
    }

    #[tokio::test]
    async fn contract_only_package_becomes_active_without_an_instance() {
        let text = manifest_toml("test.c", "1.0.0", "").replace("\"native\"", "\"none\"");
        let m = Manifest::parse(&text, "t.toml").unwrap();
        let kernel = Kernel::builder()
            .plugin(PluginSpec::contract_only(m))
            .build()
            .unwrap();
        kernel.start().await.unwrap();
        assert_eq!(kernel.state("test.c"), Some(Active));
        kernel.shutdown().await;
        assert_eq!(kernel.state("test.c"), Some(Unloaded));
    }

    #[tokio::test]
    async fn native_plugin_without_a_factory_fails() {
        let kernel = Kernel::builder()
            .plugin(PluginSpec::contract_only(manifest("test.n", "")))
            .build()
            .unwrap();
        kernel.start().await.unwrap();
        assert_eq!(kernel.state("test.n"), Some(Failed));
    }

    #[tokio::test]
    async fn factory_error_fails_the_plugin() {
        let log = new_log();
        let f =
            Arc::new(MockFactory::new(MockInstance::new("test.a").with_log(&log)).failing_create());
        let kernel = Kernel::builder()
            .plugin(spec("test.a", "", &f))
            .build()
            .unwrap();
        kernel.start().await.unwrap();
        assert_eq!(kernel.state("test.a"), Some(Failed));
        assert!(reason_of(&kernel, "test.a").contains("装入"));
    }

    #[tokio::test(start_paused = true)]
    async fn callback_timeout_marks_the_plugin_failed() {
        let log = new_log();
        let mut hang = MockInstance::new("test.a").with_log(&log);
        hang.hang_start = true;
        let f = Arc::new(MockFactory::new(hang));
        let cfg = KernelConfig {
            callback_timeout: Duration::from_secs(5),
            ..Default::default()
        };
        let kernel = Kernel::builder()
            .config(cfg)
            .plugin(spec("test.a", "", &f))
            .build()
            .unwrap();
        kernel.start().await.unwrap();
        assert_eq!(kernel.state("test.a"), Some(Failed));
        assert!(reason_of(&kernel, "test.a").contains("start超时"));
    }

    #[tokio::test]
    async fn panic_in_a_callback_fails_only_that_plugin() {
        let log = new_log();
        let mut boom = MockInstance::new("test.a").with_log(&log);
        boom.panic_start = true;
        let fa = Arc::new(MockFactory::new(boom));
        let fb = mock_factory("test.b", &log);
        let kernel = Kernel::builder()
            .plugin(spec("test.a", "", &fa))
            .plugin(spec("test.b", "", &fb))
            .build()
            .unwrap();
        kernel.start().await.unwrap();
        assert_eq!(kernel.state("test.a"), Some(Failed));
        assert!(reason_of(&kernel, "test.a").contains("panic"));
        assert_eq!(kernel.state("test.b"), Some(Active));
    }

    #[tokio::test]
    async fn rejected_plugins_are_reported_as_failed() {
        let kernel = Kernel::builder()
            .reject("test.broken", "清单校验失败: plugin.name 非法")
            .build()
            .unwrap();
        let mut rx = kernel.subscribe();
        kernel.start().await.unwrap();
        assert_eq!(kernel.state("test.broken"), Some(Failed));
        assert!(reason_of(&kernel, "test.broken").contains("清单校验失败"));
        let events = drain_events(&mut rx);
        assert_eq!(events.len(), 1);
        assert_eq!((events[0].from, events[0].to), (Discovered, Failed));
    }

    #[tokio::test]
    async fn start_twice_is_rejected_and_shutdown_before_start_is_a_noop() {
        let log = new_log();
        let f = mock_factory("test.a", &log);
        let kernel = Kernel::builder()
            .plugin(spec("test.a", "", &f))
            .build()
            .unwrap();
        kernel.shutdown().await;
        assert_eq!(kernel.state("test.a"), Some(Discovered));
        kernel.start().await.unwrap();
        assert_eq!(
            kernel.start().await.unwrap_err().code,
            ErrorCode::InvalidArgument
        );
        kernel.shutdown().await;
        kernel.shutdown().await;
        assert_eq!(kernel.state("test.a"), Some(Unloaded));
    }

    /// 启动一个 echo 提供者和一个消费者，返回内核、消费者工厂和提供者的 mock。
    async fn echo_pair(
        provider_mock: MockInstance,
        cfg: KernelConfig,
    ) -> (Kernel, Arc<MockFactory>, Arc<MockInstance>) {
        let provider =
            Arc::new(MockFactory::new(provider_mock).with_init(registers("test.echo/echo@1.0.0")));
        let consumer = Arc::new(MockFactory::new(MockInstance::new("test.consumer")));
        let kernel = Kernel::builder()
            .config(cfg)
            .plugin(spec("test.consumer", REQUIRES_ECHO, &consumer))
            .plugin(spec("test.echo", PROVIDES_ECHO, &provider))
            .build()
            .unwrap();
        kernel.start().await.unwrap();
        (kernel, consumer, provider.mock.clone())
    }

    #[tokio::test]
    async fn plugins_can_call_each_other_after_start() {
        let (kernel, consumer, _) =
            echo_pair(MockInstance::new("test.echo"), Default::default()).await;
        let host = consumer.host();
        let target = host
            .lookup_one("test.echo/echo@^1", None, BindMode::Rebindable)
            .unwrap();
        let reply = host
            .invoke(
                target,
                "echo",
                Bytes::from_static(b"hi"),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        assert_eq!(&reply.payload[..], b"test.echo:hi");
        kernel.shutdown().await;
    }

    #[tokio::test]
    async fn shutdown_removes_capabilities_and_reclaims_handles() {
        let (kernel, consumer, _) =
            echo_pair(MockInstance::new("test.echo"), Default::default()).await;
        let host = consumer.host();
        host.lookup_one("test.echo/echo@^1", None, BindMode::Rebindable)
            .unwrap();
        assert_eq!(kernel.inner.router.handle_count(), 1);
        kernel.shutdown().await;
        assert!(kernel.registry().list().is_empty());
        assert_eq!(
            kernel.inner.router.handle_count(),
            0,
            "卸载的插件持有的句柄被回收"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_waits_for_inflight_calls_to_finish() {
        let slow = MockInstance::new("test.echo").with_delay(Duration::from_secs(5));
        let (kernel, consumer, mock) = echo_pair(slow, Default::default()).await;
        let host = consumer.host();
        let target = host
            .lookup_one("test.echo/echo@^1", None, BindMode::Rebindable)
            .unwrap();
        let call = tokio::spawn(async move {
            host.invoke(
                target,
                "sleep",
                Bytes::new(),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await
        });
        tokio::time::sleep(Duration::from_secs(1)).await;
        kernel.shutdown().await;
        assert!(call.await.unwrap().is_ok(), "排空期间在途调用正常完成");
        assert_eq!(mock.cancelled.load(SeqCst), 0);
        let log = mock.log.lock().unwrap().clone();
        assert_eq!(log.last().map(String::as_str), Some("stop:test.echo"));
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_cancels_calls_that_outlive_the_drain_timeout() {
        let slow = MockInstance::new("test.echo").with_delay(Duration::from_secs(600));
        let cfg = KernelConfig {
            drain_timeout: Duration::from_secs(10),
            ..Default::default()
        };
        let (kernel, consumer, mock) = echo_pair(slow, cfg).await;
        let host = consumer.host();
        let target = host
            .lookup_one("test.echo/echo@^1", None, BindMode::Rebindable)
            .unwrap();
        let call = tokio::spawn(async move {
            host.invoke(
                target,
                "sleep",
                Bytes::new(),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await
        });
        tokio::time::sleep(Duration::from_secs(1)).await;
        kernel.shutdown().await;
        let err = call.await.unwrap().unwrap_err();
        assert_eq!(err.code, ErrorCode::Cancelled);
        assert_eq!(mock.cancelled.load(SeqCst), 1);
        assert_eq!(kernel.state("test.echo"), Some(Unloaded));
    }

    #[tokio::test]
    async fn plugin_fault_marks_the_provider_failed_and_unavailable() {
        let bad = MockInstance::new("test.echo").with_fail_code(ErrorCode::PluginFault);
        let (kernel, consumer, _) = echo_pair(bad, Default::default()).await;
        let host = consumer.host();
        let target = host
            .lookup_one("test.echo/echo@^1", None, BindMode::Rebindable)
            .unwrap();
        let err = host
            .invoke(
                target,
                "fail",
                Bytes::new(),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::PluginFault);

        // 故障上报是异步的：让出执行权，等内核把它标记为 Failed
        for _ in 0..50 {
            if kernel.state("test.echo") == Some(Failed) {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(kernel.state("test.echo"), Some(Failed));
        assert!(kernel.registry().list().is_empty());
        let err = host
            .invoke(
                target,
                "echo",
                Bytes::new(),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Unavailable);
        assert!(err.retryable);

        kernel.shutdown().await;
        assert_eq!(
            kernel.state("test.echo"),
            Some(Unloaded),
            "Failed 的插件在关闭时被卸载"
        );
    }

    #[tokio::test]
    async fn nonfatal_plugin_fault_keeps_the_plugin_active() {
        let bad = MockInstance::new("test.echo").with_nonfatal_plugin_fault();
        let (kernel, consumer, _) = echo_pair(bad, Default::default()).await;
        let host = consumer.host();
        let target = host
            .lookup_one("test.echo/echo@^1", None, BindMode::Rebindable)
            .unwrap();
        let err = host
            .invoke(
                target,
                "echo",
                Bytes::from_static(b"x"),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::PluginFault);
        assert!(!err.fatal);
        // 故障上报是异步的：让出执行权，确认非 fatal 的 PluginFault 不会把插件标成 Failed
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
        assert_eq!(kernel.state("test.echo"), Some(Active));
        kernel.shutdown().await;
    }

    // ---- 评审修复的回归测试 ----

    fn node_of(kernel: &Kernel, name: &str) -> usize {
        kernel
            .inner
            .nodes_snapshot()
            .iter()
            .position(|n| n.manifest.plugin.name == name)
            .unwrap_or_else(|| panic!("没有插件 {name}"))
    }

    fn report_fault(kernel: &Kernel, name: &str) {
        let node = node_of(kernel, name);
        let inst_id = kernel.inner.node(node).instance_id();
        kernel.inner.on_fault(inst_id);
    }

    async fn wait_for_log(log: &Log, entry: &str) {
        for _ in 0..200 {
            if log.lock().unwrap().iter().any(|e| e == entry) {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("日志里始终没有 {entry}");
    }

    #[tokio::test]
    async fn a_fault_reported_before_active_is_not_lost() {
        let log = new_log();
        let gate = Arc::new(tokio::sync::Notify::new());
        let mut slow = MockInstance::new("test.a").with_log(&log);
        slow.start_gate = Some(gate.clone());
        let f = Arc::new(MockFactory::new(slow));
        let kernel = Kernel::builder()
            .plugin(spec("test.a", "", &f))
            .build()
            .unwrap();
        let starting = tokio::spawn({
            let kernel = kernel.clone();
            async move { kernel.start().await }
        });
        wait_for_log(&log, "start:test.a").await;
        assert_eq!(kernel.state("test.a"), Some(Initialized));

        report_fault(&kernel, "test.a");
        gate.notify_one();
        starting.await.unwrap().unwrap();
        assert_eq!(
            kernel.state("test.a"),
            Some(Failed),
            "启动窗口里的故障不能丢"
        );
        assert!(kernel.registry().list().is_empty());
    }

    #[tokio::test]
    async fn stop_that_lost_the_race_to_a_fault_still_unloads_the_plugin() {
        let log = new_log();
        let f = mock_factory("test.a", &log);
        let kernel = Kernel::builder()
            .plugin(spec("test.a", "", &f))
            .build()
            .unwrap();
        kernel.start().await.unwrap();
        let node = node_of(&kernel, "test.a");

        report_fault(&kernel, "test.a");
        assert_eq!(kernel.state("test.a"), Some(Failed));
        // 模拟 shutdown 在故障处理之前读到 Active，随后才执行 stop_node
        kernel.inner.stop_node(node).await;
        assert_eq!(kernel.state("test.a"), Some(Unloaded));
        assert!(
            !log.lock().unwrap().contains(&"stop:test.a".to_string()),
            "失败的插件不会再收到 stop 回调"
        );
    }

    #[tokio::test]
    async fn a_second_fault_report_is_ignored() {
        let log = new_log();
        let f = mock_factory("test.a", &log);
        let kernel = Kernel::builder()
            .plugin(spec("test.a", "", &f))
            .build()
            .unwrap();
        let mut events = kernel.subscribe();
        kernel.start().await.unwrap();
        report_fault(&kernel, "test.a");
        report_fault(&kernel, "test.a");
        let failed = drain_events(&mut events)
            .into_iter()
            .filter(|e| e.to == Failed)
            .count();
        assert_eq!(failed, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn in_flight_calls_of_a_failed_plugin_end_with_plugin_fault() {
        let provider = Arc::new(
            MockFactory::new(MockInstance::new("test.echo").with_delay(Duration::from_secs(3600)))
                .with_init(registers("test.echo/echo@1.0.0")),
        );
        let consumer = Arc::new(MockFactory::new(MockInstance::new("test.consumer")));
        let kernel = Kernel::builder()
            .plugin(spec("test.consumer", REQUIRES_ECHO, &consumer))
            .plugin(spec("test.echo", PROVIDES_ECHO, &provider))
            .build()
            .unwrap();
        kernel.start().await.unwrap();
        let host = consumer.host();
        let target = host
            .lookup_one("test.echo/echo@^1", None, BindMode::Rebindable)
            .unwrap();
        let call = tokio::spawn(async move {
            host.invoke(
                target,
                "sleep",
                Bytes::new(),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await
        });
        tokio::time::sleep(Duration::from_secs(1)).await;

        report_fault(&kernel, "test.echo");
        let err = call.await.unwrap().unwrap_err();
        assert_eq!(err.code, ErrorCode::PluginFault, "{}", err.message);
        assert!(err.retryable);
    }

    #[tokio::test]
    async fn anonymous_objects_route_through_the_kernel_and_are_released_on_shutdown() {
        let provider = Arc::new(
            MockFactory::new(MockInstance::new("test.echo"))
                .with_init(registers("test.echo/echo@1.0.0")),
        );
        let consumer = Arc::new(MockFactory::new(MockInstance::new("test.consumer")));
        let kernel = Kernel::builder()
            .plugin(spec("test.consumer", REQUIRES_ECHO, &consumer))
            .plugin(spec("test.echo", PROVIDES_ECHO, &provider))
            .build()
            .unwrap();
        kernel.start().await.unwrap();

        let object = provider.host().register_anonymous(7).unwrap();
        provider.mock.reply_handles.lock().unwrap().push(object.0);
        let host = consumer.host();
        let target = host
            .lookup_one("test.echo/echo@^1", None, BindMode::Rebindable)
            .unwrap();
        let reply = host
            .invoke(
                target,
                "echo",
                Bytes::new(),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        assert_eq!(reply.handles, vec![object.0]);
        let reply = host
            .invoke(
                object,
                "echo",
                Bytes::from_static(b"obj"),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        assert_eq!(&reply.payload[..], b"test.echo:obj");
        let seen = provider.mock.last_call.lock().unwrap().clone().unwrap();
        assert_eq!(seen.object_id, 7);

        // 消费者先卸载，回收句柄时提供者还在接受调用；`$release` 计入在途数，提供者排空前一定送达
        kernel.shutdown().await;
        assert_eq!(provider.mock.releases(), vec![7]);
        assert_eq!(kernel.inner.router.handle_count(), 0);
    }

    #[tokio::test]
    async fn a_failed_plugin_loses_its_handles() {
        let (kernel, consumer, _) =
            echo_pair(MockInstance::new("test.echo"), Default::default()).await;
        let host = consumer.host();
        host.lookup_one("test.echo/echo@^1", None, BindMode::Sticky)
            .unwrap();
        assert_eq!(kernel.inner.router.handle_count(), 1);

        report_fault(&kernel, "test.consumer");
        assert_eq!(kernel.inner.router.handle_count(), 0);
        let err = host
            .lookup_one("test.echo/echo@^1", None, BindMode::Sticky)
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Unavailable, "失败之后不能再创建句柄");
    }

    #[tokio::test]
    async fn instances_are_dropped_on_unload_even_if_registry_entries_are_still_held() {
        let provider = Arc::new(
            MockFactory::new(MockInstance::new("test.echo"))
                .with_init(registers("test.echo/echo@1.0.0")),
        );
        let consumer = Arc::new(MockFactory::new(MockInstance::new("test.consumer")));
        let kernel = Kernel::builder()
            .plugin(spec("test.consumer", REQUIRES_ECHO, &consumer))
            .plugin(spec("test.echo", PROVIDES_ECHO, &provider))
            .build()
            .unwrap();
        kernel.start().await.unwrap();
        // ServiceSet 的成员（Entry）持有提供者的槽位
        let members = consumer
            .host()
            .lookup_all("test.echo/echo@^1", None)
            .unwrap()
            .members();
        assert_eq!(members.len(), 1);
        assert_eq!(provider.dropped.load(SeqCst), 0);

        kernel.shutdown().await;
        assert_eq!(provider.dropped.load(SeqCst), 1, "卸载后实例必须被释放");
        assert_eq!(consumer.dropped.load(SeqCst), 1);
        assert!(members[0].slot.instance().is_none());
    }

    #[tokio::test]
    async fn same_layer_providers_are_published_in_node_order_whatever_finishes_first() {
        let log = new_log();
        let gate = Arc::new(tokio::sync::Notify::new());
        let mut first = MockInstance::new("test.p1").with_log(&log);
        first.start_gate = Some(gate.clone());
        let p1 = Arc::new(MockFactory::new(first).with_init(registers("test.echo/echo@1.0.0")));
        let p2 = Arc::new(
            MockFactory::new(MockInstance::new("test.p2").with_log(&log))
                .with_init(registers("test.echo/echo@1.0.0")),
        );
        let extra = format!("[contracts]\n\"test.echo\" = \"^1\"\n{PROVIDES_ECHO}");
        let kernel = Kernel::builder()
            .plugin(spec("test.p1", &extra, &p1))
            .plugin(spec("test.p2", &extra, &p2))
            .build()
            .unwrap();
        let starting = tokio::spawn({
            let kernel = kernel.clone();
            async move { kernel.start().await }
        });
        // p2 先完成 start，p1 还卡在闸门上
        wait_for_log(&log, "start:test.p2").await;
        tokio::task::yield_now().await;
        gate.notify_one();
        starting.await.unwrap().unwrap();

        let q = crate::registry::Query {
            publisher: crate::testutil::fp(),
            req: crate::ids::InterfaceReq::parse("test.echo/echo@^1").unwrap(),
            selector: Default::default(),
        };
        let best = kernel.registry().lookup_one(&q).unwrap();
        assert_eq!(
            best.plugin.name, "test.p1",
            "同优先级时按节点序，而不是按完成先后"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_the_start_future_does_not_abandon_the_startup() {
        let log = new_log();
        let gate = Arc::new(tokio::sync::Notify::new());
        let mut slow = MockInstance::new("test.a").with_log(&log);
        slow.start_gate = Some(gate.clone());
        let f = Arc::new(MockFactory::new(slow));
        let kernel = Kernel::builder()
            .plugin(spec("test.a", "", &f))
            .build()
            .unwrap();
        let timed_out = tokio::time::timeout(Duration::from_secs(1), kernel.start()).await;
        assert!(timed_out.is_err(), "调用方放弃等待");

        gate.notify_one();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(
            kernel.state("test.a"),
            Some(Active),
            "启动继续完成，不会停在半途"
        );
    }

    #[tokio::test]
    async fn a_panicking_stop_callback_does_not_strand_the_plugin() {
        let log = new_log();
        let mut boom = MockInstance::new("test.a").with_log(&log);
        boom.panic_stop = true;
        let fa = Arc::new(MockFactory::new(boom));
        let fb = mock_factory("test.b", &log);
        let kernel = Kernel::builder()
            .plugin(spec("test.a", "", &fa))
            .plugin(spec("test.b", "", &fb))
            .build()
            .unwrap();
        kernel.start().await.unwrap();
        kernel.shutdown().await;
        assert_eq!(kernel.state("test.a"), Some(Unloaded));
        assert_eq!(kernel.state("test.b"), Some(Unloaded));
        assert_eq!(fa.dropped.load(SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_hanging_stop_callback_times_out_and_the_plugin_is_unloaded() {
        let log = new_log();
        let mut hang = MockInstance::new("test.a").with_log(&log);
        hang.hang_stop = true;
        let f = Arc::new(MockFactory::new(hang));
        let cfg = KernelConfig {
            callback_timeout: Duration::from_secs(5),
            ..Default::default()
        };
        let kernel = Kernel::builder()
            .config(cfg)
            .plugin(spec("test.a", "", &f))
            .build()
            .unwrap();
        kernel.start().await.unwrap();
        kernel.shutdown().await;
        assert_eq!(kernel.state("test.a"), Some(Unloaded));
    }

    #[tokio::test]
    async fn a_plugin_that_fails_after_registering_leaves_nothing_behind() {
        let log = new_log();
        // init 钩子先把能力注册为“待发布”，随后 start 失败
        let mut bad = MockInstance::new("test.echo").with_log(&log);
        bad.fail_start = true;
        let f = Arc::new(MockFactory::new(bad).with_init(registers("test.echo/echo@1.0.0")));
        let kernel = Kernel::builder()
            .plugin(spec("test.echo", PROVIDES_ECHO, &f))
            .build()
            .unwrap();
        kernel.start().await.unwrap();
        assert_eq!(kernel.state("test.echo"), Some(Failed));
        assert!(kernel.registry().list().is_empty());
        assert_eq!(kernel.registry().pending_count(), 0, "待发布的注册也被清掉");
    }

    #[tokio::test]
    async fn active_plugin_dynamically_registers_and_unregisters_within_provides_whitelist() {
        struct DynamicBridge {
            host: HostCtx,
        }

        #[async_trait::async_trait]
        impl Instance for DynamicBridge {
            async fn init(&self, _config: Bytes) -> Result<()> {
                // init 阶段不注册任何子能力，等进入 Active 后按请求动态挂载
                Ok(())
            }

            async fn start(&self) -> Result<()> {
                Ok(())
            }

            async fn stop(&self) -> Result<()> {
                Ok(())
            }

            async fn open_stream(
                &self,
                _call: crate::instance::Call,
                _end: crate::stream::StreamEnd,
            ) -> Result<()> {
                Err(ZpfError::new(ErrorCode::NotFound, "no stream"))
            }

            async fn invoke(&self, call: crate::instance::Call) -> Result<crate::instance::Reply> {
                let text = std::str::from_utf8(&call.payload).unwrap_or_default();
                match call.method.as_str() {
                    "mount" => {
                        let id = self
                            .host
                            .register("demo.bridge/tool@1.0.0", &[("tool", text)])?;
                        Ok(crate::instance::Reply {
                            payload: Bytes::from(id.to_string()),
                            codec: crate::instance::Codec::Raw,
                            handles: vec![],
                        })
                    }
                    "unmount" => {
                        let id: u64 = text.parse().unwrap();
                        self.host.unregister(id)?;
                        Ok(crate::instance::Reply {
                            payload: Bytes::from_static(b"unmounted"),
                            codec: crate::instance::Codec::Raw,
                            handles: vec![],
                        })
                    }
                    "mount-undeclared" => {
                        self.host.register("demo.bridge/undeclared@1.0.0", &[])?;
                        Ok(crate::instance::Reply {
                            payload: Bytes::from_static(b"unexpected"),
                            codec: crate::instance::Codec::Raw,
                            handles: vec![],
                        })
                    }
                    "run" => Ok(crate::instance::Reply {
                        payload: Bytes::from(format!("ran:{text}")),
                        codec: crate::instance::Codec::Raw,
                        handles: vec![],
                    }),
                    other => Err(ZpfError::new(ErrorCode::NotFound, other)),
                }
            }
        }

        struct BridgeFactory {
            captured_host: Mutex<Option<HostCtx>>,
        }

        #[async_trait::async_trait]
        impl PluginFactory for BridgeFactory {
            async fn create(&self, host: HostCtx) -> Result<Arc<dyn Instance>> {
                // 只在 init 注册控制面接口 ctrl，tool 接口留到 Active 动态注册
                host.register("demo.bridge/ctrl@1.0.0", &[])?;
                *self.captured_host.lock().unwrap() = Some(host.clone());
                Ok(Arc::new(DynamicBridge { host }))
            }
        }

        struct CallerCapture {
            host: Mutex<Option<HostCtx>>,
        }

        #[async_trait::async_trait]
        impl PluginFactory for CallerCapture {
            async fn create(&self, host: HostCtx) -> Result<Arc<dyn Instance>> {
                *self.host.lock().unwrap() = Some(host);
                Ok(Arc::new(MockInstance::new("demo.caller")))
            }
        }

        let bridge_extra = "\
            [[provides]]\ninterface = \"demo.bridge/ctrl@1.0.0\"\n\
            [[provides]]\ninterface = \"demo.bridge/tool@1.0.0\"\n";
        let caller_extra = "\
            [contracts]\n\"demo.bridge\" = \"^1\"\n";

        let bf = Arc::new(BridgeFactory {
            captured_host: Mutex::new(None),
        });
        let cf = Arc::new(CallerCapture {
            host: Mutex::new(None),
        });

        let bridge_spec = PluginSpec::new(
            Manifest::parse(
                &manifest_toml("demo.bridge", "1.0.0", bridge_extra),
                "b.toml",
            )
            .unwrap(),
            bf,
        );
        let caller_spec = PluginSpec::new(
            Manifest::parse(
                &manifest_toml("demo.caller", "1.0.0", caller_extra),
                "c.toml",
            )
            .unwrap(),
            cf.clone(),
        );

        let kernel = Kernel::builder()
            .plugin(bridge_spec)
            .plugin(caller_spec)
            .build()
            .unwrap();
        kernel.start().await.unwrap();
        assert_eq!(kernel.state("demo.bridge"), Some(Active));
        assert_eq!(kernel.state("demo.caller"), Some(Active));

        let caller_host = cf.host.lock().unwrap().clone().unwrap();
        let ctrl = caller_host
            .lookup_one(
                "demo.bridge/ctrl@^1",
                None,
                crate::router::BindMode::Rebindable,
            )
            .unwrap();

        // 挂载前查找 tool=alpha 返回 NotFound
        assert_eq!(
            caller_host
                .lookup_one(
                    "demo.bridge/tool@^1",
                    Some("tool=alpha"),
                    crate::router::BindMode::Rebindable
                )
                .unwrap_err()
                .code,
            ErrorCode::NotFound
        );

        // Active 期间通过 invoke("mount") 动态注册 tool=alpha，立即可被 lookup_one 查到并调用
        let mount_reply = caller_host
            .invoke(
                ctrl,
                "mount",
                Bytes::from_static(b"alpha"),
                crate::instance::Codec::Raw,
                crate::router::InvokeOpts::default(),
            )
            .await
            .unwrap();
        let reg_id_str = std::str::from_utf8(&mount_reply.payload)
            .unwrap()
            .to_owned();

        let alpha = caller_host
            .lookup_one(
                "demo.bridge/tool@^1",
                Some("tool=alpha"),
                crate::router::BindMode::Rebindable,
            )
            .expect("动态注册的能力应立即可见");
        let run_reply = caller_host
            .invoke(
                alpha,
                "run",
                Bytes::from_static(b"job1"),
                crate::instance::Codec::Raw,
                crate::router::InvokeOpts::default(),
            )
            .await
            .unwrap();
        assert_eq!(run_reply.payload.as_ref(), b"ran:job1");

        // 尝试在 Active 阶段注册未在 [[provides]] 声明的接口：严格被 ACL 拦截为 PermissionDenied
        let undeclared_err = caller_host
            .invoke(
                ctrl,
                "mount-undeclared",
                Bytes::new(),
                crate::instance::Codec::Raw,
                crate::router::InvokeOpts::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(undeclared_err.code, ErrorCode::PermissionDenied);

        // 动态注销后，新查找返回 NotFound，原 rebindable 句柄调用返回 Unavailable
        caller_host
            .invoke(
                ctrl,
                "unmount",
                Bytes::from(reg_id_str),
                crate::instance::Codec::Raw,
                crate::router::InvokeOpts::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            caller_host
                .lookup_one(
                    "demo.bridge/tool@^1",
                    Some("tool=alpha"),
                    crate::router::BindMode::Rebindable
                )
                .unwrap_err()
                .code,
            ErrorCode::NotFound
        );
        let after_unmount = caller_host
            .invoke(
                alpha,
                "run",
                Bytes::from_static(b"job2"),
                crate::instance::Codec::Raw,
                crate::router::InvokeOpts::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(after_unmount.code, ErrorCode::Unavailable);

        kernel.shutdown().await;
    }

    const LAZY_TOOL_EXTRA: &str = r#"
[runtime.lifecycle]
activation = "lazy"

[[provides]]
interface = "demo.lazy-tool/run@1.0.0"
attributes = { kind = "formatter", "zpf.priority" = "5" }
"#;

    const CALLER_REQUIRES_LAZY_TOOL: &str = r#"
[contracts]
"demo.lazy-tool" = "^1"

[[requires]]
interface = "demo.lazy-tool/run@^1"
"#;

    #[tokio::test]
    async fn lazy_plugin_is_discoverable_before_load_and_activated_on_first_call() {
        let log = new_log();
        let tool_factory = Arc::new(
            MockFactory::new(MockInstance::new("demo.lazy-tool").with_log(&log))
                .with_init(registers("demo.lazy-tool/run@1.0.0")),
        );
        let caller_factory = mock_factory("demo.caller", &log);
        let kernel = Kernel::builder()
            .plugin(spec(
                "demo.caller",
                CALLER_REQUIRES_LAZY_TOOL,
                &caller_factory,
            ))
            .plugin(spec("demo.lazy-tool", LAZY_TOOL_EXTRA, &tool_factory))
            .build()
            .unwrap();
        let mut events_rx = kernel.subscribe();
        kernel.start().await.unwrap();

        // 启动完成后：调用方已 Active，但懒激活插件保持在 Resolved，未执行 init/start
        assert_eq!(kernel.state("demo.caller"), Some(Active));
        assert_eq!(kernel.state("demo.lazy-tool"), Some(Resolved));
        assert!(
            !log.lock()
                .unwrap()
                .iter()
                .any(|entry| entry.ends_with(":demo.lazy-tool")),
            "懒激活插件在首次调用前不应运行任何回调"
        );

        // 在加载前即可通过 lookup_all 与 lookup_one（含 Sticky）查找到静态声明的属性
        let caller_host = caller_factory.host();
        let set = caller_host
            .lookup_all("demo.lazy-tool/run@^1", Some("kind=formatter"))
            .unwrap();
        let members = set.members();
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].attrs["kind"], "formatter");
        assert_eq!(members[0].priority, 5);

        let sticky = caller_host
            .lookup_one(
                "demo.lazy-tool/run@^1",
                Some("kind=formatter"),
                BindMode::Sticky,
            )
            .unwrap();
        // 仅做查找与句柄绑定不会触发加载
        assert_eq!(kernel.state("demo.lazy-tool"), Some(Resolved));

        // 首次调用触发 Resolved -> Loaded -> Initialized -> Active，并返回正确应答
        let reply1 = caller_host
            .invoke(
                sticky,
                "echo",
                Bytes::from_static(b"hello"),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        assert_eq!(&reply1.payload[..], b"demo.lazy-tool:hello");
        assert_eq!(kernel.state("demo.lazy-tool"), Some(Active));
        // init 阶段显式 register 替换了预发布条目，不会留下重复条目
        assert_eq!(kernel.registry().list().len(), 1);

        // 第二次调用直接命中已替换进槽位的真实实例，不会重复初始化
        let reply2 = caller_host
            .invoke(
                sticky,
                "echo",
                Bytes::from_static(b"again"),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        assert_eq!(&reply2.payload[..], b"demo.lazy-tool:again");
        let init_count = log
            .lock()
            .unwrap()
            .iter()
            .filter(|e| *e == "init:demo.lazy-tool")
            .count();
        assert_eq!(init_count, 1);

        kernel.shutdown().await;
        assert_eq!(kernel.state("demo.lazy-tool"), Some(Unloaded));

        let lazy_transitions: Vec<(PluginState, PluginState)> = drain_events(&mut events_rx)
            .into_iter()
            .filter(|e| e.plugin == "demo.lazy-tool")
            .map(|e| (e.from, e.to))
            .collect();
        assert_eq!(
            lazy_transitions,
            [
                (Discovered, Resolved),
                (Resolved, Loaded),
                (Loaded, Initialized),
                (Initialized, Active),
                (Active, Stopping),
                (Stopping, Stopped),
                (Stopped, Unloaded),
            ]
        );
    }

    #[tokio::test]
    async fn concurrent_first_calls_trigger_single_activation() {
        let log = new_log();
        let gate = Arc::new(tokio::sync::Notify::new());
        let mut slow_start = MockInstance::new("demo.lazy-tool").with_log(&log);
        slow_start.start_gate = Some(gate.clone());
        let tool_factory = Arc::new(MockFactory::new(slow_start));
        let caller_factory = mock_factory("demo.caller", &log);
        let kernel = Kernel::builder()
            .plugin(spec(
                "demo.caller",
                CALLER_REQUIRES_LAZY_TOOL,
                &caller_factory,
            ))
            .plugin(spec("demo.lazy-tool", LAZY_TOOL_EXTRA, &tool_factory))
            .build()
            .unwrap();
        kernel.start().await.unwrap();

        let caller_host = caller_factory.host();
        let target = caller_host
            .lookup_one("demo.lazy-tool/run@^1", None, BindMode::Rebindable)
            .unwrap();

        let mut tasks = JoinSet::new();
        for i in 0..10u8 {
            let host = caller_host.clone();
            tasks.spawn(async move {
                host.invoke(
                    target,
                    "echo",
                    Bytes::from(vec![b'0' + i]),
                    Codec::Raw,
                    InvokeOpts::default(),
                )
                .await
            });
        }
        // 给并发任务机会全部进入单飞等待，然后放行 start_gate
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        gate.notify_waiters();

        while let Some(res) = tasks.join_next().await {
            let reply = res.unwrap().unwrap();
            assert!(reply.payload.starts_with(b"demo.lazy-tool:"));
        }

        let entries = log.lock().unwrap().clone();
        assert_eq!(
            entries
                .iter()
                .filter(|e| *e == "init:demo.lazy-tool")
                .count(),
            1,
            "10 次并发首调只应触发一次 init"
        );
        assert_eq!(
            entries
                .iter()
                .filter(|e| *e == "start:demo.lazy-tool")
                .count(),
            1,
            "10 次并发首调只应触发一次 start"
        );
        assert_eq!(tool_factory.mock.invoked.load(SeqCst), 10);

        kernel.shutdown().await;
    }

    #[tokio::test]
    async fn unused_lazy_plugin_shuts_down_cleanly_without_loading() {
        let log = new_log();
        let tool_factory = mock_factory("demo.lazy-tool", &log);
        let caller_factory = mock_factory("demo.caller", &log);
        let kernel = Kernel::builder()
            .plugin(spec(
                "demo.caller",
                CALLER_REQUIRES_LAZY_TOOL,
                &caller_factory,
            ))
            .plugin(spec("demo.lazy-tool", LAZY_TOOL_EXTRA, &tool_factory))
            .build()
            .unwrap();
        let mut events_rx = kernel.subscribe();
        kernel.start().await.unwrap();
        assert_eq!(kernel.state("demo.lazy-tool"), Some(Resolved));
        assert_eq!(kernel.registry().list().len(), 1);

        kernel.shutdown().await;
        assert_eq!(kernel.state("demo.lazy-tool"), Some(Unloaded));
        assert!(kernel.registry().list().is_empty());
        assert!(
            !log.lock()
                .unwrap()
                .iter()
                .any(|entry| entry.ends_with(":demo.lazy-tool")),
            "从未调用过的懒激活插件在关闭时也不应被加载"
        );

        let lazy_transitions: Vec<(PluginState, PluginState)> = drain_events(&mut events_rx)
            .into_iter()
            .filter(|e| e.plugin == "demo.lazy-tool")
            .map(|e| (e.from, e.to))
            .collect();
        assert_eq!(
            lazy_transitions,
            [(Discovered, Resolved), (Resolved, Unloaded)]
        );
    }

    #[tokio::test]
    async fn lazy_activation_failure_withdraws_capability_and_marks_failed() {
        let log = new_log();
        let mut failing = MockInstance::new("demo.lazy-tool").with_log(&log);
        failing.fail_init = true;
        let tool_factory = Arc::new(MockFactory::new(failing));
        let caller_factory = mock_factory("demo.caller", &log);
        let kernel = Kernel::builder()
            .plugin(spec(
                "demo.caller",
                CALLER_REQUIRES_LAZY_TOOL,
                &caller_factory,
            ))
            .plugin(spec("demo.lazy-tool", LAZY_TOOL_EXTRA, &tool_factory))
            .build()
            .unwrap();
        kernel.start().await.unwrap();

        let caller_host = caller_factory.host();
        let target = caller_host
            .lookup_one("demo.lazy-tool/run@^1", None, BindMode::Rebindable)
            .unwrap();
        let err = caller_host
            .invoke(
                target,
                "echo",
                Bytes::from_static(b"boom"),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Unavailable);
        assert!(err.retryable);
        assert_eq!(kernel.state("demo.lazy-tool"), Some(Failed));
        assert!(
            kernel.registry().list().is_empty(),
            "失败后预发布能力必须被撤回"
        );

        kernel.shutdown().await;
        assert_eq!(kernel.state("demo.lazy-tool"), Some(Unloaded));
    }

    #[tokio::test]
    async fn unloading_plugin_disposes_ext_contributions_and_runs_cleanups() {
        let log = new_log();
        let f = mock_factory("test.ext-plugin", &log);
        let kernel = Kernel::builder()
            .plugin(spec("test.ext-plugin", "", &f))
            .build()
            .unwrap();
        kernel.start().await.unwrap();
        assert_eq!(kernel.state("test.ext-plugin"), Some(Active));

        let host = f.host();
        let inst_id = host.instance_id();
        let root_scope = kernel.scopes().root_of(inst_id);
        let host_ctx = kernel.host_context();
        let host_root = kernel.scopes().root_of(host_ctx.instance_id());
        let ext = kernel.ext();
        let host_perms = KernelPermissions::full_host();
        ext.declare_extension_point(
            host_ctx.caller(),
            host_root,
            "tool".into(),
            None,
            "工具扩展点".into(),
            true,
            &host_perms,
        )
        .unwrap();
        let desc = crate::cbor_wire::encode_json_value_canonical(
            &serde_json::json!({"name": "demo_tool"}),
        );
        ext.contribute(host.caller(), root_scope, "tool", desc)
            .unwrap();

        let order = Arc::new(StdMutex::new(Vec::new()));
        let o1 = order.clone();
        kernel
            .scopes()
            .register_cleanup(
                root_scope,
                inst_id,
                Box::new(move || o1.lock().unwrap().push(1)),
            )
            .unwrap();
        let o2 = order.clone();
        kernel
            .scopes()
            .register_cleanup(
                root_scope,
                inst_id,
                Box::new(move || o2.lock().unwrap().push(2)),
            )
            .unwrap();

        assert_eq!(ext.list_contributions("tool").len(), 1);
        assert!(order.lock().unwrap().is_empty());

        kernel
            .unload("test.ext-plugin", UnloadPolicy::Block)
            .await
            .unwrap();
        assert_eq!(kernel.state("test.ext-plugin"), Some(Unloaded));
        assert!(ext.list_contributions("tool").is_empty());
        assert_eq!(*order.lock().unwrap(), vec![2, 1]);

        kernel.shutdown().await;
    }

    struct HookResponderInstance {
        name: String,
        log: Log,
        hook_calls: Arc<std::sync::atomic::AtomicUsize>,
        decision: Option<crate::cbor_wire::WireDecision>,
        reason: Option<String>,
        host: HostCtx,
        register_iface: Option<String>,
    }

    #[async_trait]
    impl Instance for HookResponderInstance {
        async fn init(&self, _config: Bytes) -> Result<()> {
            self.log.lock().unwrap().push(format!("init:{}", self.name));
            if let Some(iface) = &self.register_iface {
                self.host.register(iface, &[])?;
            }
            Ok(())
        }

        async fn start(&self) -> Result<()> {
            self.log
                .lock()
                .unwrap()
                .push(format!("start:{}", self.name));
            Ok(())
        }

        async fn stop(&self) -> Result<()> {
            self.log.lock().unwrap().push(format!("stop:{}", self.name));
            Ok(())
        }

        async fn invoke(&self, call: Call) -> Result<Reply> {
            assert_eq!(call.method, crate::ext::HOOK_HANDLE_METHOD);
            self.hook_calls.fetch_add(1, SeqCst);
            let (_point, _handler, payload, _ctx) =
                crate::cbor_wire::decode_hook_handle_args(&call.payload)?;
            let out = crate::cbor_wire::WireHookOutcome {
                decision: self
                    .decision
                    .map(|kind| crate::cbor_wire::WireDecisionOutcome {
                        kind,
                        reason: self.reason.clone(),
                    }),
                replace: None,
                patch: None,
                updated_input: Some(payload),
                context: vec![Bytes::from(format!("from:{}", self.name))],
                halt: None,
                message: Some(format!("handled-by:{}", self.name)),
            };
            Ok(Reply {
                payload: crate::cbor_wire::encode_hook_outcome_result(&Ok(out)),
                codec: Codec::Cbor,
                handles: Vec::new(),
            })
        }

        async fn open_stream(&self, _call: Call, _end: StreamEnd) -> Result<()> {
            Err(ZpfError::new(ErrorCode::InvalidArgument, "不支持流"))
        }
    }

    struct HookResponderFactory {
        name: String,
        log: Log,
        hook_calls: Arc<std::sync::atomic::AtomicUsize>,
        decision: Option<crate::cbor_wire::WireDecision>,
        reason: Option<String>,
        register_iface: Option<String>,
        host: StdMutex<Option<HostCtx>>,
    }

    impl HookResponderFactory {
        fn new(
            name: &str,
            log: &Log,
            decision: Option<crate::cbor_wire::WireDecision>,
            reason: Option<&str>,
        ) -> Arc<Self> {
            Arc::new(Self {
                name: name.to_string(),
                log: log.clone(),
                hook_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                decision,
                reason: reason.map(str::to_string),
                register_iface: None,
                host: StdMutex::new(None),
            })
        }

        fn with_register_iface(mut self: Arc<Self>, iface: &str) -> Arc<Self> {
            Arc::get_mut(&mut self)
                .expect("配置阶段仅持有单一引用")
                .register_iface = Some(iface.to_string());
            self
        }

        fn host(&self) -> HostCtx {
            self.host.lock().unwrap().clone().expect("尚未装入")
        }
    }

    #[async_trait]
    impl PluginFactory for HookResponderFactory {
        async fn create(&self, host: HostCtx) -> Result<Arc<dyn Instance>> {
            *self.host.lock().unwrap() = Some(host.clone());
            Ok(Arc::new(HookResponderInstance {
                name: self.name.clone(),
                log: self.log.clone(),
                hook_calls: self.hook_calls.clone(),
                decision: self.decision,
                reason: self.reason.clone(),
                host,
                register_iface: self.register_iface.clone(),
            }))
        }
    }

    #[tokio::test]
    async fn builtin_scope_and_ext_services_mounted_and_usable_end_to_end() {
        use crate::cbor_wire::{
            self, WireDecision, WireFailPolicy, WireFireContext, WireHookMode, WireHookPoint,
            WireSubscription,
        };
        use crate::grants::HookPermissions;
        use crate::router::HandleArg;

        let log = new_log();
        let alice_f = mock_factory("test.alice", &log);
        let bob_f = HookResponderFactory::new(
            "test.bob",
            &log,
            Some(WireDecision::Ask),
            Some("bob 要求确认"),
        )
        .with_register_iface("test.bob/echo@1.0.0");

        let alice_perms = KernelPermissions {
            hooks: HookPermissions {
                declare: vec!["alice.>".into()],
                fire: vec!["alice.>".into()],
                ..Default::default()
            },
            ..Default::default()
        };
        let bob_perms = KernelPermissions {
            hooks: HookPermissions {
                gate: vec!["alice.>".into()],
                ..Default::default()
            },
            ..Default::default()
        };

        let alice_extra = r#"
[contracts]
"test.bob" = "^1"
[[requires]]
interface = "test.bob/echo@^1"
when = "lazy"
"#;
        let bob_extra = "[[provides]]\ninterface = \"test.bob/echo@1.0.0\"";
        let kernel = Kernel::builder()
            .plugin(spec("test.alice", alice_extra, &alice_f).with_kernel_permissions(alice_perms))
            .plugin(
                PluginSpec::new(manifest("test.bob", bob_extra), bob_f.clone())
                    .with_kernel_permissions(bob_perms),
            )
            .build()
            .unwrap();
        kernel.start().await.unwrap();
        assert_eq!(kernel.state("test.alice"), Some(Active));
        assert_eq!(kernel.state("test.bob"), Some(Active));

        // 1. 通过真实 zpf.kernel/scope@^2 与 zpf.kernel/ext@^2 查找并绑定内置服务
        let alice_host = alice_f.host();
        let bob_host = bob_f.host();
        let alice_scope_svc = alice_host
            .lookup_one("zpf.kernel/scope@^2", None, BindMode::Rebindable)
            .unwrap();
        let alice_ext_svc = alice_host
            .lookup_one("zpf.kernel/ext@^2", None, BindMode::Rebindable)
            .unwrap();
        let bob_ext_svc = bob_host
            .lookup_one("zpf.kernel/ext@^2", None, BindMode::Rebindable)
            .unwrap();

        // 2. alice 创建受管子作用域（获得 owner-only 句柄）
        let scope_reply = alice_host
            .invoke(
                alice_scope_svc,
                "root",
                Bytes::new(),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        assert_eq!(scope_reply.handles.len(), 1);
        let scope_h = scope_reply.handles[0];

        // 3. alice 携带 borrow<scope> 向 zpf.kernel/ext@^2 声明 Hook 点（验证 mark_kernel_builtin）
        let point = WireHookPoint {
            id: "alice.tool.before".into(),
            mode: WireHookMode::Gate,
            payload_type: String::new(),
            matcher_field: None,
            timeout_ms: Some(1000),
            fail: WireFailPolicy::Closed,
            aliases: Vec::new(),
            doc: "测试闸门".into(),
        };
        let decl_reply = alice_host
            .invoke(
                alice_ext_svc,
                "declare-point",
                cbor_wire::encode_declare_point_args(&point, Some(0)),
                Codec::Cbor,
                InvokeOpts {
                    handles: vec![HandleArg::Borrow(scope_h)],
                    ..InvokeOpts::default()
                },
            )
            .await
            .unwrap();
        let decl_fields = cbor_wire::parse_cbor_map(&decl_reply.payload).unwrap();
        assert_eq!(decl_fields[0].0, "ok");

        // 3b. 验证 owner-only 句柄不能 Borrow 给普通插件 bob（与内核内置服务区分）
        let alice_bob_svc = alice_host
            .lookup_one("test.bob/echo@^1", None, BindMode::Rebindable)
            .unwrap();
        let borrow_err = alice_host
            .invoke(
                alice_bob_svc,
                "echo",
                Bytes::new(),
                Codec::Cbor,
                InvokeOpts {
                    handles: vec![HandleArg::Borrow(scope_h)],
                    ..InvokeOpts::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(borrow_err.code, ErrorCode::PermissionDenied);

        // 4. bob 经 zpf.kernel/ext@^2 订阅 alice.tool.before
        let sub = WireSubscription {
            point: "alice.tool.before".into(),
            handler: "bob-gate".into(),
            matcher: None,
            filter: Vec::new(),
            priority: 10,
            timeout_ms: None,
        };
        let sub_reply = bob_host
            .invoke(
                bob_ext_svc,
                "subscribe",
                cbor_wire::encode_subscribe_args(&sub, None),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        let sub_fields = cbor_wire::parse_cbor_map(&sub_reply.payload).unwrap();
        assert_eq!(sub_fields[0].0, "ok");

        // 5. alice 经 zpf.kernel/ext@^2 触发 fire，收到 bob 返回的 Ask 决策
        let fire_reply = alice_host
            .invoke(
                alice_ext_svc,
                "fire",
                cbor_wire::encode_fire_args(
                    "alice.tool.before",
                    b"payload",
                    &WireFireContext {
                        attrs: Vec::new(),
                        await_observers: false,
                    },
                ),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        let outcome = cbor_wire::decode_hook_outcome_result(&fire_reply.payload)
            .unwrap()
            .unwrap();
        assert_eq!(
            outcome.decision.as_ref().map(|d| d.kind),
            Some(WireDecision::Ask)
        );
        assert_eq!(bob_f.hook_calls.load(SeqCst), 1);

        // 6. 打开长驻 ext.watch 流并在 host 根作用域登记清理回调，验证 shutdown 触发根作用域清理并取消内置流
        let host_ctx = kernel.host_context();
        let host_root = kernel.scopes().root_of(host_ctx.instance_id());
        let host_cleaned = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = host_cleaned.clone();
        kernel
            .scopes()
            .register_cleanup(
                host_root,
                host_ctx.instance_id(),
                Box::new(move || flag.store(true, SeqCst)),
            )
            .unwrap();

        let host_ext_svc = host_ctx
            .lookup_one("zpf.kernel/ext@^2", None, BindMode::Rebindable)
            .unwrap();
        let mut watch_stream = host_ctx
            .open_stream(
                host_ext_svc,
                "watch",
                Bytes::new(),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap();

        tokio::time::timeout(Duration::from_secs(3), kernel.shutdown())
            .await
            .expect("shutdown 必须及时完成");
        assert!(
            host_cleaned.load(SeqCst),
            "shutdown 必须触发 host_instance_id 根作用域清理回调"
        );
        let terminal = tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                match watch_stream.rx.recv().await {
                    Some(crate::stream::Frame::Data(_)) => continue,
                    other => break other,
                }
            }
        })
        .await
        .expect("shutdown 后长驻 ext.watch 流必须及时收到结束通知");
        assert!(
            matches!(
                terminal,
                None | Some(crate::stream::Frame::End | crate::stream::Frame::Error(_))
            ),
            "shutdown 后 ext.watch 流应返回 None / Frame::End / Frame::Error，实际收到: {terminal:?}"
        );
    }

    #[tokio::test]
    async fn manifest_static_ext_eager_publish_and_rollback_on_acl_failure() {
        use crate::cbor_wire::{self, WireDecision};
        use crate::ext::{Decision, FireContext};
        use crate::grants::HookPermissions;

        let log = new_log();
        let good_extra = r#"
[[hook_points]]
id = "demo.tool.before"
mode = "gate"
timeout = "1500ms"
fail = "closed"
aliases = ["legacy.tool"]
doc = "工具前闸门"

[[hooks]]
point = "demo.tool.before"
handler = "self-guard"
priority = 20

[[extension_points]]
id = "demo.tools"
doc = "工具扩展点"

[[contributes]]
point = "demo.tools"
descriptor = { name = "grep", enabled = true, tags = ["search", "fast"], count = 3 }
"#;
        let good_f = HookResponderFactory::new(
            "demo.good",
            &log,
            Some(WireDecision::Deny),
            Some("静态钩子拒绝"),
        );
        let good_perms = KernelPermissions {
            hooks: HookPermissions {
                declare: vec!["demo.>".into(), "legacy.tool".into()],
                gate: vec!["demo.>".into()],
                ..Default::default()
            },
            ..Default::default()
        };

        // 第二个插件有权声明 hook_point，但无权 gate 订阅 -> 发布第二项时失败并完整回滚第一项
        let partial_fail_extra = r#"
[[hook_points]]
id = "bad.point"
mode = "gate"

[[hooks]]
point = "bad.point"
handler = "unauth-gate"
"#;
        let bad_f = HookResponderFactory::new("demo.bad", &log, None, None);
        let bad_perms = KernelPermissions {
            hooks: HookPermissions {
                declare: vec!["bad.>".into()],
                ..Default::default()
            },
            ..Default::default()
        };

        let kernel = Kernel::builder()
            .plugin(
                PluginSpec::new(manifest("demo.good", good_extra), good_f.clone())
                    .with_kernel_permissions(good_perms),
            )
            .plugin(
                PluginSpec::new(manifest("demo.bad", partial_fail_extra), bad_f)
                    .with_kernel_permissions(bad_perms),
            )
            .build()
            .unwrap();
        kernel.start().await.unwrap();

        assert_eq!(kernel.state("demo.good"), Some(Active));
        assert_eq!(kernel.state("demo.bad"), Some(Failed));
        assert!(
            kernel.ext().list_points(Some("bad.")).is_empty(),
            "demo.bad 发布失败后不得残留先前登记的 Hook 点"
        );

        let points = kernel.ext().list_points(Some("demo."));
        assert_eq!(points.len(), 1);
        assert_eq!(points[0].id, "demo.tool.before");
        assert_eq!(points[0].timeout_ms, Some(1500));
        assert_eq!(points[0].aliases, vec!["legacy.tool"]);

        let subs = kernel.ext().list_subscriptions("demo.tool.before");
        assert_eq!(subs.len(), 1);
        assert_eq!(subs[0].sub.handler, "self-guard");

        let contribs = kernel.ext().list_contributions("demo.tools");
        assert_eq!(contribs.len(), 1);
        let expected_desc = cbor_wire::encode_json_value_canonical(&serde_json::json!({
            "name": "grep",
            "enabled": true,
            "tags": ["search", "fast"],
            "count": 3
        }));
        assert_eq!(contribs[0].descriptor, expected_desc);

        // 触发静态声明的 Hook 点，确认回调进入 demo.good 的 zpf-hook-handle
        let host_ctx = kernel.host_context();
        let outcome = kernel
            .ext()
            .fire(
                host_ctx.caller(),
                &KernelPermissions::full_host(),
                true,
                "legacy.tool",
                b"arg".to_vec(),
                FireContext::default(),
                Vec::new(),
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            outcome.decision.as_ref().map(|d| d.kind),
            Some(Decision::Deny)
        );
        assert_eq!(good_f.hook_calls.load(SeqCst), 1);

        // 卸载后所有静态扩展与贡献全部清除
        kernel
            .unload("demo.good", UnloadPolicy::Block)
            .await
            .unwrap();
        assert!(kernel.ext().list_points(Some("demo.")).is_empty());
        assert!(kernel
            .ext()
            .list_subscriptions("demo.tool.before")
            .is_empty());
        assert!(kernel.ext().list_contributions("demo.tools").is_empty());

        kernel.shutdown().await;
    }

    #[tokio::test]
    async fn manifest_static_ext_republishes_after_restart() {
        use crate::cbor_wire::WireDecision;
        use crate::ext::{Decision, FireContext};
        use crate::grants::HookPermissions;

        let log = new_log();
        let extra = r#"
[[hook_points]]
id = "restart.check"
mode = "gate"

[[hooks]]
point = "restart.check"
handler = "h"
"#;
        let f =
            HookResponderFactory::new("demo.restart-ext", &log, Some(WireDecision::Allow), None);
        let perms = KernelPermissions {
            hooks: HookPermissions {
                declare: vec!["restart.>".into()],
                gate: vec!["restart.>".into()],
                ..Default::default()
            },
            ..Default::default()
        };

        let kernel = Kernel::builder()
            .plugin(
                PluginSpec::new(manifest("demo.restart-ext", extra), f.clone())
                    .with_kernel_permissions(perms),
            )
            .build()
            .unwrap();
        kernel.start().await.unwrap();
        assert_eq!(kernel.ext().list_points(Some("restart.")).len(), 1);
        assert_eq!(kernel.ext().list_subscriptions("restart.check").len(), 1);

        // 重启后先回收旧实例根作用域再重建新实例，静态清单应精确重新发布一次
        kernel.restart("demo.restart-ext").await.unwrap();
        assert_eq!(kernel.state("demo.restart-ext"), Some(Active));
        assert_eq!(kernel.ext().list_points(Some("restart.")).len(), 1);
        assert_eq!(kernel.ext().list_subscriptions("restart.check").len(), 1);

        let host_ctx = kernel.host_context();
        let outcome = kernel
            .ext()
            .fire(
                host_ctx.caller(),
                &KernelPermissions::full_host(),
                true,
                "restart.check",
                b"ok".to_vec(),
                FireContext::default(),
                Vec::new(),
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            outcome.decision.as_ref().map(|d| d.kind),
            Some(Decision::Allow)
        );
        assert_eq!(f.hook_calls.load(SeqCst), 1);

        kernel.shutdown().await;
    }

    #[tokio::test]
    async fn manifest_static_ext_lazy_prepublish_and_first_fire_activates_once() {
        use crate::cbor_wire::WireDecision;
        use crate::ext::{Decision, FailPolicy, FireContext, HookMode, HookPointSpec};
        use crate::grants::HookPermissions;

        let log = new_log();
        let lazy_extra = r#"
[runtime.lifecycle]
activation = "lazy"

[[hooks]]
point = "host.tool.before"
handler = "lazy-guard"
priority = 5
"#;
        let lazy_f = HookResponderFactory::new(
            "demo.lazy-hook",
            &log,
            Some(WireDecision::Ask),
            Some("懒激活闸门生效"),
        );
        let lazy_perms = KernelPermissions {
            hooks: HookPermissions {
                gate: vec!["host.>".into()],
                ..Default::default()
            },
            ..Default::default()
        };

        // 另一个从未被触发的懒插件
        let unused_lazy_extra = r#"
[runtime.lifecycle]
activation = "lazy"

[[hook_points]]
id = "unused.evt"
mode = "observe"

[[hooks]]
point = "unused.evt"
handler = "never-called"
"#;
        let unused_f = HookResponderFactory::new("demo.unused-lazy", &log, None, None);
        let unused_perms = KernelPermissions {
            hooks: HookPermissions {
                declare: vec!["unused.>".into()],
                observe: vec!["unused.>".into()],
                ..Default::default()
            },
            ..Default::default()
        };

        // 另一个权限不足的懒插件：有 declare 权但缺 gate 权 -> 预发布失败并回滚 hook_point
        let bad_lazy_extra = r#"
[runtime.lifecycle]
activation = "lazy"

[[hook_points]]
id = "bad.lazy.point"
mode = "gate"

[[hooks]]
point = "bad.lazy.point"
handler = "denied-gate"
"#;
        let bad_lazy_f = HookResponderFactory::new("demo.bad-lazy", &log, None, None);
        let bad_lazy_perms = KernelPermissions {
            hooks: HookPermissions {
                declare: vec!["bad.lazy.>".into()],
                ..Default::default()
            },
            ..Default::default()
        };

        let kernel = Kernel::builder()
            .plugin(
                PluginSpec::new(manifest("demo.lazy-hook", lazy_extra), lazy_f.clone())
                    .with_kernel_permissions(lazy_perms),
            )
            .plugin(
                PluginSpec::new(
                    manifest("demo.unused-lazy", unused_lazy_extra),
                    unused_f.clone(),
                )
                .with_kernel_permissions(unused_perms),
            )
            .plugin(
                PluginSpec::new(manifest("demo.bad-lazy", bad_lazy_extra), bad_lazy_f)
                    .with_kernel_permissions(bad_lazy_perms),
            )
            .build()
            .unwrap();

        let host_ctx = kernel.host_context();
        let host_root = kernel.scopes().root_of(host_ctx.instance_id());
        kernel
            .ext()
            .declare_point(
                host_ctx.caller(),
                host_root,
                HookPointSpec {
                    id: "host.tool.before".into(),
                    mode: HookMode::Gate,
                    payload_type: String::new(),
                    matcher_field: None,
                    timeout_ms: Some(2000),
                    fail: FailPolicy::Closed,
                    aliases: Vec::new(),
                    doc: "宿主工具闸门".into(),
                },
                true,
                &KernelPermissions::full_host(),
            )
            .unwrap();

        kernel.start().await.unwrap();

        // 刚启动时正常懒插件停在 Resolved，权限不足的懒插件直接 Failed 且回滚预发布项
        assert_eq!(kernel.state("demo.lazy-hook"), Some(Resolved));
        assert_eq!(kernel.state("demo.unused-lazy"), Some(Resolved));
        assert_eq!(kernel.state("demo.bad-lazy"), Some(Failed));
        assert!(
            kernel.ext().list_points(Some("bad.lazy.")).is_empty(),
            "懒插件预发布失败后不得残留先前登记的 Hook 点"
        );
        assert!(log.lock().unwrap().is_empty());
        assert_eq!(kernel.ext().list_subscriptions("host.tool.before").len(), 1);
        assert_eq!(kernel.ext().list_points(Some("unused.")).len(), 1);

        // 并发 5 次首次 fire 触发 demo.lazy-hook 单飞激活，仅初始化 1 次且 5 次均拿到 Ask 决策
        let mut set = JoinSet::new();
        for i in 0..5 {
            let ext = kernel.ext().clone();
            let caller = host_ctx.caller().clone();
            set.spawn(async move {
                ext.fire(
                    &caller,
                    &KernelPermissions::full_host(),
                    true,
                    "host.tool.before",
                    format!("cmd-{i}").into_bytes(),
                    FireContext::default(),
                    Vec::new(),
                    None,
                    None,
                )
                .await
            });
        }
        while let Some(joined) = set.join_next().await {
            let outcome = joined.unwrap().unwrap();
            assert_eq!(
                outcome.decision.as_ref().map(|d| d.kind),
                Some(Decision::Ask)
            );
        }
        assert_eq!(kernel.state("demo.lazy-hook"), Some(Active));
        assert_eq!(lazy_f.hook_calls.load(SeqCst), 5);

        // 激活转正后不得重复调用 publish_manifest_ext（订阅数仍为 1）
        assert_eq!(kernel.ext().list_subscriptions("host.tool.before").len(), 1);
        assert_eq!(
            log.lock()
                .unwrap()
                .iter()
                .filter(|s| *s == "init:demo.lazy-hook")
                .count(),
            1
        );

        // 再次 fire 直接命中已激活实例，不再重复 init/start
        let outcome2 = kernel
            .ext()
            .fire(
                host_ctx.caller(),
                &KernelPermissions::full_host(),
                true,
                "host.tool.before",
                b"cmd2".to_vec(),
                FireContext::default(),
                Vec::new(),
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            outcome2.decision.as_ref().map(|d| d.kind),
            Some(Decision::Ask)
        );
        assert_eq!(lazy_f.hook_calls.load(SeqCst), 6);
        assert_eq!(
            log.lock()
                .unwrap()
                .iter()
                .filter(|s| *s == "init:demo.lazy-hook")
                .count(),
            1
        );

        // shutdown 后从未触发的懒插件全程未加载且其预发布点与订阅已被清理
        kernel.shutdown().await;
        assert_eq!(kernel.state("demo.unused-lazy"), Some(Unloaded));
        assert_eq!(unused_f.hook_calls.load(SeqCst), 0);
        assert!(
            !log.lock()
                .unwrap()
                .iter()
                .any(|s| s.ends_with(":demo.unused-lazy")),
            "未触发的懒插件不应在停机时加载"
        );
        assert!(kernel.ext().list_points(Some("unused.")).is_empty());
    }

    #[tokio::test]
    async fn manifest_static_ext_upgrade_stateless_failure_propagates_reason_and_keeps_old_active()
    {
        use crate::grants::HookPermissions;

        let log = new_log();
        let v10_extra = r#"
[[provides]]
interface = "demo.upg-stateless/echo@1.0.0"
"#;
        let v10_f = HookResponderFactory::new("demo.upg-stateless", &log, None, None)
            .with_register_iface("demo.upg-stateless/echo@1.0.0");

        // 新版本试图越权声明外部命名空间 hook 点，但仅拥有自身前缀的声明权限
        let v11_manifest = Manifest::parse(
            &manifest_toml(
                "demo.upg-stateless",
                "1.1.0",
                r#"
[[provides]]
interface = "demo.upg-stateless/echo@1.1.0"

[[hook_points]]
id = "foreign.evil.point"
mode = "observe"
"#,
            ),
            "t.toml",
        )
        .unwrap();
        let v11_f = HookResponderFactory::new("demo.upg-stateless", &log, None, None)
            .with_register_iface("demo.upg-stateless/echo@1.1.0");
        let v11_perms = KernelPermissions {
            hooks: HookPermissions {
                declare: vec!["demo.upg-stateless.>".into()],
                ..Default::default()
            },
            ..Default::default()
        };

        let kernel = Kernel::builder()
            .plugin(PluginSpec::new(
                manifest("demo.upg-stateless", v10_extra),
                v10_f.clone(),
            ))
            .build()
            .unwrap();
        kernel.start().await.unwrap();
        assert_eq!(kernel.state("demo.upg-stateless"), Some(Active));
        let old_inst_id = v10_f.host().instance_id();

        let mut audit_rx = kernel.subscribe_audit();
        let err = kernel
            .upgrade_with_spec(
                "demo.upg-stateless",
                PluginSpec::new(v11_manifest, v11_f).with_kernel_permissions(v11_perms),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::PluginFault);
        assert!(
            err.message.contains("发布静态扩展清单失败")
                && err.message.contains("PermissionDenied"),
            "无状态热升级失败必须透传真实 publish_manifest_ext 原因，实际为: {}",
            err.message
        );
        assert!(
            !err.message.contains("挂起故障"),
            "不应误报挂起故障: {}",
            err.message
        );

        let mut saw_audit_reason = false;
        while let Ok(ev) = audit_rx.try_recv() {
            if let AuditEvent::ManagementOp(msg) = ev {
                if msg.contains("op=upgrade")
                    && msg.contains("outcome=rolled_back")
                    && msg.contains("发布静态扩展清单失败")
                    && msg.contains("PermissionDenied")
                {
                    saw_audit_reason = true;
                }
            }
        }
        assert!(saw_audit_reason, "审计日志必须包含真实失败原因");

        assert_eq!(kernel.state("demo.upg-stateless"), Some(Active));
        assert_eq!(v10_f.host().instance_id(), old_inst_id);
        assert!(kernel.ext().list_points(Some("foreign.")).is_empty());
        let published: Vec<_> = kernel
            .inner
            .registry
            .list()
            .into_iter()
            .filter(|e| e.plugin.name == "demo.upg-stateless")
            .collect();
        assert_eq!(published.len(), 1);
        assert_eq!(
            published[0].interface.to_string(),
            "demo.upg-stateless/echo@1.0.0"
        );
        assert_eq!(published[0].instance_id(), old_inst_id);
        assert!(
            !log.lock()
                .unwrap()
                .iter()
                .any(|s| s == "stop:demo.upg-stateless"),
            "旧实例未停机，应持续保持服务"
        );

        kernel.shutdown().await;
    }

    #[tokio::test]
    async fn manifest_static_ext_upgrade_stateful_rollback_propagates_reason_and_keeps_old_active()
    {
        use crate::grants::HookPermissions;

        let log = new_log();
        let v10_extra = r#"
[runtime.lifecycle]
upgrade = "stateful"

[[provides]]
interface = "demo.upg-stateful/echo@1.0.0"
"#;
        let v10_f = HookResponderFactory::new("demo.upg-stateful", &log, None, None)
            .with_register_iface("demo.upg-stateful/echo@1.0.0");

        // 新版本试图无权限订阅受保护的 hook 点（只有 observe 权，没有 gate 权）
        let v11_manifest = Manifest::parse(
            &manifest_toml(
                "demo.upg-stateful",
                "1.1.0",
                r#"
[runtime.lifecycle]
upgrade = "stateful"

[[provides]]
interface = "demo.upg-stateful/echo@1.1.0"

[[hooks]]
point = "host.guard"
handler = "unauthorized-gate"
"#,
            ),
            "t.toml",
        )
        .unwrap();
        let v11_f = HookResponderFactory::new("demo.upg-stateful", &log, None, None)
            .with_register_iface("demo.upg-stateful/echo@1.1.0");
        let v11_perms = KernelPermissions {
            hooks: HookPermissions {
                observe: vec!["host.>".into()],
                ..Default::default()
            },
            ..Default::default()
        };

        let kernel = Kernel::builder()
            .plugin(PluginSpec::new(
                manifest("demo.upg-stateful", v10_extra),
                v10_f.clone(),
            ))
            .build()
            .unwrap();

        let host_ctx = kernel.host_context();
        let host_root = kernel.scopes().root_of(host_ctx.instance_id());
        kernel
            .ext()
            .declare_point(
                host_ctx.caller(),
                host_root,
                crate::ext::HookPointSpec {
                    id: "host.guard".into(),
                    mode: crate::ext::HookMode::Gate,
                    payload_type: String::new(),
                    matcher_field: None,
                    timeout_ms: Some(1000),
                    fail: crate::ext::FailPolicy::Closed,
                    aliases: Vec::new(),
                    doc: "宿主闸门".into(),
                },
                true,
                &KernelPermissions::full_host(),
            )
            .unwrap();

        kernel.start().await.unwrap();
        assert_eq!(kernel.state("demo.upg-stateful"), Some(Active));
        let old_inst_id = v10_f.host().instance_id();

        let mut ev_rx = kernel.subscribe();
        let mut audit_rx = kernel.subscribe_audit();
        let err = kernel
            .upgrade_with_spec(
                "demo.upg-stateful",
                PluginSpec::new(v11_manifest, v11_f).with_kernel_permissions(v11_perms),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::PluginFault);
        assert!(
            err.message.contains("发布静态扩展清单失败")
                && err.message.contains("PermissionDenied"),
            "有状态热升级失败必须透传真实 publish_manifest_ext 原因，实际为: {}",
            err.message
        );
        assert!(
            !err.message.contains("挂起故障"),
            "不应误报挂起故障: {}",
            err.message
        );

        let rollback_ev = drain_events(&mut ev_rx)
            .into_iter()
            .find(|e| e.plugin == "demo.upg-stateful" && e.from == Stopping && e.to == Active)
            .expect("有状态热升级回滚必须发出 Stopping -> Active 事件");
        let ev_reason = rollback_ev.reason.unwrap_or_default();
        assert!(
            ev_reason.contains("发布静态扩展清单失败") && ev_reason.contains("PermissionDenied"),
            "回滚事件必须携带真实原因，实际为: {ev_reason}"
        );
        assert!(
            !ev_reason.contains("挂起故障"),
            "回滚事件不应误报挂起故障: {ev_reason}"
        );

        let mut saw_audit_reason = false;
        while let Ok(ev) = audit_rx.try_recv() {
            if let AuditEvent::ManagementOp(msg) = ev {
                if msg.contains("op=upgrade")
                    && msg.contains("outcome=rolled_back")
                    && msg.contains("发布静态扩展清单失败")
                    && msg.contains("PermissionDenied")
                {
                    saw_audit_reason = true;
                }
            }
        }
        assert!(saw_audit_reason, "审计日志必须包含真实失败原因");

        assert_eq!(kernel.state("demo.upg-stateful"), Some(Active));
        assert_eq!(v10_f.host().instance_id(), old_inst_id);
        assert!(kernel.ext().list_subscriptions("host.guard").is_empty());
        let published: Vec<_> = kernel
            .inner
            .registry
            .list()
            .into_iter()
            .filter(|e| e.plugin.name == "demo.upg-stateful")
            .collect();
        assert_eq!(published.len(), 1);
        assert_eq!(
            published[0].interface.to_string(),
            "demo.upg-stateful/echo@1.0.0"
        );
        assert_eq!(published[0].instance_id(), old_inst_id);
        assert!(
            !log.lock()
                .unwrap()
                .iter()
                .any(|s| s == "stop:demo.upg-stateful"),
            "有状态升级回滚后旧实例不得被 stop 销毁"
        );

        kernel.shutdown().await;
    }
}
