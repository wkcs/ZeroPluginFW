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
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use tokio::sync::{broadcast, mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};

use crate::contract::{ContractRegistry, NoContracts};
use crate::error::{ErrorCode, Result, ZpfError};
use crate::grants::KernelPermissions;
use crate::graph::{Graph, GraphError};
use crate::host::{HostCtx, PluginFactory};
use crate::ids::{InterfaceReq, PluginId};
use crate::instance::{Call, Instance, Reply};
use crate::loader::LoaderTable;
use crate::manifest::{ActivationMode, LoaderKind, Manifest};
use crate::registry::Registry;
use crate::router::{Caller, Router};
use crate::slot::{DrainOutcome, InstanceId, InstanceSlot, PluginLimits};
use crate::state::{LifecycleEvent, PluginState, StateMachine};
use crate::stream::{StreamEnd, StreamLimits};

const EVENT_CAPACITY: usize = 1024;
const FAULT_REASON: &str = "运行期故障: 提供者返回了 PluginFault";
const SYNTHETIC_HOST_MANIFEST: &str = "schema = 1\n[plugin]\nname = \"zpf.host\"\nversion = \"1.0.0\"\npublisher = \"ed25519:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n[runtime]\nloader = \"none\"\n";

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
pub struct PluginSpec {
    pub manifest: Manifest,
    pub config: Bytes,
    /// `loader = "none"` 的只有契约的包没有代码，不需要工厂
    pub factory: Option<Arc<dyn PluginFactory>>,
    /// 单插件并发/载荷/默认超时限额覆盖；`None` 时采用 [`KernelConfig::plugin_limits`]
    pub limits: Option<PluginLimits>,
    /// 内核级生效权限（`kernel.manage`、`host.stdio`、`host.tty`）
    pub kernel_perms: KernelPermissions,
}

impl PluginSpec {
    pub fn new(manifest: Manifest, factory: Arc<dyn PluginFactory>) -> Self {
        Self {
            manifest,
            config: Bytes::new(),
            factory: Some(factory),
            limits: None,
            kernel_perms: KernelPermissions::default(),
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
}

impl Default for KernelConfig {
    fn default() -> Self {
        Self {
            drain_timeout: Duration::from_secs(30),
            drain_grace: Duration::from_secs(2),
            callback_timeout: Duration::from_secs(30),
            limits: StreamLimits::default(),
            plugin_limits: PluginLimits::default(),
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
        let (fault_tx, fault_rx) = mpsc::unbounded_channel();
        let router = Arc::new(Router::new(registry.clone(), self.config.limits, fault_tx));
        let default_plugin_limits = self.config.plugin_limits;
        let nodes: Vec<Node> = self
            .plugins
            .into_iter()
            .map(|spec| {
                let name = spec.manifest.plugin.name.clone();
                Node {
                    manifest: Arc::new(spec.manifest),
                    config: spec.config,
                    factory: spec.factory,
                    limits: spec.limits.unwrap_or(default_plugin_limits),
                    kernel_perms: spec.kernel_perms,
                    instance_id: InstanceId::next(),
                    runtime: Mutex::new(NodeRuntime {
                        machine: StateMachine::new(name),
                        reason: None,
                        slot: None,
                        lazy: None,
                        fault_pending: false,
                    }),
                }
            })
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
        Ok(Kernel {
            inner: Arc::new(Inner {
                cfg: self.config,
                registry,
                router,
                contracts: self.contracts.unwrap_or_else(|| Arc::new(NoContracts)),
                loaders,
                host_requires: Arc::new(self.host_requires),
                synthetic_manifest,
                host_instance_id: InstanceId::next(),
                kernel_instance_id: InstanceId::next(),
                stdio_owner: Mutex::new(None),
                nodes,
                graph,
                layers,
                unsatisfied,
                events,
                rejected,
                rejected_events: Mutex::new(rejected_events),
                fault_rx: Mutex::new(Some(fault_rx)),
                fault_task: Mutex::new(None),
                phase: tokio::sync::Mutex::new(Phase::NotStarted),
            }),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    NotStarted,
    Running,
    Stopped,
}

struct NodeRuntime {
    machine: StateMachine,
    reason: Option<String>,
    slot: Option<Arc<InstanceSlot>>,
    lazy: Option<Arc<LazyInstance>>,
    /// 在 `Loaded`/`Initialized` 期间收到的 `PluginFault`，进入 `Active` 后立刻处理
    fault_pending: bool,
}

struct Node {
    manifest: Arc<Manifest>,
    config: Bytes,
    factory: Option<Arc<dyn PluginFactory>>,
    limits: PluginLimits,
    kernel_perms: KernelPermissions,
    instance_id: InstanceId,
    runtime: Mutex<NodeRuntime>,
}

struct Inner {
    cfg: KernelConfig,
    registry: Arc<Registry>,
    router: Arc<Router>,
    contracts: Arc<dyn ContractRegistry>,
    loaders: Arc<LoaderTable>,
    host_requires: Arc<Vec<(String, InterfaceReq)>>,
    synthetic_manifest: Arc<Manifest>,
    host_instance_id: InstanceId,
    kernel_instance_id: InstanceId,
    stdio_owner: Mutex<Option<(InstanceId, String)>>,
    nodes: Vec<Node>,
    graph: Graph,
    layers: Vec<Vec<usize>>,
    unsatisfied: BTreeMap<usize, String>,
    events: broadcast::Sender<LifecycleEvent>,
    rejected: Vec<(StateMachine, String)>,
    rejected_events: Mutex<Vec<LifecycleEvent>>,
    fault_rx: Mutex<Option<mpsc::UnboundedReceiver<InstanceId>>>,
    fault_task: Mutex<Option<JoinHandle<()>>>,
    /// 同时充当串行化 `start` 与 `shutdown` 的锁
    phase: tokio::sync::Mutex<Phase>,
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

    pub fn registry(&self) -> &Arc<Registry> {
        &self.inner.registry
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
        .with_kernel_permissions(KernelPermissions::default())
        .with_contracts(self.inner.contracts.clone())
        .with_loaders(self.inner.loaders.clone())
    }

    /// 获取内核自身内部特权上下文（唯一允许查找与调用 `zpf.kernel/loader`、`zpf.kernel/source` 的上下文，07 章第 4 节）。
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
        .with_contracts(self.inner.contracts.clone())
        .with_loaders(self.inner.loaders.clone())
    }

    pub fn state(&self, name: &str) -> Option<PluginState> {
        self.status()
            .into_iter()
            .find(|s| s.name == name)
            .map(|s| s.state)
    }

    /// 全部插件的状态，先是参与启动的插件（按传入顺序），然后是被拒绝的插件。
    pub fn status(&self) -> Vec<PluginStatus> {
        let mut out: Vec<PluginStatus> = self
            .inner
            .nodes
            .iter()
            .map(|n| {
                let rt = n.runtime.lock().unwrap();
                PluginStatus {
                    name: n.manifest.plugin.name.clone(),
                    state: rt.machine.state(),
                    reason: rt.reason.clone(),
                }
            })
            .collect();
        out.extend(self.inner.rejected.iter().map(|(m, reason)| PluginStatus {
            name: m.plugin().to_string(),
            state: m.state(),
            reason: Some(reason.clone()),
        }));
        out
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

    /// 按启动的逆序停止全部插件。内核没有启动，或已经停止时什么也不做。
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

        // 阶段一：Discovered -> Resolved，不满足的直接 Failed
        // `unavailable` 累计失败和被跳过的节点，用来判断后面的节点能否启动
        let mut unavailable: BTreeSet<usize> = BTreeSet::new();
        for node in 0..inner.nodes.len() {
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
                let is_lazy = inner.nodes[node].manifest.runtime.lifecycle.activation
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

        for layer in inner.layers.iter().rev() {
            let mut set = JoinSet::new();
            for &node in layer {
                let lazy = inner.nodes[node].runtime.lock().unwrap().lazy.take();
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
        inner.router.release_owner(inner.host_instance_id);
        inner.router.release_owner(inner.kernel_instance_id);
        if let Some(task) = inner.fault_task.lock().unwrap().take() {
            task.abort();
        }
    }

    fn state_of(&self, node: usize) -> PluginState {
        self.nodes[node].runtime.lock().unwrap().machine.state()
    }

    fn name_of(&self, node: usize) -> &str {
        &self.nodes[node].manifest.plugin.name
    }

    /// 执行一次状态迁移并广播事件。非法迁移是内核自身的 bug，只记录错误。
    fn transition(&self, node: usize, to: PluginState, reason: Option<String>) {
        let mut rt = self.nodes[node].runtime.lock().unwrap();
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
        let mut rt = self.nodes[node].runtime.lock().unwrap();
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
    fn fail_active(&self, node: usize, reason: String) -> bool {
        if !self.transition_if(
            node,
            PluginState::Active,
            PluginState::Failed,
            Some(reason.clone()),
        ) {
            return false;
        }
        self.cleanup_failed(node, &reason);
        true
    }

    /// 失败插件的善后：撤回能力，让在途调用以 `PluginFault` 结束
    /// （04 章第 8 节，消费者可以按可重试处理），并回收它持有的句柄。
    /// 实例本身留到卸载时再释放。
    /// 抢占 `host.stdio` 全局独占权限（07 章第 3.2 节）。同一实例重复获取幂等成功；被其他活跃实例持有时失败。
    fn try_acquire_stdio(&self, node: usize) -> std::result::Result<(), String> {
        let n = &self.nodes[node];
        if !n.kernel_perms.host_stdio {
            return Ok(());
        }
        let mut guard = self.stdio_owner.lock().unwrap();
        match guard.as_ref() {
            None => {
                *guard = Some((n.instance_id, n.manifest.plugin.name.clone()));
                Ok(())
            }
            Some((id, _)) if *id == n.instance_id => Ok(()),
            Some((_, holder)) => Err(format!(
                "PermissionDenied: 全局独占权限 `host.stdio` 已被活跃插件 `{holder}` 持有"
            )),
        }
    }

    fn release_stdio(&self, instance_id: InstanceId) {
        let mut guard = self.stdio_owner.lock().unwrap();
        if guard.as_ref().is_some_and(|(id, _)| *id == instance_id) {
            *guard = None;
        }
    }

    fn cleanup_failed(&self, node: usize, reason: &str) {
        let n = &self.nodes[node];
        let slot = n.runtime.lock().unwrap().slot.clone();
        self.registry.withdraw(n.instance_id);
        if let Some(slot) = slot {
            slot.close();
            slot.cancel_with(ZpfError::new(
                ErrorCode::PluginFault,
                format!("插件 {} 已失败: {reason}", slot.plugin()),
            ));
        }
        self.release_stdio(n.instance_id);
        self.router.release_owner(n.instance_id);
        self.loaders.remove_owner(n.instance_id);
    }

    /// wasm / js / proc 已经挂上延迟工厂时，kind 缺失留到 `create` 再失败。
    /// 没有工厂的非 native 加载器在这里拒绝。
    fn loader_problem(&self, node: usize) -> Option<String> {
        let n = &self.nodes[node];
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
        self.nodes[node].runtime.lock().unwrap().reason = Some(reason);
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

    /// `Resolved -> Loaded -> Initialized`，之后由 `activate` 发布并进入 `Active`。。失败时已经迁移到 `Failed`。
    async fn start_node(self: &Arc<Self>, node: usize) -> std::result::Result<(), String> {
        if let Err(reason) = self.try_acquire_stdio(node) {
            return Err(self.fail(node, reason));
        }
        let n = &self.nodes[node];
        let mut instance: Option<Arc<dyn Instance>> = None;
        if let Some(factory) = &n.factory {
            let host = HostCtx::new(
                Caller {
                    plugin: n.manifest.identity(),
                    instance: n.instance_id,
                },
                n.manifest.clone(),
                self.registry.clone(),
                self.router.clone(),
            )
            .with_kernel_permissions(n.kernel_perms)
            .with_contracts(self.contracts.clone())
            .with_loaders(self.loaders.clone());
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
        let slot = instance.clone().map(|instance| {
            InstanceSlot::with_limits(n.instance_id, n.manifest.identity(), instance, n.limits)
        });
        if let Some(slot) = &slot {
            self.router.attach_slot(slot);
        }
        n.runtime.lock().unwrap().slot = slot.clone();
        self.transition(node, PluginState::Loaded, None);

        if let Some(instance) = &instance {
            let result = self
                .run_callback("init", instance.init(n.config.clone()))
                .await;
            if let Err(reason) = result {
                return Err(self.fail(node, reason));
            }
        }
        self.transition(node, PluginState::Initialized, None);

        if let Some(instance) = &instance {
            if let Err(reason) = self.run_callback("start", instance.start()).await {
                return Err(self.fail(node, reason));
            }
        }
        // 发布能力并进入 Active 由 `activate` 在整层结束后统一完成
        Ok(())
    }

    /// 发布能力并进入 `Active`。返回 `false` 表示插件在此之前已经失败，或在发布后
    /// 立刻被报告了故障（此时已经转入 `Failed`）。
    fn activate(&self, node: usize) -> bool {
        if self.state_of(node) != PluginState::Initialized {
            return false;
        }
        let slot = self.nodes[node].runtime.lock().unwrap().slot.clone();
        if let Some(slot) = &slot {
            self.registry.publish(slot);
        }
        self.transition(node, PluginState::Active, None);
        let faulted = std::mem::take(&mut self.nodes[node].runtime.lock().unwrap().fault_pending);
        if faulted {
            self.fail_active(node, FAULT_REASON.to_string());
            return false;
        }
        true
    }

    /// `Active -> Stopping -> Stopped -> Unloaded`。
    async fn stop_node(self: &Arc<Self>, node: usize) {
        let n = &self.nodes[node];
        if !self.transition_if(node, PluginState::Active, PluginState::Stopping, None) {
            // 在读到 Active 之后、迁移之前，故障处理抢先把它标成了 Failed：按失败的插件卸载
            if self.state_of(node) == PluginState::Failed {
                self.unload_failed(node);
            }
            return;
        }
        let slot = n.runtime.lock().unwrap().slot.clone();
        // 先从快照移除，新的查找看不到它；再排空在途调用
        self.registry.withdraw(n.instance_id);
        if let Some(slot) = &slot {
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
        self.release_stdio(n.instance_id);
        self.router.release_owner(n.instance_id);
        self.loaders.remove_owner(n.instance_id);
        self.release_slot(node);
    }

    fn unload_failed(&self, node: usize) {
        let n = &self.nodes[node];
        self.transition(node, PluginState::Unloaded, None);
        self.release_stdio(n.instance_id);
        self.router.release_owner(n.instance_id);
        self.loaders.remove_owner(n.instance_id);
        self.release_slot(node);
    }

    fn unload_resolved(&self, node: usize) {
        let n = &self.nodes[node];
        let reason = n.runtime.lock().unwrap().reason.clone();
        self.registry.withdraw(n.instance_id);
        if let Some(slot) = n.runtime.lock().unwrap().slot.clone() {
            slot.close();
        }
        self.transition(node, PluginState::Unloaded, reason);
        self.release_stdio(n.instance_id);
        self.router.release_owner(n.instance_id);
        self.loaders.remove_owner(n.instance_id);
        self.release_slot(node);
    }

    /// 卸载收尾：让槽位放掉实例（槽位可能还被 sticky 句柄、注册表条目引用），并清掉节点上的引用。
    fn release_slot(&self, node: usize) {
        let slot = {
            let mut rt = self.nodes[node].runtime.lock().unwrap();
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
        let n = &self.nodes[node];
        let lazy = Arc::new(LazyInstance::new(Arc::downgrade(self), node));
        let slot = InstanceSlot::with_limits(
            n.instance_id,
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
        true
    }

    /// 首次调用触发的单飞激活：`Resolved -> Loaded -> Initialized -> Active`。
    async fn activate_lazy_node(self: &Arc<Self>, node: usize) -> Result<Arc<dyn Instance>> {
        let n = &self.nodes[node];
        let name = self.name_of(node).to_string();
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
                instance: n.instance_id,
            },
            n.manifest.clone(),
            self.registry.clone(),
            self.router.clone(),
        )
        .with_kernel_permissions(n.kernel_perms)
        .with_contracts(self.contracts.clone())
        .with_loaders(self.loaders.clone());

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
    /// - `Active`：转入 `Failed` 并善后；
    /// - `Loaded`/`Initialized`（能力刚发布、还没进入 `Active`）：记下来，进入 `Active` 时处理；
    /// - 其他状态（正在停止、已经失败或卸载）：忽略。
    fn on_fault(&self, instance: InstanceId) {
        let Some(node) = self.nodes.iter().position(|n| n.instance_id == instance) else {
            return;
        };
        let failed_now = {
            let mut rt = self.nodes[node].runtime.lock().unwrap();
            match rt.machine.state() {
                PluginState::Active => {
                    // 先撤回能力并停止接受调用，再对外报告 `Failed`：订阅者看到事件之后立刻发起的
                    // 调用不会再被路由到已经失败的实例（两个操作都是幂等的，`cleanup_failed` 会再做一遍）
                    self.registry.withdraw(self.nodes[node].instance_id);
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
            .nodes
            .iter()
            .position(|n| n.manifest.plugin.name == name)
            .unwrap_or_else(|| panic!("没有插件 {name}"))
    }

    fn report_fault(kernel: &Kernel, name: &str) {
        let node = node_of(kernel, name);
        kernel.inner.on_fault(kernel.inner.nodes[node].instance_id);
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
}
