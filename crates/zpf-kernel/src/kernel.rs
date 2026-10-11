//! `Kernel` 门面与生命周期编排（04 章第 1、3、4 节）。
//!
//! - **启动**：先把每个插件从 `Discovered` 推进到 `Resolved`（依赖或加载器不满足的直接 `Failed`），
//!   再按依赖图的拓扑分层逐层并行启动（装入、`init`、`start`、发布能力）。
//!   某个插件失败时，只有**必须依赖**它的下游被跳过（停在 `Resolved` 并记录原因），无关插件照常启动。
//! - **停止**：按分层逆序并行。每个插件先从注册表移除能力，再排空在途调用（超时则取消），
//!   然后调用 `stop`，最后卸载实例并回收句柄。
//! - **故障**：提供者返回 `PluginFault` 时，路由通知这里把它从 `Active` 标记为 `Failed`。
//!   重启策略在 M5。
//!
//! 每次状态迁移都会通过 [`Kernel::subscribe`] 广播一个 [`LifecycleEvent`]。

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::{broadcast, mpsc};
use tokio::task::{JoinHandle, JoinSet};

use crate::error::{ErrorCode, Result, ZpfError};
use crate::graph::{Graph, GraphError};
use crate::host::{HostCtx, PluginFactory};
use crate::instance::Instance;
use crate::manifest::{LoaderKind, Manifest};
use crate::registry::Registry;
use crate::router::{Caller, Router};
use crate::slot::{DrainOutcome, InstanceId, InstanceSlot};
use crate::state::{LifecycleEvent, PluginState, StateMachine};
use crate::stream::StreamLimits;

const EVENT_CAPACITY: usize = 1024;

/// 一个待启动的插件：清单、启动配置，以及装入后的构造入口。
pub struct PluginSpec {
    pub manifest: Manifest,
    pub config: Bytes,
    /// `loader = "none"` 的只有契约的包没有代码，不需要工厂
    pub factory: Option<Arc<dyn PluginFactory>>,
}

impl PluginSpec {
    pub fn new(manifest: Manifest, factory: Arc<dyn PluginFactory>) -> Self {
        Self {
            manifest,
            config: Bytes::new(),
            factory: Some(factory),
        }
    }

    /// 只有契约、没有代码的包。
    pub fn contract_only(manifest: Manifest) -> Self {
        Self {
            manifest,
            config: Bytes::new(),
            factory: None,
        }
    }

    pub fn with_config(mut self, config: Bytes) -> Self {
        self.config = config;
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
}

impl Default for KernelConfig {
    fn default() -> Self {
        Self {
            drain_timeout: Duration::from_secs(30),
            drain_grace: Duration::from_secs(2),
            callback_timeout: Duration::from_secs(30),
            limits: StreamLimits::default(),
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

    /// 登记一个在装入前就失败的插件（例如清单校验失败、找不到动态库）。
    /// 它不参与启动，但会作为 `Failed` 出现在事件和状态里。
    pub fn reject(mut self, name: impl Into<String>, reason: impl Into<String>) -> Self {
        self.rejected.push((name.into(), reason.into()));
        self
    }

    /// 构建依赖图。有环或有重复插件时拒绝，不会启动任何东西。
    pub fn build(self) -> std::result::Result<Kernel, KernelError> {
        let mut seen = HashSet::new();
        for spec in &self.plugins {
            let id = spec.manifest.identity();
            if !seen.insert((id.publisher.clone(), id.name.clone())) {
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
        let (fault_tx, fault_rx) = mpsc::unbounded_channel();
        let router = Arc::new(Router::new(registry.clone(), self.config.limits, fault_tx));
        let nodes: Vec<Node> = self
            .plugins
            .into_iter()
            .map(|spec| {
                let name = spec.manifest.plugin.name.clone();
                Node {
                    manifest: Arc::new(spec.manifest),
                    config: spec.config,
                    factory: spec.factory,
                    instance_id: InstanceId::next(),
                    runtime: Mutex::new(NodeRuntime {
                        machine: StateMachine::new(name),
                        reason: None,
                        slot: None,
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
        let (events, _) = broadcast::channel(EVENT_CAPACITY);
        Ok(Kernel {
            inner: Arc::new(Inner {
                cfg: self.config,
                registry,
                router,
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
}

struct Node {
    manifest: Arc<Manifest>,
    config: Bytes,
    factory: Option<Arc<dyn PluginFactory>>,
    instance_id: InstanceId,
    runtime: Mutex<NodeRuntime>,
}

struct Inner {
    cfg: KernelConfig,
    registry: Arc<Registry>,
    router: Arc<Router>,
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
    pub async fn start(&self) -> Result<()> {
        let inner = &self.inner;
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
            for &node in layer {
                if unavailable.contains(&node) || inner.state_of(node) != PluginState::Resolved {
                    continue;
                }
                if let Some(culprit) = inner.graph.blocked_by(node, &unavailable) {
                    inner.skip(node, culprit);
                    unavailable.insert(node);
                    continue;
                }
                let inner = inner.clone();
                let handle = set.spawn(async move { (node, inner.start_node(node).await) });
                task_nodes.insert(handle.id(), node);
            }
            while let Some(joined) = set.join_next().await {
                match joined {
                    Ok((_, Ok(()))) => {}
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
        }
        Ok(())
    }

    /// 按启动的逆序停止全部插件。内核没有启动，或已经停止时什么也不做。
    pub async fn shutdown(&self) {
        let inner = &self.inner;
        let mut phase = inner.phase.lock().await;
        if *phase != Phase::Running {
            return;
        }
        *phase = Phase::Stopped;

        for layer in inner.layers.iter().rev() {
            let mut set = JoinSet::new();
            for &node in layer {
                match inner.state_of(node) {
                    PluginState::Active => {
                        let inner = inner.clone();
                        set.spawn(async move { inner.stop_node(node).await });
                    }
                    PluginState::Failed => inner.unload_failed(node),
                    _ => {}
                }
            }
            while let Some(joined) = set.join_next().await {
                if let Err(e) = joined {
                    tracing::error!("停止插件时任务异常: {e}");
                }
            }
        }
        if let Some(task) = inner.fault_task.lock().unwrap().take() {
            task.abort();
        }
    }
}

impl Inner {
    fn state_of(&self, node: usize) -> PluginState {
        self.nodes[node].runtime.lock().unwrap().machine.state()
    }

    fn name_of(&self, node: usize) -> &str {
        &self.nodes[node].manifest.plugin.name
    }

    /// 执行一次状态迁移并广播事件。非法迁移是内核自身的 bug，只记录错误。
    fn transition(&self, node: usize, to: PluginState, reason: Option<String>) {
        let event = {
            let mut rt = self.nodes[node].runtime.lock().unwrap();
            match rt.machine.transition(to, reason.clone()) {
                Ok(event) => {
                    rt.reason = reason;
                    event
                }
                Err(e) => {
                    tracing::error!("内核 bug: {e}");
                    return;
                }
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
    }

    /// 清理插件已经留下的痕迹（能力、槽位），再迁移到 `Failed`。返回原因，方便直接 `Err(...)`。
    fn fail(&self, node: usize, reason: String) -> String {
        let slot = self.nodes[node].runtime.lock().unwrap().slot.clone();
        self.registry.withdraw(self.nodes[node].instance_id);
        if let Some(slot) = slot {
            slot.close();
            // 仍在执行的调用以 PluginFault 结束（04 章第 8 节），消费者可以按可重试处理
            slot.cancel_with(ZpfError::new(
                ErrorCode::PluginFault,
                format!("插件 {} 已失败: {reason}", slot.plugin()),
            ));
        }
        self.transition(node, PluginState::Failed, Some(reason.clone()));
        reason
    }

    /// M1 只有 native 加载器；其他加载器的实现是 M3（ADR-012：加载器本身是进程内 native 插件）。
    fn loader_problem(&self, node: usize) -> Option<String> {
        let n = &self.nodes[node];
        let name = &n.manifest.plugin.name;
        match n.manifest.runtime.loader {
            LoaderKind::Native if n.factory.is_none() => {
                Some(format!("插件 {name} 是 native 插件，但没有提供装入入口"))
            }
            LoaderKind::Native | LoaderKind::ContractOnly => None,
            other => Some(format!(
                "找不到加载器: 插件 {name} 需要 {} 加载器，M1 只支持 native",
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

    /// `Resolved -> Loaded -> Initialized -> Active`。失败时已经迁移到 `Failed`。
    async fn start_node(self: &Arc<Self>, node: usize) -> std::result::Result<(), String> {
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
            .map(|instance| InstanceSlot::new(n.instance_id, n.manifest.identity(), instance));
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

        if let (Some(instance), Some(slot)) = (&instance, &slot) {
            if let Err(reason) = self.run_callback("start", instance.start()).await {
                return Err(self.fail(node, reason));
            }
            self.registry.publish(slot);
        }
        self.transition(node, PluginState::Active, None);
        Ok(())
    }

    /// `Active -> Stopping -> Stopped -> Unloaded`。
    async fn stop_node(self: &Arc<Self>, node: usize) {
        let n = &self.nodes[node];
        self.transition(node, PluginState::Stopping, None);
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
                if let Err(reason) = self.run_callback("stop", instance.stop()).await {
                    tracing::warn!("插件 {}: {reason}", slot.plugin());
                }
            }
        }
        self.transition(node, PluginState::Stopped, None);
        self.transition(node, PluginState::Unloaded, None);
        self.router.release_owner(n.instance_id);
        self.release_slot(node);
    }

    fn unload_failed(&self, node: usize) {
        let n = &self.nodes[node];
        self.transition(node, PluginState::Unloaded, None);
        self.router.release_owner(n.instance_id);
        self.release_slot(node);
    }

    /// 卸载收尾：让槽位放掉实例（槽位可能还被 sticky 句柄、注册表条目引用），并清掉节点上的引用。
    fn release_slot(&self, node: usize) {
        let slot = self.nodes[node].runtime.lock().unwrap().slot.take();
        if let Some(slot) = slot {
            slot.release_instance();
        }
    }

    /// 路由报告某个实例返回了 `PluginFault`：`Active -> Failed`。
    fn on_fault(&self, instance: InstanceId) {
        let Some(node) = self.nodes.iter().position(|n| n.instance_id == instance) else {
            return;
        };
        if self.state_of(node) != PluginState::Active {
            return;
        }
        self.fail(node, "运行期故障: 提供者返回了 PluginFault".to_string());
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
        assert!(kernel.registry().list().is_empty());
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
    async fn failed_init_leaves_no_registrations_behind() {
        let log = new_log();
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
}
