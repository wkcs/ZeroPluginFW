//! 插件可见的宿主上下文（01 章第 8 节）。
//!
//! 每个插件实例拥有自己的 [`HostCtx`]，实例身份绑在其中，所以交给路由的 `caller` 不可伪造。
//! `HostCtx` 在内核一侧完成 ACL 检查（注册、查找），再委托给注册表和路由。
//! 计划 C 的 `NativeInstance` 会用它构造 C ABI 的 `ZHostApi`；纯 Rust 插件直接使用它。

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;

use crate::acl;
use crate::contract::{ContractRegistry, ContractVerdict, NoContracts, ProviderContract};
use crate::error::{ErrorCode, Result, ZpfError};
use crate::grants::KernelPermissions;
use crate::ids::{InterfaceId, InterfaceReq, PluginId};
use crate::instance::{Codec, Instance, Reply};
use crate::loader::LoaderTable;
use crate::manifest::Manifest;
use crate::registry::{
    validate_fingerprint, Entry, Query, RegistrationId, Registry, ServiceSet, CONTRACT_TREE_KEY,
    FINGERPRINT_KEY,
};
use crate::router::{BindMode, Caller, InvokeOpts, Router};
use crate::selector::Selector;
use crate::slot::InstanceId;
use crate::stream::{StreamEnd, StreamLimits};

/// 一个 ServiceRef 句柄。编号只在创建它的插件实例内有意义。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ServiceRef(pub u64);

/// 插件制品装入后的构造入口。
///
/// 静态插件和 dlopen 插件各自提供一个工厂（计划 C）；测试用纯 Rust 插件也一样。
/// `Resolved -> Loaded` 这一步就是调用 `create`。
#[async_trait]
pub trait PluginFactory: Send + Sync {
    /// 创建实例。`host` 是该实例专属的宿主上下文，实例应当保存下来。
    async fn create(&self, host: HostCtx) -> Result<Arc<dyn Instance>>;
}

#[derive(Clone)]
pub struct HostCtx {
    caller: Caller,
    manifest: Arc<Manifest>,
    /// 当此 `HostCtx` 来自嵌入式宿主 `Kernel::host_context()` 时，记录 `[host].requires` 声明列表。
    host_requires: Option<Arc<Vec<(String, InterfaceReq)>>>,
    is_kernel_internal: bool,
    /// 仅当宿主显式标记为官方 `zpf.loopback` 宿主侧提供者且包名匹配时置为 `true`（防第三方同名伪造）。
    is_loopback_provider: bool,
    /// 宿主预置的公共契约包名集合（ACL 校验通过后归一化 `publisher = ""`，使 schema v1/v2 互通）。
    host_contract_packages: Arc<BTreeSet<String>>,
    /// 若该插件在运行期调用过 `lifecycle.update-grants`，在下次 `load`（重启或懒激活）时用新权限覆盖启动期静态权限。
    permissions_override: Option<Bytes>,
    registry: Arc<Registry>,
    router: Arc<Router>,
    contracts: Arc<dyn ContractRegistry>,
    loaders: Arc<LoaderTable>,
    loopback: Option<Arc<crate::loopback::LoopbackController>>,
}

impl HostCtx {
    pub(crate) fn new(
        caller: Caller,
        manifest: Arc<Manifest>,
        registry: Arc<Registry>,
        router: Arc<Router>,
    ) -> Self {
        Self {
            caller,
            manifest,
            host_requires: None,
            is_kernel_internal: false,
            is_loopback_provider: false,
            host_contract_packages: Arc::new(BTreeSet::new()),
            permissions_override: None,
            registry,
            router,
            contracts: Arc::new(NoContracts),
            // 单元测试直接 `HostCtx::new` 时用一张空表；内核启动会用 `with_loaders` 换上进程内那张。
            loaders: Arc::new(LoaderTable::new()),
            loopback: None,
        }
    }

    pub(crate) fn with_permissions_override(mut self, perms: Option<Bytes>) -> Self {
        self.permissions_override = perms;
        self
    }

    pub(crate) fn permissions_override(&self) -> Option<&Bytes> {
        self.permissions_override.as_ref()
    }

    /// 为该实例登记生效的内核级权限（同步写入路由表 ACL）。
    pub(crate) fn with_kernel_permissions(self, perms: KernelPermissions) -> Self {
        self.router
            .set_caller_acl(self.caller.instance, perms, self.is_kernel_internal);
        self
    }

    /// 构造嵌入式宿主专属上下文（受应用配置 `[host].requires` ACL 约束，02 章第 3 节）。
    pub(crate) fn with_host_requires(
        mut self,
        host_requires: Arc<Vec<(String, InterfaceReq)>>,
    ) -> Self {
        self.host_requires = Some(host_requires);
        self
    }

    /// 标记为内核自身内部上下文（允许调用 `zpf.kernel/loader`、`zpf.kernel/source` 与 `zpf.kernel/hook-handler`）。
    pub(crate) fn into_kernel_internal(mut self) -> Self {
        self.is_kernel_internal = true;
        self.router
            .set_caller_acl(self.caller.instance, KernelPermissions::full_host(), true);
        self
    }

    /// 指定宿主预置契约包集合（用于跨 schema v1/v2 统一命名空间）。
    pub(crate) fn with_host_contract_packages(mut self, pkgs: Arc<BTreeSet<String>>) -> Self {
        self.host_contract_packages = pkgs;
        self
    }

    /// 指定注册时用来校验契约指纹的 [`ContractRegistry`]；不调用则不校验。
    pub(crate) fn with_contracts(mut self, contracts: Arc<dyn ContractRegistry>) -> Self {
        self.contracts = contracts;
        self
    }

    /// 换上内核进程内共享的加载器表。
    pub(crate) fn with_loaders(mut self, loaders: Arc<LoaderTable>) -> Self {
        self.loaders = loaders;
        self
    }

    /// 绑定内核持有的回环捕获策略、审批回调与审计控制器（ADR-021）。
    pub(crate) fn with_loopback_controller(
        mut self,
        controller: Arc<crate::loopback::LoopbackController>,
    ) -> Self {
        self.loopback = Some(controller);
        self
    }

    /// 标记当前上下文是否来自受信任宿主显式注册的官方 `zpf.loopback` 提供者。
    pub(crate) fn with_loopback_provider(mut self, enabled: bool) -> Self {
        self.is_loopback_provider = enabled;
        self
    }

    fn ensure_loopback_provider(&self) -> Result<&Arc<crate::loopback::LoopbackController>> {
        if !self.is_kernel_internal && !self.is_loopback_provider {
            return Err(ZpfError::new(
                ErrorCode::PermissionDenied,
                format!(
                    "插件 `{}` 无权调用宿主侧回环门禁或写入回环审计（仅限受信任宿主标记的 `{}`）",
                    self.manifest.plugin.name,
                    acl::LOOPBACK_PACKAGE
                ),
            ));
        }
        self.loopback.as_ref().ok_or_else(|| {
            ZpfError::new(
                ErrorCode::Unavailable,
                "当前 HostCtx 未绑定内核 LoopbackController",
            )
        })
    }

    /// 仅供官方宿主侧 `zpf.loopback` 插件调用：读取当前内核生效安全模式标签（`"strict"` / `"permissive"` / `"dev"`）。
    pub fn loopback_security_mode(&self) -> Result<&'static str> {
        let ctrl = self.ensure_loopback_provider()?;
        Ok(ctrl.mode_label())
    }

    /// 仅供官方宿主侧 `zpf.loopback` 插件调用：执行 ADR-021 权限、三档安全模式与宿主审批回调门禁。
    pub async fn authorize_loopback_capture(
        &self,
        req: &crate::loopback::LoopbackApprovalRequest,
    ) -> Result<()> {
        let ctrl = self.ensure_loopback_provider()?;
        ctrl.authorize(req).await
    }

    /// 仅供官方宿主侧 `zpf.loopback` 插件调用：向内核审计流写入 `AuditEvent::LoopbackCapture`。
    pub fn emit_loopback_audit(&self, detail: impl Into<String>) -> Result<()> {
        let ctrl = self.ensure_loopback_provider()?;
        ctrl.emit_audit(detail.into());
        Ok(())
    }

    /// 加载器在 `init` 里登记 kind，延迟工厂在 `create` 时按 kind 查找。
    pub fn loaders(&self) -> &Arc<LoaderTable> {
        &self.loaders
    }

    pub fn plugin_id(&self) -> &PluginId {
        &self.caller.plugin
    }

    pub fn instance_id(&self) -> InstanceId {
        self.caller.instance
    }

    /// 获取该宿主上下文绑定的不可伪造调用方身份（供 HookBus 等内核服务使用）。
    pub fn caller(&self) -> &Caller {
        &self.caller
    }

    /// 内核配置的流参数（初始额度、单帧上限），`native` 模块用它告知插件。
    pub(crate) fn stream_limits(&self) -> StreamLimits {
        self.router.limits()
    }

    /// 清单里 `[runtime.native] worker_threads` 的值，没有配置时为 0（由 SDK 取默认值）。
    pub(crate) fn worker_threads(&self) -> u32 {
        self.manifest
            .runtime
            .native
            .worker_threads
            .map_or(0, |n| u32::try_from(n).unwrap_or(u32::MAX))
    }

    /// 注册一项能力：在 `init`/`start` 阶段进入待发布队列，在 `Active` 阶段立即发布可见。
    ///
    /// 接口必须在清单 `[[provides]]` 中声明过（精确到版本），否则 `PermissionDenied`。
    /// 清单中该接口的 `attributes` 作为默认属性，`attrs` 中的同名键覆盖它们。
    pub fn register(&self, interface: &str, attrs: &[(&str, &str)]) -> Result<RegistrationId> {
        let id = InterfaceId::parse(interface).map_err(invalid_argument)?;
        acl::check_register(&self.manifest, &id)?;
        let mut owner_pub = acl::resolve_interface_owner_publisher(&self.manifest, &id)?;
        if self.host_contract_packages.contains(&id.package) {
            owner_pub.clear();
        }
        let mut merged: BTreeMap<String, String> = self
            .manifest
            .provides
            .iter()
            .find(|p| p.id().ok().as_ref() == Some(&id))
            .map(|p| p.attributes.clone())
            .unwrap_or_default();
        for (key, value) in attrs {
            merged.insert((*key).to_string(), (*value).to_string());
        }
        self.check_contract(&id, &mut merged)?;
        self.registry
            .register_owned(self.caller.instance, Some(owner_pub), id, merged)
    }

    /// 按注册号撤回本实例的一条能力。找不到、或注册号属于别的实例时返回 `NotFound`。
    pub fn unregister(&self, registration: u64) -> Result<()> {
        self.registry.unregister(self.caller.instance, registration)
    }

    /// 取走 `zpf.fingerprint` 与 `zpf.contract-tree`（它们不进入注册表），交给 [`ContractRegistry`] 校验。
    ///
    /// - 指纹格式非法：`InvalidArgument`；
    /// - `Identical` / `MinorCompatible`：通过；
    /// - `Incompatible(reason)`：`Incompatible`，消息含接口、提供者指纹与原因；
    /// - `Unknown`、或提供者没带指纹：放行并记一条 `debug` 日志。
    ///
    /// 校验发生在写入注册表之前，失败时不会留下待发布的注册。
    fn check_contract(&self, id: &InterfaceId, attrs: &mut BTreeMap<String, String>) -> Result<()> {
        let fingerprint = attrs.remove(FINGERPRINT_KEY);
        let tree_json = attrs.remove(CONTRACT_TREE_KEY);
        let plugin = &self.caller.plugin.name;
        let Some(fingerprint) = fingerprint else {
            tracing::debug!(%plugin, interface = %id, "提供者没有附带契约指纹，跳过校验");
            return Ok(());
        };
        validate_fingerprint(&fingerprint)?;
        let provider = ProviderContract {
            fingerprint,
            tree_json,
        };
        match self.contracts.check(id, &provider) {
            ContractVerdict::Identical | ContractVerdict::MinorCompatible => Ok(()),
            ContractVerdict::Incompatible(reason) => Err(ZpfError::new(
                ErrorCode::Incompatible,
                format!(
                    "插件 {plugin} 注册的接口 {id} 与当前契约不兼容（提供者指纹 {}）: {reason}",
                    provider.fingerprint
                ),
            )),
            ContractVerdict::Unknown => {
                tracing::debug!(
                    %plugin,
                    interface = %id,
                    fingerprint = %provider.fingerprint,
                    "契约注册表不认识这个契约，放行"
                );
                Ok(())
            }
        }
    }

    /// 取一个最匹配的提供者，返回绑定表中的句柄。当前没有提供者时返回 `NotFound`。
    pub fn lookup_one(
        &self,
        req: &str,
        selector: Option<&str>,
        mode: BindMode,
    ) -> Result<ServiceRef> {
        let query = self.query(req, selector)?;
        self.router.bind(&self.caller, query, mode).map(ServiceRef)
    }

    /// 取全部匹配的提供者，返回一个活的集合。集合可以为空。
    pub fn lookup_all(&self, req: &str, selector: Option<&str>) -> Result<ServiceSet> {
        let query = self.query(req, selector)?;
        Ok(ServiceSet::new(self.registry.clone(), query))
    }

    /// 为 `ServiceSet` 的某个成员创建 `Sticky` 句柄，之后可以对这个具体的提供者发起调用。
    pub fn bind_member(&self, entry: &Arc<Entry>) -> Result<ServiceRef> {
        self.router.bind_entry(&self.caller, entry).map(ServiceRef)
    }

    /// 登记一个匿名服务（能力对象），返回本实例名下的句柄。
    ///
    /// `token` 由提供者自己解释，不能为 0；之后在这个句柄上的调用抵达本实例时 `Call.object_id = token`。
    /// 句柄的最后一份引用消失时，本实例会收到一次 `$release`。
    pub fn register_anonymous(&self, token: u64) -> Result<ServiceRef> {
        self.router
            .register_anonymous(&self.caller, token)
            .map(ServiceRef)
    }

    pub async fn invoke(
        &self,
        target: ServiceRef,
        method: &str,
        payload: Bytes,
        codec: Codec,
        opts: InvokeOpts,
    ) -> Result<Reply> {
        self.router
            .invoke(&self.caller, target.0, method, payload, codec, opts)
            .await
    }

    pub async fn open_stream(
        &self,
        target: ServiceRef,
        method: &str,
        payload: Bytes,
        codec: Codec,
        opts: InvokeOpts,
    ) -> Result<StreamEnd> {
        self.router
            .open_stream(&self.caller, target.0, method, payload, codec, opts)
            .await
    }

    pub fn release(&self, target: ServiceRef) -> Result<()> {
        self.router.release(self.caller.instance, target.0)
    }

    /// 检查指定 `Sticky` 句柄或匿名能力对象的提供者是否已经离开（M-13）。
    pub fn is_handle_invalidated(&self, target: ServiceRef) -> Result<bool> {
        Ok(self
            .router
            .invalidation_token(self.caller.instance, target.0)?
            .is_cancelled())
    }

    /// 异步等待指定 `Sticky` 句柄或匿名能力对象的提供者离开（停止、卸载、升级退役或崩溃，M-13）。
    /// 若提供者已经离开则立即返回 `Ok(())`。
    pub async fn wait_handle_invalidated(&self, target: ServiceRef) -> Result<()> {
        let token = self
            .router
            .invalidation_token(self.caller.instance, target.0)?;
        token.cancelled().await;
        Ok(())
    }

    /// 检查当前调用方上下文是否有权看到某条已发布能力条目（用于 `registry.list("")` 与 `registry.watch("")` 裁剪）。
    pub(crate) fn can_lookup_entry(&self, entry: &Entry) -> bool {
        if self.is_kernel_internal {
            return true;
        }
        let Ok(req) = InterfaceReq::parse(&format!(
            "{}/{}@^{}",
            entry.interface.package,
            entry.interface.interface,
            entry.interface.major()
        )) else {
            return false;
        };
        let pub_res = match &self.host_requires {
            Some(hr) => acl::resolve_host_lookup_publisher(hr, &req),
            None => acl::resolve_lookup_publisher(&self.manifest, &req),
        };
        pub_res.is_ok_and(|mut p| {
            if self
                .host_contract_packages
                .contains(&entry.interface.package)
            {
                p.clear();
            }
            p == entry.key.publisher
        })
    }

    pub(crate) fn emit_audit(&self, ev: crate::kernel::AuditEvent) {
        self.router.emit_audit(ev);
    }

    /// 解析查询文本并做查找 ACL：包必须是本插件（或 `[host].requires`）声明过的，且 `loader`/`source` 仅内核自身可查。
    fn query(&self, req: &str, selector: Option<&str>) -> Result<Query> {
        let req = InterfaceReq::parse(req).map_err(invalid_argument)?;
        let selector = Selector::parse(selector.unwrap_or("")).map_err(invalid_argument)?;
        let pub_res = match &self.host_requires {
            Some(hr) => acl::resolve_host_lookup_publisher(hr, &req),
            None => acl::resolve_lookup_publisher_with_privilege(
                &self.manifest,
                &req,
                self.is_kernel_internal,
            ),
        };
        let mut publisher = match pub_res {
            Ok(p) => p,
            Err(err) => {
                if err.code == ErrorCode::PermissionDenied {
                    self.emit_audit(crate::kernel::AuditEvent::AclDenied(err.message.clone()));
                }
                return Err(err);
            }
        };
        if self.host_contract_packages.contains(&req.package) {
            publisher.clear();
        }
        Ok(Query {
            publisher,
            req,
            selector,
        })
    }
}

fn invalid_argument(message: String) -> ZpfError {
    ZpfError::new(ErrorCode::InvalidArgument, message)
}

#[cfg(test)]
mod tests {
    use tokio::sync::mpsc;

    use super::*;
    use crate::slot::InstanceSlot;
    use crate::stream::{Frame, StreamLimits};
    use crate::testutil::{fp, fp2, manifest_toml, FakeContracts, MockInstance};

    struct Env {
        registry: Arc<Registry>,
        router: Arc<Router>,
        _faults: mpsc::UnboundedReceiver<InstanceId>,
    }

    fn env() -> Env {
        let registry = Arc::new(Registry::new());
        let (tx, rx) = mpsc::unbounded_channel();
        Env {
            router: Arc::new(Router::new(registry.clone(), StreamLimits::default(), tx)),
            registry,
            _faults: rx,
        }
    }

    fn host_for(env: &Env, name: &str, extra: &str) -> HostCtx {
        let manifest =
            Arc::new(Manifest::parse(&manifest_toml(name, "1.0.0", extra), "t.toml").unwrap());
        HostCtx::new(
            Caller {
                plugin: manifest.identity(),
                instance: InstanceId::next(),
            },
            manifest,
            env.registry.clone(),
            env.router.clone(),
        )
    }

    const PROVIDER_EXTRA: &str =
        "[[provides]]\ninterface = \"test.echo/echo@1.0.0\"\nattributes = { vendor = \"zpf\", tier = \"default\" }";
    const CONSUMER_EXTRA: &str =
        "[contracts]\n\"test.echo\" = \"^1\"\n[[requires]]\ninterface = \"test.echo/echo@^1\"";

    /// 启动一个名为 `test.echo` 的提供者并发布，返回它的槽位。
    fn start_provider(env: &Env, mock: MockInstance) -> Arc<InstanceSlot> {
        let host = host_for(env, "test.echo", PROVIDER_EXTRA);
        host.register("test.echo/echo@1.0.0", &[]).unwrap();
        let slot = InstanceSlot::new(host.instance_id(), host.plugin_id().clone(), Arc::new(mock));
        env.registry.publish(&slot);
        slot
    }

    #[test]
    fn register_declared_interface_merges_default_attributes() {
        let env = env();
        let host = host_for(&env, "test.echo", PROVIDER_EXTRA);
        host.register(
            "test.echo/echo@1.0.0",
            &[("tier", "gold"), ("zpf.priority", "3")],
        )
        .unwrap();
        let slot = InstanceSlot::new(
            host.instance_id(),
            host.plugin_id().clone(),
            Arc::new(MockInstance::new("test.echo")),
        );
        env.registry.publish(&slot);
        let entry = &env.registry.list()[0];
        assert_eq!(entry.attrs["vendor"], "zpf", "清单中的默认属性");
        assert_eq!(entry.attrs["tier"], "gold", "显式属性覆盖默认值");
        assert_eq!(entry.priority, 3);
    }

    #[test]
    fn register_of_undeclared_or_malformed_interface_fails() {
        let env = env();
        let host = host_for(&env, "test.echo", PROVIDER_EXTRA);
        let err = host.register("test.echo/echo@1.1.0", &[]).unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied);
        let err = host.register("not-an-interface", &[]).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument);
    }

    #[test]
    fn lookup_acl_is_enforced() {
        let env = env();
        start_provider(&env, MockInstance::new("test.echo"));
        let stranger = host_for(&env, "test.stranger", "");
        let err = stranger
            .lookup_one("test.echo/echo@^1", None, BindMode::Rebindable)
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied);
        let err = stranger
            .lookup_all("test.echo/echo@^1", None)
            .err()
            .unwrap();
        assert_eq!(err.code, ErrorCode::PermissionDenied);

        let consumer = host_for(&env, "test.consumer", CONSUMER_EXTRA);
        assert_eq!(
            consumer
                .lookup_one("bad", None, BindMode::Rebindable)
                .unwrap_err()
                .code,
            ErrorCode::InvalidArgument
        );
        assert_eq!(
            consumer
                .lookup_one("test.echo/echo@^1", Some("novalue"), BindMode::Rebindable)
                .unwrap_err()
                .code,
            ErrorCode::InvalidArgument
        );
    }

    #[tokio::test]
    async fn lookup_and_invoke_end_to_end() {
        let env = env();
        let mock = Arc::new(MockInstance::new("test.echo"));
        let host = host_for(&env, "test.echo", PROVIDER_EXTRA);
        host.register("test.echo/echo@1.0.0", &[]).unwrap();
        let slot = InstanceSlot::new(host.instance_id(), host.plugin_id().clone(), mock.clone());
        env.registry.publish(&slot);

        let consumer = host_for(&env, "test.consumer", CONSUMER_EXTRA);
        let target = consumer
            .lookup_one(
                "test.echo/echo@^1",
                Some("vendor=zpf"),
                BindMode::Rebindable,
            )
            .unwrap();
        let reply = consumer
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

        let seen = mock.last_call.lock().unwrap().clone().unwrap();
        assert_eq!(
            seen.meta.caller.unwrap(),
            *consumer.plugin_id(),
            "caller 由内核填写，等于句柄所有者"
        );

        consumer.release(target).unwrap();
        let err = consumer
            .invoke(
                target,
                "echo",
                Bytes::new(),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::NotFound);
    }

    #[test]
    fn lookup_resolves_publisher_through_contract_alias() {
        let env = env();
        start_provider(&env, MockInstance::new("test.echo"));
        let extra = format!(
            "[publishers]\nother = \"{}\"\n[contracts]\n\"test.echo\" = {{ version = \"^1\", publisher = \"other\" }}",
            fp2()
        );
        let consumer = host_for(&env, "test.consumer", &extra);
        // 提供者的发布者是 fp()，而消费者声明的是 fp2() 发布的 test.echo：互不冲突，找不到
        let err = consumer
            .lookup_one("test.echo/echo@^1", None, BindMode::Rebindable)
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::NotFound);
        assert_ne!(fp(), fp2());
    }

    #[tokio::test]
    async fn service_set_members_can_be_bound_and_called() {
        let env = env();
        start_provider(&env, MockInstance::new("test.echo"));
        let consumer = host_for(&env, "test.consumer", CONSUMER_EXTRA);
        let set = consumer.lookup_all("test.echo/echo@^1", None).unwrap();
        let members = set.members();
        assert_eq!(members.len(), 1);
        let target = consumer.bind_member(&members[0]).unwrap();
        let reply = consumer
            .invoke(
                target,
                "echo",
                Bytes::from_static(b"x"),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        assert_eq!(&reply.payload[..], b"test.echo:x");
    }

    #[tokio::test]
    async fn open_stream_through_the_host() {
        let env = env();
        start_provider(&env, MockInstance::new("test.echo"));
        let consumer = host_for(&env, "test.consumer", CONSUMER_EXTRA);
        let target = consumer
            .lookup_one("test.echo/echo@^1", None, BindMode::Rebindable)
            .unwrap();
        let mut end = consumer
            .open_stream(
                target,
                "count",
                Bytes::from_static(b"2"),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        assert!(matches!(end.rx.recv().await, Some(Frame::Data(_))));
        assert!(matches!(end.rx.recv().await, Some(Frame::Data(_))));
        assert_eq!(end.rx.recv().await, Some(Frame::End));
    }

    // ---------------- 契约指纹校验 ----------------

    const FINGERPRINT: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const TREE: &str = "{\"types\":[]}";

    /// 用给定的假契约注册表构造提供者的宿主上下文。
    fn host_with(env: &Env, contracts: &Arc<FakeContracts>) -> HostCtx {
        host_for(env, "test.echo", PROVIDER_EXTRA).with_contracts(contracts.clone())
    }

    /// 发布 `host` 的待发布能力，返回注册表里唯一的条目。
    fn publish_only_entry(env: &Env, host: &HostCtx) -> Arc<Entry> {
        let slot = InstanceSlot::new(
            host.instance_id(),
            host.plugin_id().clone(),
            Arc::new(MockInstance::new("test.echo")),
        );
        env.registry.publish(&slot);
        let list = env.registry.list();
        assert_eq!(list.len(), 1);
        list[0].clone()
    }

    #[test]
    fn identical_and_minor_compatible_let_the_registration_through() {
        for verdict in [ContractVerdict::Identical, ContractVerdict::MinorCompatible] {
            let env = env();
            let contracts = FakeContracts::new(verdict.clone());
            let host = host_with(&env, &contracts);
            host.register(
                "test.echo/echo@1.0.0",
                &[
                    ("zpf.fingerprint", FINGERPRINT),
                    ("zpf.contract-tree", TREE),
                ],
            )
            .unwrap_or_else(|e| panic!("{verdict:?} 应当放行: {e}"));
            publish_only_entry(&env, &host);
            assert_eq!(contracts.call_count(), 1);
        }
    }

    #[test]
    fn check_receives_the_declared_interface_and_the_provider_contract() {
        let env = env();
        let contracts = FakeContracts::new(ContractVerdict::Identical);
        let host = host_with(&env, &contracts);
        host.register(
            "test.echo/echo@1.0.0",
            &[
                ("zpf.fingerprint", FINGERPRINT),
                ("zpf.contract-tree", TREE),
            ],
        )
        .unwrap();
        let calls = contracts.calls.lock().unwrap();
        let (interface, provider) = &calls[0];
        assert_eq!(
            interface.to_string(),
            "test.echo/echo@1.0.0",
            "接口含精确版本"
        );
        assert_eq!(provider.fingerprint, FINGERPRINT);
        assert_eq!(provider.tree_json.as_deref(), Some(TREE));
    }

    #[test]
    fn missing_tree_is_passed_as_none() {
        let env = env();
        let contracts = FakeContracts::new(ContractVerdict::Identical);
        let host = host_with(&env, &contracts);
        host.register("test.echo/echo@1.0.0", &[("zpf.fingerprint", FINGERPRINT)])
            .unwrap();
        assert_eq!(contracts.calls.lock().unwrap()[0].1.tree_json, None);
    }

    #[test]
    fn incompatible_verdict_fails_the_registration_without_leftovers() {
        let env = env();
        let contracts = FakeContracts::new(ContractVerdict::Incompatible("字段 `x` 被删除".into()));
        let host = host_with(&env, &contracts);
        let err = host
            .register("test.echo/echo@1.0.0", &[("zpf.fingerprint", FINGERPRINT)])
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Incompatible);
        assert!(err.message.contains("test.echo/echo@1.0.0"), "{err}");
        assert!(err.message.contains(FINGERPRINT), "{err}");
        assert!(err.message.contains("字段 `x` 被删除"), "{err}");
        assert_eq!(env.registry.pending_count(), 0, "不留下半成品注册");
        let slot = InstanceSlot::new(
            host.instance_id(),
            host.plugin_id().clone(),
            Arc::new(MockInstance::new("test.echo")),
        );
        assert_eq!(env.registry.publish(&slot), 0);
        assert!(env.registry.list().is_empty());
    }

    #[test]
    fn unknown_verdict_lets_the_registration_through() {
        let env = env();
        let contracts = FakeContracts::new(ContractVerdict::Unknown);
        let host = host_with(&env, &contracts);
        host.register("test.echo/echo@1.0.0", &[("zpf.fingerprint", FINGERPRINT)])
            .unwrap();
        assert_eq!(contracts.call_count(), 1);
        publish_only_entry(&env, &host);
    }

    #[test]
    fn registration_without_fingerprint_skips_the_check() {
        // 即使注册表会判不兼容，没带指纹也放行，且根本不调用 check
        let env = env();
        let contracts = FakeContracts::new(ContractVerdict::Incompatible("不该被调用".into()));
        let host = host_with(&env, &contracts);
        host.register("test.echo/echo@1.0.0", &[]).unwrap();
        assert_eq!(contracts.call_count(), 0);
        publish_only_entry(&env, &host);
    }

    #[test]
    fn contract_tree_without_fingerprint_is_dropped_and_not_checked() {
        let env = env();
        let contracts = FakeContracts::new(ContractVerdict::Incompatible("不该被调用".into()));
        let host = host_with(&env, &contracts);
        host.register("test.echo/echo@1.0.0", &[("zpf.contract-tree", TREE)])
            .unwrap();
        assert_eq!(contracts.call_count(), 0);
        let entry = publish_only_entry(&env, &host);
        assert!(!entry.attrs.contains_key("zpf.contract-tree"));
    }

    #[test]
    fn contract_attributes_never_reach_the_registry_entry() {
        let env = env();
        let contracts = FakeContracts::new(ContractVerdict::Identical);
        let host = host_with(&env, &contracts);
        host.register(
            "test.echo/echo@1.0.0",
            &[
                ("zpf.fingerprint", FINGERPRINT),
                ("zpf.contract-tree", TREE),
                ("tier", "gold"),
            ],
        )
        .unwrap();
        let entry = publish_only_entry(&env, &host);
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
        assert_eq!(entry.attrs["tier"], "gold", "普通属性不受影响");
        assert_eq!(entry.attrs["vendor"], "zpf", "清单默认属性不受影响");

        // lookup 看到的也一样，选择器不能按这两个键匹配
        let consumer = host_for(&env, "test.consumer", CONSUMER_EXTRA);
        let set = consumer.lookup_all("test.echo/echo@^1", None).unwrap();
        let members = set.members();
        assert_eq!(members.len(), 1);
        assert!(members[0]
            .attrs
            .keys()
            .all(|k| !k.starts_with("zpf.f") && k != "zpf.contract-tree"));
        let by_fp = consumer
            .lookup_all(
                "test.echo/echo@^1",
                Some(&format!("zpf.fingerprint={FINGERPRINT}")),
            )
            .unwrap();
        assert!(by_fp.members().is_empty());
    }

    #[test]
    fn malformed_fingerprint_is_invalid_argument() {
        let bad = [
            "",
            "abc",
            // 63 位与 65 位
            &FINGERPRINT[..63],
            &format!("{FINGERPRINT}0"),
            // 大写
            &FINGERPRINT.to_uppercase(),
            // 非十六进制字符
            &format!("{}g", &FINGERPRINT[..63]),
            // 前缀
            &format!("blake3:{FINGERPRINT}"),
        ];
        for value in bad {
            let env = env();
            let contracts = FakeContracts::new(ContractVerdict::Identical);
            let host = host_with(&env, &contracts);
            let err = host
                .register("test.echo/echo@1.0.0", &[("zpf.fingerprint", value)])
                .unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::InvalidArgument,
                "指纹 `{value}`: {err}"
            );
            assert_eq!(contracts.call_count(), 0, "格式非法时不调用 check");
            assert_eq!(env.registry.pending_count(), 0);
        }
    }

    #[test]
    fn other_reserved_attributes_are_still_rejected() {
        for key in ["zpf.provider", "zpf.other", "zpf.fingerprint2"] {
            let env = env();
            let contracts = FakeContracts::new(ContractVerdict::Identical);
            let host = host_with(&env, &contracts);
            let err = host
                .register(
                    "test.echo/echo@1.0.0",
                    &[("zpf.fingerprint", FINGERPRINT), (key, "x")],
                )
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidArgument, "{key}: {err}");
            assert_eq!(env.registry.pending_count(), 0);
        }
    }

    #[test]
    fn default_host_does_not_check_contracts() {
        // 不设置 ContractRegistry（NoContracts）：带指纹的注册照常通过
        let env = env();
        let host = host_for(&env, "test.echo", PROVIDER_EXTRA);
        host.register("test.echo/echo@1.0.0", &[("zpf.fingerprint", FINGERPRINT)])
            .unwrap();
        let entry = publish_only_entry(&env, &host);
        assert!(!entry.attrs.contains_key("zpf.fingerprint"));
    }
}
