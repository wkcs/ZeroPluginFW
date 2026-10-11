//! 插件可见的宿主上下文（01 章第 8 节）。
//!
//! 每个插件实例拥有自己的 [`HostCtx`]，实例身份绑在其中，所以交给路由的 `caller` 不可伪造。
//! `HostCtx` 在内核一侧完成 ACL 检查（注册、查找），再委托给注册表和路由。
//! 计划 C 的 `NativeInstance` 会用它构造 C ABI 的 `ZHostApi`；纯 Rust 插件直接使用它。

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;

use crate::acl;
use crate::error::{ErrorCode, Result, ZpfError};
use crate::ids::{InterfaceId, InterfaceReq, PluginId};
use crate::instance::{Codec, Instance, Reply};
use crate::manifest::Manifest;
use crate::registry::{Entry, Query, RegistrationId, Registry, ServiceSet};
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
    registry: Arc<Registry>,
    router: Arc<Router>,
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
            registry,
            router,
        }
    }

    pub fn plugin_id(&self) -> &PluginId {
        &self.caller.plugin
    }

    pub fn instance_id(&self) -> InstanceId {
        self.caller.instance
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

    /// 在 `init` 阶段注册一项能力。
    ///
    /// 接口必须在清单 `[[provides]]` 中声明过（精确到版本），否则 `PermissionDenied`。
    /// 清单中该接口的 `attributes` 作为默认属性，`attrs` 中的同名键覆盖它们。
    pub fn register(&self, interface: &str, attrs: &[(&str, &str)]) -> Result<RegistrationId> {
        let id = InterfaceId::parse(interface).map_err(invalid_argument)?;
        acl::check_register(&self.manifest, &id)?;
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
        self.registry.register(self.caller.instance, id, merged)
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

    /// 解析查询文本并做查找 ACL：包必须是本插件声明过的。
    fn query(&self, req: &str, selector: Option<&str>) -> Result<Query> {
        let req = InterfaceReq::parse(req).map_err(invalid_argument)?;
        let selector = Selector::parse(selector.unwrap_or("")).map_err(invalid_argument)?;
        let publisher = acl::resolve_lookup_publisher(&self.manifest, &req)?;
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
    use crate::testutil::{fp, fp2, manifest_toml, MockInstance};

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
}
