//! 嵌入式宿主门面 `EmbeddedKernel`（彻底消除假 `zpf.toml` / 假驱动插件 Hack）。

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use zpf_abi::StaticPlugin;

use crate::boot::factory::PluginFactoryBuilder;
use crate::contract::ContractRegistry;
use crate::error::{ErrorCode, Result, ZpfError};
use crate::ext::{
    ExtRegistry, HookPointSpec, NativeHookHandler, PayloadValidator, SubscriptionSpec,
};
use crate::grants::{compute_kernel_permissions, KernelPermissions};
use crate::ids::InterfaceReq;
use crate::kernel::{Kernel, KernelConfig, PluginSpec, UnloadPolicy};
use crate::loopback::LoopbackApprover;
use crate::manifest_loader::{load_manifest_from_dir, ManifestLoadOptions};
use crate::scope::ScopeTree;
use crate::security::{SecurityMode, SecurityPolicy, TrustLevel};

/// 嵌入式内核构建器。
#[derive(Default)]
pub struct EmbeddedKernelBuilder {
    kernel_config: KernelConfig,
    data_dir: Option<PathBuf>,
    plugins_dir: Option<PathBuf>,
    /// 延迟初始化基线策略，确保首次设定的策略不会被默认 `permissive_default()` 钳制。
    policy: Option<SecurityPolicy>,
    policy_warnings: Vec<String>,
    manifest_options: ManifestLoadOptions,
    contracts: Option<Arc<dyn ContractRegistry>>,
    ext_points: Vec<(String, Option<serde_json::Value>)>,
    hook_points: Vec<HookPointSpec>,
    native_subs: Vec<(SubscriptionSpec, NativeHookHandler)>,
    payload_validator: Option<Arc<dyn PayloadValidator>>,
    loopback_approver: Option<Arc<dyn LoopbackApprover>>,
    extra_specs: Vec<PluginSpec>,
    host_requires: Vec<(String, InterfaceReq)>,
    core_plugins: Vec<(&'static StaticPlugin, Option<Bytes>)>,
    loader_plugins: Vec<(&'static StaticPlugin, Option<Bytes>)>,
}

impl EmbeddedKernelBuilder {
    /// 记录宿主数据目录元信息（仅保存在 `EmbeddedKernel::data_dir`，不会自动创建或读取目录）。
    pub fn data_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.data_dir = Some(dir.into());
        self
    }

    /// 记录宿主插件目录元信息（仅保存在 `EmbeddedKernel::plugins_dir`，不会自动创建或扫描目录）。
    pub fn plugins_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.plugins_dir = Some(dir.into());
        self
    }

    /// 设置或单向收紧安全策略：
    /// - 首次调用直接设定基线策略（允许显式启用 `dev_default()`）；
    /// - 后续调用以既有策略为上限执行 `merge_ceiling`，仅允许单向收紧并记录告警。
    pub fn security_policy(mut self, policy: SecurityPolicy) -> Self {
        match self.policy {
            None => {
                self.policy = Some(policy);
            }
            Some(ref current) => {
                let (merged, warnings) = current.merge_ceiling(&policy);
                self.policy = Some(merged);
                self.policy_warnings.extend(warnings);
            }
        }
        self
    }

    pub fn manifest_options(mut self, opts: ManifestLoadOptions) -> Self {
        self.manifest_options = opts;
        self
    }

    pub fn contracts(mut self, contracts: Arc<dyn ContractRegistry>) -> Self {
        self.contracts = Some(contracts);
        self
    }

    /// 登记单个宿主预置契约包名，使 `schema = 1` 与 `schema = 2` 插件在同一命名空间（`publisher = ""`）互通。
    pub fn host_contract_package(mut self, pkg: impl Into<String>) -> Self {
        self.kernel_config.host_contract_packages.insert(pkg.into());
        self
    }

    /// 批量登记宿主预置契约包名。
    pub fn host_contract_packages<I, S>(mut self, pkgs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.kernel_config
            .host_contract_packages
            .extend(pkgs.into_iter().map(Into::into));
        self
    }

    pub fn declare_extension_point(
        mut self,
        name: impl Into<String>,
        schema: Option<serde_json::Value>,
    ) -> Self {
        self.ext_points.push((name.into(), schema));
        self
    }

    pub fn declare_hook_point(mut self, spec: HookPointSpec) -> Self {
        self.hook_points.push(spec);
        self
    }

    /// 注册宿主原生异步 Hook 订阅（免经 C ABI 跨运行时序列化，挂载在宿主根作用域）。
    pub fn subscribe_native(mut self, sub: SubscriptionSpec, handler: NativeHookHandler) -> Self {
        self.native_subs.push((sub, handler));
        self
    }

    /// 注入 Hook 载荷校验器；生效抽样率按最终 `SecurityPolicy.mode` 自动确定
    /// （`Strict`/`Dev` 为 `1` 全量校验，`Permissive` 为 `16` 抽样校验）。
    pub fn payload_validator(mut self, validator: Arc<dyn PayloadValidator>) -> Self {
        self.payload_validator = Some(validator);
        self
    }

    /// 注册宿主侧一次性回环捕获审批回调（ADR-021）。
    pub fn loopback_approver(mut self, approver: Arc<dyn LoopbackApprover>) -> Self {
        self.loopback_approver = Some(approver);
        self
    }

    /// 注入自定义或宿主侧 `PluginSpec`（如官方 `zpf.loopback` 或带内核权限的内置插件）。
    pub fn plugin_spec(mut self, spec: PluginSpec) -> Self {
        self.extra_specs.push(spec);
        self
    }

    /// 配置嵌入式宿主 `kernel().host_context()` 允许查找的接口清单。
    pub fn host_requires(mut self, requires: Vec<(String, InterfaceReq)>) -> Self {
        self.host_requires = requires;
        self
    }

    pub fn static_core_plugin(mut self, plugin: &'static StaticPlugin) -> Self {
        self.core_plugins.push((plugin, None));
        self
    }

    /// 注册静态链接的核心必须插件并注入专属初始化配置，自动授予清单声明的内核级权限。
    pub fn static_core_plugin_with_config(
        mut self,
        plugin: &'static StaticPlugin,
        config: impl Into<Bytes>,
    ) -> Self {
        self.core_plugins.push((plugin, Some(config.into())));
        self
    }

    pub fn with_loader_plugin(mut self, plugin: &'static StaticPlugin) -> Self {
        self.loader_plugins.push((plugin, None));
        self
    }

    /// 注册静态嵌入加载器插件并注入专属初始化配置（每个 EmbeddedKernel 实例独立隔离，不污染全局环境变量）。
    pub fn with_loader_plugin_config(
        mut self,
        plugin: &'static StaticPlugin,
        config: impl Into<Bytes>,
    ) -> Self {
        self.loader_plugins.push((plugin, Some(config.into())));
        self
    }

    pub async fn build(self) -> Result<EmbeddedKernel> {
        let policy = self
            .policy
            .unwrap_or_else(SecurityPolicy::permissive_default);
        let mut kb = Kernel::builder()
            .config(self.kernel_config)
            .with_host_requires(self.host_requires)
            .with_security_policy(policy.clone());
        if let Some(approver) = self.loopback_approver {
            kb = kb.with_loopback_approver(approver);
        }
        if let Some(c) = self.contracts {
            kb = kb.contracts(c);
        }
        let mut core_names = BTreeSet::new();
        let mut loopback_names = BTreeSet::new();
        let mut protected_names = BTreeSet::new();
        for spec in self.extra_specs {
            if spec.is_loopback_provider {
                let name = spec.manifest.plugin.name.clone();
                loopback_names.insert(name.clone());
                protected_names.insert(name);
            }
            kb = kb.plugin(spec);
        }
        for (sp, cfg) in self.loader_plugins {
            let mut spec = PluginSpec::static_native(sp)?;
            if let Some(cfg) = cfg {
                if !cfg.is_empty() {
                    spec = spec.with_config(cfg);
                }
            }
            protected_names.insert(spec.manifest.plugin.name.clone());
            kb = kb.plugin(spec);
        }
        for (sp, cfg) in self.core_plugins {
            let mut spec = PluginSpec::static_native(sp)?;
            if let Some(cfg) = cfg {
                if !cfg.is_empty() {
                    spec = spec.with_config(cfg);
                }
            }
            let perms = KernelPermissions::from_declared(&spec.manifest.permissions);
            spec = spec.with_kernel_permissions(perms);
            let name = spec.manifest.plugin.name.clone();
            core_names.insert(name.clone());
            protected_names.insert(name);
            kb = kb.plugin(spec);
        }
        let kernel = kb.build().map_err(|e| {
            ZpfError::new(
                ErrorCode::Internal,
                format!("构建 EmbeddedKernel 失败: {e}"),
            )
        })?;

        if let Some(validator) = self.payload_validator {
            let sample_every = match policy.mode {
                SecurityMode::Strict | SecurityMode::Dev => 1,
                SecurityMode::Permissive => 16,
            };
            kernel.ext().set_payload_validator(validator, sample_every);
        }

        let host_ctx = kernel.host_context();
        let host_root = kernel.scopes().root_of(host_ctx.instance_id());
        let host_perms = KernelPermissions::full_host();
        for (name, schema) in self.ext_points {
            kernel.ext().declare_extension_point(
                host_ctx.caller(),
                host_root,
                name,
                schema.map(|v| v.to_string()),
                String::new(),
                true,
                &host_perms,
            )?;
        }
        for spec in self.hook_points {
            kernel
                .ext()
                .declare_point(host_ctx.caller(), host_root, spec, true, &host_perms)?;
        }
        for (sub, handler) in self.native_subs {
            kernel
                .ext()
                .subscribe_native(host_ctx.caller(), host_root, sub, handler)?;
        }
        kernel.start().await?;

        Ok(EmbeddedKernel {
            kernel,
            data_dir: self.data_dir,
            plugins_dir: self.plugins_dir,
            policy,
            policy_warnings: self.policy_warnings,
            manifest_options: self.manifest_options,
            core_names,
            loopback_names,
            protected_names,
        })
    }
}

/// 面向 ZeroFlow 等嵌入式应用的 ZPF v2 高层宿主门面。
///
/// 注意：
/// - `data_dir` 与 `plugins_dir` 仅作为宿主元信息保存，本门面不会自动创建或扫描对应目录；
/// - 静态注册的核心插件（`static_core_plugin`）、加载器插件（`with_loader_plugin`）及通过
///   [`EmbeddedKernelBuilder::plugin_spec`] 注入的宿主侧安全核心插件（`is_loopback_provider`）
///   均受保护，禁止被 [`Self::install_dir`] 覆盖或被 [`Self::unload_plugin`] 卸载。
pub struct EmbeddedKernel {
    kernel: Kernel,
    data_dir: Option<PathBuf>,
    plugins_dir: Option<PathBuf>,
    policy: SecurityPolicy,
    policy_warnings: Vec<String>,
    manifest_options: ManifestLoadOptions,
    core_names: BTreeSet<String>,
    loopback_names: BTreeSet<String>,
    protected_names: BTreeSet<String>,
}

impl EmbeddedKernel {
    pub fn builder() -> EmbeddedKernelBuilder {
        EmbeddedKernelBuilder::default()
    }

    pub fn kernel(&self) -> &Kernel {
        &self.kernel
    }

    pub fn ext(&self) -> &Arc<ExtRegistry> {
        self.kernel.ext()
    }

    pub fn scopes(&self) -> &Arc<ScopeTree> {
        self.kernel.scopes()
    }

    pub fn policy(&self) -> &SecurityPolicy {
        &self.policy
    }

    pub fn policy_warnings(&self) -> &[String] {
        &self.policy_warnings
    }

    pub fn data_dir(&self) -> Option<&Path> {
        self.data_dir.as_deref()
    }

    pub fn plugins_dir(&self) -> Option<&Path> {
        self.plugins_dir.as_deref()
    }

    pub fn is_core_plugin(&self, name: &str) -> bool {
        self.core_names.contains(name)
    }

    pub fn is_protected_plugin(&self, name: &str) -> bool {
        self.protected_names.contains(name)
    }

    fn protected_role(&self, name: &str) -> &'static str {
        if self.core_names.contains(name) {
            "核心必须插件"
        } else if self.loopback_names.contains(name) {
            "宿主侧安全核心插件"
        } else {
            "静态加载器插件"
        }
    }

    /// 从任意遵循三轨清单规范的本地目录动态安装并启动插件（受 `SecurityPolicy` 硬约束）。
    ///
    /// 安全约定：
    /// - 调用方（如 M2 `zpf-installer`）**必须**对真实下载/加载来源执行校验并在需要时覆写
    ///   `manifest.plugin.origin`，不得仅信任插件自报字段；`strict` 模式下
    ///   [`PluginFactoryBuilder::from_manifest`] 会额外校验 `origin` 是否命中 `allowed_sources`；
    /// - `trust` 须由调用方完成 Ed25519 验签或信任分级判定后传入，本方法不会自行验签；
    /// - `effective_perms` 仅透传给隔离加载器（`DeferredLoaderFactory`），不会授予任何内核级权限；
    /// - `data_dir` / `plugins_dir` 仅保存元信息，不参与此处的目录拼接或自动创建。
    pub async fn install_dir(
        &self,
        plugin_dir: &Path,
        trust: TrustLevel,
        effective_perms: Bytes,
        config: Bytes,
    ) -> Result<String> {
        self.install_dir_with_kernel_grants(
            plugin_dir,
            trust,
            effective_perms,
            &toml::Table::new(),
            config,
        )
        .await
    }

    /// 从本地目录动态安装并启动插件，同时按 `declared ∩ kernel_grants` 注入内核级生效权限
    /// （`hooks.*`、`kernel.manage`、`host.tty`、`host.stdio`、`loopback.capture`）。
    pub async fn install_dir_with_kernel_grants(
        &self,
        plugin_dir: &Path,
        trust: TrustLevel,
        effective_perms: Bytes,
        kernel_grants: &toml::Table,
        config: Bytes,
    ) -> Result<String> {
        let loaded = load_manifest_from_dir(plugin_dir, &self.manifest_options)
            .map_err(|e| ZpfError::new(ErrorCode::InvalidArgument, e.to_string()))?;
        let name = loaded.manifest.plugin.name.clone();
        if self.protected_names.contains(&name) {
            let role = self.protected_role(&name);
            return Err(ZpfError::new(
                ErrorCode::PermissionDenied,
                format!("{role} `{name}` 不允许被动态安装覆盖"),
            ));
        }
        let kernel_perms = compute_kernel_permissions(&loaded.manifest.permissions, kernel_grants);
        let factory = PluginFactoryBuilder::from_manifest(
            plugin_dir,
            &loaded.manifest,
            trust,
            effective_perms,
            &self.policy,
            config.clone(),
        )?;
        let spec = PluginSpec::new(loaded.manifest, factory)
            .with_config(config)
            .with_kernel_permissions(kernel_perms);
        self.kernel.install_spec(spec).await?;
        Ok(name)
    }

    /// 安全卸载非受保护插件（静态核心插件、静态加载器插件与宿主侧安全核心插件均硬性拒绝）。
    pub async fn unload_plugin(&self, name: &str) -> Result<()> {
        if self.protected_names.contains(name) {
            let role = self.protected_role(name);
            return Err(ZpfError::new(
                ErrorCode::PermissionDenied,
                format!("{role} `{name}` 禁止卸载"),
            ));
        }
        self.kernel.unload(name, UnloadPolicy::Block).await
    }

    pub async fn shutdown(self) -> Result<()> {
        self.kernel.shutdown().await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ext::{FailPolicy, HookMode, HookPointSpec};
    use crate::security::SecurityMode;
    use crate::testutil::manifest_toml;
    use std::fs;
    use tempfile::tempdir;
    use zpf_abi::{status, ZHostApi, ZInstance, ZPluginEntry, ABI_MAJOR, ABI_MINOR};

    unsafe extern "C" fn dummy_create(_host: *const ZHostApi, _out: *mut ZInstance) -> u32 {
        status::INTERNAL
    }

    fn leak_static_plugin(name: &str) -> &'static StaticPlugin {
        let manifest = manifest_toml(name, "1.0.0", "");
        Box::leak(Box::new(StaticPlugin {
            manifest: Box::leak(manifest.into_boxed_str()),
            entry: ZPluginEntry {
                size: std::mem::size_of::<ZPluginEntry>(),
                abi_major: ABI_MAJOR,
                abi_minor: ABI_MINOR,
                _pad: 0,
                create: dummy_create,
            },
        }))
    }

    #[tokio::test]
    async fn embedded_kernel_declares_ext_points_and_enforces_strict_policy() {
        let tmp = tempdir().unwrap();
        let ek = EmbeddedKernel::builder()
            .data_dir(tmp.path().join("data"))
            .plugins_dir(tmp.path().join("plugins"))
            .security_policy(SecurityPolicy::strict_default())
            .declare_extension_point("tool", None)
            .declare_hook_point(HookPointSpec {
                id: "prompt.transform".into(),
                mode: HookMode::Transform,
                payload_type: String::new(),
                matcher_field: None,
                timeout_ms: None,
                fail: FailPolicy::Open,
                aliases: Vec::new(),
                doc: "提示词转换".into(),
            })
            .build()
            .await
            .unwrap();

        assert_eq!(ek.policy().mode, SecurityMode::Strict);

        let plug_dir = tmp.path().join("community-js");
        fs::create_dir_all(&plug_dir).unwrap();
        fs::write(
            plug_dir.join("package.json"),
            r#"{"name":"@comm/demo","version":"0.1.0","main":"index.ts","zpf":{"loader":"js"}}"#,
        )
        .unwrap();
        fs::write(plug_dir.join("index.ts"), "export default {}").unwrap();

        let err = ek
            .install_dir(&plug_dir, TrustLevel::Community, Bytes::new(), Bytes::new())
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied);

        ek.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn embedded_kernel_strict_rejects_verified_plugin_outside_allowed_sources() {
        let tmp = tempdir().unwrap();
        let mut policy = SecurityPolicy::strict_default();
        policy.allowed_sources = vec!["npm:@corp/".into()];
        let ek = EmbeddedKernel::builder()
            .security_policy(policy)
            .build()
            .await
            .unwrap();

        let plug_dir = tmp.path().join("verified-outside");
        fs::create_dir_all(&plug_dir).unwrap();
        fs::write(
            plug_dir.join("package.json"),
            r#"{"name":"@other/demo","version":"0.1.0","main":"index.js","zpf":{"loader":"js"}}"#,
        )
        .unwrap();
        fs::write(plug_dir.join("index.js"), "export default {}").unwrap();

        // 即便调用方标记为 TrustLevel::Verified，只要 origin 不在 allowed_sources 白名单仍被拒绝
        let err = ek
            .install_dir(&plug_dir, TrustLevel::Verified, Bytes::new(), Bytes::new())
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied);
        assert!(
            err.message.contains("allowed_sources") || err.message.contains("白名单"),
            "{err}"
        );

        ek.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn embedded_kernel_accepts_initial_dev_policy_without_clamping() {
        let ek = EmbeddedKernel::builder()
            .security_policy(SecurityPolicy::dev_default())
            .build()
            .await
            .unwrap();

        assert_eq!(ek.policy().mode, SecurityMode::Dev);
        assert!(ek.policy().allow_unsigned_native);
        assert!(ek.policy().allow_js_inspect);
        assert!(ek.policy_warnings().is_empty());

        ek.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn embedded_kernel_policy_ceiling_locks_strict_on_subsequent_permissive() {
        let ek = EmbeddedKernel::builder()
            .security_policy(SecurityPolicy::strict_default())
            .security_policy(SecurityPolicy::permissive_default())
            .build()
            .await
            .unwrap();

        assert_eq!(ek.policy().mode, SecurityMode::Strict);
        assert!(ek.policy().require_locked);
        assert!(!ek.policy().allow_cargo_source_build);
        assert!(
            !ek.policy_warnings().is_empty(),
            "后续放宽策略必须产生被钳制告警"
        );

        ek.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn embedded_kernel_defaults_to_permissive_when_policy_unset() {
        let ek = EmbeddedKernel::builder().build().await.unwrap();

        assert_eq!(ek.policy().mode, SecurityMode::Permissive);
        assert!(ek.policy_warnings().is_empty());

        ek.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn embedded_kernel_protects_both_core_and_loader_static_plugins() {
        let tmp = tempdir().unwrap();
        let core_sp = leak_static_plugin("zf.core.demo");
        let loader_sp = leak_static_plugin("zf.loader.demo");

        let ek = EmbeddedKernel::builder()
            .static_core_plugin(core_sp)
            .with_loader_plugin(loader_sp)
            .build()
            .await
            .unwrap();

        assert!(ek.is_core_plugin("zf.core.demo"));
        assert!(!ek.is_core_plugin("zf.loader.demo"));
        assert!(ek.is_protected_plugin("zf.core.demo"));
        assert!(ek.is_protected_plugin("zf.loader.demo"));

        // 禁止卸载核心插件与加载器插件
        for name in ["zf.core.demo", "zf.loader.demo"] {
            let err = ek.unload_plugin(name).await.unwrap_err();
            assert_eq!(err.code, ErrorCode::PermissionDenied, "{name}");
        }

        // 禁止通过 install_dir 覆盖核心插件与加载器插件
        for name in ["zf.core.demo", "zf.loader.demo"] {
            let plug_dir = tmp.path().join(name);
            fs::create_dir_all(&plug_dir).unwrap();
            fs::write(
                plug_dir.join("package.json"),
                format!(
                    r#"{{"name":"{name}","version":"2.0.0","main":"index.js","zpf":{{"loader":"js"}}}}"#
                ),
            )
            .unwrap();
            fs::write(plug_dir.join("index.js"), "export default {}").unwrap();

            let err = ek
                .install_dir(&plug_dir, TrustLevel::Community, Bytes::new(), Bytes::new())
                .await
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::PermissionDenied, "{name}");
        }

        ek.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn embedded_kernel_unifies_host_contract_packages_across_schema_v1_and_v2() {
        use crate::manifest::Manifest;
        use crate::testutil::{fp, fp2, registers, MockFactory, MockInstance};

        let ek = EmbeddedKernel::builder()
            .host_contract_package("demo.iface")
            .host_contract_packages(["demo.extra"])
            .build()
            .await
            .unwrap();

        // schema = 1 提供者：带 publisher 与 [contracts]，同时提供宿主预置契约包与普通契约包
        let p1_manifest = Manifest::parse(
            &format!(
                r#"schema = 1
[plugin]
name = "prov.v1"
version = "1.0.0"
publisher = "{pub1}"

[runtime]
loader = "native"

[contracts]
"demo.iface" = "^1"
"plain.iface" = "^1"

[[provides]]
interface = "demo.iface/svc@1.0.0"

[[provides]]
interface = "plain.iface/svc@1.0.0"
"#,
                pub1 = fp()
            ),
            "prov_v1.toml",
        )
        .unwrap();
        let p1_factory = Arc::new(MockFactory::new(MockInstance::new("prov.v1")).with_init(
            Arc::new(|host| {
                host.register("demo.iface/svc@1.0.0", &[])?;
                host.register("plain.iface/svc@1.0.0", &[])?;
                Ok(())
            }),
        ));

        // schema = 2 提供者：无 publisher、无 [contracts]，提供相同的两个接口
        let p2_manifest = Manifest::parse(
            r#"schema = 2
[plugin]
name = "prov.v2"
version = "1.0.0"
origin = "npm:@ok/prov-v2"

[runtime]
loader = "native"

[[provides]]
interface = "demo.iface/svc@1.0.0"

[[provides]]
interface = "plain.iface/svc@1.0.0"
"#,
            "prov_v2.toml",
        )
        .unwrap();
        let p2_factory = Arc::new(MockFactory::new(MockInstance::new("prov.v2")).with_init(
            Arc::new(|host| {
                host.register("demo.iface/svc@1.0.0", &[])?;
                host.register("plain.iface/svc@1.0.0", &[])?;
                Ok(())
            }),
        ));

        // schema = 1 调用方：声明 demo.iface（未指定 publisher，默认自身 fp()）和 plain.iface（指定 fp()）
        let c1_manifest = Manifest::parse(
            &format!(
                r#"schema = 1
[plugin]
name = "cons.v1"
version = "1.0.0"
publisher = "{pub1}"

[runtime]
loader = "native"

[contracts]
"demo.iface" = "^1"
"plain.iface" = "^1"

[[requires]]
interface = "demo.iface/svc@^1.0"
cardinality = "many"
when = "lazy"

[[requires]]
interface = "plain.iface/svc@^1.0"
cardinality = "many"
when = "lazy"
"#,
                pub1 = fp()
            ),
            "cons_v1.toml",
        )
        .unwrap();
        let c1_factory = Arc::new(MockFactory::new(MockInstance::new("cons.v1")));

        // schema = 2 调用方：无 [contracts]
        let c2_manifest = Manifest::parse(
            r#"schema = 2
[plugin]
name = "cons.v2"
version = "1.0.0"
origin = "npm:@ok/cons-v2"

[runtime]
loader = "native"

[[requires]]
interface = "demo.iface/svc@^1.0"
cardinality = "many"
when = "lazy"

[[requires]]
interface = "plain.iface/svc@^1.0"
cardinality = "many"
when = "lazy"
"#,
            "cons_v2.toml",
        )
        .unwrap();
        let c2_factory = Arc::new(MockFactory::new(MockInstance::new("cons.v2")));

        // 另一个 publisher 的 schema = 1 调用方，验证普通契约包仍按 publisher 隔离
        let c_other_manifest = Manifest::parse(
            &format!(
                r#"schema = 1
[plugin]
name = "cons.other"
version = "1.0.0"
publisher = "{pub2}"

[runtime]
loader = "native"

[contracts]
"demo.iface" = "^1"
"plain.iface" = "^1"

[[requires]]
interface = "demo.iface/svc@^1.0"
cardinality = "many"
when = "lazy"

[[requires]]
interface = "plain.iface/svc@^1.0"
cardinality = "many"
when = "lazy"
"#,
                pub2 = fp2()
            ),
            "cons_other.toml",
        )
        .unwrap();
        let c_other_factory = Arc::new(MockFactory::new(MockInstance::new("cons.other")));

        // 额外的宿主预置契约包：启动期必需依赖 `when = "start"` 也应跨 schema 满足
        let extra_prov_manifest = Manifest::parse(
            r#"schema = 2
[plugin]
name = "extra.prov"
version = "1.0.0"
origin = "npm:@ok/extra-prov"

[runtime]
loader = "native"

[[provides]]
interface = "demo.extra/svc@1.0.0"
"#,
            "extra_prov.toml",
        )
        .unwrap();
        let extra_prov_factory = Arc::new(
            MockFactory::new(MockInstance::new("extra.prov"))
                .with_init(registers("demo.extra/svc@1.0.0")),
        );
        let extra_cons_manifest = Manifest::parse(
            &format!(
                r#"schema = 1
[plugin]
name = "extra.cons"
version = "1.0.0"
publisher = "{pub1}"

[runtime]
loader = "native"

[contracts]
"demo.extra" = "^1"

[[requires]]
interface = "demo.extra/svc@^1.0"
when = "start"
"#,
                pub1 = fp()
            ),
            "extra_cons.toml",
        )
        .unwrap();
        let extra_cons_factory = Arc::new(MockFactory::new(MockInstance::new("extra.cons")));

        ek.kernel()
            .install_spec(PluginSpec::new(p1_manifest, p1_factory))
            .await
            .unwrap();
        ek.kernel()
            .install_spec(PluginSpec::new(p2_manifest, p2_factory))
            .await
            .unwrap();
        ek.kernel()
            .install_spec(PluginSpec::new(c1_manifest, c1_factory.clone()))
            .await
            .unwrap();
        ek.kernel()
            .install_spec(PluginSpec::new(c2_manifest, c2_factory.clone()))
            .await
            .unwrap();
        ek.kernel()
            .install_spec(PluginSpec::new(c_other_manifest, c_other_factory.clone()))
            .await
            .unwrap();
        ek.kernel()
            .install_spec(PluginSpec::new(extra_prov_manifest, extra_prov_factory))
            .await
            .unwrap();
        ek.kernel()
            .install_spec(PluginSpec::new(extra_cons_manifest, extra_cons_factory))
            .await
            .unwrap();

        // 宿主预置契约包：schema = 1、schema = 2 以及另一发布者都能同时看到 v1 与 v2 两个提供者
        for host in [c1_factory.host(), c2_factory.host(), c_other_factory.host()] {
            let entries = host
                .lookup_all("demo.iface/svc@^1.0", None)
                .unwrap()
                .members();
            assert_eq!(
                entries.len(),
                2,
                "demo.iface 应同时查到 schema=1 与 schema=2 提供者"
            );
            assert!(entries.iter().all(|e| e.key.publisher.is_empty()));
        }

        // 未列入 host_contract_packages 的普通契约包仍严格按 publisher 隔离
        let plain_v1 = c1_factory
            .host()
            .lookup_all("plain.iface/svc@^1.0", None)
            .unwrap()
            .members();
        assert_eq!(plain_v1.len(), 1);
        assert_eq!(plain_v1[0].key.publisher, fp());

        let plain_v2 = c2_factory
            .host()
            .lookup_all("plain.iface/svc@^1.0", None)
            .unwrap()
            .members();
        assert_eq!(plain_v2.len(), 1);
        assert!(plain_v2[0].key.publisher.is_empty());

        let plain_other = c_other_factory
            .host()
            .lookup_all("plain.iface/svc@^1.0", None)
            .unwrap()
            .members();
        assert_eq!(plain_other.len(), 0);

        ek.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn embedded_kernel_passes_isolated_config_to_loader_plugin() {
        use std::ffi::c_void;
        use std::sync::Mutex;
        use zpf_abi::{
            ZBytes, ZCall, ZCompletion, ZFrame, ZInstanceVTable, ZResult, ZStreamParams,
        };

        static CAPTURED_CONFIGS: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());

        unsafe extern "C" fn capture_init(
            _this: *mut c_void,
            mut config: ZBytes,
            done: ZCompletion,
        ) {
            let slice = unsafe { config.as_slice() }.to_vec();
            CAPTURED_CONFIGS.lock().unwrap().push(slice);
            unsafe { config.release() };
            unsafe { (done.complete)(done.ctx, ZResult::ok(ZBytes::EMPTY, 0)) };
        }

        unsafe extern "C" fn noop_lifecycle(_this: *mut c_void, done: ZCompletion) {
            unsafe { (done.complete)(done.ctx, ZResult::ok(ZBytes::EMPTY, 0)) };
        }

        unsafe extern "C" fn noop_invoke(_this: *mut c_void, mut call: ZCall, done: ZCompletion) {
            unsafe {
                call.payload.release();
                call.caller.release();
                call.origin.release();
                call.traceparent.release();
                call.headers.release();
                call.handles.release();
                (done.complete)(
                    done.ctx,
                    ZResult::err(status::INVALID_ARGUMENT, false, ZBytes::EMPTY),
                );
            }
        }

        unsafe extern "C" fn noop_cancel(_this: *mut c_void, _call_id: u64) {}

        unsafe extern "C" fn noop_stream_open(
            _this: *mut c_void,
            mut call: ZCall,
            _sid: u64,
            _params: ZStreamParams,
            done: ZCompletion,
        ) {
            unsafe {
                call.payload.release();
                call.caller.release();
                call.origin.release();
                call.traceparent.release();
                call.headers.release();
                call.handles.release();
                (done.complete)(
                    done.ctx,
                    ZResult::err(status::INVALID_ARGUMENT, false, ZBytes::EMPTY),
                );
            }
        }

        unsafe extern "C" fn noop_stream_frame(_this: *mut c_void, _sid: u64, mut frame: ZFrame) {
            unsafe { frame.data.release() };
        }

        unsafe extern "C" fn noop_stream_grant(_this: *mut c_void, _sid: u64, _credit: u32) {}

        unsafe extern "C" fn noop_destroy(_this: *mut c_void) {}

        static CAPTURE_VTABLE: ZInstanceVTable = ZInstanceVTable {
            size: std::mem::size_of::<ZInstanceVTable>(),
            init: capture_init,
            start: noop_lifecycle,
            stop: noop_lifecycle,
            invoke: noop_invoke,
            cancel: noop_cancel,
            stream_open: noop_stream_open,
            stream_frame: noop_stream_frame,
            stream_grant: noop_stream_grant,
            destroy: noop_destroy,
            update_grants: None,
        };

        unsafe extern "C" fn capture_create(_host: *const ZHostApi, out: *mut ZInstance) -> u32 {
            unsafe {
                out.write(ZInstance {
                    this: std::ptr::null_mut(),
                    vtable: &CAPTURE_VTABLE,
                });
            }
            status::OK
        }

        let loader_manifest = manifest_toml("zf.loader.capture", "1.0.0", "");
        let loader_sp: &'static StaticPlugin = Box::leak(Box::new(StaticPlugin {
            manifest: Box::leak(loader_manifest.into_boxed_str()),
            entry: ZPluginEntry {
                size: std::mem::size_of::<ZPluginEntry>(),
                abi_major: ABI_MAJOR,
                abi_minor: ABI_MINOR,
                _pad: 0,
                create: capture_create,
            },
        }));

        CAPTURED_CONFIGS.lock().unwrap().clear();

        let cfg_a = "[extra_modules]\n\"@demo/a\" = \"/tmp/a.mjs\"\n";
        let cfg_b = "[extra_modules]\n\"@demo/b\" = \"/tmp/b.mjs\"\n";

        let ek_a = EmbeddedKernel::builder()
            .with_loader_plugin_config(loader_sp, cfg_a)
            .build()
            .await
            .unwrap();
        let ek_b = EmbeddedKernel::builder()
            .with_loader_plugin_config(loader_sp, cfg_b)
            .build()
            .await
            .unwrap();

        assert!(ek_a.is_protected_plugin("zf.loader.capture"));
        assert!(!ek_a.is_core_plugin("zf.loader.capture"));
        let err = ek_a.unload_plugin("zf.loader.capture").await.unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied);

        let captured = CAPTURED_CONFIGS.lock().unwrap().clone();
        assert_eq!(captured.len(), 2);
        assert_eq!(captured[0], cfg_a.as_bytes());
        assert_eq!(captured[1], cfg_b.as_bytes());

        ek_a.shutdown().await.unwrap();
        ek_b.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn embedded_kernel_subscribe_native_and_scopes_accessor() {
        use crate::ext::{
            Decision, DecisionOutcome, FireContext, HookInvocation, HookOutcome, NativeHookHandler,
            SubscriptionSpec,
        };
        use std::sync::atomic::{AtomicBool, Ordering};

        let handler: NativeHookHandler = Arc::new(|inv: HookInvocation| {
            Box::pin(async move {
                assert_eq!(inv.point, "host.guard.check");
                assert_eq!(inv.handler, "native-deny");
                Ok(HookOutcome {
                    decision: Some(DecisionOutcome {
                        kind: Decision::Deny,
                        reason: Some("宿主原生拦截".into()),
                    }),
                    ..HookOutcome::default()
                })
            })
        });

        let ek = EmbeddedKernel::builder()
            .declare_hook_point(HookPointSpec {
                id: "host.guard.check".into(),
                mode: HookMode::Gate,
                payload_type: String::new(),
                matcher_field: None,
                timeout_ms: Some(1000),
                fail: FailPolicy::Closed,
                aliases: Vec::new(),
                doc: "宿主检查点".into(),
            })
            .subscribe_native(
                SubscriptionSpec {
                    point: "host.guard.check".into(),
                    handler: "native-deny".into(),
                    matcher: None,
                    filter: Vec::new(),
                    priority: 10,
                    timeout_ms: None,
                },
                handler,
            )
            .build()
            .await
            .unwrap();

        let host_ctx = ek.kernel().host_context();
        let host_root = ek.scopes().root_of(host_ctx.instance_id());
        let cleaned = Arc::new(AtomicBool::new(false));
        let flag = cleaned.clone();
        ek.scopes()
            .register_cleanup(
                host_root,
                host_ctx.instance_id(),
                Box::new(move || flag.store(true, Ordering::SeqCst)),
            )
            .unwrap();

        let outcome = ek
            .ext()
            .fire(
                host_ctx.caller(),
                &KernelPermissions::full_host(),
                true,
                "host.guard.check",
                b"req".to_vec(),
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

        ek.shutdown().await.unwrap();
        assert!(cleaned.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn embedded_kernel_payload_validator_sampling_matches_security_mode() {
        use crate::ext::{FireContext, PayloadValidator};
        use std::sync::atomic::{AtomicU64, Ordering};

        struct CountingValidator {
            calls: Arc<AtomicU64>,
            reject_marker: &'static [u8],
        }

        impl PayloadValidator for CountingValidator {
            fn validate(&self, payload_type: &str, cbor_payload: &[u8]) -> Result<()> {
                assert_eq!(payload_type, "demo.payload");
                self.calls.fetch_add(1, Ordering::SeqCst);
                if cbor_payload == self.reject_marker {
                    return Err(ZpfError::new(ErrorCode::InvalidArgument, "非法测试载荷"));
                }
                Ok(())
            }
        }

        let make_point = || HookPointSpec {
            id: "demo.checked".into(),
            mode: HookMode::Observe,
            payload_type: "demo.payload".into(),
            matcher_field: None,
            timeout_ms: Some(1000),
            fail: FailPolicy::Open,
            aliases: Vec::new(),
            doc: "带校验的观察点".into(),
        };

        // Strict 模式：全量校验（sample_every = 1）
        let strict_calls = Arc::new(AtomicU64::new(0));
        let strict_ek = EmbeddedKernel::builder()
            .security_policy(SecurityPolicy::strict_default())
            .declare_hook_point(make_point())
            .payload_validator(Arc::new(CountingValidator {
                calls: strict_calls.clone(),
                reject_marker: b"bad",
            }))
            .build()
            .await
            .unwrap();
        let strict_host = strict_ek.kernel().host_context();
        for _ in 0..20 {
            strict_ek
                .ext()
                .fire(
                    strict_host.caller(),
                    &KernelPermissions::full_host(),
                    true,
                    "demo.checked",
                    b"ok".to_vec(),
                    FireContext::default(),
                    Vec::new(),
                    None,
                    None,
                )
                .await
                .unwrap();
        }
        assert_eq!(strict_calls.load(Ordering::SeqCst), 20);
        let rej = strict_ek
            .ext()
            .fire(
                strict_host.caller(),
                &KernelPermissions::full_host(),
                true,
                "demo.checked",
                b"bad".to_vec(),
                FireContext::default(),
                Vec::new(),
                None,
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(rej.code, ErrorCode::InvalidArgument);
        strict_ek.shutdown().await.unwrap();

        // Dev 模式：全量校验（sample_every = 1）
        let dev_calls = Arc::new(AtomicU64::new(0));
        let dev_ek = EmbeddedKernel::builder()
            .security_policy(SecurityPolicy::dev_default())
            .declare_hook_point(make_point())
            .payload_validator(Arc::new(CountingValidator {
                calls: dev_calls.clone(),
                reject_marker: b"bad",
            }))
            .build()
            .await
            .unwrap();
        let dev_host = dev_ek.kernel().host_context();
        for _ in 0..10 {
            dev_ek
                .ext()
                .fire(
                    dev_host.caller(),
                    &KernelPermissions::full_host(),
                    true,
                    "demo.checked",
                    b"ok".to_vec(),
                    FireContext::default(),
                    Vec::new(),
                    None,
                    None,
                )
                .await
                .unwrap();
        }
        assert_eq!(dev_calls.load(Ordering::SeqCst), 10);
        dev_ek.shutdown().await.unwrap();

        // Permissive 模式：1/16 抽样校验（32 次 fire -> 精确校验 2 次）
        let perm_calls = Arc::new(AtomicU64::new(0));
        let perm_ek = EmbeddedKernel::builder()
            .security_policy(SecurityPolicy::permissive_default())
            .declare_hook_point(make_point())
            .payload_validator(Arc::new(CountingValidator {
                calls: perm_calls.clone(),
                reject_marker: b"bad",
            }))
            .build()
            .await
            .unwrap();
        let perm_host = perm_ek.kernel().host_context();
        for _ in 0..32 {
            perm_ek
                .ext()
                .fire(
                    perm_host.caller(),
                    &KernelPermissions::full_host(),
                    true,
                    "demo.checked",
                    b"ok".to_vec(),
                    FireContext::default(),
                    Vec::new(),
                    None,
                    None,
                )
                .await
                .unwrap();
        }
        assert_eq!(perm_calls.load(Ordering::SeqCst), 2);
        perm_ek.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn embedded_kernel_static_core_plugin_auto_grants_and_config() {
        use std::ffi::c_void;
        use std::sync::Mutex;
        use zpf_abi::{
            ZBytes, ZCall, ZCompletion, ZFrame, ZInstanceVTable, ZResult, ZStreamParams,
        };

        static CORE_CAPTURED_CFG: Mutex<Vec<u8>> = Mutex::new(Vec::new());

        unsafe extern "C" fn core_init(_this: *mut c_void, mut config: ZBytes, done: ZCompletion) {
            let bytes = unsafe { config.as_slice() }.to_vec();
            *CORE_CAPTURED_CFG.lock().unwrap() = bytes;
            unsafe { config.release() };
            unsafe { (done.complete)(done.ctx, ZResult::ok(ZBytes::EMPTY, 0)) };
        }

        unsafe extern "C" fn core_noop_lc(_this: *mut c_void, done: ZCompletion) {
            unsafe { (done.complete)(done.ctx, ZResult::ok(ZBytes::EMPTY, 0)) };
        }

        unsafe extern "C" fn core_noop_invoke(
            _this: *mut c_void,
            mut call: ZCall,
            done: ZCompletion,
        ) {
            unsafe {
                call.method.release();
                call.payload.release();
                call.caller.release();
                call.origin.release();
                call.traceparent.release();
                call.headers.release();
                call.handles.release();
                (done.complete)(
                    done.ctx,
                    ZResult::err(status::INVALID_ARGUMENT, false, ZBytes::EMPTY),
                );
            }
        }

        unsafe extern "C" fn core_noop_cancel(_this: *mut c_void, _call_id: u64) {}

        unsafe extern "C" fn core_noop_stream_open(
            _this: *mut c_void,
            mut call: ZCall,
            _sid: u64,
            _params: ZStreamParams,
            done: ZCompletion,
        ) {
            unsafe {
                call.method.release();
                call.payload.release();
                call.caller.release();
                call.origin.release();
                call.traceparent.release();
                call.headers.release();
                call.handles.release();
                (done.complete)(
                    done.ctx,
                    ZResult::err(status::INVALID_ARGUMENT, false, ZBytes::EMPTY),
                );
            }
        }

        unsafe extern "C" fn core_noop_frame(_this: *mut c_void, _sid: u64, mut frame: ZFrame) {
            unsafe { frame.data.release() };
        }

        unsafe extern "C" fn core_noop_grant(_this: *mut c_void, _sid: u64, _credit: u32) {}
        unsafe extern "C" fn core_noop_destroy(_this: *mut c_void) {}

        static CORE_VTABLE: ZInstanceVTable = ZInstanceVTable {
            size: std::mem::size_of::<ZInstanceVTable>(),
            init: core_init,
            start: core_noop_lc,
            stop: core_noop_lc,
            invoke: core_noop_invoke,
            cancel: core_noop_cancel,
            stream_open: core_noop_stream_open,
            stream_frame: core_noop_frame,
            stream_grant: core_noop_grant,
            destroy: core_noop_destroy,
            update_grants: None,
        };

        unsafe extern "C" fn core_create(_host: *const ZHostApi, out: *mut ZInstance) -> u32 {
            unsafe {
                out.write(ZInstance {
                    this: std::ptr::null_mut(),
                    vtable: &CORE_VTABLE,
                });
            }
            status::OK
        }

        let core_manifest = manifest_toml(
            "demo.core.blob",
            "1.0.0",
            r#"
[permissions]
"hooks.declare" = ["core.blob.>"]
"hooks.observe" = ["core.blob.>"]

[[hook_points]]
id = "core.blob.written"
mode = "observe"

[[hooks]]
point = "core.blob.written"
handler = "on-written"
"#,
        );
        let core_sp: &'static StaticPlugin = Box::leak(Box::new(StaticPlugin {
            manifest: Box::leak(core_manifest.into_boxed_str()),
            entry: ZPluginEntry {
                size: std::mem::size_of::<ZPluginEntry>(),
                abi_major: ABI_MAJOR,
                abi_minor: ABI_MINOR,
                _pad: 0,
                create: core_create,
            },
        }));

        CORE_CAPTURED_CFG.lock().unwrap().clear();
        let ek = EmbeddedKernel::builder()
            .static_core_plugin_with_config(core_sp, "bucket = \"blobs\"\n")
            .build()
            .await
            .unwrap();

        assert!(ek.is_core_plugin("demo.core.blob"));
        assert!(ek.is_protected_plugin("demo.core.blob"));
        assert_eq!(
            ek.kernel().state("demo.core.blob"),
            Some(crate::state::PluginState::Active)
        );
        assert_eq!(*CORE_CAPTURED_CFG.lock().unwrap(), b"bucket = \"blobs\"\n");
        assert_eq!(ek.ext().list_points(Some("core.blob.")).len(), 1);
        assert_eq!(ek.ext().list_subscriptions("core.blob.written").len(), 1);

        ek.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn embedded_kernel_install_dir_with_kernel_grants_intersects_permissions() {
        use std::ffi::c_void;
        use zpf_abi::{
            ZBytes, ZCall, ZCompletion, ZFrame, ZInstanceVTable, ZLoadRequest, ZLoaderVTable,
            ZResult, ZStreamParams,
        };

        unsafe extern "C" fn stub_load(
            _this: *mut c_void,
            _req: *const ZLoadRequest,
            _out: *mut ZInstance,
        ) -> u32 {
            status::INTERNAL
        }

        static STUB_JS_LOADER_VT: ZLoaderVTable = ZLoaderVTable {
            size: std::mem::size_of::<ZLoaderVTable>(),
            load: stub_load,
        };

        struct LoaderInst {
            host: *const ZHostApi,
        }

        unsafe extern "C" fn loader_init(this: *mut c_void, mut config: ZBytes, done: ZCompletion) {
            unsafe { config.release() };
            let inst = unsafe { &*(this as *const LoaderInst) };
            let api = unsafe { &*inst.host };
            let kind = b"js";
            let kind_bytes = ZBytes {
                ptr: kind.as_ptr(),
                len: kind.len(),
                owner: std::ptr::null_mut(),
                release: None,
            };
            let mut res = unsafe {
                (api.register_loader)(
                    api.host,
                    kind_bytes,
                    std::ptr::null_mut(),
                    &STUB_JS_LOADER_VT,
                )
            };
            let code = res.code;
            unsafe {
                res.payload.release();
                res.details.release();
                res.handles.release();
                let reply = if code == status::OK {
                    ZResult::ok(ZBytes::EMPTY, 0)
                } else {
                    ZResult::err(code, false, ZBytes::EMPTY)
                };
                (done.complete)(done.ctx, reply);
            }
        }

        unsafe extern "C" fn loader_ok_lc(_this: *mut c_void, done: ZCompletion) {
            unsafe { (done.complete)(done.ctx, ZResult::ok(ZBytes::EMPTY, 0)) };
        }

        unsafe extern "C" fn loader_invoke(_this: *mut c_void, mut call: ZCall, done: ZCompletion) {
            unsafe {
                call.method.release();
                call.payload.release();
                call.caller.release();
                call.origin.release();
                call.traceparent.release();
                call.headers.release();
                call.handles.release();
                (done.complete)(
                    done.ctx,
                    ZResult::err(status::INVALID_ARGUMENT, false, ZBytes::EMPTY),
                );
            }
        }

        unsafe extern "C" fn loader_cancel(_this: *mut c_void, _call_id: u64) {}

        unsafe extern "C" fn loader_stream_open(
            _this: *mut c_void,
            mut call: ZCall,
            _sid: u64,
            _params: ZStreamParams,
            done: ZCompletion,
        ) {
            unsafe {
                call.method.release();
                call.payload.release();
                call.caller.release();
                call.origin.release();
                call.traceparent.release();
                call.headers.release();
                call.handles.release();
                (done.complete)(
                    done.ctx,
                    ZResult::err(status::INVALID_ARGUMENT, false, ZBytes::EMPTY),
                );
            }
        }

        unsafe extern "C" fn loader_frame(_this: *mut c_void, _sid: u64, mut frame: ZFrame) {
            unsafe { frame.data.release() };
        }

        unsafe extern "C" fn loader_grant(_this: *mut c_void, _sid: u64, _credit: u32) {}

        unsafe extern "C" fn loader_destroy(this: *mut c_void) {
            drop(unsafe { Box::from_raw(this.cast::<LoaderInst>()) });
        }

        static LOADER_INSTANCE_VT: ZInstanceVTable = ZInstanceVTable {
            size: std::mem::size_of::<ZInstanceVTable>(),
            init: loader_init,
            start: loader_ok_lc,
            stop: loader_ok_lc,
            invoke: loader_invoke,
            cancel: loader_cancel,
            stream_open: loader_stream_open,
            stream_frame: loader_frame,
            stream_grant: loader_grant,
            destroy: loader_destroy,
            update_grants: None,
        };

        unsafe extern "C" fn loader_create(host: *const ZHostApi, out: *mut ZInstance) -> u32 {
            let boxed = Box::new(LoaderInst { host });
            unsafe {
                out.write(ZInstance {
                    this: Box::into_raw(boxed).cast::<c_void>(),
                    vtable: &LOADER_INSTANCE_VT,
                });
            }
            status::OK
        }

        let loader_manifest = manifest_toml(
            "demo.loader.js",
            "1.0.0",
            r#"
[[provides]]
interface = "zpf.kernel/loader@1.0.0"
attributes = { kind = "js" }
"#,
        );
        let loader_sp: &'static StaticPlugin = Box::leak(Box::new(StaticPlugin {
            manifest: Box::leak(loader_manifest.into_boxed_str()),
            entry: ZPluginEntry {
                size: std::mem::size_of::<ZPluginEntry>(),
                abi_major: ABI_MAJOR,
                abi_minor: ABI_MINOR,
                _pad: 0,
                create: loader_create,
            },
        }));

        let ek = EmbeddedKernel::builder()
            .with_loader_plugin(loader_sp)
            .build()
            .await
            .unwrap();
        assert_eq!(
            ek.kernel().host_context().loaders().registered_kinds(),
            vec!["js"]
        );

        let tmp = tempdir().unwrap();

        // 插件 A：清单声明了 demo.dyn-no-grant，使用默认 install_dir（空 kernel_grants）应被权限拒绝
        let dir_no_grant = tmp.path().join("plug-no-grant");
        fs::create_dir_all(&dir_no_grant).unwrap();
        fs::write(dir_no_grant.join("index.js"), "export default {}").unwrap();
        fs::write(
            dir_no_grant.join("zpf.toml"),
            r#"schema = 2
[plugin]
name = "demo.dyn-no-grant"
version = "1.0.0"
origin = "npm:@demo/no-grant"

[runtime]
loader = "js"
entry = "index.js"

[runtime.lifecycle]
activation = "lazy"

[permissions]
"hooks.declare" = ["dyn.no_grant.evt"]
"hooks.observe" = ["dyn.no_grant.evt"]

[[hook_points]]
id = "dyn.no_grant.evt"
mode = "observe"

[[hooks]]
point = "dyn.no_grant.evt"
handler = "h"
"#,
        )
        .unwrap();
        let err = ek
            .install_dir(
                &dir_no_grant,
                TrustLevel::Community,
                Bytes::new(),
                Bytes::new(),
            )
            .await
            .unwrap_err();
        assert!(
            err.message.contains("PermissionDenied") || err.message.contains("hooks.declare"),
            "未授 kernel_grants 时应因权限拒绝而失败: {err}"
        );
        assert!(ek.ext().list_points(Some("dyn.no_grant.")).is_empty());

        // 插件 B：使用 install_dir_with_kernel_grants 授予交集内权限 -> 安装成功并预发布
        let dir_granted = tmp.path().join("plug-granted");
        fs::create_dir_all(&dir_granted).unwrap();
        fs::write(dir_granted.join("index.js"), "export default {}").unwrap();
        fs::write(
            dir_granted.join("zpf.toml"),
            r#"schema = 2
[plugin]
name = "demo.dyn-granted"
version = "1.0.0"
origin = "npm:@demo/granted"

[runtime]
loader = "js"
entry = "index.js"

[runtime.lifecycle]
activation = "lazy"

[permissions]
"hooks.declare" = ["dyn.granted.>"]
"hooks.observe" = ["dyn.granted.>"]

[[hook_points]]
id = "dyn.granted.evt"
mode = "observe"

[[hooks]]
point = "dyn.granted.evt"
handler = "h"
"#,
        )
        .unwrap();
        let grants: toml::Table = toml::from_str(
            r#"
"hooks.declare" = ["dyn.granted.evt"]
"hooks.observe" = ["dyn.granted.evt"]
"#,
        )
        .unwrap();
        let installed = ek
            .install_dir_with_kernel_grants(
                &dir_granted,
                TrustLevel::Community,
                Bytes::new(),
                &grants,
                Bytes::new(),
            )
            .await
            .unwrap();
        assert_eq!(installed, "demo.dyn-granted");
        assert_eq!(ek.ext().list_points(Some("dyn.granted.")).len(), 1);
        assert_eq!(ek.ext().list_subscriptions("dyn.granted.evt").len(), 1);

        // 插件 C：授予权限超出清单声明（清单未声明 demo.dyn-undeclared 的权限） -> 交集为空仍应拒绝
        let dir_undeclared = tmp.path().join("plug-undeclared");
        fs::create_dir_all(&dir_undeclared).unwrap();
        fs::write(dir_undeclared.join("index.js"), "export default {}").unwrap();
        fs::write(
            dir_undeclared.join("zpf.toml"),
            r#"schema = 2
[plugin]
name = "demo.dyn-undeclared"
version = "1.0.0"
origin = "npm:@demo/undeclared"

[runtime]
loader = "js"
entry = "index.js"

[runtime.lifecycle]
activation = "lazy"

[[hook_points]]
id = "dyn.undeclared.evt"
mode = "observe"

[[hooks]]
point = "dyn.undeclared.evt"
handler = "h"
"#,
        )
        .unwrap();
        let broad_grants: toml::Table = toml::from_str(
            r#"
"hooks.declare" = ["*"]
"hooks.observe" = ["*"]
"#,
        )
        .unwrap();
        let err_undecl = ek
            .install_dir_with_kernel_grants(
                &dir_undeclared,
                TrustLevel::Community,
                Bytes::new(),
                &broad_grants,
                Bytes::new(),
            )
            .await
            .unwrap_err();
        assert!(
            err_undecl.message.contains("PermissionDenied")
                || err_undecl.message.contains("hooks.declare"),
            "清单未声明 hooks.declare 时，即使 kernel_grants 给通配也必须被交集拦截: {err_undecl}"
        );

        ek.shutdown().await.unwrap();
    }
}
