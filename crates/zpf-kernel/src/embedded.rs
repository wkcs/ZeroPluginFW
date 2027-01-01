//! 嵌入式宿主门面 `EmbeddedKernel`（彻底消除假 `zpf.toml` / 假驱动插件 Hack）。

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use zpf_abi::StaticPlugin;

use crate::boot::factory::PluginFactoryBuilder;
use crate::contract::ContractRegistry;
use crate::error::{ErrorCode, Result, ZpfError};
use crate::ext::{ExtRegistry, HookPointSpec};
use crate::grants::KernelPermissions;
use crate::kernel::{Kernel, KernelConfig, PluginSpec, UnloadPolicy};
use crate::manifest_loader::{load_manifest_from_dir, ManifestLoadOptions};
use crate::security::{SecurityPolicy, TrustLevel};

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
    core_plugins: Vec<&'static StaticPlugin>,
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

    pub fn static_core_plugin(mut self, plugin: &'static StaticPlugin) -> Self {
        self.core_plugins.push(plugin);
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
        let mut kb = Kernel::builder().config(self.kernel_config);
        if let Some(c) = self.contracts {
            kb = kb.contracts(c);
        }
        let mut core_names = BTreeSet::new();
        let mut protected_names = BTreeSet::new();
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
        for sp in self.core_plugins {
            let spec = PluginSpec::static_native(sp)?;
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
        kernel.start().await?;

        let policy = self
            .policy
            .unwrap_or_else(SecurityPolicy::permissive_default);

        Ok(EmbeddedKernel {
            kernel,
            data_dir: self.data_dir,
            plugins_dir: self.plugins_dir,
            policy,
            policy_warnings: self.policy_warnings,
            manifest_options: self.manifest_options,
            core_names,
            protected_names,
        })
    }
}

/// 面向 ZeroFlow 等嵌入式应用的 ZPF v2 高层宿主门面。
///
/// 注意：
/// - `data_dir` 与 `plugins_dir` 仅作为宿主元信息保存，本门面不会自动创建或扫描对应目录；
/// - 静态注册的核心插件（`static_core_plugin`）与加载器插件（`with_loader_plugin`）均受保护，
///   禁止被 [`Self::install_dir`] 覆盖或被 [`Self::unload_plugin`] 卸载。
pub struct EmbeddedKernel {
    kernel: Kernel,
    data_dir: Option<PathBuf>,
    plugins_dir: Option<PathBuf>,
    policy: SecurityPolicy,
    policy_warnings: Vec<String>,
    manifest_options: ManifestLoadOptions,
    core_names: BTreeSet<String>,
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
        let loaded = load_manifest_from_dir(plugin_dir, &self.manifest_options)
            .map_err(|e| ZpfError::new(ErrorCode::InvalidArgument, e.to_string()))?;
        let name = loaded.manifest.plugin.name.clone();
        if self.protected_names.contains(&name) {
            let role = if self.core_names.contains(&name) {
                "核心必须插件"
            } else {
                "静态加载器插件"
            };
            return Err(ZpfError::new(
                ErrorCode::PermissionDenied,
                format!("{role} `{name}` 不允许被动态安装覆盖"),
            ));
        }
        let factory = PluginFactoryBuilder::from_manifest(
            plugin_dir,
            &loaded.manifest,
            trust,
            effective_perms,
            &self.policy,
            config.clone(),
        )?;
        let spec = PluginSpec::new(loaded.manifest, factory).with_config(config);
        self.kernel.install_spec(spec).await?;
        Ok(name)
    }

    /// 安全卸载非受保护插件（静态核心插件与静态加载器插件均硬性拒绝）。
    pub async fn unload_plugin(&self, name: &str) -> Result<()> {
        if self.protected_names.contains(name) {
            let role = if self.core_names.contains(name) {
                "核心必须插件"
            } else {
                "静态加载器插件"
            };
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
}
