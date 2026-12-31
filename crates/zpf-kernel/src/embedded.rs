//! 嵌入式宿主门面 `EmbeddedKernel`（彻底消除假 `zpf.toml` / 假驱动插件 Hack）。

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use zpf_abi::StaticPlugin;

use crate::boot::factory::PluginFactoryBuilder;
use crate::contract::ContractRegistry;
use crate::error::{ErrorCode, Result, ZpfError};
use crate::ext::{ExtRegistry, HookMode};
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
    hook_points: Vec<(String, HookMode)>,
    core_plugins: Vec<&'static StaticPlugin>,
    loader_plugins: Vec<&'static StaticPlugin>,
}

impl EmbeddedKernelBuilder {
    pub fn data_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.data_dir = Some(dir.into());
        self
    }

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

    pub fn declare_extension_point(
        mut self,
        name: impl Into<String>,
        schema: Option<serde_json::Value>,
    ) -> Self {
        self.ext_points.push((name.into(), schema));
        self
    }

    pub fn declare_hook_point(mut self, name: impl Into<String>, mode: HookMode) -> Self {
        self.hook_points.push((name.into(), mode));
        self
    }

    pub fn static_core_plugin(mut self, plugin: &'static StaticPlugin) -> Self {
        self.core_plugins.push(plugin);
        self
    }

    pub fn with_loader_plugin(mut self, plugin: &'static StaticPlugin) -> Self {
        self.loader_plugins.push(plugin);
        self
    }

    pub async fn build(self) -> Result<EmbeddedKernel> {
        let mut kb = Kernel::builder().config(self.kernel_config);
        if let Some(c) = self.contracts {
            kb = kb.contracts(c);
        }
        let mut core_names = BTreeSet::new();
        for sp in self.loader_plugins {
            let spec = PluginSpec::static_native(sp)?;
            kb = kb.plugin(spec);
        }
        for sp in self.core_plugins {
            let spec = PluginSpec::static_native(sp)?;
            core_names.insert(spec.manifest.plugin.name.clone());
            kb = kb.plugin(spec);
        }
        let kernel = kb.build().map_err(|e| {
            ZpfError::new(
                ErrorCode::Internal,
                format!("构建 EmbeddedKernel 失败: {e}"),
            )
        })?;

        for (name, schema) in self.ext_points {
            kernel.ext().declare_extension_point(&name, schema);
        }
        for (name, mode) in self.hook_points {
            kernel.ext().declare_hook_point(&name, mode);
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
        })
    }
}

/// 面向 ZeroFlow 等嵌入式应用的 ZPF v2 高层宿主门面。
pub struct EmbeddedKernel {
    kernel: Kernel,
    data_dir: Option<PathBuf>,
    plugins_dir: Option<PathBuf>,
    policy: SecurityPolicy,
    policy_warnings: Vec<String>,
    manifest_options: ManifestLoadOptions,
    core_names: BTreeSet<String>,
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

    /// 从任意遵循三轨清单规范的本地目录动态安装并启动插件（受 `SecurityPolicy` 硬约束）。
    pub async fn install_dir(
        &self,
        plugin_dir: &Path,
        trust: TrustLevel,
        effective_perms: Bytes,
        config: Bytes,
    ) -> Result<String> {
        let loaded = load_manifest_from_dir(plugin_dir, &self.manifest_options)
            .map_err(|e| ZpfError::new(ErrorCode::InvalidArgument, e.to_string()))?;
        if self.core_names.contains(&loaded.manifest.plugin.name) {
            return Err(ZpfError::new(
                ErrorCode::PermissionDenied,
                format!(
                    "核心必须插件 `{}` 不允许被动态安装覆盖",
                    loaded.manifest.plugin.name
                ),
            ));
        }
        let name = loaded.manifest.plugin.name.clone();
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

    /// 安全卸载非核心插件（核心插件硬性拒绝）。
    pub async fn unload_plugin(&self, name: &str) -> Result<()> {
        if self.core_names.contains(name) {
            return Err(ZpfError::new(
                ErrorCode::PermissionDenied,
                format!("核心必须插件 `{name}` 禁止卸载"),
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
    use crate::ext::HookMode;
    use crate::security::SecurityMode;
    use std::fs;
    use tempfile::tempdir;

    #[tokio::test]
    async fn embedded_kernel_declares_ext_points_and_enforces_strict_policy() {
        let tmp = tempdir().unwrap();
        let ek = EmbeddedKernel::builder()
            .data_dir(tmp.path().join("data"))
            .plugins_dir(tmp.path().join("plugins"))
            .security_policy(SecurityPolicy::strict_default())
            .declare_extension_point("tool", None)
            .declare_hook_point("prompt:transform", HookMode::Waterfall)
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
}
