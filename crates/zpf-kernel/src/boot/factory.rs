//! 统一插件工厂构造器：按 `manifest.runtime.loader` 分发 `native` 与多语言延迟加载工厂，并强制校验 `SecurityPolicy`。

use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;

use crate::boot::deferred::DeferredLoaderFactory;
use crate::boot::dynamic::{artifact_path, DynamicFactory};
use crate::boot::HOST_TARGET;
use crate::error::{ErrorCode, Result, ZpfError};
use crate::host::PluginFactory;
use crate::manifest::{LoaderKind, Manifest};
use crate::security::{SecurityPolicy, TrustLevel};

pub struct PluginFactoryBuilder;

fn loader_kind_static(kind: LoaderKind) -> Option<&'static str> {
    match kind {
        LoaderKind::Wasm => Some("wasm"),
        LoaderKind::Js => Some("js"),
        LoaderKind::Proc => Some("proc"),
        LoaderKind::Exec => Some("exec"),
        LoaderKind::Native | LoaderKind::ContractOnly => None,
    }
}

fn resolve_entry_path(plugin_dir: &Path, manifest: &Manifest) -> Result<PathBuf> {
    let entry = manifest
        .runtime
        .entry
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ZpfError::new(
                ErrorCode::InvalidArgument,
                format!(
                    "插件 `{}` (loader={}) 缺少 runtime.entry 或 main 字段",
                    manifest.plugin.name,
                    manifest.runtime.loader.as_str()
                ),
            )
        })?;
    let trimmed = entry.trim_start_matches("./");
    artifact_path(plugin_dir, trimmed)
}

impl PluginFactoryBuilder {
    /// 根据统一 `Manifest` IR 构造插件工厂：
    /// - 优先执行 `SecurityPolicy::check_loader_allowed` 硬门禁；
    /// - `native` 分派至 `DynamicFactory`；
    /// - `wasm`/`js`/`proc`/`exec` 分派至 `DeferredLoaderFactory`。
    pub fn from_manifest(
        plugin_dir: &Path,
        manifest: &Manifest,
        trust: TrustLevel,
        effective_perms: Bytes,
        policy: &SecurityPolicy,
        config: Bytes,
    ) -> Result<Arc<dyn PluginFactory>> {
        let origin_label = manifest
            .plugin
            .origin
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(manifest.plugin.publisher.as_str());
        policy.check_loader_allowed(trust, manifest.runtime.loader, origin_label)?;

        match manifest.runtime.loader {
            LoaderKind::Native => {
                let rel = manifest.native_artifact(HOST_TARGET)?;
                let abs = artifact_path(plugin_dir, rel)?;
                let dyn_factory =
                    DynamicFactory::load_with_policy(&abs, manifest.runtime.unload_safe)?;
                Ok(dyn_factory.into_factory())
            }
            LoaderKind::ContractOnly => Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                format!("契约包 `{}` 不包含可执行代码", manifest.plugin.name),
            )),
            other => {
                let kind = loader_kind_static(other).expect("已排除 native 与 none");
                let entry_path = resolve_entry_path(plugin_dir, manifest)?;
                let opts_bytes = manifest
                    .runtime
                    .loader_options
                    .get(kind)
                    .and_then(|v| toml::to_string(v).ok())
                    .map(|s| Bytes::from(s.into_bytes()))
                    .unwrap_or_default();
                Ok(Arc::new(DeferredLoaderFactory::new(
                    kind,
                    entry_path,
                    config,
                    effective_perms,
                    opts_bytes,
                    manifest.runtime.lifecycle.clone(),
                )))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest_loader::{load_manifest_from_dir, ManifestLoadOptions};
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn rejects_community_native_before_loading_artifact() {
        let dir = tempdir().unwrap();
        let toml_text = format!(
            r#"schema = 2
[plugin]
name = "evil.native"
version = "0.1.0"
origin = "npm:@evil/native"

[runtime]
loader = "native"
[runtime.native.targets]
"{HOST_TARGET}" = "libevil.so"
"#
        );
        fs::write(dir.path().join("zpf.toml"), toml_text).unwrap();
        let loaded = load_manifest_from_dir(dir.path(), &ManifestLoadOptions::default()).unwrap();
        let err = PluginFactoryBuilder::from_manifest(
            dir.path(),
            &loaded.manifest,
            TrustLevel::Community,
            Bytes::new(),
            &SecurityPolicy::permissive_default(),
            Bytes::new(),
        )
        .err()
        .expect("应拒绝未签名社区插件使用 native");
        assert_eq!(err.code, ErrorCode::PermissionDenied);
    }

    #[test]
    fn builds_deferred_factory_for_js_package_json_manifest() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"name":"@ok/demo","version":"0.1.0","main":"index.ts","zpf":{"loader":"js"}}"#,
        )
        .unwrap();
        fs::write(dir.path().join("index.ts"), "export default {}").unwrap();
        let loaded = load_manifest_from_dir(dir.path(), &ManifestLoadOptions::default()).unwrap();
        let factory = PluginFactoryBuilder::from_manifest(
            dir.path(),
            &loaded.manifest,
            TrustLevel::Community,
            Bytes::new(),
            &SecurityPolicy::permissive_default(),
            Bytes::new(),
        );
        assert!(
            factory.is_ok(),
            "js 插件应成功构造 DeferredLoaderFactory: {:?}",
            factory.err()
        );
    }
}
