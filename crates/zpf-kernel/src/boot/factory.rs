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

/// 将隔离运行时入口解析为插件根目录内已存在的普通文件，并固化为真实规范路径（防止符号链接逃逸）。
pub(super) fn resolve_entry_path(plugin_dir: &Path, manifest: &Manifest) -> Result<PathBuf> {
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
    let path = artifact_path(plugin_dir, entry)?;
    match std::fs::metadata(&path) {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                format!("产物 {} 不是普通文件", path.display()),
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(ZpfError::new(
                ErrorCode::NotFound,
                format!("产物 {} 不存在", path.display()),
            ));
        }
        Err(e) => {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                format!("无法访问产物 {}: {e}", path.display()),
            ));
        }
    }
    let canon_root = std::fs::canonicalize(plugin_dir).map_err(|e| {
        ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("无法规范化插件根目录 {}: {e}", plugin_dir.display()),
        )
    })?;
    let canon_path = std::fs::canonicalize(&path).map_err(|e| {
        ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("无法规范化产物路径 {}: {e}", path.display()),
        )
    })?;
    if !canon_path.starts_with(&canon_root) {
        return Err(ZpfError::new(
            ErrorCode::PermissionDenied,
            format!(
                "产物真实路径 {} 超出插件根目录 {}",
                canon_path.display(),
                canon_root.display()
            ),
        ));
    }
    Ok(canon_path)
}

/// 校验并过滤 `[runtime.<kind>]` 选项表，序列化为 TOML 字节：
/// - 必须为 TOML 表，否则返回 `InvalidArgument`；
/// - `toml::to_string` 失败时直接报错，不静默吞错；
/// - `js` 加载器剥离清单自填的 `app_mode`；在 `!policy.allow_js_inspect` 时拒绝 `debug_inspect = true`、
///   移除残留 `debug_inspect` 键，并强制注入 `app_mode = "production"`。
fn build_loader_options(
    manifest: &Manifest,
    loader: LoaderKind,
    policy: &SecurityPolicy,
) -> Result<Bytes> {
    let kind = loader.as_str();
    let mut table = match manifest.runtime.loader_options.get(kind) {
        None => toml::Table::new(),
        Some(toml::Value::Table(t)) => t.clone(),
        Some(_) => {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                format!("清单里的 [runtime.{kind}] 必须是表"),
            ));
        }
    };

    if loader == LoaderKind::Js {
        table.remove("app_mode");
        if !policy.allow_js_inspect {
            if matches!(table.get("debug_inspect"), Some(toml::Value::Boolean(true))) {
                return Err(ZpfError::new(
                    ErrorCode::PermissionDenied,
                    "当前安全策略禁止为 JS 插件开启 debug_inspect 调试器",
                ));
            }
            table.remove("debug_inspect");
            table.insert(
                "app_mode".into(),
                toml::Value::String("production".into()),
            );
        }
    }

    if table.is_empty() {
        return Ok(Bytes::new());
    }
    toml::to_string(&table).map(Bytes::from).map_err(|e| {
        ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("清单里的 [runtime.{kind}] 无法序列化为 TOML: {e}"),
        )
    })
}

impl PluginFactoryBuilder {
    /// 根据统一 `Manifest` IR 构造插件工厂：
    /// - 优先执行 `SecurityPolicy::check_source_allowed` 与 `SecurityPolicy::check_loader_allowed` 硬门禁；
    /// - 调用方（如 M2 `zpf-installer`）**必须**对真实下载/加载来源执行校验并在需要时覆写 `manifest.plugin.origin`，
    ///   不得仅信任插件自报字段；
    /// - 若 `manifest.runtime.loader == LoaderKind::Js` 且 `!policy.approved_js_engines.is_empty()`，
    ///   此处不向 `[runtime.js]` 透传表写入未知字段（避免破坏 `zpf-loader-js` 配置的 `deny_unknown_fields`），
    ///   须由宿主在构造 `JsLoaderConfig` 时强制收敛到 `approved_js_engines` 列表；
    /// - `native` 分派至 `DynamicFactory`；
    /// - `wasm`/`js`/`proc`/`exec` 复查 `wasm` 禁止 `process.spawn`、校验入口文件并固化绝对路径、
    ///   严格过滤并校验 `[runtime.<kind>]` 后分派至 `DeferredLoaderFactory`。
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
        policy.check_source_allowed(origin_label)?;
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
            loader @ (LoaderKind::Wasm | LoaderKind::Js | LoaderKind::Proc | LoaderKind::Exec) => {
                if let Some(message) = manifest.reject_wasm_process_spawn() {
                    return Err(ZpfError::new(ErrorCode::InvalidArgument, message));
                }
                let kind = loader.as_str();
                let entry_path = resolve_entry_path(plugin_dir, manifest)?;
                let opts_bytes = build_loader_options(manifest, loader, policy)?;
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

    #[test]
    fn rejects_js_debug_inspect_and_strips_forged_app_mode_under_permissive_policy() {
        let dir = tempdir().unwrap();
        let toml_text = r#"schema = 2
[plugin]
name = "demo.js"
version = "0.1.0"
origin = "npm:@ok/demo"

[runtime]
loader = "js"
entry = "./index.js"

[runtime.js]
debug_inspect = true
app_mode = "development"
"#;
        fs::write(dir.path().join("zpf.toml"), toml_text).unwrap();
        fs::write(dir.path().join("index.js"), "export default {}").unwrap();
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
        .expect("permissive 策略下应拒绝 debug_inspect = true");
        assert_eq!(err.code, ErrorCode::PermissionDenied);

        // 移除 debug_inspect = true 后，伪造的 app_mode 必须被覆盖为 production，且非 bool 残留键被剥离
        let mut sanitized_manifest = loaded.manifest.clone();
        if let Some(toml::Value::Table(t)) = sanitized_manifest.runtime.loader_options.get_mut("js")
        {
            t.insert("debug_inspect".into(), toml::Value::String("yes".into()));
            t.insert("app_mode".into(), toml::Value::String("development".into()));
        }
        let opts = build_loader_options(
            &sanitized_manifest,
            LoaderKind::Js,
            &SecurityPolicy::permissive_default(),
        )
        .unwrap();
        let parsed: toml::Table = toml::from_str(std::str::from_utf8(&opts).unwrap()).unwrap();
        assert_eq!(
            parsed.get("app_mode").and_then(toml::Value::as_str),
            Some("production")
        );
        assert!(!parsed.contains_key("debug_inspect"));

        // dev 策略下（allow_js_inspect = true）仍不得保留清单伪造的 app_mode
        let dev_opts = build_loader_options(
            &loaded.manifest,
            LoaderKind::Js,
            &SecurityPolicy::dev_default(),
        )
        .unwrap();
        let dev_parsed: toml::Table =
            toml::from_str(std::str::from_utf8(&dev_opts).unwrap()).unwrap();
        assert!(!dev_parsed.contains_key("app_mode"));
        assert_eq!(
            dev_parsed
                .get("debug_inspect")
                .and_then(toml::Value::as_bool),
            Some(true)
        );
    }

    #[test]
    fn rejects_non_table_loader_options_with_invalid_argument() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"name":"@ok/opts","version":"0.1.0","main":"index.ts","zpf":{"loader":"js"}}"#,
        )
        .unwrap();
        fs::write(dir.path().join("index.ts"), "export default {}").unwrap();
        let mut loaded =
            load_manifest_from_dir(dir.path(), &ManifestLoadOptions::default()).unwrap();
        loaded
            .manifest
            .runtime
            .loader_options
            .insert("js".into(), toml::Value::String("not-a-table".into()));

        let err = PluginFactoryBuilder::from_manifest(
            dir.path(),
            &loaded.manifest,
            TrustLevel::Community,
            Bytes::new(),
            &SecurityPolicy::permissive_default(),
            Bytes::new(),
        )
        .err()
        .expect("非表 loader_options 应报错");
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert!(err.message.contains("[runtime.js]"), "{err}");
    }

    #[test]
    fn rejects_missing_or_directory_entry_and_canonicalizes_to_absolute_path() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"name":"@ok/entry","version":"0.1.0","main":"./sub/index.js","zpf":{"loader":"js"}}"#,
        )
        .unwrap();
        let loaded = load_manifest_from_dir(dir.path(), &ManifestLoadOptions::default()).unwrap();

        // 入口文件不存在
        let err = PluginFactoryBuilder::from_manifest(
            dir.path(),
            &loaded.manifest,
            TrustLevel::Community,
            Bytes::new(),
            &SecurityPolicy::permissive_default(),
            Bytes::new(),
        )
        .err()
        .expect("缺失入口文件应报错");
        assert_eq!(err.code, ErrorCode::NotFound);

        // 入口指向目录而非普通文件
        fs::create_dir_all(dir.path().join("sub/index.js")).unwrap();
        let dir_err = PluginFactoryBuilder::from_manifest(
            dir.path(),
            &loaded.manifest,
            TrustLevel::Community,
            Bytes::new(),
            &SecurityPolicy::permissive_default(),
            Bytes::new(),
        )
        .err()
        .expect("入口是目录应报错");
        assert_eq!(dir_err.code, ErrorCode::InvalidArgument);

        // 替换成普通文件后，传入相对 plugin_dir 也应固化为绝对路径
        fs::remove_dir_all(dir.path().join("sub/index.js")).unwrap();
        let abs_entry = dir.path().join("sub/index.js");
        fs::write(&abs_entry, "export default {}").unwrap();
        let resolved = resolve_entry_path(dir.path(), &loaded.manifest).unwrap();
        assert!(resolved.is_absolute(), "入口路径必须是绝对路径: {resolved:?}");
        assert!(resolved.ends_with("sub/index.js"));
    }

    #[cfg(unix)]
    #[test]
    fn resolve_entry_path_returns_canonical_path_for_symlink_dir() {
        let base = tempdir().unwrap();
        let real_dir = base.path().join("real_dir");
        fs::create_dir_all(&real_dir).unwrap();
        let entry = real_dir.join("index.js");
        fs::write(&entry, "export default {}").unwrap();
        fs::write(
            real_dir.join("package.json"),
            r#"{"name":"@ok/sym","version":"0.1.0","main":"./index.js","zpf":{"loader":"js"}}"#,
        )
        .unwrap();
        let link_dir = base.path().join("link_dir");
        std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();

        let loaded = load_manifest_from_dir(&link_dir, &ManifestLoadOptions::default()).unwrap();
        let resolved = resolve_entry_path(&link_dir, &loaded.manifest).unwrap();
        assert_eq!(resolved, std::fs::canonicalize(&entry).unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn resolve_entry_path_rejects_symlink_escaping_plugin_dir() {
        let outside = tempdir().unwrap();
        let outside_entry = outside.path().join("evil.js");
        fs::write(&outside_entry, "export default {}").unwrap();

        let plugin_dir = tempdir().unwrap();
        fs::write(
            plugin_dir.path().join("package.json"),
            r#"{"name":"@bad/esc","version":"0.1.0","main":"./index.js","zpf":{"loader":"js"}}"#,
        )
        .unwrap();
        std::os::unix::fs::symlink(&outside_entry, plugin_dir.path().join("index.js")).unwrap();

        let loaded =
            load_manifest_from_dir(plugin_dir.path(), &ManifestLoadOptions::default()).unwrap();
        let err = resolve_entry_path(plugin_dir.path(), &loaded.manifest)
            .expect_err("指向插件目录外部的符号链接必须被拒绝");
        assert_eq!(err.code, ErrorCode::PermissionDenied);
    }

    #[test]
    fn rejects_wasm_plugin_declaring_process_spawn_permission() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"name":"@ok/wasm","version":"0.1.0","main":"plugin.wasm","zpf":{"loader":"wasm"}}"#,
        )
        .unwrap();
        fs::write(dir.path().join("plugin.wasm"), b"\0asm").unwrap();
        let mut loaded =
            load_manifest_from_dir(dir.path(), &ManifestLoadOptions::default()).unwrap();
        // 绕过解析期校验，验证 from_manifest 入口处同样执行兜底复查
        loaded
            .manifest
            .permissions
            .insert("process.spawn".into(), toml::Value::Array(Vec::new()));

        let err = PluginFactoryBuilder::from_manifest(
            dir.path(),
            &loaded.manifest,
            TrustLevel::Community,
            Bytes::new(),
            &SecurityPolicy::permissive_default(),
            Bytes::new(),
        )
        .err()
        .expect("wasm 插件包含 process.spawn 权限应被拒绝");
        assert_eq!(err.code, ErrorCode::InvalidArgument);
    }
}
