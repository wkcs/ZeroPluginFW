//! 三轨清单平权加载器：按 `zpf.toml` -> `package.json` -> `Cargo.toml` 顺序发现并归一化为统一 `Manifest` IR。

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use semver::Version;
use serde::Deserialize;

use crate::error::ConfigError;
use crate::ids::slugify_plugin_name;
use crate::manifest::{
    ActivationMode, BundlePluginRef, BundleSection, LifecycleOptions, LoaderKind, Manifest,
    NativeRuntime, PluginSection, Provide, Require, RuntimeSection, SUPPORTED_SCHEMA_V2,
};

/// 三轨清单加载选项（允许宿主注册产品别名键，如 ZeroFlow 注册 `"zeroflow"`）。
#[derive(Debug, Clone)]
pub struct ManifestLoadOptions {
    pub package_json_aliases: Vec<String>,
}

impl Default for ManifestLoadOptions {
    fn default() -> Self {
        Self {
            package_json_aliases: vec!["zpf".into(), "zeroflow".into()],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestFormat {
    ZpfToml,
    PackageJson,
    CargoToml,
}

#[derive(Debug, Clone)]
pub struct LoadedManifest {
    pub format: ManifestFormat,
    pub source_file: PathBuf,
    pub manifest: Manifest,
    pub prebuilt_url: Option<String>,
}

fn json_to_toml_value(val: &serde_json::Value) -> Option<toml::Value> {
    match val {
        serde_json::Value::Null => None,
        serde_json::Value::Bool(b) => Some(toml::Value::Boolean(*b)),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Some(toml::Value::Integer(i))
            } else {
                n.as_f64().map(toml::Value::Float)
            }
        }
        serde_json::Value::String(s) => Some(toml::Value::String(s.clone())),
        serde_json::Value::Array(arr) => Some(toml::Value::Array(
            arr.iter().filter_map(json_to_toml_value).collect(),
        )),
        serde_json::Value::Object(map) => {
            let mut tbl = toml::map::Map::new();
            for (k, v) in map {
                if let Some(tv) = json_to_toml_value(v) {
                    tbl.insert(k.clone(), tv);
                }
            }
            Some(toml::Value::Table(tbl))
        }
    }
}

fn parse_loader_kind(raw: &str, file: &str) -> Result<LoaderKind, ConfigError> {
    match raw {
        "native" => Ok(LoaderKind::Native),
        "wasm" => Ok(LoaderKind::Wasm),
        "js" => Ok(LoaderKind::Js),
        "proc" => Ok(LoaderKind::Proc),
        "exec" => Ok(LoaderKind::Exec),
        "none" => Ok(LoaderKind::ContractOnly),
        other => Err(ConfigError::new(
            file,
            "runtime.loader",
            format!("未知的加载器类型 `{other}`"),
        )),
    }
}

fn parse_activation(raw: Option<&str>) -> ActivationMode {
    match raw {
        Some("lazy") => ActivationMode::Lazy,
        _ => ActivationMode::Eager,
    }
}

fn parse_provides_json(val: Option<&serde_json::Value>) -> Vec<Provide> {
    let Some(arr) = val.and_then(serde_json::Value::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|item| {
            if let Some(s) = item.as_str() {
                Some(Provide {
                    interface: s.to_string(),
                    attributes: BTreeMap::new(),
                })
            } else {
                let iface = item.get("interface")?.as_str()?.to_string();
                let mut attrs = BTreeMap::new();
                if let Some(obj) = item.get("attributes").and_then(serde_json::Value::as_object) {
                    for (k, v) in obj {
                        if let Some(vs) = v.as_str() {
                            attrs.insert(k.clone(), vs.to_string());
                        }
                    }
                }
                Some(Provide {
                    interface: iface,
                    attributes: attrs,
                })
            }
        })
        .collect()
}

fn parse_requires_json(val: Option<&serde_json::Value>) -> Vec<Require> {
    let Some(arr) = val.and_then(serde_json::Value::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|item| {
            item.as_str().map(|s| Require {
                interface: s.to_string(),
                cardinality: Default::default(),
                min: None,
                when: Default::default(),
                selector: None,
                optional: false,
            })
        })
        .collect()
}

fn parse_package_json_manifest(
    path: &Path,
    opts: &ManifestLoadOptions,
) -> Result<LoadedManifest, ConfigError> {
    let file = path.display().to_string();
    let raw = fs::read_to_string(path)
        .map_err(|e| ConfigError::new(&file, "", format!("读取 package.json 失败: {e}")))?;
    let root: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| ConfigError::new(&file, "", format!("解析 package.json 失败: {e}")))?;
    let meta = opts
        .package_json_aliases
        .iter()
        .find_map(|alias| root.get(alias))
        .ok_or_else(|| {
            ConfigError::new(
                &file,
                "",
                format!(
                    "package.json 缺少插件元数据字段（期望之一：{}）",
                    opts.package_json_aliases.join(", ")
                ),
            )
        })?;

    let name = root
        .get("name")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| ConfigError::new(&file, "name", "缺少包名"))?
        .to_string();
    let ver_str = root
        .get("version")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| ConfigError::new(&file, "version", "缺少版本号"))?;
    let version = Version::parse(ver_str)
        .map_err(|e| ConfigError::new(&file, "version", format!("无效 semver `{ver_str}`: {e}")))?;

    let origin = meta
        .get("origin")
        .and_then(serde_json::Value::as_str)
        .map(String::from)
        .unwrap_or_else(|| format!("npm:{name}"));
    let publisher = meta
        .get("publisher")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_string();

    let bundle = meta.get("bundle").map(|b| {
        let plugins = b
            .get("plugins")
            .and_then(serde_json::Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|p| {
                        let source = p.get("source")?.as_str()?.to_string();
                        let enabled = p
                            .get("enabled")
                            .and_then(serde_json::Value::as_bool)
                            .unwrap_or(true);
                        Some(BundlePluginRef { source, enabled })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let assets = b
            .get("assets")
            .and_then(serde_json::Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(serde_json::Value::as_str)
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();
        BundleSection {
            display_name: b
                .get("displayName")
                .or_else(|| b.get("display_name"))
                .and_then(serde_json::Value::as_str)
                .map(String::from),
            plugins,
            assets,
        }
    });

    let loader_str = meta
        .get("loader")
        .and_then(serde_json::Value::as_str)
        .unwrap_or(if bundle.is_some() { "none" } else { "js" });
    let loader = parse_loader_kind(loader_str, &file)?;

    let entry = meta
        .get("entry")
        .or_else(|| root.get("main"))
        .and_then(serde_json::Value::as_str)
        .map(String::from);

    let permissions = meta
        .get("permissions")
        .and_then(json_to_toml_value)
        .and_then(|v| match v {
            toml::Value::Table(t) => Some(t),
            _ => None,
        })
        .unwrap_or_default();

    let contributes = meta.get("contributes").and_then(json_to_toml_value);
    let prebuilt_url = meta
        .get("prebuiltUrl")
        .or_else(|| meta.get("prebuilt_url"))
        .and_then(serde_json::Value::as_str)
        .map(String::from);

    let manifest = Manifest {
        schema: SUPPORTED_SCHEMA_V2,
        plugin: PluginSection {
            name: name.clone(),
            version,
            publisher,
            origin: Some(origin),
            display_name: meta
                .get("displayName")
                .or_else(|| meta.get("display_name"))
                .and_then(serde_json::Value::as_str)
                .map(String::from),
            description: root
                .get("description")
                .and_then(serde_json::Value::as_str)
                .map(String::from),
            license: root
                .get("license")
                .and_then(serde_json::Value::as_str)
                .map(String::from),
            authors: Vec::new(),
            homepage: root
                .get("homepage")
                .and_then(serde_json::Value::as_str)
                .map(String::from),
            keywords: root
                .get("keywords")
                .and_then(serde_json::Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(serde_json::Value::as_str)
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default(),
        },
        publishers: BTreeMap::new(),
        runtime: RuntimeSection {
            loader,
            entry,
            unload_safe: true,
            native: NativeRuntime::default(),
            lifecycle: LifecycleOptions {
                activation: parse_activation(
                    meta.get("activation").and_then(serde_json::Value::as_str),
                ),
                ..Default::default()
            },
            loader_options: BTreeMap::new(),
        },
        contract: None,
        contracts: BTreeMap::new(),
        dependencies: BTreeMap::new(),
        provides: parse_provides_json(meta.get("provides")),
        requires: parse_requires_json(meta.get("requires")),
        permissions,
        config: None,
        contributes,
        bundle,
    };
    manifest.validate(&file)?;
    let _ = slugify_plugin_name(&name);
    Ok(LoadedManifest {
        format: ManifestFormat::PackageJson,
        source_file: path.to_path_buf(),
        manifest,
        prebuilt_url,
    })
}

#[derive(Debug, Deserialize)]
struct CargoMetaZpf {
    display_name: Option<String>,
    loader: Option<String>,
    entry: Option<String>,
    activation: Option<String>,
    origin: Option<String>,
    publisher: Option<String>,
    prebuilt_url: Option<String>,
    #[serde(default)]
    provides: Vec<String>,
    #[serde(default)]
    requires: Vec<String>,
    #[serde(default)]
    attributes: BTreeMap<String, String>,
    #[serde(default)]
    permissions: toml::Table,
    contributes: Option<toml::Value>,
}

fn parse_cargo_toml_manifest(path: &Path) -> Result<LoadedManifest, ConfigError> {
    let file = path.display().to_string();
    let raw = fs::read_to_string(path)
        .map_err(|e| ConfigError::new(&file, "", format!("读取 Cargo.toml 失败: {e}")))?;
    let root: toml::Value = toml::from_str(&raw)
        .map_err(|e| ConfigError::new(&file, "", format!("解析 Cargo.toml 失败: {e}")))?;
    let pkg = root
        .get("package")
        .and_then(toml::Value::as_table)
        .ok_or_else(|| ConfigError::new(&file, "package", "缺少 [package] 段"))?;
    let meta_val = pkg
        .get("metadata")
        .and_then(toml::Value::as_table)
        .and_then(|m| m.get("zpf"))
        .ok_or_else(|| {
            ConfigError::new(
                &file,
                "package.metadata.zpf",
                "Cargo.toml 缺少 [package.metadata.zpf] 段",
            )
        })?;
    let meta: CargoMetaZpf = meta_val
        .clone()
        .try_into()
        .map_err(|e| ConfigError::new(&file, "package.metadata.zpf", format!("解析失败: {e}")))?;

    let name = pkg
        .get("name")
        .and_then(toml::Value::as_str)
        .ok_or_else(|| ConfigError::new(&file, "package.name", "缺少包名"))?
        .to_string();
    let ver_str = pkg
        .get("version")
        .and_then(toml::Value::as_str)
        .ok_or_else(|| ConfigError::new(&file, "package.version", "缺少版本号"))?;
    let version = Version::parse(ver_str).map_err(|e| {
        ConfigError::new(
            &file,
            "package.version",
            format!("无效 semver `{ver_str}`: {e}"),
        )
    })?;
    let loader = parse_loader_kind(meta.loader.as_deref().unwrap_or("wasm"), &file)?;
    let provides = meta
        .provides
        .into_iter()
        .map(|interface| Provide {
            interface,
            attributes: meta.attributes.clone(),
        })
        .collect();
    let requires = meta
        .requires
        .into_iter()
        .map(|interface| Require {
            interface,
            cardinality: Default::default(),
            min: None,
            when: Default::default(),
            selector: None,
            optional: false,
        })
        .collect();

    let manifest = Manifest {
        schema: SUPPORTED_SCHEMA_V2,
        plugin: PluginSection {
            name: name.clone(),
            version,
            publisher: meta.publisher.unwrap_or_default(),
            origin: Some(meta.origin.unwrap_or_else(|| format!("cargo:{name}"))),
            display_name: meta.display_name,
            description: pkg
                .get("description")
                .and_then(toml::Value::as_str)
                .map(String::from),
            license: pkg
                .get("license")
                .and_then(toml::Value::as_str)
                .map(String::from),
            authors: Vec::new(),
            homepage: pkg
                .get("homepage")
                .and_then(toml::Value::as_str)
                .map(String::from),
            keywords: Vec::new(),
        },
        publishers: BTreeMap::new(),
        runtime: RuntimeSection {
            loader,
            entry: meta.entry,
            unload_safe: false,
            native: NativeRuntime::default(),
            lifecycle: LifecycleOptions {
                activation: parse_activation(meta.activation.as_deref()),
                ..Default::default()
            },
            loader_options: BTreeMap::new(),
        },
        contract: None,
        contracts: BTreeMap::new(),
        dependencies: BTreeMap::new(),
        provides,
        requires,
        permissions: meta.permissions,
        config: None,
        contributes: meta.contributes,
        bundle: None,
    };
    manifest.validate(&file)?;
    Ok(LoadedManifest {
        format: ManifestFormat::CargoToml,
        source_file: path.to_path_buf(),
        manifest,
        prebuilt_url: meta.prebuilt_url,
    })
}

/// 按 `zpf.toml` -> `package.json` -> `Cargo.toml` 优先级从插件目录加载并归一化清单。
pub fn load_manifest_from_dir(
    dir: &Path,
    opts: &ManifestLoadOptions,
) -> Result<LoadedManifest, ConfigError> {
    let zpf_path = dir.join("zpf.toml");
    if zpf_path.is_file() {
        let raw = fs::read_to_string(&zpf_path).map_err(|e| {
            ConfigError::new(
                zpf_path.display().to_string(),
                "",
                format!("读取 zpf.toml 失败: {e}"),
            )
        })?;
        let manifest = Manifest::parse(&raw, &zpf_path.display().to_string())?;
        return Ok(LoadedManifest {
            format: ManifestFormat::ZpfToml,
            source_file: zpf_path,
            manifest,
            prebuilt_url: None,
        });
    }
    let pkg_path = dir.join("package.json");
    if pkg_path.is_file() {
        return parse_package_json_manifest(&pkg_path, opts);
    }
    let cargo_path = dir.join("Cargo.toml");
    if cargo_path.is_file() {
        return parse_cargo_toml_manifest(&cargo_path);
    }
    Err(ConfigError::new(
        dir.display().to_string(),
        "",
        "目录中未找到 zpf.toml、package.json 或 Cargo.toml",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    use crate::manifest::{ActivationMode, LoaderKind, SUPPORTED_SCHEMA_V2};

    #[test]
    fn loads_package_json_with_zpf_or_host_alias_field() {
        let dir = tempdir().unwrap();
        let pkg = r#"{
  "name": "@community/zf-jira",
  "version": "1.2.0",
  "description": "Jira 助手",
  "main": "./src/index.ts",
  "zeroflow": {
    "displayName": "Jira 工作流助手",
    "loader": "js",
    "activation": "lazy",
    "provides": ["zeroflow.extension/extension@1.0.0"],
    "permissions": {
      "net": ["https://*.atlassian.net"],
      "secrets": ["jira_api_token"]
    }
  }
}"#;
        fs::write(dir.path().join("package.json"), pkg).unwrap();

        let loaded = load_manifest_from_dir(dir.path(), &ManifestLoadOptions::default()).unwrap();
        assert_eq!(loaded.format, ManifestFormat::PackageJson);
        assert_eq!(loaded.manifest.schema, SUPPORTED_SCHEMA_V2);
        assert_eq!(loaded.manifest.plugin.name, "@community/zf-jira");
        assert_eq!(
            loaded.manifest.plugin.origin.as_deref(),
            Some("npm:@community/zf-jira")
        );
        assert_eq!(loaded.manifest.runtime.loader, LoaderKind::Js);
        assert_eq!(
            loaded.manifest.runtime.entry.as_deref(),
            Some("./src/index.ts")
        );
        assert_eq!(
            loaded.manifest.runtime.lifecycle.activation,
            ActivationMode::Lazy
        );
        assert!(loaded.manifest.permissions.contains_key("net"));
    }

    #[test]
    fn loads_cargo_toml_with_metadata_zpf_and_prebuilt_url() {
        let dir = tempdir().unwrap();
        let cargo = r#"[package]
name = "zf-plugin-feishu"
version = "0.3.0"
description = "飞书全双工通道"

[lib]
crate-type = ["cdylib"]

[package.metadata.zpf]
display_name = "飞书通道"
loader = "wasm"
provides = ["zeroflow.channel/adapter@1.0.0"]
prebuilt_url = "https://github.com/org/zf-plugin-feishu/releases/download/v{version}/{name}-{target}.zpk"

[package.metadata.zpf.attributes]
channel = "feishu"

[package.metadata.zpf.permissions]
net = ["https://open.feishu.cn"]
"#;
        fs::write(dir.path().join("Cargo.toml"), cargo).unwrap();

        let loaded = load_manifest_from_dir(dir.path(), &ManifestLoadOptions::default()).unwrap();
        assert_eq!(loaded.format, ManifestFormat::CargoToml);
        assert_eq!(loaded.manifest.plugin.name, "zf-plugin-feishu");
        assert_eq!(
            loaded.manifest.plugin.origin.as_deref(),
            Some("cargo:zf-plugin-feishu")
        );
        assert_eq!(loaded.manifest.runtime.loader, LoaderKind::Wasm);
        assert_eq!(
            loaded.prebuilt_url.as_deref(),
            Some("https://github.com/org/zf-plugin-feishu/releases/download/v{version}/{name}-{target}.zpk")
        );
        assert_eq!(loaded.manifest.provides.len(), 1);
        assert_eq!(
            loaded.manifest.provides[0]
                .attributes
                .get("channel")
                .map(String::as_str),
            Some("feishu")
        );
    }

    #[test]
    fn prefers_zpf_toml_over_package_json() {
        let dir = tempdir().unwrap();
        let zpf = r#"schema = 2
[plugin]
name = "demo.priority"
version = "1.0.0"
origin = "local:demo-priority"

[runtime]
loader = "js"
entry = "index.ts"
"#;
        fs::write(dir.path().join("zpf.toml"), zpf).unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"name":"other","version":"2.0.0","zpf":{"loader":"js"}}"#,
        )
        .unwrap();

        let loaded = load_manifest_from_dir(dir.path(), &ManifestLoadOptions::default()).unwrap();
        assert_eq!(loaded.format, ManifestFormat::ZpfToml);
        assert_eq!(loaded.manifest.plugin.name, "demo.priority");
    }

    #[test]
    fn loads_package_json_bundle_manifest() {
        let dir = tempdir().unwrap();
        let pkg = r#"{
  "name": "@team/zf-bundle-fe",
  "version": "1.0.0",
  "zpf": {
    "bundle": {
      "displayName": "前端套件",
      "plugins": [
        { "source": "npm:@community/zf-jira@^1.0", "enabled": true }
      ],
      "assets": ["./workflows/"]
    }
  }
}"#;
        fs::write(dir.path().join("package.json"), pkg).unwrap();
        let loaded = load_manifest_from_dir(dir.path(), &ManifestLoadOptions::default()).unwrap();
        let bundle = loaded.manifest.bundle.expect("应解析出 bundle 段");
        assert_eq!(bundle.display_name.as_deref(), Some("前端套件"));
        assert_eq!(bundle.plugins.len(), 1);
        assert_eq!(bundle.assets, vec!["./workflows/"]);
    }

    #[test]
    fn rejects_invalid_normalized_manifests() {
        let dir_bad_name = tempdir().unwrap();
        fs::write(
            dir_bad_name.path().join("package.json"),
            r#"{"name":"../escape","version":"1.0.0","zpf":{"loader":"js"}}"#,
        )
        .unwrap();
        let err =
            load_manifest_from_dir(dir_bad_name.path(), &ManifestLoadOptions::default()).unwrap_err();
        assert_eq!(err.field, "plugin.name");

        let dir_wasm_spawn = tempdir().unwrap();
        fs::write(
            dir_wasm_spawn.path().join("Cargo.toml"),
            r#"[package]
name = "zf-bad-wasm"
version = "0.1.0"

[package.metadata.zpf]
loader = "wasm"

[package.metadata.zpf.permissions]
"process.spawn" = []
"#,
        )
        .unwrap();
        let err =
            load_manifest_from_dir(dir_wasm_spawn.path(), &ManifestLoadOptions::default()).unwrap_err();
        assert_eq!(err.field, "permissions");

        let dir_bad_origin = tempdir().unwrap();
        fs::write(
            dir_bad_origin.path().join("zpf.toml"),
            r#"schema = 2
[plugin]
name = "demo.bad"
version = "1.0.0"

[runtime]
loader = "js"
"#,
        )
        .unwrap();
        let err =
            load_manifest_from_dir(dir_bad_origin.path(), &ManifestLoadOptions::default()).unwrap_err();
        assert_eq!(err.field, "plugin.origin");
    }
}
