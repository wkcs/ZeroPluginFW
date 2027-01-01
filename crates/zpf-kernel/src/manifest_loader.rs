//! 三轨清单平权加载器：按 `zpf.toml` -> `package.json` -> `Cargo.toml` 顺序发现并归一化为统一 `Manifest` IR。

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use semver::Version;
use serde::Deserialize;

use crate::error::ConfigError;
use crate::manifest::{
    deserialize_contributes, ActivationMode, BundlePluginRef, BundleSection, ContributeDecl,
    ExtensionPointDecl, HookPointDecl, HookSubDecl, LifecycleOptions, LoaderKind, Manifest,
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

/// 按加载器类型推导默认的 `unload_safe`：原生动态库与纯契约包默认不热卸载，其余隔离运行时默认为安全可卸载。
fn default_unload_safe(loader: LoaderKind) -> bool {
    !matches!(loader, LoaderKind::Native | LoaderKind::ContractOnly)
}

/// 将 JSON 值转换为 TOML 值。
///
/// TOML 不支持 `null`：对象字段值为 `null` 时按可选缺省字段跳过；
/// 数组元素遇到 `null` 则直接报错，避免静默删除元素导致索引偏移。
fn json_to_toml_value(
    val: &serde_json::Value,
    file: &str,
    field: &str,
) -> Result<Option<toml::Value>, ConfigError> {
    match val {
        serde_json::Value::Null => Ok(None),
        serde_json::Value::Bool(b) => Ok(Some(toml::Value::Boolean(*b))),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(Some(toml::Value::Integer(i)))
            } else if let Some(f) = n.as_f64() {
                Ok(Some(toml::Value::Float(f)))
            } else {
                Err(ConfigError::new(
                    file,
                    field,
                    format!("数值 `{n}` 无法转换为 TOML 数值"),
                ))
            }
        }
        serde_json::Value::String(s) => Ok(Some(toml::Value::String(s.clone()))),
        serde_json::Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for (i, item) in arr.iter().enumerate() {
                let item_field = format!("{field}[{i}]");
                let converted = json_to_toml_value(item, file, &item_field)?;
                let Some(tv) = converted else {
                    return Err(ConfigError::new(
                        file,
                        item_field,
                        "数组中不允许出现 null 元素",
                    ));
                };
                out.push(tv);
            }
            Ok(Some(toml::Value::Array(out)))
        }
        serde_json::Value::Object(map) => {
            let mut tbl = toml::map::Map::new();
            for (k, v) in map {
                let child_field = if field.is_empty() {
                    k.clone()
                } else {
                    format!("{field}.{k}")
                };
                if let Some(tv) = json_to_toml_value(v, file, &child_field)? {
                    tbl.insert(k.clone(), tv);
                }
            }
            Ok(Some(toml::Value::Table(tbl)))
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

fn parse_activation_str(raw: &str, file: &str) -> Result<ActivationMode, ConfigError> {
    match raw {
        "eager" => Ok(ActivationMode::Eager),
        "lazy" => Ok(ActivationMode::Lazy),
        other => Err(ConfigError::new(
            file,
            "runtime.lifecycle.activation",
            format!("未知的激活模式 `{other}`（仅支持 eager / lazy）"),
        )),
    }
}

fn parse_activation_json(
    val: Option<&serde_json::Value>,
    file: &str,
) -> Result<ActivationMode, ConfigError> {
    match val {
        None | Some(serde_json::Value::Null) => Ok(ActivationMode::Eager),
        Some(serde_json::Value::String(s)) => parse_activation_str(s, file),
        Some(_) => Err(ConfigError::new(
            file,
            "runtime.lifecycle.activation",
            "activation 字段必须是字符串（eager / lazy）",
        )),
    }
}

fn parse_provides_json(
    val: Option<&serde_json::Value>,
    file: &str,
) -> Result<Vec<Provide>, ConfigError> {
    let arr = match val {
        None | Some(serde_json::Value::Null) => return Ok(Vec::new()),
        Some(serde_json::Value::Array(a)) => a,
        Some(_) => {
            return Err(ConfigError::new(
                file,
                "provides",
                "provides 字段必须是数组",
            ));
        }
    };
    let mut out = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let field = format!("provides[{i}]");
        if let Some(s) = item.as_str() {
            out.push(Provide {
                interface: s.to_string(),
                attributes: BTreeMap::new(),
            });
            continue;
        }
        let Some(obj) = item.as_object() else {
            return Err(ConfigError::new(
                file,
                field,
                "provides 条目必须是接口字符串或对象",
            ));
        };
        let iface = obj
            .get("interface")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                ConfigError::new(
                    file,
                    format!("{field}.interface"),
                    "缺少字符串类型的 interface 字段",
                )
            })?
            .to_string();
        let mut attrs = BTreeMap::new();
        match obj.get("attributes") {
            None | Some(serde_json::Value::Null) => {}
            Some(serde_json::Value::Object(attr_map)) => {
                for (k, v) in attr_map {
                    let Some(vs) = v.as_str() else {
                        return Err(ConfigError::new(
                            file,
                            format!("{field}.attributes.{k}"),
                            "属性值必须是字符串",
                        ));
                    };
                    attrs.insert(k.clone(), vs.to_string());
                }
            }
            Some(_) => {
                return Err(ConfigError::new(
                    file,
                    format!("{field}.attributes"),
                    "attributes 字段必须是对象",
                ));
            }
        }
        out.push(Provide {
            interface: iface,
            attributes: attrs,
        });
    }
    Ok(out)
}

fn parse_requires_json(
    val: Option<&serde_json::Value>,
    file: &str,
) -> Result<Vec<Require>, ConfigError> {
    let arr = match val {
        None | Some(serde_json::Value::Null) => return Ok(Vec::new()),
        Some(serde_json::Value::Array(a)) => a,
        Some(_) => {
            return Err(ConfigError::new(
                file,
                "requires",
                "requires 字段必须是数组",
            ));
        }
    };
    let mut out = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let Some(s) = item.as_str() else {
            return Err(ConfigError::new(
                file,
                format!("requires[{i}]"),
                "requires 条目必须是接口字符串",
            ));
        };
        out.push(Require {
            interface: s.to_string(),
            cardinality: Default::default(),
            min: None,
            when: Default::default(),
            selector: None,
            optional: false,
        });
    }
    Ok(out)
}

fn parse_hook_points_json(
    val: Option<&serde_json::Value>,
    file: &str,
) -> Result<Vec<HookPointDecl>, ConfigError> {
    let Some(v) = val.filter(|v| !v.is_null()) else {
        return Ok(Vec::new());
    };
    let Some(mut tv) = json_to_toml_value(v, file, "hook_points")? else {
        return Ok(Vec::new());
    };
    // 兼容 package.json 中 HookPointDecl 的 camelCase 字段 matcherField。
    if let toml::Value::Array(items) = &mut tv {
        for item in items {
            if let toml::Value::Table(tbl) = item {
                if !tbl.contains_key("matcher_field") {
                    if let Some(mf) = tbl.remove("matcherField") {
                        tbl.insert("matcher_field".into(), mf);
                    }
                }
            }
        }
    }
    tv.try_into()
        .map_err(|e| ConfigError::new(file, "hook_points", format!("解析失败: {e}")))
}

fn parse_hooks_json(
    val: Option<&serde_json::Value>,
    file: &str,
) -> Result<Vec<HookSubDecl>, ConfigError> {
    let Some(v) = val.filter(|v| !v.is_null()) else {
        return Ok(Vec::new());
    };
    let Some(tv) = json_to_toml_value(v, file, "hooks")? else {
        return Ok(Vec::new());
    };
    tv.try_into()
        .map_err(|e| ConfigError::new(file, "hooks", format!("解析失败: {e}")))
}

fn parse_extension_points_json(
    val: Option<&serde_json::Value>,
    file: &str,
) -> Result<Vec<ExtensionPointDecl>, ConfigError> {
    let Some(v) = val.filter(|v| !v.is_null()) else {
        return Ok(Vec::new());
    };
    let Some(tv) = json_to_toml_value(v, file, "extension_points")? else {
        return Ok(Vec::new());
    };
    tv.try_into()
        .map_err(|e| ConfigError::new(file, "extension_points", format!("解析失败: {e}")))
}

fn parse_contributes_json(
    val: Option<&serde_json::Value>,
    file: &str,
) -> Result<Vec<ContributeDecl>, ConfigError> {
    let Some(v) = val.filter(|v| !v.is_null()) else {
        return Ok(Vec::new());
    };
    let Some(tv) = json_to_toml_value(v, file, "contributes")? else {
        return Ok(Vec::new());
    };
    deserialize_contributes(tv)
        .map_err(|e| ConfigError::new(file, "contributes", format!("解析失败: {e}")))
}

fn parse_bundle_json(val: &serde_json::Value, file: &str) -> Result<BundleSection, ConfigError> {
    let Some(obj) = val.as_object() else {
        return Err(ConfigError::new(file, "bundle", "bundle 字段必须是对象"));
    };
    let display_name = match obj.get("displayName").or_else(|| obj.get("display_name")) {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) => Some(s.clone()),
        Some(_) => {
            return Err(ConfigError::new(
                file,
                "bundle.display_name",
                "display_name / displayName 必须是字符串",
            ));
        }
    };
    let plugins = match obj.get("plugins") {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(serde_json::Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for (i, item) in arr.iter().enumerate() {
                let field = format!("bundle.plugins[{i}]");
                let Some(p_obj) = item.as_object() else {
                    return Err(ConfigError::new(
                        file,
                        field,
                        "bundle.plugins 条目必须是对象",
                    ));
                };
                let source = p_obj
                    .get("source")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| {
                        ConfigError::new(
                            file,
                            format!("{field}.source"),
                            "缺少字符串类型的 source 字段",
                        )
                    })?
                    .to_string();
                let enabled = match p_obj.get("enabled") {
                    None | Some(serde_json::Value::Null) => true,
                    Some(serde_json::Value::Bool(b)) => *b,
                    Some(_) => {
                        return Err(ConfigError::new(
                            file,
                            format!("{field}.enabled"),
                            "enabled 字段必须是布尔值",
                        ));
                    }
                };
                out.push(BundlePluginRef { source, enabled });
            }
            out
        }
        Some(_) => {
            return Err(ConfigError::new(
                file,
                "bundle.plugins",
                "bundle.plugins 必须是数组",
            ));
        }
    };
    let assets = match obj.get("assets") {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(serde_json::Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for (i, item) in arr.iter().enumerate() {
                let Some(s) = item.as_str() else {
                    return Err(ConfigError::new(
                        file,
                        format!("bundle.assets[{i}]"),
                        "bundle.assets 条目必须是字符串",
                    ));
                };
                out.push(s.to_string());
            }
            out
        }
        Some(_) => {
            return Err(ConfigError::new(
                file,
                "bundle.assets",
                "bundle.assets 必须是数组",
            ));
        }
    };
    Ok(BundleSection {
        display_name,
        plugins,
        assets,
    })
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
    let (alias, meta_val) = opts
        .package_json_aliases
        .iter()
        .find_map(|alias| {
            root.get(alias)
                .filter(|v| !v.is_null())
                .map(|v| (alias.as_str(), v))
        })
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
    let Some(meta) = meta_val.as_object() else {
        return Err(ConfigError::new(
            &file,
            alias,
            "package.json 插件元数据字段必须是对象",
        ));
    };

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

    let bundle = match meta.get("bundle") {
        None | Some(serde_json::Value::Null) => None,
        Some(b) => Some(parse_bundle_json(b, &file)?),
    };

    let loader_str = match meta.get("loader") {
        None | Some(serde_json::Value::Null) => {
            if bundle.is_some() {
                "none"
            } else {
                "js"
            }
        }
        Some(serde_json::Value::String(s)) => s.as_str(),
        Some(_) => {
            return Err(ConfigError::new(
                &file,
                "runtime.loader",
                "loader 字段必须是字符串",
            ));
        }
    };
    let loader = parse_loader_kind(loader_str, &file)?;

    let entry = meta
        .get("entry")
        .or_else(|| root.get("main"))
        .and_then(serde_json::Value::as_str)
        .map(String::from);

    let permissions = match meta.get("permissions") {
        None | Some(serde_json::Value::Null) => toml::Table::new(),
        Some(v) => match json_to_toml_value(v, &file, "permissions")? {
            Some(toml::Value::Table(t)) => t,
            _ => {
                return Err(ConfigError::new(
                    &file,
                    "permissions",
                    "permissions 字段必须是对象",
                ));
            }
        },
    };

    let hook_points = parse_hook_points_json(
        meta.get("hookPoints")
            .filter(|v| !v.is_null())
            .or_else(|| meta.get("hook_points").filter(|v| !v.is_null())),
        &file,
    )?;
    let hooks = parse_hooks_json(meta.get("hooks"), &file)?;
    let extension_points = parse_extension_points_json(
        meta.get("extensionPoints")
            .filter(|v| !v.is_null())
            .or_else(|| meta.get("extension_points").filter(|v| !v.is_null())),
        &file,
    )?;
    let contributes = parse_contributes_json(meta.get("contributes"), &file)?;
    let prebuilt_url = meta
        .get("prebuiltUrl")
        .or_else(|| meta.get("prebuilt_url"))
        .and_then(serde_json::Value::as_str)
        .map(String::from);
    let activation = parse_activation_json(meta.get("activation"), &file)?;
    let provides = parse_provides_json(meta.get("provides"), &file)?;
    let requires = parse_requires_json(meta.get("requires"), &file)?;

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
            unload_safe: default_unload_safe(loader),
            native: NativeRuntime::default(),
            lifecycle: LifecycleOptions {
                activation,
                ..Default::default()
            },
            loader_options: BTreeMap::new(),
        },
        contract: None,
        contracts: BTreeMap::new(),
        dependencies: BTreeMap::new(),
        provides,
        requires,
        permissions,
        config: None,
        hook_points,
        hooks,
        extension_points,
        contributes,
        bundle,
    };
    manifest.validate(&file)?;
    Ok(LoadedManifest {
        format: ManifestFormat::PackageJson,
        source_file: path.to_path_buf(),
        manifest,
        prebuilt_url,
    })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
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
    #[serde(default)]
    hook_points: Vec<HookPointDecl>,
    #[serde(default)]
    hooks: Vec<HookSubDecl>,
    #[serde(default)]
    extension_points: Vec<ExtensionPointDecl>,
    #[serde(default, deserialize_with = "deserialize_contributes")]
    contributes: Vec<ContributeDecl>,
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
    let activation = match meta.activation.as_deref() {
        None => ActivationMode::Eager,
        Some(raw) => parse_activation_str(raw, &file)?,
    };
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
            unload_safe: default_unload_safe(loader),
            native: NativeRuntime::default(),
            lifecycle: LifecycleOptions {
                activation,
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
        hook_points: meta.hook_points,
        hooks: meta.hooks,
        extension_points: meta.extension_points,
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
        assert!(loaded.manifest.runtime.unload_safe);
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
        assert!(loaded.manifest.runtime.unload_safe);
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
        assert!(!loaded.manifest.runtime.unload_safe);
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
        let err = load_manifest_from_dir(dir_bad_name.path(), &ManifestLoadOptions::default())
            .unwrap_err();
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
        let err = load_manifest_from_dir(dir_wasm_spawn.path(), &ManifestLoadOptions::default())
            .unwrap_err();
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
        let err = load_manifest_from_dir(dir_bad_origin.path(), &ManifestLoadOptions::default())
            .unwrap_err();
        assert_eq!(err.field, "plugin.origin");
    }

    #[test]
    fn skips_null_alias_and_rejects_non_object_alias_or_loader() {
        let dir_fallback = tempdir().unwrap();
        fs::write(
            dir_fallback.path().join("package.json"),
            r#"{"name":"demo-alias","version":"1.0.0","zpf":null,"zeroflow":{"loader":"js"}}"#,
        )
        .unwrap();
        let loaded =
            load_manifest_from_dir(dir_fallback.path(), &ManifestLoadOptions::default()).unwrap();
        assert_eq!(loaded.manifest.plugin.name, "demo-alias");

        let dir_non_obj = tempdir().unwrap();
        fs::write(
            dir_non_obj.path().join("package.json"),
            r#"{"name":"demo-bad-alias","version":"1.0.0","zpf":"invalid"}"#,
        )
        .unwrap();
        let err = load_manifest_from_dir(dir_non_obj.path(), &ManifestLoadOptions::default())
            .unwrap_err();
        assert_eq!(err.field, "zpf");

        let dir_bad_loader = tempdir().unwrap();
        fs::write(
            dir_bad_loader.path().join("package.json"),
            r#"{"name":"demo-bad-loader","version":"1.0.0","zpf":{"loader":123}}"#,
        )
        .unwrap();
        let err = load_manifest_from_dir(dir_bad_loader.path(), &ManifestLoadOptions::default())
            .unwrap_err();
        assert_eq!(err.field, "runtime.loader");
    }

    #[test]
    fn rejects_invalid_activation_provides_bundle_and_null_in_array() {
        let dir_act = tempdir().unwrap();
        fs::write(
            dir_act.path().join("package.json"),
            r#"{"name":"demo-act","version":"1.0.0","zpf":{"activation":"onStartup"}}"#,
        )
        .unwrap();
        let err =
            load_manifest_from_dir(dir_act.path(), &ManifestLoadOptions::default()).unwrap_err();
        assert_eq!(err.field, "runtime.lifecycle.activation");

        let dir_cargo_act = tempdir().unwrap();
        fs::write(
            dir_cargo_act.path().join("Cargo.toml"),
            r#"[package]
name = "zf-bad-act"
version = "0.1.0"

[package.metadata.zpf]
activation = "demand"
"#,
        )
        .unwrap();
        let err = load_manifest_from_dir(dir_cargo_act.path(), &ManifestLoadOptions::default())
            .unwrap_err();
        assert_eq!(err.field, "runtime.lifecycle.activation");

        let dir_prov = tempdir().unwrap();
        fs::write(
            dir_prov.path().join("package.json"),
            r#"{"name":"demo-prov","version":"1.0.0","zpf":{"provides":[{"attributes":{"a":"1"}}]}}"#,
        )
        .unwrap();
        let err =
            load_manifest_from_dir(dir_prov.path(), &ManifestLoadOptions::default()).unwrap_err();
        assert_eq!(err.field, "provides[0].interface");

        let dir_bundle = tempdir().unwrap();
        fs::write(
            dir_bundle.path().join("package.json"),
            r#"{"name":"demo-bundle","version":"1.0.0","zpf":{"bundle":{"plugins":[{"enabled":true}]}}}"#,
        )
        .unwrap();
        let err =
            load_manifest_from_dir(dir_bundle.path(), &ManifestLoadOptions::default()).unwrap_err();
        assert_eq!(err.field, "bundle.plugins[0].source");

        let dir_null_arr = tempdir().unwrap();
        fs::write(
            dir_null_arr.path().join("package.json"),
            r#"{"name":"demo-null-arr","version":"1.0.0","zpf":{"permissions":{"net":["https://a.com",null]}}}"#,
        )
        .unwrap();
        let err = load_manifest_from_dir(dir_null_arr.path(), &ManifestLoadOptions::default())
            .unwrap_err();
        assert_eq!(err.field, "permissions.net[1]");
    }

    #[test]
    fn cargo_metadata_zpf_rejects_unknown_field() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            r#"[package]
name = "zf-unknown"
version = "0.1.0"

[package.metadata.zpf]
loader = "wasm"
unknown_opt = true
"#,
        )
        .unwrap();
        let err = load_manifest_from_dir(dir.path(), &ManifestLoadOptions::default()).unwrap_err();
        assert_eq!(err.field, "package.metadata.zpf");
        assert!(err.message.contains("unknown field"), "{err}");
    }

    #[test]
    fn package_json_and_cargo_toml_normalize_hook_and_extension_sections() {
        let tmp = tempfile::tempdir().unwrap();
        let js_dir = tmp.path().join("js-plug");
        std::fs::create_dir_all(&js_dir).unwrap();
        std::fs::write(
            js_dir.join("package.json"),
            r#"{
              "name": "@demo/hook-js",
              "version": "1.0.0",
              "main": "index.mjs",
              "zpf": {
                "loader": "js",
                "hookPoints": [
                  { "id": "demo.js.ev", "mode": "observe", "doc": "事件", "timeout": "10s", "matcherField": "topic" }
                ],
                "hooks": [
                  { "point": "demo.js.ev", "handler": "on-ev", "priority": 10, "matcher": "^sys\\." }
                ],
                "extensionPoints": [
                  { "id": "demo.js.slot", "doc": "插槽" }
                ],
                "contributes": [
                  { "point": "demo.js.slot", "descriptor": { "name": "item1" } }
                ]
              }
            }"#,
        )
        .unwrap();
        let loaded = load_manifest_from_dir(&js_dir, &ManifestLoadOptions::default()).unwrap();
        assert_eq!(loaded.manifest.hook_points.len(), 1);
        assert_eq!(
            loaded.manifest.hook_points[0].timeout,
            Some(std::time::Duration::from_secs(10))
        );
        assert_eq!(
            loaded.manifest.hook_points[0].matcher_field.as_deref(),
            Some("topic")
        );
        assert_eq!(loaded.manifest.hooks.len(), 1);
        assert_eq!(loaded.manifest.hooks[0].priority, 10);
        assert_eq!(loaded.manifest.extension_points.len(), 1);
        assert_eq!(loaded.manifest.contributes.len(), 1);

        // package.json 也支持 snake_case 与 contributes 对象简写
        let js_snake_dir = tmp.path().join("js-snake");
        std::fs::create_dir_all(&js_snake_dir).unwrap();
        std::fs::write(
            js_snake_dir.join("package.json"),
            r#"{
              "name": "@demo/hook-snake",
              "version": "1.0.0",
              "main": "index.mjs",
              "zpf": {
                "loader": "js",
                "hook_points": [
                  { "id": "demo.snake.ev", "mode": "collect" }
                ],
                "extension_points": [
                  { "id": "demo.snake.slot" }
                ],
                "contributes": {
                  "tools": ["t1", "t2"]
                }
              }
            }"#,
        )
        .unwrap();
        let loaded_snake =
            load_manifest_from_dir(&js_snake_dir, &ManifestLoadOptions::default()).unwrap();
        assert_eq!(loaded_snake.manifest.hook_points.len(), 1);
        assert_eq!(loaded_snake.manifest.extension_points.len(), 1);
        assert_eq!(loaded_snake.manifest.contributes.len(), 2);

        // 前键显式为 null 时仍应回退读取 snake_case 键
        let js_null_fallback_dir = tmp.path().join("js-null-fallback");
        std::fs::create_dir_all(&js_null_fallback_dir).unwrap();
        std::fs::write(
            js_null_fallback_dir.join("package.json"),
            r#"{
              "name": "@demo/hook-null-fallback",
              "version": "1.0.0",
              "main": "index.mjs",
              "zpf": {
                "loader": "js",
                "hookPoints": null,
                "hook_points": [
                  { "id": "demo.fallback.ev", "mode": "observe" }
                ],
                "extensionPoints": null,
                "extension_points": [
                  { "id": "demo.fallback.slot" }
                ]
              }
            }"#,
        )
        .unwrap();
        let loaded_fallback =
            load_manifest_from_dir(&js_null_fallback_dir, &ManifestLoadOptions::default()).unwrap();
        assert_eq!(loaded_fallback.manifest.hook_points.len(), 1);
        assert_eq!(
            loaded_fallback.manifest.hook_points[0].id,
            "demo.fallback.ev"
        );
        assert_eq!(loaded_fallback.manifest.extension_points.len(), 1);
        assert_eq!(
            loaded_fallback.manifest.extension_points[0].id,
            "demo.fallback.slot"
        );

        // Cargo.toml 归一化四个新段
        let rs_dir = tmp.path().join("rs-plug");
        std::fs::create_dir_all(&rs_dir).unwrap();
        std::fs::write(
            rs_dir.join("Cargo.toml"),
            r#"[package]
name = "demo-hook-rs"
version = "0.1.0"

[package.metadata.zpf]
loader = "wasm"

[[package.metadata.zpf.hook_points]]
id = "demo.rs.ev"
mode = "transform"
timeout = "5s"

[[package.metadata.zpf.hooks]]
point = "demo.rs.ev"
handler = "handle-ev"
priority = 20

[[package.metadata.zpf.extension_points]]
id = "demo.rs.slot"
doc = "插槽"

[[package.metadata.zpf.contributes]]
point = "demo.rs.slot"
descriptor = { name = "rs-item" }
"#,
        )
        .unwrap();
        let loaded_rs = load_manifest_from_dir(&rs_dir, &ManifestLoadOptions::default()).unwrap();
        assert_eq!(loaded_rs.manifest.hook_points.len(), 1);
        assert_eq!(
            loaded_rs.manifest.hook_points[0].timeout,
            Some(std::time::Duration::from_secs(5))
        );
        assert_eq!(loaded_rs.manifest.hooks.len(), 1);
        assert_eq!(loaded_rs.manifest.hooks[0].priority, 20);
        assert_eq!(loaded_rs.manifest.extension_points.len(), 1);
        assert_eq!(loaded_rs.manifest.contributes.len(), 1);
    }
}
