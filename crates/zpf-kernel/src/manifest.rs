//! 插件清单 `zpf.toml` 的结构、解析与静态校验。
//!
//! M1 实现 02 章 2.3 节的第 1、3、5、6 条规则：
//! 第 2 条（发布者与签名一致）推迟到 M4，第 4 条（WIT 文件可解析）推迟到 M2。
//! 第 5 条由 [`Manifest::native_artifact`] 在 dlopen 时检查。

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::time::Duration;

use semver::{Version, VersionReq};
use serde::de::value::MapAccessDeserializer;
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};

use crate::error::{parse_toml, ConfigError, ErrorCode, ZpfError};
use crate::ids::{
    validate_origin, validate_plugin_name, validate_plugin_name_v2, validate_publisher,
    InterfaceId, InterfaceReq, PluginId, PUBLISHER_PREFIX,
};
use crate::selector::Selector;

pub const SUPPORTED_SCHEMA: u32 = 1;
pub const SUPPORTED_SCHEMA_V2: u32 = 2;
/// 允许写成 `[runtime.<loader>]` 透传段的加载器名（`native` 有固定字段，另行解析）。
pub const PASSTHROUGH_LOADERS: [&str; 4] = ["wasm", "js", "proc", "exec"];
/// 内核伪插件的包名，元契约 `zpf.kernel/*` 总是可以被声明使用。
pub const KERNEL_PACKAGE: &str = "zpf.kernel";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema: u32,
    pub plugin: PluginSection,
    #[serde(default)]
    pub publishers: BTreeMap<String, String>,
    pub runtime: RuntimeSection,
    pub contract: Option<ContractSection>,
    #[serde(default)]
    pub contracts: BTreeMap<String, DepSpec>,
    #[serde(default)]
    pub dependencies: BTreeMap<String, DepSpec>,
    #[serde(default)]
    pub provides: Vec<Provide>,
    #[serde(default)]
    pub requires: Vec<Require>,
    /// 声明的权限。装入 wasm / js / proc / exec 时与应用配置的 `[grants]` 取交集；native 仍只是声明。
    #[serde(default)]
    pub permissions: toml::Table,
    pub config: Option<ConfigSection>,
    #[serde(default)]
    pub hook_points: Vec<HookPointDecl>,
    #[serde(default)]
    pub hooks: Vec<HookSubDecl>,
    #[serde(default)]
    pub extension_points: Vec<ExtensionPointDecl>,
    #[serde(default, deserialize_with = "deserialize_contributes")]
    pub contributes: Vec<ContributeDecl>,
    #[serde(default)]
    pub bundle: Option<BundleSection>,
}

/// 套件清单中的成员插件引用。
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundlePluginRef {
    pub source: String,
    #[serde(default = "default_bundle_enabled")]
    pub enabled: bool,
}

fn default_bundle_enabled() -> bool {
    true
}

/// 套件清单段（`[bundle]`）。
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleSection {
    pub display_name: Option<String>,
    #[serde(default)]
    pub plugins: Vec<BundlePluginRef>,
    #[serde(default)]
    pub assets: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginSection {
    pub name: String,
    pub version: Version,
    #[serde(default)]
    pub publisher: String,
    pub origin: Option<String>,
    pub display_name: Option<String>,
    pub description: Option<String>,
    pub license: Option<String>,
    #[serde(default)]
    pub authors: Vec<String>,
    pub homepage: Option<String>,
    #[serde(default)]
    pub keywords: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
pub enum LoaderKind {
    #[serde(rename = "native")]
    Native,
    #[serde(rename = "wasm")]
    Wasm,
    #[serde(rename = "js")]
    Js,
    #[serde(rename = "proc")]
    Proc,
    #[serde(rename = "exec")]
    Exec,
    /// 只有契约、没有代码的包
    #[serde(rename = "none")]
    ContractOnly,
}

impl LoaderKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Wasm => "wasm",
            Self::Js => "js",
            Self::Proc => "proc",
            Self::Exec => "exec",
            Self::ContractOnly => "none",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct RuntimeSection {
    pub loader: LoaderKind,
    pub entry: Option<String>,
    #[serde(default)]
    pub unload_safe: bool,
    #[serde(default)]
    pub native: NativeRuntime,
    #[serde(default)]
    pub lifecycle: LifecycleOptions,
    /// `[runtime.<loader>]` 透传段（`wasm`、`js`、`proc`、`exec`）：内核不解释，原样交给对应加载器。
    ///
    /// serde 的 `flatten` 与 `deny_unknown_fields` 不能同时使用，所以 `RuntimeSection` 本身不开
    /// `deny_unknown_fields`，由 [`Manifest::validate`] 手工检查：只允许 [`PASSTHROUGH_LOADERS`]
    /// 里的表，其余未知键按 `unknown field` 报错。
    #[serde(flatten)]
    pub loader_options: BTreeMap<String, toml::Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeRuntime {
    /// 目标三元组到动态库相对路径的映射
    #[serde(default)]
    pub targets: BTreeMap<String, String>,
    pub worker_threads: Option<usize>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ActivationMode {
    #[default]
    Eager,
    Lazy,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LifecycleOptions {
    #[serde(default)]
    pub activation: ActivationMode,
    pub restart: Option<String>,
    pub max_restarts: Option<u32>,
    pub restart_backoff: Option<String>,
    #[serde(default, with = "humantime_serde")]
    pub drain_timeout: Option<Duration>,
    pub upgrade: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContractSection {
    pub wit_package: String,
    #[serde(default)]
    pub files: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigSection {
    pub schema: Option<String>,
}

/// Hook 点的调度语义模式声明。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HookModeDecl {
    Observe,
    Transform,
    Gate,
    Collect,
}

/// Hook 点超时或异常时的失败策略。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FailPolicyDecl {
    #[default]
    Open,
    Closed,
}

/// 清单中的 `[[hook_points]]` 声明。
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookPointDecl {
    pub id: String,
    pub mode: HookModeDecl,
    #[serde(default)]
    pub payload: String,
    pub matcher_field: Option<String>,
    #[serde(default, with = "humantime_serde")]
    pub timeout: Option<Duration>,
    #[serde(default)]
    pub fail: FailPolicyDecl,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub doc: String,
}

fn default_hook_priority() -> i32 {
    100
}

/// 清单中的 `[[hooks]]` 订阅声明。
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookSubDecl {
    pub point: String,
    pub handler: String,
    pub matcher: Option<String>,
    #[serde(default)]
    pub filter: BTreeMap<String, String>,
    #[serde(default = "default_hook_priority")]
    pub priority: i32,
    #[serde(default, with = "humantime_serde")]
    pub timeout: Option<Duration>,
}

/// 清单中的 `[[extension_points]]` 声明。
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionPointDecl {
    pub id: String,
    pub schema: Option<String>,
    #[serde(default)]
    pub doc: String,
}

/// 清单中的 `[[contributes]]` 贡献条目声明。
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContributeDecl {
    pub point: String,
    pub descriptor: toml::Value,
}

/// 兼容 `[[contributes]]` 标准数组与既有 `[contributes]` 表简写两种语法。
///
/// 表简写下若值为数组则逐项展开为多条 `ContributeDecl`，其余值作为单条 `descriptor`。
pub(crate) fn deserialize_contributes<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Vec<ContributeDecl>, D::Error> {
    struct ContributesVisitor;

    impl ContributesVisitor {
        fn wrong_type<E: de::Error>(actual: &str) -> E {
            E::custom(format!(
                "期望 [[contributes]] 数组或 [contributes] 表，实际是 {actual}"
            ))
        }
    }

    impl<'de> Visitor<'de> for ContributesVisitor {
        type Value = Vec<ContributeDecl>;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("[[contributes]] 数组或 [contributes] 表")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut out = Vec::new();
            while let Some(item) = seq.next_element::<ContributeDecl>()? {
                out.push(item);
            }
            Ok(out)
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut out = Vec::new();
            while let Some((point, value)) = map.next_entry::<String, toml::Value>()? {
                match value {
                    toml::Value::Array(items) => {
                        for item in items {
                            out.push(ContributeDecl {
                                point: point.clone(),
                                descriptor: item,
                            });
                        }
                    }
                    other => out.push(ContributeDecl {
                        point,
                        descriptor: other,
                    }),
                }
            }
            Ok(out)
        }

        fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
            Err(Self::wrong_type("布尔值"))
        }

        fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
            Err(Self::wrong_type("整数"))
        }

        fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
            Err(Self::wrong_type("整数"))
        }

        fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
            Err(Self::wrong_type("浮点数"))
        }

        fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
            Err(Self::wrong_type("字符串"))
        }
    }

    d.deserialize_any(ContributesVisitor)
}

/// 校验 Hook 点 ID：仅允许 `[a-z0-9_.-]`，禁止空段、首尾空白与通配符（`*`、`>`、`#`）。
fn validate_hook_point_id(id: &str) -> Result<(), String> {
    if id.is_empty() {
        return Err("不能为空".into());
    }
    if id.trim() != id {
        return Err(format!("hook point `{id}` 首尾不能包含空白"));
    }
    if id.contains('*') || id.contains('>') || id.contains('#') {
        return Err(format!("hook point `{id}` 不能包含通配符（`*`、`>`、`#`）"));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(format!(
            "hook point `{id}` 只能包含小写字母、数字、`_`、`.`、`-`"
        ));
    }
    if id.split('.').any(str::is_empty) {
        return Err(format!("hook point `{id}` 不能包含空段"));
    }
    Ok(())
}

/// `[contracts]` 与 `[dependencies]` 的取值：简写或详细形式。
///
/// 手写 `Deserialize`（而不是 `#[serde(untagged)]`）：untagged 会把真实原因吞成
/// “data did not match any variant”，字段路径也会丢失。
#[derive(Debug, Clone)]
pub enum DepSpec {
    Simple(VersionReq),
    Detailed(DepDetail),
}

impl<'de> Deserialize<'de> for DepSpec {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct DepSpecVisitor;

        impl DepSpecVisitor {
            fn wrong_type<E: de::Error>(actual: &str) -> E {
                E::custom(format!("期望版本要求字符串或表，实际是 {actual}"))
            }
        }

        impl<'de> Visitor<'de> for DepSpecVisitor {
            type Value = DepSpec;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("版本要求字符串或表")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<DepSpec, E> {
                VersionReq::parse(v)
                    .map(DepSpec::Simple)
                    .map_err(|e| E::custom(format!("无效的版本要求 `{v}`: {e}")))
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<DepSpec, A::Error> {
                DepDetail::deserialize(MapAccessDeserializer::new(map)).map(DepSpec::Detailed)
            }

            fn visit_bool<E: de::Error>(self, _: bool) -> Result<DepSpec, E> {
                Err(Self::wrong_type("布尔值"))
            }

            fn visit_i64<E: de::Error>(self, _: i64) -> Result<DepSpec, E> {
                Err(Self::wrong_type("整数"))
            }

            fn visit_u64<E: de::Error>(self, _: u64) -> Result<DepSpec, E> {
                Err(Self::wrong_type("整数"))
            }

            fn visit_f64<E: de::Error>(self, _: f64) -> Result<DepSpec, E> {
                Err(Self::wrong_type("浮点数"))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, _: A) -> Result<DepSpec, A::Error> {
                Err(Self::wrong_type("数组"))
            }
        }

        d.deserialize_any(DepSpecVisitor)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DepDetail {
    pub version: VersionReq,
    pub publisher: Option<String>,
    #[serde(default)]
    pub optional: bool,
}

impl DepSpec {
    pub fn req(&self) -> &VersionReq {
        match self {
            Self::Simple(req) => req,
            Self::Detailed(d) => &d.version,
        }
    }

    /// 清单中写的发布者：别名或指纹；`None` 表示与本插件相同。
    pub fn publisher(&self) -> Option<&str> {
        match self {
            Self::Simple(_) => None,
            Self::Detailed(d) => d.publisher.as_deref(),
        }
    }

    pub fn optional(&self) -> bool {
        match self {
            Self::Simple(_) => false,
            Self::Detailed(d) => d.optional,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provide {
    pub interface: String,
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
}

impl Provide {
    pub fn id(&self) -> Result<InterfaceId, String> {
        InterfaceId::parse(&self.interface)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Cardinality {
    #[default]
    One,
    Many,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum When {
    #[default]
    Start,
    Lazy,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Require {
    pub interface: String,
    #[serde(default)]
    pub cardinality: Cardinality,
    pub min: Option<u32>,
    #[serde(default)]
    pub when: When,
    pub selector: Option<String>,
    #[serde(default)]
    pub optional: bool,
}

impl Require {
    pub fn req(&self) -> Result<InterfaceReq, String> {
        InterfaceReq::parse(&self.interface)
    }

    /// 启动前至少需要多少个提供者：`one` 默认 1，`many` 默认 0。
    pub fn effective_min(&self) -> u32 {
        self.min.unwrap_or(match self.cardinality {
            Cardinality::One => 1,
            Cardinality::Many => 0,
        })
    }
}

impl Manifest {
    /// 解析并校验。`file` 只用于错误信息。
    pub fn parse(text: &str, file: &str) -> Result<Self, ConfigError> {
        let manifest: Manifest = parse_toml(text, file)?;
        manifest.validate(file)?;
        Ok(manifest)
    }

    /// 返回生效发布者标识：若 `plugin.publisher` 非空则返回它，否则返回 `plugin.origin`（缺省为空串）。
    pub fn effective_publisher(&self) -> &str {
        if !self.plugin.publisher.is_empty() {
            &self.plugin.publisher
        } else {
            self.plugin.origin.as_deref().unwrap_or("")
        }
    }

    pub fn identity(&self) -> PluginId {
        PluginId {
            name: self.plugin.name.clone(),
            version: self.plugin.version.clone(),
            publisher: self.effective_publisher().to_string(),
        }
    }

    /// 依赖项的发布者指纹：别名查 `[publishers]`，直接写指纹则原样使用，省略则与本插件生效发布者相同。
    pub fn dep_publisher(&self, spec: &DepSpec) -> String {
        match spec.publisher() {
            None => self.effective_publisher().to_string(),
            Some(p) => self
                .publishers
                .get(p)
                .cloned()
                .unwrap_or_else(|| p.to_string()),
        }
    }

    /// 静态校验，规则 1、3、6 以及名称、发布者的格式。
    pub fn validate(&self, file: &str) -> Result<(), ConfigError> {
        let err = |field: &str, message: String| ConfigError::new(file, field, message);

        if self.schema != SUPPORTED_SCHEMA && self.schema != SUPPORTED_SCHEMA_V2 {
            return Err(err(
                "schema",
                format!(
                    "不支持的清单版本 {}，内核支持 {} 或 {}",
                    self.schema, SUPPORTED_SCHEMA, SUPPORTED_SCHEMA_V2
                ),
            ));
        }
        self.check_runtime_tables(file)?;
        if self.schema == SUPPORTED_SCHEMA_V2 {
            validate_plugin_name_v2(&self.plugin.name).map_err(|m| err("plugin.name", m))?;
            if let Some(origin) = &self.plugin.origin {
                validate_origin(origin).map_err(|m| err("plugin.origin", m))?;
            }
            if !self.plugin.publisher.is_empty() {
                validate_publisher(&self.plugin.publisher)
                    .map_err(|m| err("plugin.publisher", m))?;
            }
            if self.plugin.origin.is_none() && self.plugin.publisher.is_empty() {
                return Err(err(
                    "plugin.origin",
                    "schema = 2 清单必须指定 plugin.origin 或 plugin.publisher".into(),
                ));
            }
        } else {
            validate_plugin_name(&self.plugin.name).map_err(|m| err("plugin.name", m))?;
            validate_publisher(&self.plugin.publisher).map_err(|m| err("plugin.publisher", m))?;
        }
        for (alias, key) in &self.publishers {
            validate_publisher(key).map_err(|m| err(&format!("publishers.{alias}"), m))?;
        }

        for (table, deps) in [
            ("contracts", &self.contracts),
            ("dependencies", &self.dependencies),
        ] {
            for (name, spec) in deps {
                let name_res = if self.schema == SUPPORTED_SCHEMA_V2 {
                    validate_plugin_name_v2(name)
                } else {
                    validate_plugin_name(name)
                };
                name_res.map_err(|m| err(&format!("{table}.{name}"), m))?;
                if let Some(p) = spec.publisher() {
                    self.check_publisher_ref(p)
                        .map_err(|m| err(&format!("{table}.{name}.publisher"), m))?;
                }
                if table == "dependencies"
                    && *name == self.plugin.name
                    && self.dep_publisher(spec) == self.effective_publisher()
                {
                    return Err(err(
                        &format!("dependencies.{name}"),
                        "插件不能依赖自己".into(),
                    ));
                }
            }
        }

        // 规则 3 仅对 schema = 1 强制执行；schema = 2（含 package.json / Cargo.toml 三轨清单）
        // 允许直接声明宿主预置契约接口（如 `zeroflow.extension/extension@1.0.0`），无需冗余写入 `[contracts]`。
        for (i, p) in self.provides.iter().enumerate() {
            let field = format!("provides[{i}].interface");
            let id = p.id().map_err(|m| err(&field, m))?;
            if self.schema == SUPPORTED_SCHEMA {
                self.check_package(&id.package)
                    .map_err(|m| err(&field, m))?;
            }
        }
        for (i, r) in self.requires.iter().enumerate() {
            let field = format!("requires[{i}].interface");
            let req = r.req().map_err(|m| err(&field, m))?;
            if self.schema == SUPPORTED_SCHEMA {
                self.check_package(&req.package)
                    .map_err(|m| err(&field, m))?;
            }
            if let Some(selector) = &r.selector {
                Selector::parse(selector)
                    .map_err(|m| err(&format!("requires[{i}].selector"), m))?;
            }
        }

        if let Some(c) = &self.contract {
            if c.wit_package.trim().is_empty() {
                return Err(err("contract.wit_package", "不能为空".into()));
            }
        }

        if self.runtime.loader == LoaderKind::ContractOnly {
            if !self.provides.is_empty() {
                return Err(err(
                    "provides",
                    "loader = \"none\" 的包没有代码，不能声明 [[provides]]".into(),
                ));
            }
            if !self.permissions.is_empty() {
                return Err(err(
                    "permissions",
                    "loader = \"none\" 的包没有代码，不能声明 [permissions]".into(),
                ));
            }
            if !self.hook_points.is_empty() {
                return Err(err(
                    "hook_points",
                    "loader = \"none\" 的包没有代码，不能声明 [[hook_points]]".into(),
                ));
            }
            if !self.hooks.is_empty() {
                return Err(err(
                    "hooks",
                    "loader = \"none\" 的包没有代码，不能声明 [[hooks]]".into(),
                ));
            }
            if !self.extension_points.is_empty() {
                return Err(err(
                    "extension_points",
                    "loader = \"none\" 的包没有代码，不能声明 [[extension_points]]".into(),
                ));
            }
            if !self.contributes.is_empty() {
                return Err(err(
                    "contributes",
                    "loader = \"none\" 的包没有代码，不能声明 [[contributes]]".into(),
                ));
            }
            if self.runtime.lifecycle.activation == ActivationMode::Lazy {
                return Err(err(
                    "runtime.lifecycle.activation",
                    "loader = \"none\" 的包没有代码，不能声明 activation = \"lazy\"".into(),
                ));
            }
        }
        let mut seen_hook_names: HashSet<&str> = HashSet::new();
        for (i, hp) in self.hook_points.iter().enumerate() {
            let id_field = format!("hook_points[{i}].id");
            validate_hook_point_id(&hp.id).map_err(|m| err(&id_field, m))?;
            if !seen_hook_names.insert(hp.id.as_str()) {
                return Err(err(
                    &id_field,
                    format!("hook point `{}` 与同清单内已有 id 或别名重复", hp.id),
                ));
            }
            for (j, alias) in hp.aliases.iter().enumerate() {
                let alias_field = format!("hook_points[{i}].aliases[{j}]");
                if alias.trim().is_empty() {
                    return Err(err(&alias_field, "不能为空".into()));
                }
                if alias.trim() != alias {
                    return Err(err(
                        &alias_field,
                        format!("别名 `{alias}` 首尾不能包含空白"),
                    ));
                }
                if alias.contains('*') || alias.contains('>') || alias.contains('#') {
                    return Err(err(
                        &alias_field,
                        format!("别名 `{alias}` 不能包含通配符（`*`、`>`、`#`）"),
                    ));
                }
                if alias == &hp.id {
                    return Err(err(&alias_field, format!("别名 `{alias}` 不能与 id 重复")));
                }
                if !seen_hook_names.insert(alias.as_str()) {
                    return Err(err(
                        &alias_field,
                        format!("别名 `{alias}` 与同清单内已有 id 或别名重复"),
                    ));
                }
            }
        }
        for (i, h) in self.hooks.iter().enumerate() {
            if h.point.trim().is_empty() {
                return Err(err(&format!("hooks[{i}].point"), "不能为空".into()));
            }
            if h.handler.trim().is_empty() {
                return Err(err(&format!("hooks[{i}].handler"), "不能为空".into()));
            }
            if let Some(m) = &h.matcher {
                regex::Regex::new(m).map_err(|e| {
                    err(
                        &format!("hooks[{i}].matcher"),
                        format!("无效的正则表达式 `{m}`: {e}"),
                    )
                })?;
            }
        }
        let mut seen_ext_points: HashSet<&str> = HashSet::new();
        for (i, ep) in self.extension_points.iter().enumerate() {
            let ep_field = format!("extension_points[{i}].id");
            if ep.id.trim().is_empty() {
                return Err(err(&ep_field, "不能为空".into()));
            }
            if ep.id.trim() != ep.id {
                return Err(err(
                    &ep_field,
                    format!("扩展点 `{}` 首尾不能包含空白", ep.id),
                ));
            }
            if !seen_ext_points.insert(ep.id.as_str()) {
                return Err(err(
                    &ep_field,
                    format!("扩展点 `{}` 在同清单内重复声明", ep.id),
                ));
            }
        }
        for (i, c) in self.contributes.iter().enumerate() {
            if c.point.trim().is_empty() {
                return Err(err(&format!("contributes[{i}].point"), "不能为空".into()));
            }
        }
        if self.runtime.lifecycle.activation == ActivationMode::Lazy {
            if self.provides.is_empty() && self.hooks.is_empty() {
                return Err(err(
                    "runtime.lifecycle.activation",
                    "activation = \"lazy\" 的插件至少需要声明一条 [[provides]] 或 [[hooks]]，否则无法触发激活"
                        .into(),
                ));
            }
            for (i, p) in self.provides.iter().enumerate() {
                if let Ok(id) = p.id() {
                    if id.package == KERNEL_PACKAGE && id.interface == "loader" {
                        return Err(err(
                            "runtime.lifecycle.activation",
                            "提供 zpf.kernel/loader 的加载器插件必须在启动期就绪，不能声明 activation = \"lazy\""
                                .into(),
                        ));
                    }
                }
                for (key, value) in &p.attributes {
                    if key == crate::registry::PRIORITY_KEY {
                        if value.parse::<i64>().is_err() {
                            return Err(err(
                                &format!("provides[{i}].attributes.{key}"),
                                format!(
                                    "`{}` 必须是整数，实际是 `{value}`",
                                    crate::registry::PRIORITY_KEY
                                ),
                            ));
                        }
                    } else if key.starts_with("zpf.") {
                        return Err(err(
                            &format!("provides[{i}].attributes.{key}"),
                            format!("静态属性 `{key}` 使用了内核保留前缀 `zpf.`"),
                        ));
                    }
                }
            }
        }
        if let Some(message) = self.reject_wasm_process_spawn() {
            return Err(err("permissions", message.to_string()));
        }
        Ok(())
    }

    /// wasm 清单里出现 `process.spawn`（哪怕列表为空）就失败。native / js / proc 不在这里拒绝。
    pub(crate) fn reject_wasm_process_spawn(&self) -> Option<&'static str> {
        if self.runtime.loader == LoaderKind::Wasm && self.permissions.contains_key("process.spawn")
        {
            Some("wasm 不支持启动进程，不能声明 process.spawn")
        } else {
            None
        }
    }

    /// `[runtime]` 下除固定字段外，只允许 [`PASSTHROUGH_LOADERS`] 命名的表；其余视为拼写错误。
    fn check_runtime_tables(&self, file: &str) -> Result<(), ConfigError> {
        for (key, value) in &self.runtime.loader_options {
            if !PASSTHROUGH_LOADERS.contains(&key.as_str()) {
                let expected = ["loader", "entry", "unload_safe", "native", "lifecycle"]
                    .into_iter()
                    .chain(PASSTHROUGH_LOADERS)
                    .map(|k| format!("`{k}`"))
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(ConfigError::new(
                    file,
                    "runtime",
                    format!("unknown field `{key}`, expected one of {expected}"),
                ));
            }
            if !value.is_table() {
                return Err(ConfigError::new(
                    file,
                    format!("runtime.{key}"),
                    format!("`[runtime.{key}]` 必须是表，实际是 {}", value.type_str()),
                ));
            }
        }
        Ok(())
    }

    /// 规则 5：选出当前宿主目标三元组对应的动态库路径（相对包根目录）。
    pub fn native_artifact(&self, host_target: &str) -> Result<&str, ZpfError> {
        if self.runtime.loader != LoaderKind::Native {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                format!("插件 {} 的 loader 不是 native", self.plugin.name),
            ));
        }
        let targets = &self.runtime.native.targets;
        if targets.is_empty() {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                "loader = \"native\" 必须在 [runtime.native.targets] 中至少给出一个目标三元组",
            ));
        }
        targets.get(host_target).map(String::as_str).ok_or_else(|| {
            let available: Vec<&str> = targets.keys().map(String::as_str).collect();
            ZpfError::new(
                ErrorCode::Incompatible,
                format!(
                    "插件 {} 不支持当前目标 {host_target}，可用目标: {}",
                    self.plugin.name,
                    available.join(", ")
                ),
            )
        })
    }

    fn check_publisher_ref(&self, p: &str) -> Result<(), String> {
        if self.publishers.contains_key(p) {
            Ok(())
        } else if p.starts_with(PUBLISHER_PREFIX) {
            validate_publisher(p)
        } else {
            Err(format!("发布者别名 `{p}` 未在 [publishers] 中定义"))
        }
    }

    /// 规则 3：接口所属的包必须是本插件自身、内核元契约，或者已在 `[contracts]`/`[dependencies]` 中声明。
    fn check_package(&self, package: &str) -> Result<(), String> {
        if package == self.plugin.name
            || package == KERNEL_PACKAGE
            || self.contracts.contains_key(package)
            || self.dependencies.contains_key(package)
        {
            Ok(())
        } else {
            Err(format!(
                "接口所属的包 `{package}` 既不是本插件，也没有在 [contracts] 或 [dependencies] 中声明"
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorCode;
    use crate::testutil::{fp, fp2, manifest_toml};

    fn parse(extra: &str) -> Result<Manifest, ConfigError> {
        Manifest::parse(&manifest_toml("zero.agent", "1.0.0", extra), "zpf.toml")
    }

    fn wasm_manifest_with(extra: &str) -> String {
        manifest_toml("p", "1.0.0", extra).replace("loader = \"native\"", "loader = \"wasm\"")
    }

    #[test]
    fn wasm_manifest_rejects_process_spawn() {
        let err = Manifest::parse(
            &wasm_manifest_with("\n[permissions]\n\"process.spawn\" = []\n"),
            "p.toml",
        )
        .unwrap_err();
        assert_eq!(err.field, "permissions");
        assert!(err.to_string().contains("process.spawn"));
        assert!(err.to_string().contains("启动进程"), "{err}");
    }

    #[test]
    fn native_manifest_keeps_process_spawn() {
        let manifest = parse("[permissions]\n\"process.spawn\" = []\n").unwrap();
        assert!(manifest.permissions.contains_key("process.spawn"));
    }

    #[test]
    fn js_manifest_allows_process_spawn() {
        let text = manifest_toml("p", "1.0.0", "[permissions]\n\"process.spawn\" = []\n")
            .replace("loader = \"native\"", "loader = \"js\"");
        Manifest::parse(&text, "p.toml").unwrap();
    }

    #[test]
    fn minimal_manifest_parses() {
        let m = parse("").unwrap();
        assert_eq!(m.plugin.name, "zero.agent");
        assert_eq!(m.plugin.version, semver::Version::new(1, 0, 0));
        assert_eq!(m.runtime.loader, LoaderKind::Native);
        assert!(m.provides.is_empty());
        assert_eq!(m.identity().to_string(), "zero.agent@1.0.0#7q3kx2ab");
    }

    #[test]
    fn full_manifest_parses() {
        let extra = format!(
            r#"
[runtime.native]
worker_threads = 1

[runtime.native.targets]
"aarch64-apple-darwin" = "artifacts/libx.dylib"

[runtime.lifecycle]
drain_timeout = "15s"

[publishers]
zero = "{}"

[contracts]
"zero.llm" = "^1.1"

[dependencies]
"zero.tool" = {{ version = "^1.0", publisher = "zero", optional = true }}

[[provides]]
interface = "zero.agent/session@1.0.0"
attributes = {{ vendor = "zpf" }}

[[requires]]
interface = "zero.llm/chat@^1.1"

[[requires]]
interface = "zero.agent/hook@^1"
cardinality = "many"
when = "lazy"
"#,
            fp2()
        );
        let m = parse(&extra).unwrap();
        assert_eq!(m.runtime.native.worker_threads, Some(1));
        assert_eq!(
            m.runtime.lifecycle.drain_timeout,
            Some(std::time::Duration::from_secs(15))
        );
        assert_eq!(m.provides[0].attributes["vendor"], "zpf");
        assert_eq!(m.requires.len(), 2);
        assert_eq!(m.requires[0].cardinality, Cardinality::One);
        assert_eq!(m.requires[0].when, When::Start);
        assert_eq!(m.requires[1].cardinality, Cardinality::Many);
        assert_eq!(m.requires[1].when, When::Lazy);
        let dep = &m.dependencies["zero.tool"];
        assert!(dep.optional());
        assert_eq!(m.dep_publisher(dep), fp2());
    }

    #[test]
    fn syntax_error_has_file_name() {
        let err = Manifest::parse("schema = = 1", "a/zpf.toml").unwrap_err();
        assert_eq!(err.file, "a/zpf.toml");
        assert_eq!(err.field, "");
    }

    #[test]
    fn rule1_rejects_unsupported_schema() {
        let text = manifest_toml("zero.agent", "1.0.0", "").replace("schema = 1", "schema = 3");
        let err = Manifest::parse(&text, "zpf.toml").unwrap_err();
        assert_eq!(err.field, "schema");
    }

    // ---- M-4：依赖简写与详细形式的错误携带真实原因与字段路径 ----

    #[test]
    fn m4_dependency_shorthand_with_bad_version_reports_real_cause() {
        let err = parse("[dependencies]\nfoo = \"not-a-version\"").unwrap_err();
        assert_eq!(err.field, "dependencies.foo");
        assert!(
            err.message.contains("not-a-version") || err.message.contains("unexpected"),
            "{err}"
        );
        assert!(!err.message.contains("did not match any variant"), "{err}");
    }

    #[test]
    fn m4_dependency_detail_missing_version_reports_missing_field() {
        let err = parse("[dependencies]\nfoo = { publisher = \"me\" }").unwrap_err();
        assert!(err.field.starts_with("dependencies.foo"), "{err}");
        assert!(err.message.contains("version"), "{err}");
        assert!(!err.message.contains("did not match any variant"), "{err}");
    }

    #[test]
    fn m4_dependency_detail_with_bad_version_points_at_the_version_field() {
        let err = parse("[contracts]\nfoo = { version = \"???\" }").unwrap_err();
        assert!(err.field.starts_with("contracts.foo"), "{err}");
        assert!(!err.message.contains("did not match any variant"), "{err}");
    }

    #[test]
    fn m4_dependency_of_wrong_type_is_described() {
        let err = parse("[dependencies]\nfoo = 3").unwrap_err();
        assert_eq!(err.field, "dependencies.foo");
        assert!(err.message.contains("期望版本要求字符串或表"), "{err}");
    }

    #[test]
    fn m4_valid_dependency_forms_still_parse() {
        let m =
            parse("[dependencies]\na = \"^1\"\nb = { version = \"^2\", optional = true }").unwrap();
        assert_eq!(m.dependencies["a"].req().to_string(), "^1");
        assert!(m.dependencies["b"].optional());
    }

    // ---- M-5：结构固定的表拒绝未知字段，透传段保持宽松 ----

    /// 把 `from` 替换成 `to` 后解析，用来在固定的表里插入拼错的字段。
    fn parse_replacing(from: &str, to: &str, extra: &str) -> Result<Manifest, ConfigError> {
        let text = manifest_toml("zero.agent", "1.0.0", extra).replacen(from, to, 1);
        assert!(text.contains(to), "替换没有生效: {from}");
        Manifest::parse(&text, "zpf.toml")
    }

    fn assert_unknown_field(err: &ConfigError, field_prefix: &str, name: &str) {
        assert!(
            err.field.starts_with(field_prefix),
            "字段路径应以 `{field_prefix}` 开头: {err}"
        );
        assert!(err.message.contains("unknown field"), "{err}");
        assert!(err.message.contains(name), "{err}");
    }

    #[test]
    fn m5_plugin_section_rejects_unknown_field() {
        let err = parse_replacing("[plugin]\n", "[plugin]\nnme = \"x\"\n", "").unwrap_err();
        assert_unknown_field(&err, "plugin", "nme");
    }

    #[test]
    fn m5_top_level_rejects_unknown_field() {
        let err = parse("[plugn]\nname = \"x\"").unwrap_err();
        assert_unknown_field(&err, "", "plugn");
    }

    #[test]
    fn m5_runtime_rejects_unknown_field() {
        let err = parse_replacing(
            "loader = \"native\"",
            "loader = \"native\"\nunload_save = true",
            "",
        )
        .unwrap_err();
        assert_unknown_field(&err, "runtime", "unload_save");
    }

    #[test]
    fn m5_runtime_native_rejects_unknown_field() {
        let err = parse("[runtime.native]\nworker_thread = 1").unwrap_err();
        assert_unknown_field(&err, "runtime.native", "worker_thread");
    }

    #[test]
    fn m5_runtime_lifecycle_rejects_unknown_field() {
        let err = parse("[runtime.lifecycle]\ndrain_timout = \"1s\"").unwrap_err();
        assert_unknown_field(&err, "runtime.lifecycle", "drain_timout");
    }

    #[test]
    fn m5_misspelled_runtime_subtable_is_rejected() {
        // `[runtime.lifcycle]` 不是任何已知加载器的透传段，必须报错而不是被当成透传
        let err = parse("[runtime.lifcycle]\nrestart = \"never\"").unwrap_err();
        assert_unknown_field(&err, "runtime", "lifcycle");
    }

    #[test]
    fn m5_runtime_loader_tables_are_passthrough() {
        let m = parse(
            "[runtime.wasm]\nmax_memory = \"64MiB\"\nanything = [1, 2]\n[runtime.js]\nengines = [\"deno>=2\"]\n[runtime.proc]\nwhatever = { nested = true }",
        )
        .unwrap();
        assert_eq!(m.runtime.loader_options.len(), 3);
        assert_eq!(
            m.runtime.loader_options["wasm"]["max_memory"].as_str(),
            Some("64MiB")
        );
    }

    #[test]
    fn m5_contract_section_rejects_unknown_field() {
        let err = parse("[contract]\nwit_package = \"a:b\"\nfile = [\"x.wit\"]").unwrap_err();
        assert_unknown_field(&err, "contract", "file");
    }

    #[test]
    fn m5_config_section_rejects_unknown_field() {
        let err = parse("[config]\nschem = \"c.json\"").unwrap_err();
        assert_unknown_field(&err, "config", "schem");
    }

    #[test]
    fn m5_dependency_detail_rejects_unknown_field() {
        let err = parse("[dependencies]\nfoo = { version = \"^1\", optionl = true }").unwrap_err();
        assert_unknown_field(&err, "dependencies.foo", "optionl");

        let err = parse("[contracts]\nfoo = { version = \"^1\", publishr = \"x\" }").unwrap_err();
        assert_unknown_field(&err, "contracts.foo", "publishr");
    }

    #[test]
    fn m5_provides_and_requires_reject_unknown_field() {
        let err =
            parse("[[provides]]\ninterface = \"zero.agent/a@1.0.0\"\nattribute = {}").unwrap_err();
        assert_unknown_field(&err, "provides[0]", "attribute");

        let err =
            parse("[[requires]]\ninterface = \"zpf.kernel/registry@^1\"\ncardinalty = \"many\"")
                .unwrap_err();
        assert_unknown_field(&err, "requires[0]", "cardinalty");
    }

    #[test]
    fn m5_free_form_tables_stay_open() {
        // [permissions] 的键由 M4 的权限模型定义，[provides].attributes 是任意字符串表
        let m = parse(
            "[permissions]\nanything = [\"x\"]\n[[provides]]\ninterface = \"zero.agent/a@1.0.0\"\nattributes = { whatever = \"v\" }",
        )
        .unwrap();
        assert!(m.permissions.contains_key("anything"));
        assert_eq!(m.provides[0].attributes["whatever"], "v");
    }

    #[test]
    fn rejects_bad_plugin_name() {
        let text = manifest_toml("Zero.Agent", "1.0.0", "");
        let err = Manifest::parse(&text, "zpf.toml").unwrap_err();
        assert_eq!(err.field, "plugin.name");
    }

    #[test]
    fn rejects_bad_publisher() {
        let text = manifest_toml("zero.agent", "1.0.0", "").replace(&fp(), "ed25519:xyz");
        let err = Manifest::parse(&text, "zpf.toml").unwrap_err();
        assert_eq!(err.field, "plugin.publisher");
    }

    #[test]
    fn rule3_provides_of_foreign_package_is_rejected() {
        let err = parse("[[provides]]\ninterface = \"other.pkg/svc@1.0.0\"").unwrap_err();
        assert_eq!(err.field, "provides[0].interface");
    }

    #[test]
    fn rule3_provides_must_be_exact_version() {
        let err = parse("[[provides]]\ninterface = \"zero.agent/session@^1\"").unwrap_err();
        assert_eq!(err.field, "provides[0].interface");
    }

    #[test]
    fn rule3_requires_of_undeclared_package_is_rejected() {
        let err = parse("[[requires]]\ninterface = \"zero.llm/chat@^1\"").unwrap_err();
        assert_eq!(err.field, "requires[0].interface");
    }

    #[test]
    fn rule3_requires_of_declared_contract_or_dependency_is_ok() {
        assert!(parse(
            "[contracts]\n\"zero.llm\" = \"^1\"\n[[requires]]\ninterface = \"zero.llm/chat@^1\""
        )
        .is_ok());
        assert!(parse(
            "[dependencies]\n\"zero.llm\" = \"^1\"\n[[requires]]\ninterface = \"zero.llm/chat@^1\""
        )
        .is_ok());
    }

    #[test]
    fn requires_selector_must_be_well_formed() {
        let ok = "[[requires]]\ninterface = \"zpf.kernel/registry@^1\"\nselector = \"vendor=zpf\"";
        assert!(parse(ok).is_ok());
        let bad = "[[requires]]\ninterface = \"zpf.kernel/registry@^1\"\nselector = \"vendor\"";
        let err = parse(bad).unwrap_err();
        assert_eq!(err.field, "requires[0].selector");
    }

    #[test]
    fn rule3_kernel_meta_contracts_are_always_allowed() {
        assert!(parse("[[requires]]\ninterface = \"zpf.kernel/registry@^1\"").is_ok());
    }

    #[test]
    fn rule3_requires_of_self_package_is_ok() {
        assert!(
            parse("[[requires]]\ninterface = \"zero.agent/hook@^1\"\ncardinality = \"many\"")
                .is_ok()
        );
    }

    #[test]
    fn rejects_unknown_publisher_alias() {
        let err =
            parse("[dependencies]\n\"zero.tool\" = { version = \"^1\", publisher = \"nobody\" }")
                .unwrap_err();
        assert_eq!(err.field, "dependencies.zero.tool.publisher");
    }

    #[test]
    fn accepts_inline_fingerprint_as_dependency_publisher() {
        let extra = format!(
            "[dependencies]\n\"zero.tool\" = {{ version = \"^1\", publisher = \"{}\" }}",
            fp2()
        );
        let m = parse(&extra).unwrap();
        assert_eq!(m.dep_publisher(&m.dependencies["zero.tool"]), fp2());
    }

    #[test]
    fn rejects_dependency_on_itself() {
        let err = parse("[dependencies]\n\"zero.agent\" = \"^1\"").unwrap_err();
        assert_eq!(err.field, "dependencies.zero.agent");
        assert!(err.message.contains("不能依赖自己"), "{err}");

        // 显式写成与自己相同的发布者指纹，同样是依赖自己
        let extra = format!(
            "[dependencies]\n\"zero.agent\" = {{ version = \"^1\", publisher = \"{}\" }}",
            fp()
        );
        let err = parse(&extra).unwrap_err();
        assert_eq!(err.field, "dependencies.zero.agent");
    }

    #[test]
    fn dependency_on_same_name_from_other_publisher_is_allowed() {
        let extra = format!(
            "[dependencies]\n\"zero.agent\" = {{ version = \"^1\", publisher = \"{}\" }}",
            fp2()
        );
        let m = parse(&extra).unwrap();
        assert_eq!(m.dep_publisher(&m.dependencies["zero.agent"]), fp2());
    }

    #[test]
    fn dependency_publisher_defaults_to_own_publisher() {
        let m = parse("[dependencies]\n\"zero.tool\" = \"^1\"").unwrap();
        assert_eq!(m.dep_publisher(&m.dependencies["zero.tool"]), fp());
    }

    #[test]
    fn rule6_contract_only_package_cannot_provide_or_have_permissions() {
        let none = |extra: &str| {
            let text = manifest_toml("zero.llm", "1.0.0", extra)
                .replace("loader = \"native\"", "loader = \"none\"");
            Manifest::parse(&text, "zpf.toml")
        };
        assert!(none("").is_ok());
        let e1 = none("[[provides]]\ninterface = \"zero.llm/chat@1.0.0\"").unwrap_err();
        assert_eq!(e1.field, "provides");
        let e2 = none("[permissions]\nnet = [\"a:1\"]").unwrap_err();
        assert_eq!(e2.field, "permissions");
    }

    #[test]
    fn require_effective_min_follows_cardinality() {
        let m = parse(
            r#"
[[requires]]
interface = "zero.agent/a@^1"

[[requires]]
interface = "zero.agent/b@^1"
cardinality = "many"

[[requires]]
interface = "zero.agent/c@^1"
cardinality = "many"
min = 2
"#,
        )
        .unwrap();
        assert_eq!(m.requires[0].effective_min(), 1);
        assert_eq!(m.requires[1].effective_min(), 0);
        assert_eq!(m.requires[2].effective_min(), 2);
    }

    #[test]
    fn rule5_native_artifact_selection() {
        let m = parse("").unwrap();
        let e = m.native_artifact("aarch64-apple-darwin").unwrap_err();
        assert_eq!(e.code, ErrorCode::InvalidArgument);

        let m = parse("[runtime.native.targets]\n\"x86_64-unknown-linux-gnu\" = \"a.so\"\n\"aarch64-apple-darwin\" = \"a.dylib\"").unwrap();
        assert_eq!(
            m.native_artifact("aarch64-apple-darwin").unwrap(),
            "a.dylib"
        );
        let e = m.native_artifact("x86_64-pc-windows-msvc").unwrap_err();
        assert_eq!(e.code, ErrorCode::Incompatible);
        assert!(e.message.contains("x86_64-pc-windows-msvc"));
    }

    #[test]
    fn native_artifact_rejects_non_native_loader() {
        let text = manifest_toml("zero.agent", "1.0.0", "")
            .replace("loader = \"native\"", "loader = \"wasm\"");
        let m = Manifest::parse(&text, "zpf.toml").unwrap();
        let e = m.native_artifact("aarch64-apple-darwin").unwrap_err();
        assert_eq!(e.code, ErrorCode::InvalidArgument);
    }

    #[test]
    fn lazy_activation_manifest_validation() {
        let ok = Manifest::parse(
            &manifest_toml(
                "demo.tool",
                "1.0.0",
                r#"
[runtime.lifecycle]
activation = "lazy"

[[provides]]
interface = "demo.tool/run@1.0.0"
attributes = { category = "fs", "zpf.priority" = "10" }
"#,
            ),
            "zpf.toml",
        )
        .unwrap();
        assert_eq!(ok.runtime.lifecycle.activation, ActivationMode::Lazy);

        // 无 provides 不可声明 lazy
        let err = Manifest::parse(
            &manifest_toml(
                "demo.empty",
                "1.0.0",
                "[runtime.lifecycle]\nactivation = \"lazy\"\n",
            ),
            "zpf.toml",
        )
        .unwrap_err();
        assert_eq!(err.field, "runtime.lifecycle.activation");

        // loader = "none" 不可声明 lazy
        let none_text = manifest_toml(
            "demo.contracts",
            "1.0.0",
            "[runtime.lifecycle]\nactivation = \"lazy\"\n",
        )
        .replace("loader = \"native\"", "loader = \"none\"");
        let err = Manifest::parse(&none_text, "zpf.toml").unwrap_err();
        assert_eq!(err.field, "runtime.lifecycle.activation");

        // 提供 zpf.kernel/loader 的插件不可声明 lazy
        let err = Manifest::parse(
            &manifest_toml(
                "demo.loader",
                "1.0.0",
                r#"
[runtime.lifecycle]
activation = "lazy"

[[provides]]
interface = "zpf.kernel/loader@1.0.0"
attributes = { kind = "wasm" }
"#,
            ),
            "zpf.toml",
        )
        .unwrap_err();
        assert_eq!(err.field, "runtime.lifecycle.activation");

        // 静态属性含非法保留键
        let err = Manifest::parse(
            &manifest_toml(
                "demo.badattr",
                "1.0.0",
                r#"
[runtime.lifecycle]
activation = "lazy"

[[provides]]
interface = "demo.badattr/run@1.0.0"
attributes = { "zpf.provider" = "spoof" }
"#,
            ),
            "zpf.toml",
        )
        .unwrap_err();
        assert_eq!(err.field, "provides[0].attributes.zpf.provider");
    }

    #[test]
    fn parses_and_validates_hook_points_hooks_extension_points_and_contributes() {
        let raw = r#"
schema = 2

[plugin]
name = "demo.guard"
version = "1.0.0"
origin = "local:demo-guard"

[runtime]
loader = "native"

[[hook_points]]
id = "demo.guard.pre"
mode = "gate"
payload = "demo:hooks/types.pre-payload"
matcher_field = "tool"
timeout = "15s"
fail = "closed"
aliases = ["legacy:PreTool"]
doc = "前置拦截"

[[hooks]]
point = "demo.guard.pre"
handler = "check-shell"
matcher = "bash|sh"
priority = 50
timeout = "5s"
filter = { env = "prod" }

[[extension_points]]
id = "demo.guard.rule"
schema = "{\"type\":\"object\"}"
doc = "规则扩展点"

[[contributes]]
point = "demo.guard.rule"
descriptor = { name = "no-rm-rf" }
"#;
        let m = Manifest::parse(raw, "zpf.toml").expect("新段应合法解析");
        assert_eq!(m.hook_points.len(), 1);
        assert_eq!(m.hook_points[0].timeout, Some(Duration::from_secs(15)));
        assert_eq!(m.hook_points[0].mode, HookModeDecl::Gate);
        assert_eq!(m.hook_points[0].fail, FailPolicyDecl::Closed);
        assert_eq!(m.hooks.len(), 1);
        assert_eq!(m.hooks[0].priority, 50);
        assert_eq!(m.hooks[0].timeout, Some(Duration::from_secs(5)));
        assert_eq!(m.hooks[0].filter["env"], "prod");
        assert_eq!(m.extension_points.len(), 1);
        assert_eq!(m.contributes.len(), 1);
        assert_eq!(m.contributes[0].point, "demo.guard.rule");

        // 非法正则必须在静态校验期拒绝
        let bad_regex = raw.replace("bash|sh", "[unclosed");
        let err = Manifest::parse(&bad_regex, "zpf.toml").unwrap_err();
        assert_eq!(err.field, "hooks[0].matcher");
    }

    #[test]
    fn contributes_accepts_legacy_table_shorthand() {
        let raw = r#"
schema = 2

[plugin]
name = "demo.legacy"
version = "1.0.0"
origin = "local:demo-legacy"

[runtime]
loader = "native"

[contributes]
tools = ["tool-a", "tool-b"]
settings = "./settings.schema.json"
"demo.rule" = { name = "no-rm-rf" }
"#;
        let m = Manifest::parse(raw, "zpf.toml").expect("表简写应兼容解析");
        assert_eq!(m.contributes.len(), 4);
        assert_eq!(
            m.contributes.iter().filter(|c| c.point == "tools").count(),
            2
        );
        assert!(m
            .contributes
            .iter()
            .any(|c| c.point == "settings"
                && c.descriptor.as_str() == Some("./settings.schema.json")));
        assert!(m.contributes.iter().any(|c| c.point == "demo.rule"
            && c.descriptor.get("name").and_then(toml::Value::as_str) == Some("no-rm-rf")));

        // 既不是数组也不是表时报错（置于顶层，避免落入 [runtime] 段）
        let bad = raw
            .replace(
                "schema = 2\n",
                "schema = 2\ncontributes = \"invalid\"\n",
            )
            .replace(
                "\n[contributes]\ntools = [\"tool-a\", \"tool-b\"]\nsettings = \"./settings.schema.json\"\n\"demo.rule\" = { name = \"no-rm-rf\" }\n",
                "",
            );
        assert_eq!(
            Manifest::parse(&bad, "zpf.toml").unwrap_err().field,
            "contributes"
        );
    }

    #[test]
    fn validates_hook_extension_and_lazy_rules() {
        let base = |extra: &str| {
            format!(
                r#"
schema = 2

[plugin]
name = "demo.rules"
version = "1.0.0"
origin = "local:demo-rules"

[runtime]
loader = "native"
{extra}
"#
            )
        };

        // ContractOnly 禁止声明四个新段
        let none = |extra: &str| base(extra).replace("loader = \"native\"", "loader = \"none\"");
        for (extra, field) in [
            (
                "[[hook_points]]\nid = \"demo.ev\"\nmode = \"observe\"",
                "hook_points",
            ),
            (
                "[[hooks]]\npoint = \"demo.ev\"\nhandler = \"on-ev\"",
                "hooks",
            ),
            (
                "[[extension_points]]\nid = \"demo.slot\"",
                "extension_points",
            ),
            (
                "[[contributes]]\npoint = \"demo.slot\"\ndescriptor = { k = \"v\" }",
                "contributes",
            ),
        ] {
            let err = Manifest::parse(&none(extra), "zpf.toml").unwrap_err();
            assert_eq!(err.field, field, "loader=none 应拒绝 {field}");
        }

        // Lazy 放宽：纯 Hook 订阅插件允许启用 lazy
        let lazy_hook = Manifest::parse(
            &base(
                r#"
[runtime.lifecycle]
activation = "lazy"

[[hooks]]
point = "demo.ev"
handler = "on-ev"
"#,
            ),
            "zpf.toml",
        )
        .expect("纯 Hook 订阅插件应允许 lazy 激活");
        assert_eq!(lazy_hook.runtime.lifecycle.activation, ActivationMode::Lazy);

        // hook_points.id 非法字符、首尾空白、空段、通配符
        for bad_id in [
            "", " demo.ev", "demo.ev ", "Demo.ev", "demo..ev", ".demo", "demo.", "demo.*",
            "demo.>", "demo.#", "demo:ev",
        ] {
            let text = base(&format!(
                "[[hook_points]]\nid = \"{bad_id}\"\nmode = \"observe\""
            ));
            let err = Manifest::parse(&text, "zpf.toml").unwrap_err();
            assert_eq!(err.field, "hook_points[0].id", "应拒绝非法 id: {bad_id}");
        }

        // aliases 不可为空、首尾空白、含通配符，不可与 id 重复
        for bad_alias in [
            " ",
            " legacy.ev",
            "legacy.ev ",
            "legacy.*",
            "legacy.>",
            "legacy.#",
            "demo.ev",
        ] {
            let err = Manifest::parse(
                &base(&format!(
                    "[[hook_points]]\nid = \"demo.ev\"\nmode = \"observe\"\naliases = [\"{bad_alias}\"]"
                )),
                "zpf.toml",
            )
            .unwrap_err();
            assert_eq!(
                err.field, "hook_points[0].aliases[0]",
                "应拒绝非法 alias: {bad_alias}"
            );
        }

        // 同清单内 hook_points 的 id / aliases 重名冲突
        let err = Manifest::parse(
            &base(
                "[[hook_points]]\nid = \"demo.ev\"\nmode = \"observe\"\n[[hook_points]]\nid = \"demo.ev\"\nmode = \"gate\"",
            ),
            "zpf.toml",
        )
        .unwrap_err();
        assert_eq!(err.field, "hook_points[1].id");

        let err = Manifest::parse(
            &base(
                "[[hook_points]]\nid = \"demo.ev\"\nmode = \"observe\"\naliases = [\"dup.alias\", \"dup.alias\"]",
            ),
            "zpf.toml",
        )
        .unwrap_err();
        assert_eq!(err.field, "hook_points[0].aliases[1]");

        let err = Manifest::parse(
            &base(
                "[[hook_points]]\nid = \"demo.ev\"\nmode = \"observe\"\naliases = [\"shared.name\"]\n[[hook_points]]\nid = \"shared.name\"\nmode = \"collect\"",
            ),
            "zpf.toml",
        )
        .unwrap_err();
        assert_eq!(err.field, "hook_points[1].id");

        let err = Manifest::parse(
            &base(
                "[[hook_points]]\nid = \"demo.ev\"\nmode = \"observe\"\n[[hook_points]]\nid = \"demo.other\"\nmode = \"collect\"\naliases = [\"demo.ev\"]",
            ),
            "zpf.toml",
        )
        .unwrap_err();
        assert_eq!(err.field, "hook_points[1].aliases[0]");

        // hooks.point / handler、extension_points.id、contributes.point 非空与边界
        let err = Manifest::parse(
            &base("[[hooks]]\npoint = \"\"\nhandler = \"on-ev\""),
            "zpf.toml",
        )
        .unwrap_err();
        assert_eq!(err.field, "hooks[0].point");

        let err = Manifest::parse(
            &base("[[hooks]]\npoint = \"demo.ev\"\nhandler = \"  \""),
            "zpf.toml",
        )
        .unwrap_err();
        assert_eq!(err.field, "hooks[0].handler");

        for bad_ep in ["", " demo.slot", "demo.slot "] {
            let err = Manifest::parse(
                &base(&format!("[[extension_points]]\nid = \"{bad_ep}\"")),
                "zpf.toml",
            )
            .unwrap_err();
            assert_eq!(
                err.field, "extension_points[0].id",
                "应拒绝非法 extension_point: {bad_ep}"
            );
        }

        let err = Manifest::parse(
            &base("[[extension_points]]\nid = \"demo.slot\"\n[[extension_points]]\nid = \"demo.slot\""),
            "zpf.toml",
        )
        .unwrap_err();
        assert_eq!(err.field, "extension_points[1].id");

        let err = Manifest::parse(
            &base("[[contributes]]\npoint = \"\"\ndescriptor = { a = 1 }"),
            "zpf.toml",
        )
        .unwrap_err();
        assert_eq!(err.field, "contributes[0].point");

        // hooks 默认优先级为 100
        let m = Manifest::parse(
            &base("[[hooks]]\npoint = \"demo.ev\"\nhandler = \"on-ev\""),
            "zpf.toml",
        )
        .unwrap();
        assert_eq!(m.hooks[0].priority, 100);
    }
}
