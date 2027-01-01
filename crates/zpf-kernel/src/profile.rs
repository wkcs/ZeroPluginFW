//! 应用配置 `zpf.app.toml`：一个应用 = 一组插件 + 配置 + 权限授予。
//!
//! M1 限制：`[sources].catalogs` 只支持 `dir:` 本地目录；`trust` 只解析，信任级别尚未实现。
//! `[grants]` 在装入 wasm、js、proc 时生效；native 插件的权限仍然只是声明。

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use semver::VersionReq;
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};

use crate::error::{parse_toml, ConfigError};
use crate::ids::{
    short_fingerprint, validate_plugin_name, validate_publisher, validate_short_fingerprint,
    InterfaceReq,
};
use crate::manifest::SUPPORTED_SCHEMA;
use crate::slot::{
    PluginLimits, DEFAULT_CALL_DEADLINE, DEFAULT_MAX_INFLIGHT, DEFAULT_MAX_OPEN_STREAMS,
    DEFAULT_MAX_PAYLOAD_SIZE,
};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppProfile {
    pub schema: u32,
    #[serde(default)]
    pub include: Vec<String>,
    pub app: AppSection,
    #[serde(default)]
    pub publishers: BTreeMap<String, PublisherEntry>,
    #[serde(default)]
    pub sources: SourcesSection,
    #[serde(default)]
    pub plugins: BTreeMap<String, PluginEntry>,
    #[serde(default)]
    pub grants: BTreeMap<String, toml::Table>,
    #[serde(default)]
    pub limits: BTreeMap<String, PluginLimitsSection>,
    #[serde(default)]
    pub host: HostSection,
    #[serde(default)]
    pub debug: DebugSection,
    #[serde(default)]
    pub kernel: KernelSection,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppMode {
    #[default]
    Development,
    Production,
}

impl AppMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Development => "development",
            Self::Production => "production",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppSection {
    pub name: String,
    pub data_dir: Option<String>,
    pub workspace: Option<String>,
    #[serde(default)]
    pub mode: AppMode,
}

/// `[debug]` 调试配置段（03 章第 5.4 节 & ADR-010）。
///
/// 支持全局 `[debug] inspect = true` 或按插件 `[debug."<plugin>"] inspect = true`；
/// 只允许绑定 `127.0.0.1`，且生产环境（`app.mode = "production"`）直接拒绝。
#[derive(Debug, Clone, Default, Deserialize)]
pub struct DebugSection {
    #[serde(default)]
    pub inspect: bool,
    pub host: Option<String>,
    #[serde(flatten)]
    pub plugins: BTreeMap<String, PluginDebugSection>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginDebugSection {
    #[serde(default)]
    pub inspect: bool,
    pub host: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublisherEntry {
    pub key: String,
    pub trust: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourcesSection {
    #[serde(default)]
    pub catalogs: Vec<String>,
}

/// `[host]` 嵌入式宿主接口需求段（02 章第 3 节 & 07 章第 4 节）。
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostSection {
    #[serde(default)]
    pub requires: Vec<HostRequire>,
}

/// `[host].requires` 条目：可为紧凑字符串 `"pkg/iface@^1"` 或表 `{ interface = "pkg/iface@^1", publisher = "alias" }`。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostRequire {
    pub interface: String,
    pub publisher: Option<String>,
}

impl<'de> Deserialize<'de> for HostRequire {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Detailed {
            interface: String,
            publisher: Option<String>,
        }

        struct HostReqVisitor;
        impl<'de> Visitor<'de> for HostReqVisitor {
            type Value = HostRequire;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("接口范围字符串（如 `\"pkg/iface@^1\"`）或包含 `interface` 的表")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(HostRequire {
                    interface: v.to_string(),
                    publisher: None,
                })
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(HostRequire {
                    interface: v,
                    publisher: None,
                })
            }

            fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
                let detailed = Detailed::deserialize(de::value::MapAccessDeserializer::new(map))?;
                Ok(HostRequire {
                    interface: detailed.interface,
                    publisher: detailed.publisher,
                })
            }
        }

        d.deserialize_any(HostReqVisitor)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginEntry {
    pub version: VersionReq,
    pub publisher: Option<String>,
    pub config: Option<toml::Table>,
    pub loader_override: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(default)]
pub struct KernelSection {
    #[serde(with = "humantime_serde")]
    pub drain_timeout: Duration,
    pub stream_initial_credit: u32,
    #[serde(deserialize_with = "deserialize_size")]
    pub max_frame_size: u64,
    #[serde(deserialize_with = "deserialize_size")]
    pub max_payload_size: u64,
    pub max_inflight: usize,
    pub max_open_streams: usize,
    #[serde(deserialize_with = "deserialize_deadline_setting")]
    pub default_deadline: Option<Duration>,
    pub lockfile: Option<String>,
    /// 生产环境（`app.mode = "production"`）是否显式审批允许授予 `loopback.capture`（ADR-010 / ADR-021）。
    pub allow_production_loopback: bool,
}

impl Default for KernelSection {
    fn default() -> Self {
        Self {
            drain_timeout: Duration::from_secs(30),
            stream_initial_credit: 16,
            max_frame_size: 1024 * 1024,
            max_payload_size: DEFAULT_MAX_PAYLOAD_SIZE as u64,
            max_inflight: DEFAULT_MAX_INFLIGHT,
            max_open_streams: DEFAULT_MAX_OPEN_STREAMS,
            default_deadline: Some(DEFAULT_CALL_DEADLINE),
            lockfile: None,
            allow_production_loopback: false,
        }
    }
}

/// `[limits."<plugin>"]` 单插件资源限额覆盖项（07 章第 5 节）。
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginLimitsSection {
    pub max_inflight: Option<usize>,
    pub max_open_streams: Option<usize>,
    #[serde(default, deserialize_with = "deserialize_opt_size")]
    pub max_payload_size: Option<u64>,
    /// `None` = 未覆盖（继承 `[kernel]`）；`Some(None)` = `"none"`（无默认超时）；`Some(Some(d))` = 指定默认超时。
    #[serde(default, deserialize_with = "deserialize_opt_deadline_setting")]
    pub default_deadline: Option<Option<Duration>>,
    /// 进程外插件内存上限（如 `"512MiB"`），供进程沙箱读取。
    #[serde(default, deserialize_with = "deserialize_opt_size")]
    pub memory_limit: Option<u64>,
}

/// 解析 `1MiB`、`64B`、`1024` 这类大小写法，返回字节数。
pub fn parse_size(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (number, unit) = s.split_at(split);
    let n: u64 = number.parse().map_err(|_| format!("无效的大小 `{s}`"))?;
    let multiplier: u64 = match unit.trim() {
        "" | "B" => 1,
        "KiB" => 1 << 10,
        "MiB" => 1 << 20,
        "GiB" => 1 << 30,
        other => return Err(format!("未知的大小单位 `{other}`")),
    };
    n.checked_mul(multiplier)
        .ok_or_else(|| format!("大小 `{s}` 溢出"))
}

/// `max_frame_size` / `max_payload_size`：非负整数（字节数）或形如 `1MiB` 的字符串。
///
/// 手写 `Visitor`（而不是 untagged 枚举），错误才能带上真实原因。
fn deserialize_size<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    const EXPECTED: &str = "期望非负整数或形如 `1MiB` 的大小字符串";

    struct SizeVisitor;

    impl<'de> Visitor<'de> for SizeVisitor {
        type Value = u64;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("非负整数或形如 `1MiB` 的大小字符串")
        }

        fn visit_u64<E: de::Error>(self, v: u64) -> Result<u64, E> {
            Ok(v)
        }

        fn visit_i64<E: de::Error>(self, v: i64) -> Result<u64, E> {
            u64::try_from(v).map_err(|_| E::custom(format!("大小必须非负，实际是 {v}")))
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<u64, E> {
            parse_size(v).map_err(E::custom)
        }

        fn visit_bool<E: de::Error>(self, _: bool) -> Result<u64, E> {
            Err(E::custom(format!("{EXPECTED}，实际是布尔值")))
        }

        fn visit_f64<E: de::Error>(self, _: f64) -> Result<u64, E> {
            Err(E::custom(format!("{EXPECTED}，实际是浮点数")))
        }

        fn visit_seq<A: SeqAccess<'de>>(self, _: A) -> Result<u64, A::Error> {
            Err(de::Error::custom(format!("{EXPECTED}，实际是数组")))
        }

        fn visit_map<A: MapAccess<'de>>(self, _: A) -> Result<u64, A::Error> {
            Err(de::Error::custom(format!("{EXPECTED}，实际是表")))
        }
    }

    d.deserialize_any(SizeVisitor)
}

fn deserialize_opt_size<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    struct OptSizeVisitor;

    impl<'de> Visitor<'de> for OptSizeVisitor {
        type Value = Option<u64>;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("非负整数或形如 `1MiB` 的大小字符串")
        }

        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D2: Deserializer<'de>>(self, d: D2) -> Result<Self::Value, D2::Error> {
            deserialize_size(d).map(Some)
        }
    }

    d.deserialize_option(OptSizeVisitor)
}

fn parse_deadline_setting(raw: &str) -> Result<Option<Duration>, String> {
    let trimmed = raw.trim();
    if trimmed == "none" {
        return Ok(None);
    }
    humantime_serde::re::humantime::parse_duration(trimmed)
        .map(Some)
        .map_err(|e| format!("无效的时长 `{raw}`（可填 `\"60s\"` 或 `\"none\"`）: {e}"))
}

fn deserialize_deadline_setting<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<Duration>, D::Error> {
    let s = String::deserialize(d)?;
    parse_deadline_setting(&s).map_err(de::Error::custom)
}

fn deserialize_opt_deadline_setting<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<Option<Duration>>, D::Error> {
    let opt = Option::<String>::deserialize(d)?;
    match opt {
        None => Ok(None),
        Some(s) => parse_deadline_setting(&s)
            .map(Some)
            .map_err(de::Error::custom),
    }
}

/// `[plugins]` 中的键：`名称` 或 `名称#短指纹`。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginKey {
    pub name: String,
    pub short_fp: Option<String>,
}

pub fn parse_plugin_key(key: &str) -> Result<PluginKey, String> {
    match key.split_once('#') {
        Some((name, short)) => {
            validate_plugin_name(name)?;
            validate_short_fingerprint(short)?;
            Ok(PluginKey {
                name: name.to_string(),
                short_fp: Some(short.to_string()),
            })
        }
        None => {
            validate_plugin_name(key)?;
            Ok(PluginKey {
                name: key.to_string(),
                short_fp: None,
            })
        }
    }
}

/// 应用配置中的一项插件请求，发布者已经解析成完整指纹。
#[derive(Debug, Clone)]
pub struct PluginRequest {
    pub name: String,
    pub short_fp: Option<String>,
    pub publisher: String,
    pub req: VersionReq,
    pub config: Option<toml::Table>,
    pub loader_override: Option<String>,
}

impl AppProfile {
    pub fn parse(text: &str, file: &str) -> Result<Self, ConfigError> {
        let profile: AppProfile = parse_toml(text, file)?;
        profile.validate(file)?;
        Ok(profile)
    }

    pub fn validate(&self, file: &str) -> Result<(), ConfigError> {
        let err = |field: &str, message: String| ConfigError::new(file, field, message);

        if self.schema != SUPPORTED_SCHEMA {
            return Err(err(
                "schema",
                format!(
                    "不支持的应用配置版本 {}，内核支持 {}",
                    self.schema, SUPPORTED_SCHEMA
                ),
            ));
        }
        for (alias, entry) in &self.publishers {
            validate_publisher(&entry.key)
                .map_err(|m| err(&format!("publishers.{alias}.key"), m))?;
        }
        for (i, catalog) in self.sources.catalogs.iter().enumerate() {
            let valid_scheme = [
                "dir:",
                "file:",
                "http://",
                "https://",
                "git+https://",
                "git+ssh://",
                "git+file://",
                "oci://",
            ]
            .iter()
            .any(|p| catalog.starts_with(p));
            if !valid_scheme {
                return Err(err(
                    &format!("sources.catalogs[{i}]"),
                    format!("不支持的目录清单来源协议 `{catalog}`（允许 dir:、file:、http(s)://、git+、oci://）"),
                ));
            }
        }
        if self.kernel.stream_initial_credit == 0 {
            return Err(err(
                "kernel.stream_initial_credit",
                "必须大于 0，否则流无法发送任何帧".into(),
            ));
        }
        if self.kernel.max_frame_size == 0 {
            return Err(err(
                "kernel.max_frame_size",
                "必须大于 0，否则流无法发送任何帧".into(),
            ));
        }
        if self.kernel.max_payload_size == 0 {
            return Err(err(
                "kernel.max_payload_size",
                "必须大于 0，否则无法发起任何一元调用".into(),
            ));
        }
        if self.kernel.max_inflight == 0 {
            return Err(err("kernel.max_inflight", "必须大于 0".into()));
        }
        if self.kernel.max_open_streams == 0 {
            return Err(err("kernel.max_open_streams", "必须大于 0".into()));
        }
        if self.kernel.default_deadline.is_some_and(|d| d.is_zero()) {
            return Err(err(
                "kernel.default_deadline",
                "必须大于 0（若无需默认超时请写 `\"none\"`）".into(),
            ));
        }
        for key in self.grants.keys() {
            parse_plugin_key(key).map_err(|m| err(&format!("grants.{key}"), m))?;
        }
        if self.app.mode == AppMode::Production && !self.kernel.allow_production_loopback {
            for (plugin_key, grant_table) in &self.grants {
                if crate::grants::has_named_perm(grant_table, "loopback", "capture") {
                    return Err(err(
                        &format!("grants.{plugin_key}"),
                        "生产环境（app.mode = \"production\"）禁止授予 `loopback.capture` 权限，除非经单独审批并在 `[kernel]` 显式设置 `allow_production_loopback = true`（ADR-010 / ADR-021）".into(),
                    ));
                }
            }
        }
        for (key, lim) in &self.limits {
            parse_plugin_key(key).map_err(|m| err(&format!("limits.{key}"), m))?;
            if lim.max_inflight == Some(0) {
                return Err(err(
                    &format!("limits.{key}.max_inflight"),
                    "必须大于 0".into(),
                ));
            }
            if lim.max_open_streams == Some(0) {
                return Err(err(
                    &format!("limits.{key}.max_open_streams"),
                    "必须大于 0".into(),
                ));
            }
            if lim.max_payload_size == Some(0) {
                return Err(err(
                    &format!("limits.{key}.max_payload_size"),
                    "必须大于 0".into(),
                ));
            }
            if lim.memory_limit == Some(0) {
                return Err(err(
                    &format!("limits.{key}.memory_limit"),
                    "必须大于 0".into(),
                ));
            }
            if matches!(lim.default_deadline, Some(Some(d)) if d.is_zero()) {
                return Err(err(
                    &format!("limits.{key}.default_deadline"),
                    "必须大于 0（若无需默认超时请写 `\"none\"`）".into(),
                ));
            }
        }
        if let Some(host) = &self.debug.host {
            if host != "127.0.0.1" {
                return Err(err(
                    "debug.host",
                    format!("[debug] inspect 只允许绑定 127.0.0.1，拒绝 `{host}`（ADR-010）"),
                ));
            }
        }
        if self.debug.inspect && self.app.mode == AppMode::Production {
            return Err(err(
                "debug.inspect",
                "生产环境（app.mode = \"production\"）禁止开启 [debug] inspect".into(),
            ));
        }
        for (key, dbg) in &self.debug.plugins {
            parse_plugin_key(key).map_err(|m| err(&format!("debug.{key}"), m))?;
            if let Some(host) = &dbg.host {
                if host != "127.0.0.1" {
                    return Err(err(
                        &format!("debug.{key}.host"),
                        format!("[debug] inspect 只允许绑定 127.0.0.1，拒绝 `{host}`（ADR-010）"),
                    ));
                }
            }
            if dbg.inspect && self.app.mode == AppMode::Production {
                return Err(err(
                    &format!("debug.{key}.inspect"),
                    "生产环境（app.mode = \"production\"）禁止开启 [debug] inspect".into(),
                ));
            }
        }
        self.plugin_requests(file)?;
        self.resolve_host_requires(file)?;
        Ok(())
    }

    /// 解析 `[host].requires` 为 `(publisher, InterfaceReq)` 列表，供 `Kernel::host_context()` 执行查找 ACL。
    pub fn resolve_host_requires(
        &self,
        file: &str,
    ) -> Result<Vec<(String, InterfaceReq)>, ConfigError> {
        let mut out = Vec::with_capacity(self.host.requires.len());
        for (i, item) in self.host.requires.iter().enumerate() {
            let field = format!("host.requires[{i}]");
            let req = InterfaceReq::parse(&item.interface)
                .map_err(|m| ConfigError::new(file, &field, m))?;
            let publisher = if req.package == "zpf.kernel" {
                if item.publisher.is_some() {
                    return Err(ConfigError::new(
                        file,
                        format!("{field}.publisher"),
                        "内核内置包 `zpf.kernel` 无发布者公钥，不应指定 `publisher`",
                    ));
                }
                String::new()
            } else if let Some(alias_or_key) = &item.publisher {
                if let Some(entry) = self.publishers.get(alias_or_key) {
                    entry.key.clone()
                } else if validate_publisher(alias_or_key).is_ok() {
                    alias_or_key.clone()
                } else {
                    return Err(ConfigError::new(
                        file,
                        format!("{field}.publisher"),
                        format!("发布者别名 `{alias_or_key}` 未在 [publishers] 中定义"),
                    ));
                }
            } else {
                let mut it = self.publishers.values();
                match (it.next(), it.next()) {
                    (Some(only), None) => only.key.clone(),
                    (None, _) => {
                        return Err(ConfigError::new(
                            file,
                            &field,
                            "应用配置没有定义任何发布者别名，无法确定接口契约的发布者",
                        ))
                    }
                    _ => {
                        return Err(ConfigError::new(
                            file,
                            &field,
                            "存在多个发布者别名，必须通过 `{ interface = \"...\", publisher = \"<别名>\" }` 显式写明 publisher",
                        ))
                    }
                }
            };
            out.push((publisher, req));
        }
        Ok(out)
    }

    /// 判断指定插件是否启用了 `[debug] inspect = true`（短指纹精确匹配优先于仅名称匹配，最后回退全局 `debug.inspect`）。
    pub fn inspect_enabled_for(&self, name: &str, publisher: &str) -> bool {
        let short = short_fingerprint(publisher);
        let mut by_name = None;
        let mut by_fingerprint = None;
        for (key, section) in &self.debug.plugins {
            let Ok(parsed) = parse_plugin_key(key) else {
                continue;
            };
            if parsed.name != name {
                continue;
            }
            match parsed.short_fp.as_deref() {
                Some(fp) if fp == short => by_fingerprint = Some(section.inspect),
                Some(_) => {}
                None => by_name = Some(section.inspect),
            }
        }
        by_fingerprint.or(by_name).unwrap_or(self.debug.inspect)
    }

    /// 查找指定插件在 `[limits]` 中匹配的覆盖配置（短指纹精确匹配优先于仅名称匹配，规则与 `[grants]` 一致）。
    pub fn limits_section_for(&self, name: &str, publisher: &str) -> Option<&PluginLimitsSection> {
        let short = short_fingerprint(publisher);
        let mut by_name = None;
        let mut by_fingerprint = None;
        for (key, section) in &self.limits {
            let Ok(parsed) = parse_plugin_key(key) else {
                continue;
            };
            if parsed.name != name {
                continue;
            }
            match parsed.short_fp.as_deref() {
                Some(fp) if fp == short => by_fingerprint = Some(section),
                Some(_) => {}
                None => by_name = Some(section),
            }
        }
        by_fingerprint.or(by_name)
    }

    /// 计算指定插件生效的 [`PluginLimits`]。
    pub fn effective_limits_for(
        &self,
        name: &str,
        publisher: &str,
        base: PluginLimits,
    ) -> Result<PluginLimits, String> {
        let Some(ov) = self.limits_section_for(name, publisher) else {
            return Ok(base);
        };
        let max_payload_size = match ov.max_payload_size {
            Some(bytes) => usize::try_from(bytes).map_err(|_| {
                format!("`limits.{name}.max_payload_size` ({bytes}) 超出平台地址范围")
            })?,
            None => base.max_payload_size,
        };
        Ok(PluginLimits {
            max_inflight: ov.max_inflight.unwrap_or(base.max_inflight),
            max_open_streams: ov.max_open_streams.unwrap_or(base.max_open_streams),
            max_payload_size,
            default_deadline: ov.default_deadline.unwrap_or(base.default_deadline),
        })
    }

    /// 把 `[plugins]` 展开成请求列表，同时校验键与发布者。
    pub fn plugin_requests(&self, file: &str) -> Result<Vec<PluginRequest>, ConfigError> {
        let mut out: Vec<PluginRequest> = Vec::with_capacity(self.plugins.len());
        // 已出现的（发布者，名称）对应的键，用于检测重复
        let mut seen: BTreeMap<(String, String), &str> = BTreeMap::new();
        for (key, entry) in &self.plugins {
            let field = format!("plugins.{key}");
            let pk = parse_plugin_key(key).map_err(|m| ConfigError::new(file, &field, m))?;
            let publisher = self
                .resolve_publisher(&pk, entry)
                .map_err(|m| ConfigError::new(file, &field, m))?;
            if let Some(first) = seen.insert((publisher.clone(), pk.name.clone()), key) {
                return Err(ConfigError::new(
                    file,
                    &field,
                    format!("与 `plugins.{first}` 重复：两者解析为同一发布者的同一插件"),
                ));
            }
            out.push(PluginRequest {
                name: pk.name,
                short_fp: pk.short_fp,
                publisher,
                req: entry.version.clone(),
                config: entry.config.clone(),
                loader_override: entry.loader_override.clone(),
            });
        }
        Ok(out)
    }

    /// 发布者解析顺序：显式别名；`名称#短指纹`；唯一的别名。
    fn resolve_publisher(&self, pk: &PluginKey, entry: &PluginEntry) -> Result<String, String> {
        if let Some(alias) = &entry.publisher {
            let key = self
                .publishers
                .get(alias)
                .map(|p| p.key.clone())
                .ok_or_else(|| format!("发布者别名 `{alias}` 未在 [publishers] 中定义"))?;
            if let Some(short) = &pk.short_fp {
                if short_fingerprint(&key) != short.as_str() {
                    return Err(format!(
                        "插件键中的短指纹 `{short}` 与发布者 `{alias}` 不一致"
                    ));
                }
            }
            return Ok(key);
        }
        if let Some(short) = &pk.short_fp {
            let matched: Vec<&PublisherEntry> = self
                .publishers
                .values()
                .filter(|p| short_fingerprint(&p.key) == short.as_str())
                .collect();
            return match matched.as_slice() {
                [one] => Ok(one.key.clone()),
                [] => Err(format!("没有发布者的短指纹是 `{short}`")),
                _ => Err(format!("短指纹 `{short}` 匹配到多个发布者")),
            };
        }
        let mut it = self.publishers.values();
        match (it.next(), it.next()) {
            (Some(only), None) => Ok(only.key.clone()),
            (None, _) => Err("应用配置没有定义任何发布者别名".into()),
            _ => Err("存在多个发布者别名，必须显式写明 publisher".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{fp, fp2};

    fn profile_text(publishers: &str, plugins: &str, extra: &str) -> String {
        format!(
            "schema = 1\n\n[app]\nname = \"demo\"\n\n[publishers]\n{publishers}\n\n[plugins]\n{plugins}\n\n{extra}\n"
        )
    }

    fn one_publisher() -> String {
        format!("zero = {{ key = \"{}\", trust = \"full\" }}", fp())
    }

    #[test]
    fn parse_size_units() {
        assert_eq!(parse_size("1024").unwrap(), 1024);
        assert_eq!(parse_size("64B").unwrap(), 64);
        assert_eq!(parse_size("1KiB").unwrap(), 1024);
        assert_eq!(parse_size("1MiB").unwrap(), 1024 * 1024);
        assert_eq!(parse_size("2 GiB").unwrap(), 2 * 1024 * 1024 * 1024);
        assert!(parse_size("1XB").is_err());
        assert!(parse_size("MiB").is_err());
        assert!(parse_size("").is_err());
    }

    #[test]
    fn full_profile_parses_with_values() {
        let text = format!(
            r#"
schema = 1

[app]
name = "demo-agent"
data_dir = "./.zpf"
workspace = "."

[publishers]
zero = {{ key = "{}", trust = "full" }}

[sources]
catalogs = ["dir:./plugins"]

[plugins]
"zero.agent" = {{ version = "^1", config = {{ max_turns = 32 }} }}

[grants."zero.agent"]
net = ["a:1"]

[kernel]
drain_timeout = "10s"
stream_initial_credit = 8
max_frame_size = "2MiB"
"#,
            fp()
        );
        let p = AppProfile::parse(&text, "zpf.app.toml").unwrap();
        assert_eq!(p.app.name, "demo-agent");
        assert_eq!(p.sources.catalogs, vec!["dir:./plugins".to_string()]);
        assert_eq!(p.kernel.drain_timeout, std::time::Duration::from_secs(10));
        assert_eq!(p.kernel.stream_initial_credit, 8);
        assert_eq!(p.kernel.max_frame_size, 2 * 1024 * 1024);
        let reqs = p.plugin_requests("zpf.app.toml").unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].name, "zero.agent");
        assert_eq!(reqs[0].publisher, fp());
        assert!(reqs[0].config.as_ref().unwrap().contains_key("max_turns"));
    }

    #[test]
    fn kernel_section_defaults() {
        let text = profile_text(&one_publisher(), "", "");
        let p = AppProfile::parse(&text, "zpf.app.toml").unwrap();
        assert_eq!(p.kernel.drain_timeout, std::time::Duration::from_secs(30));
        assert_eq!(p.kernel.stream_initial_credit, 16);
        assert_eq!(p.kernel.max_frame_size, 1024 * 1024);
        assert!(p.sources.catalogs.is_empty());
    }

    // ---- M-4：max_frame_size 的错误携带真实原因与字段路径 ----

    fn parse_kernel(body: &str) -> Result<AppProfile, ConfigError> {
        let text = profile_text(&one_publisher(), "", &format!("[kernel]\n{body}"));
        AppProfile::parse(&text, "zpf.app.toml")
    }

    #[test]
    fn m4_unknown_size_unit_reports_field_and_cause() {
        let err = parse_kernel("max_frame_size = \"2 parsecs\"").unwrap_err();
        assert_eq!(err.field, "kernel.max_frame_size");
        assert!(err.message.contains("未知的大小单位"), "{err}");
        assert!(!err.message.contains("did not match any variant"), "{err}");
    }

    #[test]
    fn m4_size_of_wrong_type_is_described() {
        let err = parse_kernel("max_frame_size = true").unwrap_err();
        assert_eq!(err.field, "kernel.max_frame_size");
        assert!(err.message.contains("期望非负整数或形如"), "{err}");
    }

    #[test]
    fn m4_negative_size_is_rejected_with_reason() {
        let err = parse_kernel("max_frame_size = -1").unwrap_err();
        assert_eq!(err.field, "kernel.max_frame_size");
        assert!(err.message.contains("非负"), "{err}");
    }

    #[test]
    fn m4_integer_and_string_sizes_still_parse() {
        assert_eq!(
            parse_kernel("max_frame_size = 4096")
                .unwrap()
                .kernel
                .max_frame_size,
            4096
        );
        assert_eq!(
            parse_kernel("max_frame_size = \"3KiB\"")
                .unwrap()
                .kernel
                .max_frame_size,
            3072
        );
    }

    #[test]
    fn m4_syntax_error_keeps_empty_field_and_location() {
        let err = AppProfile::parse("schema = = 1", "zpf.app.toml").unwrap_err();
        assert_eq!(err.field, "");
        assert!(err.message.contains("line 1"), "{err}");
    }

    // ---- M-5：结构固定的表拒绝未知字段，透传段保持宽松 ----

    fn assert_unknown_field(err: &ConfigError, field_prefix: &str, name: &str) {
        assert!(
            err.field.starts_with(field_prefix),
            "字段路径应以 `{field_prefix}` 开头: {err}"
        );
        assert!(err.message.contains("unknown field"), "{err}");
        assert!(err.message.contains(name), "{err}");
    }

    #[test]
    fn m5_kernel_section_rejects_unknown_field() {
        let err = parse_kernel("drain_timout = \"1s\"").unwrap_err();
        // 路径带上拼错的键本身，直接指向出错的位置
        assert_eq!(err.field, "kernel.drain_timout");
        assert_unknown_field(&err, "kernel", "drain_timout");
    }

    #[test]
    fn m5_app_section_rejects_unknown_field() {
        let text = profile_text(&one_publisher(), "", "")
            .replace("name = \"demo\"", "name = \"demo\"\nnam = \"x\"");
        let err = AppProfile::parse(&text, "zpf.app.toml").unwrap_err();
        assert_unknown_field(&err, "app", "nam");
    }

    #[test]
    fn m5_sources_section_rejects_unknown_field() {
        let text = profile_text(&one_publisher(), "", "[sources]\ncatalog = [\"dir:./p\"]");
        let err = AppProfile::parse(&text, "zpf.app.toml").unwrap_err();
        assert_unknown_field(&err, "sources", "catalog");
    }

    #[test]
    fn m5_publisher_entry_rejects_unknown_field() {
        let pubs = format!("zero = {{ key = \"{}\", trus = \"full\" }}", fp());
        let text = profile_text(&pubs, "", "");
        let err = AppProfile::parse(&text, "zpf.app.toml").unwrap_err();
        assert_unknown_field(&err, "publishers.zero", "trus");
    }

    #[test]
    fn m5_plugin_entry_rejects_unknown_field() {
        let text = profile_text(
            &one_publisher(),
            "\"zero.agent\" = { version = \"^1\", confg = {} }",
            "",
        );
        let err = AppProfile::parse(&text, "zpf.app.toml").unwrap_err();
        assert_unknown_field(&err, "plugins", "confg");
    }

    #[test]
    fn m5_plugin_config_table_accepts_arbitrary_keys() {
        let text = profile_text(
            &one_publisher(),
            "\"zero.agent\" = { version = \"^1\", config = { anything = 1, nested = { deep = [true] }, \"odd key\" = \"v\" } }",
            "",
        );
        let p = AppProfile::parse(&text, "zpf.app.toml").unwrap();
        let cfg = p.plugin_requests("f").unwrap().remove(0).config.unwrap();
        assert_eq!(cfg["anything"].as_integer(), Some(1));
        assert!(cfg.contains_key("nested") && cfg.contains_key("odd key"));
    }

    #[test]
    fn m5_top_level_still_accepts_documented_host_section() {
        let text = profile_text(
            &one_publisher(),
            "",
            "[host]\nrequires = [\"zero.sdk.agent/api@^1\", \"zpf.kernel/lifecycle@^1\"]",
        );
        let p = AppProfile::parse(&text, "zpf.app.toml").unwrap();
        let reqs = p.resolve_host_requires("zpf.app.toml").unwrap();
        assert_eq!(reqs.len(), 2);
        assert_eq!(reqs[0].0, fp());
        assert_eq!(reqs[1].0, "");
    }

    #[test]
    fn m5_top_level_rejects_unknown_section_and_host_unknown_fields() {
        let bad_top = profile_text(&one_publisher(), "", "[unknown_section]\nfoo = 1");
        let err = AppProfile::parse(&bad_top, "zpf.app.toml").unwrap_err();
        assert_unknown_field(&err, "unknown_section", "unknown_section");

        let bad_host = profile_text(&one_publisher(), "", "[host]\nrequire = [\"a.b/c@^1\"]");
        let err2 = AppProfile::parse(&bad_host, "zpf.app.toml").unwrap_err();
        assert_unknown_field(&err2, "host", "require");

        let bad_item = profile_text(
            &one_publisher(),
            "",
            "[host]\nrequires = [{ interface = \"a.b/c@^1\", publishe = \"zero\" }]",
        );
        let err3 = AppProfile::parse(&bad_item, "zpf.app.toml").unwrap_err();
        assert_unknown_field(&err3, "host.requires", "publishe");
    }

    #[test]
    fn m5_grants_tables_accept_arbitrary_keys() {
        let text = profile_text(
            &one_publisher(),
            "",
            "[grants.\"zero.agent\"]\nfuture-permission = [\"x\"]",
        );
        assert!(AppProfile::parse(&text, "zpf.app.toml").is_ok());
    }

    #[test]
    fn rejects_unsupported_schema() {
        let text = profile_text(&one_publisher(), "", "").replace("schema = 1", "schema = 9");
        let err = AppProfile::parse(&text, "zpf.app.toml").unwrap_err();
        assert_eq!(err.field, "schema");
    }

    #[test]
    fn validates_supported_and_rejects_unknown_catalog_schemes() {
        for ok_spec in [
            "dir:./plugins",
            "file:./bundle.zpk",
            "http://127.0.0.1:8080/catalog.toml",
            "https://example.intra/catalog.toml",
            "git+https://git.example.intra/repo#v1.0.0",
            "git+file:///tmp/repo#v1.0.0",
            "oci://registry.intra/ns/pkg:1.0.0",
        ] {
            let text = profile_text(
                &one_publisher(),
                "",
                &format!("[sources]\ncatalogs = [{ok_spec:?}]"),
            );
            assert!(
                AppProfile::parse(&text, "zpf.app.toml").is_ok(),
                "{ok_spec} should be accepted"
            );
        }

        let bad = profile_text(
            &one_publisher(),
            "",
            "[sources]\ncatalogs = [\"ftp://example.intra/catalog.toml\"]",
        );
        let err = AppProfile::parse(&bad, "zpf.app.toml").unwrap_err();
        assert_eq!(err.field, "sources.catalogs[0]");
    }

    #[test]
    fn rejects_zero_initial_credit() {
        let text = profile_text(&one_publisher(), "", "[kernel]\nstream_initial_credit = 0");
        let err = AppProfile::parse(&text, "zpf.app.toml").unwrap_err();
        assert_eq!(err.field, "kernel.stream_initial_credit");
    }

    #[test]
    fn rejects_zero_max_frame_size() {
        let text = profile_text(&one_publisher(), "", "[kernel]\nmax_frame_size = 0");
        let err = AppProfile::parse(&text, "zpf.app.toml").unwrap_err();
        assert_eq!(err.field, "kernel.max_frame_size");
    }

    #[test]
    fn rejects_duplicate_publisher_and_name() {
        // 两个键解析成同一（发布者，名称），不能静默合并
        let text = profile_text(
            &one_publisher(),
            "\"zero.agent\" = { version = \"^1\" }\n\"zero.agent#7q3kx2ab\" = { version = \"^1\" }",
            "",
        );
        let err = AppProfile::parse(&text, "zpf.app.toml").unwrap_err();
        assert!(err.message.contains("重复"), "{err}");
        assert_eq!(err.field, "plugins.zero.agent#7q3kx2ab");
    }

    #[test]
    fn single_publisher_alias_is_default() {
        let text = profile_text(
            &one_publisher(),
            "\"zero.agent\" = { version = \"^1\" }",
            "",
        );
        let p = AppProfile::parse(&text, "zpf.app.toml").unwrap();
        assert_eq!(p.plugin_requests("f").unwrap()[0].publisher, fp());
    }

    #[test]
    fn multiple_publishers_require_explicit_choice() {
        let pubs = format!(
            "zero = {{ key = \"{}\" }}\ncommunity = {{ key = \"{}\" }}",
            fp(),
            fp2()
        );
        let text = profile_text(&pubs, "\"zero.agent\" = { version = \"^1\" }", "");
        let err = AppProfile::parse(&text, "zpf.app.toml").unwrap_err();
        assert_eq!(err.field, "plugins.zero.agent");

        let text = profile_text(
            &pubs,
            "\"zero.agent\" = { version = \"^1\", publisher = \"community\" }",
            "",
        );
        let p = AppProfile::parse(&text, "zpf.app.toml").unwrap();
        assert_eq!(p.plugin_requests("f").unwrap()[0].publisher, fp2());
    }

    #[test]
    fn short_fingerprint_disambiguates_plugin_key() {
        let pubs = format!(
            "zero = {{ key = \"{}\" }}\ncommunity = {{ key = \"{}\" }}",
            fp(),
            fp2()
        );
        let text = profile_text(&pubs, "\"zero.agent#m4n5pq67\" = { version = \"^1\" }", "");
        let p = AppProfile::parse(&text, "zpf.app.toml").unwrap();
        let reqs = p.plugin_requests("f").unwrap();
        assert_eq!(reqs[0].name, "zero.agent");
        assert_eq!(reqs[0].short_fp.as_deref(), Some("m4n5pq67"));
        assert_eq!(reqs[0].publisher, fp2());
    }

    #[test]
    fn short_fingerprint_must_match_explicit_publisher() {
        let pubs = format!(
            "zero = {{ key = \"{}\" }}\ncommunity = {{ key = \"{}\" }}",
            fp(),
            fp2()
        );
        let text = profile_text(
            &pubs,
            "\"zero.agent#m4n5pq67\" = { version = \"^1\", publisher = \"zero\" }",
            "",
        );
        let err = AppProfile::parse(&text, "zpf.app.toml").unwrap_err();
        assert_eq!(err.field, "plugins.zero.agent#m4n5pq67");
    }

    #[test]
    fn unknown_publisher_alias_is_rejected() {
        let text = profile_text(
            &one_publisher(),
            "\"zero.agent\" = { version = \"^1\", publisher = \"nobody\" }",
            "",
        );
        let err = AppProfile::parse(&text, "zpf.app.toml").unwrap_err();
        assert_eq!(err.field, "plugins.zero.agent");
    }

    #[test]
    fn bad_plugin_key_is_rejected() {
        let text = profile_text(&one_publisher(), "\"Bad.Name\" = { version = \"^1\" }", "");
        let err = AppProfile::parse(&text, "zpf.app.toml").unwrap_err();
        assert_eq!(err.field, "plugins.Bad.Name");
    }

    #[test]
    fn parses_kernel_and_per_plugin_limits_with_fingerprint_precedence() {
        let full_fp = fp();
        let short = crate::ids::short_fingerprint(&full_fp);
        let extra = format!(
            "[kernel]\nmax_inflight = 512\nmax_open_streams = 64\nmax_payload_size = \"8MiB\"\ndefault_deadline = \"45s\"\n\n\
             [limits.\"demo.tool\"]\nmax_inflight = 16\ndefault_deadline = \"120s\"\n\n\
             [limits.\"demo.tool#{short}\"]\nmax_inflight = 4\ndefault_deadline = \"none\"\nmax_payload_size = \"2MiB\"\n"
        );
        let text = profile_text(
            &one_publisher(),
            "\"demo.tool\" = { version = \"^1\" }",
            &extra,
        );
        let p = AppProfile::parse(&text, "zpf.app.toml").unwrap();
        assert_eq!(p.kernel.max_inflight, 512);
        assert_eq!(p.kernel.max_open_streams, 64);
        assert_eq!(p.kernel.max_payload_size, 8 * 1024 * 1024);
        assert_eq!(p.kernel.default_deadline, Some(Duration::from_secs(45)));

        let base = PluginLimits {
            max_inflight: p.kernel.max_inflight,
            max_open_streams: p.kernel.max_open_streams,
            max_payload_size: p.kernel.max_payload_size as usize,
            default_deadline: p.kernel.default_deadline,
        };
        let matched = p.effective_limits_for("demo.tool", &fp(), base).unwrap();
        assert_eq!(matched.max_inflight, 4, "短指纹匹配优先于仅插件名条目");
        assert_eq!(matched.max_open_streams, 64, "未覆盖项继承 [kernel]");
        assert_eq!(matched.max_payload_size, 2 * 1024 * 1024);
        assert_eq!(matched.default_deadline, None, "\"none\" 豁免默认超时");

        let other_pub = p.effective_limits_for("demo.tool", &fp2(), base).unwrap();
        assert_eq!(other_pub.max_inflight, 16);
        assert_eq!(other_pub.default_deadline, Some(Duration::from_secs(120)));
    }

    #[test]
    fn rejects_zero_or_invalid_limits() {
        for (extra, expected_field) in [
            ("[kernel]\nmax_inflight = 0", "kernel.max_inflight"),
            ("[kernel]\nmax_open_streams = 0", "kernel.max_open_streams"),
            ("[kernel]\nmax_payload_size = 0", "kernel.max_payload_size"),
            (
                "[kernel]\ndefault_deadline = \"0s\"",
                "kernel.default_deadline",
            ),
            (
                "[limits.\"demo.tool\"]\nmax_inflight = 0",
                "limits.demo.tool.max_inflight",
            ),
            (
                "[limits.\"demo.tool\"]\ndefault_deadline = \"0ms\"",
                "limits.demo.tool.default_deadline",
            ),
        ] {
            let text = profile_text(&one_publisher(), "", extra);
            let err = AppProfile::parse(&text, "zpf.app.toml").unwrap_err();
            assert_eq!(err.field, expected_field, "{err}");
        }
    }

    #[test]
    fn production_profile_rejects_loopback_grant_unless_explicitly_approved() {
        let grant_forms = [
            "[grants.\"demo.auth\"]\nloopback = [\"capture\"]\n",
            "[grants.\"demo.auth\".loopback]\ncapture = true\n",
            "[grants.\"demo.auth\"]\n\"loopback.capture\" = true\n",
        ];
        for grant_section in grant_forms {
            let base = format!(
                "schema = 1\n[app]\nname = \"demo\"\nmode = \"production\"\n\
                 [publishers]\nofficial = {{ key = \"{}\" }}\n\
                 {grant_section}",
                crate::testutil::fp()
            );
            let err = AppProfile::parse(&base, "prod.toml").unwrap_err();
            assert!(
                err.to_string().contains("loopback.capture"),
                "{grant_section}: {err}"
            );

            let approved = format!("{base}\n[kernel]\nallow_production_loopback = true\n");
            let profile = AppProfile::parse(&approved, "prod.toml").expect("显式审批后应通过校验");
            assert!(profile.kernel.allow_production_loopback);
        }
    }
}
