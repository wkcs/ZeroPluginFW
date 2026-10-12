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
};
use crate::manifest::SUPPORTED_SCHEMA;

// 顶层有意不加 `deny_unknown_fields`：02 章第 3 节描述了应用配置的 `[host]` 段（宿主自身要查找的接口），
// 但 M1 尚未解析它。整体拒绝会让按文档书写的配置无法加载；等 `[host]` 落地后再开启。
#[derive(Debug, Clone, Deserialize)]
pub struct AppProfile {
    pub schema: u32,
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
    pub kernel: KernelSection,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppSection {
    pub name: String,
    pub data_dir: Option<String>,
    pub workspace: Option<String>,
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
    pub lockfile: Option<String>,
}

impl Default for KernelSection {
    fn default() -> Self {
        Self {
            drain_timeout: Duration::from_secs(30),
            stream_initial_credit: 16,
            max_frame_size: 1024 * 1024,
            lockfile: None,
        }
    }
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

/// `max_frame_size`：非负整数（字节数）或形如 `1MiB` 的字符串。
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
            if !catalog.starts_with("dir:") {
                return Err(err(
                    &format!("sources.catalogs[{i}]"),
                    format!("M1 仅支持 dir: 本地目录来源，收到 `{catalog}`"),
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
        for key in self.grants.keys() {
            parse_plugin_key(key).map_err(|m| err(&format!("grants.{key}"), m))?;
        }
        self.plugin_requests(file)?;
        Ok(())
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
        // 02 章第 3 节的 `[host]` 段 M1 尚未解析；顶层不开 deny_unknown_fields，按文档书写的配置仍能加载
        let text = profile_text(
            &one_publisher(),
            "",
            "[host]\nrequires = [\"zero.sdk.agent/api@^1\"]",
        );
        assert!(AppProfile::parse(&text, "zpf.app.toml").is_ok());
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
    fn m1_only_supports_dir_sources() {
        let text = profile_text(
            &one_publisher(),
            "",
            "[sources]\ncatalogs = [\"https://example.intra/catalog.toml\"]",
        );
        let err = AppProfile::parse(&text, "zpf.app.toml").unwrap_err();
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
}
