//! 标识：插件名、发布者指纹、接口标识。

use std::fmt;

use semver::{Version, VersionReq};

pub const MAX_PLUGIN_NAME_LEN: usize = 128;
pub const PUBLISHER_PREFIX: &str = "ed25519:";
const PUBLISHER_KEY_LEN: usize = 52;
const SHORT_FP_LEN: usize = 8;

/// 校验一个名称段：`[a-z][a-z0-9-]*`
fn validate_segment(seg: &str) -> Result<(), String> {
    let mut chars = seg.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() => {}
        _ => return Err(format!("名称段 `{seg}` 必须以小写字母开头")),
    }
    if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-') {
        return Err(format!("名称段 `{seg}` 只能包含小写字母、数字和连字符"));
    }
    Ok(())
}

/// 插件名：用 `.` 分隔的若干段，总长度不超过 128。
pub fn validate_plugin_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("插件名不能为空".into());
    }
    if name.len() > MAX_PLUGIN_NAME_LEN {
        return Err(format!("插件名长度不能超过 {MAX_PLUGIN_NAME_LEN} 个字符"));
    }
    name.split('.').try_for_each(validate_segment)
}

/// 接口名：WIT interface 名，kebab-case。
pub fn validate_interface_name(name: &str) -> Result<(), String> {
    validate_segment(name)
}

/// 发布者指纹：`ed25519:` 加 52 个小写 base32 字符（a-z、2-7）。
pub fn validate_publisher(fingerprint: &str) -> Result<(), String> {
    let Some(key) = fingerprint.strip_prefix(PUBLISHER_PREFIX) else {
        return Err(format!("发布者指纹必须以 `{PUBLISHER_PREFIX}` 开头"));
    };
    if key.len() != PUBLISHER_KEY_LEN {
        return Err(format!(
            "发布者公钥必须是 {PUBLISHER_KEY_LEN} 个字符，实际 {} 个",
            key.len()
        ));
    }
    if !key
        .bytes()
        .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
    {
        return Err("发布者公钥只能包含小写 base32 字符（a-z、2-7）".into());
    }
    Ok(())
}

/// 短指纹：公钥部分的前 8 个字符，用于界面、日志和 `名称#短指纹` 的消歧写法。
pub fn short_fingerprint(fingerprint: &str) -> &str {
    let key = fingerprint
        .strip_prefix(PUBLISHER_PREFIX)
        .unwrap_or(fingerprint);
    key.get(..SHORT_FP_LEN).unwrap_or(key)
}

/// 校验短指纹的格式（8 个小写 base32 字符）。
pub fn validate_short_fingerprint(short: &str) -> Result<(), String> {
    if short.len() == SHORT_FP_LEN
        && short
            .bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
    {
        Ok(())
    } else {
        Err(format!(
            "短指纹 `{short}` 必须是 {SHORT_FP_LEN} 个小写 base32 字符"
        ))
    }
}

/// “我提供什么”：精确版本的接口标识，例如 `zero.llm/provider@1.1.0`。
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct InterfaceId {
    pub package: String,
    pub interface: String,
    pub version: Version,
}

impl InterfaceId {
    pub fn parse(s: &str) -> Result<Self, String> {
        let (package, interface, version) = split_interface(s)?;
        let version = Version::parse(version)
            .map_err(|e| format!("接口版本 `{version}` 不是精确的 semver 版本: {e}"))?;
        Ok(Self {
            package: package.to_string(),
            interface: interface.to_string(),
            version,
        })
    }

    pub fn major(&self) -> u64 {
        self.version.major
    }
}

impl fmt::Display for InterfaceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}@{}", self.package, self.interface, self.version)
    }
}

/// “我需要什么”：带 semver 范围的接口标识，例如 `zero.llm/chat@^1.1`。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceReq {
    pub package: String,
    pub interface: String,
    pub req: VersionReq,
}

impl InterfaceReq {
    pub fn parse(s: &str) -> Result<Self, String> {
        let (package, interface, version) = split_interface(s)?;
        let req = VersionReq::parse(version)
            .map_err(|e| format!("接口版本范围 `{version}` 无效: {e}"))?;
        Ok(Self {
            package: package.to_string(),
            interface: interface.to_string(),
            req,
        })
    }

    pub fn matches(&self, id: &InterfaceId) -> bool {
        self.package == id.package
            && self.interface == id.interface
            && self.req.matches(&id.version)
    }
}

impl fmt::Display for InterfaceReq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}@{}", self.package, self.interface, self.req)
    }
}

/// 把 `包名/接口名@版本` 拆成三段并校验前两段。
fn split_interface(s: &str) -> Result<(&str, &str, &str), String> {
    let (head, version) = s
        .rsplit_once('@')
        .ok_or_else(|| format!("接口标识 `{s}` 缺少 `@版本`"))?;
    let (package, interface) = head
        .split_once('/')
        .ok_or_else(|| format!("接口标识 `{s}` 缺少 `/接口名`"))?;
    validate_plugin_name(package)?;
    validate_interface_name(interface)?;
    Ok((package, interface, version))
}

/// 插件完整身份：`(发布者, 名称, 版本)`。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PluginId {
    pub name: String,
    pub version: Version,
    pub publisher: String,
}

impl fmt::Display for PluginId {
    /// 显示形式：`zero.llm.openai@0.3.0#7q3kx2ab`
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}@{}#{}",
            self.name,
            self.version,
            short_fingerprint(&self.publisher)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k";

    #[test]
    fn key_constant_is_52_chars() {
        assert_eq!(KEY.len(), 52);
    }

    #[test]
    fn plugin_name_accepts_valid_names() {
        assert!(validate_plugin_name("zero.llm.openai").is_ok());
        assert!(validate_plugin_name("zpf.loader.wasm").is_ok());
        assert!(validate_plugin_name("a").is_ok());
        assert!(validate_plugin_name("a-b.c9").is_ok());
    }

    #[test]
    fn plugin_name_rejects_invalid_names() {
        assert!(validate_plugin_name("").is_err());
        assert!(validate_plugin_name("Zero.llm").is_err());
        assert!(validate_plugin_name("a..b").is_err());
        assert!(validate_plugin_name("a.").is_err());
        assert!(validate_plugin_name("1a").is_err());
        assert!(validate_plugin_name("a_b").is_err());
        assert!(validate_plugin_name(&"a".repeat(129)).is_err());
        assert!(validate_plugin_name(&"a".repeat(128)).is_ok());
    }

    #[test]
    fn publisher_validation() {
        assert!(validate_publisher(&format!("ed25519:{KEY}")).is_ok());
        assert!(validate_publisher(KEY).is_err());
        assert!(validate_publisher("ed25519:short").is_err());
        let bad = format!("ed25519:{}", "A".repeat(52));
        assert!(validate_publisher(&bad).is_err());
        let bad_digit = format!("ed25519:{}", "1".repeat(52));
        assert!(validate_publisher(&bad_digit).is_err());
    }

    #[test]
    fn short_fingerprint_is_first_eight_chars_of_key() {
        assert_eq!(short_fingerprint(&format!("ed25519:{KEY}")), "7q3kx2ab");
        assert_eq!(short_fingerprint("ed25519:abc"), "abc");
    }

    #[test]
    fn interface_id_parses() {
        let id = InterfaceId::parse("zero.llm/provider@1.1.0").unwrap();
        assert_eq!(id.package, "zero.llm");
        assert_eq!(id.interface, "provider");
        assert_eq!(id.version, semver::Version::new(1, 1, 0));
        assert_eq!(id.major(), 1);
        assert_eq!(id.to_string(), "zero.llm/provider@1.1.0");
    }

    #[test]
    fn interface_id_rejects_malformed() {
        assert!(InterfaceId::parse("zero.llm/provider").is_err());
        assert!(InterfaceId::parse("zero.llm@1.0.0").is_err());
        assert!(InterfaceId::parse("zero.llm/provider@^1").is_err());
        assert!(InterfaceId::parse("Zero.llm/provider@1.0.0").is_err());
        assert!(InterfaceId::parse("zero.llm/Provider@1.0.0").is_err());
    }

    #[test]
    fn interface_req_matches_by_semver() {
        let req = InterfaceReq::parse("zero.llm/chat@^1.2").unwrap();
        let ok = InterfaceId::parse("zero.llm/chat@1.3.0").unwrap();
        let too_old = InterfaceId::parse("zero.llm/chat@1.1.0").unwrap();
        let next_major = InterfaceId::parse("zero.llm/chat@2.0.0").unwrap();
        let other_iface = InterfaceId::parse("zero.llm/provider@1.3.0").unwrap();
        let other_pkg = InterfaceId::parse("zero.tool/chat@1.3.0").unwrap();
        assert!(req.matches(&ok));
        assert!(!req.matches(&too_old));
        assert!(!req.matches(&next_major));
        assert!(!req.matches(&other_iface));
        assert!(!req.matches(&other_pkg));
    }

    #[test]
    fn interface_req_accepts_range_and_bare_major() {
        assert!(InterfaceReq::parse("zero.llm/chat@>=1.2, <2").is_ok());
        let meta = InterfaceReq::parse("zpf.kernel/registry@1").unwrap();
        let id = InterfaceId::parse("zpf.kernel/registry@1.0.0").unwrap();
        assert!(meta.matches(&id));
    }

    #[test]
    fn plugin_id_display() {
        let id = PluginId {
            name: "zero.llm.openai".into(),
            version: semver::Version::new(0, 3, 0),
            publisher: format!("ed25519:{KEY}"),
        };
        assert_eq!(id.to_string(), "zero.llm.openai@0.3.0#7q3kx2ab");
    }
}
