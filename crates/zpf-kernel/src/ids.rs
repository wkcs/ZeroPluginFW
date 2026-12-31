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
    /// 显示形式：`zero.llm.openai@0.3.0#7q3kx2ab`（签名发布者）或 `@community/tool@1.0.0#npm`（多源来源）。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let tag = PluginOrigin::parse(&self.publisher)
            .map(|origin| origin.short_tag())
            .unwrap_or_else(|_| short_fingerprint(&self.publisher).to_string());
        write!(f, "{}@{}#{}", self.name, self.version, tag)
    }
}

/// 校验来源中的 registry 别名或简单标识段（仅允许字母、数字、`-`、`_`）。
fn validate_simple_token(raw: &str, label: &str) -> Result<(), String> {
    if raw.is_empty() {
        return Err(format!("{label} 不能为空"));
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(format!("{label} `{raw}` 只能包含字母、数字、连字符或下划线"));
    }
    Ok(())
}

/// 校验 npm 包名（支持 `@scope/name` 或普通包名，拒绝路径穿越）。
fn validate_npm_package(pkg: &str) -> Result<(), String> {
    if pkg.is_empty() || pkg.contains("..") || pkg.contains('\\') {
        return Err(format!("无效的 npm 包名 `{pkg}`"));
    }
    if let Some(rest) = pkg.strip_prefix('@') {
        let Some((scope, name)) = rest.split_once('/') else {
            return Err(format!("scoped npm 包名 `{pkg}` 必须形如 `@scope/name`"));
        };
        if name.contains('/') {
            return Err(format!("npm 包名 `{pkg}` 包含多余的 `/`"));
        }
        validate_simple_token(scope, "npm scope")?;
        validate_npm_bare_name(name)
    } else if pkg.contains('/') {
        Err(format!("无 scope 的 npm 包名 `{pkg}` 不能包含 `/`"))
    } else {
        validate_npm_bare_name(pkg)
    }
}

fn validate_npm_bare_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("npm 包名不能为空".into());
    }
    if name == "." || name == ".." || name.starts_with('.') {
        return Err(format!("npm 包名 `{name}` 不能为 `.`、`..` 或以 `.` 开头"));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!("npm 包名 `{name}` 包含非法字符"));
    }
    Ok(())
}

/// 校验 `owner/repo` 形式的双段标识，拒绝特殊点名与路径穿越序列。
fn validate_owner_repo(owner: &str, repo: &str, owner_label: &str) -> Result<(), String> {
    validate_simple_token(owner, owner_label)?;
    if repo.is_empty()
        || repo == "."
        || repo == ".."
        || repo.contains("..")
        || repo.starts_with('.')
        || repo.contains('/')
    {
        return Err(format!("仓库名 `{repo}` 不能包含 `/`、特殊点名或路径穿越序列"));
    }
    if !repo
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!("仓库名 `{repo}` 包含非法字符"));
    }
    Ok(())
}

/// 校验 Cargo crate 名（允许字母、数字、`-`、`_`）。
fn validate_cargo_crate(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("Cargo crate 名不能为空".into());
    }
    let first = name.as_bytes()[0];
    if !first.is_ascii_alphabetic() && first != b'_' {
        return Err(format!("Cargo crate 名 `{name}` 必须以字母或下划线开头"));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(format!("Cargo crate 名 `{name}` 包含非法字符"));
    }
    Ok(())
}

/// v2 统一插件来源身份（支持多源生态，同时保持 `ed25519:` 签名发布者兼容）。
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PluginOrigin {
    Ed25519 { fingerprint: String },
    Npm { registry: Option<String>, package: String },
    Cargo { registry: Option<String>, crate_name: String },
    GitHub { owner: String, repo: String },
    Local { id: String },
}

impl PluginOrigin {
    /// 解析统一来源标识字符串，例如 `ed25519:...`、`npm:@scope/pkg`、`npm+corp:@team/pkg`、`cargo:foo`、`github:owner/repo`、`local:dev`。
    ///
    /// 注意：解析前会裁剪首尾空白，调用方落盘时应当使用 [`PluginOrigin::to_string()`] 归一化后的值。
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let Some((scheme, value)) = trimmed.split_once(':') else {
            return Err(format!("插件来源 `{raw}` 缺少命名空间前缀 `:`"));
        };
        if scheme == "ed25519" {
            validate_publisher(trimmed)?;
            return Ok(Self::Ed25519 {
                fingerprint: trimmed.to_string(),
            });
        }
        if scheme == "npm" {
            validate_npm_package(value)?;
            return Ok(Self::Npm {
                registry: None,
                package: value.to_string(),
            });
        }
        if let Some(reg) = scheme.strip_prefix("npm+") {
            validate_simple_token(reg, "npm registry 别名")?;
            validate_npm_package(value)?;
            return Ok(Self::Npm {
                registry: Some(reg.to_string()),
                package: value.to_string(),
            });
        }
        if scheme == "cargo" {
            validate_cargo_crate(value)?;
            return Ok(Self::Cargo {
                registry: None,
                crate_name: value.to_string(),
            });
        }
        if let Some(reg) = scheme.strip_prefix("cargo+") {
            validate_simple_token(reg, "Cargo registry 别名")?;
            validate_cargo_crate(value)?;
            return Ok(Self::Cargo {
                registry: Some(reg.to_string()),
                crate_name: value.to_string(),
            });
        }
        if scheme == "github" {
            let Some((owner, repo)) = value.split_once('/') else {
                return Err(format!("GitHub 来源 `{raw}` 必须形如 `github:<owner>/<repo>`"));
            };
            validate_owner_repo(owner, repo, "GitHub owner")?;
            return Ok(Self::GitHub {
                owner: owner.to_string(),
                repo: repo.to_string(),
            });
        }
        if scheme == "local" {
            validate_simple_token(value, "本地来源 ID")?;
            return Ok(Self::Local {
                id: value.to_string(),
            });
        }
        Err(format!("不支持的插件来源命名空间 `{scheme}`"))
    }

    /// 判断该来源是否携带密码学签名身份。
    pub fn is_signed(&self) -> bool {
        matches!(self, Self::Ed25519 { .. })
    }

    /// 生成用于日志与界面展示的短标签。
    pub fn short_tag(&self) -> String {
        match self {
            Self::Ed25519 { fingerprint } => short_fingerprint(fingerprint).to_string(),
            Self::Npm { registry, .. } => match registry {
                Some(r) => format!("npm+{r}"),
                None => "npm".into(),
            },
            Self::Cargo { registry, .. } => match registry {
                Some(r) => format!("cargo+{r}"),
                None => "cargo".into(),
            },
            Self::GitHub { owner, .. } => format!("gh:{owner}"),
            Self::Local { .. } => "local".into(),
        }
    }
}

impl fmt::Display for PluginOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ed25519 { fingerprint } => write!(f, "{fingerprint}"),
            Self::Npm {
                registry: Some(r),
                package,
            } => write!(f, "npm+{r}:{package}"),
            Self::Npm {
                registry: None,
                package,
            } => write!(f, "npm:{package}"),
            Self::Cargo {
                registry: Some(r),
                crate_name,
            } => write!(f, "cargo+{r}:{crate_name}"),
            Self::Cargo {
                registry: None,
                crate_name,
            } => write!(f, "cargo:{crate_name}"),
            Self::GitHub { owner, repo } => write!(f, "github:{owner}/{repo}"),
            Self::Local { id } => write!(f, "local:{id}"),
        }
    }
}

/// 校验 v2 插件来源字符串。
pub fn validate_origin(raw: &str) -> Result<(), String> {
    PluginOrigin::parse(raw).map(|_| ())
}

/// v2 插件逻辑名校验：兼容传统点分名、npm `@scope/pkg`、Cargo `zf_plugin_foo` 与 GitHub `owner/repo`。
pub fn validate_plugin_name_v2(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("插件名不能为空".into());
    }
    if name.len() > MAX_PLUGIN_NAME_LEN {
        return Err(format!("插件名长度不能超过 {MAX_PLUGIN_NAME_LEN} 个字符"));
    }
    if name.contains("..") || name.contains('\\') || name.contains(' ') {
        return Err(format!("插件名 `{name}` 包含非法序列或空白"));
    }
    if validate_plugin_name(name).is_ok() || validate_npm_package(name).is_ok() {
        return Ok(());
    }
    if let Some((owner, repo)) = name.split_once('/') {
        if validate_owner_repo(owner, repo, "命名空间").is_ok() {
            return Ok(());
        }
    }
    if validate_cargo_crate(name).is_ok() {
        return Ok(());
    }
    Err(format!("插件名 `{name}` 不符合 v2 生态命名规范"))
}

/// 将任意合法 v2 插件名转换为可读的确定性目录前缀（或 URL 协议段）slug。
/// 仅作可读目录前缀映射，跨来源全局唯一性应结合 `origin` 保证。
pub fn slugify_plugin_name(name: &str) -> String {
    name.strip_prefix('@').unwrap_or(name).replace('/', "__")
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

        let npm_id = PluginId {
            name: "@community/zf-jira".into(),
            version: semver::Version::new(1, 0, 0),
            publisher: "npm:@community/zf-jira".into(),
        };
        assert_eq!(npm_id.to_string(), "@community/zf-jira@1.0.0#npm");

        let cargo_id = PluginId {
            name: "zf-plugin-feishu".into(),
            version: semver::Version::new(1, 0, 0),
            publisher: "cargo:zf-plugin-feishu".into(),
        };
        assert_eq!(cargo_id.to_string(), "zf-plugin-feishu@1.0.0#cargo");

        // 不同来源前缀展示标签清晰且互不碰撞
        assert_ne!(
            npm_id.to_string().rsplit_once('#').unwrap().1,
            cargo_id.to_string().rsplit_once('#').unwrap().1
        );
        assert_ne!(
            npm_id.to_string().rsplit_once('#').unwrap().1,
            id.to_string().rsplit_once('#').unwrap().1
        );
        assert_ne!(
            cargo_id.to_string().rsplit_once('#').unwrap().1,
            id.to_string().rsplit_once('#').unwrap().1
        );
    }

    #[test]
    fn plugin_origin_parses_all_supported_namespaces() {
        let ed = PluginOrigin::parse(&format!("ed25519:{KEY}")).unwrap();
        assert!(ed.is_signed());
        assert_eq!(ed.to_string(), format!("ed25519:{KEY}"));
        assert_eq!(ed.short_tag(), "7q3kx2ab");

        let npm = PluginOrigin::parse("npm:@community/zf-jira").unwrap();
        assert!(!npm.is_signed());
        assert_eq!(
            npm,
            PluginOrigin::Npm {
                registry: None,
                package: "@community/zf-jira".into(),
            }
        );
        assert_eq!(npm.to_string(), "npm:@community/zf-jira");

        let npm_corp = PluginOrigin::parse("npm+corp:@team/tool").unwrap();
        assert_eq!(
            npm_corp,
            PluginOrigin::Npm {
                registry: Some("corp".into()),
                package: "@team/tool".into(),
            }
        );
        assert_eq!(npm_corp.to_string(), "npm+corp:@team/tool");

        let cargo = PluginOrigin::parse("cargo:zf-plugin-feishu").unwrap();
        assert_eq!(cargo.to_string(), "cargo:zf-plugin-feishu");

        let cargo_corp = PluginOrigin::parse("cargo+corp:internal_checker").unwrap();
        assert_eq!(
            cargo_corp,
            PluginOrigin::Cargo {
                registry: Some("corp".into()),
                crate_name: "internal_checker".into(),
            }
        );

        let gh = PluginOrigin::parse("github:alice/zf-plugin-pr").unwrap();
        assert_eq!(gh.to_string(), "github:alice/zf-plugin-pr");

        let local = PluginOrigin::parse("local:my-dev-plugin").unwrap();
        assert_eq!(local.to_string(), "local:my-dev-plugin");
    }

    #[test]
    fn plugin_origin_rejects_malformed_inputs() {
        assert!(PluginOrigin::parse("").is_err());
        assert!(PluginOrigin::parse("unknown:foo").is_err());
        assert!(PluginOrigin::parse("npm:").is_err());
        assert!(PluginOrigin::parse("npm:../evil").is_err());
        assert!(PluginOrigin::parse("npm:.").is_err());
        assert!(PluginOrigin::parse("npm:@scope/.").is_err());
        assert!(PluginOrigin::parse("cargo:").is_err());
        assert!(PluginOrigin::parse("cargo+bad/reg:foo").is_err());
        assert!(PluginOrigin::parse("github:only-owner").is_err());
        assert!(PluginOrigin::parse("github:a/b/c").is_err());
        assert!(PluginOrigin::parse("github:alice/..").is_err());
        assert!(PluginOrigin::parse("github:alice/.").is_err());
        assert!(PluginOrigin::parse("local:../escape").is_err());
        assert!(PluginOrigin::parse("ed25519:short").is_err());
    }

    #[test]
    fn plugin_name_v2_accepts_ecosystem_names_and_slugifies_safely() {
        assert!(validate_plugin_name_v2("zero.llm.openai").is_ok());
        assert!(validate_plugin_name_v2("@community/zf-jira").is_ok());
        assert!(validate_plugin_name_v2("zf_plugin_feishu").is_ok());
        assert!(validate_plugin_name_v2("alice/zf-plugin-pr").is_ok());
        assert!(validate_plugin_name_v2("my-plugin-1").is_ok());

        assert!(validate_plugin_name_v2("").is_err());
        assert!(validate_plugin_name_v2("../escape").is_err());
        assert!(validate_plugin_name_v2("a\\b").is_err());
        assert!(validate_plugin_name_v2("bad name").is_err());
        assert!(validate_plugin_name_v2("alice/.").is_err());
        assert!(validate_plugin_name_v2(".").is_err());
        assert!(validate_plugin_name_v2(".hidden").is_err());
        assert!(validate_plugin_name_v2(&"a".repeat(129)).is_err());

        assert_eq!(slugify_plugin_name("@community/zf-jira"), "community__zf-jira");
        assert_eq!(slugify_plugin_name("zf_plugin_feishu"), "zf_plugin_feishu");
        assert_eq!(slugify_plugin_name("alice/zf-plugin-pr"), "alice__zf-plugin-pr");
    }
}
