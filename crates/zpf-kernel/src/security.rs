//! 内核级安全模式（`strict` / `permissive` / `dev`）、信任分级与单向 Policy Ceiling 合并门禁。

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::{ErrorCode, ZpfError};
use crate::manifest::LoaderKind;

fn default_true() -> bool {
    true
}

/// 边界安全前缀匹配，防止 `https://a.com` 越界匹配 `https://a.com.evil.com`。
fn matches_prefix_boundary(value: &str, prefix: &str) -> bool {
    if prefix.is_empty() {
        return false;
    }
    let Some(rest) = value.strip_prefix(prefix) else {
        return false;
    };
    if prefix.ends_with('/') || prefix.ends_with(':') {
        return true;
    }
    rest.is_empty()
        || rest.starts_with('/')
        || rest.starts_with(':')
        || rest.starts_with('?')
        || rest.starts_with('#')
}

/// 内核级三档安全模式（数值越大越严格，合并时单向取最大值）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SecurityMode {
    Dev = 0,
    Permissive = 1,
    Strict = 2,
}

impl SecurityMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dev => "dev",
            Self::Permissive => "permissive",
            Self::Strict => "strict",
        }
    }
}

/// 四级插件信任等级（与允许的 Loader 强制绑定）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TrustLevel {
    /// 宿主静态链接的核心必须插件。
    Core,
    /// 通过 Ed25519 签名与 TrustStore 校验的已验证插件。
    Verified,
    /// 来自 npm / Cargo / GitHub / 未签名目录的社区插件（默认禁止 native）。
    Community,
    /// 显式以开发模式挂载的本地插件。
    Dev,
}

/// 细粒度企业豁免项。
///
/// 注意：
/// - `allow_unsigned_native` 仅作用于非 `Strict` 模式（`Strict` 模式始终先拒绝所有 `Community | Dev`）；
/// - `skip_auditor` 预留给 M2 签名审计管线。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyExemption {
    pub origin_prefix: String,
    #[serde(default)]
    pub allow_unsigned_native: bool,
    #[serde(default)]
    pub skip_auditor: bool,
}

/// 内核生效安全策略。
///
/// 注意：外部 TOML 反序列化必须通过 [`SecurityPolicy::parse_toml`]，
/// 以确保 `allow_loopback_capture` 与模式不变量按 `mode` 正确推导和钳制。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityPolicy {
    pub mode: SecurityMode,
    #[serde(default)]
    pub require_auditor: bool,
    #[serde(default)]
    pub allowed_sources: Vec<String>,
    #[serde(default)]
    pub allow_unsigned_native: bool,
    #[serde(default = "default_true")]
    pub allow_cargo_source_build: bool,
    #[serde(default = "default_true")]
    pub npm_ignore_scripts: bool,
    #[serde(default)]
    pub require_locked: bool,
    #[serde(default)]
    pub allow_managed_js_runtime_download: bool,
    #[serde(default)]
    pub allow_js_inspect: bool,
    /// 是否允许受授权插件通过 `zpf.loopback/redirect@1` 发起一次性回环回调捕获（ADR-021）。
    /// `strict` 默认 `false`（须显式允许）；`permissive` / `dev` 默认 `true`（`permissive` 须经宿主审批回调）。
    #[serde(default)]
    pub allow_loopback_capture: bool,
    #[serde(default)]
    pub approved_js_engines: Vec<PathBuf>,
    #[serde(default)]
    pub exemptions: Vec<PolicyExemption>,
}

impl SecurityPolicy {
    /// 政企/高合规严格模式默认策略。
    pub fn strict_default() -> Self {
        Self {
            mode: SecurityMode::Strict,
            require_auditor: false,
            allowed_sources: Vec::new(),
            allow_unsigned_native: false,
            allow_cargo_source_build: false,
            npm_ignore_scripts: true,
            require_locked: true,
            allow_managed_js_runtime_download: false,
            allow_js_inspect: false,
            allow_loopback_capture: false,
            approved_js_engines: Vec::new(),
            exemptions: Vec::new(),
        }
    }

    /// 个人桌面/开源社区宽松模式默认策略（ZeroFlow 默认）。
    pub fn permissive_default() -> Self {
        Self {
            mode: SecurityMode::Permissive,
            require_auditor: false,
            allowed_sources: Vec::new(),
            allow_unsigned_native: false,
            allow_cargo_source_build: true,
            npm_ignore_scripts: true,
            require_locked: false,
            allow_managed_js_runtime_download: true,
            allow_js_inspect: false,
            allow_loopback_capture: true,
            approved_js_engines: Vec::new(),
            exemptions: Vec::new(),
        }
    }

    /// 本地开发调试模式默认策略。
    pub fn dev_default() -> Self {
        Self {
            mode: SecurityMode::Dev,
            require_auditor: false,
            allowed_sources: Vec::new(),
            allow_unsigned_native: true,
            allow_cargo_source_build: true,
            npm_ignore_scripts: true,
            require_locked: false,
            allow_managed_js_runtime_download: true,
            allow_js_inspect: true,
            allow_loopback_capture: true,
            approved_js_engines: Vec::new(),
            exemptions: Vec::new(),
        }
    }

    /// 从 TOML 字符串解析策略并执行模式不变量钳制。
    pub fn parse_toml(raw: &str) -> Result<Self, String> {
        let raw_table: toml::Table =
            toml::from_str(raw).map_err(|e| format!("解析 SecurityPolicy TOML 失败: {e}"))?;
        let explicit_loopback = raw_table.contains_key("allow_loopback_capture");
        let mut policy: Self = raw_table
            .try_into()
            .map_err(|e| format!("解析 SecurityPolicy TOML 失败: {e}"))?;
        if !explicit_loopback {
            policy.allow_loopback_capture = policy.mode != SecurityMode::Strict;
        }
        if policy
            .exemptions
            .iter()
            .any(|e| e.origin_prefix.trim().is_empty())
        {
            return Err("SecurityPolicy exemptions 中的 origin_prefix 不能为空".into());
        }
        if policy.allowed_sources.iter().any(|s| s.trim().is_empty()) {
            return Err("SecurityPolicy allowed_sources 不允许包含空字符串".into());
        }
        policy.clamp_invariants();
        Ok(policy)
    }

    /// 对单项策略强制施加模式底线不变量。
    fn clamp_invariants(&mut self) {
        if self.mode == SecurityMode::Strict {
            self.allow_unsigned_native = false;
            self.require_locked = true;
            self.allow_cargo_source_build = false;
            self.allow_managed_js_runtime_download = false;
            self.allow_js_inspect = false;
            self.npm_ignore_scripts = true;
        } else if self.mode == SecurityMode::Permissive {
            self.allow_unsigned_native = false;
            self.allow_js_inspect = false;
        }
    }

    /// Policy Ceiling 单向收紧合并：`self` 为上层策略上限，`lower` 为下层应用/用户配置。
    /// 返回 `(生效策略, 被钳制告警列表)`。
    pub fn merge_ceiling(&self, lower: &Self) -> (Self, Vec<String>) {
        let mut warnings = Vec::new();
        let effective_mode = if lower.mode < self.mode {
            warnings.push(format!(
                "安全模式请求降级为 `{}`，已被上层策略上限钳制为 `{}`",
                lower.mode.as_str(),
                self.mode.as_str()
            ));
            self.mode
        } else {
            lower.mode
        };

        let allowed_sources = if (self.mode == SecurityMode::Strict
            && self.allowed_sources.is_empty())
            || (lower.mode == SecurityMode::Strict && lower.allowed_sources.is_empty())
        {
            if !self.allowed_sources.is_empty() || !lower.allowed_sources.is_empty() {
                warnings.push(
                    "strict 安全模式白名单为空（fail-closed），已阻止非空白名单放宽并保持为空"
                        .into(),
                );
            }
            Vec::new()
        } else if self.allowed_sources.is_empty() {
            lower.allowed_sources.clone()
        } else if lower.allowed_sources.is_empty() {
            self.allowed_sources.clone()
        } else {
            let narrowed: Vec<String> = lower
                .allowed_sources
                .iter()
                .filter(|s| {
                    self.allowed_sources
                        .iter()
                        .any(|c| matches_prefix_boundary(s, c))
                })
                .cloned()
                .collect();
            if narrowed.is_empty() {
                warnings.push("下层 allowed_sources 与上层策略无交集，保留上层白名单".into());
                self.allowed_sources.clone()
            } else {
                narrowed
            }
        };

        let approved_js_engines = if self.approved_js_engines.is_empty() {
            lower.approved_js_engines.clone()
        } else if lower.approved_js_engines.is_empty() {
            self.approved_js_engines.clone()
        } else {
            let narrowed: Vec<PathBuf> = lower
                .approved_js_engines
                .iter()
                .filter(|p| self.approved_js_engines.contains(p))
                .cloned()
                .collect();
            if narrowed.is_empty() {
                warnings.push("下层 approved_js_engines 与上层策略无交集，保留上层列表".into());
                self.approved_js_engines.clone()
            } else {
                narrowed
            }
        };

        if lower
            .exemptions
            .iter()
            .any(|e| !self.exemptions.contains(e))
        {
            warnings.push("下层策略包含未在上层声明的 exemptions 豁免项，已全部丢弃".into());
        }

        let mut merged = Self {
            mode: effective_mode,
            require_auditor: self.require_auditor || lower.require_auditor,
            allowed_sources,
            allow_unsigned_native: self.allow_unsigned_native && lower.allow_unsigned_native,
            allow_cargo_source_build: self.allow_cargo_source_build
                && lower.allow_cargo_source_build,
            npm_ignore_scripts: self.npm_ignore_scripts || lower.npm_ignore_scripts,
            require_locked: self.require_locked || lower.require_locked,
            allow_managed_js_runtime_download: self.allow_managed_js_runtime_download
                && lower.allow_managed_js_runtime_download,
            allow_js_inspect: self.allow_js_inspect && lower.allow_js_inspect,
            allow_loopback_capture: self.allow_loopback_capture && lower.allow_loopback_capture,
            approved_js_engines,
            exemptions: self.exemptions.clone(),
        };
        merged.clamp_invariants();

        let tightened_flags = [
            (
                "require_auditor",
                merged.require_auditor && !lower.require_auditor,
                true,
            ),
            (
                "allow_unsigned_native",
                !merged.allow_unsigned_native && lower.allow_unsigned_native,
                false,
            ),
            (
                "allow_cargo_source_build",
                !merged.allow_cargo_source_build && lower.allow_cargo_source_build,
                false,
            ),
            (
                "npm_ignore_scripts",
                merged.npm_ignore_scripts && !lower.npm_ignore_scripts,
                true,
            ),
            (
                "require_locked",
                merged.require_locked && !lower.require_locked,
                true,
            ),
            (
                "allow_managed_js_runtime_download",
                !merged.allow_managed_js_runtime_download
                    && lower.allow_managed_js_runtime_download,
                false,
            ),
            (
                "allow_js_inspect",
                !merged.allow_js_inspect && lower.allow_js_inspect,
                false,
            ),
            (
                "allow_loopback_capture",
                !merged.allow_loopback_capture && lower.allow_loopback_capture,
                false,
            ),
        ];
        for (name, tightened, target) in tightened_flags {
            if tightened {
                warnings.push(format!("安全开关 `{name}` 已被上层策略收紧为 `{target}`"));
            }
        }

        (merged, warnings)
    }

    fn has_unsigned_native_exemption(&self, origin: &str) -> bool {
        self.exemptions
            .iter()
            .any(|e| e.allow_unsigned_native && matches_prefix_boundary(origin, &e.origin_prefix))
    }

    /// 校验目标信任等级与加载器组合是否被当前策略放行。
    pub fn check_loader_allowed(
        &self,
        trust: TrustLevel,
        loader: LoaderKind,
        origin: &str,
    ) -> Result<(), ZpfError> {
        if self.mode == SecurityMode::Strict
            && matches!(trust, TrustLevel::Community | TrustLevel::Dev)
        {
            return Err(ZpfError::new(
                ErrorCode::PermissionDenied,
                format!("strict 安全模式拒绝加载未签名插件 `{origin}`（trust={trust:?}）"),
            ));
        }
        if loader == LoaderKind::Native {
            let allowed = match trust {
                TrustLevel::Core | TrustLevel::Verified => true,
                TrustLevel::Community => self.has_unsigned_native_exemption(origin),
                TrustLevel::Dev => self.mode == SecurityMode::Dev || self.allow_unsigned_native,
            };
            if !allowed {
                return Err(ZpfError::new(
                    ErrorCode::PermissionDenied,
                    format!(
                        "安全策略禁止未签名插件 `{origin}` 使用进程内 native 加载器，请改用 js/wasm/proc/exec"
                    ),
                ));
            }
        }
        Ok(())
    }

    /// 校验包来源 Spec 是否命中白名单。
    pub fn check_source_allowed(&self, spec: &str) -> Result<(), ZpfError> {
        if self.mode != SecurityMode::Strict {
            return Ok(());
        }
        if self.allowed_sources.is_empty() {
            return Err(ZpfError::new(
                ErrorCode::PermissionDenied,
                format!("strict 安全模式未配置 allowed_sources，拒绝来源 `{spec}`"),
            ));
        }
        if self
            .allowed_sources
            .iter()
            .any(|prefix| matches_prefix_boundary(spec, prefix))
        {
            Ok(())
        } else {
            Err(ZpfError::new(
                ErrorCode::PermissionDenied,
                format!("strict 安全模式拒绝不在白名单中的来源 `{spec}`"),
            ))
        }
    }

    /// 校验当前策略是否允许运行期本地编译 Cargo 源码。
    pub fn check_cargo_source_build_allowed(&self) -> Result<(), ZpfError> {
        if self.mode == SecurityMode::Strict || !self.allow_cargo_source_build {
            return Err(ZpfError::new(
                ErrorCode::PermissionDenied,
                "当前安全策略禁止运行期本地编译 Cargo 源码，请使用预编译已签名制品",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_ceiling_never_downgrades_strict_mode() {
        let ceiling = SecurityPolicy::strict_default();
        let lower = SecurityPolicy::permissive_default();
        let (merged, warnings) = ceiling.merge_ceiling(&lower);

        assert_eq!(merged.mode, SecurityMode::Strict);
        assert!(merged.require_locked);
        assert!(!merged.allow_cargo_source_build);
        assert!(!merged.allow_managed_js_runtime_download);
        assert!(!merged.allow_js_inspect);
        assert!(merged.npm_ignore_scripts);
        assert!(!warnings.is_empty());
    }

    #[test]
    fn community_plugins_are_forbidden_from_native_loader() {
        let permissive = SecurityPolicy::permissive_default();
        let err = permissive
            .check_loader_allowed(
                TrustLevel::Community,
                LoaderKind::Native,
                "npm:@evil/native",
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied);
        assert!(err.message.contains("native"));

        // 社区插件允许走隔离加载器
        for loader in [
            LoaderKind::Js,
            LoaderKind::Wasm,
            LoaderKind::Proc,
            LoaderKind::Exec,
        ] {
            assert!(permissive
                .check_loader_allowed(TrustLevel::Community, loader, "npm:@ok/plugin")
                .is_ok());
        }
        // 核心插件和已签名插件允许 native
        assert!(permissive
            .check_loader_allowed(TrustLevel::Core, LoaderKind::Native, "zf.hook.builtin")
            .is_ok());
        assert!(permissive
            .check_loader_allowed(TrustLevel::Verified, LoaderKind::Native, "ed25519:abc")
            .is_ok());
    }

    #[test]
    fn strict_mode_enforces_source_allowlist_and_blocks_cargo_source_build() {
        let mut strict = SecurityPolicy::strict_default();
        strict.allowed_sources = vec![
            "npm+corp:https://npm.corp.internal/".into(),
            "zpk+https://plugins.corp.internal/".into(),
        ];
        assert!(strict
            .check_source_allowed("npm+corp:https://npm.corp.internal/@team/a")
            .is_ok());
        assert!(strict.check_source_allowed("npm:@public/pkg").is_err());
        assert!(strict.check_cargo_source_build_allowed().is_err());
        assert!(strict
            .check_loader_allowed(TrustLevel::Community, LoaderKind::Js, "npm:@public/pkg")
            .is_err());
    }

    #[test]
    fn parse_toml_validates_fields_and_clamps_invariants() {
        let valid_strict = r#"
            mode = "strict"
            allow_unsigned_native = true
            allow_cargo_source_build = true
            allow_js_inspect = true
            require_locked = false
            npm_ignore_scripts = false
            allowed_sources = ["npm+corp:https://npm.corp.internal/"]
        "#;
        let strict = SecurityPolicy::parse_toml(valid_strict).expect("合法 strict 配置应解析成功");
        assert!(!strict.allow_unsigned_native);
        assert!(!strict.allow_cargo_source_build);
        assert!(!strict.allow_js_inspect);
        assert!(strict.require_locked);
        assert!(strict.npm_ignore_scripts);

        let valid_permissive = r#"
            mode = "permissive"
            allow_unsigned_native = true
            allow_js_inspect = true
        "#;
        let permissive =
            SecurityPolicy::parse_toml(valid_permissive).expect("合法 permissive 配置应解析成功");
        assert!(!permissive.allow_unsigned_native);
        assert!(!permissive.allow_js_inspect);

        let unknown_field = r#"
            mode = "permissive"
            unknown_flag = true
        "#;
        assert!(SecurityPolicy::parse_toml(unknown_field).is_err());

        let empty_exemption_prefix = r#"
            mode = "permissive"
            [[exemptions]]
            origin_prefix = ""
            allow_unsigned_native = true
        "#;
        assert!(SecurityPolicy::parse_toml(empty_exemption_prefix).is_err());

        let empty_allowed_source = r#"
            mode = "strict"
            allowed_sources = [""]
        "#;
        assert!(SecurityPolicy::parse_toml(empty_allowed_source).is_err());
    }

    #[test]
    fn merge_ceiling_blocks_exemption_injection_and_strict_empty_allowlist_bypass() {
        let ceiling = SecurityPolicy::permissive_default();
        let mut lower = SecurityPolicy::permissive_default();
        lower.exemptions.push(PolicyExemption {
            origin_prefix: "npm:@evil/".into(),
            allow_unsigned_native: true,
            skip_auditor: true,
        });
        let (merged, warnings) = ceiling.merge_ceiling(&lower);
        assert!(merged.exemptions.is_empty());
        assert!(warnings.iter().any(|w| w.contains("exemption")));

        // Strict 空白名单（fail-closed）不得被下层非空白名单放宽
        let strict_empty = SecurityPolicy::strict_default();
        let mut lower_with_sources = SecurityPolicy::permissive_default();
        lower_with_sources.allowed_sources = vec!["npm:@public/".into()];
        let (merged_strict, strict_warnings) = strict_empty.merge_ceiling(&lower_with_sources);
        assert!(merged_strict.allowed_sources.is_empty());
        assert!(!strict_warnings.is_empty());

        // 下层为 Strict 空白名单时同样强制清空
        let mut upper_with_sources = SecurityPolicy::permissive_default();
        upper_with_sources.allowed_sources = vec!["npm+corp:https://npm.corp.internal/".into()];
        let (merged_fail_closed, fail_closed_warnings) =
            upper_with_sources.merge_ceiling(&strict_empty);
        assert!(merged_fail_closed.allowed_sources.is_empty());
        assert!(!fail_closed_warnings.is_empty());
    }

    #[test]
    fn merge_ceiling_narrows_sources_engines_and_warns_on_bool_tightening() {
        let mut ceiling = SecurityPolicy::permissive_default();
        ceiling.require_auditor = true;
        ceiling.allow_cargo_source_build = false;
        ceiling.allowed_sources = vec![
            "https://registry.corp.internal".into(),
            "zpk+https://plugins.corp.internal/".into(),
        ];
        ceiling.approved_js_engines = vec![PathBuf::from("/opt/node20"), PathBuf::from("/opt/bun")];

        let mut lower = SecurityPolicy::dev_default();
        lower.require_auditor = false;
        lower.npm_ignore_scripts = false;
        lower.allowed_sources = vec![
            "https://registry.corp.internal/team-a".into(),
            "https://registry.corp.internal.attacker.com/".into(),
        ];
        lower.approved_js_engines = vec![PathBuf::from("/opt/bun"), PathBuf::from("/usr/bin/node")];

        let (merged, warnings) = ceiling.merge_ceiling(&lower);
        assert_eq!(
            merged.allowed_sources,
            vec!["https://registry.corp.internal/team-a".to_string()]
        );
        assert_eq!(merged.approved_js_engines, vec![PathBuf::from("/opt/bun")]);
        assert!(merged.require_auditor);
        assert!(!merged.allow_cargo_source_build);
        assert!(merged.npm_ignore_scripts);
        assert!(warnings.iter().any(|w| w.contains("require_auditor")));
        assert!(warnings
            .iter()
            .any(|w| w.contains("allow_cargo_source_build")));
        assert!(warnings.iter().any(|w| w.contains("npm_ignore_scripts")));

        // 无交集场景应保留上层列表并告警
        lower.allowed_sources = vec!["https://evil.example.com/".into()];
        lower.approved_js_engines = vec![PathBuf::from("/usr/bin/node")];
        let (no_overlap, no_overlap_warnings) = ceiling.merge_ceiling(&lower);
        assert_eq!(no_overlap.allowed_sources, ceiling.allowed_sources);
        assert_eq!(no_overlap.approved_js_engines, ceiling.approved_js_engines);
        assert!(no_overlap_warnings
            .iter()
            .any(|w| w.contains("allowed_sources")));
        assert!(no_overlap_warnings
            .iter()
            .any(|w| w.contains("approved_js_engines")));
    }

    #[test]
    fn prefix_boundary_prevents_domain_suffix_bypass() {
        let mut strict = SecurityPolicy::strict_default();
        strict.allowed_sources = vec!["https://npm.corp.internal".into()];

        assert!(strict
            .check_source_allowed("https://npm.corp.internal/@team/pkg")
            .is_ok());
        assert!(strict
            .check_source_allowed("https://npm.corp.internal")
            .is_ok());
        assert!(strict
            .check_source_allowed("https://npm.corp.internal.attacker.com/")
            .is_err());

        // 空前缀不得匹配任何路径
        let mut permissive = SecurityPolicy::permissive_default();
        permissive.exemptions.push(PolicyExemption {
            origin_prefix: String::new(),
            allow_unsigned_native: true,
            skip_auditor: false,
        });
        assert!(permissive
            .check_loader_allowed(TrustLevel::Community, LoaderKind::Native, "npm:@any/pkg")
            .is_err());
    }

    #[test]
    fn dev_mode_allows_dev_native_but_still_forbids_community_native() {
        let dev = SecurityPolicy::dev_default();
        assert!(dev
            .check_loader_allowed(TrustLevel::Dev, LoaderKind::Native, "local:./my-plugin")
            .is_ok());
        assert!(dev
            .check_loader_allowed(
                TrustLevel::Community,
                LoaderKind::Native,
                "npm:@evil/native"
            )
            .is_err());
    }

    #[test]
    fn permissive_blocks_cargo_source_build_when_disabled() {
        let mut permissive = SecurityPolicy::permissive_default();
        assert!(permissive.check_cargo_source_build_allowed().is_ok());
        permissive.allow_cargo_source_build = false;
        let err = permissive.check_cargo_source_build_allowed().unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied);
    }

    #[test]
    fn loopback_capture_policy_defaults_explicit_strict_and_ceiling_tightening() {
        assert!(!SecurityPolicy::strict_default().allow_loopback_capture);
        assert!(SecurityPolicy::permissive_default().allow_loopback_capture);
        assert!(SecurityPolicy::dev_default().allow_loopback_capture);

        let strict_default = SecurityPolicy::parse_toml("mode = \"strict\"").unwrap();
        assert!(!strict_default.allow_loopback_capture);
        let strict_explicit =
            SecurityPolicy::parse_toml("mode = \"strict\"\nallow_loopback_capture = true").unwrap();
        assert!(strict_explicit.allow_loopback_capture);

        let perm_default = SecurityPolicy::parse_toml("mode = \"permissive\"").unwrap();
        assert!(perm_default.allow_loopback_capture);
        let perm_disabled =
            SecurityPolicy::parse_toml("mode = \"permissive\"\nallow_loopback_capture = false")
                .unwrap();
        assert!(!perm_disabled.allow_loopback_capture);

        let (merged, warnings) = strict_default.merge_ceiling(&strict_explicit);
        assert!(!merged.allow_loopback_capture);
        assert!(warnings
            .iter()
            .any(|w| w.contains("allow_loopback_capture")));

        let (tightened, _) = perm_default.merge_ceiling(&perm_disabled);
        assert!(!tightened.allow_loopback_capture);
    }
}
