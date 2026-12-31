//! 内核级安全模式（`strict` / `permissive` / `dev`）、信任分级与单向 Policy Ceiling 合并门禁。

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::{ErrorCode, ZpfError};
use crate::manifest::LoaderKind;

fn default_true() -> bool {
    true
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

/// 严格模式下的细粒度企业豁免项。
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
            approved_js_engines: Vec::new(),
            exemptions: Vec::new(),
        }
    }

    /// 从 TOML 字符串解析策略并执行模式不变量钳制。
    pub fn parse_toml(raw: &str) -> Result<Self, String> {
        let mut policy: Self =
            toml::from_str(raw).map_err(|e| format!("解析 SecurityPolicy TOML 失败: {e}"))?;
        policy.clamp_invariants();
        Ok(policy)
    }

    /// 对单项策略强制施加模式底线不变量。
    fn clamp_invariants(&mut self) {
        if self.mode == SecurityMode::Strict {
            self.require_locked = true;
            self.allow_cargo_source_build = false;
            self.allow_managed_js_runtime_download = false;
            self.allow_js_inspect = false;
            self.npm_ignore_scripts = true;
        } else if self.mode == SecurityMode::Permissive {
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

        let allowed_sources = if self.allowed_sources.is_empty() {
            lower.allowed_sources.clone()
        } else if lower.allowed_sources.is_empty() {
            self.allowed_sources.clone()
        } else {
            let narrowed: Vec<String> = lower
                .allowed_sources
                .iter()
                .filter(|s| self.allowed_sources.iter().any(|c| s.starts_with(c)))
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
        } else {
            self.approved_js_engines.clone()
        };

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
            approved_js_engines,
            exemptions: if self.mode == SecurityMode::Strict {
                self.exemptions.clone()
            } else {
                lower.exemptions.clone()
            },
        };
        merged.clamp_invariants();
        (merged, warnings)
    }

    fn has_unsigned_native_exemption(&self, origin: &str) -> bool {
        self.exemptions
            .iter()
            .any(|e| e.allow_unsigned_native && origin.starts_with(&e.origin_prefix))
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
                format!(
                    "strict 安全模式拒绝加载未签名插件 `{origin}`（trust={trust:?}）"
                ),
            ));
        }
        if loader == LoaderKind::Native {
            let allowed = match trust {
                TrustLevel::Core | TrustLevel::Verified => true,
                TrustLevel::Community => {
                    self.allow_unsigned_native || self.has_unsigned_native_exemption(origin)
                }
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
            .any(|prefix| spec.starts_with(prefix))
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
        assert!(strict
            .check_source_allowed("npm:@public/pkg")
            .is_err());
        assert!(strict.check_cargo_source_build_allowed().is_err());
        assert!(strict
            .check_loader_allowed(TrustLevel::Community, LoaderKind::Js, "npm:@public/pkg")
            .is_err());
    }
}
