//! 统一插件来源 Spec 解析器（支持 `npm:`、`cargo:`、`github:`、`zpk:`/`https://...zpk` 与 `dir:`）。

use std::path::PathBuf;

use zpf_kernel::ids::PluginOrigin;

use crate::error::{InstallError, Result};

/// 已解析的统一安装来源描述。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallSpec {
    Npm {
        registry: Option<String>,
        package: String,
        version_req: Option<String>,
    },
    Cargo {
        registry: Option<String>,
        crate_name: String,
        version_req: Option<String>,
    },
    GitHub {
        owner: String,
        repo: String,
        git_ref: Option<String>,
        subpath: Option<String>,
    },
    ZpkUrl {
        url: String,
    },
    Dir {
        path: PathBuf,
    },
}

fn validate_safe_subpath(sub: &str) -> Result<String> {
    let trimmed = sub.trim().trim_start_matches("./");
    if trimmed.is_empty() {
        return Err(InstallError::InvalidSpec("GitHub #subpath 不能为空".into()));
    }
    if trimmed.starts_with('/') || trimmed.contains('\\') {
        return Err(InstallError::InvalidSpec(format!(
            "GitHub #subpath 不允许绝对路径或反斜杠: `{sub}`"
        )));
    }
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(InstallError::InvalidSpec(format!(
                "GitHub #subpath 包含非法路径段: `{sub}`"
            )));
        }
    }
    Ok(trimmed.to_string())
}

fn split_pkg_and_version(value: &str) -> (&str, Option<String>) {
    // 处理 scoped npm 包 `@scope/pkg@^1.0`：跳过前导 `@` 再从右侧找版本分隔符
    let search_start = if value.starts_with('@') { 1 } else { 0 };
    if let Some(rel_idx) = value[search_start..].rfind('@') {
        let idx = search_start + rel_idx;
        let name = &value[..idx];
        let ver = value[idx + 1..].trim();
        let ver_opt = if ver.is_empty() {
            None
        } else {
            Some(ver.to_string())
        };
        (name, ver_opt)
    } else {
        (value, None)
    }
}

fn sanitize_local_id(path: &std::path::Path) -> String {
    let raw = path
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("local-plugin");
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch);
        } else {
            out.push('-');
        }
    }
    let cleaned = out.trim_matches('-');
    if cleaned.is_empty() {
        "local-plugin".into()
    } else {
        cleaned.to_string()
    }
}

impl InstallSpec {
    /// 解析统一来源 Spec 字符串并复用 `PluginOrigin::parse` 执行命名与路径穿越校验。
    pub fn parse(raw: &str) -> Result<Self> {
        let s = raw.trim();
        if s.is_empty() {
            return Err(InstallError::InvalidSpec("安装来源 Spec 不能为空".into()));
        }
        if let Some(rest) = s.strip_prefix("dir:") {
            let p = rest.trim();
            if p.is_empty() {
                return Err(InstallError::InvalidSpec("`dir:` 路径不能为空".into()));
            }
            return Ok(Self::Dir {
                path: PathBuf::from(p),
            });
        }
        if s.starts_with("./") || s.starts_with("../") || s.starts_with('/') {
            return Ok(Self::Dir {
                path: PathBuf::from(s),
            });
        }
        if let Some(url) = s.strip_prefix("zpk:") {
            let u = url.trim();
            if !u.starts_with("https://") && !u.starts_with("http://") {
                return Err(InstallError::InvalidSpec(format!(
                    "`zpk:` 仅支持 http:// 或 https:// URL: `{u}`"
                )));
            }
            return Ok(Self::ZpkUrl { url: u.to_string() });
        }
        if (s.starts_with("https://") || s.starts_with("http://")) && s.ends_with(".zpk") {
            return Ok(Self::ZpkUrl { url: s.to_string() });
        }
        if let Some(rest) = s.strip_prefix("github:") {
            let (before_sub, subpath) = match rest.split_once('#') {
                Some((head, sub)) => (head, Some(validate_safe_subpath(sub)?)),
                None => (rest, None),
            };
            let (repo_part, git_ref) = match before_sub.split_once('@') {
                Some((r, gr)) if !gr.trim().is_empty() => (r, Some(gr.trim().to_string())),
                Some((r, _)) => (r, None),
                None => (before_sub, None),
            };
            let origin_str = format!("github:{repo_part}");
            let parsed = PluginOrigin::parse(&origin_str).map_err(InstallError::InvalidSpec)?;
            let PluginOrigin::GitHub { owner, repo } = parsed else {
                return Err(InstallError::InvalidSpec(format!(
                    "无效的 GitHub Spec: `{raw}`"
                )));
            };
            return Ok(Self::GitHub {
                owner,
                repo,
                git_ref,
                subpath,
            });
        }
        if let Some((scheme, value)) = s.split_once(':') {
            if scheme == "npm" || scheme.starts_with("npm+") {
                let (pkg, version_req) = split_pkg_and_version(value.trim());
                let origin_str = format!("{scheme}:{pkg}");
                let parsed = PluginOrigin::parse(&origin_str).map_err(InstallError::InvalidSpec)?;
                let PluginOrigin::Npm { registry, package } = parsed else {
                    return Err(InstallError::InvalidSpec(format!("无效的 npm Spec: `{raw}`")));
                };
                return Ok(Self::Npm {
                    registry,
                    package,
                    version_req,
                });
            }
            if scheme == "cargo" || scheme.starts_with("cargo+") {
                let (crate_name, version_req) = split_pkg_and_version(value.trim());
                let origin_str = format!("{scheme}:{crate_name}");
                let parsed = PluginOrigin::parse(&origin_str).map_err(InstallError::InvalidSpec)?;
                let PluginOrigin::Cargo {
                    registry,
                    crate_name,
                } = parsed
                else {
                    return Err(InstallError::InvalidSpec(format!(
                        "无效的 Cargo Spec: `{raw}`"
                    )));
                };
                return Ok(Self::Cargo {
                    registry,
                    crate_name,
                    version_req,
                });
            }
        }
        Err(InstallError::InvalidSpec(format!(
            "不支持的安装来源格式 `{raw}`（支持 npm:、cargo:、github:、zpk:、dir:）"
        )))
    }

    /// 派生不可伪造的规范来源身份（严禁信任插件清单自报的 origin）。
    pub fn derived_origin(&self) -> PluginOrigin {
        match self {
            Self::Npm { registry, package, .. } => PluginOrigin::Npm {
                registry: registry.clone(),
                package: package.clone(),
            },
            Self::Cargo {
                registry,
                crate_name,
                ..
            } => PluginOrigin::Cargo {
                registry: registry.clone(),
                crate_name: crate_name.clone(),
            },
            Self::GitHub { owner, repo, .. } => PluginOrigin::GitHub {
                owner: owner.clone(),
                repo: repo.clone(),
            },
            Self::ZpkUrl { url } => {
                let hash = blake3::hash(url.as_bytes()).to_hex();
                PluginOrigin::Local {
                    id: format!("zpk-{}", &hash[..12]),
                }
            }
            Self::Dir { path } => PluginOrigin::Local {
                id: sanitize_local_id(path),
            },
        }
    }

    /// 返回用于 `plugins.lock.json` 与 `SecurityPolicy::check_source_allowed` 的规范键。
    pub fn source_key(&self) -> String {
        match self {
            Self::ZpkUrl { url } => format!("zpk+{url}"),
            Self::Dir { path } => format!("dir:{}", path.display()),
            other => other.derived_origin().to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_npm_cargo_github_zpk_and_dir_specs() {
        assert_eq!(
            InstallSpec::parse("npm:@community/zf-jira@^1.2").unwrap(),
            InstallSpec::Npm {
                registry: None,
                package: "@community/zf-jira".into(),
                version_req: Some("^1.2".into()),
            }
        );
        assert_eq!(
            InstallSpec::parse("npm+corp:simple-plugin").unwrap(),
            InstallSpec::Npm {
                registry: Some("corp".into()),
                package: "simple-plugin".into(),
                version_req: None,
            }
        );
        assert_eq!(
            InstallSpec::parse("cargo:zf-plugin-feishu@^0.3").unwrap(),
            InstallSpec::Cargo {
                registry: None,
                crate_name: "zf-plugin-feishu".into(),
                version_req: Some("^0.3".into()),
            }
        );
        assert_eq!(
            InstallSpec::parse("cargo+corp:internal_checker@0.2.0").unwrap(),
            InstallSpec::Cargo {
                registry: Some("corp".into()),
                crate_name: "internal_checker".into(),
                version_req: Some("0.2.0".into()),
            }
        );
        assert_eq!(
            InstallSpec::parse("github:alice/zf-plugin@v0.2.0#packages/core").unwrap(),
            InstallSpec::GitHub {
                owner: "alice".into(),
                repo: "zf-plugin".into(),
                git_ref: Some("v0.2.0".into()),
                subpath: Some("packages/core".into()),
            }
        );
        assert_eq!(
            InstallSpec::parse("zpk:https://plugins.corp.internal/a-1.0.zpk").unwrap(),
            InstallSpec::ZpkUrl {
                url: "https://plugins.corp.internal/a-1.0.zpk".into(),
            }
        );
        assert_eq!(
            InstallSpec::parse("https://plugins.corp.internal/b-1.0.zpk").unwrap(),
            InstallSpec::ZpkUrl {
                url: "https://plugins.corp.internal/b-1.0.zpk".into(),
            }
        );
        assert_eq!(
            InstallSpec::parse("dir:./my-plugin").unwrap(),
            InstallSpec::Dir {
                path: PathBuf::from("./my-plugin"),
            }
        );
        assert_eq!(
            InstallSpec::parse("./my-plugin").unwrap(),
            InstallSpec::Dir {
                path: PathBuf::from("./my-plugin"),
            }
        );
    }

    #[test]
    fn derives_canonical_origin_and_rejects_path_traversal() {
        let npm = InstallSpec::parse("npm:@community/zf-jira@^1.0").unwrap();
        assert_eq!(npm.derived_origin().to_string(), "npm:@community/zf-jira");
        assert_eq!(npm.source_key(), "npm:@community/zf-jira");

        let cargo = InstallSpec::parse("cargo+corp:my_crate@^0.1").unwrap();
        assert_eq!(cargo.derived_origin().to_string(), "cargo+corp:my_crate");

        let gh = InstallSpec::parse("github:alice/repo@main#sub").unwrap();
        assert_eq!(gh.derived_origin().to_string(), "github:alice/repo");

        assert!(InstallSpec::parse("").is_err());
        assert!(InstallSpec::parse("npm:../evil").is_err());
        assert!(InstallSpec::parse("cargo:bad/name").is_err());
        assert!(InstallSpec::parse("github:alice/repo@main#../escape").is_err());
        assert!(InstallSpec::parse("github:alice/..").is_err());
        assert!(InstallSpec::parse("zpk:ftp://bad/a.zpk").is_err());
        assert!(InstallSpec::parse("unknown:foo").is_err());
    }
}
