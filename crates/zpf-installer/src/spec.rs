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

fn validate_safe_git_ref(gr: &str) -> Result<String> {
    if gr.is_empty() {
        return Err(InstallError::InvalidSpec("GitHub @ref 不能为空".into()));
    }
    if gr.starts_with('-') || gr.starts_with('/') {
        return Err(InstallError::InvalidSpec(format!(
            "GitHub @ref 不能以 `-` 或 `/` 开头: `{gr}`"
        )));
    }
    if gr.contains("..") || gr.contains('\\') || gr.contains('?') || gr.contains('#') {
        return Err(InstallError::InvalidSpec(format!(
            "GitHub @ref 包含非法路径或注入字符: `{gr}`"
        )));
    }
    if gr.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(InstallError::InvalidSpec(format!(
            "GitHub @ref 不能包含空白或控制字符: `{gr}`"
        )));
    }
    Ok(gr.to_string())
}

fn validate_safe_version_req(ver: &str) -> Result<String> {
    let trimmed = ver.trim();
    if trimmed.is_empty() {
        return Err(InstallError::InvalidSpec("版本约束不能为空".into()));
    }
    if trimmed.starts_with('-') {
        return Err(InstallError::InvalidSpec(format!(
            "版本约束不能以 `-` 开头: `{ver}`"
        )));
    }
    if trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('?')
        || trimmed.contains('#')
    {
        return Err(InstallError::InvalidSpec(format!(
            "版本约束包含非法路径或注入字符: `{ver}`"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(InstallError::InvalidSpec(format!(
            "版本约束包含控制字符: `{ver}`"
        )));
    }
    if !trimmed.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(c, '^' | '~' | '>' | '<' | '=' | ',' | '*' | ' ' | '.' | '-' | '+')
    }) {
        return Err(InstallError::InvalidSpec(format!(
            "版本约束包含非法字符: `{ver}`"
        )));
    }
    Ok(trimmed.to_string())
}

fn validate_zpk_url(raw_url: &str) -> Result<String> {
    let u = raw_url.trim();
    let after_scheme = u
        .strip_prefix("https://")
        .or_else(|| u.strip_prefix("http://"))
        .ok_or_else(|| {
            InstallError::InvalidSpec(format!("`zpk:` 仅支持 http:// 或 https:// URL: `{u}`"))
        })?;
    if u.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(InstallError::InvalidSpec(format!(
            "`zpk:` URL 不能包含空白或控制字符: `{u}`"
        )));
    }
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    let host = if host_port.starts_with('[') {
        host_port
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    if host.is_empty() {
        return Err(InstallError::InvalidSpec(format!(
            "`zpk:` URL 缺少有效主机名: `{u}`"
        )));
    }
    Ok(u.to_string())
}

fn normalize_dir_path(raw_path: &str) -> PathBuf {
    let trimmed = raw_path.trim_end_matches('/');
    if trimmed.is_empty() && raw_path.starts_with('/') {
        PathBuf::from("/")
    } else {
        PathBuf::from(trimmed)
    }
}

fn split_pkg_and_version(value: &str) -> Result<(&str, Option<String>)> {
    // 处理 scoped npm 包 `@scope/pkg@^1.0`：跳过前导 `@` 再从右侧找版本分隔符
    let search_start = if value.starts_with('@') { 1 } else { 0 };
    if let Some(rel_idx) = value[search_start..].rfind('@') {
        let idx = search_start + rel_idx;
        let name = &value[..idx];
        let ver = &value[idx + 1..];
        let validated = validate_safe_version_req(ver)?;
        Ok((name, Some(validated)))
    } else {
        Ok((value, None))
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
                path: normalize_dir_path(p),
            });
        }
        if s.starts_with("./") || s.starts_with("../") || s.starts_with('/') {
            return Ok(Self::Dir {
                path: normalize_dir_path(s),
            });
        }
        if let Some(url) = s.strip_prefix("zpk:") {
            return Ok(Self::ZpkUrl {
                url: validate_zpk_url(url)?,
            });
        }
        if s.starts_with("https://") || s.starts_with("http://") {
            let path_part = s.split(['?', '#']).next().unwrap_or("");
            if path_part.ends_with(".zpk") {
                return Ok(Self::ZpkUrl {
                    url: validate_zpk_url(s)?,
                });
            }
        }
        if let Some(rest) = s.strip_prefix("github:") {
            let (before_sub, subpath) = match rest.split_once('#') {
                Some((head, sub)) => (head, Some(validate_safe_subpath(sub)?)),
                None => (rest, None),
            };
            let (repo_part, git_ref) = match before_sub.split_once('@') {
                Some((r, gr)) => (r, Some(validate_safe_git_ref(gr)?)),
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
                let (pkg, version_req) = split_pkg_and_version(value.trim())?;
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
                let (crate_name, version_req) = split_pkg_and_version(value.trim())?;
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
            Self::Dir { path } => {
                let raw = path.to_string_lossy();
                let normalized_path = normalize_dir_path(&raw);
                let normalized_str = normalized_path.to_string_lossy();
                let sanitized = sanitize_local_id(&normalized_path);
                let hash = blake3::hash(normalized_str.as_bytes()).to_hex();
                PluginOrigin::Local {
                    id: format!("{sanitized}-{}", &hash[..8]),
                }
            }
        }
    }

    /// 返回用于 `plugins.lock.json` 与 `SecurityPolicy::check_source_allowed` 的规范键。
    pub fn source_key(&self) -> String {
        match self {
            Self::ZpkUrl { url } => format!("zpk+{url}"),
            Self::Dir { path } => {
                let raw = path.to_string_lossy();
                let normalized_path = normalize_dir_path(&raw);
                format!("dir:{}", normalized_path.display())
            }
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

    #[test]
    fn rejects_unsafe_git_ref_version_req_empty_at_and_bad_zpk_url() {
        assert!(InstallSpec::parse("github:alice/repo@../../evil").is_err());
        assert!(InstallSpec::parse("github:alice/repo@-flag").is_err());
        assert!(InstallSpec::parse("github:alice/repo@/abs").is_err());
        assert!(InstallSpec::parse("github:alice/repo@bad ref").is_err());
        assert!(InstallSpec::parse("github:alice/repo@").is_err());

        assert!(InstallSpec::parse("npm:pkg@../../evil").is_err());
        assert!(InstallSpec::parse("npm:pkg@-flag").is_err());
        assert!(InstallSpec::parse("npm:pkg@").is_err());
        assert!(InstallSpec::parse("cargo:foo@").is_err());
        assert!(InstallSpec::parse("cargo:foo@1.0;id").is_err());

        assert!(InstallSpec::parse("zpk:https://").is_err());
        assert!(InstallSpec::parse("zpk:https:///a.zpk").is_err());
        assert!(InstallSpec::parse("zpk:https://a.com/x y.zpk").is_err());

        assert_eq!(
            InstallSpec::parse("zpk:https://a.com/x.zpk?sig=1").unwrap(),
            InstallSpec::ZpkUrl {
                url: "https://a.com/x.zpk?sig=1".into(),
            }
        );
        assert_eq!(
            InstallSpec::parse("https://a.com/x.zpk?sig=1").unwrap(),
            InstallSpec::ZpkUrl {
                url: "https://a.com/x.zpk?sig=1".into(),
            }
        );
    }

    #[test]
    fn normalizes_dir_trailing_slashes_and_avoids_derived_origin_collision() {
        let dir_a = InstallSpec::parse("dir:/tmp/a/my-plugin").unwrap();
        let dir_a_slash = InstallSpec::parse("dir:/tmp/a/my-plugin/").unwrap();
        let dir_b = InstallSpec::parse("dir:/tmp/b/my-plugin").unwrap();

        assert_eq!(dir_a, dir_a_slash);
        assert_eq!(dir_a.derived_origin(), dir_a_slash.derived_origin());
        assert_ne!(dir_a.derived_origin(), dir_b.derived_origin());

        let origin_str = dir_a.derived_origin().to_string();
        assert!(origin_str.starts_with("local:my-plugin-"));
        assert!(PluginOrigin::parse(&origin_str).is_ok());

        assert_eq!(
            InstallSpec::parse("dir:/").unwrap(),
            InstallSpec::Dir {
                path: PathBuf::from("/"),
            }
        );
    }
}
