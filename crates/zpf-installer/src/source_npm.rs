//! `npm:` / `npm+<alias>:` 来源安装器：强制 SRI `integrity` 校验与 `--ignore-scripts` 依赖安装。

use std::collections::BTreeMap;
use std::path::Path;

use semver::{Version, VersionReq};
use zpf_kernel::manifest_loader::{load_manifest_from_dir, LoadedManifest, ManifestLoadOptions};

use crate::archive::{unpack_tar_gz_safe, verify_sri_integrity, ArchiveLimits};
use crate::error::{InstallError, Result};
use crate::http::HttpClient;

/// `npm:` 来源安装配置。
#[derive(Debug, Clone)]
pub struct NpmSourceConfig {
    pub default_registry: String,
    pub named_registries: BTreeMap<String, String>,
    pub run_dep_install: bool,
}

impl Default for NpmSourceConfig {
    fn default() -> Self {
        Self {
            default_registry: "https://registry.npmjs.org".into(),
            named_registries: BTreeMap::new(),
            run_dep_install: true,
        }
    }
}

/// npm 包拉取并解包后的结果元数据。
#[derive(Debug, Clone)]
pub struct NpmFetched {
    pub version: String,
    pub tarball_url: String,
    pub integrity: String,
    pub manifest: LoadedManifest,
}

/// 校验 URL 必须为 `http://` 或 `https://`，不含空白或 ASCII 控制字符，且主机名非空。
fn validate_http_url(label: &str, raw: &str) -> Result<String> {
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(InstallError::InvalidSpec(format!(
            "{label} 不能包含空白或控制字符: `{raw:?}`"
        )));
    }
    let after_scheme = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))
        .ok_or_else(|| {
            InstallError::InvalidSpec(format!("{label} 仅支持 http:// 或 https:// URL: `{raw}`"))
        })?;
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
            "{label} 缺少有效主机名: `{raw}`"
        )));
    }
    Ok(raw.to_string())
}

/// 校验 npm 包名非空、无首尾空白，且不含空白、反斜杠、控制字符、`?` 或 `#`。
fn validate_npm_package_name(package: &str) -> Result<()> {
    if package.is_empty() {
        return Err(InstallError::InvalidSpec("npm 包名不能为空".into()));
    }
    if package.trim() != package {
        return Err(InstallError::InvalidSpec(format!(
            "npm 包名不能包含首尾空白: `{package:?}`"
        )));
    }
    if package
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '?' | '#' | '\\'))
    {
        return Err(InstallError::InvalidSpec(format!(
            "npm 包名包含非法字符: `{package:?}`"
        )));
    }
    Ok(())
}

fn encode_npm_package_for_url(package: &str) -> String {
    package.replace('/', "%2F")
}

fn select_npm_version(
    meta: &serde_json::Value,
    req_raw: Option<&str>,
) -> Result<(Version, String, String)> {
    let versions = meta
        .get("versions")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| InstallError::Manifest("npm metadata 缺少 versions 对象".into()))?;
    let req = match req_raw {
        Some(r) => VersionReq::parse(r)
            .map_err(|e| InstallError::InvalidSpec(format!("无效 npm 版本范围 `{r}`: {e}")))?,
        None => VersionReq::STAR,
    };

    let mut matched: Vec<(Version, &serde_json::Value)> = versions
        .iter()
        .filter_map(|(k, v)| {
            let ver = Version::parse(k).ok()?;
            if req.matches(&ver) {
                Some((ver, v))
            } else {
                None
            }
        })
        .collect();
    matched.sort_by(|a, b| a.0.cmp(&b.0));
    let (ver, entry) = matched
        .pop()
        .ok_or_else(|| InstallError::NotFound(format!("未找到满足 `{req}` 的 npm 版本")))?;
    let dist = entry
        .get("dist")
        .ok_or_else(|| InstallError::Manifest(format!("版本 {ver} 缺少 dist 字段")))?;
    let tarball = dist
        .get("tarball")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| InstallError::Manifest(format!("版本 {ver} 缺少 dist.tarball")))?
        .to_string();
    let integrity = dist
        .get("integrity")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            InstallError::IntegrityMismatch(format!("版本 {ver} 缺少必需的 dist.integrity SRI"))
        })?
        .to_string();
    Ok((ver, tarball, integrity))
}

fn has_runtime_dependencies(pkg_dir: &Path) -> bool {
    let Ok(raw) = std::fs::read_to_string(pkg_dir.join("package.json")) else {
        return false;
    };
    let Ok(json) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return false;
    };
    json.get("dependencies")
        .and_then(serde_json::Value::as_object)
        .is_some_and(|m| !m.is_empty())
}

async fn install_npm_deps_ignore_scripts(pkg_dir: &Path) -> Result<()> {
    let use_bun = which_exists("bun");
    let mut cmd = if use_bun {
        let mut c = tokio::process::Command::new("bun");
        c.args(["install", "--production", "--ignore-scripts"]);
        c
    } else {
        let mut c = tokio::process::Command::new("npm");
        c.args(["install", "--omit=dev", "--ignore-scripts"]);
        c
    };
    cmd.current_dir(pkg_dir);
    #[cfg(windows)]
    {
        // 避免 Windows 无控制台 GUI 进程拉起子进程时弹出黑色命令行窗口
        cmd.creation_flags(0x0800_0000);
    }
    let out = cmd
        .output()
        .await
        .map_err(|e| InstallError::ProcessFailed(format!("安装 npm 依赖失败: {e}")))?;
    if !out.status.success() {
        return Err(InstallError::ProcessFailed(format!(
            "安装 npm 依赖退出异常: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

fn which_exists(bin: &str) -> bool {
    let Some(path_os) = std::env::var_os("PATH") else {
        return false;
    };
    let exe = format!("{bin}{}", std::env::consts::EXE_SUFFIX);
    std::env::split_paths(&path_os).any(|d| d.join(&exe).is_file())
}

/// 拉取 npm 包元信息与 tarball、强校验 SRI、防御性解包并按需以 `--ignore-scripts` 安装生产依赖。
pub async fn fetch_and_unpack_npm(
    http: &dyn HttpClient,
    cfg: &NpmSourceConfig,
    registry_alias: Option<&str>,
    package: &str,
    version_req: Option<&str>,
    staging_dir: &Path,
    manifest_opts: &ManifestLoadOptions,
) -> Result<NpmFetched> {
    validate_npm_package_name(package)?;
    let raw_base = match registry_alias {
        Some(alias) => cfg
            .named_registries
            .get(alias)
            .ok_or_else(|| InstallError::NotFound(format!("未配置 npm registry 别名 `{alias}`")))?
            .as_str(),
        None => cfg.default_registry.as_str(),
    };
    let validated_base = validate_http_url("npm registry URL", raw_base)?;
    let base = validated_base.trim_end_matches('/');
    let meta_url = format!("{base}/{}", encode_npm_package_for_url(package));
    let meta_bytes = http.get_bytes(&meta_url, &[]).await?;
    let meta: serde_json::Value = serde_json::from_slice(&meta_bytes)
        .map_err(|e| InstallError::Manifest(format!("解析 npm metadata 失败: {e}")))?;
    let (ver, raw_tarball_url, integrity) = select_npm_version(&meta, version_req)?;
    let tarball_url = validate_http_url("npm dist.tarball URL", &raw_tarball_url)?;

    let tgz_bytes = http.get_bytes(&tarball_url, &[]).await?;
    verify_sri_integrity(&tgz_bytes, &integrity)?;
    unpack_tar_gz_safe(&tgz_bytes, staging_dir, 1, &ArchiveLimits::default())?;

    if cfg.run_dep_install && has_runtime_dependencies(staging_dir) {
        install_npm_deps_ignore_scripts(staging_dir).await?;
    }
    let manifest = load_manifest_from_dir(staging_dir, manifest_opts)
        .map_err(|e| InstallError::Manifest(e.to_string()))?;

    Ok(NpmFetched {
        version: ver.to_string(),
        tarball_url,
        integrity,
        manifest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use ring::digest;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use tempfile::tempdir;

    struct MockHttp {
        responses: HashMap<String, Vec<u8>>,
        requested: Arc<Mutex<Vec<String>>>,
    }

    impl MockHttp {
        fn new(responses: HashMap<String, Vec<u8>>) -> Self {
            Self {
                responses,
                requested: Arc::new(Mutex::new(Vec::new())),
            }
        }
    }

    #[async_trait]
    impl HttpClient for MockHttp {
        async fn get_bytes(&self, url: &str, _headers: &[(&str, &str)]) -> Result<Vec<u8>> {
            self.requested.lock().unwrap().push(url.to_string());
            self.responses
                .get(url)
                .cloned()
                .ok_or_else(|| InstallError::NotFound(url.to_string()))
        }
    }

    fn build_npm_tgz(pkg_json: &[u8]) -> (Vec<u8>, String) {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut builder = tar::Builder::new(&mut gz);
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(pkg_json.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            builder
                .append_data(&mut hdr, "package/package.json", pkg_json)
                .unwrap();
            let entry = b"export default {}";
            let mut hdr2 = tar::Header::new_gnu();
            hdr2.set_size(entry.len() as u64);
            hdr2.set_mode(0o644);
            hdr2.set_cksum();
            builder
                .append_data(&mut hdr2, "package/index.ts", &entry[..])
                .unwrap();
            builder.finish().unwrap();
        }
        let bytes = gz.finish().unwrap();
        let sri = format!(
            "sha512-{}",
            STANDARD.encode(digest::digest(&digest::SHA512, &bytes).as_ref())
        );
        (bytes, sri)
    }

    #[tokio::test]
    async fn installs_matching_semver_from_named_registry_and_verifies_sri() {
        let pkg_json =
            br#"{"name":"@corp/demo","version":"1.2.0","main":"./index.ts","zpf":{"loader":"js"}}"#;
        let (tgz, sri) = build_npm_tgz(pkg_json);
        let meta = serde_json::json!({
            "versions": {
                "1.1.0": { "dist": { "tarball": "https://npm.corp.internal/1.1.0.tgz", "integrity": sri } },
                "1.2.0": { "dist": { "tarball": "https://npm.corp.internal/1.2.0.tgz", "integrity": sri } },
                "2.0.0": { "dist": { "tarball": "https://npm.corp.internal/2.0.0.tgz", "integrity": sri } }
            }
        });
        let mut map = HashMap::new();
        map.insert(
            "https://npm.corp.internal/@corp%2Fdemo".into(),
            serde_json::to_vec(&meta).unwrap(),
        );
        map.insert("https://npm.corp.internal/1.2.0.tgz".into(), tgz);

        let mut cfg = NpmSourceConfig {
            run_dep_install: false,
            ..Default::default()
        };
        cfg.named_registries
            .insert("corp".into(), "https://npm.corp.internal".into());

        let dst = tempdir().unwrap();
        let fetched = fetch_and_unpack_npm(
            &MockHttp::new(map),
            &cfg,
            Some("corp"),
            "@corp/demo",
            Some("^1.0"),
            dst.path(),
            &ManifestLoadOptions::default(),
        )
        .await
        .unwrap();
        assert_eq!(fetched.version, "1.2.0");
        assert_eq!(fetched.manifest.manifest.plugin.name, "@corp/demo");
        assert!(dst.path().join("index.ts").is_file());
    }

    #[tokio::test]
    async fn rejects_tampered_sri_integrity() {
        let pkg_json =
            br#"{"name":"demo","version":"1.0.0","main":"./index.ts","zpf":{"loader":"js"}}"#;
        let (tgz, _) = build_npm_tgz(pkg_json);
        let bad_sri = format!("sha512-{}", STANDARD.encode([0u8; 64]));
        let meta = serde_json::json!({
            "versions": {
                "1.0.0": { "dist": { "tarball": "https://registry.npmjs.org/demo.tgz", "integrity": bad_sri } }
            }
        });
        let mut map = HashMap::new();
        map.insert(
            "https://registry.npmjs.org/demo".into(),
            serde_json::to_vec(&meta).unwrap(),
        );
        map.insert("https://registry.npmjs.org/demo.tgz".into(), tgz);

        let dst = tempdir().unwrap();
        let err = fetch_and_unpack_npm(
            &MockHttp::new(map),
            &NpmSourceConfig {
                run_dep_install: false,
                ..Default::default()
            },
            None,
            "demo",
            None,
            dst.path(),
            &ManifestLoadOptions::default(),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, InstallError::IntegrityMismatch(_)));
    }

    #[tokio::test]
    async fn rejects_missing_sri_integrity() {
        let meta = serde_json::json!({
            "versions": {
                "1.0.0": { "dist": { "tarball": "https://registry.npmjs.org/demo.tgz" } }
            }
        });
        let mut map = HashMap::new();
        map.insert(
            "https://registry.npmjs.org/demo".into(),
            serde_json::to_vec(&meta).unwrap(),
        );

        let dst = tempdir().unwrap();
        let err = fetch_and_unpack_npm(
            &MockHttp::new(map),
            &NpmSourceConfig {
                run_dep_install: false,
                ..Default::default()
            },
            None,
            "demo",
            None,
            dst.path(),
            &ManifestLoadOptions::default(),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, InstallError::IntegrityMismatch(_)));
    }

    #[tokio::test]
    async fn rejects_invalid_tarball_and_registry_url_schemes() {
        let pkg_json =
            br#"{"name":"demo","version":"1.0.0","main":"./index.ts","zpf":{"loader":"js"}}"#;
        let (_, sri) = build_npm_tgz(pkg_json);

        // 非法 dist.tarball：file://、ftp://、CRLF 注入均应在发起 tarball 请求前被拦截
        for bad_tarball in [
            "file:///etc/passwd",
            "ftp://registry.npmjs.org/demo.tgz",
            "https://registry.npmjs.org/demo.tgz\r\nX-Injected: 1",
            "https://",
        ] {
            let meta = serde_json::json!({
                "versions": {
                    "1.0.0": { "dist": { "tarball": bad_tarball, "integrity": sri } }
                }
            });
            let mut map = HashMap::new();
            map.insert(
                "https://registry.npmjs.org/demo".into(),
                serde_json::to_vec(&meta).unwrap(),
            );
            let http = MockHttp::new(map);
            let requested = Arc::clone(&http.requested);
            let dst = tempdir().unwrap();
            let err = fetch_and_unpack_npm(
                &http,
                &NpmSourceConfig {
                    run_dep_install: false,
                    ..Default::default()
                },
                None,
                "demo",
                None,
                dst.path(),
                &ManifestLoadOptions::default(),
            )
            .await
            .unwrap_err();
            assert!(
                matches!(err, InstallError::InvalidSpec(_)),
                "tarball `{bad_tarball}` 应返回 InvalidSpec，实际: {err:?}"
            );
            let reqs = requested.lock().unwrap();
            assert_eq!(reqs.len(), 1, "不应请求非法 tarball URL `{bad_tarball}`");
        }

        // 非法 registry 基础 URL
        for bad_registry in [
            "file:///etc/passwd",
            "ftp://npm.internal",
            "https://npm.internal\r\nEvil: true",
            " https://npm.internal",
            "https://",
        ] {
            let http = MockHttp::new(HashMap::new());
            let requested = Arc::clone(&http.requested);
            let cfg = NpmSourceConfig {
                default_registry: bad_registry.into(),
                run_dep_install: false,
                ..Default::default()
            };
            let dst = tempdir().unwrap();
            let err = fetch_and_unpack_npm(
                &http,
                &cfg,
                None,
                "demo",
                None,
                dst.path(),
                &ManifestLoadOptions::default(),
            )
            .await
            .unwrap_err();
            assert!(
                matches!(err, InstallError::InvalidSpec(_)),
                "registry `{bad_registry}` 应返回 InvalidSpec，实际: {err:?}"
            );
            assert!(
                requested.lock().unwrap().is_empty(),
                "不应请求非法 registry `{bad_registry}`"
            );
        }
    }

    #[tokio::test]
    async fn rejects_invalid_package_name() {
        for bad_pkg in ["", " demo", "demo ", "demo?x=1", "demo#frag", "de\rmo"] {
            let http = MockHttp::new(HashMap::new());
            let dst = tempdir().unwrap();
            let err = fetch_and_unpack_npm(
                &http,
                &NpmSourceConfig {
                    run_dep_install: false,
                    ..Default::default()
                },
                None,
                bad_pkg,
                None,
                dst.path(),
                &ManifestLoadOptions::default(),
            )
            .await
            .unwrap_err();
            assert!(
                matches!(err, InstallError::InvalidSpec(_)),
                "package `{bad_pkg:?}` 应返回 InvalidSpec，实际: {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn rejects_unknown_registry_alias() {
        let http = MockHttp::new(HashMap::new());
        let dst = tempdir().unwrap();
        let err = fetch_and_unpack_npm(
            &http,
            &NpmSourceConfig {
                run_dep_install: false,
                ..Default::default()
            },
            Some("missing"),
            "demo",
            None,
            dst.path(),
            &ManifestLoadOptions::default(),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, InstallError::NotFound(_)));
    }

    #[tokio::test]
    async fn rejects_when_no_matching_semver_version() {
        let pkg_json =
            br#"{"name":"demo","version":"1.0.0","main":"./index.ts","zpf":{"loader":"js"}}"#;
        let (_, sri) = build_npm_tgz(pkg_json);
        let meta = serde_json::json!({
            "versions": {
                "1.0.0": { "dist": { "tarball": "https://registry.npmjs.org/demo.tgz", "integrity": sri } }
            }
        });
        let mut map = HashMap::new();
        map.insert(
            "https://registry.npmjs.org/demo".into(),
            serde_json::to_vec(&meta).unwrap(),
        );

        let dst = tempdir().unwrap();
        let err = fetch_and_unpack_npm(
            &MockHttp::new(map),
            &NpmSourceConfig {
                run_dep_install: false,
                ..Default::default()
            },
            None,
            "demo",
            Some("^2.0"),
            dst.path(),
            &ManifestLoadOptions::default(),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, InstallError::NotFound(_)));
    }
}
