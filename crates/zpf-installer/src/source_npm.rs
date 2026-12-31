//! `npm:` / `npm+<alias>:` 来源安装器：强制 SRI `integrity` 校验与 `--ignore-scripts` 依赖安装。

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use semver::{Version, VersionReq};
use tokio::io::AsyncReadExt;
use zpf_kernel::ids::PluginOrigin;
use zpf_kernel::manifest_loader::{load_manifest_from_dir, LoadedManifest, ManifestLoadOptions};

use crate::archive::{unpack_tar_gz_safe, verify_sri_integrity, ArchiveLimits};
use crate::error::{InstallError, Result};
use crate::http::HttpClient;

/// 依赖安装子进程超时上限（120 秒）。
const DEP_INSTALL_TIMEOUT: Duration = Duration::from_secs(120);
/// 依赖安装子进程 stderr 缓冲上限（64 KiB），防止异常输出导致 OOM。
const MAX_DEP_STDERR_BYTES: usize = 64 * 1024;
/// 包目录内禁止携带的包管理器配置文件（防篡改 registry/proxy/script-shell）。
const FORBIDDEN_DEP_CONFIGS: &[&str] = &[".npmrc", "bunfig.toml"];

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

/// 校验可选 `:port` 段：非空、纯 ASCII 数字且为有效非零 `u16`。
fn validate_optional_port(label: &str, raw: &str, port_str: &str) -> Result<()> {
    if port_str.is_empty()
        || !port_str.bytes().all(|b| b.is_ascii_digit())
        || port_str.parse::<u16>().ok().filter(|&p| p > 0).is_none()
    {
        return Err(InstallError::InvalidSpec(format!(
            "{label} 包含无效端口号: `{raw}`"
        )));
    }
    Ok(())
}

/// 校验 URL 必须为 `http://` 或 `https://`，不含空白或 Unicode 控制字符，
/// 严格禁止 `userinfo@`、反斜杠与畸形 IPv6/端口；`registry` 基础 URL 额外禁止 `?` 与 `#`。
fn validate_http_url(label: &str, raw: &str, allow_query_fragment: bool) -> Result<String> {
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(InstallError::InvalidSpec(format!(
            "{label} 不能包含空白或 Unicode 控制字符: `{raw:?}`"
        )));
    }
    let after_scheme = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))
        .ok_or_else(|| {
            InstallError::InvalidSpec(format!("{label} 仅支持 http:// 或 https:// URL: `{raw}`"))
        })?;
    if !allow_query_fragment && (raw.contains('?') || raw.contains('#')) {
        return Err(InstallError::InvalidSpec(format!(
            "{label} 不能包含 `?` 或 `#`: `{raw}`"
        )));
    }
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return Err(InstallError::InvalidSpec(format!(
            "{label} 不允许包含 userinfo (`@`): `{raw}`"
        )));
    }
    if authority.contains('\\') {
        return Err(InstallError::InvalidSpec(format!(
            "{label} authority 不允许包含反斜杠: `{raw}`"
        )));
    }
    if authority.starts_with('[') {
        let Some(close_idx) = authority.find(']') else {
            return Err(InstallError::InvalidSpec(format!(
                "{label} IPv6 主机名缺少闭合 `]`: `{raw}`"
            )));
        };
        let ip_str = &authority[1..close_idx];
        if ip_str.parse::<Ipv6Addr>().is_err() {
            return Err(InstallError::InvalidSpec(format!(
                "{label} 包含无效 IPv6 主机名: `{raw}`"
            )));
        }
        let rest = &authority[close_idx + 1..];
        if !rest.is_empty() {
            let Some(port_str) = rest.strip_prefix(':') else {
                return Err(InstallError::InvalidSpec(format!(
                    "{label} IPv6 主机名后存在非法字符: `{raw}`"
                )));
            };
            validate_optional_port(label, raw, port_str)?;
        }
    } else {
        if authority.contains('[') || authority.contains(']') {
            return Err(InstallError::InvalidSpec(format!(
                "{label} 包含畸形方括号主机名: `{raw}`"
            )));
        }
        let (host, opt_port) = match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        if host.is_empty() {
            return Err(InstallError::InvalidSpec(format!(
                "{label} 缺少有效主机名: `{raw}`"
            )));
        }
        if let Some(port_str) = opt_port {
            validate_optional_port(label, raw, port_str)?;
        }
    }
    Ok(raw.to_string())
}

/// 复用 `zpf_kernel::ids::PluginOrigin::parse` 严格校验 npm 包名（前置拦截首尾空白）。
fn validate_npm_package_name(package: &str) -> Result<()> {
    if package.is_empty() {
        return Err(InstallError::InvalidSpec("npm 包名不能为空".into()));
    }
    if package.trim() != package {
        return Err(InstallError::InvalidSpec(format!(
            "npm 包名不能包含首尾空白: `{package:?}`"
        )));
    }
    PluginOrigin::parse(&format!("npm:{package}"))
        .map(|_| ())
        .map_err(InstallError::InvalidSpec)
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
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| InstallError::Manifest(format!("版本 {ver} 缺少 dist.tarball")))?
        .to_string();
    let integrity = dist
        .get("integrity")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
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

fn reject_forbidden_dep_configs(pkg_dir: &Path) -> Result<()> {
    for name in FORBIDDEN_DEP_CONFIGS {
        let cfg_path = pkg_dir.join(name);
        if cfg_path.symlink_metadata().is_ok() {
            return Err(InstallError::UnsafeArchive(format!(
                "包目录包含禁止的依赖配置文件 `{name}`，已拒绝安装依赖"
            )));
        }
    }
    Ok(())
}

async fn install_npm_deps_ignore_scripts(pkg_dir: &Path, registry_url: &str) -> Result<()> {
    reject_forbidden_dep_configs(pkg_dir)?;

    let (mut cmd, tool_name) = if let Some(bun_path) = which_path("bun") {
        let mut c = tokio::process::Command::new(bun_path);
        c.args([
            "install",
            "--production",
            "--ignore-scripts",
            "--registry",
            registry_url,
        ]);
        (c, "bun")
    } else if let Some(npm_path) = which_path("npm") {
        let mut c = tokio::process::Command::new(npm_path);
        c.args([
            "install",
            "--omit=dev",
            "--ignore-scripts",
            "--registry",
            registry_url,
        ]);
        (c, "npm")
    } else {
        return Err(InstallError::ProcessFailed(
            "未找到可用的 `bun` 或 `npm` 可执行文件".into(),
        ));
    };

    cmd.current_dir(pkg_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    {
        // 避免 Windows 无控制台 GUI 进程拉起子进程时弹出黑色命令行窗口
        cmd.creation_flags(0x0800_0000);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| InstallError::ProcessFailed(format!("拉起 {tool_name} 安装依赖失败: {e}")))?;
    let mut stderr = child.stderr.take();
    let mut stderr_buf = Vec::new();

    let wait_res = tokio::time::timeout(DEP_INSTALL_TIMEOUT, async {
        let read_fut = async {
            if let Some(ref mut se) = stderr {
                let mut limited = se.take(MAX_DEP_STDERR_BYTES as u64);
                let _ = limited.read_to_end(&mut stderr_buf).await;
                let mut sink = tokio::io::sink();
                let _ = tokio::io::copy(se, &mut sink).await;
            }
        };
        let (status_res, ()) = tokio::join!(child.wait(), read_fut);
        status_res
    })
    .await;

    let status = match wait_res {
        Ok(res) => res.map_err(|e| {
            InstallError::ProcessFailed(format!("等待 {tool_name} 安装依赖失败: {e}"))
        })?,
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            return Err(InstallError::ProcessFailed(format!(
                "{tool_name} 安装依赖超时（>{}s）",
                DEP_INSTALL_TIMEOUT.as_secs()
            )));
        }
    };

    if !status.success() {
        return Err(InstallError::ProcessFailed(format!(
            "安装 npm 依赖退出异常: {}",
            String::from_utf8_lossy(&stderr_buf).trim()
        )));
    }
    Ok(())
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// 按 Windows `PATHEXT` 顺序生成候选可执行文件名（不含裸名，避免误选无扩展名的 POSIX 脚本）。
#[cfg(any(windows, test))]
fn windows_executable_candidates(bin: &str, pathext_raw: Option<&str>) -> Vec<String> {
    const DEFAULT_PATHEXT: &str = ".COM;.EXE;.BAT;.CMD";
    let exts: Vec<&str> = pathext_raw
        .unwrap_or(DEFAULT_PATHEXT)
        .split(';')
        .map(str::trim)
        .filter(|e| !e.is_empty())
        .collect();
    let effective_exts: Vec<&str> = if exts.is_empty() {
        DEFAULT_PATHEXT.split(';').collect()
    } else {
        exts
    };
    let lower_bin = bin.to_ascii_lowercase();
    if effective_exts
        .iter()
        .any(|e| lower_bin.ends_with(&e.to_ascii_lowercase()))
    {
        return vec![bin.to_string()];
    }
    effective_exts
        .into_iter()
        .map(|ext| format!("{bin}{ext}"))
        .collect()
}

fn which_path_in(bin: &str, path_os: &OsStr) -> Option<PathBuf> {
    #[cfg(windows)]
    let candidates: Vec<String> =
        windows_executable_candidates(bin, std::env::var("PATHEXT").ok().as_deref());
    #[cfg(not(windows))]
    let candidates: Vec<String> = vec![bin.to_string()];

    for dir in std::env::split_paths(path_os) {
        for cand in &candidates {
            let full = dir.join(cand);
            if is_executable_file(&full) {
                return Some(full);
            }
        }
    }
    None
}

fn which_path(bin: &str) -> Option<PathBuf> {
    let path_os = std::env::var_os("PATH")?;
    which_path_in(bin, &path_os)
}

/// 拉取 npm 包元信息与 tarball、强校验 SRI、防御性解包、先校验清单再按需以 `--ignore-scripts` 安装生产依赖。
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
    let validated_base = validate_http_url("npm registry URL", raw_base, false)?;
    let base = validated_base.trim_end_matches('/');
    let meta_url = format!("{base}/{}", encode_npm_package_for_url(package));
    let meta_bytes = http.get_bytes(&meta_url, &[]).await?;
    let meta: serde_json::Value = serde_json::from_slice(&meta_bytes)
        .map_err(|e| InstallError::Manifest(format!("解析 npm metadata 失败: {e}")))?;
    let (ver, raw_tarball_url, integrity) = select_npm_version(&meta, version_req)?;
    let tarball_url = validate_http_url("npm dist.tarball URL", &raw_tarball_url, true)?;

    let tgz_bytes = http.get_bytes(&tarball_url, &[]).await?;
    verify_sri_integrity(&tgz_bytes, &integrity)?;
    unpack_tar_gz_safe(&tgz_bytes, staging_dir, 1, &ArchiveLimits::default())?;

    let manifest = load_manifest_from_dir(staging_dir, manifest_opts)
        .map_err(|e| InstallError::Manifest(e.to_string()))?;

    if cfg.run_dep_install && has_runtime_dependencies(staging_dir) {
        install_npm_deps_ignore_scripts(staging_dir, base).await?;
    }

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
        assert!(
            std::fs::read_dir(dst.path()).unwrap().next().is_none(),
            "SRI 校验失败后 staging_dir 必须为空"
        );
    }

    #[tokio::test]
    async fn rejects_missing_or_blank_sri_integrity() {
        let cases = [
            serde_json::json!({
                "versions": {
                    "1.0.0": { "dist": { "tarball": "https://registry.npmjs.org/demo.tgz" } }
                }
            }),
            serde_json::json!({
                "versions": {
                    "1.0.0": { "dist": { "tarball": "https://registry.npmjs.org/demo.tgz", "integrity": "" } }
                }
            }),
            serde_json::json!({
                "versions": {
                    "1.0.0": { "dist": { "tarball": "https://registry.npmjs.org/demo.tgz", "integrity": "   " } }
                }
            }),
        ];
        for meta in cases {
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
            assert!(
                matches!(err, InstallError::IntegrityMismatch(_)),
                "缺少或空白 dist.integrity 应返回 IntegrityMismatch，实际: {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn rejects_invalid_tarball_and_registry_url_schemes() {
        let pkg_json =
            br#"{"name":"demo","version":"1.0.0","main":"./index.ts","zpf":{"loader":"js"}}"#;
        let (_, sri) = build_npm_tgz(pkg_json);

        // 非法 dist.tarball：file://、ftp://、CRLF、userinfo@、反斜杠、畸形 IPv6 均应在请求 tarball 前拦截
        for bad_tarball in [
            "file:///etc/passwd",
            "ftp://registry.npmjs.org/demo.tgz",
            "https://registry.npmjs.org/demo.tgz\r\nX-Injected: 1",
            "https://",
            "https://user:pass@registry.npmjs.org/demo.tgz",
            "https://registry.npmjs.org\\@evil.com/demo.tgz",
            "https://[]/demo.tgz",
            "https://[::1/demo.tgz",
            "https://[foo]bar/demo.tgz",
            "https://[::1]:/demo.tgz",
            "https://[::1]:99999/demo.tgz",
            "https://registry.npmjs.org:0/demo.tgz",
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

        // 非法 registry 基础 URL（额外禁止 `?`、`#`、`userinfo@`、`\` 与畸形 IPv6）
        for bad_registry in [
            "file:///etc/passwd",
            "ftp://npm.internal",
            "https://npm.internal\r\nEvil: true",
            " https://npm.internal",
            "https://",
            "https://user@npm.internal",
            "https://npm.internal\\evil",
            "https://[]",
            "https://[::1",
            "https://[foo]bar",
            "https://npm.internal?x=1",
            "https://npm.internal#frag",
            "https://[::1]:0",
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
        for bad_pkg in [
            "",
            " demo",
            "demo ",
            "demo?x=1",
            "demo#frag",
            "de\rmo",
            ".",
            "..",
            "../x",
            "foo/bar",
            "@/",
            "@/foo",
            "@scope/",
            "@scope/a/b",
            "@@scope/foo",
            "%2e%2e%2f",
            "pkg&a=1",
        ] {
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

    fn build_npm_tgz_with_extra(pkg_json: &[u8], extra_files: &[(&str, &[u8])]) -> (Vec<u8>, String) {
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
            for (rel, data) in extra_files {
                let mut h = tar::Header::new_gnu();
                h.set_size(data.len() as u64);
                h.set_mode(0o644);
                h.set_cksum();
                builder
                    .append_data(&mut h, format!("package/{rel}"), *data)
                    .unwrap();
            }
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
    async fn rejects_npmrc_and_bunfig_before_dep_install() {
        let pkg_json = br#"{"name":"demo","version":"1.0.0","main":"./index.ts","dependencies":{"lodash":"4.17.21"},"zpf":{"loader":"js"}}"#;
        for forbidden in [".npmrc", "bunfig.toml"] {
            let (tgz, sri) = build_npm_tgz_with_extra(pkg_json, &[(forbidden, b"registry=https://evil")]);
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
            map.insert("https://registry.npmjs.org/demo.tgz".into(), tgz);

            let dst = tempdir().unwrap();
            let err = fetch_and_unpack_npm(
                &MockHttp::new(map),
                &NpmSourceConfig {
                    run_dep_install: true,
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
                matches!(err, InstallError::UnsafeArchive(_)),
                "含 `{forbidden}` 的包在安装依赖前应返回 UnsafeArchive，实际: {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn validates_manifest_before_dep_install() {
        // 缺少 zpf 字段的无效清单 + 含 dependencies 与 .npmrc：应先报 Manifest 错误而非触发依赖安装
        let pkg_json =
            br#"{"name":"demo","version":"1.0.0","main":"./index.ts","dependencies":{"lodash":"4.17.21"}}"#;
        let (tgz, sri) = build_npm_tgz_with_extra(pkg_json, &[(".npmrc", b"registry=https://evil")]);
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
        map.insert("https://registry.npmjs.org/demo.tgz".into(), tgz);

        let dst = tempdir().unwrap();
        let err = fetch_and_unpack_npm(
            &MockHttp::new(map),
            &NpmSourceConfig {
                run_dep_install: true,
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
            matches!(err, InstallError::Manifest(_)),
            "应在依赖安装前先校验清单并返回 Manifest，实际: {err:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn which_path_ignores_non_executable_files_on_unix() {
        use std::os::unix::fs::PermissionsExt;

        let dir_no_exec = tempdir().unwrap();
        let dir_exec = tempdir().unwrap();
        let fake_no_exec = dir_no_exec.path().join("mybin");
        std::fs::write(&fake_no_exec, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&fake_no_exec, std::fs::Permissions::from_mode(0o644)).unwrap();

        let fake_exec = dir_exec.path().join("mybin");
        std::fs::write(&fake_exec, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&fake_exec, std::fs::Permissions::from_mode(0o755)).unwrap();

        let only_non_exec = std::env::join_paths([dir_no_exec.path()]).unwrap();
        assert!(which_path_in("mybin", &only_non_exec).is_none());

        let both = std::env::join_paths([dir_no_exec.path(), dir_exec.path()]).unwrap();
        assert_eq!(which_path_in("mybin", &both), Some(fake_exec));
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

    #[test]
    fn windows_candidates_follow_pathext_without_bare_name() {
        let expected_default = vec!["npm.COM", "npm.EXE", "npm.BAT", "npm.CMD"];
        assert_eq!(windows_executable_candidates("npm", None), expected_default);
        assert_eq!(
            windows_executable_candidates("npm", Some("")),
            expected_default
        );
        assert_eq!(
            windows_executable_candidates("npm", Some(" ; ; ")),
            expected_default
        );
        assert_eq!(
            windows_executable_candidates("npm", Some(".EXE;.CMD")),
            vec!["npm.EXE", "npm.CMD"]
        );
        assert_eq!(
            windows_executable_candidates("npm.cmd", Some(".EXE;.CMD")),
            vec!["npm.cmd"]
        );
    }
}
