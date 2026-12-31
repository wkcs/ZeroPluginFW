//! `github:` 来源安装器：优先下载 Release `.zpk` 资产，回退至 Tarball API 解压（免装 git）。

use std::fs;
use std::io::ErrorKind;
use std::net::Ipv6Addr;
use std::path::{Component, Path, PathBuf};

use zpf_kernel::ids::PluginOrigin;
use zpf_kernel::manifest_loader::{load_manifest_from_dir, LoadedManifest, ManifestLoadOptions};
use zpf_kernel::security::{SecurityMode, SecurityPolicy};
use zpf_pack::{
    verify_and_unpack_zpk, PackError, RuntimeTrustContext, TrustLevel as PackTrustLevel,
    TrustStore, UnpackLimits,
};

use crate::archive::{unpack_tar_gz_safe, ArchiveLimits};
use crate::error::{InstallError, Result};
use crate::http::HttpClient;

/// `github:` 来源配置（支持自定义 API / Tarball 镜像地址与可选 Bearer Token）。
#[derive(Debug, Clone)]
pub struct GitHubSourceConfig {
    pub api_base: String,
    pub tarball_base: String,
    pub token: Option<String>,
}

impl Default for GitHubSourceConfig {
    fn default() -> Self {
        Self {
            api_base: "https://api.github.com".into(),
            tarball_base: "https://codeload.github.com".into(),
            token: None,
        }
    }
}

/// GitHub 来源拉取并暂存后的结果元数据。
#[derive(Debug, Clone)]
pub struct GitHubFetched {
    pub resolved_url: String,
    pub manifest: LoadedManifest,
    pub integrity: Option<String>,
    pub verified_publisher: Option<String>,
}

/// 解析并校验后的 HTTP(S) URL 源信息（用于严格同源判定，防止凭据跨域泄漏）。
#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedOrigin {
    scheme: &'static str,
    host_lower: String,
    port: u16,
}

impl ParsedOrigin {
    fn same_origin(&self, other: &Self) -> bool {
        self.scheme == other.scheme
            && self.host_lower == other.host_lower
            && self.port == other.port
    }
}

fn validate_optional_port(label: &str, raw: &str, port_str: &str) -> Result<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(InstallError::InvalidSpec(format!(
            "{label} 包含无效端口号: `{raw}`"
        )));
    }
    let port = port_str.parse::<u16>().ok().filter(|&p| p > 0).ok_or_else(|| {
        InstallError::InvalidSpec(format!("{label} 端口号必须在 1..=65535 之间: `{raw}`"))
    })?;
    Ok(port)
}

/// 严格校验 `http://` / `https://` URL 并返回其归一化源信息。
///
/// 禁止空白与 Unicode 控制字符、`userinfo@`、authority 内 `\`、畸形 IPv6 及非法/0 端口；
/// `allow_query_fragment == false` 时额外禁止 `?` 与 `#`。
fn parse_and_validate_http_url(
    label: &str,
    raw: &str,
    allow_query_fragment: bool,
) -> Result<(String, ParsedOrigin)> {
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(InstallError::InvalidSpec(format!(
            "{label} 不能包含空白或 Unicode 控制字符: `{raw:?}`"
        )));
    }
    let (scheme, default_port, after_scheme) = if let Some(rest) = raw.strip_prefix("https://") {
        ("https", 443u16, rest)
    } else if let Some(rest) = raw.strip_prefix("http://") {
        ("http", 80u16, rest)
    } else {
        return Err(InstallError::InvalidSpec(format!(
            "{label} 仅支持 http:// 或 https:// URL: `{raw}`"
        )));
    };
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

    let (host_lower, port) = if authority.starts_with('[') {
        let Some(close_idx) = authority.find(']') else {
            return Err(InstallError::InvalidSpec(format!(
                "{label} IPv6 主机名缺少闭合 `]`: `{raw}`"
            )));
        };
        let ip_str = &authority[1..close_idx];
        let ipv6 = ip_str.parse::<Ipv6Addr>().map_err(|_| {
            InstallError::InvalidSpec(format!("{label} 包含无效 IPv6 主机名: `{raw}`"))
        })?;
        let rest = &authority[close_idx + 1..];
        let port = if rest.is_empty() {
            default_port
        } else {
            let Some(port_str) = rest.strip_prefix(':') else {
                return Err(InstallError::InvalidSpec(format!(
                    "{label} IPv6 主机名后存在非法字符: `{raw}`"
                )));
            };
            validate_optional_port(label, raw, port_str)?
        };
        (format!("[{ipv6}]"), port)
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
        let port = match opt_port {
            Some(port_str) => validate_optional_port(label, raw, port_str)?,
            None => default_port,
        };
        (host.to_ascii_lowercase(), port)
    };

    Ok((
        raw.to_string(),
        ParsedOrigin {
            scheme,
            host_lower,
            port,
        },
    ))
}

/// 复用 `PluginOrigin::parse` 校验 GitHub `owner` 与 `repo`（前置拦截空串与首尾空白）。
fn validate_owner_repo(owner: &str, repo: &str) -> Result<()> {
    if owner.is_empty() || repo.is_empty() {
        return Err(InstallError::InvalidSpec(
            "GitHub owner 与 repo 均不能为空".into(),
        ));
    }
    if owner.trim() != owner || repo.trim() != repo {
        return Err(InstallError::InvalidSpec(format!(
            "GitHub owner/repo 不能包含首尾空白: `{owner:?}/{repo:?}`"
        )));
    }
    PluginOrigin::parse(&format!("github:{owner}/{repo}"))
        .map(|_| ())
        .map_err(InstallError::InvalidSpec)
}

/// 校验 GitHub `@ref`：拒空、空白、控制字符、`..`、`//`、`/./`、`%`、`\`、`?`、`#`、前导 `-`/`/`、`.`。
fn validate_git_ref(git_ref: &str) -> Result<()> {
    if git_ref.is_empty() {
        return Err(InstallError::InvalidSpec("GitHub @ref 不能为空".into()));
    }
    if git_ref.starts_with('-')
        || git_ref.starts_with('/')
        || git_ref.starts_with('.')
        || git_ref.ends_with('/')
    {
        return Err(InstallError::InvalidSpec(format!(
            "GitHub @ref 不能以 `-`、`/` 或 `.` 开头，也不能以 `/` 结尾: `{git_ref}`"
        )));
    }
    if git_ref.contains("..")
        || git_ref.contains("//")
        || git_ref.contains("/./")
        || git_ref.contains('%')
        || git_ref.contains('\\')
        || git_ref.contains('?')
        || git_ref.contains('#')
    {
        return Err(InstallError::InvalidSpec(format!(
            "GitHub @ref 包含非法路径或注入字符: `{git_ref}`"
        )));
    }
    if git_ref.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(InstallError::InvalidSpec(format!(
            "GitHub @ref 不能包含空白或控制字符: `{git_ref:?}`"
        )));
    }
    Ok(())
}

/// 校验 `#subpath` 仅允许相对多段纯 `Normal` 路径，返回各段名称。
fn validate_subpath_segments(sub: &str) -> Result<Vec<String>> {
    if sub.is_empty() || sub.contains('\0') {
        return Err(InstallError::InvalidSpec(format!(
            "GitHub #subpath 无效: `{sub:?}`"
        )));
    }
    if sub.trim() != sub || sub.chars().any(char::is_control) {
        return Err(InstallError::InvalidSpec(format!(
            "GitHub #subpath 不能包含首尾空白或控制字符: `{sub:?}`"
        )));
    }
    if sub.contains('\\') || sub.starts_with('/') || sub.ends_with('/') {
        return Err(InstallError::InvalidSpec(format!(
            "GitHub #subpath 禁止绝对路径、尾随 `/` 或反斜杠: `{sub}`"
        )));
    }
    let mut segments = Vec::new();
    for seg in sub.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(InstallError::InvalidSpec(format!(
                "GitHub #subpath 禁止空段或 `.`/`..` 组件: `{sub}`"
            )));
        }
        let bytes = seg.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return Err(InstallError::InvalidSpec(format!(
                "GitHub #subpath 禁止盘符前缀: `{sub}`"
            )));
        }
        segments.push(seg.to_string());
    }
    let mut normalized = PathBuf::new();
    for comp in Path::new(sub).components() {
        match comp {
            Component::Normal(part) => normalized.push(part),
            Component::CurDir | Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(InstallError::InvalidSpec(format!(
                    "GitHub #subpath 禁止非 Normal 路径组件: `{sub}`"
                )));
            }
        }
    }
    if segments.is_empty() || normalized.as_os_str().is_empty() {
        return Err(InstallError::InvalidSpec(
            "GitHub #subpath 不能为空".into(),
        ));
    }
    Ok(segments)
}

/// 从 `root` 起逐级拼接 `segments`，拒绝任一祖先或目标为符号链接，并确保目标为普通目录。
fn resolve_safe_subpath(root: &Path, segments: &[String], raw_sub: &str) -> Result<PathBuf> {
    let mut cur = root.to_path_buf();
    let last_idx = segments.len().saturating_sub(1);
    for (idx, seg) in segments.iter().enumerate() {
        cur.push(seg);
        let meta = match fs::symlink_metadata(&cur) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Err(InstallError::NotFound(format!(
                    "GitHub tarball 中未找到子目录 `{raw_sub}`"
                )));
            }
            Err(e) => return Err(InstallError::io(&cur, e)),
        };
        if meta.file_type().is_symlink() {
            return Err(InstallError::UnsafeArchive(format!(
                "GitHub tarball 子路径包含符号链接，已拒绝: `{}`",
                cur.display()
            )));
        }
        if !meta.is_dir() {
            if idx == last_idx {
                return Err(InstallError::NotFound(format!(
                    "GitHub tarball 中子路径 `{raw_sub}` 不是目录"
                )));
            }
            return Err(InstallError::UnsafeArchive(format!(
                "GitHub tarball 子路径祖先节点不是目录: `{}`",
                cur.display()
            )));
        }
    }
    Ok(cur)
}

/// 优先探测指定 ref 对应的 GitHub Release `.zpk` 资产，未命中时回退至源码 tarball（支持 `#subpath`）。
///
/// 安全约定：
/// - 仅当 Release 端点返回 `NotFound` 或不含 `.zpk` 资产时才允许回退到 tarball；
/// - 一旦发现 `.zpk` 资产，下载/验签/信任校验任一环节失败均直接报错，绝不回退未签名 tarball；
/// - `Authorization` 令牌仅在同源时附带给 Release 资产下载 URL，tarball 请求在非 `https://` 下绝不附带。
#[allow(clippy::too_many_arguments)]
pub async fn fetch_and_stage_github(
    http: &dyn HttpClient,
    cfg: &GitHubSourceConfig,
    owner: &str,
    repo: &str,
    git_ref: Option<&str>,
    subpath: Option<&str>,
    staging_dir: &Path,
    manifest_opts: &ManifestLoadOptions,
    policy: &SecurityPolicy,
    trust_store: Option<&TrustStore>,
) -> Result<GitHubFetched> {
    validate_owner_repo(owner, repo)?;
    if let Some(r) = git_ref {
        validate_git_ref(r)?;
    }
    let subpath_segments = match subpath {
        Some(sub) => Some((sub, validate_subpath_segments(sub)?)),
        None => None,
    };

    let (api_base, api_origin) =
        parse_and_validate_http_url("GitHub api_base URL", &cfg.api_base, false)?;
    let (tarball_base, tarball_origin) =
        parse_and_validate_http_url("GitHub tarball_base URL", &cfg.tarball_base, false)?;

    let auth_value = cfg
        .token
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(|tok| format!("Bearer {tok}"));

    // 1. 仅在无 #subpath 时尝试命中 Release .zpk 资产
    if subpath_segments.is_none() {
        let rel_endpoint = match git_ref {
            Some(tag) => format!(
                "{}/repos/{owner}/{repo}/releases/tags/{tag}",
                api_base.trim_end_matches('/')
            ),
            None => format!(
                "{}/repos/{owner}/{repo}/releases/latest",
                api_base.trim_end_matches('/')
            ),
        };
        let mut api_headers: Vec<(&str, &str)> = vec![("Accept", "application/vnd.github+json")];
        if let Some(auth) = auth_value.as_deref() {
            if api_origin.scheme == "https" {
                api_headers.push(("Authorization", auth));
            }
        }

        let rel_bytes = match http.get_bytes(&rel_endpoint, &api_headers).await {
            Ok(bytes) => Some(bytes),
            Err(InstallError::NotFound(_)) => None,
            Err(err) => return Err(err),
        };

        if let Some(bytes) = rel_bytes {
            let rel_json: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| {
                InstallError::Manifest(format!("解析 GitHub Release 响应 JSON 失败: {e}"))
            })?;
            let opt_zpk_asset = rel_json
                .get("assets")
                .and_then(serde_json::Value::as_array)
                .and_then(|arr| {
                    arr.iter().find(|a| {
                        a.get("name")
                            .and_then(serde_json::Value::as_str)
                            .is_some_and(|name| name.ends_with(".zpk"))
                    })
                });

            if let Some(zpk_asset) = opt_zpk_asset {
                // 已命中 .zpk 资产：缺失/非法下载 URL 或以下任一步骤失败都必须直接报错，禁止回退未签名 tarball
                let raw_asset_url = zpk_asset
                    .get("browser_download_url")
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        InstallError::Manifest(
                            "GitHub Release 含 .zpk 资产但缺少有效的 browser_download_url".into(),
                        )
                    })?;
                let (asset_url, asset_origin) = parse_and_validate_http_url(
                    "GitHub Release .zpk URL",
                    raw_asset_url,
                    true,
                )?;
                if policy.mode == SecurityMode::Strict && trust_store.is_none() {
                    return Err(InstallError::SecurityDenied(
                        "strict 安全模式下 GitHub Release .zpk 必须提供 TrustStore 进行信任校验"
                            .into(),
                    ));
                }
                let mut asset_headers: Vec<(&str, &str)> = Vec::new();
                if let Some(auth) = auth_value.as_deref() {
                    if asset_origin.scheme == "https" && api_origin.same_origin(&asset_origin) {
                        asset_headers.push(("Authorization", auth));
                    }
                }
                let zpk_bytes = http.get_bytes(&asset_url, &asset_headers).await?;
                let trust_ctx = trust_store.map(|ts| {
                    (
                        ts,
                        None::<PackTrustLevel>,
                        false,
                        RuntimeTrustContext::default(),
                    )
                });
                let verified = verify_and_unpack_zpk(
                    &zpk_bytes,
                    staging_dir,
                    &UnpackLimits::default(),
                    trust_ctx,
                )
                .map_err(|e| match e {
                    PackError::TrustDenied(msg) => InstallError::SecurityDenied(msg),
                    other => {
                        InstallError::IntegrityMismatch(format!("Release .zpk 校验失败: {other}"))
                    }
                })?;
                let loaded = match load_manifest_from_dir(staging_dir, manifest_opts) {
                    Ok(m) => m,
                    Err(e) => {
                        let _ = fs::remove_dir_all(staging_dir);
                        return Err(InstallError::Manifest(e.to_string()));
                    }
                };
                let verified_publisher = verified
                    .effective_trust
                    .is_some()
                    .then_some(verified.manifest.plugin.publisher);
                return Ok(GitHubFetched {
                    resolved_url: asset_url,
                    manifest: loaded,
                    integrity: Some(verified.pkg_hash),
                    verified_publisher,
                });
            }
        }
    }

    // 2. 回退至源码 tarball（免安装 git）；非 https:// 绝不附带 Authorization 令牌
    let ref_seg = git_ref.unwrap_or("HEAD");
    let tarball_url = format!(
        "{}/{owner}/{repo}/tar.gz/{ref_seg}",
        tarball_base.trim_end_matches('/')
    );
    let mut tarball_headers: Vec<(&str, &str)> = Vec::new();
    if let Some(auth) = auth_value.as_deref() {
        if tarball_origin.scheme == "https" {
            tarball_headers.push(("Authorization", auth));
        }
    }
    let tgz_bytes = http.get_bytes(&tarball_url, &tarball_headers).await?;
    let tmp = tempfile::tempdir().map_err(|e| InstallError::io(staging_dir, e))?;
    if let Err(e) = unpack_tar_gz_safe(&tgz_bytes, tmp.path(), 1, &ArchiveLimits::default()) {
        let _ = fs::remove_dir_all(staging_dir);
        return Err(e);
    }
    let src_root = match subpath_segments {
        Some((raw_sub, segments)) => match resolve_safe_subpath(tmp.path(), &segments, raw_sub) {
            Ok(p) => p,
            Err(e) => {
                let _ = fs::remove_dir_all(staging_dir);
                return Err(e);
            }
        },
        None => tmp.path().to_path_buf(),
    };
    if let Err(e) = crate::staging::copy_dir_safe(&src_root, staging_dir) {
        let _ = fs::remove_dir_all(staging_dir);
        return Err(e);
    }
    let loaded = match load_manifest_from_dir(staging_dir, manifest_opts) {
        Ok(m) => m,
        Err(e) => {
            let _ = fs::remove_dir_all(staging_dir);
            return Err(InstallError::Manifest(e.to_string()));
        }
    };
    Ok(GitHubFetched {
        resolved_url: tarball_url,
        manifest: loaded,
        integrity: None,
        verified_publisher: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::collections::HashMap;
    use std::fs;
    use std::sync::{Arc, Mutex};
    use tempfile::tempdir;
    use zpf_pack::{
        build_deterministic_zpk_bytes, sign_zpk_in_place, LocalKeySigner,
        TrustLevel as PackTrustLevel, TrustedPublisher, ROLE_PUBLISHER,
    };

    type RecordedRequests = Vec<(String, Vec<(String, String)>)>;

    #[derive(Clone, Default)]
    struct RecordingHttp {
        responses: HashMap<String, Vec<u8>>,
        requests: Arc<Mutex<RecordedRequests>>,
    }

    impl RecordingHttp {
        fn new(responses: HashMap<String, Vec<u8>>) -> Self {
            Self {
                responses,
                requests: Arc::new(Mutex::new(Vec::new())),
            }
        }

        fn headers_for(&self, url: &str) -> Option<Vec<(String, String)>> {
            self.requests
                .lock()
                .unwrap()
                .iter()
                .find(|(u, _)| u == url)
                .map(|(_, h)| h.clone())
        }

        fn requested_urls(&self) -> Vec<String> {
            self.requests
                .lock()
                .unwrap()
                .iter()
                .map(|(u, _)| u.clone())
                .collect()
        }
    }

    #[async_trait]
    impl HttpClient for RecordingHttp {
        async fn get_bytes(&self, url: &str, headers: &[(&str, &str)]) -> Result<Vec<u8>> {
            let owned = headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            self.requests.lock().unwrap().push((url.to_string(), owned));
            self.responses
                .get(url)
                .cloned()
                .ok_or_else(|| InstallError::NotFound(url.to_string()))
        }
    }

    fn build_tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut b = tar::Builder::new(&mut gz);
            for (path, data) in entries {
                let mut h = tar::Header::new_gnu();
                h.set_size(data.len() as u64);
                h.set_mode(0o644);
                h.set_cksum();
                b.append_data(&mut h, *path, *data).unwrap();
            }
            b.finish().unwrap();
        }
        gz.finish().unwrap()
    }

    fn build_signed_zpk(plugin_name: &str, version: &str) -> (Vec<u8>, String, TrustStore) {
        let signer = LocalKeySigner::ephemeral();
        let publisher = signer.public_key().to_string();
        let pkg_dir = tempdir().unwrap();
        fs::create_dir_all(pkg_dir.path().join("artifacts")).unwrap();
        fs::write(
            pkg_dir.path().join("artifacts/plugin.wasm"),
            b"\0asm\x01\0\0\0",
        )
        .unwrap();
        fs::write(
            pkg_dir.path().join("zpf.toml"),
            format!(
                "schema = 2\n\n[plugin]\nname = {plugin_name:?}\nversion = {version:?}\npublisher = {publisher:?}\n\n\
                 [runtime]\nloader = \"wasm\"\nentry = \"artifacts/plugin.wasm\"\n"
            ),
        )
        .unwrap();

        let (raw_zpk, _) = build_deterministic_zpk_bytes(pkg_dir.path(), 3, None).unwrap();
        let out_dir = tempdir().unwrap();
        let zpk_path = out_dir.path().join("plugin.zpk");
        fs::write(&zpk_path, &raw_zpk).unwrap();
        sign_zpk_in_place(&zpk_path, &signer, ROLE_PUBLISHER, "2026-12-04T00:00:00Z", 3).unwrap();
        let signed_bytes = fs::read(&zpk_path).unwrap();

        let mut store = TrustStore::default();
        store.publishers.insert(
            "trusted-gh".into(),
            TrustedPublisher {
                key: publisher.clone(),
                trust: PackTrustLevel::Sandboxed,
                note: None,
                recovery_keys: Vec::new(),
            },
        );
        (signed_bytes, publisher, store)
    }

    #[tokio::test]
    async fn falls_back_to_tarball_and_extracts_subpath() {
        let pkg = br#"{"name":"@alice/sub","version":"0.4.0","main":"./index.ts","zpf":{"loader":"js"}}"#;
        let tgz = build_tar_gz(&[
            ("repo-main/plugins/sub/package.json", pkg),
            ("repo-main/plugins/sub/index.ts", b"export default {}"),
        ]);
        let mut map = HashMap::new();
        map.insert(
            "https://codeload.github.com/alice/repo/tar.gz/main".into(),
            tgz,
        );

        let dst = tempdir().unwrap();
        let fetched = fetch_and_stage_github(
            &RecordingHttp::new(map),
            &GitHubSourceConfig::default(),
            "alice",
            "repo",
            Some("main"),
            Some("plugins/sub"),
            dst.path(),
            &ManifestLoadOptions::default(),
            &SecurityPolicy::permissive_default(),
            None,
        )
        .await
        .unwrap();
        assert!(fetched.resolved_url.ends_with("/tar.gz/main"));
        assert_eq!(fetched.manifest.manifest.plugin.name, "@alice/sub");
        assert!(fetched.integrity.is_none());
        assert!(fetched.verified_publisher.is_none());
        assert!(dst.path().join("index.ts").is_file());
    }

    #[tokio::test]
    async fn rejects_invalid_inputs_and_subpath_traversal() {
        let dst = tempdir().unwrap();
        let http = RecordingHttp::new(HashMap::new());
        let cfg = GitHubSourceConfig::default();
        let policy = SecurityPolicy::permissive_default();

        // 非法 subpath
        for bad_sub in [
            "",
            "/abs",
            "plugins/",
            "plugins//sub",
            "../evil",
            "plugins/../evil",
            "plugins/./sub",
            ".",
            "a\\b",
            "C:/evil",
        ] {
            let err = fetch_and_stage_github(
                &http,
                &cfg,
                "alice",
                "repo",
                Some("main"),
                Some(bad_sub),
                dst.path(),
                &ManifestLoadOptions::default(),
                &policy,
                None,
            )
            .await
            .unwrap_err();
            assert!(
                matches!(err, InstallError::InvalidSpec(_)),
                "应拒绝非法 subpath `{bad_sub}`，实际得到: {err:?}"
            );
        }

        // 非法 git_ref
        for bad_ref in ["", ".", "..", "-main", "a..b", "a?b", "a#b", "a\\b", "a b"] {
            let err = fetch_and_stage_github(
                &http,
                &cfg,
                "alice",
                "repo",
                Some(bad_ref),
                None,
                dst.path(),
                &ManifestLoadOptions::default(),
                &policy,
                None,
            )
            .await
            .unwrap_err();
            assert!(
                matches!(err, InstallError::InvalidSpec(_)),
                "应拒绝非法 git_ref `{bad_ref}`，实际得到: {err:?}"
            );
        }

        // 非法 owner / repo 与基址 URL
        let err = fetch_and_stage_github(
            &http,
            &GitHubSourceConfig {
                api_base: "https://user:pass@api.github.com".into(),
                ..Default::default()
            },
            "alice",
            "repo",
            None,
            None,
            dst.path(),
            &ManifestLoadOptions::default(),
            &policy,
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, InstallError::InvalidSpec(_)));

        let err = fetch_and_stage_github(
            &http,
            &GitHubSourceConfig {
                tarball_base: "https://codeload.github.com?x=1".into(),
                ..Default::default()
            },
            "alice",
            "repo",
            None,
            None,
            dst.path(),
            &ManifestLoadOptions::default(),
            &policy,
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, InstallError::InvalidSpec(_)));

        let err = fetch_and_stage_github(
            &http,
            &cfg,
            "alice ",
            "repo",
            None,
            None,
            dst.path(),
            &ManifestLoadOptions::default(),
            &policy,
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, InstallError::InvalidSpec(_)));
    }

    #[tokio::test]
    async fn release_zpk_handles_trust_store_and_strict_mode() {
        let (zpk_bytes, publisher, store) = build_signed_zpk("@alice/rel", "1.0.0");
        let asset_url = "https://api.github.com/repos/alice/rel/releases/assets/1.zpk";
        let rel_url = "https://api.github.com/repos/alice/rel/releases/tags/v1.0.0";
        let rel_json = serde_json::json!({
            "assets": [{ "name": "rel.zpk", "browser_download_url": asset_url }]
        });
        let mut map = HashMap::new();
        map.insert(rel_url.into(), serde_json::to_vec(&rel_json).unwrap());
        map.insert(asset_url.into(), zpk_bytes);
        let http = RecordingHttp::new(map);
        let cfg = GitHubSourceConfig::default();

        // trust_store: Some -> 返回 Some(publisher)
        let dst1 = tempdir().unwrap();
        let ok_trusted = fetch_and_stage_github(
            &http,
            &cfg,
            "alice",
            "rel",
            Some("v1.0.0"),
            None,
            dst1.path(),
            &ManifestLoadOptions::default(),
            &SecurityPolicy::strict_default(),
            Some(&store),
        )
        .await
        .unwrap();
        assert_eq!(ok_trusted.resolved_url, asset_url);
        assert_eq!(ok_trusted.verified_publisher.as_deref(), Some(publisher.as_str()));
        assert!(ok_trusted.integrity.is_some());

        // trust_store: None + permissive -> 返回 None
        let dst2 = tempdir().unwrap();
        let ok_untrusted = fetch_and_stage_github(
            &http,
            &cfg,
            "alice",
            "rel",
            Some("v1.0.0"),
            None,
            dst2.path(),
            &ManifestLoadOptions::default(),
            &SecurityPolicy::permissive_default(),
            None,
        )
        .await
        .unwrap();
        assert!(ok_untrusted.verified_publisher.is_none());
        assert!(ok_untrusted.integrity.is_some());

        // trust_store: None + strict -> SecurityDenied（且未再次请求资产）
        let http_strict = RecordingHttp::new(HashMap::from([(
            rel_url.into(),
            serde_json::to_vec(&rel_json).unwrap(),
        )]));
        let dst3 = tempdir().unwrap();
        let err = fetch_and_stage_github(
            &http_strict,
            &cfg,
            "alice",
            "rel",
            Some("v1.0.0"),
            None,
            dst3.path(),
            &ManifestLoadOptions::default(),
            &SecurityPolicy::strict_default(),
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, InstallError::SecurityDenied(_)));
        assert!(!http_strict.requested_urls().contains(&asset_url.to_string()));
    }

    #[tokio::test]
    async fn release_zpk_failure_never_falls_back_to_tarball() {
        let rel_url = "https://api.github.com/repos/alice/rel/releases/tags/v1.0.0";
        let asset_url = "https://api.github.com/repos/alice/rel/releases/assets/bad.zpk";
        let tarball_url = "https://codeload.github.com/alice/rel/tar.gz/v1.0.0";
        let rel_json = serde_json::json!({
            "assets": [{ "name": "bad.zpk", "browser_download_url": asset_url }]
        });
        let pkg = br#"{"name":"@alice/rel","version":"1.0.0","main":"./index.ts","zpf":{"loader":"js"}}"#;
        let tgz = build_tar_gz(&[
            ("rel-1.0.0/package.json", pkg),
            ("rel-1.0.0/index.ts", b"export default {}"),
        ]);

        // 场景 A：.zpk 内容篡改/非法 -> IntegrityMismatch，且绝不请求 tarball
        let mut map = HashMap::new();
        map.insert(rel_url.into(), serde_json::to_vec(&rel_json).unwrap());
        map.insert(asset_url.into(), b"corrupted-zpk".to_vec());
        map.insert(tarball_url.into(), tgz.clone());
        let http = RecordingHttp::new(map);
        let dst = tempdir().unwrap();
        let err = fetch_and_stage_github(
            &http,
            &GitHubSourceConfig::default(),
            "alice",
            "rel",
            Some("v1.0.0"),
            None,
            dst.path(),
            &ManifestLoadOptions::default(),
            &SecurityPolicy::permissive_default(),
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, InstallError::IntegrityMismatch(_)));
        assert!(!http.requested_urls().contains(&tarball_url.to_string()));

        // 场景 B：未信任签名者 -> SecurityDenied，且绝不请求 tarball
        let (zpk_bytes, _, _) = build_signed_zpk("@alice/rel", "1.0.0");
        let empty_store = TrustStore::default();
        let mut map2 = HashMap::new();
        map2.insert(rel_url.into(), serde_json::to_vec(&rel_json).unwrap());
        map2.insert(asset_url.into(), zpk_bytes);
        map2.insert(tarball_url.into(), tgz);
        let http2 = RecordingHttp::new(map2);
        let dst2 = tempdir().unwrap();
        let err2 = fetch_and_stage_github(
            &http2,
            &GitHubSourceConfig::default(),
            "alice",
            "rel",
            Some("v1.0.0"),
            None,
            dst2.path(),
            &ManifestLoadOptions::default(),
            &SecurityPolicy::strict_default(),
            Some(&empty_store),
        )
        .await
        .unwrap_err();
        assert!(matches!(err2, InstallError::SecurityDenied(_)));
        assert!(!http2.requested_urls().contains(&tarball_url.to_string()));
    }

    #[tokio::test]
    async fn token_sent_only_to_same_origin_asset_and_never_to_cross_origin_cdn() {
        let (zpk_bytes, _, store) = build_signed_zpk("@alice/tok", "1.0.0");
        let rel_url = "https://api.github.com/repos/alice/tok/releases/latest";
        let cross_asset = "https://cdn.example-storage.invalid/tok.zpk";
        let same_asset = "https://API.GITHUB.COM:443/repos/alice/tok/releases/assets/9.zpk";
        let cfg = GitHubSourceConfig {
            token: Some("ghp_secret_token".into()),
            ..Default::default()
        };

        // 跨域下载 URL 不应携带 Authorization 头
        let rel_cross = serde_json::json!({
            "assets": [{ "name": "tok.zpk", "browser_download_url": cross_asset }]
        });
        let http_cross = RecordingHttp::new(HashMap::from([
            (rel_url.into(), serde_json::to_vec(&rel_cross).unwrap()),
            (cross_asset.into(), zpk_bytes.clone()),
        ]));
        let dst1 = tempdir().unwrap();
        fetch_and_stage_github(
            &http_cross,
            &cfg,
            "alice",
            "tok",
            None,
            None,
            dst1.path(),
            &ManifestLoadOptions::default(),
            &SecurityPolicy::permissive_default(),
            Some(&store),
        )
        .await
        .unwrap();
        let rel_hdrs = http_cross.headers_for(rel_url).unwrap();
        assert!(rel_hdrs
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("authorization") && v == "Bearer ghp_secret_token"));
        let cross_hdrs = http_cross.headers_for(cross_asset).unwrap();
        assert!(!cross_hdrs
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("authorization")));

        // 同源（大小写不敏感 + 默认端口 443）应携带 Authorization 头
        let rel_same = serde_json::json!({
            "assets": [{ "name": "tok.zpk", "browser_download_url": same_asset }]
        });
        let http_same = RecordingHttp::new(HashMap::from([
            (rel_url.into(), serde_json::to_vec(&rel_same).unwrap()),
            (same_asset.into(), zpk_bytes),
        ]));
        let dst2 = tempdir().unwrap();
        fetch_and_stage_github(
            &http_same,
            &cfg,
            "alice",
            "tok",
            None,
            None,
            dst2.path(),
            &ManifestLoadOptions::default(),
            &SecurityPolicy::permissive_default(),
            Some(&store),
        )
        .await
        .unwrap();
        let same_hdrs = http_same.headers_for(same_asset).unwrap();
        assert!(same_hdrs
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("authorization") && v == "Bearer ghp_secret_token"));
    }

    #[tokio::test]
    async fn tarball_does_not_leak_token_over_plain_http() {
        let pkg = br#"{"name":"@alice/http","version":"0.1.0","main":"./index.ts","zpf":{"loader":"js"}}"#;
        let tgz = build_tar_gz(&[
            ("repo-main/package.json", pkg),
            ("repo-main/index.ts", b"export default {}"),
        ]);
        let tarball_url = "http://codeload.example.test/alice/repo/tar.gz/main";
        let http = RecordingHttp::new(HashMap::from([(tarball_url.into(), tgz)]));
        let cfg = GitHubSourceConfig {
            api_base: "http://codeload.example.test".into(),
            tarball_base: "http://codeload.example.test".into(),
            token: Some("ghp_plain_secret".into()),
        };
        let dst = tempdir().unwrap();
        fetch_and_stage_github(
            &http,
            &cfg,
            "alice",
            "repo",
            Some("main"),
            None,
            dst.path(),
            &ManifestLoadOptions::default(),
            &SecurityPolicy::permissive_default(),
            None,
        )
        .await
        .unwrap();
        let hdrs = http.headers_for(tarball_url).unwrap();
        assert!(!hdrs
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("authorization")));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rejects_symlink_in_tarball_subpath() {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut b = tar::Builder::new(&mut gz);
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Symlink);
            h.set_size(0);
            h.set_mode(0o777);
            h.set_cksum();
            b.append_link(&mut h, "repo-main/plugins/sub", "/tmp").unwrap();
            b.finish().unwrap();
        }
        let tgz = gz.finish().unwrap();
        let http = RecordingHttp::new(HashMap::from([(
            "https://codeload.github.com/alice/repo/tar.gz/main".into(),
            tgz,
        )]));
        let dst = tempdir().unwrap();
        let err = fetch_and_stage_github(
            &http,
            &GitHubSourceConfig::default(),
            "alice",
            "repo",
            Some("main"),
            Some("plugins/sub"),
            dst.path(),
            &ManifestLoadOptions::default(),
            &SecurityPolicy::permissive_default(),
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, InstallError::UnsafeArchive(_)));
    }

    #[cfg(unix)]
    #[test]
    fn resolve_safe_subpath_directly_rejects_ancestor_and_leaf_symlinks() {
        use std::os::unix::fs::symlink;

        let outside = tempdir().unwrap();
        fs::create_dir_all(outside.path().join("leaf")).unwrap();
        let root = tempdir().unwrap();
        symlink(outside.path(), root.path().join("plugins")).unwrap();

        let err_ancestor = resolve_safe_subpath(
            root.path(),
            &["plugins".into(), "leaf".into()],
            "plugins/leaf",
        )
        .unwrap_err();
        assert!(matches!(err_ancestor, InstallError::UnsafeArchive(_)));

        let err_leaf =
            resolve_safe_subpath(root.path(), &["plugins".into()], "plugins").unwrap_err();
        assert!(matches!(err_leaf, InstallError::UnsafeArchive(_)));
    }

    #[test]
    fn parse_and_validate_http_url_rejects_malformed_urls_and_normalizes_ipv6() {
        for bad in [
            "ftp://example.com/a",
            "https://user@example.com/a",
            "https://example.com\\evil/a",
            "https://[::1/a",
            "https://[not-ipv6]/a",
            "https://example.com:0/a",
            "https://example.com:99999/a",
            "https://example.com:abc/a",
            "https://example.com/a\n",
            "https://example.com/a b",
        ] {
            let err = parse_and_validate_http_url("测试 URL", bad, true).unwrap_err();
            assert!(
                matches!(err, InstallError::InvalidSpec(_)),
                "应拒绝非法 URL `{bad}`，实际得到: {err:?}"
            );
        }

        let (_, a) = parse_and_validate_http_url("a", "http://[::1]:80/x", true).unwrap();
        let (_, b) =
            parse_and_validate_http_url("b", "http://[0:0:0:0:0:0:0:1]/y", true).unwrap();
        assert!(a.same_origin(&b));
    }

    #[tokio::test]
    async fn api_and_same_origin_asset_never_send_token_over_plain_http() {
        let (zpk_bytes, _, store) = build_signed_zpk("@alice/plain", "1.0.0");
        let rel_url = "http://api.example.test/repos/alice/plain/releases/latest";
        let asset_url = "http://api.example.test/repos/alice/plain/releases/assets/1.zpk";
        let rel_json = serde_json::json!({
            "assets": [{ "name": "plain.zpk", "browser_download_url": asset_url }]
        });
        let http = RecordingHttp::new(HashMap::from([
            (rel_url.into(), serde_json::to_vec(&rel_json).unwrap()),
            (asset_url.into(), zpk_bytes),
        ]));
        let cfg = GitHubSourceConfig {
            api_base: "http://api.example.test".into(),
            tarball_base: "http://codeload.example.test".into(),
            token: Some("  ghp_plain_api_secret  ".into()),
        };
        let dst = tempdir().unwrap();
        fetch_and_stage_github(
            &http,
            &cfg,
            "alice",
            "plain",
            None,
            None,
            dst.path(),
            &ManifestLoadOptions::default(),
            &SecurityPolicy::permissive_default(),
            Some(&store),
        )
        .await
        .unwrap();

        let api_hdrs = http.headers_for(rel_url).unwrap();
        assert!(
            !api_hdrs
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("authorization")),
            "非 https 的 api_base 绝不得发送 Authorization 头: {api_hdrs:?}"
        );
        let asset_hdrs = http.headers_for(asset_url).unwrap();
        assert!(
            !asset_hdrs
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("authorization")),
            "非 https 的同源资产 URL 绝不得发送 Authorization 头: {asset_hdrs:?}"
        );
    }

    #[tokio::test]
    async fn release_zpk_missing_or_invalid_download_url_never_falls_back_to_tarball() {
        let rel_url = "https://api.github.com/repos/alice/rel/releases/tags/v1.0.0";
        let tarball_url = "https://codeload.github.com/alice/rel/tar.gz/v1.0.0";
        let pkg = br#"{"name":"@alice/rel","version":"1.0.0","main":"./index.ts","zpf":{"loader":"js"}}"#;
        let tgz = build_tar_gz(&[
            ("rel-1.0.0/package.json", pkg),
            ("rel-1.0.0/index.ts", b"export default {}"),
        ]);

        for bad_asset in [
            serde_json::json!({ "name": "demo.zpk" }),
            serde_json::json!({ "name": "demo.zpk", "browser_download_url": null }),
            serde_json::json!({ "name": "demo.zpk", "browser_download_url": 123 }),
            serde_json::json!({ "name": "demo.zpk", "browser_download_url": "" }),
            serde_json::json!({ "name": "demo.zpk", "browser_download_url": "ftp://evil.example/demo.zpk" }),
        ] {
            let rel_json = serde_json::json!({ "assets": [bad_asset] });
            let http = RecordingHttp::new(HashMap::from([
                (rel_url.into(), serde_json::to_vec(&rel_json).unwrap()),
                (tarball_url.into(), tgz.clone()),
            ]));
            let dst = tempdir().unwrap();
            let err = fetch_and_stage_github(
                &http,
                &GitHubSourceConfig::default(),
                "alice",
                "rel",
                Some("v1.0.0"),
                None,
                dst.path(),
                &ManifestLoadOptions::default(),
                &SecurityPolicy::permissive_default(),
                None,
            )
            .await
            .unwrap_err();
            assert!(
                matches!(err, InstallError::Manifest(_) | InstallError::InvalidSpec(_)),
                "缺少或非法 browser_download_url 应报错，实际得到: {err:?}"
            );
            assert!(
                !http.requested_urls().contains(&tarball_url.to_string()),
                "命中 .zpk 资产但下载 URL 异常时绝不得回退 tarball"
            );
        }
    }

    #[test]
    fn validate_git_ref_rejects_double_slash_dot_segment_and_percent() {
        for bad_ref in ["feature//x", "feature/./x", "v1%2f2", "a%2e%2eb"] {
            let err = validate_git_ref(bad_ref).unwrap_err();
            assert!(
                matches!(err, InstallError::InvalidSpec(_)),
                "应拒绝非法 git_ref `{bad_ref}`，实际得到: {err:?}"
            );
        }
    }
}
