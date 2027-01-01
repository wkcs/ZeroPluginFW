//! `zpf-installer`：ZeroPluginFW v2 开放生态安全安装管线。

pub mod archive;
pub mod error;
pub mod http;
pub mod lockfile;
pub mod source_cargo;
pub mod source_github;
pub mod source_npm;
pub mod spec;
pub mod staging;

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use zpf_kernel::ids::slugify_plugin_name;
use zpf_kernel::manifest_loader::{load_manifest_from_dir, ManifestLoadOptions};
use zpf_kernel::security::{SecurityMode, SecurityPolicy, TrustLevel};
use zpf_pack::{
    verify_and_unpack_zpk, PackError, RuntimeTrustContext, TrustLevel as PackTrustLevel,
    TrustStore, UnpackLimits, VerifiedPackage, ROLE_AUDITOR,
};

pub use error::{InstallError, Result};
pub use http::{DefaultHttpClient, HttpClient};
pub use lockfile::{LockedPluginEntry, PluginsLockFile, LOCK_VERSION};
pub use source_cargo::CargoSourceConfig;
pub use source_github::{GitHubFetched, GitHubSourceConfig};
pub use source_npm::NpmSourceConfig;
pub use spec::InstallSpec;

const LOCK_FILE_NAME: &str = "plugins.lock.json";

/// 边界安全前缀匹配（与 `zpf-kernel::security` 保持一致），防止前缀越界误放行。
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

/// 按安全策略统一校验并解包 `.zpk` 包（供 `ZpkUrl`、Cargo `prebuilt_url`、GitHub Release `.zpk` 三路复用）。
///
/// 统一落实：
/// - `Strict` 模式下缺失 `TrustStore` 直接拒绝（`SecurityDenied`）；
/// - `PackError::TrustDenied` 映射为 `SecurityDenied`，其余错误映射为 `IntegrityMismatch`；
/// - `policy.require_auditor == true` 且未命中 `exemptions.skip_auditor` 时，要求存在至少一条
///   `role = "auditor"` 且公钥命中 `trust_store.auditors` 的签名，否则清理 `staging_dir` 并返回 `SecurityDenied`。
pub(crate) fn verify_zpk_with_policy(
    zpk_bytes: &[u8],
    staging_dir: &Path,
    policy: &SecurityPolicy,
    trust_store: Option<&TrustStore>,
    context_label: &str,
) -> Result<VerifiedPackage> {
    if policy.mode == SecurityMode::Strict && trust_store.is_none() {
        return Err(InstallError::SecurityDenied(format!(
            "strict 安全模式下 {context_label} 必须提供 TrustStore 进行信任校验"
        )));
    }
    let trust_ctx = trust_store.map(|ts| {
        (
            ts,
            None::<PackTrustLevel>,
            false,
            RuntimeTrustContext::default(),
        )
    });
    let verified =
        verify_and_unpack_zpk(zpk_bytes, staging_dir, &UnpackLimits::default(), trust_ctx).map_err(
            |e| match e {
                PackError::TrustDenied(msg) => InstallError::SecurityDenied(msg),
                other => {
                    InstallError::IntegrityMismatch(format!("{context_label} 校验失败: {other}"))
                }
            },
        )?;

    if policy.require_auditor {
        let publisher = verified.manifest.plugin.publisher.as_str();
        let exempted = policy
            .exemptions
            .iter()
            .any(|e| e.skip_auditor && matches_prefix_boundary(publisher, &e.origin_prefix));
        if !exempted {
            let has_trusted_auditor = trust_store.is_some_and(|ts| {
                verified.signatures.signatures.iter().any(|s| {
                    s.role == ROLE_AUDITOR && ts.auditors.values().any(|a| a.key == s.key)
                })
            });
            if !has_trusted_auditor {
                let _ = fs::remove_dir_all(staging_dir);
                return Err(InstallError::SecurityDenied(format!(
                    "安全策略要求受信 auditor 签名背书，{context_label} `{}` 缺少受信 auditor 签名",
                    verified.manifest.plugin.name
                )));
            }
        }
    }

    Ok(verified)
}

#[derive(Debug, Clone, Default)]
pub struct InstallerConfig {
    pub npm: NpmSourceConfig,
    pub cargo: CargoSourceConfig,
    pub github: GitHubSourceConfig,
    pub manifest_options: ManifestLoadOptions,
}

#[derive(Debug, Clone, Default)]
pub struct InstallOptions {
    pub approve_permissions: bool,
    pub confirm_cargo_build: bool,
    pub trust_store: Option<TrustStore>,
}

/// 来源与权限校验通过后、替换安装目录前提供给宿主的只读信息。
#[derive(Debug)]
pub struct InstallCandidate<'a> {
    pub name: &'a str,
    pub origin: &'a str,
    pub install_dir_rel: &'a str,
    pub lock: &'a PluginsLockFile,
}

/// 统一安全安装器：串接 Spec 解析 → 来源白名单 → Staging 拉取 → 信任分级与 origin 硬不变量 → 权限审批 → 原子落盘 → 锁文件写入。
pub struct PluginInstaller {
    plugins_dir: PathBuf,
    policy: SecurityPolicy,
    config: InstallerConfig,
    http: Arc<dyn HttpClient>,
}

impl PluginInstaller {
    pub fn new(
        plugins_dir: impl Into<PathBuf>,
        policy: SecurityPolicy,
        config: InstallerConfig,
    ) -> Self {
        Self {
            plugins_dir: plugins_dir.into(),
            policy,
            config,
            http: Arc::new(DefaultHttpClient),
        }
    }

    pub fn with_http(mut self, http: Arc<dyn HttpClient>) -> Self {
        self.http = http;
        self
    }

    pub fn policy(&self) -> &SecurityPolicy {
        &self.policy
    }

    pub fn lock_path(&self) -> PathBuf {
        self.plugins_dir.join(LOCK_FILE_NAME)
    }

    pub fn list(&self) -> Result<Vec<LockedPluginEntry>> {
        let lock = PluginsLockFile::load_or_default(&self.lock_path())?;
        Ok(lock.plugins.into_values().collect())
    }

    pub fn verify_lock(&self) -> Result<()> {
        let lock = PluginsLockFile::load_or_default(&self.lock_path())?;
        for key in lock.plugins.keys() {
            lock.verify_plugin_dir(key, &self.plugins_dir)?;
        }
        Ok(())
    }

    /// 安全卸载插件：复用 `lockfile::validate_install_dir_rel` 并逐级检查无符号链接后才执行删除。
    pub fn remove(&self, key_or_name: &str) -> Result<bool> {
        let mut lock = PluginsLockFile::load_or_default(&self.lock_path())?;
        let target_key = if lock.plugins.contains_key(key_or_name) {
            Some(key_or_name.to_string())
        } else {
            let matches: Vec<String> = lock
                .plugins
                .iter()
                .filter(|(_, v)| v.name == key_or_name)
                .map(|(k, _)| k.clone())
                .collect();
            match matches.len() {
                0 => None,
                1 => matches.into_iter().next(),
                _ => {
                    return Err(InstallError::Manifest(format!(
                        "存在多个来源的同名插件 `{key_or_name}`（{}），请改用完整 origin 执行卸载",
                        matches.join("、")
                    )));
                }
            }
        };
        let Some(key) = target_key else {
            return Ok(false);
        };
        let install_dir_rel = lock.plugins[&key].install_dir_rel.clone();
        let segments = lockfile::validate_install_dir_rel(&install_dir_rel)?;

        let mut cur = self.plugins_dir.clone();
        let mut dir_exists = true;
        for seg in segments {
            cur.push(seg);
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(InstallError::UnsafeArchive(format!(
                            "拒绝卸载：安装路径包含符号链接 `{}`",
                            cur.display()
                        )));
                    }
                    if !meta.is_dir() {
                        return Err(InstallError::UnsafeArchive(format!(
                            "拒绝卸载：安装路径非目录 `{}`",
                            cur.display()
                        )));
                    }
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    dir_exists = false;
                    break;
                }
                Err(e) => return Err(InstallError::io(&cur, e)),
            }
        }
        if dir_exists {
            fs::remove_dir_all(&cur).map_err(|e| InstallError::io(&cur, e))?;
        }
        lock.plugins.remove(&key);
        lock.save(&self.lock_path())?;
        Ok(true)
    }

    pub async fn install(&self, raw_spec: &str, opts: &InstallOptions) -> Result<LockedPluginEntry> {
        self.install_checked(raw_spec, opts, |_| Ok(())).await
    }

    /// 宿主可依据已解析的身份和当前锁拒绝安装。回调失败时仅清理暂存文件。
    pub async fn install_checked(
        &self,
        raw_spec: &str,
        opts: &InstallOptions,
        before_commit: impl FnOnce(InstallCandidate<'_>) -> Result<()>,
    ) -> Result<LockedPluginEntry> {
        let spec = InstallSpec::parse(raw_spec)?;
        let source_key = spec.source_key();
        let cargo_config = match &spec {
            InstallSpec::Cargo { registry, .. } => {
                self.config.cargo.for_registry(registry.as_deref())?
            }
            _ => std::borrow::Cow::Borrowed(&self.config.cargo),
        };
        // 对 npm/cargo 额外构造带 registry URL 的规范键，与 spec.source_key() 任一命中白名单即放行
        // （对齐 zpf-kernel::security 示例；二级 CDN 下载 URL 出站白名单留待 M3 网络策略统一收口）。
        let url_source_key = match &spec {
            InstallSpec::Npm {
                registry, package, ..
            } => {
                let (prefix, base_opt) = match registry {
                    Some(alias) => (
                        format!("npm+{alias}"),
                        self.config
                            .npm
                            .named_registries
                            .get(alias)
                            .map(String::as_str),
                    ),
                    None => (
                        "npm".to_string(),
                        Some(self.config.npm.default_registry.as_str()),
                    ),
                };
                base_opt.map(|base| format!("{prefix}:{}/{package}", base.trim_end_matches('/')))
            }
            InstallSpec::Cargo {
                registry,
                crate_name,
                ..
            } => {
                let (prefix, base_opt) = match registry {
                    Some(alias) => (
                        format!("cargo+{alias}"),
                        cargo_config
                            .named_registries
                            .get(alias)
                            .map(|e| e.index_base.as_str()),
                    ),
                    None => (
                        "cargo".to_string(),
                        Some(self.config.cargo.default_registry.index_base.as_str()),
                    ),
                };
                base_opt.map(|base| format!("{prefix}:{}/{crate_name}", base.trim_end_matches('/')))
            }
            _ => None,
        };
        let source_check = self.policy.check_source_allowed(&source_key);
        let url_check = url_source_key
            .as_deref()
            .map(|k| self.policy.check_source_allowed(k));
        match (source_check, url_check) {
            (Ok(()), _) | (_, Some(Ok(()))) => {}
            (Err(e), _) => return Err(InstallError::SecurityDenied(e.to_string())),
        }

        fs::create_dir_all(&self.plugins_dir).map_err(|e| InstallError::io(&self.plugins_dir, e))?;
        let staging_parent = self.plugins_dir.join(".staging");
        fs::create_dir_all(&staging_parent).map_err(|e| InstallError::io(&staging_parent, e))?;
        let staging_tmp = tempfile::Builder::new()
            .prefix("install-")
            .tempdir_in(&staging_parent)
            .map_err(|e| InstallError::io(&staging_parent, e))?;
        let staging_dir = staging_tmp.path().join("pkg");
        fs::create_dir_all(&staging_dir).map_err(|e| InstallError::io(&staging_dir, e))?;

        let (resolved, integrity, mut loaded, verified_publisher) = match &spec {
            InstallSpec::Npm {
                registry,
                package,
                version_req,
            } => {
                let f = source_npm::fetch_and_unpack_npm(
                    self.http.as_ref(),
                    &self.config.npm,
                    registry.as_deref(),
                    package,
                    version_req.as_deref(),
                    &staging_dir,
                    &self.config.manifest_options,
                )
                .await?;
                (f.tarball_url, Some(f.integrity), f.manifest, None)
            }
            InstallSpec::Cargo {
                registry,
                crate_name,
                version_req,
            } => {
                let f = source_cargo::fetch_and_stage_cargo(
                    self.http.as_ref(),
                    &cargo_config,
                    &self.policy,
                    registry.as_deref(),
                    crate_name,
                    version_req.as_deref(),
                    opts.confirm_cargo_build,
                    &staging_dir,
                    &self.config.manifest_options,
                    opts.trust_store.as_ref(),
                )
                .await?;
                (
                    f.resolved_url,
                    Some(format!("sha256:{}", f.cksum)),
                    f.manifest,
                    f.verified_publisher,
                )
            }
            InstallSpec::GitHub {
                owner,
                repo,
                git_ref,
                subpath,
            } => {
                let f = source_github::fetch_and_stage_github(
                    self.http.as_ref(),
                    &self.config.github,
                    owner,
                    repo,
                    git_ref.as_deref(),
                    subpath.as_deref(),
                    &staging_dir,
                    &self.config.manifest_options,
                    &self.policy,
                    opts.trust_store.as_ref(),
                )
                .await?;
                (f.resolved_url, f.integrity, f.manifest, f.verified_publisher)
            }
            InstallSpec::ZpkUrl { url } => {
                if self.policy.mode == SecurityMode::Strict && opts.trust_store.is_none() {
                    return Err(InstallError::SecurityDenied(
                        "strict 安全模式下 .zpk URL 必须提供 TrustStore 进行信任校验".into(),
                    ));
                }
                let zpk_bytes = self.http.get_bytes(url, &[]).await?;
                let verified = verify_zpk_with_policy(
                    &zpk_bytes,
                    &staging_dir,
                    &self.policy,
                    opts.trust_store.as_ref(),
                    ".zpk URL",
                )?;
                let lm = match load_manifest_from_dir(&staging_dir, &self.config.manifest_options) {
                    Ok(m) => m,
                    Err(e) => {
                        let _ = fs::remove_dir_all(&staging_dir);
                        return Err(InstallError::Manifest(e.to_string()));
                    }
                };
                let publisher = verified
                    .effective_trust
                    .is_some()
                    .then_some(verified.manifest.plugin.publisher);
                (url.clone(), Some(verified.pkg_hash), lm, publisher)
            }
            InstallSpec::Dir { path } => {
                if !path.is_dir() {
                    return Err(InstallError::NotFound(format!(
                        "本地插件目录不存在: {}",
                        path.display()
                    )));
                }
                staging::copy_dir_safe(path, &staging_dir)?;
                let lm = match load_manifest_from_dir(&staging_dir, &self.config.manifest_options) {
                    Ok(m) => m,
                    Err(e) => {
                        let _ = fs::remove_dir_all(&staging_dir);
                        return Err(InstallError::Manifest(e.to_string()));
                    }
                };
                (path.display().to_string(), None, lm, None)
            }
        };

        // 硬不变量：仅当经 verify_and_unpack_zpk 验签且命中 TrustStore 时才保留 publisher 并授 Verified，
        // 其余一切来源强制覆写为 spec.derived_origin()，防止自报伪造 origin 绕过策略与审计。
        let (canonical_origin, trust_level) = if let Some(publisher) = verified_publisher {
            (publisher, TrustLevel::Verified)
        } else {
            let origin = spec.derived_origin().to_string();
            let tl = if matches!(spec, InstallSpec::Dir { .. })
                && self.policy.mode == SecurityMode::Dev
            {
                TrustLevel::Dev
            } else {
                TrustLevel::Community
            };
            (origin, tl)
        };
        loaded.manifest.plugin.origin = Some(canonical_origin.clone());
        self.policy
            .check_loader_allowed(
                trust_level,
                loaded.manifest.runtime.loader,
                &canonical_origin,
            )
            .map_err(|e| InstallError::SecurityDenied(e.to_string()))?;

        // 宽松/开发模式下请求权限时要求显式审批
        if !loaded.manifest.permissions.is_empty() && !opts.approve_permissions {
            return Err(InstallError::PermissionApprovalRequired {
                plugin_name: loaded.manifest.plugin.name.clone(),
                origin: canonical_origin,
                permissions: loaded.manifest.permissions.clone(),
            });
        }

        let slug = slugify_plugin_name(&loaded.manifest.plugin.name);
        let origin_tag = &blake3::hash(canonical_origin.as_bytes()).to_hex()[..8];
        let install_dir_rel = format!("{slug}-{origin_tag}");
        lockfile::validate_install_dir_rel(&install_dir_rel)?;

        // 在落盘替换前加载并校验锁文件，确保损坏锁文件 fail-fast 且避免同键/同目录碰撞覆写
        let mut lock = PluginsLockFile::load_or_default(&self.lock_path())?;
        if let Some(existing) = lock.plugins.get(&canonical_origin) {
            if existing.name != loaded.manifest.plugin.name {
                return Err(InstallError::Manifest(format!(
                    "来源键 `{canonical_origin}` 已安装插件 `{}`，拒绝被 `{}` 静默覆盖",
                    existing.name, loaded.manifest.plugin.name
                )));
            }
        }
        if let Some((other_origin, other_entry)) = lock
            .plugins
            .iter()
            .find(|(k, v)| *k != &canonical_origin && v.install_dir_rel == install_dir_rel)
        {
            return Err(InstallError::Manifest(format!(
                "安装目录 `{install_dir_rel}` 已被来源 `{other_origin}`（插件 `{}`）占用，拒绝覆盖",
                other_entry.name
            )));
        }

        before_commit(InstallCandidate {
            name: &loaded.manifest.plugin.name,
            origin: &canonical_origin,
            install_dir_rel: &install_dir_rel,
            lock: &lock,
        })?;
        let target_dir = self.plugins_dir.join(&install_dir_rel);
        staging::atomic_install_dir(&staging_dir, &target_dir)?;

        let content_hash = staging::compute_dir_blake3(&target_dir)?;
        let entry = LockedPluginEntry {
            origin: canonical_origin.clone(),
            name: loaded.manifest.plugin.name,
            version: loaded.manifest.plugin.version.to_string(),
            spec: raw_spec.to_string(),
            resolved,
            integrity,
            content_hash,
            loader: loaded.manifest.runtime.loader.as_str().to_string(),
            trust_level,
            install_dir_rel,
            granted_permissions: loaded.manifest.permissions,
        };

        lock.plugins.insert(canonical_origin, entry.clone());
        lock.save(&self.lock_path())?;
        Ok(entry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use std::collections::HashMap;
    use std::fs;
    use tempfile::tempdir;
    use zpf_kernel::security::TrustLevel;
    use zpf_pack::{
        build_deterministic_zpk_bytes, sign_zpk_in_place, LocalKeySigner,
        TrustLevel as PackTrustLevel, TrustedPublisher, ROLE_PUBLISHER,
    };

    struct MapHttp(HashMap<String, Vec<u8>>);

    #[async_trait]
    impl HttpClient for MapHttp {
        async fn get_bytes(&self, url: &str, _headers: &[(&str, &str)]) -> Result<Vec<u8>> {
            self.0
                .get(url)
                .cloned()
                .ok_or_else(|| InstallError::NotFound(url.to_string()))
        }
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
            "trusted-demo".into(),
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
    async fn precommit_rejection_preserves_installed_files_and_lock() {
        let tmp = tempdir().unwrap();
        let src = tmp.path().join("source");
        fs::create_dir(&src).unwrap();
        fs::write(
            src.join("package.json"),
            r#"{"name":"@demo/check","version":"0.1.0","main":"index.ts","zpf":{"loader":"js"}}"#,
        )
        .unwrap();
        fs::write(src.join("index.ts"), "export default 1").unwrap();
        let plugins = tmp.path().join("plugins");
        let installer = PluginInstaller::new(
            &plugins,
            SecurityPolicy::permissive_default(),
            InstallerConfig::default(),
        );
        let spec = format!("dir:{}", src.display());
        let opts = InstallOptions::default();
        let old = installer.install(&spec, &opts).await.unwrap();
        let lock = fs::read(installer.lock_path()).unwrap();
        let target = plugins.join(&old.install_dir_rel).join("index.ts");
        fs::write(src.join("index.ts"), "export default 2").unwrap();
        let result = installer
            .install_checked(&spec, &opts, |candidate| {
                assert_eq!(candidate.name, old.name);
                assert_eq!(candidate.origin, old.origin);
                assert_eq!(candidate.install_dir_rel, old.install_dir_rel);
                assert_eq!(candidate.lock.plugins[&old.origin], old);
                assert_eq!(fs::read_to_string(&target).unwrap(), "export default 1");
                Err(InstallError::SecurityDenied("宿主拒绝升级".into()))
            })
            .await;
        assert!(matches!(result, Err(InstallError::SecurityDenied(_))));
        assert_eq!(fs::read(installer.lock_path()).unwrap(), lock);
        assert_eq!(fs::read_to_string(&target).unwrap(), "export default 1");
        assert_eq!(fs::read_dir(plugins.join(".staging")).unwrap().count(), 0);
        installer.verify_lock().unwrap();
        installer.install(&spec, &opts).await.unwrap();
        assert_eq!(fs::read_to_string(target).unwrap(), "export default 2");
        installer.verify_lock().unwrap();
    }

    #[tokio::test]
    async fn dir_install_enforces_permission_approval_overrides_origin_and_verifies_lock() {
        let tmp = tempdir().unwrap();
        let src = tmp.path().join("my-js-plugin");
        fs::create_dir_all(&src).unwrap();
        // 故意伪造自报 origin 为 ed25519
        fs::write(
            src.join("package.json"),
            r#"{"name":"@demo/hello","version":"0.1.0","main":"index.ts","zpf":{"origin":"ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k","loader":"js","permissions":{"net":["https://example.com"]}}}"#,
        )
        .unwrap();
        fs::write(src.join("index.ts"), "export default {}").unwrap();

        let plugins_dir = tmp.path().join("plugins");
        let installer = PluginInstaller::new(
            &plugins_dir,
            SecurityPolicy::permissive_default(),
            InstallerConfig::default(),
        );
        let spec = format!("dir:{}", src.display());

        // 未审批权限被拦截
        let err = installer
            .install(&spec, &InstallOptions::default())
            .await
            .unwrap_err();
        assert!(matches!(err, InstallError::PermissionApprovalRequired { .. }));

        // 审批后成功安装，且 origin 被真实来源覆写
        let entry = installer
            .install(
                &spec,
                &InstallOptions {
                    approve_permissions: true,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert!(
            entry.origin.starts_with("local:"),
            "origin 必须被覆写: {}",
            entry.origin
        );
        assert_eq!(entry.trust_level, TrustLevel::Community);
        assert!(installer.verify_lock().is_ok());

        // 篡改后 verify_lock 报错
        fs::write(plugins_dir.join(&entry.install_dir_rel).join("index.ts"), "evil").unwrap();
        assert!(matches!(
            installer.verify_lock(),
            Err(InstallError::LockDrift { .. })
        ));

        // 移除后列表为空
        assert!(installer.remove(&entry.origin).unwrap());
        assert!(installer.list().unwrap().is_empty());
    }

    #[tokio::test]
    async fn blocks_community_native_and_strict_unsigned_sources() {
        let tmp = tempdir().unwrap();
        let src_native = tmp.path().join("native-plugin");
        fs::create_dir_all(&src_native).unwrap();
        fs::write(
            src_native.join("zpf.toml"),
            "schema = 2\n[plugin]\nname = \"@demo/native\"\nversion = \"0.1.0\"\norigin = \"local:native-demo\"\n[runtime]\nloader = \"native\"\n[runtime.native.targets]\nx86_64-unknown-linux-gnu = \"libdemo.so\"\n",
        )
        .unwrap();
        let plugins_dir = tmp.path().join("plugins");

        // Community + native 在 permissive 模式下被拦截
        let permissive = PluginInstaller::new(
            &plugins_dir,
            SecurityPolicy::permissive_default(),
            InstallerConfig::default(),
        );
        let err = permissive
            .install(&format!("dir:{}", src_native.display()), &InstallOptions::default())
            .await
            .unwrap_err();
        assert!(
            matches!(err, InstallError::SecurityDenied(_)),
            "Community + native 应被 SecurityPolicy 拦截，实际得到: {err:?}"
        );

        // strict 模式拒绝未签名 dir:
        let src_js = tmp.path().join("js-plugin");
        fs::create_dir_all(&src_js).unwrap();
        fs::write(
            src_js.join("package.json"),
            r#"{"name":"@demo/js","version":"0.1.0","main":"index.ts","zpf":{"loader":"js"}}"#,
        )
        .unwrap();
        fs::write(src_js.join("index.ts"), "export default {}").unwrap();
        let dir_spec = format!("dir:{}", src_js.display());
        let mut strict_policy = SecurityPolicy::strict_default();
        strict_policy.allowed_sources = vec![
            "zpk+https://releases.example.test/".into(),
            dir_spec.clone(),
        ];
        let strict = PluginInstaller::new(&plugins_dir, strict_policy, InstallerConfig::default());
        let err_dir = strict
            .install(&dir_spec, &InstallOptions::default())
            .await
            .unwrap_err();
        assert!(matches!(err_dir, InstallError::SecurityDenied(_)));

        // strict 模式拒绝无 trust_store 的 ZpkUrl
        let err_zpk = strict
            .install(
                "zpk:https://releases.example.test/a.zpk",
                &InstallOptions::default(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err_zpk, InstallError::SecurityDenied(_)));
    }

    #[tokio::test]
    async fn zpk_url_verified_keeps_publisher_origin_and_untrusted_falls_back() {
        let (zpk_bytes, publisher, store) = build_signed_zpk("@demo/signed", "0.2.0");
        let zpk_url = "https://releases.example.test/signed.zpk";
        let http = Arc::new(MapHttp(HashMap::from([(zpk_url.into(), zpk_bytes)])));

        // 带 TrustStore：保留 ed25519 publisher 并授 Verified
        let tmp1 = tempdir().unwrap();
        let mut strict_policy = SecurityPolicy::strict_default();
        strict_policy.allowed_sources = vec!["zpk+https://releases.example.test/".into()];
        let installer1 = PluginInstaller::new(
            tmp1.path().join("plugins"),
            strict_policy,
            InstallerConfig::default(),
        )
        .with_http(http.clone());
        let entry1 = installer1
            .install(
                &format!("zpk:{zpk_url}"),
                &InstallOptions {
                    trust_store: Some(store),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(entry1.origin, publisher);
        assert_eq!(entry1.trust_level, TrustLevel::Verified);

        // 无 TrustStore（permissive）：回退 spec.derived_origin() + Community
        let tmp2 = tempdir().unwrap();
        let installer2 = PluginInstaller::new(
            tmp2.path().join("plugins"),
            SecurityPolicy::permissive_default(),
            InstallerConfig::default(),
        )
        .with_http(http);
        let entry2 = installer2
            .install(&format!("zpk:{zpk_url}"), &InstallOptions::default())
            .await
            .unwrap();
        assert!(
            entry2.origin.starts_with("local:zpk-"),
            "未命中信任库应回退 derived_origin，实际: {}",
            entry2.origin
        );
        assert_eq!(entry2.trust_level, TrustLevel::Community);

        // 传入空 TrustStore：未信任签名者应映射为 SecurityDenied
        let tmp3 = tempdir().unwrap();
        let installer3 = PluginInstaller::new(
            tmp3.path().join("plugins"),
            SecurityPolicy::permissive_default(),
            InstallerConfig::default(),
        )
        .with_http(
            Arc::new(MapHttp(HashMap::from([(
                zpk_url.into(),
                build_signed_zpk("@demo/untrusted", "0.2.0").0,
            )]))),
        );
        let err_denied = installer3
            .install(
                &format!("zpk:{zpk_url}"),
                &InstallOptions {
                    trust_store: Some(TrustStore::default()),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err_denied, InstallError::SecurityDenied(_)));
    }

    #[tokio::test]
    async fn remove_rejects_tampered_install_dir_rel_and_symlinks() {
        let tmp = tempdir().unwrap();
        let outside = tmp.path().join("outside-keep");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.txt"), "do-not-delete").unwrap();

        let plugins_dir = tmp.path().join("plugins");
        fs::create_dir_all(&plugins_dir).unwrap();
        let installer = PluginInstaller::new(
            &plugins_dir,
            SecurityPolicy::permissive_default(),
            InstallerConfig::default(),
        );

        // 篡改 install_dir_rel 为 ../outside-keep
        let mut lock = PluginsLockFile::default();
        lock.plugins.insert(
            "local:bad".into(),
            LockedPluginEntry {
                origin: "local:bad".into(),
                name: "@demo/bad".into(),
                version: "0.1.0".into(),
                spec: "dir:/tmp/x".into(),
                resolved: "/tmp/x".into(),
                integrity: None,
                content_hash: "blake3:00".into(),
                loader: "js".into(),
                trust_level: TrustLevel::Community,
                install_dir_rel: "../outside-keep".into(),
                granted_permissions: toml::Table::new(),
            },
        );
        lock.save(&installer.lock_path()).unwrap();

        let err = installer.remove("local:bad").unwrap_err();
        assert!(
            matches!(err, InstallError::SecurityDenied(_)),
            "篡改 install_dir_rel 应保持返回 SecurityDenied，实际得到: {err:?}"
        );
        assert!(outside.join("secret.txt").is_file(), "绝不得删除越界目录");

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink(&outside, plugins_dir.join("sym-dir")).unwrap();
            let mut lock2 = PluginsLockFile::default();
            lock2.plugins.insert(
                "local:sym".into(),
                LockedPluginEntry {
                    origin: "local:sym".into(),
                    name: "@demo/sym".into(),
                    version: "0.1.0".into(),
                    spec: "dir:/tmp/y".into(),
                    resolved: "/tmp/y".into(),
                    integrity: None,
                    content_hash: "blake3:00".into(),
                    loader: "js".into(),
                    trust_level: TrustLevel::Community,
                    install_dir_rel: "sym-dir".into(),
                    granted_permissions: toml::Table::new(),
                },
            );
            lock2.save(&installer.lock_path()).unwrap();

            let err_sym = installer.remove("local:sym").unwrap_err();
            assert!(matches!(err_sym, InstallError::UnsafeArchive(_)));
            assert!(outside.join("secret.txt").is_file(), "绝不得穿透符号链接删除目标");
        }
    }

    fn build_signed_zpk_with_signer(
        signer: &LocalKeySigner,
        plugin_name: &str,
        version: &str,
    ) -> Vec<u8> {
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
        sign_zpk_in_place(&zpk_path, signer, ROLE_PUBLISHER, "2026-12-04T00:00:00Z", 3).unwrap();
        fs::read(&zpk_path).unwrap()
    }

    #[tokio::test]
    async fn prevents_same_publisher_lock_key_collision_without_overwriting() {
        let signer = LocalKeySigner::ephemeral();
        let publisher = signer.public_key().to_string();
        let mut store = TrustStore::default();
        store.publishers.insert(
            "shared-pub".into(),
            TrustedPublisher {
                key: publisher.clone(),
                trust: PackTrustLevel::Sandboxed,
                note: None,
                recovery_keys: Vec::new(),
            },
        );
        let url_a = "https://releases.example.test/a.zpk";
        let url_b = "https://releases.example.test/b.zpk";
        let http = Arc::new(MapHttp(HashMap::from([
            (url_a.into(), build_signed_zpk_with_signer(&signer, "@org/a", "1.0.0")),
            (url_b.into(), build_signed_zpk_with_signer(&signer, "@org/b", "1.0.0")),
        ])));

        let tmp = tempdir().unwrap();
        let plugins_dir = tmp.path().join("plugins");
        let installer = PluginInstaller::new(
            &plugins_dir,
            SecurityPolicy::permissive_default(),
            InstallerConfig::default(),
        )
        .with_http(http);

        let entry_a = installer
            .install(
                &format!("zpk:{url_a}"),
                &InstallOptions {
                    trust_store: Some(store.clone()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(entry_a.name, "@org/a");

        // 同一发布者签发的另一插件 @org/b 不得静默覆写 @org/a
        let err = installer
            .install(
                &format!("zpk:{url_b}"),
                &InstallOptions {
                    trust_store: Some(store),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, InstallError::Manifest(_) | InstallError::SecurityDenied(_)),
            "同一发布者多插件锁键碰撞应显式报错，实际得到: {err:?}"
        );
        let list = installer.list().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "@org/a");
        assert!(plugins_dir.join(&entry_a.install_dir_rel).is_dir());
    }

    #[tokio::test]
    async fn corrupted_lockfile_fails_before_touching_target_dir() {
        let tmp = tempdir().unwrap();
        let src = tmp.path().join("demo-plugin");
        fs::create_dir_all(&src).unwrap();
        fs::write(
            src.join("package.json"),
            r#"{"name":"@demo/failfast","version":"0.1.0","main":"index.ts","zpf":{"loader":"js"}}"#,
        )
        .unwrap();
        fs::write(src.join("index.ts"), "export default {}").unwrap();

        let plugins_dir = tmp.path().join("plugins");
        fs::create_dir_all(&plugins_dir).unwrap();
        fs::write(plugins_dir.join("plugins.lock.json"), "{broken-json").unwrap();

        let installer = PluginInstaller::new(
            &plugins_dir,
            SecurityPolicy::permissive_default(),
            InstallerConfig::default(),
        );
        let err = installer
            .install(&format!("dir:{}", src.display()), &InstallOptions::default())
            .await
            .unwrap_err();
        assert!(matches!(err, InstallError::Manifest(_)));

        // 目标插件目录不得被创建
        let installed_dirs: Vec<_> = fs::read_dir(&plugins_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                name != "plugins.lock.json" && name != ".staging"
            })
            .collect();
        assert!(
            installed_dirs.is_empty(),
            "锁文件损坏时绝不得先写入目标目录: {installed_dirs:?}"
        );
    }

    #[test]
    fn remove_rejects_ambiguous_plugin_name_across_origins() {
        let tmp = tempdir().unwrap();
        let plugins_dir = tmp.path().join("plugins");
        fs::create_dir_all(&plugins_dir).unwrap();
        let installer = PluginInstaller::new(
            &plugins_dir,
            SecurityPolicy::permissive_default(),
            InstallerConfig::default(),
        );

        let mut lock = PluginsLockFile::default();
        for (origin, rel) in [("local:a", "dup-a"), ("local:b", "dup-b")] {
            lock.plugins.insert(
                origin.into(),
                LockedPluginEntry {
                    origin: origin.into(),
                    name: "@demo/dup".into(),
                    version: "0.1.0".into(),
                    spec: format!("dir:/tmp/{rel}"),
                    resolved: format!("/tmp/{rel}"),
                    integrity: None,
                    content_hash: "blake3:00".into(),
                    loader: "js".into(),
                    trust_level: TrustLevel::Community,
                    install_dir_rel: rel.into(),
                    granted_permissions: toml::Table::new(),
                },
            );
        }
        lock.save(&installer.lock_path()).unwrap();

        let err = installer.remove("@demo/dup").unwrap_err();
        assert!(
            matches!(err, InstallError::Manifest(_)),
            "多 origin 同名卸载应拒绝并提示使用完整 origin，实际得到: {err:?}"
        );
        assert_eq!(installer.list().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn allowed_sources_matches_npm_named_registry_url_key() {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use ring::digest;

        let pkg_json =
            br#"{"name":"@corp/demo","version":"1.0.0","main":"./index.ts","zpf":{"loader":"js"}}"#;
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut builder = tar::Builder::new(&mut gz);
            let mut h1 = tar::Header::new_gnu();
            h1.set_size(pkg_json.len() as u64);
            h1.set_mode(0o644);
            h1.set_cksum();
            builder
                .append_data(&mut h1, "package/package.json", &pkg_json[..])
                .unwrap();
            let entry = b"export default {}";
            let mut h2 = tar::Header::new_gnu();
            h2.set_size(entry.len() as u64);
            h2.set_mode(0o644);
            h2.set_cksum();
            builder
                .append_data(&mut h2, "package/index.ts", &entry[..])
                .unwrap();
            builder.finish().unwrap();
        }
        let tgz = gz.finish().unwrap();
        let sri = format!(
            "sha512-{}",
            STANDARD.encode(digest::digest(&digest::SHA512, &tgz).as_ref())
        );
        let meta = serde_json::json!({
            "versions": {
                "1.0.0": {
                    "dist": {
                        "tarball": "https://npm.corp.internal/@corp/demo/-/demo-1.0.0.tgz",
                        "integrity": sri
                    }
                }
            }
        });

        let http = Arc::new(MapHttp(HashMap::from([
            (
                "https://npm.corp.internal/@corp%2Fdemo".into(),
                serde_json::to_vec(&meta).unwrap(),
            ),
            (
                "https://npm.corp.internal/@corp/demo/-/demo-1.0.0.tgz".into(),
                tgz,
            ),
        ])));

        let mut cfg = InstallerConfig::default();
        cfg.npm.run_dep_install = false;
        cfg.npm
            .named_registries
            .insert("corp".into(), "https://npm.corp.internal".into());

        // Strict 模式下 allowed_sources = ["npm+corp:https://npm.corp.internal/"] 放行 npm+corp:@corp/demo
        let mut policy = SecurityPolicy::strict_default();
        policy.allowed_sources = vec!["npm+corp:https://npm.corp.internal/".into()];

        let tmp = tempdir().unwrap();
        let installer = PluginInstaller::new(tmp.path().join("plugins"), policy, cfg).with_http(http);
        let err = installer
            .install("npm+corp:@corp/demo", &InstallOptions::default())
            .await
            .unwrap_err();
        // 来源白名单已放行，后续进入 Strict 信任级别门禁（Community 被拒绝）
        assert!(
            matches!(err, InstallError::SecurityDenied(ref msg) if msg.contains("未签名插件")),
            "allowed_sources 应放行 npm+corp:@corp/demo 并进入信任等级检查，实际得到: {err:?}"
        );
    }

    #[test]
    fn verify_zpk_with_policy_enforces_require_auditor_and_exemptions() {
        use zpf_kernel::security::PolicyExemption;
        use zpf_pack::TrustedAuditor;

        let pub_signer = LocalKeySigner::ephemeral();
        let auditor_signer = LocalKeySigner::ephemeral();
        let untrusted_auditor = LocalKeySigner::ephemeral();
        let publisher = pub_signer.public_key().to_string();

        let unsigned_by_auditor =
            build_signed_zpk_with_signer(&pub_signer, "@corp/audited", "1.0.0");

        let audited_dir = tempdir().unwrap();
        let audited_path = audited_dir.path().join("audited.zpk");
        fs::write(&audited_path, &unsigned_by_auditor).unwrap();
        sign_zpk_in_place(
            &audited_path,
            &auditor_signer,
            ROLE_AUDITOR,
            "2026-12-04T00:01:00Z",
            3,
        )
        .unwrap();
        let with_trusted_auditor = fs::read(&audited_path).unwrap();

        let untrusted_dir = tempdir().unwrap();
        let untrusted_path = untrusted_dir.path().join("untrusted-aud.zpk");
        fs::write(&untrusted_path, &unsigned_by_auditor).unwrap();
        sign_zpk_in_place(
            &untrusted_path,
            &untrusted_auditor,
            ROLE_AUDITOR,
            "2026-12-04T00:01:00Z",
            3,
        )
        .unwrap();
        let with_untrusted_auditor = fs::read(&untrusted_path).unwrap();

        let mut store = TrustStore::default();
        store.publishers.insert(
            "pub".into(),
            TrustedPublisher {
                key: publisher.clone(),
                trust: PackTrustLevel::Sandboxed,
                note: None,
                recovery_keys: Vec::new(),
            },
        );
        store.auditors.insert(
            "sec-team".into(),
            TrustedAuditor {
                key: auditor_signer.public_key().to_string(),
                note: None,
            },
        );

        let mut policy = SecurityPolicy::strict_default();
        policy.require_auditor = true;

        // 1. 无 auditor 签名被拒且清理 staging_dir
        let d1 = tempdir().unwrap();
        let s1 = d1.path().join("pkg");
        let err1 = verify_zpk_with_policy(
            &unsigned_by_auditor,
            &s1,
            &policy,
            Some(&store),
            ".zpk URL",
        )
        .unwrap_err();
        assert!(matches!(err1, InstallError::SecurityDenied(_)));
        assert!(!s1.exists(), "缺少 auditor 签名拒绝后必须清理 staging_dir");

        // 2. 非受信 auditor 签名被拒且清理 staging_dir
        let d2 = tempdir().unwrap();
        let s2 = d2.path().join("pkg");
        let err2 = verify_zpk_with_policy(
            &with_untrusted_auditor,
            &s2,
            &policy,
            Some(&store),
            ".zpk URL",
        )
        .unwrap_err();
        assert!(matches!(err2, InstallError::SecurityDenied(_)));
        assert!(!s2.exists());

        // 3. 含受信 auditor 签名通过
        let d3 = tempdir().unwrap();
        let s3 = d3.path().join("pkg");
        let ok = verify_zpk_with_policy(
            &with_trusted_auditor,
            &s3,
            &policy,
            Some(&store),
            ".zpk URL",
        )
        .unwrap();
        assert_eq!(ok.manifest.plugin.publisher, publisher);
        assert!(s3.join("zpf.toml").is_file());

        // 4. 命中 exemptions.skip_auditor 放行
        let mut exempt_policy = policy.clone();
        exempt_policy.exemptions.push(PolicyExemption {
            origin_prefix: publisher.clone(),
            allow_unsigned_native: false,
            skip_auditor: true,
        });
        let d4 = tempdir().unwrap();
        let s4 = d4.path().join("pkg");
        let ok_exempt = verify_zpk_with_policy(
            &unsigned_by_auditor,
            &s4,
            &exempt_policy,
            Some(&store),
            ".zpk URL",
        )
        .unwrap();
        assert_eq!(ok_exempt.manifest.plugin.publisher, publisher);
        assert!(s4.join("zpf.toml").is_file());
    }
}
