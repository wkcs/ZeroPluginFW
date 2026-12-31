//! 统一插件锁文件 `plugins.lock.json`（v2 规范）。

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use zpf_kernel::security::TrustLevel;

use crate::error::{InstallError, Result};

pub const LOCK_VERSION: u32 = 2;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LockedPluginEntry {
    pub origin: String,
    pub name: String,
    pub version: String,
    pub spec: String,
    pub resolved: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integrity: Option<String>,
    pub content_hash: String,
    pub loader: String,
    pub trust_level: TrustLevel,
    pub install_dir_rel: String,
    #[serde(default)]
    pub granted_permissions: toml::Table,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginsLockFile {
    pub lock_version: u32,
    #[serde(default)]
    pub plugins: BTreeMap<String, LockedPluginEntry>,
}

impl Default for PluginsLockFile {
    fn default() -> Self {
        Self {
            lock_version: LOCK_VERSION,
            plugins: BTreeMap::new(),
        }
    }
}

/// 校验 `install_dir_rel` 为安全的纯相对子目录路径，防止恶意锁文件引发目录越界扫描。
fn validate_install_dir_rel(rel: &str) -> Result<PathBuf> {
    if rel.is_empty() || rel.contains('\0') {
        return Err(InstallError::SecurityDenied(format!(
            "锁文件 installDirRel 无效: `{rel}`"
        )));
    }
    let normalized = rel.replace('\\', "/");
    if normalized.starts_with('/') {
        return Err(InstallError::SecurityDenied(format!(
            "锁文件 installDirRel 禁止使用绝对路径: `{rel}`"
        )));
    }
    let mut has_normal = false;
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(_) => has_normal = true,
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(InstallError::SecurityDenied(format!(
                    "锁文件 installDirRel 禁止越界路径组件: `{rel}`"
                )));
            }
        }
    }
    // 跨平台防御：在 Unix 上反斜杠不会被 `Path::components` 视作分隔符，需按 `/` 切分再校验一次。
    let mut seg_has_normal = false;
    for seg in normalized.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(InstallError::SecurityDenied(format!(
                "锁文件 installDirRel 禁止包含 `..`: `{rel}`"
            )));
        }
        let bytes = seg.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return Err(InstallError::SecurityDenied(format!(
                "锁文件 installDirRel 禁止包含盘符前缀: `{rel}`"
            )));
        }
        seg_has_normal = true;
    }
    if !has_normal || !seg_has_normal {
        return Err(InstallError::SecurityDenied(format!(
            "锁文件 installDirRel 必须指向 pluginsRoot 下的子目录: `{rel}`"
        )));
    }
    Ok(PathBuf::from(rel))
}

impl PluginsLockFile {
    /// 读取锁文件；若文件不存在则返回默认 v2 空锁文件。
    pub fn load_or_default(path: &Path) -> Result<Self> {
        if !path.is_file() {
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(path).map_err(|e| InstallError::io(path, e))?;
        let parsed: Self = serde_json::from_str(&raw).map_err(|e| {
            InstallError::Manifest(format!("解析锁文件 `{}` 失败: {e}", path.display()))
        })?;
        if parsed.lock_version != LOCK_VERSION {
            return Err(InstallError::Manifest(format!(
                "不支持的锁文件版本 {}（期望 {LOCK_VERSION}）",
                parsed.lock_version
            )));
        }
        Ok(parsed)
    }

    /// 格式化并写入锁文件（自动创建父目录）。
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| InstallError::io(parent, e))?;
            }
        }
        let raw = serde_json::to_string_pretty(self)
            .map_err(|e| InstallError::Manifest(format!("序列化锁文件失败: {e}")))?;
        std::fs::write(path, raw).map_err(|e| InstallError::io(path, e))
    }

    /// 校验已安装插件目录与锁文件记录的 BLAKE3 内容指纹一致。
    pub fn verify_plugin_dir(&self, key: &str, plugins_root: &Path) -> Result<()> {
        let entry = self
            .plugins
            .get(key)
            .ok_or_else(|| InstallError::NotFound(format!("锁文件中不存在 `{key}`")))?;
        let rel = validate_install_dir_rel(&entry.install_dir_rel)?;
        let dir = plugins_root.join(rel);
        let meta = match std::fs::symlink_metadata(&dir) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(InstallError::LockDrift {
                    key: key.to_string(),
                    expected: entry.content_hash.clone(),
                    actual: "<目录缺失>".into(),
                });
            }
            Err(e) => return Err(InstallError::io(&dir, e)),
        };
        if meta.file_type().is_symlink() {
            return Err(InstallError::UnsafeArchive(format!(
                "插件安装目录禁止为符号链接: `{}`",
                dir.display()
            )));
        }
        if !meta.is_dir() {
            return Err(InstallError::LockDrift {
                key: key.to_string(),
                expected: entry.content_hash.clone(),
                actual: "<目录缺失>".into(),
            });
        }
        let actual = crate::staging::compute_dir_blake3(&dir)?;
        if actual != entry.content_hash {
            return Err(InstallError::LockDrift {
                key: key.to_string(),
                expected: entry.content_hash.clone(),
                actual,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::staging::compute_dir_blake3;
    use std::fs;
    use tempfile::tempdir;

    fn sample_entry(install_dir_rel: &str, content_hash: String) -> LockedPluginEntry {
        LockedPluginEntry {
            origin: "npm:@demo/p".into(),
            name: "@demo/p".into(),
            version: "1.0.0".into(),
            spec: "npm:@demo/p@^1.0".into(),
            resolved: "https://registry.npmjs.org/@demo/p/-/p-1.0.0.tgz".into(),
            integrity: Some("sha512-abc".into()),
            content_hash,
            loader: "js".into(),
            trust_level: TrustLevel::Community,
            install_dir_rel: install_dir_rel.into(),
            granted_permissions: toml::Table::new(),
        }
    }

    #[test]
    fn roundtrips_lockfile_and_detects_tampering() {
        let root = tempdir().unwrap();
        let plug_dir = root.path().join("demo");
        fs::create_dir_all(&plug_dir).unwrap();
        fs::write(plug_dir.join("index.ts"), b"export default {}").unwrap();
        let hash = compute_dir_blake3(&plug_dir).unwrap();

        let lock_path = root.path().join("plugins.lock.json");
        let mut lock = PluginsLockFile::default();
        lock.plugins
            .insert("npm:@demo/p".into(), sample_entry("demo", hash));
        lock.save(&lock_path).unwrap();

        let loaded = PluginsLockFile::load_or_default(&lock_path).unwrap();
        assert_eq!(loaded.lock_version, LOCK_VERSION);
        assert!(loaded.verify_plugin_dir("npm:@demo/p", root.path()).is_ok());

        fs::write(plug_dir.join("index.ts"), b"tampered").unwrap();
        let err = loaded
            .verify_plugin_dir("npm:@demo/p", root.path())
            .unwrap_err();
        assert!(matches!(err, InstallError::LockDrift { .. }));
    }

    #[test]
    fn load_or_default_handles_missing_and_invalid_version() {
        let root = tempdir().unwrap();
        let missing = root.path().join("missing.lock.json");
        let empty = PluginsLockFile::load_or_default(&missing).unwrap();
        assert_eq!(empty.lock_version, LOCK_VERSION);
        assert!(empty.plugins.is_empty());

        let old_ver = root.path().join("v1.lock.json");
        fs::write(&old_ver, r#"{"lockVersion":1,"plugins":{}}"#).unwrap();
        let err = PluginsLockFile::load_or_default(&old_ver).unwrap_err();
        assert!(matches!(err, InstallError::Manifest(_)));
    }

    #[test]
    fn verify_plugin_dir_rejects_unsafe_rel_paths() {
        let root = tempdir().unwrap();
        let bad_paths = [
            "",
            ".",
            "..",
            "../outside",
            "sub/../../outside",
            "/etc/passwd",
            "\\windows\\system32",
            "sub\\..\\outside",
            "C:\\evil",
            "D:/evil",
            "demo\0evil",
        ];
        for rel in bad_paths {
            let mut lock = PluginsLockFile::default();
            lock.plugins
                .insert("k".into(), sample_entry(rel, "blake3:00".into()));
            let err = lock.verify_plugin_dir("k", root.path()).unwrap_err();
            assert!(
                matches!(err, InstallError::SecurityDenied(_)),
                "应拒绝不安全相对路径 `{rel}`，实际得到: {err:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn verify_plugin_dir_rejects_symlink_plugin_root() {
        use std::os::unix::fs::symlink;

        let outside = tempdir().unwrap();
        fs::write(outside.path().join("index.ts"), b"export default {}").unwrap();
        let hash = compute_dir_blake3(outside.path()).unwrap();

        let root = tempdir().unwrap();
        symlink(outside.path(), root.path().join("linked")).unwrap();

        let mut lock = PluginsLockFile::default();
        lock.plugins
            .insert("k".into(), sample_entry("linked", hash));
        let err = lock.verify_plugin_dir("k", root.path()).unwrap_err();
        assert!(matches!(err, InstallError::UnsafeArchive(_)));
    }
}
