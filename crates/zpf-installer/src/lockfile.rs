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

/// 校验 `install_dir_rel` 为规范化的纯相对子目录路径，返回逐段 `Normal` 组件。
///
/// 拒绝空路径、`\0`、`\`、绝对路径、尾随 `/`、空段（`//`）、`.`、`..` 及盘符前缀，
/// 防止恶意锁文件引发目录越界或符号链接绕过。
pub(crate) fn validate_install_dir_rel(rel: &str) -> Result<Vec<String>> {
    if rel.is_empty() || rel.contains('\0') {
        return Err(InstallError::SecurityDenied(format!(
            "锁文件 installDirRel 无效: `{rel}`"
        )));
    }
    if rel.contains('\\') {
        return Err(InstallError::SecurityDenied(format!(
            "锁文件 installDirRel 禁止包含反斜杠: `{rel}`"
        )));
    }
    if rel.starts_with('/') || rel.ends_with('/') {
        return Err(InstallError::SecurityDenied(format!(
            "锁文件 installDirRel 禁止以 `/` 开头或结尾: `{rel}`"
        )));
    }
    let mut segments = Vec::new();
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(InstallError::SecurityDenied(format!(
                "锁文件 installDirRel 禁止空段或 `.`/`..` 组件: `{rel}`"
            )));
        }
        let bytes = seg.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return Err(InstallError::SecurityDenied(format!(
                "锁文件 installDirRel 禁止包含盘符前缀: `{rel}`"
            )));
        }
        segments.push(seg.to_string());
    }
    // 借助 `Path::components` 做二次校验，确保不含任何平台相关特殊前缀或根路径。
    let mut normalized = PathBuf::new();
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(part) => normalized.push(part),
            Component::CurDir | Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(InstallError::SecurityDenied(format!(
                    "锁文件 installDirRel 禁止非 Normal 路径组件: `{rel}`"
                )));
            }
        }
    }
    if segments.is_empty() || normalized.as_os_str().is_empty() {
        return Err(InstallError::SecurityDenied(format!(
            "锁文件 installDirRel 必须指向 pluginsRoot 下的子目录: `{rel}`"
        )));
    }
    Ok(segments)
}

impl PluginsLockFile {
    /// 读取锁文件；仅当路径确实不存在（`ErrorKind::NotFound`）时返回默认 v2 空锁文件。
    pub fn load_or_default(path: &Path) -> Result<Self> {
        let meta = match std::fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(InstallError::io(path, e)),
        };
        if meta.file_type().is_symlink() {
            return Err(InstallError::UnsafeArchive(format!(
                "锁文件路径禁止为符号链接: `{}`",
                path.display()
            )));
        }
        if !meta.is_file() {
            return Err(InstallError::Manifest(format!(
                "锁文件路径不是普通文件: `{}`",
                path.display()
            )));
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

    /// 格式化并经由同目录临时文件原子替换写入锁文件（自动创建父目录）。
    pub fn save(&self, path: &Path) -> Result<()> {
        use std::io::Write;

        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => {
                std::fs::create_dir_all(p).map_err(|e| InstallError::io(p, e))?;
                p
            }
            _ => Path::new("."),
        };
        let raw = serde_json::to_string_pretty(self)
            .map_err(|e| InstallError::Manifest(format!("序列化锁文件失败: {e}")))?;
        let mut tmp = tempfile::NamedTempFile::new_in(parent).map_err(|e| InstallError::io(parent, e))?;
        tmp.write_all(raw.as_bytes())
            .map_err(|e| InstallError::io(tmp.path(), e))?;
        tmp.as_file()
            .sync_all()
            .map_err(|e| InstallError::io(tmp.path(), e))?;
        tmp.persist(path).map_err(|e| InstallError::io(path, e.error))?;
        Ok(())
    }

    /// 校验已安装插件目录与锁文件记录的 BLAKE3 内容指纹一致。
    ///
    /// 从 `plugins_root` 起逐级拼接每个组件并检查 `symlink_metadata`，禁止任一祖先目录
    /// 或目标目录本身为符号链接。
    pub fn verify_plugin_dir(&self, key: &str, plugins_root: &Path) -> Result<()> {
        let entry = self
            .plugins
            .get(key)
            .ok_or_else(|| InstallError::NotFound(format!("锁文件中不存在 `{key}`")))?;
        let segments = validate_install_dir_rel(&entry.install_dir_rel)?;
        let mut cur = plugins_root.to_path_buf();
        let last_idx = segments.len() - 1;
        for (idx, seg) in segments.into_iter().enumerate() {
            cur.push(seg);
            let meta = match std::fs::symlink_metadata(&cur) {
                Ok(meta) => meta,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(InstallError::LockDrift {
                        key: key.to_string(),
                        expected: entry.content_hash.clone(),
                        actual: "<目录缺失>".into(),
                    });
                }
                Err(e) => return Err(InstallError::io(&cur, e)),
            };
            if meta.file_type().is_symlink() {
                return Err(InstallError::UnsafeArchive(format!(
                    "插件安装路径禁止包含符号链接: `{}`",
                    cur.display()
                )));
            }
            if !meta.is_dir() {
                let msg = if idx == last_idx {
                    "<目录缺失>"
                } else {
                    "<祖先路径非目录>"
                };
                return Err(InstallError::LockDrift {
                    key: key.to_string(),
                    expected: entry.content_hash.clone(),
                    actual: msg.into(),
                });
            }
        }
        let actual = crate::staging::compute_dir_blake3(&cur)?;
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

        // 目录路径不得被静默当作空锁文件
        let as_dir = root.path().join("lock_as_dir");
        fs::create_dir_all(&as_dir).unwrap();
        let err = PluginsLockFile::load_or_default(&as_dir).unwrap_err();
        assert!(matches!(err, InstallError::Manifest(_)));
    }

    #[cfg(unix)]
    #[test]
    fn load_or_default_rejects_symlink_and_dangling_symlink() {
        use std::os::unix::fs::symlink;

        let root = tempdir().unwrap();
        let target = root.path().join("real.lock.json");
        fs::write(&target, r#"{"lockVersion":2,"plugins":{}}"#).unwrap();
        let link = root.path().join("link.lock.json");
        symlink(&target, &link).unwrap();
        let err = PluginsLockFile::load_or_default(&link).unwrap_err();
        assert!(matches!(err, InstallError::UnsafeArchive(_)));

        let dangling = root.path().join("dangling.lock.json");
        symlink(root.path().join("does-not-exist"), &dangling).unwrap();
        let err = PluginsLockFile::load_or_default(&dangling).unwrap_err();
        assert!(matches!(err, InstallError::UnsafeArchive(_)));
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
            "a\\b",
            "C:\\evil",
            "D:/evil",
            "demo\0evil",
            "demo/",
            "./demo",
            "demo/.",
            "demo/./sub",
            "demo//sub",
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
    fn verify_plugin_dir_rejects_symlink_plugin_root_and_ancestors() {
        use std::os::unix::fs::symlink;

        let outside = tempdir().unwrap();
        let outside_nested = outside.path().join("demo");
        fs::create_dir_all(&outside_nested).unwrap();
        fs::write(outside_nested.join("index.ts"), b"export default {}").unwrap();
        let hash_outside = compute_dir_blake3(outside.path()).unwrap();
        let hash_nested = compute_dir_blake3(&outside_nested).unwrap();

        let root = tempdir().unwrap();
        symlink(outside.path(), root.path().join("linked")).unwrap();
        symlink(outside.path(), root.path().join("nested")).unwrap();

        // 目标目录本身是符号链接
        let mut lock = PluginsLockFile::default();
        lock.plugins
            .insert("k".into(), sample_entry("linked", hash_outside.clone()));
        assert!(matches!(
            lock.verify_plugin_dir("k", root.path()),
            Err(InstallError::UnsafeArchive(_))
        ));

        // 尾随 `/`（被规范化校验直接拒绝）
        lock.plugins
            .insert("k".into(), sample_entry("linked/", hash_outside.clone()));
        assert!(matches!(
            lock.verify_plugin_dir("k", root.path()),
            Err(InstallError::SecurityDenied(_))
        ));

        // 尾随 `/.`（被规范化校验直接拒绝）
        lock.plugins
            .insert("k".into(), sample_entry("linked/.", hash_outside));
        assert!(matches!(
            lock.verify_plugin_dir("k", root.path()),
            Err(InstallError::SecurityDenied(_))
        ));

        // 祖先目录 `nested` 是符号链接
        lock.plugins
            .insert("k".into(), sample_entry("nested/demo", hash_nested));
        assert!(matches!(
            lock.verify_plugin_dir("k", root.path()),
            Err(InstallError::UnsafeArchive(_))
        ));
    }
}
