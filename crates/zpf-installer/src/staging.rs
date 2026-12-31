//! 插件目录 BLAKE3 确定性内容指纹、安全拷贝与 Staging 原子落盘替换。

use std::fs;
use std::path::{Path, PathBuf};

use crate::error::{InstallError, Result};

fn is_stale_old_artifact_name(file_name: &str) -> bool {
    if let Some((_, suffix)) = file_name.rsplit_once(".old.") {
        !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit())
    } else {
        false
    }
}

fn should_skip_entry(name: &str) -> bool {
    matches!(name, ".git" | "target" | ".bundled-fingerprint") || is_stale_old_artifact_name(name)
}

fn collect_files_sorted(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) -> Result<()> {
    for entry in fs::read_dir(dir).map_err(|e| InstallError::io(dir, e))? {
        let entry = entry.map_err(|e| InstallError::io(dir, e))?;
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if should_skip_entry(&name_str) {
            continue;
        }
        let ty = entry.file_type().map_err(|e| InstallError::io(&path, e))?;
        if ty.is_symlink() {
            return Err(InstallError::UnsafeArchive(format!(
                "插件目录包含符号链接，拒绝校验/拷贝: `{}`",
                path.display()
            )));
        }
        if ty.is_dir() {
            collect_files_sorted(root, &path, out)?;
        } else if ty.is_file() {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, path));
        }
    }
    Ok(())
}

/// 计算目录内容的确定性 BLAKE3 指纹（格式 `blake3:<hex>`）。
pub fn compute_dir_blake3(dir: &Path) -> Result<String> {
    let mut files = Vec::new();
    collect_files_sorted(dir, dir, &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut hasher = blake3::Hasher::new();
    for (rel, path) in files {
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        let bytes = fs::read(&path).map_err(|e| InstallError::io(&path, e))?;
        hasher.update(&bytes);
        hasher.update(b"\0");
    }
    Ok(format!("blake3:{}", hasher.finalize().to_hex()))
}

/// 安全递归拷贝目录（跳过 `.git`/`target`，硬性拒绝符号链接）。
pub fn copy_dir_safe(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst).map_err(|e| InstallError::io(dst, e))?;
    for entry in fs::read_dir(src).map_err(|e| InstallError::io(src, e))? {
        let entry = entry.map_err(|e| InstallError::io(src, e))?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if should_skip_entry(&name_str) {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst.join(&name);
        let ty = entry
            .file_type()
            .map_err(|e| InstallError::io(&src_path, e))?;
        if ty.is_symlink() {
            return Err(InstallError::UnsafeArchive(format!(
                "目录拷贝遇到符号链接，已拒绝: `{}`",
                src_path.display()
            )));
        }
        if ty.is_dir() {
            copy_dir_safe(&src_path, &dst_path)?;
        } else if ty.is_file() {
            fs::copy(&src_path, &dst_path).map_err(|e| InstallError::io(&dst_path, e))?;
        }
    }
    Ok(())
}

fn copy_dir_replace_in_place(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst).map_err(|e| InstallError::io(dst, e))?;
    let pid = std::process::id();
    for entry in fs::read_dir(src).map_err(|e| InstallError::io(src, e))? {
        let entry = entry.map_err(|e| InstallError::io(src, e))?;
        let ty = entry.file_type().map_err(|e| InstallError::io(src, e))?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_replace_in_place(&src_path, &dst_path)?;
        } else if ty.is_file() {
            if dst_path.exists() && fs::copy(&src_path, &dst_path).is_err() {
                // Windows 动态库句柄占用时先重命名为 `*.old.<pid>` 释放路径
                let file_name = entry.file_name();
                let mut backup = dst.join(format!("{}.old.{pid}", file_name.to_string_lossy()));
                let mut seq = 1u32;
                while backup.exists() {
                    backup = dst.join(format!("{}.old.{pid}{seq}", file_name.to_string_lossy()));
                    seq += 1;
                }
                fs::rename(&dst_path, &backup).map_err(|e| InstallError::io(&dst_path, e))?;
            }
            fs::copy(&src_path, &dst_path).map_err(|e| InstallError::io(&dst_path, e))?;
        }
    }
    Ok(())
}

/// 将 Staging 目录原子切换到目标插件目录（失败时回退为逐文件原地替换以兼容 Windows 占用）。
pub fn atomic_install_dir(staging_dir: &Path, target_dir: &Path) -> Result<()> {
    if let Some(parent) = target_dir.parent() {
        fs::create_dir_all(parent).map_err(|e| InstallError::io(parent, e))?;
    }
    if target_dir.exists() {
        cleanup_stale_old_files(target_dir);
        if fs::remove_dir_all(target_dir).is_err() {
            copy_dir_replace_in_place(staging_dir, target_dir)?;
            let _ = fs::remove_dir_all(staging_dir);
            return Ok(());
        }
    }
    if fs::rename(staging_dir, target_dir).is_err() {
        copy_dir_safe(staging_dir, target_dir)?;
        let _ = fs::remove_dir_all(staging_dir);
    }
    Ok(())
}

/// 递归清理遗留的 `*.old.<pid>` 临时文件。
pub fn cleanup_stale_old_files(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(ty) = entry.file_type() else {
            continue;
        };
        if ty.is_dir() {
            cleanup_stale_old_files(&path);
        } else if ty.is_file() && is_stale_old_artifact_name(&entry.file_name().to_string_lossy()) {
            let _ = fs::remove_file(&path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn computes_deterministic_blake3_and_replaces_dir_atomically() {
        let src = tempdir().unwrap();
        fs::write(src.path().join("a.txt"), b"hello").unwrap();
        fs::create_dir_all(src.path().join("sub")).unwrap();
        fs::write(src.path().join("sub/b.txt"), b"world").unwrap();
        fs::create_dir_all(src.path().join(".git")).unwrap();
        fs::write(src.path().join(".git/HEAD"), b"ref: refs/heads/main").unwrap();

        let h1 = compute_dir_blake3(src.path()).unwrap();
        assert!(h1.starts_with("blake3:"));

        let dst_parent = tempdir().unwrap();
        let target = dst_parent.path().join("installed");
        let staging = dst_parent.path().join("staging");
        copy_dir_safe(src.path(), &staging).unwrap();
        assert!(!staging.join(".git").exists(), "不应拷贝 .git 目录");

        atomic_install_dir(&staging, &target).unwrap();
        assert!(!staging.exists());
        assert_eq!(fs::read(target.join("a.txt")).unwrap(), b"hello");

        let h2 = compute_dir_blake3(&target).unwrap();
        assert_eq!(h1, h2);

        fs::write(target.join("a.txt"), b"tampered").unwrap();
        let h3 = compute_dir_blake3(&target).unwrap();
        assert_ne!(h1, h3);
    }
}
