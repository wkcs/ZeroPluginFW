//! 插件目录 BLAKE3 确定性内容指纹、安全拷贝与 Staging 原子落盘替换。

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::error::{InstallError, Result};

/// 判断文件名是否为遗留的临时备份产物（支持 `<name>.old.<pid>` 与 `<name>.old.<pid>.<seq>`）。
fn is_stale_old_artifact_name(file_name: &str) -> bool {
    let Some((prefix, tail)) = file_name.rsplit_once(".old.") else {
        return false;
    };
    if prefix.is_empty() || tail.is_empty() {
        return false;
    }
    let is_digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let mut parts = tail.split('.');
    let Some(pid) = parts.next() else {
        return false;
    };
    if !is_digits(pid) {
        return false;
    }
    match (parts.next(), parts.next()) {
        (None, None) => true,
        (Some(seq), None) => is_digits(seq),
        _ => false,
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
///
/// 对每条相对路径与文件内容均写入小端 64 位长度前缀，并使用 64 KiB 缓冲流式读取，
/// 既防止 `\0` 分隔符边界歧义碰撞，也避免大文件一次性载入内存。
pub fn compute_dir_blake3(dir: &Path) -> Result<String> {
    let mut files = Vec::new();
    collect_files_sorted(dir, dir, &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    for (rel, path) in files {
        let rel_bytes = rel.as_bytes();
        hasher.update(&(rel_bytes.len() as u64).to_le_bytes());
        hasher.update(rel_bytes);

        let mut file = fs::File::open(&path).map_err(|e| InstallError::io(&path, e))?;
        let file_len = file
            .metadata()
            .map_err(|e| InstallError::io(&path, e))?
            .len();
        hasher.update(&file_len.to_le_bytes());

        let mut read_total = 0u64;
        loop {
            let n = file.read(&mut buf).map_err(|e| InstallError::io(&path, e))?;
            if n == 0 {
                break;
            }
            read_total = read_total.saturating_add(n as u64);
            hasher.update(&buf[..n]);
        }
        if read_total != file_len {
            return Err(InstallError::io(
                &path,
                std::io::Error::other(format!(
                    "计算目录指纹期间文件大小发生变化（期望 {file_len} 字节，实读 {read_total} 字节）"
                )),
            ));
        }
    }
    Ok(format!("blake3:{}", hasher.finalize().to_hex()))
}

/// 安全递归拷贝目录（跳过 `.git`/`target`/`.bundled-fingerprint`/`*.old.<pid>`，硬性拒绝符号链接）。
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
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if should_skip_entry(&name_str) {
            continue;
        }
        let src_path = entry.path();
        let ty = entry
            .file_type()
            .map_err(|e| InstallError::io(&src_path, e))?;
        if ty.is_symlink() {
            return Err(InstallError::UnsafeArchive(format!(
                "目录原地替换遇到符号链接，已拒绝: `{}`",
                src_path.display()
            )));
        }
        let dst_path = dst.join(&name);
        if ty.is_dir() {
            copy_dir_replace_in_place(&src_path, &dst_path)?;
        } else if ty.is_file() {
            if dst_path.exists() {
                if fs::copy(&src_path, &dst_path).is_ok() {
                    continue;
                }
                // Windows 动态库句柄占用时先重命名为 `*.old.<pid>` 或 `*.old.<pid>.<seq>` 释放路径
                let mut backup = dst.join(format!("{name_str}.old.{pid}"));
                let mut seq = 1u32;
                while backup.exists() {
                    backup = dst.join(format!("{name_str}.old.{pid}.{seq}"));
                    seq += 1;
                }
                fs::rename(&dst_path, &backup).map_err(|e| InstallError::io(&dst_path, e))?;
            }
            fs::copy(&src_path, &dst_path).map_err(|e| InstallError::io(&dst_path, e))?;
        }
    }
    Ok(())
}

fn next_backup_dir_path(target_dir: &Path) -> PathBuf {
    let parent = target_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = target_dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "plugin".to_string());
    let pid = std::process::id();
    let mut seq = 0u32;
    loop {
        let candidate = parent.join(format!(".backup-{name}-{pid}-{seq}"));
        if !candidate.exists() {
            return candidate;
        }
        seq += 1;
    }
}

/// 将 Staging 目录原子切换到目标插件目录。
///
/// 若 `target_dir` 已存在，先将旧目录重命名为同父目录 `.backup-<name>-<pid>-<seq>`，
/// 再将 `staging_dir` 重命名为 `target_dir`；若切换失败则自动回滚旧目录。
/// 仅当旧目录因占用无法重命名时，才回退为逐文件原地替换以兼容 Windows。
pub fn atomic_install_dir(staging_dir: &Path, target_dir: &Path) -> Result<()> {
    if let Some(parent) = target_dir.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| InstallError::io(parent, e))?;
    }
    if target_dir.exists() {
        cleanup_stale_old_files(target_dir);
        let backup = next_backup_dir_path(target_dir);
        if fs::rename(target_dir, &backup).is_ok() {
            if fs::rename(staging_dir, target_dir).is_err() {
                if let Err(err) = copy_dir_safe(staging_dir, target_dir) {
                    // 回滚旧目录，避免留下残缺目标或丢失旧版本
                    let _ = fs::remove_dir_all(target_dir);
                    let _ = fs::rename(&backup, target_dir);
                    return Err(err);
                }
                let _ = fs::remove_dir_all(staging_dir);
            }
            let _ = fs::remove_dir_all(&backup);
            return Ok(());
        }
        copy_dir_replace_in_place(staging_dir, target_dir)?;
        let _ = fs::remove_dir_all(staging_dir);
        return Ok(());
    }
    if fs::rename(staging_dir, target_dir).is_err() {
        copy_dir_safe(staging_dir, target_dir)?;
        let _ = fs::remove_dir_all(staging_dir);
    }
    Ok(())
}

/// 递归清理遗留的 `*.old.<pid>` 与 `*.old.<pid>.<seq>` 临时文件。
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

    #[test]
    fn atomically_replaces_existing_target_dir_and_removes_backup() {
        let parent = tempdir().unwrap();
        let target = parent.path().join("plugin");
        let staging = parent.path().join("staging");

        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("old_only.txt"), b"legacy").unwrap();
        fs::write(target.join("plugin.dll.old.1234"), b"stale").unwrap();

        fs::create_dir_all(&staging).unwrap();
        fs::write(staging.join("new_only.txt"), b"v2").unwrap();

        atomic_install_dir(&staging, &target).unwrap();
        assert!(!staging.exists());
        assert!(!target.join("old_only.txt").exists(), "旧目录独有文件不应残留");
        assert!(!target.join("plugin.dll.old.1234").exists());
        assert_eq!(fs::read(target.join("new_only.txt")).unwrap(), b"v2");

        // 确认父目录下没有遗留 `.backup-*` 目录
        let leftover_backups: Vec<_> = fs::read_dir(parent.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".backup-"))
            .collect();
        assert!(leftover_backups.is_empty(), "备份目录未清理: {leftover_backups:?}");
    }

    #[test]
    fn cleanup_and_blake3_handle_skipped_entries_and_stale_artifacts() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("main.js"), b"export default 1").unwrap();
        let base_hash = compute_dir_blake3(dir.path()).unwrap();

        // 写入应被跳过的文件与目录
        fs::create_dir_all(dir.path().join(".git")).unwrap();
        fs::write(dir.path().join(".git/config"), b"x").unwrap();
        fs::create_dir_all(dir.path().join("target/debug")).unwrap();
        fs::write(dir.path().join("target/debug/bin"), b"y").unwrap();
        fs::write(dir.path().join(".bundled-fingerprint"), b"fp").unwrap();
        fs::write(dir.path().join("lib.so.old.42"), b"old1").unwrap();
        fs::write(dir.path().join("lib.so.old.42.1"), b"old2").unwrap();
        fs::create_dir_all(dir.path().join("nested")).unwrap();
        fs::write(dir.path().join("nested/mod.dylib.old.99.2"), b"old3").unwrap();

        let with_ignored_hash = compute_dir_blake3(dir.path()).unwrap();
        assert_eq!(base_hash, with_ignored_hash, "跳过项不应影响 BLAKE3 指纹");

        // 不应被清理的正常文件
        fs::write(dir.path().join("notes.old.txt"), b"keep").unwrap();
        fs::write(dir.path().join("archive.old.42.txt"), b"keep2").unwrap();

        cleanup_stale_old_files(dir.path());
        assert!(!dir.path().join("lib.so.old.42").exists());
        assert!(!dir.path().join("lib.so.old.42.1").exists());
        assert!(!dir.path().join("nested/mod.dylib.old.99.2").exists());
        assert!(dir.path().join("main.js").exists());
        assert!(dir.path().join("notes.old.txt").exists());
        assert!(dir.path().join("archive.old.42.txt").exists());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinks_in_copy_blake3_and_in_place_replace() {
        use std::os::unix::fs::symlink;

        let src = tempdir().unwrap();
        fs::write(src.path().join("real.txt"), b"ok").unwrap();
        symlink("/etc/passwd", src.path().join("bad_link")).unwrap();

        assert!(matches!(
            compute_dir_blake3(src.path()),
            Err(InstallError::UnsafeArchive(_))
        ));

        let dst1 = tempdir().unwrap();
        assert!(matches!(
            copy_dir_safe(src.path(), dst1.path()),
            Err(InstallError::UnsafeArchive(_))
        ));

        let dst2 = tempdir().unwrap();
        assert!(matches!(
            copy_dir_replace_in_place(src.path(), dst2.path()),
            Err(InstallError::UnsafeArchive(_))
        ));
    }

    #[test]
    fn compute_dir_blake3_uses_length_prefixes_to_prevent_nul_collision() {
        let d1 = tempdir().unwrap();
        fs::write(d1.path().join("a"), b"1\x00b\x002").unwrap();

        let d2 = tempdir().unwrap();
        fs::write(d2.path().join("a"), b"1").unwrap();
        fs::write(d2.path().join("b"), b"2").unwrap();

        let h1 = compute_dir_blake3(d1.path()).unwrap();
        let h2 = compute_dir_blake3(d2.path()).unwrap();
        assert_ne!(h1, h2, "长度前缀必须避免 \\0 分隔符拼接碰撞");
    }
}
