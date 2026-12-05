//! 确定性 `.zpk`（tar + zstd）打包、`CHECKSUMS.blake3` 计算校验与防御性限流解包（06 章第 1–2 节）。

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};

use crate::error::{PackError, Result};

pub const CHECKSUMS_FILE: &str = "CHECKSUMS.blake3";
pub const SIGNATURE_FILE: &str = "SIGNATURE";
pub const DEFAULT_MAX_TOTAL_BYTES: u64 = 512 * 1024 * 1024;
pub const DEFAULT_MAX_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// 防御性解包大小限制（06 章第 1.1 节）。
#[derive(Debug, Clone, Copy)]
pub struct UnpackLimits {
    pub max_total_bytes: u64,
    pub max_file_bytes: u64,
}

impl Default for UnpackLimits {
    fn default() -> Self {
        Self {
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
        }
    }
}

/// 校验归档内的相对路径：禁止空路径、绝对路径、`.`、`..`、反斜杠与盘符前缀。
pub fn validate_archive_rel_path(raw: &Path) -> Result<String> {
    let raw_str = raw
        .to_str()
        .ok_or_else(|| PackError::InvalidArchive("归档路径不是合法 UTF-8".to_string()))?;
    if raw_str.is_empty() || raw_str.starts_with('/') || raw_str.contains('\\') {
        return Err(PackError::InvalidArchive(format!(
            "禁止绝对路径或反斜杠路径: `{raw_str}`"
        )));
    }
    let mut normalized = Vec::new();
    for comp in raw.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_str().ok_or_else(|| {
                    PackError::InvalidArchive(format!("路径段非 UTF-8: `{raw_str}`"))
                })?;
                if s.is_empty() || s == "." || s == ".." {
                    return Err(PackError::InvalidArchive(format!(
                        "禁止 `.` 或 `..` 路径段: `{raw_str}`"
                    )));
                }
                normalized.push(s);
            }
            Component::CurDir => {
                return Err(PackError::InvalidArchive(format!(
                    "禁止相对当前目录前缀 `.`: `{raw_str}`"
                )))
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(PackError::InvalidArchive(format!(
                    "禁止路径穿越或根路径: `{raw_str}`"
                )))
            }
        }
    }
    if normalized.is_empty() {
        return Err(PackError::InvalidArchive("归档条目路径为空".to_string()));
    }
    Ok(normalized.join("/"))
}

#[derive(Clone)]
struct PendingEntry {
    rel_path: String,
    bytes: Vec<u8>,
    executable: bool,
}

fn is_file_executable(meta: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        false
    }
}

fn collect_source_entries(
    root: &Path,
    cur: &Path,
    out: &mut BTreeMap<String, PendingEntry>,
) -> Result<()> {
    let rd = fs::read_dir(cur).map_err(|source| PackError::Io {
        path: cur.to_path_buf(),
        source,
    })?;
    let mut children: Vec<PathBuf> = Vec::new();
    for item in rd {
        let entry = item.map_err(|source| PackError::Io {
            path: cur.to_path_buf(),
            source,
        })?;
        children.push(entry.path());
    }
    children.sort();

    for path in children {
        let sym_meta = fs::symlink_metadata(&path).map_err(|source| PackError::Io {
            path: path.clone(),
            source,
        })?;
        let ft = sym_meta.file_type();
        if ft.is_symlink() {
            return Err(PackError::InvalidArchive(format!(
                "打包源目录中禁止包含符号链接: {}",
                path.display()
            )));
        }
        let rel = path.strip_prefix(root).unwrap_or(&path);
        let rel_str = validate_archive_rel_path(rel)?;
        if matches!(
            rel_str.split('/').next(),
            Some("target" | "node_modules" | ".git" | ".zpf")
        ) {
            continue;
        }
        if ft.is_dir() {
            collect_source_entries(root, &path, out)?;
        } else if ft.is_file() {
            let bytes = fs::read(&path).map_err(|source| PackError::Io {
                path: path.clone(),
                source,
            })?;
            out.insert(
                rel_str.clone(),
                PendingEntry {
                    rel_path: rel_str,
                    bytes,
                    executable: is_file_executable(&sym_meta),
                },
            );
        } else {
            return Err(PackError::InvalidArchive(format!(
                "打包源目录中包含非常规文件（设备文件/管道等）: {}",
                path.display()
            )));
        }
    }
    Ok(())
}

/// 根据文件表生成规范 `CHECKSUMS.blake3` 文本与包身份哈希（`blake3:<64位hex>`）。
pub fn generate_checksums_and_pkg_hash<'a>(
    files: impl IntoIterator<Item = (&'a str, &'a [u8])>,
) -> (String, String) {
    let mut sorted: BTreeMap<&str, &[u8]> = BTreeMap::new();
    for (path, content) in files {
        if path == CHECKSUMS_FILE || path == SIGNATURE_FILE {
            continue;
        }
        sorted.insert(path, content);
    }
    let mut checksums = String::new();
    for (path, content) in sorted {
        let h = blake3::hash(content);
        checksums.push_str(&format!("blake3:{}  {path}\n", h.to_hex()));
    }
    let pkg_hash = format!("blake3:{}", blake3::hash(checksums.as_bytes()).to_hex());
    (checksums, pkg_hash)
}

/// 将目录按 06 章第 1.1 节确定性规则打包为 `.zpk` 字节，并返回 `(zpk_bytes, pkg_hash)`。
///
/// 若 `signature_override` 为 `Some(sig_toml)`，使用该签名内容写入 `SIGNATURE`；
/// 否则若源目录已有 `SIGNATURE` 则保留，都没有时暂不写 `SIGNATURE`（待 `zpf sign` 补签）。
pub fn build_deterministic_zpk_bytes(
    src_dir: &Path,
    zstd_level: i32,
    signature_override: Option<&[u8]>,
) -> Result<(Vec<u8>, String)> {
    let mut entries = BTreeMap::new();
    collect_source_entries(src_dir, src_dir, &mut entries)?;
    if !entries.contains_key("zpf.toml") {
        return Err(PackError::Validation(format!(
            "源目录 {} 缺少必需的 zpf.toml",
            src_dir.display()
        )));
    }

    let (checksums_text, pkg_hash) = generate_checksums_and_pkg_hash(
        entries
            .values()
            .map(|e| (e.rel_path.as_str(), e.bytes.as_slice())),
    );
    entries.insert(
        CHECKSUMS_FILE.to_string(),
        PendingEntry {
            rel_path: CHECKSUMS_FILE.to_string(),
            bytes: checksums_text.into_bytes(),
            executable: false,
        },
    );
    if let Some(sig_bytes) = signature_override {
        entries.insert(
            SIGNATURE_FILE.to_string(),
            PendingEntry {
                rel_path: SIGNATURE_FILE.to_string(),
                bytes: sig_bytes.to_vec(),
                executable: false,
            },
        );
    }

    let mut tar_buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_buf);
        builder.mode(tar::HeaderMode::Deterministic);
        // BTreeMap<String, _> 严格按路径 UTF-8 字节序递增排列
        for entry in entries.values() {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(entry.bytes.len() as u64);
            header.set_mtime(0);
            header.set_uid(0);
            header.set_gid(0);
            let _ = header.set_username("");
            let _ = header.set_groupname("");
            header.set_mode(if entry.executable { 0o755 } else { 0o644 });
            header.set_cksum();
            builder
                .append_data(&mut header, &entry.rel_path, Cursor::new(&entry.bytes))
                .map_err(|e| PackError::InvalidArchive(format!("写入 tar 条目失败: {e}")))?;
        }
        builder
            .finish()
            .map_err(|e| PackError::InvalidArchive(format!("结束 tar 归档失败: {e}")))?;
    }

    let compressed = zstd::stream::encode_all(Cursor::new(&tar_buf), zstd_level)
        .map_err(|e| PackError::InvalidArchive(format!("zstd 压缩失败: {e}")))?;
    Ok((compressed, pkg_hash))
}

/// 打包目录并写入 `out_zpk` 文件，返回 `pkg_hash`。
pub fn pack_dir_to_zpk(
    src_dir: &Path,
    out_zpk: &Path,
    zstd_level: i32,
    signature_override: Option<&[u8]>,
) -> Result<String> {
    let (bytes, pkg_hash) = build_deterministic_zpk_bytes(src_dir, zstd_level, signature_override)?;
    if let Some(parent) = out_zpk.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|source| PackError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    fs::write(out_zpk, bytes).map_err(|source| PackError::Io {
        path: out_zpk.to_path_buf(),
        source,
    })?;
    Ok(pkg_hash)
}

/// 统计总解压字节上限的流式包装器，一旦超过上限立即中止解压以防御 zstd/tar 炸弹。
struct TotalBudgetReader<R> {
    inner: R,
    read_so_far: u64,
    limit: u64,
}

impl<R: Read> Read for TotalBudgetReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.read_so_far = self.read_so_far.saturating_add(n as u64);
        if self.read_so_far > self.limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("解压后总字节数超过安全上限 ({} 字节)", self.limit),
            ));
        }
        Ok(n)
    }
}

/// 防御性解包 `.zpk` 字节流到 `dest_dir`（06 章第 1.1 节）。
pub fn unpack_zpk_bytes(zpk_bytes: &[u8], dest_dir: &Path, limits: &UnpackLimits) -> Result<()> {
    let decoder = zstd::stream::Decoder::new(Cursor::new(zpk_bytes))
        .map_err(|e| PackError::InvalidArchive(format!("zstd 解压初始化失败: {e}")))?;
    // 允许 tar 元数据头部的少量额外开销（上限 + 16 MiB 流预算，同时对业务文件精确累计）
    let stream_cap = limits.max_total_bytes.saturating_add(16 * 1024 * 1024);
    let budgeted = TotalBudgetReader {
        inner: decoder,
        read_so_far: 0,
        limit: stream_cap,
    };
    let mut archive = tar::Archive::new(budgeted);
    archive.set_preserve_permissions(false);
    archive.set_unpack_xattrs(false);

    fs::create_dir_all(dest_dir).map_err(|source| PackError::Io {
        path: dest_dir.to_path_buf(),
        source,
    })?;

    let mut total_payload_bytes: u64 = 0;
    let mut seen_paths = BTreeSet::new();

    let entries = archive
        .entries()
        .map_err(|e| PackError::InvalidArchive(format!("读取 tar 条目列表失败: {e}")))?;

    for raw_entry in entries {
        let mut entry =
            raw_entry.map_err(|e| PackError::InvalidArchive(format!("读取 tar 条目失败: {e}")))?;
        let entry_type = entry.header().entry_type();
        let entry_path = entry
            .path()
            .map_err(|e| PackError::InvalidArchive(format!("非法条目路径: {e}")))?
            .into_owned();
        let rel_str = validate_archive_rel_path(&entry_path)?;

        match entry_type {
            tar::EntryType::Directory => {
                let target = dest_dir.join(&rel_str);
                fs::create_dir_all(&target).map_err(|source| PackError::Io {
                    path: target,
                    source,
                })?;
            }
            tar::EntryType::Regular | tar::EntryType::Continuous => {
                if !seen_paths.insert(rel_str.clone()) {
                    return Err(PackError::InvalidArchive(format!(
                        "归档中存在重复文件路径: `{rel_str}`"
                    )));
                }
                let declared_size = entry.header().size().map_err(|e| {
                    PackError::InvalidArchive(format!("非法条目大小 `{rel_str}`: {e}"))
                })?;
                if declared_size > limits.max_file_bytes {
                    return Err(PackError::InvalidArchive(format!(
                        "文件 `{rel_str}` 大小 ({declared_size}) 超过单文件上限 ({})",
                        limits.max_file_bytes
                    )));
                }
                total_payload_bytes = total_payload_bytes.saturating_add(declared_size);
                if total_payload_bytes > limits.max_total_bytes {
                    return Err(PackError::InvalidArchive(format!(
                        "解包文件总大小 ({total_payload_bytes}) 超过上限 ({})",
                        limits.max_total_bytes
                    )));
                }

                let target = dest_dir.join(&rel_str);
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent).map_err(|source| PackError::Io {
                        path: parent.to_path_buf(),
                        source,
                    })?;
                }

                let mode = entry.header().mode().unwrap_or(0o644);
                let mut out_file = fs::File::create(&target).map_err(|source| PackError::Io {
                    path: target.clone(),
                    source,
                })?;
                let mut limited_entry = (&mut entry).take(limits.max_file_bytes.saturating_add(1));
                let copied = std::io::copy(&mut limited_entry, &mut out_file).map_err(|e| {
                    PackError::InvalidArchive(format!("解压 `{rel_str}` 失败: {e}"))
                })?;
                if copied > limits.max_file_bytes {
                    return Err(PackError::InvalidArchive(format!(
                        "文件 `{rel_str}` 实际解压字节超过单文件上限"
                    )));
                }
                out_file.flush().map_err(|source| PackError::Io {
                    path: target.clone(),
                    source,
                })?;

                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let perm = if (mode & 0o111) != 0 { 0o755 } else { 0o644 };
                    fs::set_permissions(&target, fs::Permissions::from_mode(perm)).map_err(
                        |source| PackError::Io {
                            path: target,
                            source,
                        },
                    )?;
                }
                #[cfg(not(unix))]
                let _ = mode;
            }
            other => {
                return Err(PackError::InvalidArchive(format!(
                    "禁止的归档条目类型 {other:?}（路径 `{rel_str}`）：禁止符号链接、硬链接或设备文件"
                )));
            }
        }
    }
    Ok(())
}

/// 校验解包目录中的 `CHECKSUMS.blake3` 与实际磁盘文件完全一致（无缺失、无多余、哈希全匹配），返回 `pkg_hash`。
pub fn verify_unpacked_checksums(unpacked_dir: &Path) -> Result<String> {
    let checksums_path = unpacked_dir.join(CHECKSUMS_FILE);
    let raw_checksums = fs::read_to_string(&checksums_path)
        .map_err(|_| PackError::ChecksumMismatch(format!("包中缺少必需的 `{CHECKSUMS_FILE}`")))?;

    let mut expected: BTreeMap<String, String> = BTreeMap::new();
    for (idx, line) in raw_checksums.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let Some((hash_part, path_part)) = line.split_once("  ") else {
            return Err(PackError::ChecksumMismatch(format!(
                "{CHECKSUMS_FILE} 第 {} 行格式非法: `{line}`",
                idx + 1
            )));
        };
        if !hash_part.starts_with("blake3:") || hash_part.len() != "blake3:".len() + 64 {
            return Err(PackError::ChecksumMismatch(format!(
                "{CHECKSUMS_FILE} 第 {} 行哈希格式非法: `{hash_part}`",
                idx + 1
            )));
        }
        let norm_path = validate_archive_rel_path(Path::new(path_part))
            .map_err(|e| PackError::ChecksumMismatch(e.to_string()))?;
        if norm_path == CHECKSUMS_FILE || norm_path == SIGNATURE_FILE {
            return Err(PackError::ChecksumMismatch(format!(
                "{CHECKSUMS_FILE} 不应包含 `{norm_path}`"
            )));
        }
        if expected
            .insert(norm_path.clone(), hash_part.to_string())
            .is_some()
        {
            return Err(PackError::ChecksumMismatch(format!(
                "{CHECKSUMS_FILE} 重复列出文件 `{norm_path}`"
            )));
        }
    }

    let mut actual_entries = BTreeMap::new();
    collect_source_entries(unpacked_dir, unpacked_dir, &mut actual_entries)?;
    actual_entries.remove(CHECKSUMS_FILE);
    actual_entries.remove(SIGNATURE_FILE);

    for (path, exp_hash) in &expected {
        let Some(entry) = actual_entries.remove(path) else {
            return Err(PackError::ChecksumMismatch(format!(
                "包中缺少 CHECKSUMS 列出的文件 `{path}`"
            )));
        };
        let actual_hash = format!("blake3:{}", blake3::hash(&entry.bytes).to_hex());
        if &actual_hash != exp_hash {
            return Err(PackError::ChecksumMismatch(format!(
                "文件 `{path}` 哈希不一致：期望 {exp_hash}，实际 {actual_hash}"
            )));
        }
    }

    if let Some((extra_path, _)) = actual_entries.into_iter().next() {
        return Err(PackError::ChecksumMismatch(format!(
            "包中存在未记入 CHECKSUMS 的多余文件 `{extra_path}`"
        )));
    }

    Ok(format!(
        "blake3:{}",
        blake3::hash(raw_checksums.as_bytes()).to_hex()
    ))
}

/// 在内存中读取 `.zpk` 归档中的 `CHECKSUMS.blake3` 并计算 06 章第 2.2 节定义的规范包哈希 `BLAKE3(CHECKSUMS.blake3)`。
pub fn peek_zpk_pkg_hash(zpk_bytes: &[u8], limits: &UnpackLimits) -> Result<String> {
    let decoder = zstd::stream::read::Decoder::new(Cursor::new(zpk_bytes))
        .map_err(|e| PackError::InvalidArchive(format!("zstd 解压头无效: {e}")))?;
    let budget_reader = TotalBudgetReader {
        inner: decoder,
        read_so_far: 0,
        limit: limits.max_total_bytes,
    };
    let mut archive = tar::Archive::new(budget_reader);
    let entries = archive
        .entries()
        .map_err(|e| PackError::InvalidArchive(format!("读取 tar 条目列表失败: {e}")))?;
    for entry_res in entries {
        let mut entry =
            entry_res.map_err(|e| PackError::InvalidArchive(format!("读取 tar 条目失败: {e}")))?;
        let path = entry
            .path()
            .map_err(|e| PackError::InvalidArchive(format!("解析路径失败: {e}")))?;
        if path.as_ref() == Path::new(CHECKSUMS_FILE) {
            if entry.size() > limits.max_file_bytes {
                return Err(PackError::InvalidArchive(
                    "CHECKSUMS.blake3 大小超出上限".to_string(),
                ));
            }
            let mut raw = Vec::new();
            entry
                .read_to_end(&mut raw)
                .map_err(|e| PackError::InvalidArchive(format!("读取 CHECKSUMS 失败: {e}")))?;
            return Ok(format!("blake3:{}", blake3::hash(&raw).to_hex()));
        }
    }
    Err(PackError::ChecksumMismatch(format!(
        "归档中缺少 `{CHECKSUMS_FILE}`"
    )))
}
