//! 防御性 `.tar.gz` 解包与密码学摘要校验（SRI `sha512`/`sha256`、SHA-256 hex）。

use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use flate2::read::GzDecoder;
use ring::digest;
use tar::Archive;

use crate::error::{InstallError, Result};

/// 归档解包时为 tar header 与块对齐预留的额外解压字节容忍度（1 MiB）。
const TAR_HEADER_OVERHEAD_ALLOWANCE: u64 = 1024 * 1024;

/// `LimitedReader` 触发解压总字节超限时使用的错误关键字。
const DECOMPRESSED_LIMIT_ERR_MSG: &str = "归档解压总字节数超过安全上限";

/// 归档解包安全上限。
#[derive(Debug, Clone, Copy)]
pub struct ArchiveLimits {
    pub max_files: usize,
    pub max_total_bytes: u64,
    pub max_single_file_bytes: u64,
}

impl Default for ArchiveLimits {
    fn default() -> Self {
        Self {
            max_files: 10_000,
            max_total_bytes: 256 * 1024 * 1024,
            max_single_file_bytes: 64 * 1024 * 1024,
        }
    }
}

/// 限制实际读取字节总数的包装器，用于封死 gzip 炸弹、超大扩展头及被 strip 跳过的大文件。
struct LimitedReader<R> {
    inner: R,
    remaining: u64,
}

impl<R: Read> LimitedReader<R> {
    fn new(inner: R, max_bytes: u64) -> Self {
        Self {
            inner,
            remaining: max_bytes,
        }
    }
}

impl<R: Read> Read for LimitedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.remaining == 0 {
            // 仅在底层流确实仍有剩余字节时报错，避免恰好等于上限时误报
            let mut probe = [0u8; 1];
            return match self.inner.read(&mut probe)? {
                0 => Ok(0),
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    DECOMPRESSED_LIMIT_ERR_MSG,
                )),
            };
        }
        let max_read = (buf.len() as u64).min(self.remaining) as usize;
        let n = self.inner.read(&mut buf[..max_read])?;
        self.remaining -= n as u64;
        Ok(n)
    }
}

/// 使用恒定时间 XOR fold 方式比较两个字节切片相等（避免使用当前 `ring` 已标记弃用的 `constant_time` 模块）。
fn eq_bytes(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// 校验单个 Base64 编码的摘要。
fn verify_digest_b64(
    bytes: &[u8],
    algo: &'static digest::Algorithm,
    b64: &str,
    label: &str,
) -> Result<()> {
    let expected = STANDARD
        .decode(b64)
        .map_err(|e| InstallError::IntegrityMismatch(format!("无效 {label} Base64: {e}")))?;
    let actual = digest::digest(algo, bytes);
    if eq_bytes(actual.as_ref(), &expected) {
        Ok(())
    } else {
        Err(InstallError::IntegrityMismatch(format!(
            "{} SRI 摘要不匹配，归档可能已被篡改",
            label.to_ascii_uppercase()
        )))
    }
}

/// 校验 Subresource Integrity 字符串（支持 `sha512-<base64>` 与 `sha256-<base64>`，允许多值空格分隔）。
///
/// 当存在多个受支持的算法 token 时，若前一个 token 解码或校验失败会记录错误并继续检查后续 token，
/// 仅在所有受支持 token 均失败时返回 `IntegrityMismatch`（兼容多哈希算法升级过渡）。
pub fn verify_sri_integrity(bytes: &[u8], sri: &str) -> Result<()> {
    let trimmed = sri.trim();
    if trimmed.is_empty() {
        return Err(InstallError::IntegrityMismatch(
            "缺少 SRI integrity 摘要".into(),
        ));
    }
    let mut supported = false;
    let mut last_err: Option<InstallError> = None;

    for token in trimmed.split_whitespace() {
        let check = if let Some(b64) = token.strip_prefix("sha512-") {
            supported = true;
            verify_digest_b64(bytes, &digest::SHA512, b64, "sha512")
        } else if let Some(b64) = token.strip_prefix("sha256-") {
            supported = true;
            verify_digest_b64(bytes, &digest::SHA256, b64, "sha256")
        } else {
            continue;
        };
        match check {
            Ok(()) => return Ok(()),
            Err(err) => last_err = Some(err),
        }
    }

    if !supported {
        Err(InstallError::IntegrityMismatch(format!(
            "不支持的 SRI 算法（仅支持 sha512 / sha256）: `{trimmed}`"
        )))
    } else {
        Err(last_err.unwrap_or_else(|| InstallError::IntegrityMismatch("SRI 摘要校验未通过".into())))
    }
}

/// 校验 SHA-256 十六进制摘要（用于 Cargo `.crate` 的 `cksum` 字段）。
pub fn verify_sha256_hex(bytes: &[u8], expected_hex: &str) -> Result<()> {
    let expected = hex::decode(expected_hex.trim())
        .map_err(|e| InstallError::IntegrityMismatch(format!("无效 SHA-256 hex: {e}")))?;
    let actual = digest::digest(&digest::SHA256, bytes);
    if eq_bytes(actual.as_ref(), &expected) {
        Ok(())
    } else {
        Err(InstallError::IntegrityMismatch(format!(
            "SHA-256 校验失败：期望 {}，实际 {}",
            expected_hex.trim(),
            hex::encode(actual.as_ref())
        )))
    }
}

fn safe_stripped_rel_path(raw: &Path, strip_components: usize) -> Result<Option<PathBuf>> {
    let mut parts = Vec::new();
    for comp in raw.components() {
        match comp {
            Component::Normal(s) => parts.push(s),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(InstallError::UnsafeArchive(format!(
                    "归档包含非法路径 `{}`",
                    raw.display()
                )));
            }
        }
    }
    if parts.len() <= strip_components {
        return Ok(None);
    }
    let mut out = PathBuf::new();
    for seg in &parts[strip_components..] {
        out.push(seg);
    }
    Ok(Some(out))
}

/// 防御性解压 `.tar.gz` 到 `dest_dir`：拒绝符号链接、硬链接、绝对路径、`..` 穿越与超限压缩炸弹。
///
/// 调用方应传入空目录或新建的临时 `dest_dir`；解包完成后再由 `staging::atomic_install_dir` 原子切换。
/// 在解压流外层施加总字节硬上限（`max_total_bytes + 1 MiB` 容忍 tar header 开销），
/// 同时限制总条目数（含目录与被 strip 跳过的条目）、常规文件数、header 声明大小与实际流式读取字节数。
pub fn unpack_tar_gz_safe(
    bytes: &[u8],
    dest_dir: &Path,
    strip_components: usize,
    limits: &ArchiveLimits,
) -> Result<()> {
    fs::create_dir_all(dest_dir).map_err(|e| InstallError::io(dest_dir, e))?;
    let max_decompressed = limits
        .max_total_bytes
        .saturating_add(TAR_HEADER_OVERHEAD_ALLOWANCE);
    let gz = LimitedReader::new(GzDecoder::new(bytes), max_decompressed);
    let mut archive = Archive::new(gz);
    let entries = archive
        .entries()
        .map_err(|e| InstallError::UnsafeArchive(format!("无法读取 tar.gz 条目: {e}")))?;

    let max_entries = limits.max_files.saturating_mul(2).saturating_add(64);
    let mut entry_count = 0usize;
    let mut file_count = 0usize;
    let mut total_bytes = 0u64;

    for entry_res in entries {
        entry_count += 1;
        if entry_count > max_entries {
            return Err(InstallError::UnsafeArchive(format!(
                "归档总条目数超过上限 ({max_entries})"
            )));
        }
        let entry = entry_res
            .map_err(|e| InstallError::UnsafeArchive(format!("读取归档条目失败: {e}")))?;
        let entry_type = entry.header().entry_type();
        if entry_type.is_symlink() || entry_type.is_hard_link() {
            return Err(InstallError::UnsafeArchive(
                "归档包含符号链接或硬链接，已拒绝解包".into(),
            ));
        }
        let raw_path = entry
            .path()
            .map_err(|e| InstallError::UnsafeArchive(format!("读取归档路径失败: {e}")))?;
        let Some(rel) = safe_stripped_rel_path(&raw_path, strip_components)? else {
            continue;
        };
        let target = dest_dir.join(&rel);
        if entry_type.is_dir() {
            fs::create_dir_all(&target).map_err(|e| InstallError::io(&target, e))?;
            continue;
        }
        if !entry_type.is_file() {
            return Err(InstallError::UnsafeArchive(format!(
                "归档包含不支持的特殊文件类型: `{}`",
                raw_path.display()
            )));
        }

        file_count += 1;
        if file_count > limits.max_files {
            return Err(InstallError::UnsafeArchive(format!(
                "归档文件数超过上限 ({})",
                limits.max_files
            )));
        }
        let header_size = entry
            .header()
            .size()
            .map_err(|e| InstallError::UnsafeArchive(format!("读取文件大小失败: {e}")))?;
        if header_size > limits.max_single_file_bytes {
            return Err(InstallError::UnsafeArchive(format!(
                "单文件 `{}` 大小 ({header_size}) 超过上限 ({})",
                rel.display(),
                limits.max_single_file_bytes
            )));
        }
        if total_bytes.saturating_add(header_size) > limits.max_total_bytes {
            return Err(InstallError::UnsafeArchive(format!(
                "归档解压总字节数超过上限 ({})",
                limits.max_total_bytes
            )));
        }

        // 流式读取时同时受单文件上限与剩余总字节上限约束，防伪造 header size 的 zip bomb
        let remaining_total = limits.max_total_bytes.saturating_sub(total_bytes);
        let read_cap = limits
            .max_single_file_bytes
            .min(remaining_total)
            .saturating_add(1);
        let mut content = Vec::with_capacity(header_size.min(read_cap).min(1024 * 1024) as usize);
        entry
            .take(read_cap)
            .read_to_end(&mut content)
            .map_err(|e| {
                if e.kind() == io::ErrorKind::InvalidData {
                    InstallError::UnsafeArchive(format!("读取归档流失败: {e}"))
                } else {
                    InstallError::io(&target, e)
                }
            })?;
        let actual_len = content.len() as u64;
        if actual_len > limits.max_single_file_bytes {
            return Err(InstallError::UnsafeArchive(
                "归档流实际字节超出单文件上限".into(),
            ));
        }
        total_bytes = total_bytes.saturating_add(actual_len);
        if total_bytes > limits.max_total_bytes {
            return Err(InstallError::UnsafeArchive(format!(
                "归档流实际总字节数超过上限 ({})",
                limits.max_total_bytes
            )));
        }

        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| InstallError::io(parent, e))?;
        }
        fs::write(&target, &content).map_err(|e| InstallError::io(&target, e))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use tempfile::tempdir;

    fn make_tgz(entries: &[(&str, &[u8], tar::EntryType)]) -> Vec<u8> {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut builder = tar::Builder::new(&mut gz);
            for (path, data, ty) in entries {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_entry_type(*ty);
                hdr.set_mode(0o644);
                hdr.set_size(if ty.is_file() { data.len() as u64 } else { 0 });
                hdr.set_cksum();
                if matches!(ty, tar::EntryType::Symlink | tar::EntryType::Link) {
                    builder
                        .append_link(&mut hdr, *path, "/etc/passwd")
                        .unwrap();
                } else {
                    builder.append_data(&mut hdr, *path, *data).unwrap();
                }
            }
            builder.finish().unwrap();
        }
        gz.finish().unwrap()
    }

    fn make_raw_path_tgz(raw_path: &str, data: &[u8]) -> Vec<u8> {
        let mut raw_tar = Vec::new();
        let mut hdr = tar::Header::new_gnu();
        hdr.set_entry_type(tar::EntryType::Regular);
        hdr.set_mode(0o644);
        hdr.set_size(data.len() as u64);
        // 绕过 tar::Builder 对 `..` 与绝对路径的构造期拦截，手工写入 name 字段以模拟恶意归档
        let hdr_bytes = hdr.as_mut_bytes();
        let path_bytes = raw_path.as_bytes();
        hdr_bytes[..path_bytes.len()].copy_from_slice(path_bytes);
        hdr.set_cksum();
        raw_tar.extend_from_slice(hdr.as_bytes());
        raw_tar.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            raw_tar.resize(raw_tar.len() + (512 - rem), 0);
        }
        // tar 结束双 512 字节零块
        raw_tar.resize(raw_tar.len() + 1024, 0);

        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        io::Write::write_all(&mut gz, &raw_tar).unwrap();
        gz.finish().unwrap()
    }

    #[test]
    fn verifies_sri_sha512_sha256_and_hex_digest() {
        let payload = b"zeroflow-v2-payload";
        let s512 = format!(
            "sha512-{}",
            STANDARD.encode(digest::digest(&digest::SHA512, payload).as_ref())
        );
        let s256 = format!(
            "sha256-{}",
            STANDARD.encode(digest::digest(&digest::SHA256, payload).as_ref())
        );
        let sha_hex = hex::encode(digest::digest(&digest::SHA256, payload).as_ref());

        assert!(verify_sri_integrity(payload, &s512).is_ok());
        assert!(verify_sri_integrity(payload, &s256).is_ok());
        assert!(verify_sri_integrity(b"tampered", &s512).is_err());
        assert!(verify_sri_integrity(payload, "md5-abc").is_err());
        assert!(verify_sri_integrity(payload, "").is_err());
        assert!(verify_sha256_hex(payload, &sha_hex).is_ok());
        assert!(verify_sha256_hex(b"tampered", &sha_hex).is_err());
        assert!(matches!(
            verify_sha256_hex(payload, "not-valid-hex"),
            Err(InstallError::IntegrityMismatch(_))
        ));
        assert!(matches!(
            verify_sha256_hex(payload, "deadbeef"),
            Err(InstallError::IntegrityMismatch(_))
        ));
    }

    #[test]
    fn verifies_multi_value_sri_continues_after_mismatch_and_unknown_algo() {
        let payload = b"zeroflow-v2-multi-sri";
        let bad_s512 = format!(
            "sha512-{}",
            STANDARD.encode(digest::digest(&digest::SHA512, b"wrong").as_ref())
        );
        let good_s256 = format!(
            "sha256-{}",
            STANDARD.encode(digest::digest(&digest::SHA256, payload).as_ref())
        );
        let bad_s256 = format!(
            "sha256-{}",
            STANDARD.encode(digest::digest(&digest::SHA256, b"also-wrong").as_ref())
        );

        let multi_ok = format!("{bad_s512} {good_s256}");
        assert!(verify_sri_integrity(payload, &multi_ok).is_ok());

        let multi_unknown_then_ok = format!("sha384-xxx {good_s256}");
        assert!(verify_sri_integrity(payload, &multi_unknown_then_ok).is_ok());

        let multi_invalid_b64_then_ok = format!("sha512-!!!not-base64!!! {good_s256}");
        assert!(verify_sri_integrity(payload, &multi_invalid_b64_then_ok).is_ok());

        let multi_all_bad = format!("{bad_s512} {bad_s256}");
        assert!(matches!(
            verify_sri_integrity(payload, &multi_all_bad),
            Err(InstallError::IntegrityMismatch(_))
        ));
    }

    #[test]
    fn unpacks_valid_tgz_with_strip_and_rejects_traversal_and_symlinks() {
        let ok_tgz = make_tgz(&[
            (
                "package/package.json",
                br#"{"name":"demo"}"#,
                tar::EntryType::Regular,
            ),
            (
                "package/src/index.ts",
                b"export default {}",
                tar::EntryType::Regular,
            ),
        ]);
        let dst = tempdir().unwrap();
        unpack_tar_gz_safe(&ok_tgz, dst.path(), 1, &ArchiveLimits::default()).unwrap();
        assert!(dst.path().join("package.json").is_file());
        assert!(dst.path().join("src/index.ts").is_file());

        // 拒绝 .. 路径穿越
        let traversal = make_raw_path_tgz("package/../../evil.txt", b"x");
        let bad_dst1 = tempdir().unwrap();
        assert!(unpack_tar_gz_safe(
            &traversal,
            bad_dst1.path(),
            1,
            &ArchiveLimits::default()
        )
        .is_err());

        // 拒绝软链接逃逸
        let sym = make_tgz(&[("package/link", b"", tar::EntryType::Symlink)]);
        let bad_dst2 = tempdir().unwrap();
        assert!(
            unpack_tar_gz_safe(&sym, bad_dst2.path(), 1, &ArchiveLimits::default()).is_err()
        );

        // 拒绝超出总字节上限
        let tiny = ArchiveLimits {
            max_files: 10,
            max_total_bytes: 4,
            max_single_file_bytes: 4,
        };
        let bad_dst3 = tempdir().unwrap();
        assert!(unpack_tar_gz_safe(&ok_tgz, bad_dst3.path(), 1, &tiny).is_err());
    }

    #[test]
    fn rejects_absolute_path_hard_link_fifo_and_max_files() {
        let abs_tgz = make_raw_path_tgz("/etc/passwd", b"root");
        let d1 = tempdir().unwrap();
        assert!(matches!(
            unpack_tar_gz_safe(&abs_tgz, d1.path(), 0, &ArchiveLimits::default()),
            Err(InstallError::UnsafeArchive(_))
        ));

        let hard_tgz = make_tgz(&[("package/hlink", b"", tar::EntryType::Link)]);
        let d2 = tempdir().unwrap();
        assert!(matches!(
            unpack_tar_gz_safe(&hard_tgz, d2.path(), 1, &ArchiveLimits::default()),
            Err(InstallError::UnsafeArchive(_))
        ));

        let fifo_tgz = make_tgz(&[("package/pipe", b"", tar::EntryType::Fifo)]);
        let d3 = tempdir().unwrap();
        assert!(matches!(
            unpack_tar_gz_safe(&fifo_tgz, d3.path(), 1, &ArchiveLimits::default()),
            Err(InstallError::UnsafeArchive(_))
        ));

        let two_files = make_tgz(&[
            ("package/a.txt", b"a", tar::EntryType::Regular),
            ("package/b.txt", b"b", tar::EntryType::Regular),
        ]);
        let one_file_limit = ArchiveLimits {
            max_files: 1,
            max_total_bytes: 1024,
            max_single_file_bytes: 1024,
        };
        let d4 = tempdir().unwrap();
        let err = unpack_tar_gz_safe(&two_files, d4.path(), 1, &one_file_limit).unwrap_err();
        assert!(
            matches!(&err, InstallError::UnsafeArchive(msg) if msg.contains("文件数")),
            "期望文件数超限错误，实际: {err:?}"
        );
    }

    #[test]
    fn unpack_tracks_actual_stream_bytes_and_limited_reader_blocks_stripped_bomb() {
        let multi_tgz = make_tgz(&[
            ("package/a.bin", &[1u8; 6], tar::EntryType::Regular),
            ("package/b.bin", &[2u8; 6], tar::EntryType::Regular),
        ]);
        // 单文件允许 8 字节，但总上限仅 10 字节，第二个文件应触发总字节上限拦截
        let total_tight = ArchiveLimits {
            max_files: 10,
            max_total_bytes: 10,
            max_single_file_bytes: 8,
        };
        let dst = tempdir().unwrap();
        let err = unpack_tar_gz_safe(&multi_tgz, dst.path(), 1, &total_tight).unwrap_err();
        assert!(
            matches!(&err, InstallError::UnsafeArchive(msg) if msg.contains("总字节")),
            "期望总字节超限错误，实际: {err:?}"
        );

        // 单文件超过上限时直接拒绝，且不写出部分文件
        let big_tgz = make_tgz(&[("package/big.bin", &[9u8; 12], tar::EntryType::Regular)]);
        let single_tight = ArchiveLimits {
            max_files: 10,
            max_total_bytes: 100,
            max_single_file_bytes: 8,
        };
        let dst2 = tempdir().unwrap();
        let err2 = unpack_tar_gz_safe(&big_tgz, dst2.path(), 1, &single_tight).unwrap_err();
        assert!(
            matches!(&err2, InstallError::UnsafeArchive(msg) if msg.contains("单文件") || msg.contains("上限")),
            "期望单文件超限错误，实际: {err2:?}"
        );
        assert!(!dst2.path().join("big.bin").exists());

        // 构造一个单文件被 strip_components=1 跳过的 gzip 炸弹（解压后约 1.2 MiB），
        // 验证即使未进入单文件写出分支，LimitedReader 也能按实际解压总字节硬拦截
        let bomb_payload = vec![0u8; 1200 * 1024];
        let stripped_bomb = make_tgz(&[("ignored-top", &bomb_payload, tar::EntryType::Regular)]);
        let bomb_limits = ArchiveLimits {
            max_files: 10,
            max_total_bytes: 1024,
            max_single_file_bytes: 1024,
        };
        let dst3 = tempdir().unwrap();
        let err3 = unpack_tar_gz_safe(&stripped_bomb, dst3.path(), 1, &bomb_limits).unwrap_err();
        assert!(
            matches!(&err3, InstallError::UnsafeArchive(msg) if msg.contains(DECOMPRESSED_LIMIT_ERR_MSG)),
            "期望 LimitedReader 命中解压总字节上限，实际: {err3:?}"
        );
    }
}
