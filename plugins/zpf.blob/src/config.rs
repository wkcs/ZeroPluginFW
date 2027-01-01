//! `zpf.blob` 插件配置解析与存储路径推导。

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// 默认流式读取分块大小（64 KiB），远低于内核默认 `max_frame_size = 1 MiB`。
pub const DEFAULT_READ_CHUNK_SIZE: usize = 64 * 1024;
/// 推荐的客户端分块写入大小（4 MiB），为 `max_payload_size = 16 MiB` 留出协议包头裕量。
pub const RECOMMENDED_WRITE_CHUNK_SIZE: usize = 4 * 1024 * 1024;
/// 服务端单次 `writer.write` 默认块上限（8 MiB）。
pub const DEFAULT_MAX_WRITE_CHUNK_SIZE: usize = 8 * 1024 * 1024;
/// 服务端单次 `writer.write` 允许配置的硬上限（15 MiB，严格低于 16 MiB 默认载荷上限）。
pub const HARD_MAX_WRITE_CHUNK_SIZE: usize = 15 * 1024 * 1024;
/// 最小可配置读写分块大小（1 KiB）。
pub const MIN_CHUNK_SIZE: usize = 1024;
/// 默认 zstd 压缩级别。
pub const DEFAULT_COMPRESSION_LEVEL: i32 = 3;
/// 默认单 Blob 最大原始字节数（1 GiB）。
pub const DEFAULT_MAX_BLOB_SIZE: u64 = 1024 * 1024 * 1024;
/// 默认同时允许的活跃未关闭写入器上限。
pub const DEFAULT_MAX_ACTIVE_WRITERS: usize = 256;
/// 缺省 MIME 类型。
pub const DEFAULT_MIME: &str = "application/octet-stream";

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RawBlobConfig {
    storage_dir: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    compression_level: Option<i32>,
    read_chunk_size: Option<usize>,
    max_write_chunk_size: Option<usize>,
    max_blob_size: Option<u64>,
    #[serde(default)]
    max_total_bytes: Option<u64>,
    max_active_writers: Option<usize>,
    fsync: Option<bool>,
    #[serde(default)]
    managers: Vec<String>,
    #[serde(default)]
    allow_any_gc: bool,
}

/// 生效后的 `zpf.blob` 运行配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobConfig {
    pub storage_dir: PathBuf,
    pub compression_level: i32,
    pub read_chunk_size: usize,
    pub max_write_chunk_size: usize,
    pub max_blob_size: u64,
    pub max_total_bytes: Option<u64>,
    pub max_active_writers: usize,
    pub fsync: bool,
    pub managers: BTreeSet<String>,
    pub allow_any_gc: bool,
}

impl BlobConfig {
    /// 从插件初始化配置 TOML 字节解析并校验运行配置。
    ///
    /// 存储目录解析优先级：
    /// 1. 配置项 `storage_dir`；
    /// 2. 配置项 `data_dir` 拼接 `blobs`；
    /// 3. 环境变量 `ZPF_DATA_DIR` 拼接 `blobs`；
    /// 4. 当前工作目录 `cwd` 拼接 `blobs`（在 `proc` 加载器下 `cwd` 即 `$PLUGIN_DATA`）。
    pub fn from_toml_bytes(
        raw: &[u8],
        env_lookup: impl Fn(&str) -> Option<String>,
        cwd: &Path,
    ) -> Result<Self, String> {
        let text =
            std::str::from_utf8(raw).map_err(|e| format!("zpf.blob 配置不是合法 UTF-8: {e}"))?;
        let parsed: RawBlobConfig = if text.trim().is_empty() {
            RawBlobConfig::default()
        } else {
            toml::from_str(text).map_err(|e| format!("zpf.blob 配置解析失败: {e}"))?
        };

        if let Some(dir) = &parsed.storage_dir {
            if dir.as_os_str().to_string_lossy().trim().is_empty() {
                return Err("storage_dir 不能为空或纯空白".to_string());
            }
        }
        if let Some(data_dir) = &parsed.data_dir {
            if data_dir.as_os_str().to_string_lossy().trim().is_empty() {
                return Err("data_dir 不能为空或纯空白".to_string());
            }
        }

        let storage_dir = resolve_storage_dir(&parsed, env_lookup, cwd);
        Self::from_raw_with_storage_dir(parsed, storage_dir)
    }

    /// 将当前运行配置序列化为有状态蓝绿升级快照（TOML）。
    pub fn to_state_toml(&self) -> Result<String, String> {
        let raw = RawBlobConfig {
            storage_dir: Some(self.storage_dir.clone()),
            data_dir: None,
            compression_level: Some(self.compression_level),
            read_chunk_size: Some(self.read_chunk_size),
            max_write_chunk_size: Some(self.max_write_chunk_size),
            max_blob_size: Some(self.max_blob_size),
            max_total_bytes: self.max_total_bytes,
            max_active_writers: Some(self.max_active_writers),
            fsync: Some(self.fsync),
            managers: self.managers.iter().cloned().collect(),
            allow_any_gc: self.allow_any_gc,
        };
        toml::to_string(&raw).map_err(|e| format!("序列化 zpf.blob 升级状态失败: {e}"))
    }

    /// 一次性反序列化并校验有状态蓝绿升级导入快照（要求显式包含非空 `storage_dir`）。
    pub fn from_state_toml_bytes(raw: &[u8]) -> Result<Self, String> {
        let text =
            std::str::from_utf8(raw).map_err(|e| format!("zpf.blob 导入状态非 UTF-8: {e}"))?;
        let parsed: RawBlobConfig =
            toml::from_str(text).map_err(|e| format!("反序列化 zpf.blob 状态失败: {e}"))?;
        let storage_dir = parsed
            .storage_dir
            .clone()
            .ok_or_else(|| "zpf.blob 导入状态缺少必填字段 storage_dir".to_string())?;
        if storage_dir.as_os_str().to_string_lossy().trim().is_empty() {
            return Err("storage_dir 不能为空或纯空白".to_string());
        }
        Self::from_raw_with_storage_dir(parsed, storage_dir)
    }

    fn from_raw_with_storage_dir(
        parsed: RawBlobConfig,
        storage_dir: PathBuf,
    ) -> Result<Self, String> {
        let compression_level = parsed
            .compression_level
            .unwrap_or(DEFAULT_COMPRESSION_LEVEL);
        if !(0..=22).contains(&compression_level) {
            return Err(format!(
                "compression_level ({compression_level}) 超出 zstd 合法范围 [0, 22]"
            ));
        }

        let read_chunk_size = parsed.read_chunk_size.unwrap_or(DEFAULT_READ_CHUNK_SIZE);
        if read_chunk_size < MIN_CHUNK_SIZE {
            return Err(format!(
                "read_chunk_size ({read_chunk_size}) 不能小于 {MIN_CHUNK_SIZE} 字节"
            ));
        }

        let max_write_chunk_size = parsed
            .max_write_chunk_size
            .unwrap_or(DEFAULT_MAX_WRITE_CHUNK_SIZE);
        if !(MIN_CHUNK_SIZE..=HARD_MAX_WRITE_CHUNK_SIZE).contains(&max_write_chunk_size) {
            return Err(format!(
                "max_write_chunk_size ({max_write_chunk_size}) 超出允许范围 [{MIN_CHUNK_SIZE}, {HARD_MAX_WRITE_CHUNK_SIZE}]"
            ));
        }

        let max_blob_size = parsed.max_blob_size.unwrap_or(DEFAULT_MAX_BLOB_SIZE);
        if max_blob_size == 0 {
            return Err("max_blob_size 必须大于 0".to_string());
        }

        let max_active_writers = parsed
            .max_active_writers
            .unwrap_or(DEFAULT_MAX_ACTIVE_WRITERS);
        if max_active_writers == 0 {
            return Err("max_active_writers 必须大于 0".to_string());
        }

        Ok(Self {
            storage_dir,
            compression_level,
            read_chunk_size,
            max_write_chunk_size,
            max_blob_size,
            max_total_bytes: parsed.max_total_bytes,
            max_active_writers,
            fsync: parsed.fsync.unwrap_or(false),
            managers: parsed.managers.into_iter().collect(),
            allow_any_gc: parsed.allow_any_gc,
        })
    }

    /// 判定调用方是否有权触发全局 `gc`。
    ///
    /// 内置宿主与内核仅在无 `#tag` 后缀时放行，防止同名非内置插件冒用；
    /// `managers` 同时支持精确匹配 `caller_key`（如 `@scope/mgr#a1b2`）与名称匹配 `caller_name`。
    pub fn is_gc_allowed(&self, caller_name: &str, caller_key: &str) -> bool {
        if caller_key == "host" || caller_key == "zpf.kernel" {
            return true;
        }
        self.allow_any_gc
            || self.managers.contains(caller_key)
            || self.managers.contains(caller_name)
    }
}

fn resolve_storage_dir(
    parsed: &RawBlobConfig,
    env_lookup: impl Fn(&str) -> Option<String>,
    cwd: &Path,
) -> PathBuf {
    if let Some(dir) = &parsed.storage_dir {
        return join_if_relative(cwd, dir);
    }
    if let Some(data_dir) = &parsed.data_dir {
        return join_if_relative(cwd, data_dir).join("blobs");
    }
    if let Some(env_data) = env_lookup("ZPF_DATA_DIR") {
        let trimmed = env_data.trim();
        if !trimmed.is_empty() {
            return join_if_relative(cwd, Path::new(trimmed)).join("blobs");
        }
    }
    cwd.join("blobs")
}

fn join_if_relative(base: &Path, p: &Path) -> PathBuf {
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        base.join(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_storage_dir_priority_and_validates_bounds() {
        let cwd = Path::new("/work/plugin-data");
        let no_env = |_: &str| None;
        let with_env = |k: &str| (k == "ZPF_DATA_DIR").then(|| "/srv/zpf-data".to_string());

        // 1) 空配置且无环境变量 -> 回退 <cwd>/blobs
        let c1 = BlobConfig::from_toml_bytes(b"", no_env, cwd).unwrap();
        assert_eq!(c1.storage_dir, PathBuf::from("/work/plugin-data/blobs"));
        assert_eq!(c1.compression_level, DEFAULT_COMPRESSION_LEVEL);
        assert_eq!(c1.read_chunk_size, DEFAULT_READ_CHUNK_SIZE);
        assert_eq!(c1.max_write_chunk_size, DEFAULT_MAX_WRITE_CHUNK_SIZE);
        assert!(c1.is_gc_allowed("host", "host"));
        assert!(c1.is_gc_allowed("zpf.kernel", "zpf.kernel"));
        assert!(!c1.is_gc_allowed("host", "host#evil"));
        assert!(!c1.is_gc_allowed("demo.guest", "demo.guest#abc12345"));

        // 2) 环境变量 ZPF_DATA_DIR -> <ZPF_DATA_DIR>/blobs
        let c2 = BlobConfig::from_toml_bytes(b"", with_env, cwd).unwrap();
        assert_eq!(c2.storage_dir, PathBuf::from("/srv/zpf-data/blobs"));

        // 3) data_dir 优先于环境变量
        let c3 =
            BlobConfig::from_toml_bytes(br#"data_dir = "/custom/data""#, with_env, cwd).unwrap();
        assert_eq!(c3.storage_dir, PathBuf::from("/custom/data/blobs"));

        // 4) storage_dir 优先于 data_dir
        let c4 = BlobConfig::from_toml_bytes(
            br#"
storage_dir = "/direct/blobs"
data_dir = "/ignored/data"
managers = ["demo.admin", "@scope/mgr#a1b2"]
max_write_chunk_size = 4194304
"#,
            with_env,
            cwd,
        )
        .unwrap();
        assert_eq!(c4.storage_dir, PathBuf::from("/direct/blobs"));
        assert!(c4.is_gc_allowed("demo.admin", "demo.admin#deadbeef"));
        assert!(c4.is_gc_allowed("@scope/mgr", "@scope/mgr#a1b2"));
        assert!(!c4.is_gc_allowed("@scope/mgr", "@scope/mgr#other"));
        assert_eq!(c4.max_write_chunk_size, 4 * 1024 * 1024);

        // 4.1) 升级快照单次往返与缺失/非法字段拒绝
        let state_toml = c4.to_state_toml().unwrap();
        let restored = BlobConfig::from_state_toml_bytes(state_toml.as_bytes()).unwrap();
        assert_eq!(restored, c4);
        assert!(BlobConfig::from_state_toml_bytes(b"compression_level = 3").is_err());
        let err =
            BlobConfig::from_state_toml_bytes(b"storage_dir = \"/x\"\ncompression_level = 99")
                .expect_err("超出范围的 compression_level 必须被拒绝");
        assert!(
            err.contains("compression_level"),
            "预期命中 compression_level 业务范围校验，实际错误: {err}"
        );

        // 5) 非法参数拒绝：超过 15 MiB 写块上限、非法压缩级别、未知字段
        assert!(
            BlobConfig::from_toml_bytes(b"max_write_chunk_size = 16777216", no_env, cwd).is_err()
        );
        assert!(BlobConfig::from_toml_bytes(b"compression_level = 99", no_env, cwd).is_err());
        assert!(BlobConfig::from_toml_bytes(b"unknown_key = true", no_env, cwd).is_err());
        assert!(BlobConfig::from_toml_bytes(br#"storage_dir = """#, no_env, cwd).is_err());
        assert!(BlobConfig::from_toml_bytes(br#"storage_dir = "   ""#, no_env, cwd).is_err());
        assert!(BlobConfig::from_toml_bytes(br#"data_dir = """#, no_env, cwd).is_err());
        assert!(BlobConfig::from_toml_bytes(br#"data_dir = "   ""#, no_env, cwd).is_err());

        // 6) ZPF_DATA_DIR 首尾空白应自动 trim
        let with_padded_env =
            |k: &str| (k == "ZPF_DATA_DIR").then(|| "  /srv/zpf-data  ".to_string());
        let c5 = BlobConfig::from_toml_bytes(b"", with_padded_env, cwd).unwrap();
        assert_eq!(c5.storage_dir, PathBuf::from("/srv/zpf-data/blobs"));
    }
}
