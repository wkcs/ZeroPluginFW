//! `zpf.blob`：官方不可变内容寻址大载荷 Blob 存储插件（ADR-018 决策 2B）。
//!
//! 关键设计：
//! - **内容寻址与压缩落盘**：使用 BLAKE3 摘要与 zstd 压缩流落盘于 `$DATA/blobs`（分片 `.zst` + `.meta.json` + `.pins.json`）；
//! - **16 MiB 一元调用载荷约束**：通过 `writer.write` 分块流式写入并直接落盘，突破单次调用 `max_payload_size` 限制且内存恒定；
//! - **多跳零拷贝与确定性回收**：跨插件传递仅传 8 字节 `own<blob>` / `borrow<blob>` 句柄；`$release` 回调自动清理遗弃的 writer 临时文件并递减 `live_handles`；
//! - **命名空间隔离与抗竞态 GC**：基于内核不可伪造的 `Call.meta.caller` 隔离 `(caller, owner)` pin 集合，GC 仅回收无持久 pin 且无活跃句柄的对象；
//! - **有状态蓝绿升级**：实现 `export_state` / `import_state`，热升级时无损承接存储目录配置与持久化索引。

pub mod bindings {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

pub mod config;
mod service;
pub mod store;

use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use zpf_sdk::prelude::*;

use bindings::zpf_blob::store::{self as wit_store, StoreServer};
use config::BlobConfig;
use service::{caller_name_from_meta, BlobStoreHandler, CALLER_PLUGIN};
use store::BlobStore;

#[derive(Serialize, Deserialize)]
struct PersistedBlobPluginState {
    storage_dir: PathBuf,
    compression_level: i32,
    read_chunk_size: usize,
    max_write_chunk_size: usize,
    max_blob_size: u64,
    #[serde(default)]
    max_total_bytes: Option<u64>,
    max_active_writers: usize,
    fsync: bool,
    managers: Vec<String>,
    allow_any_gc: bool,
}

/// `zpf.blob` 官方插件实例。
pub struct BlobPlugin {
    store: Arc<RwLock<Arc<BlobStore>>>,
    server: StoreServer<BlobStoreHandler>,
}

#[zpf_plugin(manifest = "zpf.toml")]
#[zpf_sdk::async_trait]
impl Plugin for BlobPlugin {
    async fn init(ctx: &HostContext) -> Result<Self> {
        let cwd = std::env::current_dir()
            .map_err(|e| Error::internal(format!("读取当前工作目录失败: {e}")))?;
        let cfg = BlobConfig::from_toml_bytes(ctx.config(), |key| std::env::var(key).ok(), &cwd)
            .map_err(Error::invalid_argument)?;

        let store = BlobStore::open(cfg)
            .map_err(|e| Error::internal(format!("初始化 zpf.blob 存储目录失败: {e:?}")))?;
        let shared = Arc::new(RwLock::new(store));

        ctx.register(wit_store::INTERFACE, &wit_store::register_attributes())?;
        let server = wit_store::serve_store(ctx, BlobStoreHandler::new(Arc::clone(&shared)));
        Ok(Self {
            store: shared,
            server,
        })
    }

    async fn export_state(&self) -> Result<Bytes> {
        let cfg = self
            .store
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .config()
            .clone();
        let snap = PersistedBlobPluginState {
            storage_dir: cfg.storage_dir,
            compression_level: cfg.compression_level,
            read_chunk_size: cfg.read_chunk_size,
            max_write_chunk_size: cfg.max_write_chunk_size,
            max_blob_size: cfg.max_blob_size,
            max_total_bytes: cfg.max_total_bytes,
            max_active_writers: cfg.max_active_writers,
            fsync: cfg.fsync,
            managers: cfg.managers.into_iter().collect(),
            allow_any_gc: cfg.allow_any_gc,
        };
        let encoded = toml::to_string(&snap)
            .map_err(|e| Error::internal(format!("序列化 zpf.blob 升级状态失败: {e}")))?;
        Ok(Bytes::from(encoded))
    }

    async fn import_state(&self, data: Bytes) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let text = std::str::from_utf8(&data)
            .map_err(|e| Error::invalid_argument(format!("导入状态非 UTF-8: {e}")))?;
        // 先校验导出快照字段完整性，再复用 BlobConfig::from_toml_bytes 执行统一边界检查
        let _snap: PersistedBlobPluginState = toml::from_str(text)
            .map_err(|e| Error::invalid_argument(format!("反序列化 zpf.blob 状态失败: {e}")))?;
        let cwd = std::env::current_dir()
            .map_err(|e| Error::internal(format!("读取当前工作目录失败: {e}")))?;
        let restored_cfg = BlobConfig::from_toml_bytes(&data, |_| None, &cwd)
            .map_err(|e| Error::invalid_argument(format!("导入状态配置校验失败: {e}")))?;
        let reopened = BlobStore::open(restored_cfg)
            .map_err(|e| Error::internal(format!("有状态升级重挂载 BlobStore 失败: {e:?}")))?;
        *self
            .store
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = reopened;
        Ok(())
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        let caller = caller_name_from_meta(&call.meta);
        CALLER_PLUGIN
            .scope(caller, self.server.dispatch(call))
            .await
    }

    async fn open_stream(&self, call: Call, stream: StreamEnd) -> Result<()> {
        let caller = caller_name_from_meta(&call.meta);
        CALLER_PLUGIN
            .scope(caller, self.server.dispatch_stream(call, stream))
            .await
    }
}
