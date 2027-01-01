//! `zpf.blob/store@1.0.0` 契约服务端实现（`Store`、`BlobResource`、`WriterResource`）。

use std::fs::File;
use std::io::{BufReader, Read};
use std::sync::{Arc, Mutex, RwLock};

use tokio::sync::mpsc;
use zpf_codec::serde_support::serde_bytes::ByteBuf;
use zpf_codec::WitResult;
use zpf_sdk::contract::TypedSender;
use zpf_sdk::prelude::*;

use crate::bindings::zpf_blob::store::{
    Blob, BlobError, BlobMeta, BlobResource, GcReport, Store, Writer, WriterResource,
};
use crate::store::{BlobHandle, BlobStore, WriteSession};

/// 流帧 CBOR byte-string 封装的安全预留字节数（最多 5 字节头部 + 冗余裕量）。
const CBOR_FRAME_HEADROOM: usize = 16;
/// 解压阻塞线程与异步发送循环之间的有界队列深度。
const STREAM_PIPELINE_DEPTH: usize = 4;

tokio::task_local! {
    /// 当前入站调用的不可伪造调用方插件名（取自 `Call.meta.caller`）。
    pub(crate) static CALLER_PLUGIN: String;
}

pub(crate) fn caller_name_from_meta(meta: &Metadata) -> String {
    meta.caller
        .as_deref()
        .and_then(|s| s.split('@').next())
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown")
        .to_string()
}

fn current_caller() -> String {
    CALLER_PLUGIN
        .try_with(Clone::clone)
        .unwrap_or_else(|_| "unknown".to_string())
}

/// 持有可热切换存储实例的服务端处理器（支持有状态蓝绿升级在 `import_state` 中重新挂载目录）。
pub(crate) struct BlobStoreHandler {
    store: Arc<RwLock<Arc<BlobStore>>>,
}

impl BlobStoreHandler {
    pub(crate) fn new(store: Arc<RwLock<Arc<BlobStore>>>) -> Self {
        Self { store }
    }

    fn current_store(&self) -> Arc<BlobStore> {
        self.store
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

#[zpf_sdk::async_trait]
impl Store for BlobStoreHandler {
    async fn create(&self) -> Result<WitResult<Writer, BlobError>> {
        let store = self.current_store();
        let outcome = tokio::task::spawn_blocking(move || store.begin_write())
            .await
            .map_err(|e| Error::internal(format!("创建写入器阻塞任务失败: {e}")))?;
        Ok(match outcome {
            Ok(session) => WitResult::Ok(Writer::local(LiveWriter {
                session: Arc::new(Mutex::new(Some(session))),
            })),
            Err(err) => WitResult::Err(err),
        })
    }

    async fn open(&self, hash: String) -> Result<WitResult<Blob, BlobError>> {
        let store = self.current_store();
        Ok(match store.open_handle(&hash) {
            Ok(handle) => WitResult::Ok(Blob::local(LiveBlob { handle })),
            Err(err) => WitResult::Err(err),
        })
    }

    async fn stat(&self, hash: String) -> Result<WitResult<BlobMeta, BlobError>> {
        let store = self.current_store();
        Ok(match store.stat(&hash) {
            Ok(meta) => WitResult::Ok(meta),
            Err(err) => WitResult::Err(err),
        })
    }

    async fn pin(&self, hash: String, owner: String) -> Result<WitResult<(), BlobError>> {
        let store = self.current_store();
        let caller = current_caller();
        let outcome = tokio::task::spawn_blocking(move || store.pin(&hash, &caller, &owner))
            .await
            .map_err(|e| Error::internal(format!("pin 阻塞任务失败: {e}")))?;
        Ok(match outcome {
            Ok(()) => WitResult::Ok(()),
            Err(err) => WitResult::Err(err),
        })
    }

    async fn unpin(&self, hash: String, owner: String) -> Result<WitResult<(), BlobError>> {
        let store = self.current_store();
        let caller = current_caller();
        let outcome = tokio::task::spawn_blocking(move || store.unpin(&hash, &caller, &owner))
            .await
            .map_err(|e| Error::internal(format!("unpin 阻塞任务失败: {e}")))?;
        Ok(match outcome {
            Ok(()) => WitResult::Ok(()),
            Err(err) => WitResult::Err(err),
        })
    }

    async fn gc(&self) -> Result<WitResult<GcReport, BlobError>> {
        let store = self.current_store();
        let caller = current_caller();
        let outcome = tokio::task::spawn_blocking(move || store.gc(&caller))
            .await
            .map_err(|e| Error::internal(format!("gc 阻塞任务失败: {e}")))?;
        Ok(match outcome {
            Ok(report) => WitResult::Ok(report),
            Err(err) => WitResult::Err(err),
        })
    }
}

struct LiveBlob {
    handle: BlobHandle,
}

#[zpf_sdk::async_trait]
impl BlobResource for LiveBlob {
    async fn hash(&self) -> Result<String> {
        Ok(self.handle.hash().to_string())
    }

    async fn size(&self) -> Result<u64> {
        Ok(self.handle.size())
    }

    async fn mime(&self) -> Result<String> {
        Ok(self.handle.mime().to_string())
    }

    async fn meta(&self) -> Result<BlobMeta> {
        Ok(self.handle.meta())
    }

    async fn read(
        &self,
        offset: u64,
        len: Option<u64>,
        out: TypedSender<ByteBuf>,
    ) -> Result<std::result::Result<(), BlobError>> {
        let to_read = match self.handle.validate_read_range(offset, len) {
            Ok(n) => n,
            Err(err) => return Ok(Err(err)),
        };

        let zst_path = self.handle.object_path();
        if !zst_path.is_file() {
            return Ok(Err(BlobError::Corrupted(format!(
                "Blob `{}` 底层数据文件不存在",
                self.handle.hash()
            ))));
        }

        // 空区间直接成功结束（首帧由框架补发 {"ok": null}）
        if to_read == 0 {
            return Ok(Ok(()));
        }

        let max_frame_raw = out
            .max_frame_size()
            .saturating_sub(CBOR_FRAME_HEADROOM)
            .max(1);
        let chunk_size = self
            .handle
            .store()
            .config()
            .read_chunk_size
            .min(max_frame_raw);
        let verify_full_hash = offset == 0 && to_read == self.handle.size();
        let expected_hash = self.handle.hash().to_string();

        // 在发送任何数据帧前先在阻塞池打开文件与解压器，若首步即失败可通过首帧返回业务错误 BlobError
        let opened = tokio::task::spawn_blocking(move || -> std::result::Result<_, BlobError> {
            let file = File::open(&zst_path).map_err(|e| {
                BlobError::Io(format!(
                    "打开 Blob 数据文件 {} 失败: {e}",
                    zst_path.display()
                ))
            })?;
            zstd::stream::read::Decoder::new(BufReader::new(file))
                .map_err(|e| BlobError::Corrupted(format!("初始化 zstd 解码器失败: {e}")))
        })
        .await
        .map_err(|e| Error::internal(format!("打开读取流阻塞任务失败: {e}")))?;

        let mut decoder = match opened {
            Ok(dec) => dec,
            Err(err) => return Ok(Err(err)),
        };

        let (tx, mut rx) =
            mpsc::channel::<std::result::Result<Vec<u8>, Error>>(STREAM_PIPELINE_DEPTH);

        let producer = tokio::task::spawn_blocking(move || {
            // 1) 流式跳过前 offset 字节（恒定内存缓冲）
            let mut skip_left = offset;
            let mut discard = vec![0u8; chunk_size.min(64 * 1024)];
            while skip_left > 0 {
                let want = usize::try_from(skip_left)
                    .unwrap_or(discard.len())
                    .min(discard.len());
                match decoder.read(&mut discard[..want]) {
                    Ok(0) => {
                        let _ = tx.blocking_send(Err(Error::internal(
                            "Blob 压缩流提前到达 EOF（文件可能已损坏）",
                        )));
                        return;
                    }
                    Ok(n) => skip_left -= n as u64,
                    Err(e) => {
                        let _ = tx.blocking_send(Err(Error::internal(format!(
                            "跳过 Blob 偏移量时解压失败: {e}"
                        ))));
                        return;
                    }
                }
            }

            // 2) 分块流式解压并按背压推送至异步发送端
            let mut hasher = verify_full_hash.then(blake3::Hasher::new);
            let mut remaining = to_read;
            while remaining > 0 {
                let want = usize::try_from(remaining)
                    .unwrap_or(chunk_size)
                    .min(chunk_size);
                let mut buf = vec![0u8; want];
                let mut filled = 0usize;
                while filled < want {
                    match decoder.read(&mut buf[filled..want]) {
                        Ok(0) => break,
                        Ok(n) => filled += n,
                        Err(e) => {
                            let _ = tx.blocking_send(Err(Error::internal(format!(
                                "流式解压 Blob 数据失败: {e}"
                            ))));
                            return;
                        }
                    }
                }
                if filled == 0 {
                    let _ = tx.blocking_send(Err(Error::internal(
                        "Blob 解压输出长度短于元信息记录（文件可能已损坏）",
                    )));
                    return;
                }
                buf.truncate(filled);
                if let Some(h) = hasher.as_mut() {
                    h.update(&buf);
                }
                remaining -= filled as u64;
                if tx.blocking_send(Ok(buf)).is_err() {
                    // 下游取消流或断开，立即中止解压
                    return;
                }
            }

            // 3) 全量读取时核对 BLAKE3 摘要及尾部完整性
            if let Some(h) = hasher {
                let mut trailing = [0u8; 1];
                match decoder.read(&mut trailing) {
                    Ok(0) => {}
                    Ok(_) => {
                        let _ = tx.blocking_send(Err(Error::internal(
                            "Blob 完整性校验失败：解压长度超出元信息声明",
                        )));
                        return;
                    }
                    Err(e) => {
                        let _ = tx.blocking_send(Err(Error::internal(format!(
                            "Blob 完整性校验尾帧解压失败: {e}"
                        ))));
                        return;
                    }
                }
                let actual = h.finalize().to_hex();
                if actual.as_str() != expected_hash {
                    let _ = tx.blocking_send(Err(Error::internal(format!(
                        "Blob 完整性校验失败：期望 BLAKE3={expected_hash}，实际={actual}"
                    ))));
                }
            }
        });

        while let Some(item) = rx.recv().await {
            let chunk = item?;
            out.send(&ByteBuf::from(chunk)).await?;
        }

        // 等待阻塞解压任务干净收尾（若已退出则为零等待）
        let _ = producer.await;
        Ok(Ok(()))
    }

    async fn on_release(&self) {
        self.handle.release();
    }
}

struct LiveWriter {
    session: Arc<Mutex<Option<WriteSession>>>,
}

#[zpf_sdk::async_trait]
impl WriterResource for LiveWriter {
    async fn write(&self, chunk: Vec<u8>) -> Result<WitResult<(), BlobError>> {
        let session_arc = Arc::clone(&self.session);
        let outcome = tokio::task::spawn_blocking(move || {
            let mut guard = session_arc
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(session) = guard.as_mut() else {
                return Err(BlobError::WriterClosed);
            };
            session.write_chunk(&chunk)
        })
        .await
        .map_err(|e| Error::internal(format!("写入块阻塞任务失败: {e}")))?;

        Ok(match outcome {
            Ok(()) => WitResult::Ok(()),
            Err(err) => WitResult::Err(err),
        })
    }

    async fn written_bytes(&self) -> Result<u64> {
        let guard = self
            .session
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(guard.as_ref().map_or(0, WriteSession::written_bytes))
    }

    async fn finish(&self, mime: String) -> Result<WitResult<Blob, BlobError>> {
        let session_arc = Arc::clone(&self.session);
        let outcome = tokio::task::spawn_blocking(move || {
            let taken = {
                let mut guard = session_arc
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.take()
            };
            let Some(session) = taken else {
                return Err(BlobError::WriterClosed);
            };
            session.finish(&mime)
        })
        .await
        .map_err(|e| Error::internal(format!("finish 阻塞任务失败: {e}")))?;

        Ok(match outcome {
            Ok(handle) => WitResult::Ok(Blob::local(LiveBlob { handle })),
            Err(err) => WitResult::Err(err),
        })
    }

    async fn abort(&self) -> Result<()> {
        let session_arc = Arc::clone(&self.session);
        let _ = tokio::task::spawn_blocking(move || {
            let taken = {
                let mut guard = session_arc
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.take()
            };
            if let Some(mut session) = taken {
                session.abort();
            }
        })
        .await;
        Ok(())
    }

    async fn on_release(&self) {
        let _ = self.abort().await;
    }
}
