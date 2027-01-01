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

/// 经内核不可伪造 `Call.meta.caller` 解析后的调用方身份。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CallerIdentity {
    /// 纯插件名称（如 `demo.mgr`、`@scope/pkg`、`host`）。
    pub(crate) name: String,
    /// pin 命名空间隔离与精确 ACL 键（存在非空 `#tag` 时为 `{name}#{tag}`，否则为 `{name}`）。
    pub(crate) key: String,
}

tokio::task_local! {
    /// 当前入站调用的不可伪造调用方身份（缺失或非法时为 `None`，由敏感操作显式拒绝）。
    pub(crate) static CALLER_PLUGIN: Option<CallerIdentity>;
}

/// 解析 `PluginId::fmt`（`name@version`、`name@version#tag`、`@scope/pkg@version#tag`、`host@1.0.0#`）。
pub(crate) fn parse_caller_identity(
    meta: &Metadata,
) -> std::result::Result<CallerIdentity, BlobError> {
    let raw = meta
        .caller
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| BlobError::PermissionDenied("缺少不可伪造的调用方身份".to_string()))?;

    let (base, tag_opt) = match raw.rsplit_once('#') {
        Some((b, t)) => {
            let trimmed = t.trim();
            (b, (!trimmed.is_empty()).then_some(trimmed))
        }
        None => (raw, None),
    };

    // 仅当 `@` 左侧非空、右侧非空且不含 `/` 时视为 `@version` 后缀，完整保留 `@scope/pkg`；
    // 形如 `@1.0.0`（左侧为空且不含 `/`）的串缺少插件名，直接拒绝。
    let name = match base.rsplit_once('@') {
        Some((left, right)) if !left.is_empty() && !right.is_empty() && !right.contains('/') => {
            left.trim()
        }
        Some(("", right)) if !right.contains('/') => {
            return Err(BlobError::PermissionDenied(
                "缺少不可伪造的调用方身份".to_string(),
            ));
        }
        _ => base.trim(),
    };
    if name.is_empty() {
        return Err(BlobError::PermissionDenied(
            "缺少不可伪造的调用方身份".to_string(),
        ));
    }

    let key = match tag_opt {
        Some(tag) => format!("{name}#{tag}"),
        None => name.to_string(),
    };
    Ok(CallerIdentity {
        name: name.to_string(),
        key,
    })
}

fn require_caller() -> std::result::Result<CallerIdentity, BlobError> {
    CALLER_PLUGIN
        .try_with(Clone::clone)
        .ok()
        .flatten()
        .ok_or_else(|| BlobError::PermissionDenied("缺少不可伪造的调用方身份".to_string()))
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
        let outcome = tokio::task::spawn_blocking(move || store.open_handle(&hash))
            .await
            .map_err(|e| Error::internal(format!("open 阻塞任务失败: {e}")))?;
        Ok(match outcome {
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
        let caller = match require_caller() {
            Ok(id) => id,
            Err(err) => return Ok(WitResult::Err(err)),
        };
        let store = self.current_store();
        let outcome = tokio::task::spawn_blocking(move || store.pin(&hash, &caller.key, &owner))
            .await
            .map_err(|e| Error::internal(format!("pin 阻塞任务失败: {e}")))?;
        Ok(match outcome {
            Ok(()) => WitResult::Ok(()),
            Err(err) => WitResult::Err(err),
        })
    }

    async fn unpin(&self, hash: String, owner: String) -> Result<WitResult<(), BlobError>> {
        let caller = match require_caller() {
            Ok(id) => id,
            Err(err) => return Ok(WitResult::Err(err)),
        };
        let store = self.current_store();
        let outcome = tokio::task::spawn_blocking(move || store.unpin(&hash, &caller.key, &owner))
            .await
            .map_err(|e| Error::internal(format!("unpin 阻塞任务失败: {e}")))?;
        Ok(match outcome {
            Ok(()) => WitResult::Ok(()),
            Err(err) => WitResult::Err(err),
        })
    }

    async fn gc(&self) -> Result<WitResult<GcReport, BlobError>> {
        let caller = match require_caller() {
            Ok(id) => id,
            Err(err) => return Ok(WitResult::Err(err)),
        };
        let store = self.current_store();
        let outcome = tokio::task::spawn_blocking(move || store.gc(&caller.name, &caller.key))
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

struct PreparedRead {
    decoder: zstd::stream::read::Decoder<'static, BufReader<File>>,
    first_chunk: Vec<u8>,
    remaining: u64,
    hasher: Option<blake3::Hasher>,
}

fn read_exact_up_to(
    decoder: &mut zstd::stream::read::Decoder<'static, BufReader<File>>,
    want: usize,
) -> std::io::Result<Vec<u8>> {
    let mut buf = vec![0u8; want];
    let mut filled = 0usize;
    while filled < want {
        match decoder.read(&mut buf[filled..want]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) => return Err(e),
        }
    }
    buf.truncate(filled);
    Ok(buf)
}

fn verify_trailing_and_hash(
    decoder: &mut zstd::stream::read::Decoder<'static, BufReader<File>>,
    hasher: blake3::Hasher,
    expected_hash: &str,
) -> std::result::Result<(), String> {
    let mut trailing = [0u8; 1];
    match decoder.read(&mut trailing) {
        Ok(0) => {}
        Ok(_) => return Err("Blob 完整性校验失败：解压长度超出元信息声明".to_string()),
        Err(e) => return Err(format!("Blob 完整性校验尾帧解压失败: {e}")),
    }
    let actual = hasher.finalize().to_hex();
    if actual.as_str() != expected_hash {
        return Err(format!(
            "Blob 完整性校验失败：期望 BLAKE3={expected_hash}，实际={actual}"
        ));
    }
    Ok(())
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
        let expected_hash_init = expected_hash.clone();

        // 在发送任何数据帧前于阻塞线程中统一打开文件、校验存在性并完成预处理：
        // NotFound 稳定映射为 BlobError::Corrupted，其余打开错误映射为 BlobError::Io，
        // 避免异步线程同步 I/O 与 TOCTOU 错误分级漂移。
        let prepared = tokio::task::spawn_blocking(
            move || -> std::result::Result<Option<PreparedRead>, BlobError> {
                let file = File::open(&zst_path).map_err(|e| {
                    if e.kind() == std::io::ErrorKind::NotFound {
                        BlobError::Corrupted(format!(
                            "Blob `{expected_hash_init}` 底层数据文件不存在: {}",
                            zst_path.display()
                        ))
                    } else {
                        BlobError::Io(format!(
                            "打开 Blob 数据文件 {} 失败: {e}",
                            zst_path.display()
                        ))
                    }
                })?;

                // 空区间在确认底层文件存在后直接成功结束（首帧由框架补发 {"ok": null}）
                if to_read == 0 {
                    return Ok(None);
                }

                let mut decoder = zstd::stream::read::Decoder::new(file)
                    .map_err(|e| BlobError::Corrupted(format!("初始化 zstd 解码器失败: {e}")))?;

                // 1) 流式跳过前 offset 字节（恒定内存缓冲）
                let mut skip_left = offset;
                let mut discard = vec![0u8; chunk_size.min(64 * 1024)];
                while skip_left > 0 {
                    let want = usize::try_from(skip_left)
                        .unwrap_or(discard.len())
                        .min(discard.len());
                    match decoder.read(&mut discard[..want]) {
                        Ok(0) => {
                            return Err(BlobError::Corrupted(
                                "Blob 压缩流提前到达 EOF（文件可能已损坏）".to_string(),
                            ));
                        }
                        Ok(n) => skip_left -= n as u64,
                        Err(e) => {
                            return Err(BlobError::Corrupted(format!(
                                "跳过 Blob 偏移量时解压失败: {e}"
                            )));
                        }
                    }
                }

                // 2) 预读首块数据，捕获坏魔数、截断帧头或空文件
                let first_want = usize::try_from(to_read)
                    .unwrap_or(chunk_size)
                    .min(chunk_size);
                let first_chunk = read_exact_up_to(&mut decoder, first_want)
                    .map_err(|e| BlobError::Corrupted(format!("流式解压 Blob 数据失败: {e}")))?;
                if first_chunk.is_empty() {
                    return Err(BlobError::Corrupted(
                        "Blob 解压输出长度短于元信息记录（文件可能已损坏）".to_string(),
                    ));
                }

                let mut hasher = verify_full_hash.then(blake3::Hasher::new);
                if let Some(h) = hasher.as_mut() {
                    h.update(&first_chunk);
                }
                let remaining = to_read - first_chunk.len() as u64;

                // 3) 若单块即可覆盖全量读取，在发首帧前顺便完成 EOF 尾字节与 BLAKE3 校验
                if remaining == 0 {
                    if let Some(h) = hasher.take() {
                        verify_trailing_and_hash(&mut decoder, h, &expected_hash_init)
                            .map_err(BlobError::Corrupted)?;
                    }
                }

                Ok(Some(PreparedRead {
                    decoder,
                    first_chunk,
                    remaining,
                    hasher,
                }))
            },
        )
        .await
        .map_err(|e| Error::internal(format!("打开读取流阻塞任务失败: {e}")))?;

        let PreparedRead {
            mut decoder,
            first_chunk,
            mut remaining,
            mut hasher,
        } = match prepared {
            Ok(Some(p)) => p,
            Ok(None) => return Ok(Ok(())),
            Err(err) => return Ok(Err(err)),
        };

        // 发送首块（由框架自动补发首帧 {"ok": null}）
        out.send(&ByteBuf::from(first_chunk)).await?;

        if remaining == 0 && hasher.is_none() {
            return Ok(Ok(()));
        }

        let (tx, mut rx) =
            mpsc::channel::<std::result::Result<Vec<u8>, Error>>(STREAM_PIPELINE_DEPTH);

        let producer = tokio::task::spawn_blocking(move || {
            while remaining > 0 {
                if tx.is_closed() {
                    return;
                }
                let want = usize::try_from(remaining)
                    .unwrap_or(chunk_size)
                    .min(chunk_size);
                let buf = match read_exact_up_to(&mut decoder, want) {
                    Ok(b) => b,
                    Err(e) => {
                        let _ = tx.blocking_send(Err(Error::internal(format!(
                            "流式解压 Blob 数据失败: {e}"
                        ))));
                        return;
                    }
                };
                if buf.is_empty() {
                    let _ = tx.blocking_send(Err(Error::internal(
                        "Blob 解压输出长度短于元信息记录（文件可能已损坏）",
                    )));
                    return;
                }
                if let Some(h) = hasher.as_mut() {
                    h.update(&buf);
                }
                remaining -= buf.len() as u64;
                if tx.blocking_send(Ok(buf)).is_err() {
                    return;
                }
            }

            if let Some(h) = hasher.take() {
                if tx.is_closed() {
                    return;
                }
                if let Err(msg) = verify_trailing_and_hash(&mut decoder, h, &expected_hash) {
                    let _ = tx.blocking_send(Err(Error::internal(msg)));
                }
            }
        });

        while let Some(item) = rx.recv().await {
            let chunk = item?;
            out.send(&ByteBuf::from(chunk)).await?;
        }

        // 传播阻塞解压任务异常，避免 panic 时静默截断流
        producer
            .await
            .map_err(|e| Error::internal(format!("流式解压阻塞任务异常退出: {e}")))?;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn meta_with_caller(caller: Option<&str>) -> Metadata {
        Metadata {
            caller: caller.map(ToString::to_string),
            ..Metadata::default()
        }
    }

    #[test]
    fn parses_plugin_id_caller_identities_and_rejects_missing_caller() {
        let scoped = parse_caller_identity(&meta_with_caller(Some("@scope/pkg@1.0.0#npm")))
            .expect("scoped 包名应正确解析");
        assert_eq!(scoped.name, "@scope/pkg");
        assert_eq!(scoped.key, "@scope/pkg#npm");

        let pub1 = parse_caller_identity(&meta_with_caller(Some("demo.a@1.0.0#pub1"))).unwrap();
        let pub2 = parse_caller_identity(&meta_with_caller(Some("demo.a@1.0.0#pub2"))).unwrap();
        assert_eq!(pub1.name, "demo.a");
        assert_eq!(pub2.name, "demo.a");
        assert_ne!(pub1.key, pub2.key, "不同发布者同名插件必须隔离 pin 键");

        let host_empty_tag = parse_caller_identity(&meta_with_caller(Some("host@1.0.0#"))).unwrap();
        assert_eq!(host_empty_tag.name, "host");
        assert_eq!(host_empty_tag.key, "host");

        let plain = parse_caller_identity(&meta_with_caller(Some("zpf.kernel"))).unwrap();
        assert_eq!(plain.name, "zpf.kernel");
        assert_eq!(plain.key, "zpf.kernel");

        let spoof_host = parse_caller_identity(&meta_with_caller(Some("host@1.0.0#evil"))).unwrap();
        assert_eq!(spoof_host.name, "host");
        assert_eq!(spoof_host.key, "host#evil");

        for invalid in [
            None,
            Some(""),
            Some("   "),
            Some("@1.0.0#tag"),
            Some("#tag"),
        ] {
            assert!(
                matches!(
                    parse_caller_identity(&meta_with_caller(invalid)),
                    Err(BlobError::PermissionDenied(_))
                ),
                "非法 caller {invalid:?} 必须被拒绝"
            );
        }
    }
}
