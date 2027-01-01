//! 中性测试插件 `test.blobclient`：验证 `zpf.blob` 在 `native` 与 `proc` 运行时下的完整语义。

pub mod bindings {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

use bindings::test_blobclient::driver::{self, Driver, DriverServer};
use bindings::zpf_blob::store::{Blob, StoreClient};
use zpf_codec::WitResult;
use zpf_sdk::prelude::*;

fn fill_pattern(seed: u8, start_offset: u64, buf: &mut [u8]) {
    for (i, byte) in buf.iter_mut().enumerate() {
        let pos = start_offset.wrapping_add(i as u64);
        let mixed = pos
            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
            .wrapping_add(u64::from(seed));
        *byte = ((mixed >> 24) ^ mixed) as u8;
    }
}

struct DriverHandler {
    ctx: HostContext,
}

impl DriverHandler {
    fn blob_store(&self) -> Result<StoreClient> {
        StoreClient::lookup(&self.ctx, None)
    }
}

#[zpf_sdk::async_trait]
impl Driver for DriverHandler {
    async fn write_pattern(
        &self,
        seed: u8,
        total_bytes: u64,
        chunk_size: u64,
        mime: String,
    ) -> Result<WitResult<(String, u64), String>> {
        let client = self.blob_store()?;
        let writer = match client.create(InvokeOpts::default()).await? {
            WitResult::Ok(w) => w,
            WitResult::Err(e) => return Ok(WitResult::Err(format!("create 失败: {e:?}"))),
        };

        let step = usize::try_from(chunk_size.max(1)).unwrap_or(64 * 1024);
        let mut offset = 0u64;
        while offset < total_bytes {
            let len = usize::try_from(total_bytes - offset)
                .unwrap_or(step)
                .min(step);
            let mut buf = vec![0u8; len];
            fill_pattern(seed, offset, &mut buf);
            if let WitResult::Err(e) = writer.write(buf, InvokeOpts::default()).await? {
                return Ok(WitResult::Err(format!("write 失败: {e:?}")));
            }
            offset += len as u64;
        }

        let blob = match writer.finish(mime, InvokeOpts::default()).await? {
            WitResult::Ok(b) => b,
            WitResult::Err(e) => return Ok(WitResult::Err(format!("finish 失败: {e:?}"))),
        };
        let meta = blob.meta(InvokeOpts::default()).await?;
        Ok(WitResult::Ok((meta.hash, meta.size)))
    }

    async fn probe_oversize_write(&self, chunk_bytes: u64) -> Result<String> {
        let client = self.blob_store()?;
        let WitResult::Ok(writer) = client.create(InvokeOpts::default()).await? else {
            return Ok("create-err".to_string());
        };
        let len = usize::try_from(chunk_bytes).unwrap_or(usize::MAX);
        let buf = vec![0x5Au8; len];
        match writer.write(buf, InvokeOpts::default()).await {
            Ok(WitResult::Ok(())) => Ok("ok".to_string()),
            Ok(WitResult::Err(e)) => Ok(format!("biz:{e:?}")),
            Err(e) => Ok(format!("transport:{:?}:{}", e.code, e.message)),
        }
    }

    async fn read_range_hash(
        &self,
        hash: String,
        offset: u64,
        len: Option<u64>,
    ) -> Result<WitResult<(u64, String), String>> {
        let client = self.blob_store()?;
        let blob = match client.open(hash, InvokeOpts::default()).await? {
            WitResult::Ok(b) => b,
            WitResult::Err(e) => return Ok(WitResult::Err(format!("open 失败: {e:?}"))),
        };
        let mut rx = match blob.read(offset, len, InvokeOpts::default()).await? {
            Ok(rx) => rx,
            Err(e) => return Ok(WitResult::Err(format!("read 失败: {e:?}"))),
        };
        let mut hasher = blake3::Hasher::new();
        let mut total = 0u64;
        while let Some(frame) = rx.recv().await {
            let chunk = frame?;
            total += chunk.len() as u64;
            hasher.update(&chunk);
        }
        Ok(WitResult::Ok((
            total,
            hasher.finalize().to_hex().to_string(),
        )))
    }

    async fn abandon_writer(&self, bytes: u64) -> Result<WitResult<(), String>> {
        let client = self.blob_store()?;
        let writer = match client.create(InvokeOpts::default()).await? {
            WitResult::Ok(w) => w,
            WitResult::Err(e) => return Ok(WitResult::Err(format!("create 失败: {e:?}"))),
        };
        let len = usize::try_from(bytes).unwrap_or(4096);
        let mut buf = vec![0u8; len];
        fill_pattern(99, 0, &mut buf);
        if let WitResult::Err(e) = writer.write(buf, InvokeOpts::default()).await? {
            return Ok(WitResult::Err(format!("write 失败: {e:?}")));
        }
        // 故意不调用 finish / abort，直接 drop 触发内核 $release
        drop(writer);
        Ok(WitResult::Ok(()))
    }

    async fn open_and_return(&self, hash: String) -> Result<WitResult<Blob, String>> {
        let client = self.blob_store()?;
        match client.open(hash, InvokeOpts::default()).await? {
            WitResult::Ok(blob) => Ok(WitResult::Ok(blob)),
            WitResult::Err(e) => Ok(WitResult::Err(format!("open 失败: {e:?}"))),
        }
    }

    async fn inspect_borrowed(&self, b: Blob) -> Result<WitResult<(String, u64, String), String>> {
        let meta = b.meta(InvokeOpts::default()).await?;
        Ok(WitResult::Ok((meta.hash, meta.size, meta.mime)))
    }

    async fn relay_owned(&self, b: Blob) -> Result<Blob> {
        // 零拷贝透传：不读取任何字节，直接将 own<blob> 移交返回
        Ok(b)
    }

    async fn consume_owned(&self, b: Blob) -> Result<WitResult<(u64, String), String>> {
        let mut rx = match b.read(0, None, InvokeOpts::default()).await? {
            Ok(rx) => rx,
            Err(e) => return Ok(WitResult::Err(format!("read 失败: {e:?}"))),
        };
        let mut hasher = blake3::Hasher::new();
        let mut total = 0u64;
        while let Some(frame) = rx.recv().await {
            let chunk = frame?;
            total += chunk.len() as u64;
            hasher.update(&chunk);
        }
        Ok(WitResult::Ok((
            total,
            hasher.finalize().to_hex().to_string(),
        )))
    }

    async fn pin_blob(&self, hash: String, owner: String) -> Result<WitResult<(), String>> {
        let client = self.blob_store()?;
        match client.pin(hash, owner, InvokeOpts::default()).await? {
            WitResult::Ok(()) => Ok(WitResult::Ok(())),
            WitResult::Err(e) => Ok(WitResult::Err(format!("{e:?}"))),
        }
    }

    async fn unpin_blob(&self, hash: String, owner: String) -> Result<WitResult<(), String>> {
        let client = self.blob_store()?;
        match client.unpin(hash, owner, InvokeOpts::default()).await? {
            WitResult::Ok(()) => Ok(WitResult::Ok(())),
            WitResult::Err(e) => Ok(WitResult::Err(format!("{e:?}"))),
        }
    }

    async fn try_gc(&self) -> Result<WitResult<u64, String>> {
        let client = self.blob_store()?;
        match client.gc(InvokeOpts::default()).await? {
            WitResult::Ok(rep) => Ok(WitResult::Ok(rep.removed_blobs)),
            WitResult::Err(e) => Ok(WitResult::Err(format!("{e:?}"))),
        }
    }
}

/// `test.blobclient` 插件实例。
pub struct BlobClientPlugin {
    server: DriverServer<DriverHandler>,
}

#[zpf_plugin(manifest = "zpf.toml")]
#[zpf_sdk::async_trait]
impl Plugin for BlobClientPlugin {
    async fn init(ctx: &HostContext) -> Result<Self> {
        ctx.register(driver::INTERFACE, &driver::register_attributes())?;
        let server = driver::serve_driver(ctx, DriverHandler { ctx: ctx.clone() });
        Ok(Self { server })
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        self.server.dispatch(call).await
    }

    async fn open_stream(&self, call: Call, stream: StreamEnd) -> Result<()> {
        self.server.dispatch_stream(call, stream).await
    }
}
