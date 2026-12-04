//! 4 字节大端无符号长度前缀异步分帧。
//!
//! 严格在分配接收缓冲之前校验 `len != 0 && len <= max_frame_size`，并按块增量读取，
//! 防止超大或截断的伪造长度头触发大块内存分配。

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::ProtocolError;

/// 单次预分配上限（64 KiB），更大帧随着真实字节到达增量扩展，防止虚假大帧头放大内存。
const INITIAL_CAP_LIMIT: usize = 64 * 1024;

/// 从 `reader` 读取完整的一帧消息体。
///
/// - 若在帧边界（第一个字节之前）遇到 EOF，返回 `Ok(None)`；
/// - 若在 4 字节长度头或消息体中途遇到 EOF，返回 [`ProtocolError::UnexpectedEof`]；
/// - 若 `len == 0`，返回 [`ProtocolError::EmptyFrame`]；
/// - 若 `len > max_frame_size`，不分配缓冲区，直接返回 [`ProtocolError::FrameTooLarge`]。
pub async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_frame_size: u32,
) -> Result<Option<Bytes>, ProtocolError> {
    let mut head = [0u8; 4];
    let n = reader.read(&mut head[..1]).await?;
    if n == 0 {
        return Ok(None);
    }
    if let Err(e) = reader.read_exact(&mut head[1..4]).await {
        return if e.kind() == std::io::ErrorKind::UnexpectedEof {
            Err(ProtocolError::UnexpectedEof)
        } else {
            Err(ProtocolError::Io(e))
        };
    }

    let len = u32::from_be_bytes(head);
    if len == 0 {
        return Err(ProtocolError::EmptyFrame);
    }
    if len > max_frame_size {
        return Err(ProtocolError::FrameTooLarge {
            size: len,
            max: max_frame_size,
        });
    }

    let target = len as usize;
    let mut buf = BytesMut::with_capacity(target.min(INITIAL_CAP_LIMIT));
    while buf.len() < target {
        let remain = target - buf.len();
        buf.reserve(remain.min(INITIAL_CAP_LIMIT));
        let mut limited = (&mut *reader).take(remain as u64);
        let read = limited.read_buf(&mut buf).await?;
        if read == 0 {
            return Err(ProtocolError::UnexpectedEof);
        }
    }
    Ok(Some(buf.freeze()))
}

/// 将单帧 `payload` 以 4 字节大端长度头写入 `writer` 并 `flush`。
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
    max_frame_size: u32,
) -> Result<(), ProtocolError> {
    if payload.is_empty() {
        return Err(ProtocolError::EmptyFrame);
    }
    let size = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    if size > max_frame_size {
        return Err(ProtocolError::FrameTooLarge {
            size,
            max: max_frame_size,
        });
    }
    writer.write_all(&size.to_be_bytes()).await?;
    writer.write_all(payload).await?;
    writer.flush().await?;
    Ok(())
}
