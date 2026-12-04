//! 4 字节大端分帧边界检查与全套 ZPP 方法消息结构体往返测试。

use std::pin::Pin;
use std::task::{Context, Poll};

use serde::de::DeserializeOwned;
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncWriteExt, ReadBuf};
use zpf_zpp::frame::{read_frame, write_frame};
use zpf_zpp::messages::*;
use zpf_zpp::{
    status, Envelope, ProtocolError, RpcError, RpcErrorData, WireValue, ZppBytes, ZppCodec,
};

/// 每次最多读 1 字节的拆包包装器，验证半包头与半包体的增量拼装。
struct OneByteReader<R>(R);

impl<R: AsyncRead + Unpin> AsyncRead for OneByteReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut one = [0u8; 1];
        let mut sub = ReadBuf::new(&mut one);
        match Pin::new(&mut self.0).poll_read(cx, &mut sub) {
            Poll::Ready(Ok(())) => {
                buf.put_slice(sub.filled());
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

#[tokio::test]
async fn frame_read_write_and_1byte_fragmentation() {
    let (mut client, server) = tokio::io::duplex(4096);
    let mut reader = OneByteReader(server);

    let frames: Vec<Vec<u8>> = vec![vec![1], b"hello zpp".to_vec(), vec![0xab; 1024]];
    for f in &frames {
        write_frame(&mut client, f, 1024).await.unwrap();
    }
    drop(client);

    for want in &frames {
        let got = read_frame(&mut reader, 1024).await.unwrap().unwrap();
        assert_eq!(&got[..], &want[..]);
    }
    // 干净帧边界 EOF 返回 Ok(None)
    assert!(read_frame(&mut reader, 1024).await.unwrap().is_none());
}

#[tokio::test]
async fn frame_rejects_empty_oversized_and_truncated_inputs() {
    // 1. len == 0
    let (mut tx, mut rx) = tokio::io::duplex(64);
    tx.write_all(&0u32.to_be_bytes()).await.unwrap();
    assert!(matches!(
        read_frame(&mut rx, 1024).await,
        Err(ProtocolError::EmptyFrame)
    ));
    assert!(matches!(
        write_frame(&mut tx, &[], 1024).await,
        Err(ProtocolError::EmptyFrame)
    ));

    // 2. 精确等于上限通过；上限 + 1 和恶意 0xFFFF_FFFF 立即拒绝且不触发大内存分配
    let (mut tx, mut rx) = tokio::io::duplex(256);
    write_frame(&mut tx, &[7u8; 64], 64).await.unwrap();
    assert_eq!(read_frame(&mut rx, 64).await.unwrap().unwrap().len(), 64);

    assert!(matches!(
        write_frame(&mut tx, &[7u8; 65], 64).await,
        Err(ProtocolError::FrameTooLarge { size: 65, max: 64 })
    ));
    tx.write_all(&0xffff_ffffu32.to_be_bytes()).await.unwrap();
    assert!(matches!(
        read_frame(&mut rx, 64).await,
        Err(ProtocolError::FrameTooLarge {
            size: 0xffff_ffff,
            max: 64
        })
    ));

    // 3. 帧头截断 EOF 与帧体截断 EOF
    let (mut tx, mut rx) = tokio::io::duplex(64);
    tx.write_all(&[0x00, 0x01]).await.unwrap();
    drop(tx);
    assert!(matches!(
        read_frame(&mut rx, 1024).await,
        Err(ProtocolError::UnexpectedEof)
    ));

    let (mut tx, mut rx) = tokio::io::duplex(64);
    tx.write_all(&10u32.to_be_bytes()).await.unwrap();
    tx.write_all(&[1, 2, 3]).await.unwrap();
    drop(tx);
    assert!(matches!(
        read_frame(&mut rx, 1024).await,
        Err(ProtocolError::UnexpectedEof)
    ));
}

fn check_roundtrip<T>(method_name: &str, value: &T)
where
    T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug,
{
    for codec in [ZppCodec::Msgpack, ZppCodec::Json] {
        let env = Envelope::Request {
            id: 42,
            method: method_name.to_owned(),
            params: WireValue::from_typed(value).unwrap(),
        };
        let encoded = codec.encode_envelope(&env).unwrap();
        let decoded = codec.decode_envelope(&encoded).unwrap();
        let Envelope::Request { params, .. } = decoded else {
            panic!("期望解出 Request");
        };
        let back: T = params.into_typed().unwrap();
        assert_eq!(&back, value, "{codec:?} {method_name}");
    }
}

#[test]
fn all_zpp_messages_roundtrip_in_both_codecs() {
    let borrow_bit = 1u64 << 63;
    let meta = ZppMeta {
        caller: "test.consumer@1.0.0#abcdef12".into(),
        origin: vec![
            "test.entry".into(),
            "1.0.0".into(),
            "0123456789abcdef".repeat(4),
        ],
        traceparent: Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".into()),
        deadline_ms: Some(1500),
        headers: vec![("x-req".into(), "1".into())],
    };

    check_roundtrip(
        method::ZPP_HELLO,
        &HelloParams {
            protocol_version: 1,
            sdk_version: "0.1.0".into(),
            plugin_id: "test.echo@1.0.0#7q3kx2ab".into(),
            load_error: Some(RpcError {
                code: status::INCOMPATIBLE,
                message: "ABI 主版本不匹配".into(),
                data: Some(RpcErrorData {
                    retryable: false,
                    details: Some(ZppBytes::from(&[1, 2][..])),
                    fatal: Some(true),
                }),
            }),
        },
    );
    check_roundtrip(
        method::ZPP_HELLO,
        &HelloResult {
            protocol_version: 1,
            codec: ZppCodec::Msgpack,
            max_frame_size: 16 * 1024 * 1024,
            initial_credit: 16,
            plugin_id: "test.echo@1.0.0#7q3kx2ab".into(),
            worker_threads: 2,
        },
    );
    check_roundtrip(method::ZPP_SHUTDOWN, &EmptyObject {});
    check_roundtrip(
        method::PLUGIN_INIT,
        &InitParams {
            config: ZppBytes::from(&b"greeting = \"hi\""[..]),
        },
    );
    check_roundtrip(
        method::PLUGIN_INVOKE,
        &InvokeParams {
            call_id: 11,
            object_id: 7,
            method: "obj-whoami".into(),
            payload: ZppBytes::from(&[0xa1, 0x61, 0x6e, 0x01][..]),
            codec: 0,
            handles: vec![3, borrow_bit | 5],
            meta: meta.clone(),
        },
    );
    check_roundtrip(
        method::PLUGIN_INVOKE,
        &InvokeResult {
            payload: ZppBytes::from(&b"ok"[..]),
            codec: 2,
            handles: vec![9],
        },
    );
    check_roundtrip(
        method::PLUGIN_EXPORT_STATE,
        &ExportStateResult {
            state: ZppBytes::from(&[9, 8, 7][..]),
        },
    );
    check_roundtrip(
        method::PLUGIN_IMPORT_STATE,
        &ImportStateParams {
            state: ZppBytes::from(&[9, 8, 7][..]),
        },
    );
    check_roundtrip(
        method::HOST_REGISTER,
        &RegisterParams {
            interface: "test.echo/echo@1.0.0".into(),
            attributes: vec![("role".into(), "primary".into())],
        },
    );
    check_roundtrip(method::HOST_REGISTER, &RegisterResult { registration: 1 });
    check_roundtrip(
        method::HOST_REGISTER_ANONYMOUS,
        &RegisterAnonymousParams { token: 42 },
    );
    check_roundtrip(
        method::HOST_REGISTER_ANONYMOUS,
        &HandleResult { handle: 99 },
    );
    check_roundtrip(
        method::HOST_UNREGISTER,
        &UnregisterParams { registration: 1 },
    );
    check_roundtrip(
        method::HOST_LOOKUP_ONE,
        &LookupOneParams {
            interface_req: "test.echo/echo@^1".into(),
            selector: Some("role=primary".into()),
            mode: 1,
        },
    );
    check_roundtrip(
        method::HOST_LOOKUP_ALL,
        &LookupAllParams {
            interface_req: "test.echo/echo@^1".into(),
            selector: None,
        },
    );
    check_roundtrip(
        method::HOST_LOOKUP_ALL,
        &HandlesResult {
            handles: vec![1, 2, 3],
        },
    );
    check_roundtrip(method::HOST_RELEASE, &ReleaseParams { handle: 99 });
    check_roundtrip(
        method::HOST_INVOKE,
        &HostInvokeParams {
            target: 99,
            call_id: 21,
            method: "echo".into(),
            payload: ZppBytes::from(&b"ping"[..]),
            codec: 2,
            handles: vec![borrow_bit | 12],
            meta: meta.clone(),
        },
    );
    check_roundtrip(
        method::HOST_LOG,
        &HostLogParams {
            level: 2,
            message: "worker ready".into(),
        },
    );
    check_roundtrip(
        method::STREAM_OPEN,
        &StreamOpenParams {
            target: Some(5),
            call_id: 30,
            sid: 1,
            object_id: 0,
            method: "count".into(),
            payload: ZppBytes::from(&b"10"[..]),
            codec: 2,
            handles: vec![],
            meta,
            initial_credit: Some(8),
            max_frame_size: Some(65536),
        },
    );
    check_roundtrip(
        method::STREAM_OPEN,
        &StreamOpenResult {
            initial_credit: 8,
            max_frame_size: 65536,
        },
    );
    for frame in [
        StreamFrameParams {
            sid: 2,
            kind: StreamFrameKind::Data,
            data: Some(ZppBytes::from(&b"chunk"[..])),
            error: None,
        },
        StreamFrameParams {
            sid: 2,
            kind: StreamFrameKind::End,
            data: None,
            error: None,
        },
        StreamFrameParams {
            sid: 2,
            kind: StreamFrameKind::Failed,
            data: None,
            error: Some(RpcError::new(status::CANCELLED, "cancelled")),
        },
    ] {
        check_roundtrip(method::STREAM_FRAME, &frame);
    }
    check_roundtrip(
        method::STREAM_GRANT,
        &StreamGrantParams { sid: 2, credit: 4 },
    );
    check_roundtrip(
        method::STREAM_CANCEL,
        &StreamCancelParams {
            sid: 2,
            reason: Some("abort".into()),
        },
    );
    check_roundtrip(
        method::CANCEL,
        &CancelParams {
            id: 5,
            call_id: Some(99),
        },
    );
    check_roundtrip(method::PING, &PingParams { seq: 7 });
    check_roundtrip(method::PING, &PingResult { seq: 7 });
}
