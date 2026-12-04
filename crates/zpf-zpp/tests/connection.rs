//! 对称多路复用连接 `Connection`（双向重入、大帧并发防死锁、超限断连）与 UDS `0700`/`0600` 测试。

use std::sync::{Arc, Mutex, OnceLock};

use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use zpf_zpp::{
    status, BoxRpcFuture, Connection, ConnectionError, NoopHandler, RpcError, RpcErrorData,
    RpcHandler, WireValue, ZppBytes, ZppCodec, DEFAULT_MAX_FRAME_SIZE, HANDSHAKE_MAX_FRAME_SIZE,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PayloadMsg {
    tag: String,
    blob: ZppBytes,
}

struct PeerHandler {
    peer: OnceLock<Connection>,
    notes: Mutex<Vec<u64>>,
    closed_reason: Mutex<Option<String>>,
}

impl PeerHandler {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            peer: OnceLock::new(),
            notes: Mutex::new(Vec::new()),
            closed_reason: Mutex::new(None),
        })
    }
}

impl RpcHandler for PeerHandler {
    fn on_request(&self, _id: u64, method: String, params: WireValue) -> BoxRpcFuture<'_> {
        Box::pin(async move {
            match method.as_str() {
                "echo" => Ok(params),
                "reenter" => {
                    // 在处理对端请求期间反向请求对端，验证重入 RPC 不死锁。
                    let msg: PayloadMsg = params
                        .into_typed()
                        .map_err(|e| RpcError::new(status::INVALID_ARGUMENT, e.to_string()))?;
                    let conn = self.peer.get().expect("peer 已注入");
                    let echoed: PayloadMsg = conn
                        .request("echo", &msg)
                        .await
                        .map_err(|e| RpcError::new(status::INTERNAL, e.to_string()))?;
                    WireValue::from_typed(&echoed)
                        .map_err(|e| RpcError::new(status::INTERNAL, e.to_string()))
                }
                "fail" => Err(RpcError {
                    code: status::PERMISSION_DENIED,
                    message: "无权调用".into(),
                    data: Some(RpcErrorData {
                        retryable: true,
                        details: Some(ZppBytes::from(&b"detail"[..])),
                        fatal: Some(false),
                    }),
                }),
                other => Err(RpcError::new(status::NOT_FOUND, other)),
            }
        })
    }

    fn on_notification(&self, _method: String, params: WireValue) {
        let seq: u64 = params.into_typed().unwrap();
        self.notes.lock().unwrap().push(seq);
    }

    fn on_closed(&self, reason: &str) {
        *self.closed_reason.lock().unwrap() = Some(reason.to_owned());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bidirectional_reentrant_and_concurrent_large_frames_do_not_deadlock() {
    for codec in [ZppCodec::Msgpack, ZppCodec::Json] {
        // 故意用较小的内存管道缓冲（16 KiB）并发传 128 KiB 大载荷，验证读写分离绝不死锁。
        let (a_stream, b_stream) = tokio::io::duplex(16 * 1024);
        let (a_r, a_w) = tokio::io::split(a_stream);
        let (b_r, b_w) = tokio::io::split(b_stream);

        let ha = PeerHandler::new();
        let hb = PeerHandler::new();
        let conn_a = Connection::spawn(a_r, a_w, codec, DEFAULT_MAX_FRAME_SIZE, Arc::clone(&ha));
        let conn_b = Connection::spawn(b_r, b_w, codec, DEFAULT_MAX_FRAME_SIZE, Arc::clone(&hb));
        let _ = ha.peer.set(conn_a.clone());
        let _ = hb.peer.set(conn_b.clone());

        // 1. 嵌套重入 RPC
        let sample = PayloadMsg {
            tag: "reentrant".into(),
            blob: ZppBytes::from(&[0x5a; 256][..]),
        };
        let got: PayloadMsg = conn_a.request("reenter", &sample).await.unwrap();
        assert_eq!(got, sample);

        // 2. 双向同时并发 32 笔 128 KiB 请求
        let mut tasks = Vec::new();
        for i in 0..32u32 {
            let ca = conn_a.clone();
            let cb = conn_b.clone();
            tasks.push(tokio::spawn(async move {
                let msg = PayloadMsg {
                    tag: format!("a2b-{i}"),
                    blob: ZppBytes::from(vec![i as u8; 128 * 1024]),
                };
                let res: PayloadMsg = ca.request("echo", &msg).await.unwrap();
                assert_eq!(res, msg);

                let msg2 = PayloadMsg {
                    tag: format!("b2a-{i}"),
                    blob: ZppBytes::from(vec![(i ^ 0xff) as u8; 128 * 1024]),
                };
                let res2: PayloadMsg = cb.request("echo", &msg2).await.unwrap();
                assert_eq!(res2, msg2);
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }

        // 3. 错误详情原样往返
        let err = conn_a
            .request::<_, PayloadMsg>("fail", &sample)
            .await
            .unwrap_err();
        match err {
            ConnectionError::Rpc(rpc) => {
                assert_eq!(rpc.code, status::PERMISSION_DENIED);
                assert!(rpc.is_retryable());
                assert!(!rpc.is_fatal());
                assert_eq!(
                    rpc.data.unwrap().details.unwrap(),
                    ZppBytes::from(&b"detail"[..])
                );
            }
            other => panic!("期望 Rpc 错误，实际 {other:?}"),
        }

        // 4. 通知严格保序
        for seq in 0..50u64 {
            conn_a.notify("stream/frame", &seq).await.unwrap();
        }
        conn_a.close("test done");
        let _ = conn_b.closed().await;
        assert_eq!(*hb.notes.lock().unwrap(), (0..50u64).collect::<Vec<_>>());
    }
}

#[tokio::test]
async fn oversized_incoming_frame_immediately_wakes_pending_requests() {
    let (a_stream, mut raw_peer) = tokio::io::duplex(4096);
    let (a_r, a_w) = tokio::io::split(a_stream);
    let conn = Connection::spawn(
        a_r,
        a_w,
        ZppCodec::Msgpack,
        HANDSHAKE_MAX_FRAME_SIZE,
        Arc::new(NoopHandler),
    );
    conn.set_max_frame_size(64 * 1024);

    let c2 = conn.clone();
    let inflight = tokio::spawn(async move { c2.request::<_, WireValue>("hang", &1u32).await });
    tokio::task::yield_now().await;

    // 对端发一个超过 64 KiB 上限的帧头
    raw_peer
        .write_all(&(64 * 1024 + 1u32).to_be_bytes())
        .await
        .unwrap();

    let res = inflight.await.unwrap();
    assert!(
        matches!(res, Err(ConnectionError::Closed(ref msg)) if msg.contains("超过上限")),
        "在途请求应立即因超限帧断开返回 Closed：{res:?}"
    );
    assert!(conn.closed().await.contains("超过上限"));
}

#[cfg(unix)]
#[tokio::test]
async fn uds_transport_enforces_0700_0600_and_cleans_up_socket() {
    use std::os::unix::fs::PermissionsExt;
    use zpf_zpp::transport::{connect_uds, UdsServer, SUN_PATH_LIMIT};

    let tmp = tempfile::Builder::new().prefix("zpp").tempdir().unwrap();
    let run_dir = tmp.path().join("run");

    let server = UdsServer::bind(&run_dir, "zpp").unwrap();
    let sock_path = server.path().to_path_buf();
    assert!(sock_path.exists());

    let dir_mode = std::fs::metadata(&run_dir).unwrap().permissions().mode() & 0o777;
    let sock_mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700, "run 目录权限必须为 0700");
    assert_eq!(sock_mode, 0o600, "UDS 套接字权限必须为 0600");

    let accept_task = tokio::spawn(async move { server.accept_once().await.unwrap() });
    let (c_r, c_w) = connect_uds(&sock_path).await.unwrap();
    let (s_r, s_w, guard) = accept_task.await.unwrap();

    // listener 已关闭：第二个连接尝试应失败
    assert!(connect_uds(&sock_path).await.is_err());

    let hs = PeerHandler::new();
    let conn_s = Connection::spawn(s_r, s_w, ZppCodec::Msgpack, DEFAULT_MAX_FRAME_SIZE, hs);
    let conn_c = Connection::spawn(
        c_r,
        c_w,
        ZppCodec::Msgpack,
        DEFAULT_MAX_FRAME_SIZE,
        Arc::new(NoopHandler),
    );

    let msg = PayloadMsg {
        tag: "uds".into(),
        blob: ZppBytes::from(&b"unix-socket"[..]),
    };
    let echoed: PayloadMsg = conn_c.request("echo", &msg).await.unwrap();
    assert_eq!(echoed, msg);

    drop(conn_c);
    drop(conn_s);
    drop(guard);
    assert!(
        !sock_path.exists(),
        "UdsCleanupGuard 析构后必须删除 .sock 文件"
    );

    // 超长 sun_path 明确拒绝
    let too_long = run_dir.join("x".repeat(SUN_PATH_LIMIT + 10));
    let err = connect_uds(&too_long).await.unwrap_err();
    assert!(err.to_string().contains("超过系统上限"), "{err}");
}
