//! `zpf-plugin-host` 完整双向 C ABI ↔ ZPP 桥接集成测试（覆盖 MessagePack 与 JSON 双编码）。

mod common;

use std::collections::HashMap;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{host_bin_path, library_path};
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, oneshot};
use zpf_abi::{codec, status};
use zpf_zpp::messages::{
    method, CancelParams, EmptyObject, ExportStateResult, HandleResult, HelloParams, HelloResult,
    HostInvokeParams, InitParams, InvokeParams, InvokeResult, LookupOneParams, PingParams,
    PingResult, RegisterAnonymousParams, RegisterParams, RegisterResult, ReleaseParams,
    StreamFrameKind, StreamFrameParams, StreamGrantParams, StreamOpenParams, StreamOpenResult,
    ZppMeta,
};
use zpf_zpp::{
    BoxRpcFuture, Connection, ConnectionError, RpcError, RpcHandler, WireValue, ZppBytes, ZppCodec,
    DEFAULT_MAX_FRAME_SIZE, HANDSHAKE_MAX_FRAME_SIZE, PROTOCOL_VERSION,
};

/// 模拟内核宿主的测试端处理器，记录注册、查找、出站调用与流事件。
struct FakeHost {
    codec: ZppCodec,
    hello_tx: Mutex<Option<oneshot::Sender<HelloParams>>>,
    registered: Mutex<Vec<RegisterParams>>,
    anon_tokens: Mutex<Vec<(u64, u64)>>,
    released: Mutex<Vec<u64>>,
    next_handle: AtomicU64,
    inbound_streams: Mutex<HashMap<u64, mpsc::UnboundedSender<StreamFrameParams>>>,
    outbound_streams: Mutex<Vec<(StreamOpenParams, mpsc::UnboundedSender<StreamFrameParams>)>>,
    conn_slot: Mutex<Option<Connection>>,
}

impl FakeHost {
    fn new(codec: ZppCodec) -> (Arc<Self>, oneshot::Receiver<HelloParams>) {
        let (tx, rx) = oneshot::channel();
        (
            Arc::new(Self {
                codec,
                hello_tx: Mutex::new(Some(tx)),
                registered: Mutex::new(Vec::new()),
                anon_tokens: Mutex::new(Vec::new()),
                released: Mutex::new(Vec::new()),
                next_handle: AtomicU64::new(10),
                inbound_streams: Mutex::new(HashMap::new()),
                outbound_streams: Mutex::new(Vec::new()),
                conn_slot: Mutex::new(None),
            }),
            rx,
        )
    }

    fn prepare_stream(&self, sid: u64) -> mpsc::UnboundedReceiver<StreamFrameParams> {
        let (tx, rx) = mpsc::unbounded_channel();
        self.inbound_streams.lock().unwrap().insert(sid, tx);
        rx
    }
}

impl RpcHandler for FakeHost {
    fn on_request(&self, _id: u64, method_name: String, params: WireValue) -> BoxRpcFuture<'_> {
        Box::pin(async move {
            match method_name.as_str() {
                method::ZPP_HELLO => {
                    let hello: HelloParams = params.into_typed().unwrap();
                    if let Some(tx) = self.hello_tx.lock().unwrap().take() {
                        let _ = tx.send(hello.clone());
                    }
                    let res = HelloResult {
                        protocol_version: PROTOCOL_VERSION,
                        codec: self.codec,
                        max_frame_size: DEFAULT_MAX_FRAME_SIZE,
                        initial_credit: 4,
                        plugin_id: hello.plugin_id,
                        worker_threads: 2,
                    };
                    Ok(WireValue::from_typed(&res).unwrap())
                }
                method::HOST_REGISTER => {
                    let p: RegisterParams = params.into_typed().unwrap();
                    self.registered.lock().unwrap().push(p);
                    Ok(WireValue::from_typed(&RegisterResult { registration: 1 }).unwrap())
                }
                method::HOST_REGISTER_ANONYMOUS => {
                    let p: RegisterAnonymousParams = params.into_typed().unwrap();
                    let handle = self.next_handle.fetch_add(1, Ordering::SeqCst);
                    self.anon_tokens.lock().unwrap().push((p.token, handle));
                    Ok(WireValue::from_typed(&HandleResult { handle }).unwrap())
                }
                method::HOST_RELEASE => {
                    let p: ReleaseParams = params.into_typed().unwrap();
                    self.released.lock().unwrap().push(p.handle);
                    Ok(WireValue::from_typed(&EmptyObject {}).unwrap())
                }
                method::HOST_LOOKUP_ONE => {
                    let p: LookupOneParams = params.into_typed().unwrap();
                    if p.interface_req.starts_with("test.echo/echo") {
                        Ok(WireValue::from_typed(&HandleResult { handle: 100 }).unwrap())
                    } else {
                        Err(RpcError::new(status::PERMISSION_DENIED, "ACL 拒绝"))
                    }
                }
                method::HOST_INVOKE => {
                    let p: HostInvokeParams = params.into_typed().unwrap();
                    match p.method.as_str() {
                        "echo" => {
                            let text = format!(
                                "mock-echo:{}",
                                String::from_utf8_lossy(p.payload.as_slice())
                            );
                            Ok(WireValue::from_typed(&InvokeResult {
                                payload: ZppBytes::from(text.into_bytes()),
                                codec: p.codec,
                                handles: vec![],
                            })
                            .unwrap())
                        }
                        "obj-new" => {
                            let h = self.next_handle.fetch_add(1, Ordering::SeqCst);
                            Ok(WireValue::from_typed(&InvokeResult {
                                payload: ZppBytes::from(h.to_string().into_bytes()),
                                codec: codec::RAW,
                                handles: vec![h],
                            })
                            .unwrap())
                        }
                        "obj-whoami" => Ok(WireValue::from_typed(&InvokeResult {
                            payload: ZppBytes::from(format!("object-h={}", p.target).into_bytes()),
                            codec: codec::RAW,
                            handles: vec![],
                        })
                        .unwrap()),
                        other => Err(RpcError::new(
                            status::NOT_FOUND,
                            format!("mock 未知方法: {other}"),
                        )),
                    }
                }
                method::STREAM_OPEN => {
                    // 子进程（echo-consumer）主动发起的奇数 sid 出站流
                    let p: StreamOpenParams = params.into_typed().unwrap();
                    assert_eq!(p.sid % 2, 1, "子进程发起流 sid 应为奇数");
                    let (tx, _rx) = mpsc::unbounded_channel();
                    self.outbound_streams.lock().unwrap().push((p.clone(), tx));

                    if p.method == "obj-stream" {
                        if let Some(conn) = self.conn_slot.lock().unwrap().clone() {
                            let sid = p.sid;
                            let target = p.target.unwrap_or(0);
                            tokio::spawn(async move {
                                tokio::time::sleep(Duration::from_millis(10)).await;
                                let _ = conn
                                    .notify(
                                        method::STREAM_FRAME,
                                        &StreamFrameParams {
                                            sid,
                                            kind: StreamFrameKind::Data,
                                            data: Some(ZppBytes::from(
                                                format!("stream-from-target={target}").into_bytes(),
                                            )),
                                            error: None,
                                        },
                                    )
                                    .await;
                                let _ = conn
                                    .notify(
                                        method::STREAM_FRAME,
                                        &StreamFrameParams {
                                            sid,
                                            kind: StreamFrameKind::End,
                                            data: None,
                                            error: None,
                                        },
                                    )
                                    .await;
                            });
                        }
                    }

                    Ok(WireValue::from_typed(&StreamOpenResult {
                        initial_credit: 8,
                        max_frame_size: 65536,
                    })
                    .unwrap())
                }
                other => Err(RpcError::new(
                    status::NOT_FOUND,
                    format!("FakeHost 未实现: {other}"),
                )),
            }
        })
    }

    fn on_notification(&self, method_name: String, params: WireValue) {
        if method_name == method::STREAM_FRAME {
            if let Ok(p) = params.into_typed::<StreamFrameParams>() {
                if let Some(tx) = self.inbound_streams.lock().unwrap().get(&p.sid) {
                    let _ = tx.send(p);
                }
            }
        }
    }
}

async fn spawn_plugin(
    crate_name: &str,
    plugin_id: &str,
    wire_codec: ZppCodec,
) -> (Child, Connection, Arc<FakeHost>) {
    let lib = library_path(crate_name);
    let mut child = Command::new(host_bin_path())
        .arg("--library")
        .arg(&lib)
        .arg("--transport")
        .arg("stdio")
        .arg("--codec")
        .arg(wire_codec.as_str())
        .arg("--plugin-id")
        .arg(plugin_id)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("启动 zpf-plugin-host 失败");

    let stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let (host, hello_rx) = FakeHost::new(wire_codec);
    let conn = Connection::spawn(
        stdout,
        stdin,
        wire_codec,
        HANDSHAKE_MAX_FRAME_SIZE,
        host.clone(),
    );
    *host.conn_slot.lock().unwrap() = Some(conn.clone());

    let hello = tokio::time::timeout(Duration::from_secs(5), hello_rx)
        .await
        .expect("握手超时")
        .expect("握手通道关闭");
    assert!(hello.load_error.is_none(), "{hello:?}");
    conn.set_max_frame_size(DEFAULT_MAX_FRAME_SIZE);
    (child, conn, host)
}

async fn invoke_simple(
    conn: &Connection,
    call_id: u64,
    method_name: &str,
    payload: &[u8],
) -> InvokeResult {
    conn.request(
        method::PLUGIN_INVOKE,
        &InvokeParams {
            call_id,
            object_id: 0,
            method: method_name.to_string(),
            payload: ZppBytes::from(payload),
            codec: codec::RAW,
            handles: vec![],
            meta: ZppMeta::default(),
        },
    )
    .await
    .unwrap_or_else(|e| panic!("调用 {method_name} 失败: {e}"))
}

async fn run_provider_suite(wire_codec: ZppCodec) {
    let (mut child, conn, host) =
        spawn_plugin("echo-provider", "test.echo@1.0.0#7q3kx2ab", wire_codec).await;

    // 1. init 与 start
    let _: EmptyObject = conn
        .request(
            method::PLUGIN_INIT,
            &InitParams {
                config: ZppBytes::empty(),
            },
        )
        .await
        .unwrap();
    assert_eq!(host.registered.lock().unwrap().len(), 1);
    assert_eq!(
        host.registered.lock().unwrap()[0].interface,
        "test.echo/echo@1.0.0"
    );

    let _: EmptyObject = conn
        .request(method::PLUGIN_START, &EmptyObject {})
        .await
        .unwrap();

    // 2. 一元调用、元数据、业务错误与 panic 捕获
    let echo_res = invoke_simple(&conn, 1, "echo", b"hello-zpp").await;
    assert_eq!(echo_res.payload.as_slice(), b"test.echo:hello-zpp");

    let meta_res: InvokeResult = conn
        .request(
            method::PLUGIN_INVOKE,
            &InvokeParams {
                call_id: 2,
                object_id: 0,
                method: "whoami".to_string(),
                payload: ZppBytes::empty(),
                codec: codec::RAW,
                handles: vec![],
                meta: ZppMeta {
                    caller: "test.caller@1.0.0#7q3kx2ab".to_string(),
                    origin: vec![
                        "test.entry".to_string(),
                        "1.0.0".to_string(),
                        "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k".to_string(),
                    ],
                    traceparent: Some(
                        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_string(),
                    ),
                    deadline_ms: Some(5000),
                    headers: vec![("x-custom".to_string(), "val".to_string())],
                },
            },
        )
        .await
        .unwrap();
    let whoami_text = String::from_utf8_lossy(meta_res.payload.as_slice());
    assert!(
        whoami_text.contains("caller=test.caller@1.0.0#7q3kx2ab"),
        "{whoami_text}"
    );
    assert!(
        whoami_text.contains("origin=test.entry@1.0.0#"),
        "{whoami_text}"
    );
    assert!(
        whoami_text.contains("traceparent=00-4bf92f3577b34da6a3ce929d0e0e4736"),
        "{whoami_text}"
    );

    // 业务错误码原样透传
    let fail_err = conn
        .request::<_, InvokeResult>(
            method::PLUGIN_INVOKE,
            &InvokeParams {
                call_id: 3,
                object_id: 0,
                method: "fail".to_string(),
                payload: ZppBytes::from(b"3".as_slice()), // PERMISSION_DENIED = 3
                codec: codec::RAW,
                handles: vec![],
                meta: ZppMeta::default(),
            },
        )
        .await
        .unwrap_err();
    match fail_err {
        ConnectionError::Rpc(rpc) => assert_eq!(rpc.code, status::PERMISSION_DENIED),
        other => panic!("预期 RpcError，实际: {other}"),
    }

    // panic 被 zpf-sdk 拦截并映射为 fatal = true 的 PLUGIN_FAULT
    let panic_err = conn
        .request::<_, InvokeResult>(
            method::PLUGIN_INVOKE,
            &InvokeParams {
                call_id: 4,
                object_id: 0,
                method: "panic".to_string(),
                payload: ZppBytes::empty(),
                codec: codec::RAW,
                handles: vec![],
                meta: ZppMeta::default(),
            },
        )
        .await
        .unwrap_err();
    match panic_err {
        ConnectionError::Rpc(rpc) => {
            assert_eq!(rpc.code, status::PLUGIN_FAULT);
            assert_eq!(rpc.data.as_ref().and_then(|d| d.fatal), Some(true));
        }
        other => panic!("预期 PLUGIN_FAULT，实际: {other}"),
    }

    // 3. 取消：启动 sleep(600000)，确认 started_count == 1 后发 $/cancel，检查 cancelled_count == 1
    let conn_sleep = conn.clone();
    let sleep_rpc_id = conn.allocate_id();
    let sleep_handle = tokio::spawn(async move {
        conn_sleep
            .request_with_id::<_, InvokeResult>(
                sleep_rpc_id,
                method::PLUGIN_INVOKE,
                &InvokeParams {
                    call_id: 50,
                    object_id: 0,
                    method: "sleep".to_string(),
                    payload: ZppBytes::from(b"600000".as_slice()),
                    codec: codec::RAW,
                    handles: vec![],
                    meta: ZppMeta::default(),
                },
            )
            .await
    });

    for _ in 0..50 {
        let started = invoke_simple(&conn, 51, "started_count", b"").await;
        if started.payload.as_slice() == b"1" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    conn.notify(
        method::CANCEL,
        &CancelParams {
            id: sleep_rpc_id,
            call_id: Some(50),
        },
    )
    .await
    .unwrap();

    let sleep_res = tokio::time::timeout(Duration::from_secs(3), sleep_handle)
        .await
        .expect("取消后 sleep 应立即返回")
        .unwrap();
    match sleep_res {
        Err(ConnectionError::Rpc(rpc)) => assert_eq!(rpc.code, status::CANCELLED),
        other => panic!("预期 CANCELLED，实际: {other:?}"),
    }
    let cancelled = invoke_simple(&conn, 52, "cancelled_count", b"").await;
    assert_eq!(cancelled.payload.as_slice(), b"1");

    // 4. 匿名能力对象与 $release
    let obj_res = invoke_simple(&conn, 60, "obj-new", b"7").await;
    assert_eq!(obj_res.handles.len(), 1);
    let obj_who: InvokeResult = conn
        .request(
            method::PLUGIN_INVOKE,
            &InvokeParams {
                call_id: 61,
                object_id: 7,
                method: "obj-whoami".to_string(),
                payload: ZppBytes::empty(),
                codec: codec::RAW,
                handles: vec![],
                meta: ZppMeta::default(),
            },
        )
        .await
        .unwrap();
    assert_eq!(obj_who.payload.as_slice(), b"object=7");

    let _: InvokeResult = conn
        .request(
            method::PLUGIN_INVOKE,
            &InvokeParams {
                call_id: 62,
                object_id: 7,
                method: "$release".to_string(),
                payload: ZppBytes::empty(),
                codec: codec::RAW,
                handles: vec![],
                meta: ZppMeta::default(),
            },
        )
        .await
        .unwrap();
    let rel_cnt = invoke_simple(&conn, 63, "obj-release-count", b"7").await;
    assert_eq!(rel_cnt.payload.as_slice(), b"1");

    // 5. 流与背压（initial_credit = 2，请求 5 帧）
    let mut rx_count = host.prepare_stream(2);
    let _: StreamOpenResult = conn
        .request(
            method::STREAM_OPEN,
            &StreamOpenParams {
                target: None,
                call_id: 70,
                sid: 2,
                object_id: 0,
                method: "count".to_string(),
                payload: ZppBytes::from(b"5".as_slice()),
                codec: codec::RAW,
                handles: vec![],
                meta: ZppMeta::default(),
                initial_credit: Some(2),
                max_frame_size: Some(4096),
            },
        )
        .await
        .unwrap();

    // 初始额度 2，应只收到前 2 帧，第 3 帧挂起等待 grant
    let f0 = rx_count.recv().await.unwrap();
    let f1 = rx_count.recv().await.unwrap();
    assert_eq!(f0.data.unwrap().as_slice(), b"0");
    assert_eq!(f1.data.unwrap().as_slice(), b"1");
    assert!(
        tokio::time::timeout(Duration::from_millis(60), rx_count.recv())
            .await
            .is_err(),
        "耗尽初始额度后不应继续发帧"
    );

    // 授予 3 个额度，收齐剩余 3 帧 + End
    conn.notify(
        method::STREAM_GRANT,
        &StreamGrantParams { sid: 2, credit: 3 },
    )
    .await
    .unwrap();
    for expected in [b"2".as_slice(), b"3".as_slice(), b"4".as_slice()] {
        let f = rx_count.recv().await.unwrap();
        assert_eq!(f.kind, StreamFrameKind::Data);
        assert_eq!(f.data.unwrap().as_slice(), expected);
    }
    let end_f = rx_count.recv().await.unwrap();
    assert_eq!(end_f.kind, StreamFrameKind::End);

    // 双向 echo 流
    let mut rx_echo = host.prepare_stream(4);
    let _: StreamOpenResult = conn
        .request(
            method::STREAM_OPEN,
            &StreamOpenParams {
                target: None,
                call_id: 71,
                sid: 4,
                object_id: 0,
                method: "echo".to_string(),
                payload: ZppBytes::empty(),
                codec: codec::RAW,
                handles: vec![],
                meta: ZppMeta::default(),
                initial_credit: Some(4),
                max_frame_size: Some(4096),
            },
        )
        .await
        .unwrap();
    conn.notify(
        method::STREAM_FRAME,
        &StreamFrameParams {
            sid: 4,
            kind: StreamFrameKind::Data,
            data: Some(ZppBytes::from(b"bi-msg".as_slice())),
            error: None,
        },
    )
    .await
    .unwrap();
    conn.notify(
        method::STREAM_FRAME,
        &StreamFrameParams {
            sid: 4,
            kind: StreamFrameKind::End,
            data: None,
            error: None,
        },
    )
    .await
    .unwrap();
    let echoed = rx_echo.recv().await.unwrap();
    assert_eq!(echoed.data.unwrap().as_slice(), b"bi-msg");
    assert_eq!(rx_echo.recv().await.unwrap().kind, StreamFrameKind::End);

    // 6. 心跳与 exportState
    let pong: PingResult = conn
        .request(method::PING, &PingParams { seq: 42 })
        .await
        .unwrap();
    assert_eq!(pong.seq, 42);

    let exported = conn
        .request::<_, ExportStateResult>(method::PLUGIN_EXPORT_STATE, &EmptyObject {})
        .await
        .expect("exportState 应成功返回");
    assert!(exported.state.0.is_empty());
    let _: EmptyObject = conn
        .request(
            method::PLUGIN_IMPORT_STATE,
            &zpf_zpp::messages::ImportStateParams {
                state: zpf_zpp::ZppBytes(bytes::Bytes::from_static(b"state-v1")),
            },
        )
        .await
        .expect("importState 应成功完成");

    // 7. stop 与 zpp/shutdown 优雅退出
    let _: EmptyObject = conn
        .request(method::PLUGIN_STOP, &EmptyObject {})
        .await
        .unwrap();
    conn.notify(method::ZPP_SHUTDOWN, &EmptyObject {})
        .await
        .unwrap();

    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .expect("shutdown 超时")
        .unwrap();
    assert!(status.success(), "进程应以 0 退出: {status}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bridge_provider_full_suite_msgpack() {
    run_provider_suite(ZppCodec::Msgpack).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bridge_provider_full_suite_json() {
    run_provider_suite(ZppCodec::Json).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bridge_consumer_outbound_calls_handles_streams_and_eof_exit() {
    let (mut child, conn, host) = spawn_plugin(
        "echo-consumer",
        "test.consumer@1.0.0#7q3kx2ab",
        ZppCodec::Msgpack,
    )
    .await;

    // init 期间 echo-consumer 会调用 host/register + host/lookupOne + host/invoke("echo", "init")
    let _: EmptyObject = conn
        .request(
            method::PLUGIN_INIT,
            &InitParams {
                config: ZppBytes::empty(),
            },
        )
        .await
        .unwrap();
    let _: EmptyObject = conn
        .request(method::PLUGIN_START, &EmptyObject {})
        .await
        .unwrap();

    let self_check = invoke_simple(&conn, 1, "self-check", b"").await;
    assert_eq!(
        self_check.payload.as_slice(),
        b"consumer:ok;init-echo=mock-echo:init"
    );

    let ping = invoke_simple(&conn, 2, "ping", b"world").await;
    assert_eq!(ping.payload.as_slice(), b"mock-echo:world");

    // 创建远程能力对象句柄、发起一元调用与出站奇数 sid 流调用，再释放句柄
    let made = invoke_simple(&conn, 3, "obj-make", b"k1:99").await;
    let handle_id: u64 = std::str::from_utf8(made.payload.as_slice())
        .unwrap()
        .parse()
        .unwrap();

    let called = invoke_simple(&conn, 4, "obj-call", b"k1").await;
    assert_eq!(
        called.payload.as_slice(),
        format!("object-h={handle_id}").as_bytes()
    );

    let streamed = invoke_simple(&conn, 5, "obj-stream", b"k1").await;
    assert_eq!(
        streamed.payload.as_slice(),
        format!("stream-from-target={handle_id}").as_bytes()
    );

    let _ = invoke_simple(&conn, 6, "obj-drop", b"k1").await;
    assert!(host.released.lock().unwrap().contains(&handle_id));

    // 宿主直接关闭通道（EOF），不发 zpp/shutdown，验证子进程自动干净退出不僵死
    conn.close("模拟宿主关闭管道");
    drop(conn);
    drop(host);

    let exit = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .expect("EOF 后子进程未及时退出")
        .unwrap();
    assert!(exit.success(), "EOF 后子进程应干净退出: {exit}");
}
