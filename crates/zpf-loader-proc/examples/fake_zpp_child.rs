//! 供 `zpf-loader-proc` 集成测试使用的可控 ZPP 子进程探针程序。
//!
//! 接收与 `zpf-plugin-host` 相同的 CLI 参数完成 ZPP 握手，并支持探测子进程真实环境变量、
//! 工作目录、输出 stderr、构造超大协议帧以及模拟恶意伪造 `origin` 的出站请求。

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use tokio::io::AsyncWriteExt;
use tokio::sync::watch;
use zpf_abi::{codec, status};
use zpf_zpp::messages::{
    method, EmptyObject, HelloParams, HelloResult, HostInvokeParams, InitParams, InvokeParams,
    InvokeResult, PingParams, PingResult, StreamFrameKind, StreamFrameParams, StreamOpenParams,
    StreamOpenResult, ZppMeta,
};
use zpf_zpp::{
    BoxRpcFuture, Connection, ConnectionError, RpcError, RpcHandler, WireValue, ZppBytes, ZppCodec,
    PROTOCOL_VERSION,
};

struct ProbeState {
    conn: Mutex<Option<Connection>>,
    shutdown_tx: watch::Sender<bool>,
    oversize_trigger_tx: watch::Sender<bool>,
    last_inbound_origin: Mutex<Vec<String>>,
}

impl RpcHandler for ProbeState {
    fn on_request(&self, _id: u64, method_name: String, params: WireValue) -> BoxRpcFuture<'_> {
        Box::pin(async move {
            match method_name.as_str() {
                method::PING => {
                    let p: PingParams = params.into_typed().unwrap();
                    Ok(WireValue::from_typed(&PingResult { seq: p.seq }).unwrap())
                }
                method::PLUGIN_INIT => {
                    let _: InitParams = params.into_typed().unwrap();
                    Ok(WireValue::from_typed(&EmptyObject {}).unwrap())
                }
                method::PLUGIN_START | method::PLUGIN_STOP => {
                    Ok(WireValue::from_typed(&EmptyObject {}).unwrap())
                }
                method::PLUGIN_INVOKE => {
                    let p: InvokeParams = params.into_typed().unwrap();
                    let arg = String::from_utf8_lossy(p.payload.as_slice()).into_owned();
                    let conn = self.conn.lock().unwrap().clone().unwrap();

                    match p.method.as_str() {
                        "dump-env" => {
                            let mut lines = Vec::new();
                            let cwd = std::env::current_dir()
                                .unwrap()
                                .to_string_lossy()
                                .into_owned();
                            lines.push(format!("cwd={cwd}"));
                            for key in arg.split(',').filter(|s| !s.is_empty()) {
                                let val = std::env::var(key).unwrap_or_else(|_| "<unset>".into());
                                lines.push(format!("{key}={val}"));
                            }
                            let text = lines.join("\n");
                            Ok(WireValue::from_typed(&InvokeResult {
                                payload: ZppBytes::from(text.into_bytes()),
                                codec: codec::RAW,
                                handles: vec![],
                            })
                            .unwrap())
                        }
                        "emit-stderr" => {
                            eprintln!("probe-stderr-line-1:{arg}");
                            eprintln!("probe-stderr-line-2:{arg}");
                            Ok(WireValue::from_typed(&InvokeResult {
                                payload: ZppBytes::from(b"emitted".as_slice()),
                                codec: codec::RAW,
                                handles: vec![],
                            })
                            .unwrap())
                        }
                        "trigger-oversize" => {
                            let _ = self.oversize_trigger_tx.send(true);
                            // 挂起等待宿主因超大帧主动断开连接
                            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                            Err(RpcError::new(status::CANCELLED, "timeout"))
                        }
                        "record-origin" => {
                            *self.last_inbound_origin.lock().unwrap() = p.meta.origin.clone();
                            Ok(WireValue::from_typed(&InvokeResult {
                                payload: ZppBytes::from(b"recorded".as_slice()),
                                codec: codec::RAW,
                                handles: vec![],
                            })
                            .unwrap())
                        }
                        "outbound-empty-origin" => {
                            let res = conn
                                .request::<_, InvokeResult>(
                                    method::HOST_INVOKE,
                                    &HostInvokeParams {
                                        target: 1,
                                        call_id: 9001,
                                        method: "down".into(),
                                        payload: ZppBytes::from(b"empty".as_slice()),
                                        codec: codec::RAW,
                                        handles: vec![],
                                        meta: ZppMeta::default(),
                                    },
                                )
                                .await;
                            encode_probe_outcome(res)
                        }
                        "outbound-forward-origin" => {
                            let res = conn
                                .request::<_, InvokeResult>(
                                    method::HOST_INVOKE,
                                    &HostInvokeParams {
                                        target: 1,
                                        call_id: 9002,
                                        method: "down".into(),
                                        payload: ZppBytes::from(b"forward".as_slice()),
                                        codec: codec::RAW,
                                        handles: vec![],
                                        meta: ZppMeta {
                                            origin: p.meta.origin.clone(),
                                            ..ZppMeta::default()
                                        },
                                    },
                                )
                                .await;
                            encode_probe_outcome(res)
                        }
                        "outbound-forged-origin" => {
                            let forged = vec![
                                "evil.forged".to_string(),
                                "1.0.0".to_string(),
                                "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k"
                                    .to_string(),
                            ];
                            let res = conn
                                .request::<_, InvokeResult>(
                                    method::HOST_INVOKE,
                                    &HostInvokeParams {
                                        target: 1,
                                        call_id: 9003,
                                        method: "down".into(),
                                        payload: ZppBytes::from(b"forged".as_slice()),
                                        codec: codec::RAW,
                                        handles: vec![],
                                        meta: ZppMeta {
                                            origin: forged,
                                            ..ZppMeta::default()
                                        },
                                    },
                                )
                                .await;
                            encode_probe_outcome(res)
                        }
                        "outbound-stale-origin" => {
                            let stale = self.last_inbound_origin.lock().unwrap().clone();
                            let res = conn
                                .request::<_, InvokeResult>(
                                    method::HOST_INVOKE,
                                    &HostInvokeParams {
                                        target: 1,
                                        call_id: 9004,
                                        method: "down".into(),
                                        payload: ZppBytes::from(b"stale".as_slice()),
                                        codec: codec::RAW,
                                        handles: vec![],
                                        meta: ZppMeta {
                                            origin: stale,
                                            ..ZppMeta::default()
                                        },
                                    },
                                )
                                .await;
                            encode_probe_outcome(res)
                        }
                        "outbound-stream-forged-origin" => {
                            let forged = vec![
                                "evil.stream".to_string(),
                                "1.0.0".to_string(),
                                "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k"
                                    .to_string(),
                            ];
                            let res = conn
                                .request::<_, StreamOpenResult>(
                                    method::STREAM_OPEN,
                                    &StreamOpenParams {
                                        target: Some(1),
                                        call_id: 9005,
                                        sid: 11,
                                        object_id: 0,
                                        method: "down-stream".into(),
                                        payload: ZppBytes::empty(),
                                        codec: codec::RAW,
                                        handles: vec![],
                                        meta: ZppMeta {
                                            origin: forged,
                                            ..ZppMeta::default()
                                        },
                                        initial_credit: Some(8),
                                        max_frame_size: Some(4096),
                                    },
                                )
                                .await;
                            match res {
                                Ok(_) => Ok(WireValue::from_typed(&InvokeResult {
                                    payload: ZppBytes::from(b"ok".as_slice()),
                                    codec: codec::RAW,
                                    handles: vec![],
                                })
                                .unwrap()),
                                Err(ConnectionError::Rpc(rpc)) => {
                                    Ok(WireValue::from_typed(&InvokeResult {
                                        payload: ZppBytes::from(
                                            format!("err:{}", rpc.code).into_bytes(),
                                        ),
                                        codec: codec::RAW,
                                        handles: vec![],
                                    })
                                    .unwrap())
                                }
                                Err(other) => {
                                    Err(RpcError::new(status::INTERNAL, other.to_string()))
                                }
                            }
                        }
                        other => Err(RpcError::new(status::NOT_FOUND, other.to_string())),
                    }
                }
                method::STREAM_OPEN => {
                    let p: StreamOpenParams = params.into_typed().unwrap();
                    *self.last_inbound_origin.lock().unwrap() = p.meta.origin.clone();
                    let conn = self.conn.lock().unwrap().clone().unwrap();
                    let sid = p.sid;
                    let origin = p.meta.origin.clone();
                    tokio::spawn(async move {
                        // 在入站流存活期间用入站 origin 发起一次合法出站调用
                        let res = conn
                            .request::<_, InvokeResult>(
                                method::HOST_INVOKE,
                                &HostInvokeParams {
                                    target: 1,
                                    call_id: 9010,
                                    method: "down".into(),
                                    payload: ZppBytes::from(b"from-stream".as_slice()),
                                    codec: codec::RAW,
                                    handles: vec![],
                                    meta: ZppMeta {
                                        origin,
                                        ..ZppMeta::default()
                                    },
                                },
                            )
                            .await;
                        let tag = match res {
                            Ok(r) => {
                                format!("ok:{}", String::from_utf8_lossy(r.payload.as_slice()))
                            }
                            Err(e) => format!("err:{e}"),
                        };
                        let _ = conn
                            .notify(
                                method::STREAM_FRAME,
                                &StreamFrameParams {
                                    sid,
                                    kind: StreamFrameKind::Data,
                                    data: Some(ZppBytes::from(tag.into_bytes())),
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
                    Ok(WireValue::from_typed(&StreamOpenResult {
                        initial_credit: 8,
                        max_frame_size: 4096,
                    })
                    .unwrap())
                }
                other => Err(RpcError::new(status::NOT_FOUND, other.to_string())),
            }
        })
    }

    fn on_notification(&self, method_name: String, _params: WireValue) {
        if method_name == method::ZPP_SHUTDOWN {
            let _ = self.shutdown_tx.send(true);
        }
    }
}

fn encode_probe_outcome(res: Result<InvokeResult, ConnectionError>) -> Result<WireValue, RpcError> {
    let text = match res {
        Ok(r) => format!("ok:{}", String::from_utf8_lossy(r.payload.as_slice())),
        Err(ConnectionError::Rpc(rpc)) => format!("err:{}", rpc.code),
        Err(other) => format!("conn_err:{other}"),
    };
    Ok(WireValue::from_typed(&InvokeResult {
        payload: ZppBytes::from(text.into_bytes()),
        codec: codec::RAW,
        handles: vec![],
    })
    .unwrap())
}

fn parse_simple_args() -> (String, Option<PathBuf>, ZppCodec, String, u32) {
    let mut args = std::env::args().skip(1);
    let mut transport = "stdio".to_string();
    let mut uds = None;
    let mut wire_codec = ZppCodec::Msgpack;
    let mut plugin_id = "probe@1.0.0#00000000".to_string();
    let mut max_frame = 1024 * 1024u32;

    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--transport" => transport = args.next().unwrap_or_default(),
            "--uds" => uds = args.next().map(PathBuf::from),
            "--codec" => {
                wire_codec = ZppCodec::parse_str(&args.next().unwrap_or_default()).unwrap()
            }
            "--plugin-id" => plugin_id = args.next().unwrap_or_default(),
            "--max-frame-size" => {
                max_frame = args.next().unwrap_or_default().parse().unwrap_or(max_frame)
            }
            "--library" | "--worker-threads" | "--sandbox-profile" => {
                let _ = args.next();
            }
            _ => {}
        }
    }
    (transport, uds, wire_codec, plugin_id, max_frame)
}

fn main() {
    let (transport, uds_path, wire_codec, plugin_id, max_frame) = parse_simple_args();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async move {
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let (oversize_tx, mut oversize_rx) = watch::channel(false);
        let state = Arc::new(ProbeState {
            conn: Mutex::new(None),
            shutdown_tx,
            oversize_trigger_tx: oversize_tx,
            last_inbound_origin: Mutex::new(Vec::new()),
        });

        let conn = if transport == "uds" {
            #[cfg(unix)]
            {
                let (r, w) = zpf_zpp::transport::connect_uds(uds_path.as_deref().unwrap())
                    .await
                    .unwrap();
                Connection::spawn(r, w, wire_codec, max_frame, Arc::clone(&state))
            }
            #[cfg(not(unix))]
            panic!("unsupported")
        } else {
            let (stdin, stdout) = zpf_zpp::transport::stdio();
            Connection::spawn(stdin, stdout, wire_codec, max_frame, Arc::clone(&state))
        };
        *state.conn.lock().unwrap() = Some(conn.clone());

        let hello_res: HelloResult = conn
            .request(
                method::ZPP_HELLO,
                &HelloParams {
                    protocol_version: PROTOCOL_VERSION,
                    sdk_version: "probe/0.1".into(),
                    plugin_id,
                    load_error: None,
                },
            )
            .await
            .unwrap();
        conn.set_max_frame_size(hello_res.max_frame_size);

        tokio::select! {
            _ = async {
                loop {
                    if *shutdown_rx.borrow_and_update() { break; }
                    if shutdown_rx.changed().await.is_err() { break; }
                }
            } => {}
            _ = async {
                loop {
                    if *oversize_rx.borrow_and_update() { break; }
                    if oversize_rx.changed().await.is_err() { return; }
                }
                // 直接向 stdout 注入一个声明长度为 128 KiB（超过 64 KiB 限制）的原始帧头
                let mut out = tokio::io::stdout();
                let huge_len: u32 = 128 * 1024;
                let _ = out.write_all(&huge_len.to_be_bytes()).await;
                let _ = out.flush().await;
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            } => {}
            _ = conn.closed() => {}
        }
    });
    rt.shutdown_background();
}
