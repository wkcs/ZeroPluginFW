//! `zpf-plugin-host` 启动、动态库 ABI 校验与 ZPP 握手集成测试。

mod common;

use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{host_bin_path, library_path};
use tokio::process::Command;
use tokio::sync::oneshot;
use zpf_abi::status;
use zpf_zpp::messages::{method, EmptyObject, HelloParams, HelloResult};
use zpf_zpp::{
    BoxRpcFuture, Connection, RpcError, RpcHandler, WireValue, ZppCodec, DEFAULT_MAX_FRAME_SIZE,
    HANDSHAKE_MAX_FRAME_SIZE, PROTOCOL_VERSION,
};

struct HandshakeHost {
    codec: ZppCodec,
    hello_tx: Mutex<Option<oneshot::Sender<HelloParams>>>,
}

impl HandshakeHost {
    fn new(codec: ZppCodec) -> (Arc<Self>, oneshot::Receiver<HelloParams>) {
        let (tx, rx) = oneshot::channel();
        (
            Arc::new(Self {
                codec,
                hello_tx: Mutex::new(Some(tx)),
            }),
            rx,
        )
    }
}

impl RpcHandler for HandshakeHost {
    fn on_request(&self, _id: u64, method_name: String, params: WireValue) -> BoxRpcFuture<'_> {
        let codec = self.codec;
        Box::pin(async move {
            if method_name == method::ZPP_HELLO {
                let hello: HelloParams = params
                    .into_typed()
                    .map_err(|e| RpcError::new(status::INVALID_ARGUMENT, e.to_string()))?;
                if let Some(tx) = self.hello_tx.lock().unwrap().take() {
                    let _ = tx.send(hello.clone());
                }
                let res = HelloResult {
                    protocol_version: PROTOCOL_VERSION,
                    codec,
                    max_frame_size: DEFAULT_MAX_FRAME_SIZE,
                    initial_credit: 64,
                    plugin_id: hello.plugin_id,
                    worker_threads: 2,
                };
                return WireValue::from_typed(&res)
                    .map_err(|e| RpcError::new(status::INTERNAL, e.to_string()));
            }
            Err(RpcError::new(
                status::NOT_FOUND,
                format!("未知方法: {method_name}"),
            ))
        })
    }

    fn on_notification(&self, _method: String, _params: WireValue) {}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stdio_msgpack_handshake_and_clean_shutdown() {
    let lib = library_path("echo-provider");
    let mut child = Command::new(host_bin_path())
        .arg("--library")
        .arg(&lib)
        .arg("--transport")
        .arg("stdio")
        .arg("--codec")
        .arg("msgpack")
        .arg("--plugin-id")
        .arg("test.echo@1.0.0#7q3kx2ab")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("启动 zpf-plugin-host 失败");

    let stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let (host, hello_rx) = HandshakeHost::new(ZppCodec::Msgpack);
    let conn = Connection::spawn(
        stdout,
        stdin,
        ZppCodec::Msgpack,
        HANDSHAKE_MAX_FRAME_SIZE,
        host,
    );

    let hello = tokio::time::timeout(Duration::from_secs(5), hello_rx)
        .await
        .expect("等待 zpp/hello 超时")
        .expect("未收到 zpp/hello");
    assert_eq!(hello.protocol_version, PROTOCOL_VERSION);
    assert_eq!(hello.plugin_id, "test.echo@1.0.0#7q3kx2ab");
    assert!(hello.load_error.is_none(), "{hello:?}");

    conn.notify(method::ZPP_SHUTDOWN, &EmptyObject {})
        .await
        .expect("发送 zpp/shutdown 失败");

    let exit = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .expect("等待子进程退出超时")
        .expect("wait 失败");
    assert!(exit.success(), "子进程应以 0 退出，实际: {exit}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bad_abi_and_no_entry_report_incompatible_load_error_and_exit_nonzero() {
    for (crate_name, keyword) in [("bad-abi", "ABI"), ("no-entry", "zpf_plugin_entry_v1")] {
        let lib = library_path(crate_name);
        let mut child = Command::new(host_bin_path())
            .arg("--library")
            .arg(&lib)
            .arg("--transport")
            .arg("stdio")
            .arg("--codec")
            .arg("msgpack")
            .arg("--plugin-id")
            .arg("test.bad@1.0.0#7q3kx2ab")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();

        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (host, hello_rx) = HandshakeHost::new(ZppCodec::Msgpack);
        let _conn = Connection::spawn(
            stdout,
            stdin,
            ZppCodec::Msgpack,
            HANDSHAKE_MAX_FRAME_SIZE,
            host,
        );

        let hello = tokio::time::timeout(Duration::from_secs(5), hello_rx)
            .await
            .unwrap()
            .unwrap();
        let err = hello.load_error.expect("装入失败应携带 load_error");
        assert_eq!(err.code, status::INCOMPATIBLE, "{crate_name}: {err:?}");
        assert!(
            err.message.contains(keyword),
            "{crate_name}: {}",
            err.message
        );

        let exit = tokio::time::timeout(Duration::from_secs(5), child.wait())
            .await
            .unwrap()
            .unwrap();
        assert!(!exit.success(), "{crate_name} 应以非 0 退出码退出");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_library_reports_not_found_load_error() {
    let missing = library_path("echo-provider").with_file_name("libdoes_not_exist_zpf.so");
    let mut child = Command::new(host_bin_path())
        .arg("--library")
        .arg(&missing)
        .arg("--transport")
        .arg("stdio")
        .arg("--codec")
        .arg("json")
        .arg("--plugin-id")
        .arg("test.missing@1.0.0#7q3kx2ab")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let (host, hello_rx) = HandshakeHost::new(ZppCodec::Json);
    let _conn = Connection::spawn(
        stdout,
        stdin,
        ZppCodec::Json,
        HANDSHAKE_MAX_FRAME_SIZE,
        host,
    );

    let hello = tokio::time::timeout(Duration::from_secs(5), hello_rx)
        .await
        .unwrap()
        .unwrap();
    let err = hello.load_error.expect("文件缺失应携带 load_error");
    assert_eq!(err.code, status::NOT_FOUND, "{err:?}");

    let exit = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(!exit.success());
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn uds_json_handshake_and_clean_shutdown() {
    let tmp = tempfile::Builder::new()
        .prefix("zph")
        .tempdir()
        .expect("创建短路径临时目录失败");
    let run_dir = tmp.path().join("run");
    let server = zpf_zpp::transport::UdsServer::bind(&run_dir, "zpp").expect("绑定 UDS 失败");
    let sock_path = server.path().to_path_buf();

    let lib = library_path("echo-provider");
    let mut child = Command::new(host_bin_path())
        .arg("--library")
        .arg(&lib)
        .arg("--transport")
        .arg("uds")
        .arg("--uds")
        .arg(&sock_path)
        .arg("--codec")
        .arg("json")
        .arg("--plugin-id")
        .arg("test.echo@1.0.0#7q3kx2ab")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("启动 UDS 子进程失败");

    let (reader, writer, _guard) =
        tokio::time::timeout(Duration::from_secs(5), server.accept_once())
            .await
            .expect("UDS accept 超时")
            .expect("UDS accept 失败");

    let (host, hello_rx) = HandshakeHost::new(ZppCodec::Json);
    let conn = Connection::spawn(
        reader,
        writer,
        ZppCodec::Json,
        HANDSHAKE_MAX_FRAME_SIZE,
        host,
    );

    let hello = tokio::time::timeout(Duration::from_secs(5), hello_rx)
        .await
        .unwrap()
        .unwrap();
    assert!(hello.load_error.is_none());

    conn.notify(method::ZPP_SHUTDOWN, &EmptyObject {})
        .await
        .unwrap();
    let exit = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(exit.success());
}
