//! 生态兼容性（ADR-004 方案 A）：使用 reqwest 的插件，经 dlopen + 内核路由调用，无需任何改造即可工作。
//!
//! 全部只用回环：测试在 `127.0.0.1` 起一个手写响应的最小 HTTP 服务器（不引入 web 框架），
//! 插件的 `fetch` 拒绝任何主机不是 `127.0.0.1` 的 URL。
//!
//! 安全：本文件的端到端用例里，被拒绝的 URL 一律是**回环侧**的写法（`localhost`、`127.0.0.2`、`[::1]`、`https`、带凭据等），
//! 即使校验被误改坏，请求也只会落到本机回环，不会访问任何外部地址；
//! 带外部域名的拒绝用例在 `spike-fetch` 自己的纯函数单元测试里（不发网络请求）。

use std::time::Duration;

use adr004_driver::app::{AppDir, Env, Kind};
use adr004_driver::plugins::{build_plugin_libs, Profile};
use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use zpf_kernel::error::ErrorCode;

/// 起一个只绑 127.0.0.1 的服务器：每个连接读完请求头，记下请求文本，回 `response`，然后关闭。
/// 返回（端口，收到的请求文本的接收端）。
async fn spawn_server(response: Vec<u8>) -> (u16, tokio::sync::mpsc::UnboundedReceiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("绑定回环地址失败");
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, peer)) = listener.accept().await else {
                return;
            };
            assert!(peer.ip().is_loopback(), "只应有回环连接");
            let tx = tx.clone();
            let response = response.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let _ = tx.send(String::from_utf8_lossy(&buf).into_owned());
                let _ = stream.write_all(&response).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (port, rx)
}

fn http_200(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

async fn start_fetch_plugin() -> Env {
    let libs = build_plugin_libs(Profile::Debug);
    Env::start(AppDir::create(&libs, Kind::Fetch, 1, Some(1))).await
}

async fn fetch(env: &Env, url: &str) -> Result<Bytes, zpf_kernel::error::ZpfError> {
    env.call(0, "fetch", Bytes::from(url.to_string()))
        .await
        .map(|reply| reply.payload)
}

/// 核心用例：reqwest 在 dlopen 的插件里工作，经内核路由拿到回环服务器的响应体。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reqwest_插件经内核路由拿到回环服务器的响应体() {
    let (port, mut requests) = spawn_server(http_200("你好，回环")).await;
    let env = start_fetch_plugin().await;

    let body = fetch(&env, &format!("http://127.0.0.1:{port}/hello?x=1"))
        .await
        .expect("fetch 失败");
    assert_eq!(&body[..], "你好，回环".as_bytes());

    // 服务器确实收到了 reqwest 发来的 GET 请求
    let request = tokio::time::timeout(Duration::from_secs(5), requests.recv())
        .await
        .expect("服务器没有收到请求")
        .unwrap();
    assert!(
        request.starts_with("GET /hello?x=1 HTTP/1.1\r\n"),
        "{request}"
    );
    let host = request
        .lines()
        .find_map(|l| {
            l.strip_prefix("host: ")
                .or_else(|| l.strip_prefix("Host: "))
        })
        .expect("请求里应当有 Host 头");
    assert_eq!(host, format!("127.0.0.1:{port}"));
    env.shutdown().await;
}

/// 非 2xx 响应以错误返回，而不是把错误页当成功。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn 非成功状态码以错误返回() {
    let (port, _requests) = spawn_server(
        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
    )
    .await;
    let env = start_fetch_plugin().await;
    let err = fetch(&env, &format!("http://127.0.0.1:{port}/missing"))
        .await
        .unwrap_err();
    assert!(err.message.contains("404"), "{err}");
    env.shutdown().await;
}

/// 非 `127.0.0.1` 的主机一律被拒绝（`PermissionDenied`），并且回环服务器没有收到任何连接。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn 非_127_0_0_1_的主机被拒绝且没有发出请求() {
    let (port, mut requests) = spawn_server(http_200("不应被读取")).await;
    let env = start_fetch_plugin().await;

    let rejected = [
        format!("http://localhost:{port}/"),
        format!("http://127.0.0.2:{port}/"),
        format!("http://[::1]:{port}/"),
        format!("http://0.0.0.0:{port}/"),
        format!("https://127.0.0.1:{port}/"),
        format!("http://user:pw@127.0.0.1:{port}/"),
        format!("ftp://127.0.0.1:{port}/"),
        "not a url".to_string(),
    ];
    for url in &rejected {
        let err = fetch(&env, url)
            .await
            .expect_err(&format!("应当拒绝 {url}"));
        assert_eq!(err.code, ErrorCode::PermissionDenied, "{url}: {err}");
    }

    // 给“如果校验被绕过则会发出的请求”一点到达时间，然后确认服务器什么也没收到
    let received = tokio::time::timeout(Duration::from_millis(300), requests.recv()).await;
    assert!(
        received.is_err(),
        "被拒绝的 URL 不应产生任何网络请求: {received:?}"
    );
    env.shutdown().await;
}

/// 不跟随重定向：回环服务器把请求重定向到另一个回环端口，那个端口不应收到任何连接。
/// （如果跟随重定向，服务器就可以把请求引到任意外部主机。）
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn 不跟随重定向() {
    let (target_port, mut target_requests) = spawn_server(http_200("不应被读取")).await;
    let redirect = format!(
        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{target_port}/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    let (port, mut requests) = spawn_server(redirect.into_bytes()).await;
    let env = start_fetch_plugin().await;

    let err = fetch(&env, &format!("http://127.0.0.1:{port}/start"))
        .await
        .unwrap_err();
    assert!(
        err.message.contains("302"),
        "应当把 302 当作错误返回: {err}"
    );
    assert!(requests.recv().await.is_some(), "第一个服务器应当收到请求");
    let followed = tokio::time::timeout(Duration::from_millis(300), target_requests.recv()).await;
    assert!(followed.is_err(), "重定向目标不应收到连接: {followed:?}");
    env.shutdown().await;
}

/// 前提验证：宿主的 tokio 与插件的 tokio 是两份。
///
/// - 在宿主的 tokio 运行时线程上，宿主那份 tokio 有运行时上下文；
/// - 同一个线程上询问**动态库里那份** tokio，它没有上下文（上下文是各自 crate 实例里的线程局部变量）；
/// - 插件的处理函数跑在插件自建运行时的工作线程（`zpf-sdk-worker`）上，那里它自己那份 tokio 有上下文。
///
/// 内核装入的就是这个文件，`libloading` 对同一路径返回同一个映像，所以这里探测的正是内核用的那份。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn 宿主与插件的_tokio_是两份() {
    let env = start_fetch_plugin().await;
    let lib_path = std::fs::read_dir(env_artifacts(&env))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();

    assert!(
        tokio::runtime::Handle::try_current().is_ok(),
        "测试本身运行在宿主的 tokio 运行时里"
    );
    // SAFETY: 装入的是自己刚构建的预研插件；对同一路径 dlopen 只是增加引用计数，拿到内核已经装入的同一份映像。
    let library = unsafe { libloading::Library::new(&lib_path) }.expect("dlopen 失败");
    // SAFETY: 导出函数的签名是 `extern "C" fn() -> u32`。
    let probe: libloading::Symbol<extern "C" fn() -> u32> =
        unsafe { library.get(b"spike_fetch_has_tokio_context\0") }.expect("缺少探测函数");
    assert_eq!(
        probe(),
        0,
        "宿主线程上，动态库里那份 tokio 不应当有运行时上下文：它与宿主的 tokio 是两份"
    );

    let reply = env.call(0, "probe", Bytes::new()).await.unwrap();
    let text = String::from_utf8(reply.payload.to_vec()).unwrap();
    assert_eq!(
        text, "thread=zpf-sdk-worker;tokio_context=true",
        "处理函数应当跑在插件自建运行时的工作线程上"
    );
    drop(library);
    env.shutdown().await;
}

fn env_artifacts(env: &Env) -> std::path::PathBuf {
    env.app_root().join("plugins/p00/artifacts")
}
