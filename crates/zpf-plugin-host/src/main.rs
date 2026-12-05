//! `zpf-plugin-host` 二进制入口：加载原生插件动态库并建立 ZPP 双向通信会话。

mod args;
mod bridge;
mod library;
mod wire;

use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use zpf_zpp::messages::{method, HelloParams, HelloResult};
use zpf_zpp::{Connection, PROTOCOL_VERSION};

use crate::args::{HostArgs, TransportKind};
use crate::bridge::BridgeHolder;

fn main() -> ExitCode {
    let args = match HostArgs::parse_env() {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("zpf-plugin-host 参数错误: {msg}");
            return ExitCode::from(2);
        }
    };

    // 在启用 Landlock / Seccomp 之前（此时进程仍是纯单线程），预先建立宿主的 ZPP UDS 连接，
    // 使沙箱无需向插件暴露 `$DATA/run/` 目录下的任何其他套接字文件。
    #[cfg(unix)]
    let preconnected_uds = if args.transport == TransportKind::Uds {
        let Some(uds_path) = args.uds_path.as_deref() else {
            eprintln!("建立 ZPP 传输连接失败: 缺少 --uds 路径");
            return ExitCode::from(3);
        };
        match std::os::unix::net::UnixStream::connect(uds_path)
            .and_then(|s| s.set_nonblocking(true).map(|()| s))
        {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!("建立 ZPP UDS 传输连接失败: {e}");
                return ExitCode::from(3);
            }
        }
    } else {
        None
    };
    #[cfg(not(unix))]
    let preconnected_uds: Option<()> = None;

    // 在创建任何工作线程及 `dlopen` 加载插件动态库之前安装 OS 级沙箱，
    // 确保所有后续线程（宿主 IO 线程、插件工作线程）100% 继承 Landlock 与 Seccomp 约束。
    if let Some(sb_spec) = &args.sandbox_spec {
        if let Err(err) = zpf_loader_proc::sandbox::apply_current_process_sandbox(sb_spec) {
            eprintln!("启用 zpf-plugin-host OS 级沙箱失败: {err}");
            return ExitCode::from(7);
        }
    }

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("zpf-host-io")
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("无法创建 zpf-plugin-host Tokio 运行时: {e}");
            return ExitCode::from(2);
        }
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let holder = BridgeHolder::new(
        rt.handle().clone(),
        args.plugin_id.clone(),
        args.worker_threads,
        shutdown_tx,
    );

    // 在非 Tokio 运行时线程上下文中加载动态库并调用 `entry.create`，
    // 使原生插件自建独立的工作运行时，与宿主 ZPP IO 运行时完全隔离。
    let load_error = match library::load_and_create(&args.library, holder.host_api_ptr()) {
        Ok(instance) => {
            holder.bridge.attach_plugin(instance);
            None
        }
        Err(err) => Some(err),
    };

    let code = rt.block_on(run_session(
        args,
        preconnected_uds,
        holder,
        load_error,
        shutdown_rx,
    ));
    // `tokio::io::stdin()` 内部使用阻塞线程读取标准输入；当宿主发送 `zpp/shutdown` 但尚未关闭管道写端时，
    // 默认析构 `Runtime` 会无限等待该阻塞读线程返回。此时插件 `destroy` 已完整执行，后台关闭运行时即可。
    rt.shutdown_background();
    code
}

#[cfg(unix)]
type PreconnectedUds = Option<std::os::unix::net::UnixStream>;
#[cfg(not(unix))]
type PreconnectedUds = Option<()>;

async fn run_session(
    args: HostArgs,
    preconnected_uds: PreconnectedUds,
    holder: BridgeHolder,
    load_error: Option<zpf_zpp::RpcError>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> ExitCode {
    let conn = match connect_transport(&args, preconnected_uds, Arc::clone(&holder.bridge)).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("建立 ZPP 传输连接失败: {e}");
            return ExitCode::from(3);
        }
    };

    let hello = HelloParams {
        protocol_version: PROTOCOL_VERSION,
        sdk_version: format!("zpf-plugin-host/{}", env!("CARGO_PKG_VERSION")),
        plugin_id: args.plugin_id.clone(),
        load_error: load_error.clone(),
    };

    if load_error.is_some() {
        // 携带装入失败原因通知宿主后立即以非 0 退出码退出
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            conn.request::<_, HelloResult>(method::ZPP_HELLO, &hello),
        )
        .await;
        conn.close("动态库装入失败");
        return ExitCode::from(4);
    }

    holder.bridge.bind_connection(conn.clone());

    let hello_res: HelloResult = match conn.request(method::ZPP_HELLO, &hello).await {
        Ok(r) => r,
        Err(e) => {
            eprintln!("zpp/hello 握手失败: {e}");
            holder.shutdown_and_destroy().await;
            return ExitCode::from(5);
        }
    };

    if hello_res.protocol_version != PROTOCOL_VERSION {
        eprintln!(
            "ZPP 协议主版本不兼容: 宿主返回 {}, 本地需要 {PROTOCOL_VERSION}",
            hello_res.protocol_version
        );
        conn.close("ZPP 协议版本不兼容");
        holder.shutdown_and_destroy().await;
        return ExitCode::from(6);
    }

    conn.set_max_frame_size(hello_res.max_frame_size);
    holder
        .bridge
        .set_negotiated_limits(hello_res.initial_credit, hello_res.max_frame_size);

    tokio::select! {
        _ = wait_shutdown(&mut shutdown_rx) => {}
        _ = conn.closed() => {}
    }

    holder.shutdown_and_destroy().await;
    conn.close("子进程已完成关闭");
    ExitCode::SUCCESS
}

async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

async fn connect_transport(
    args: &HostArgs,
    preconnected_uds: PreconnectedUds,
    bridge: Arc<crate::bridge::Bridge>,
) -> Result<Connection, String> {
    match args.transport {
        TransportKind::Stdio => {
            let _ = preconnected_uds;
            let (stdin, stdout) = zpf_zpp::transport::stdio();
            Ok(Connection::spawn(
                stdin,
                stdout,
                args.codec,
                args.max_frame_size,
                bridge,
            ))
        }
        TransportKind::Uds => {
            #[cfg(unix)]
            {
                let std_stream = preconnected_uds.ok_or("UDS 未完成预连接")?;
                let stream = tokio::net::UnixStream::from_std(std_stream)
                    .map_err(|e| format!("转换异步 UnixStream 失败: {e}"))?;
                let (reader, writer) = stream.into_split();
                Ok(Connection::spawn(
                    reader,
                    writer,
                    args.codec,
                    args.max_frame_size,
                    bridge,
                ))
            }
            #[cfg(windows)]
            {
                let _ = preconnected_uds;
                let pipe_path = args.uds_path.as_deref().ok_or("缺少 --uds 命名管道路径")?;
                let (reader, writer) = zpf_zpp::transport::connect_uds(pipe_path)
                    .await
                    .map_err(|e| format!("连接 Windows 命名管道失败: {e}"))?;
                Ok(Connection::spawn(
                    reader,
                    writer,
                    args.codec,
                    args.max_frame_size,
                    bridge,
                ))
            }
            #[cfg(not(any(unix, windows)))]
            {
                let _ = (preconnected_uds, bridge);
                Err("当前平台不支持 UDS".to_string())
            }
        }
    }
}
