//! 经真实内核的 `proc`（进程外原生插件）<-> `native`（进程内原生插件）双向一致性与故障隔离集成测试。
//!
//! 复用**一行未改**的 `echo-provider` 与 `echo-consumer` cdylib，仅通过应用配置 `loader_override = "proc"`：
//! 1. [`provider_proc`]：`proc` 提供者 + `native` 消费者，完整跑通 17 项共用一致性用例；
//! 2. [`consumer_proc`]：`native` 提供者 + `proc` 消费者，完整跑通 17 项共用一致性用例；
//! 3. `dynamic_dlopen_loader_proc_cdylib`：不静态链接 `zpf_loader_proc::PLUGIN`，经 `Boot` 动态 `dlopen` 装入
//!    `zpf.loader.proc` cdylib 并驱动子进程插件完成一元调用、流调用与优雅关闭；
//! 4. `uds_transport_end_to_end_via_boot`：`[runtime.proc] transport = "uds"` 经真实 `Boot` 完成一元与流调用，
//!    并在 `shutdown` 后自动清理套接字文件；
//! 5. `sigkill_on_proc_provider_isolates_fault_and_keeps_peers_active`：对正在执行 `sleep` 的子进程发 `SIGKILL`，
//!    验证在途调用立即返回 `PluginFault`、插件进入 `Failed`、能力撤回，且其他插件保持 `Active` 正常工作。

mod common;

use std::fs;
use std::time::Duration;

use bytes::Bytes;
use common::dynamic::{library_path, loader_proc_library_path, plugin_host_bin_path, App};
use common::{build_env, cases, start_env, Mode, Options, Runtime};
use zpf_conformance::manifests::with_native_target;
use zpf_conformance::DriverFactory;
use zpf_kernel::boot::HOST_TARGET;
use zpf_kernel::error::ErrorCode;
use zpf_kernel::instance::Codec;
use zpf_kernel::router::{BindMode, InvokeOpts};
use zpf_kernel::state::PluginState;
use zpf_kernel::stream::Frame;

macro_rules! proc_cases {
    ($mod_name:ident, $opts:expr, $(($name:ident, $with_fn:ident)),+ $(,)?) => {
        mod $mod_name {
            use super::*;

            $(
                #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
                async fn $name() {
                    cases::$with_fn(Mode::Dynamic, $opts).await;
                }
            )+
        }
    };
}

proc_cases!(
    provider_proc,
    Options::default().with_provider(Runtime::Proc),
    (case_unary_roundtrip, case_unary_roundtrip_with),
    (
        case_stream_and_backpressure,
        case_stream_and_backpressure_with
    ),
    (case_cancel, case_cancel_with),
    (case_deadline_unary, case_deadline_unary_with),
    (case_deadline_stream, case_deadline_stream_with),
    (
        case_deadline_propagates_downstream,
        case_deadline_propagates_downstream_with
    ),
    (case_rebindable_rebinding, case_rebindable_rebinding_with),
    (case_acl_denied, case_acl_denied_with),
    (case_panic_isolation, case_panic_isolation_with),
    (case_lifecycle_order, case_lifecycle_order_with),
    (case_whoami_metadata, case_whoami_metadata_with),
    (
        case_i4_downstream_fault_is_unavailable,
        case_i4_downstream_fault_is_unavailable_with
    ),
    (case_shutdown, case_shutdown_with),
    (
        case_object_reply_invoke_and_release,
        case_object_reply_invoke_and_release_with
    ),
    (case_object_borrow, case_object_borrow_with),
    (case_object_own_transfer, case_object_own_transfer_with),
    (case_object_provider_gone, case_object_provider_gone_with),
);

proc_cases!(
    consumer_proc,
    Options::default().with_consumer(Runtime::Proc),
    (case_unary_roundtrip, case_unary_roundtrip_with),
    (
        case_stream_and_backpressure,
        case_stream_and_backpressure_with
    ),
    (case_cancel, case_cancel_with),
    (case_deadline_unary, case_deadline_unary_with),
    (case_deadline_stream, case_deadline_stream_with),
    (
        case_deadline_propagates_downstream,
        case_deadline_propagates_downstream_with
    ),
    (case_rebindable_rebinding, case_rebindable_rebinding_with),
    (case_acl_denied, case_acl_denied_with),
    (case_panic_isolation, case_panic_isolation_with),
    (case_lifecycle_order, case_lifecycle_order_with),
    (case_whoami_metadata, case_whoami_metadata_with),
    (
        case_i4_downstream_fault_is_unavailable,
        case_i4_downstream_fault_is_unavailable_with
    ),
    (case_shutdown, case_shutdown_with),
    (
        case_object_reply_invoke_and_release,
        case_object_reply_invoke_and_release_with
    ),
    (case_object_borrow, case_object_borrow_with),
    (case_object_own_transfer, case_object_own_transfer_with),
    (case_object_provider_gone, case_object_provider_gone_with),
);

/// 动态 `dlopen` 装入 `zpf.loader.proc`（开启 `zpf_export` 的 cdylib），驱动 `proc` 插件完成一元与流调用并干净卸载。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dynamic_dlopen_loader_proc_cdylib() {
    let app = App::new();
    let loader_lib = loader_proc_library_path();
    let provider_lib = library_path("echo-provider");
    let consumer_lib = library_path("echo-consumer");
    let host_bin = plugin_host_bin_path();

    app.install("loader-proc", zpf_loader_proc::PLUGIN.manifest, &loader_lib);
    app.install("echo", echo_provider::PLUGIN.manifest, &provider_lib);
    app.install("consumer", echo_consumer::PLUGIN.manifest, &consumer_lib);

    app.write_profile_entries(
        &[
            (
                "zpf.loader.proc",
                format!("{{ version = \"^1\", config = {{ host_bin = {host_bin:?} }} }}"),
            ),
            (
                "test.echo",
                "{ version = \"^1\", loader_override = \"proc\" }".to_string(),
            ),
            ("test.consumer", "{ version = \"^1\" }".to_string()),
        ],
        None,
    );

    // 不调用 `.static_plugin(...)`，完全由 Boot 从目录动态 dlopen 加载 `zpf.loader.proc`
    let builder = app
        .boot()
        .into_builder()
        .expect("动态 Boot zpf.loader.proc 失败");
    let env = start_env(Mode::Dynamic, builder, DriverFactory::new(), Some(app)).await;

    assert_eq!(
        env.call_text(env.relay, "ping", b"dynamic-loader").await,
        "test.echo:dynamic-loader"
    );

    let stream_end = env
        .host()
        .open_stream(
            env.echo,
            "count",
            Bytes::from_static(b"3"),
            Codec::Raw,
            InvokeOpts::default(),
        )
        .await
        .expect("打开 count 流失败");
    let mut rx = stream_end.rx;
    let mut got = Vec::new();
    while let Some(frame) = rx.recv().await {
        match frame {
            Frame::Data(d) => got.push(String::from_utf8(d.to_vec()).unwrap()),
            Frame::End => break,
            Frame::Error(e) => panic!("流错误: {e}"),
        }
    }
    assert_eq!(got, vec!["0", "1", "2"]);
    drop(stream_end.tx);
    drop(rx);

    env.wait_idle().await;
    env.finish().await;
}

/// `[runtime.proc] transport = "uds"` 经真实 `Boot` 完成端到端一元与流调用，并在内核 `shutdown` 后清理套接字文件。
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uds_transport_end_to_end_via_boot() {
    let app = App::new();
    let provider_lib = library_path("echo-provider");
    let consumer_lib = library_path("echo-consumer");
    let host_bin = plugin_host_bin_path();

    // 在 echo 清单末尾附加 `[runtime.proc] transport = "uds"`
    let file_name = provider_lib.file_name().unwrap().to_string_lossy();
    let base_manifest = with_native_target(
        echo_provider::PLUGIN.manifest,
        HOST_TARGET,
        &format!("artifacts/{file_name}"),
    );
    let uds_manifest = format!("{base_manifest}\n[runtime.proc]\ntransport = \"uds\"\n");
    let echo_root = app.install_manifest("echo", &uds_manifest);
    fs::create_dir_all(echo_root.join("artifacts")).unwrap();
    fs::copy(&provider_lib, echo_root.join("artifacts").join(&*file_name)).unwrap();

    app.install("consumer", echo_consumer::PLUGIN.manifest, &consumer_lib);
    app.write_profile_entries(
        &[
            (
                "zpf.loader.proc",
                format!("{{ version = \"^1\", config = {{ host_bin = {host_bin:?} }} }}"),
            ),
            (
                "test.echo",
                "{ version = \"^1\", loader_override = \"proc\" }".to_string(),
            ),
            ("test.consumer", "{ version = \"^1\" }".to_string()),
        ],
        None,
    );

    let run_dir = app.path().join(".zpf/run");
    let builder = app
        .boot()
        .static_plugin(&zpf_loader_proc::PLUGIN)
        .into_builder()
        .expect("Boot UDS 配置失败");
    let env = start_env(Mode::Dynamic, builder, DriverFactory::new(), Some(app)).await;

    assert!(run_dir.is_dir(), "$DATA/run 目录应当已建立");
    assert_eq!(
        fs::read_dir(&run_dir).unwrap().count(),
        1,
        "运行期间应有 1 个 UDS 套接字"
    );

    assert_eq!(
        env.call_text(env.relay, "ping", b"uds-e2e").await,
        "test.echo:uds-e2e"
    );

    let mut stream_end = env
        .host()
        .open_stream(
            env.echo,
            "echo",
            Bytes::new(),
            Codec::Raw,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    stream_end
        .tx
        .send(Frame::Data(Bytes::from_static(b"hello-uds-stream")))
        .await
        .unwrap();
    stream_end.tx.send(Frame::End).await.unwrap();

    let mut rx = stream_end.rx;
    let first = rx.recv().await.unwrap();
    assert_eq!(first, Frame::Data(Bytes::from_static(b"hello-uds-stream")));
    assert_eq!(rx.recv().await.unwrap(), Frame::End);
    drop(stream_end.tx);
    drop(rx);

    env.wait_idle().await;
    // 在 finish 之前保留 run_dir 路径克隆，但注意 app 在 finish 中才随 Env 析构：先手动 shutdown 检查！
    env.kernel.shutdown().await;
    assert_eq!(
        fs::read_dir(&run_dir).unwrap().count(),
        0,
        "内核 shutdown 后 UDS .sock 文件必须已被清理"
    );
}

/// 真实内核下对正在执行 `sleep` 的 `proc` 提供者子进程发 `SIGKILL`，验证故障隔离与能力撤回。
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sigkill_on_proc_provider_isolates_fault_and_keeps_peers_active() {
    let env = build_env(
        Mode::Dynamic,
        Options::default().with_provider(Runtime::Proc),
    )
    .await;

    let echo_sticky = env.bind(
        "test.echo/echo@^1",
        Some("zpf.provider=test.echo"),
        BindMode::Sticky,
    );
    let host = env.host();
    let sleep_task = tokio::spawn(async move {
        host.invoke(
            echo_sticky,
            "sleep",
            Bytes::from_static(b"600000"),
            Codec::Raw,
            InvokeOpts::default(),
        )
        .await
    });

    // 等待 sleep 真正进入子进程插件处理函数
    for _ in 0..80 {
        if env.counter(env.echo, "started_count").await == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let echo_data_dir = env.app_path().join(".zpf/plugins/test.echo");
    let pid = zpf_loader_proc::child_pid_for_data_dir(&echo_data_dir)
        .expect("应能按唯一数据目录查询到当前内核的 test.echo 子进程 PID");
    #[cfg(unix)]
    unsafe {
        libc::kill(pid as i32, libc::SIGKILL);
    }
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("taskkill")
            .args(["/F", "/PID", &pid.to_string()])
            .status();
    }

    let err = tokio::time::timeout(Duration::from_secs(5), sleep_task)
        .await
        .expect("SIGKILL 后在途调用未及时返回")
        .unwrap()
        .expect_err("被强杀子进程的在途调用应失败");
    assert_eq!(err.code, ErrorCode::PluginFault, "{err}");

    env.wait_state("test.echo", PluginState::Failed).await;
    assert!(
        env.kernel
            .registry()
            .list()
            .iter()
            .all(|e| e.plugin.name != "test.echo"),
        "崩溃进入 Failed 的 proc 插件能力应当已从注册表撤回"
    );

    // 消费者与驱动插件不受牵连，保持 Active 且健康响应
    assert_eq!(env.state("test.consumer"), PluginState::Active);
    assert_eq!(env.state("test.driver"), PluginState::Active);
    let check = env.call_text(env.relay, "self-check", b"").await;
    assert!(check.starts_with("consumer:ok"), "{check}");

    env.finish().await;
}
