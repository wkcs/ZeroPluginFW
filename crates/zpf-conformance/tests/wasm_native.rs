//! 经内核的 wasm <-> native 双向一致性测试。
//!
//! 静态链接 `zpf_loader_wasm::PLUGIN`，由 `Boot` 读取临时应用配置装入 wasm 组件与 native 插件：
//!
//! - [`provider_wasm`]：提供者（`test.echo` 及可选的 `test.echo2`）为 wasm 组件，消费者为 native；
//! - [`consumer_wasm`]：提供者为 native，消费者（`test.consumer`）为 wasm 组件。
//!
//! 两个方向都完整运行 `tests/common/cases.rs` 里的全部 17 个用例。

mod common;

use common::{cases, Mode, Options, Runtime};

macro_rules! wasm_cases {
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

wasm_cases!(
    provider_wasm,
    Options::default().with_provider(Runtime::Wasm),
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

wasm_cases!(
    consumer_wasm,
    Options::default().with_consumer(Runtime::Wasm),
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

/// spec 4.3：单实例 wasm 插件经内核发生自调用重入（`driver -> consumer -> echo -> echo`）时，
/// 加载器按 `ZHostApi.plugin_id` 与入站 `ZCall.origin` 判定重入，立即返回可重试的 `Unavailable`，
/// 不排入死锁队列，且插件自身保持健康。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wasm_provider_self_reentry_returns_unavailable_without_deadlock() {
    use common::build_env;
    use zpf_kernel::error::ErrorCode;
    use zpf_kernel::state::PluginState;

    let env = build_env(
        Mode::Dynamic,
        Options::default().with_provider(Runtime::Wasm),
    )
    .await;
    let id: u64 = env
        .call_text(env.relay, "obj-make", b"self:77")
        .await
        .parse()
        .expect("obj-make 返回句柄编号");
    assert!(id > 0);

    // 没有装入 test.echo2，consumer 的 obj-borrow-probe 回退打到 test.echo 自身；
    // test.echo 在持有 Store 锁期间回调自己名下的对象，触发自调用重入。
    let err = env
        .call(env.relay, "obj-borrow-probe", b"self")
        .await
        .expect_err("单实例 wasm 自调用重入必须被拒绝");
    assert_eq!(err.code, ErrorCode::Unavailable, "{err}");
    assert!(err.retryable, "{err}");
    assert_eq!(env.state("test.echo"), PluginState::Active);
    assert_eq!(env.state("test.consumer"), PluginState::Active);
    assert_eq!(
        env.call_text(env.echo, "echo", b"alive").await,
        "test.echo:alive"
    );
    assert_eq!(
        env.call_text(env.relay, "obj-drop", b"self").await,
        "dropped"
    );

    env.wait_idle().await;
    env.finish().await;
}

/// spec 6.1 & 9.1：清单声明了 `process.spawn`（哪怕列表为空）的 wasm 插件在内核清单校验阶段失败，
/// 经 `Boot` 启动后插件状态为 `Failed`，原因指明不支持 `process.spawn`。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wasm_manifest_with_process_spawn_fails_during_boot() {
    use common::dynamic::{wasi_probe_wasm_path, App};
    use zpf_conformance::manifests::PUBLISHER;
    use zpf_kernel::state::PluginState;

    let app = App::new();
    let manifest = format!(
        "schema = 1\n\n[plugin]\nname = \"test.bad-spawn\"\nversion = \"1.0.0\"\n\
         publisher = \"{PUBLISHER}\"\n\n[runtime]\nloader = \"wasm\"\n\
         entry = \"artifacts/wasi_probe_wasm.wasm\"\n\n[permissions]\n\"process.spawn\" = []\n"
    );
    app.install_wasm("bad-spawn", &manifest, wasi_probe_wasm_path());
    app.write_profile(&["zpf.loader.wasm", "test.bad-spawn"], None);

    let kernel = app
        .boot()
        .static_plugin(&zpf_loader_wasm::PLUGIN)
        .into_builder()
        .expect("Boot 解析配置")
        .build()
        .expect("构建内核");
    kernel.start().await.expect("启动内核");

    let status = kernel
        .status()
        .into_iter()
        .find(|s| s.name == "test.bad-spawn")
        .expect("应能查到 test.bad-spawn 的状态");
    assert_eq!(status.state, PluginState::Failed, "{status:?}");
    let reason = status.reason.unwrap_or_default();
    assert!(reason.contains("process.spawn"), "{reason}");

    kernel.shutdown().await;
}

/// spec 6.1、6.2 & 9.1：真实内核 `Boot` 计算清单 `[permissions]` 与应用配置 `[grants]` 的交集，
/// 传入 `zpf-loader-wasm` 后强制执行预打开目录、环境变量白名单与网络出站/监听限制。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wasm_plugin_enforces_effective_permissions_end_to_end() {
    use std::fs;

    use bytes::Bytes;
    use common::dynamic::{wasi_probe_wasm_path, App};
    use zpf_conformance::manifests::PUBLISHER;
    use zpf_conformance::DriverFactory;
    use zpf_kernel::error::ErrorCode;
    use zpf_kernel::instance::Codec;
    use zpf_kernel::router::{BindMode, InvokeOpts};
    use zpf_kernel::state::PluginState;

    // 使用 Cargo 启动测试进程前已设置的只读宿主环境变量，避免多线程 set_var 竞态
    let host_pkg = std::env::var("CARGO_PKG_NAME").expect("宿主应存在 CARGO_PKG_NAME");
    let host_manifest_dir =
        std::env::var("CARGO_MANIFEST_DIR").expect("宿主应存在 CARGO_MANIFEST_DIR");
    let host_cargo = std::env::var("CARGO").expect("宿主应存在 CARGO");
    assert!(!host_pkg.is_empty() && !host_manifest_dir.is_empty() && !host_cargo.is_empty());

    let app = App::new();
    let ro_granted = app.path().join("granted-ro");
    let ro_declared_only = app.path().join("declared-only-ro");
    fs::create_dir_all(&ro_granted).unwrap();
    fs::create_dir_all(&ro_declared_only).unwrap();
    fs::write(ro_granted.join("ok.txt"), b"granted-file").unwrap();
    fs::write(ro_declared_only.join("secret.txt"), b"ungranted-file").unwrap();

    // 清单声明了两个网络目标、两个只读目录与两个宿主环境变量
    let manifest = format!(
        "schema = 1\n\n[plugin]\nname = \"test.wasi-probe\"\nversion = \"1.0.0\"\n\
         publisher = \"{PUBLISHER}\"\n\n[runtime]\nloader = \"wasm\"\n\
         entry = \"artifacts/wasi_probe_wasm.wasm\"\n\n[runtime.lifecycle]\nrestart = \"never\"\n\n\
         [contracts]\n\"test.echo\" = \"^1\"\n\n\
         [[provides]]\ninterface = \"test.echo/echo@1.0.0\"\n\n\
         [permissions]\n\
         net = [\"127.0.0.1:9\", \"127.0.0.1:10\"]\n\
         \"fs.read\" = [{ro1:?}, {ro2:?}]\n\
         env = [\"CARGO_PKG_NAME\", \"CARGO_MANIFEST_DIR\"]\n",
        ro1 = ro_granted.display().to_string(),
        ro2 = ro_declared_only.display().to_string(),
    );
    app.install_wasm("wasi-probe", &manifest, wasi_probe_wasm_path());

    // 应用配置 [grants] 只授予其中一个网络目标、一个只读目录与一个环境变量
    let profile = format!(
        "schema = 1\n\n[app]\nname = \"conformance-wasi\"\n\n\
         [publishers]\nzero = {{ key = \"{PUBLISHER}\" }}\n\n\
         [sources]\ncatalogs = [\"dir:./plugins\"]\n\n\
         [plugins]\n\
         \"zpf.loader.wasm\" = {{ version = \"^1\" }}\n\
         \"test.wasi-probe\" = {{ version = \"^1\" }}\n\n\
         [grants.\"test.wasi-probe\"]\n\
         net = [\"127.0.0.1:9\"]\n\
         \"fs.read\" = [{ro1:?}]\n\
         env = [\"CARGO_PKG_NAME\"]\n",
        ro1 = ro_granted.display().to_string(),
    );
    fs::write(app.profile_path(), profile).unwrap();

    let driver = DriverFactory::new();
    let kernel = app
        .boot()
        .static_plugin(&zpf_loader_wasm::PLUGIN)
        .into_builder()
        .expect("Boot 成功")
        .plugin(driver.spec())
        .build()
        .expect("构建内核");
    kernel.start().await.expect("启动内核");

    for st in kernel.status() {
        assert_eq!(st.state, PluginState::Active, "{st:?}");
    }

    let host = driver.host();
    let probe = host
        .lookup_one("test.echo/echo@^1", None, BindMode::Rebindable)
        .expect("查找探针服务");
    let invoke = |method: &str, payload: &[u8]| {
        let host = host.clone();
        let method = method.to_string();
        let payload = Bytes::copy_from_slice(payload);
        async move {
            host.invoke(probe, &method, payload, Codec::Raw, InvokeOpts::default())
                .await
        }
    };

    // 1. 声明且授予的只读目录可读但不可写；声明但未授予的目录不可读
    let ok_read = invoke(
        "read-file",
        ro_granted.join("ok.txt").to_str().unwrap().as_bytes(),
    )
    .await
    .expect("读取已授予只读目录中的文件");
    assert_eq!(&ok_read.payload[..], b"granted-file");

    let ro_write_err = invoke(
        "write-file",
        format!("{}\nnope", ro_granted.join("write.txt").display()).as_bytes(),
    )
    .await
    .expect_err("向只读目录写入必须被拒绝");
    assert_eq!(ro_write_err.code, ErrorCode::PermissionDenied);

    let ungranted_read_err = invoke(
        "read-file",
        ro_declared_only
            .join("secret.txt")
            .to_str()
            .unwrap()
            .as_bytes(),
    )
    .await
    .expect_err("读取未在 [grants] 授予的目录必须被拒绝");
    assert_eq!(ungranted_read_err.code, ErrorCode::PermissionDenied);

    // 2. 默认 $PLUGIN_DATA（<app>/.zpf/plugins/test.wasi-probe）自动创建且可读写
    let plugin_data_file = app
        .path()
        .join(".zpf/plugins/test.wasi-probe/roundtrip.txt");
    invoke(
        "write-file",
        format!("{}\ne2e-data", plugin_data_file.display()).as_bytes(),
    )
    .await
    .expect("写入 $PLUGIN_DATA 应成功");
    let pd_back = invoke("read-file", plugin_data_file.to_str().unwrap().as_bytes())
        .await
        .expect("读回 $PLUGIN_DATA 应成功");
    assert_eq!(&pd_back.payload[..], b"e2e-data");

    // 3. 环境变量：只有声明 ∩ 授予的宿主变量可读
    let granted_env = invoke("read-env", b"CARGO_PKG_NAME")
        .await
        .expect("read-env");
    assert_eq!(&granted_env.payload[..], host_pkg.as_bytes());

    for blocked_key in ["CARGO_MANIFEST_DIR", "CARGO"] {
        let blocked = invoke("read-env", blocked_key.as_bytes())
            .await
            .expect("read-env");
        assert!(
            blocked.payload.is_empty(),
            "宿主环境变量 {blocked_key} 不应暴露给 guest"
        );
    }

    // 4. 网络：授予的 127.0.0.1:9 到达连接层返回 refused；未授予的 127.0.0.1:10 与 bind 返回 denied
    let conn_refused = invoke("connect", b"127.0.0.1:9")
        .await
        .expect_err("连接未监听端口应返回错误");
    assert_eq!(conn_refused.code, ErrorCode::Unavailable, "{conn_refused}");
    assert!(
        conn_refused.message.starts_with("refused:"),
        "{conn_refused}"
    );

    let conn_denied = invoke("connect", b"127.0.0.1:10")
        .await
        .expect_err("连接未授予端口必须被权限拦截");
    assert_eq!(
        conn_denied.code,
        ErrorCode::PermissionDenied,
        "{conn_denied}"
    );
    assert!(conn_denied.message.starts_with("denied:"), "{conn_denied}");

    let http_allowed = invoke("http-get", b"http://127.0.0.1:9/")
        .await
        .expect_err("允许名单内的未监听 HTTP 端口应到达连接层");
    assert_eq!(http_allowed.code, ErrorCode::Unavailable, "{http_allowed}");
    assert!(
        http_allowed.message.starts_with("refused:"),
        "{http_allowed}"
    );

    let http_denied = invoke("http-get", b"http://evil.invalid:80/")
        .await
        .expect_err("未授权 HTTP 请求必须被拦截");
    assert_eq!(
        http_denied.code,
        ErrorCode::PermissionDenied,
        "{http_denied}"
    );
    assert!(http_denied.message.starts_with("denied:"), "{http_denied}");

    let bind_denied = invoke("bind", b"").await.expect_err("bind 必须被拒绝");
    assert_eq!(
        bind_denied.code,
        ErrorCode::PermissionDenied,
        "{bind_denied}"
    );
    assert!(bind_denied.message.starts_with("denied:"), "{bind_denied}");

    let _ = host.release(probe);
    kernel.shutdown().await;
}

/// 回归测试：当清单与 `[grants]` 显式把 `$PLUGIN_DATA` 写在其他目录之前
/// （`"fs.write" = ["$PLUGIN_DATA", "$WORKSPACE/extra"]`）时：
/// 1. 首次启动（`<workspace>/extra` 已存在、`$PLUGIN_DATA` 尚未创建）应成功装入并能读写两者；
/// 2. 当 `$PLUGIN_DATA` 已存在但 `<workspace>/missing-extra` 不存在时，插件进入 `Failed`，
///    且绝不会把 `<workspace>/missing-extra` 误当成 `$PLUGIN_DATA` 自动创建出来。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wasm_plugin_explicit_plugin_data_before_extra_write_dir_honors_invariant() {
    use std::fs;

    use bytes::Bytes;
    use common::dynamic::{wasi_probe_wasm_path, App};
    use zpf_conformance::manifests::PUBLISHER;
    use zpf_conformance::DriverFactory;
    use zpf_kernel::instance::Codec;
    use zpf_kernel::router::{BindMode, InvokeOpts};
    use zpf_kernel::state::PluginState;

    // 场景 A：<workspace>/extra 存在，$PLUGIN_DATA 尚未创建 -> 首次启动必须成功且两者均可读写
    {
        let app = App::new();
        let extra_dir = app.path().join("extra");
        fs::create_dir_all(&extra_dir).unwrap();
        let plugin_data_dir = app.path().join(".zpf/plugins/test.wasi-probe");
        assert!(!plugin_data_dir.exists(), "启动前 $PLUGIN_DATA 尚未创建");

        let manifest = format!(
            "schema = 1\n\n[plugin]\nname = \"test.wasi-probe\"\nversion = \"1.0.0\"\n\
             publisher = \"{PUBLISHER}\"\n\n[runtime]\nloader = \"wasm\"\n\
             entry = \"artifacts/wasi_probe_wasm.wasm\"\n\n[runtime.lifecycle]\nrestart = \"never\"\n\n\
             [contracts]\n\"test.echo\" = \"^1\"\n\n\
             [[provides]]\ninterface = \"test.echo/echo@1.0.0\"\n\n\
             [permissions]\n\
             \"fs.read\" = [\"$PLUGIN_DATA\", \"$WORKSPACE/extra\"]\n\
             \"fs.write\" = [\"$PLUGIN_DATA\", \"$WORKSPACE/extra\"]\n"
        );
        app.install_wasm("wasi-probe", &manifest, wasi_probe_wasm_path());

        let profile = format!(
            "schema = 1\n\n[app]\nname = \"conformance-wasi-order\"\n\n\
             [publishers]\nzero = {{ key = \"{PUBLISHER}\" }}\n\n\
             [sources]\ncatalogs = [\"dir:./plugins\"]\n\n\
             [plugins]\n\
             \"zpf.loader.wasm\" = {{ version = \"^1\" }}\n\
             \"test.wasi-probe\" = {{ version = \"^1\" }}\n\n\
             [grants.\"test.wasi-probe\"]\n\
             \"fs.read\" = [\"$PLUGIN_DATA\", \"$WORKSPACE/extra\"]\n\
             \"fs.write\" = [\"$PLUGIN_DATA\", \"$WORKSPACE/extra\"]\n"
        );
        fs::write(app.profile_path(), profile).unwrap();

        let driver = DriverFactory::new();
        let kernel = app
            .boot()
            .static_plugin(&zpf_loader_wasm::PLUGIN)
            .into_builder()
            .expect("Boot 成功")
            .plugin(driver.spec())
            .build()
            .expect("构建内核");
        kernel.start().await.expect("启动内核");

        for st in kernel.status() {
            assert_eq!(
                st.state,
                PluginState::Active,
                "显式声明 $PLUGIN_DATA 在前时首次启动不应失败: {st:?}"
            );
        }
        assert!(plugin_data_dir.is_dir(), "$PLUGIN_DATA 应被自动创建");

        let host = driver.host();
        let probe = host
            .lookup_one("test.echo/echo@^1", None, BindMode::Rebindable)
            .expect("查找探针服务");

        for (target_file, content) in [
            (plugin_data_dir.join("pd.txt"), "in-plugin-data"),
            (extra_dir.join("ex.txt"), "in-workspace-extra"),
        ] {
            let write_arg = format!("{}\n{content}", target_file.display());
            host.invoke(
                probe,
                "write-file",
                Bytes::from(write_arg),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await
            .expect("写入已授权目录应成功");
            let reply = host
                .invoke(
                    probe,
                    "read-file",
                    Bytes::from(target_file.display().to_string()),
                    Codec::Raw,
                    InvokeOpts::default(),
                )
                .await
                .expect("读回已写入文件应成功");
            assert_eq!(&reply.payload[..], content.as_bytes());
        }

        let _ = host.release(probe);
        kernel.shutdown().await;
    }

    // 场景 B：$PLUGIN_DATA 已存在，但 <workspace>/missing-extra 不存在 -> 插件必须 Failed 且不得创建缺失目录
    {
        let app = App::new();
        let plugin_data_dir = app.path().join(".zpf/plugins/test.wasi-probe");
        fs::create_dir_all(&plugin_data_dir).unwrap();
        let missing_extra = app.path().join("missing-extra");
        assert!(!missing_extra.exists());

        let manifest = format!(
            "schema = 1\n\n[plugin]\nname = \"test.wasi-probe\"\nversion = \"1.0.0\"\n\
             publisher = \"{PUBLISHER}\"\n\n[runtime]\nloader = \"wasm\"\n\
             entry = \"artifacts/wasi_probe_wasm.wasm\"\n\n[runtime.lifecycle]\nrestart = \"never\"\n\n\
             [contracts]\n\"test.echo\" = \"^1\"\n\n\
             [[provides]]\ninterface = \"test.echo/echo@1.0.0\"\n\n\
             [permissions]\n\
             \"fs.write\" = [\"$PLUGIN_DATA\", \"$WORKSPACE/missing-extra\"]\n"
        );
        app.install_wasm("wasi-probe", &manifest, wasi_probe_wasm_path());

        let profile = format!(
            "schema = 1\n\n[app]\nname = \"conformance-wasi-missing-extra\"\n\n\
             [publishers]\nzero = {{ key = \"{PUBLISHER}\" }}\n\n\
             [sources]\ncatalogs = [\"dir:./plugins\"]\n\n\
             [plugins]\n\
             \"zpf.loader.wasm\" = {{ version = \"^1\" }}\n\
             \"test.wasi-probe\" = {{ version = \"^1\" }}\n\n\
             [grants.\"test.wasi-probe\"]\n\
             \"fs.write\" = [\"$PLUGIN_DATA\", \"$WORKSPACE/missing-extra\"]\n"
        );
        fs::write(app.profile_path(), profile).unwrap();

        let kernel = app
            .boot()
            .static_plugin(&zpf_loader_wasm::PLUGIN)
            .into_builder()
            .expect("Boot 成功")
            .build()
            .expect("构建内核");
        kernel.start().await.expect("启动内核");

        let status = kernel
            .status()
            .into_iter()
            .find(|s| s.name == "test.wasi-probe")
            .expect("应能找到 test.wasi-probe");
        assert_eq!(
            status.state,
            PluginState::Failed,
            "缺失的非 $PLUGIN_DATA 目录必须使插件装入失败: {status:?}"
        );
        assert!(
            !missing_extra.exists(),
            "加载器绝不能把排在后面的非 $PLUGIN_DATA 缺失目录自动创建出来"
        );

        kernel.shutdown().await;
    }
}

/// spec 4.1、7 & 9.1：`concurrency = "pooled"` 且 `pool_size = 2` 的 wasm 插件经真实 `Boot` 启动，
/// 两个调用同时进入不同 guest 实例挂起在宿主函数上，测试观察到两段执行真实重叠（不互等返回以免死锁），
/// 且两个调用都成功完成；同时验证池内多实例在内核注册表中只发布单条能力记录。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wasm_pooled_plugin_executes_concurrent_calls_with_overlapping_intervals() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use async_trait::async_trait;
    use bytes::Bytes;
    use common::dynamic::{wasi_probe_wasm_path, App};
    use tokio::sync::Notify;
    use zpf_conformance::manifests::{driver_manifest, PUBLISHER};
    use zpf_kernel::error::{ErrorCode, Result, ZpfError};
    use zpf_kernel::host::{HostCtx, PluginFactory};
    use zpf_kernel::instance::{Call, Codec, Instance, Reply};
    use zpf_kernel::kernel::PluginSpec;
    use zpf_kernel::manifest::Manifest;
    use zpf_kernel::router::{BindMode, InvokeOpts};
    use zpf_kernel::state::PluginState;
    use zpf_kernel::stream::StreamEnd;

    #[derive(Default)]
    struct OverlapProbe {
        host: Mutex<Option<HostCtx>>,
        in_flight: AtomicUsize,
        max_in_flight: AtomicUsize,
        entered_payloads: Mutex<Vec<String>>,
        entered_notify: Notify,
        release_notify: Notify,
    }

    struct OverlapProbeInstance {
        probe: Arc<OverlapProbe>,
        host: HostCtx,
    }

    struct OverlapProbeFactory(Arc<OverlapProbe>);

    #[async_trait]
    impl PluginFactory for OverlapProbeFactory {
        async fn create(&self, host: HostCtx) -> Result<Arc<dyn Instance>> {
            *self.0.host.lock().unwrap() = Some(host.clone());
            Ok(Arc::new(OverlapProbeInstance {
                probe: Arc::clone(&self.0),
                host,
            }))
        }
    }

    #[async_trait]
    impl Instance for OverlapProbeInstance {
        async fn init(&self, _config: Bytes) -> Result<()> {
            self.host.register("test.driver/probe@1.0.0", &[])?;
            Ok(())
        }

        async fn start(&self) -> Result<()> {
            Ok(())
        }

        async fn stop(&self) -> Result<()> {
            Ok(())
        }

        async fn invoke(&self, call: Call) -> Result<Reply> {
            if call.object_id == 0 && call.method == "park" {
                let text = String::from_utf8_lossy(&call.payload).into_owned();
                let released = self.probe.release_notify.notified();
                tokio::pin!(released);
                released.as_mut().enable();

                let cur = self.probe.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                self.probe.max_in_flight.fetch_max(cur, Ordering::SeqCst);
                self.probe.entered_payloads.lock().unwrap().push(text);
                self.probe.entered_notify.notify_waiters();

                // 带上限等待：即使退化为 serial 也不会把测试写成死锁
                let _ = tokio::time::timeout(Duration::from_secs(2), &mut released).await;
                self.probe.in_flight.fetch_sub(1, Ordering::SeqCst);
                return Ok(Reply {
                    payload: Bytes::from_static(b"released"),
                    codec: Codec::Raw,
                    handles: Vec::new(),
                });
            }
            Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                format!("未知方法 `{}`", call.method),
            ))
        }

        async fn open_stream(&self, _call: Call, _end: StreamEnd) -> Result<()> {
            Err(ZpfError::new(ErrorCode::InvalidArgument, "不支持流"))
        }
    }

    let app = App::new();
    let manifest = format!(
        "schema = 1\n\n[plugin]\nname = \"test.pooled-probe\"\nversion = \"1.0.0\"\n\
         publisher = \"{PUBLISHER}\"\n\n[runtime]\nloader = \"wasm\"\n\
         entry = \"artifacts/wasi_probe_wasm.wasm\"\n\n\
         [runtime.wasm]\nconcurrency = \"pooled\"\npool_size = 2\n\n\
         [contracts]\n\"test.echo\" = \"^1\"\n\"test.driver\" = \"^1\"\n\n\
         [[provides]]\ninterface = \"test.echo/echo@1.0.0\"\n\n\
         [[requires]]\ninterface = \"test.driver/probe@^1\"\nwhen = \"lazy\"\n"
    );
    app.install_wasm("pooled-probe", &manifest, wasi_probe_wasm_path());
    app.write_profile(&["zpf.loader.wasm", "test.pooled-probe"], None);

    let probe = Arc::new(OverlapProbe::default());
    let driver_spec = PluginSpec::new(
        Manifest::parse(&driver_manifest(), "<overlap-driver>").unwrap(),
        Arc::new(OverlapProbeFactory(Arc::clone(&probe))),
    );

    let kernel = app
        .boot()
        .static_plugin(&zpf_loader_wasm::PLUGIN)
        .into_builder()
        .expect("Boot 成功")
        .plugin(driver_spec)
        .build()
        .expect("构建内核");
    kernel.start().await.expect("启动内核");

    for st in kernel.status() {
        assert_eq!(st.state, PluginState::Active, "{st:?}");
    }

    let host = probe.host.lock().unwrap().clone().expect("驱动已创建");
    // 池内 2 个实例在 init 中注册同一接口时，内核注册表中只应发布 1 条提供者记录
    let all = host
        .lookup_all("test.echo/echo@^1", None)
        .expect("lookup_all");
    assert_eq!(all.members().len(), 1, "pooled 插件只应发布单条注册表记录");

    let target = host
        .lookup_one("test.echo/echo@^1", None, BindMode::Rebindable)
        .expect("lookup_one");

    let h1 = {
        let host = host.clone();
        tokio::spawn(async move {
            host.invoke(
                target,
                "park-invoke",
                Bytes::from_static(b"e2e-1"),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await
        })
    };
    let h2 = {
        let host = host.clone();
        tokio::spawn(async move {
            host.invoke(
                target,
                "park-invoke",
                Bytes::from_static(b"e2e-2"),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await
        })
    };

    // 等待两笔调用同时挂在宿主回调里（超时 600ms，不自旋、不死锁）
    let wait_both = tokio::time::timeout(Duration::from_millis(600), async {
        loop {
            let waiter = probe.entered_notify.notified();
            tokio::pin!(waiter);
            waiter.as_mut().enable();
            if probe.in_flight.load(Ordering::SeqCst) >= 2 {
                break;
            }
            waiter.await;
        }
    })
    .await;

    let observed_max = probe.max_in_flight.load(Ordering::SeqCst);
    probe.release_notify.notify_waiters();

    let r1 = h1.await.expect("任务 1 完成").expect("调用 1 成功");
    let r2 = h2.await.expect("任务 2 完成").expect("调用 2 成功");

    assert!(
        wait_both.is_ok(),
        "pooled(pool_size=2) 两笔调用应在超时前同时进入宿主回调，max_in_flight={observed_max}, entered={:?}",
        probe.entered_payloads.lock().unwrap()
    );
    assert_eq!(observed_max, 2);
    assert_eq!(&r1.payload[..], b"e2e-1:seq=1:released");
    assert_eq!(&r2.payload[..], b"e2e-2:seq=1:released");

    let _ = host.release(target);
    kernel.shutdown().await;
}

/// spec 7 & 9.1：清单同时配置 `upgrade = "stateful"` 与 `[runtime.wasm] concurrency = "pooled"` 时，
/// 经真实 `Boot` 启动后装入失败，插件进入 `Failed` 状态。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasm_stateful_upgrade_with_pooled_concurrency_fails_during_boot() {
    use common::dynamic::{wasi_probe_wasm_path, App};
    use zpf_conformance::manifests::PUBLISHER;
    use zpf_kernel::state::PluginState;

    let app = App::new();
    let manifest = format!(
        "schema = 1\n\n[plugin]\nname = \"test.stateful-pooled\"\nversion = \"1.0.0\"\n\
         publisher = \"{PUBLISHER}\"\n\n[runtime]\nloader = \"wasm\"\n\
         entry = \"artifacts/wasi_probe_wasm.wasm\"\n\n\
         [runtime.lifecycle]\nupgrade = \"stateful\"\n\n\
         [runtime.wasm]\nconcurrency = \"pooled\"\npool_size = 2\n\n\
         [contracts]\n\"test.echo\" = \"^1\"\n\n\
         [[provides]]\ninterface = \"test.echo/echo@1.0.0\"\n"
    );
    app.install_wasm("stateful-pooled", &manifest, wasi_probe_wasm_path());
    app.write_profile(&["zpf.loader.wasm", "test.stateful-pooled"], None);

    let kernel = app
        .boot()
        .static_plugin(&zpf_loader_wasm::PLUGIN)
        .into_builder()
        .expect("Boot 解析清单成功")
        .build()
        .expect("构建内核成功");
    kernel.start().await.expect("启动内核完成");

    let status = kernel
        .status()
        .into_iter()
        .find(|s| s.name == "test.stateful-pooled")
        .expect("应能查到 test.stateful-pooled 的状态");
    assert_eq!(status.state, PluginState::Failed, "{status:?}");
    let reason = status.reason.unwrap_or_default();
    assert!(
        reason.contains("InvalidArgument") || reason.contains("load 失败"),
        "失败原因应指明装入参数非法: {reason}"
    );

    kernel.shutdown().await;
}

/// spec 7、8 & 9.1：经真实内核 `Boot` 验证 `epoch_deadline`、调用级 `deadline`、`fuel` 打断死循环后
/// 分别返回 `DeadlineExceeded` / `ResourceExhausted`（不计入连续 trap，即使 `restart = "never"` 插件仍保持 `Active`），
/// 新实例重放 `init` / `start` 后后续普通调用成功；而当换实例时 `init` 或 `start` 失败则返回 fatal `PluginFault`，
/// 内核将插件置为 `Failed`。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wasm_epoch_and_fuel_interrupt_spin_keep_plugin_active_and_fail_on_bad_rebuild() {
    use std::time::Duration;

    use bytes::Bytes;
    use common::dynamic::{wasi_probe_wasm_path, App};
    use tokio::time::Instant;
    use zpf_conformance::manifests::PUBLISHER;
    use zpf_conformance::DriverFactory;
    use zpf_kernel::error::ErrorCode;
    use zpf_kernel::instance::Codec;
    use zpf_kernel::router::{BindMode, InvokeOpts};
    use zpf_kernel::state::PluginState;
    use zpf_kernel::stream::Frame;

    // 1. epoch_deadline = "50ms"（restart = "never" 证明 epoch 替换不消耗连续 trap 配额）
    {
        let app = App::new();
        let manifest = format!(
            "schema = 1\n\n[plugin]\nname = \"test.epoch-probe\"\nversion = \"1.0.0\"\n\
             publisher = \"{PUBLISHER}\"\n\n[runtime]\nloader = \"wasm\"\n\
             entry = \"artifacts/wasi_probe_wasm.wasm\"\n\n\
             [runtime.lifecycle]\nrestart = \"never\"\n\n\
             [runtime.wasm]\nepoch_deadline = \"50ms\"\n\n\
             [contracts]\n\"test.echo\" = \"^1\"\n\n\
             [[provides]]\ninterface = \"test.echo/echo@1.0.0\"\n"
        );
        app.install_wasm("epoch-probe", &manifest, wasi_probe_wasm_path());
        app.write_profile(&["zpf.loader.wasm", "test.epoch-probe"], None);

        let driver = DriverFactory::new();
        let kernel = app
            .boot()
            .static_plugin(&zpf_loader_wasm::PLUGIN)
            .into_builder()
            .unwrap()
            .plugin(driver.spec())
            .build()
            .unwrap();
        kernel.start().await.unwrap();

        let host = driver.host();
        let svc = host
            .lookup_one("test.echo/echo@^1", None, BindMode::Rebindable)
            .unwrap();

        let err = tokio::time::timeout(
            Duration::from_secs(2),
            host.invoke(svc, "spin", Bytes::new(), Codec::Raw, InvokeOpts::default()),
        )
        .await
        .expect("epoch_deadline 应在 2s 内打断 spin")
        .expect_err("spin 应返回错误");
        assert_eq!(err.code, ErrorCode::DeadlineExceeded, "{err}");
        assert!(!err.retryable, "{err}");

        let ok = tokio::time::timeout(
            Duration::from_secs(2),
            host.invoke(
                svc,
                "slot-ping",
                Bytes::from_static(b"after-epoch"),
                Codec::Raw,
                InvokeOpts::default(),
            ),
        )
        .await
        .expect("普通调用不应卡住")
        .expect("重建后普通调用应成功");
        assert_eq!(
            String::from_utf8_lossy(&ok.payload),
            "seq=1;started=true;config=;tag=after-epoch"
        );
        let st = kernel
            .status()
            .into_iter()
            .find(|s| s.name == "test.epoch-probe")
            .unwrap();
        assert_eq!(st.state, PluginState::Active, "{st:?}");

        let _ = host.release(svc);
        kernel.shutdown().await;
    }

    // 2. 未配置 epoch_deadline，仅靠调用级 deadline（40ms）打断 spin（及入站流）并恢复
    {
        let app = App::new();
        let manifest = format!(
            "schema = 1\n\n[plugin]\nname = \"test.call-dl-probe\"\nversion = \"1.0.0\"\n\
             publisher = \"{PUBLISHER}\"\n\n[runtime]\nloader = \"wasm\"\n\
             entry = \"artifacts/wasi_probe_wasm.wasm\"\n\n\
             [runtime.lifecycle]\nrestart = \"never\"\n\n\
             [contracts]\n\"test.echo\" = \"^1\"\n\n\
             [[provides]]\ninterface = \"test.echo/echo@1.0.0\"\n"
        );
        app.install_wasm("call-dl-probe", &manifest, wasi_probe_wasm_path());
        app.write_profile(&["zpf.loader.wasm", "test.call-dl-probe"], None);

        let driver = DriverFactory::new();
        let kernel = app
            .boot()
            .static_plugin(&zpf_loader_wasm::PLUGIN)
            .into_builder()
            .unwrap()
            .plugin(driver.spec())
            .build()
            .unwrap();
        kernel.start().await.unwrap();

        let host = driver.host();
        let svc = host
            .lookup_one("test.echo/echo@^1", None, BindMode::Rebindable)
            .unwrap();

        let opts = InvokeOpts {
            deadline: Some(Instant::now() + Duration::from_millis(40)),
            ..InvokeOpts::default()
        };
        let err = tokio::time::timeout(
            Duration::from_secs(2),
            host.invoke(svc, "spin", Bytes::new(), Codec::Raw, opts),
        )
        .await
        .expect("调用级 deadline 应在 2s 内打断 spin")
        .expect_err("spin 应超时");
        assert_eq!(err.code, ErrorCode::DeadlineExceeded, "{err}");
        assert!(!err.retryable);

        let ok = tokio::time::timeout(
            Duration::from_secs(2),
            host.invoke(
                svc,
                "slot-ping",
                Bytes::from_static(b"after-call-dl"),
                Codec::Raw,
                InvokeOpts::default(),
            ),
        )
        .await
        .expect("重建后调用不应卡住")
        .expect("重建后普通调用应成功");
        assert_eq!(
            String::from_utf8_lossy(&ok.payload),
            "seq=1;started=true;config=;tag=after-call-dl"
        );
        let st = kernel
            .status()
            .into_iter()
            .find(|s| s.name == "test.call-dl-probe")
            .unwrap();
        assert_eq!(st.state, PluginState::Active, "{st:?}");

        let _ = host.release(svc);
        kernel.shutdown().await;
    }

    // 3. fuel = 1000 打断 spin 返回 ResourceExhausted；以及 fuel = 200_000 下打断一元与流后普通调用恢复，
    //    随后武装重建 start 失败使换实例返回 fatal PluginFault 并将插件置为 Failed
    {
        let app = App::new();
        let manifest_1000 = format!(
            "schema = 1\n\n[plugin]\nname = \"test.fuel-small\"\nversion = \"1.0.0\"\n\
             publisher = \"{PUBLISHER}\"\n\n[runtime]\nloader = \"wasm\"\n\
             entry = \"artifacts/wasi_probe_wasm.wasm\"\n\n\
             [runtime.lifecycle]\nrestart = \"never\"\n\n\
             [runtime.wasm]\nfuel = 1000\n\n\
             [contracts]\n\"test.echo\" = \"^1\"\n\n\
             [[provides]]\ninterface = \"test.echo/echo@1.0.0\"\n"
        );
        let manifest_200k = format!(
            "schema = 1\n\n[plugin]\nname = \"test.fuel-probe\"\nversion = \"1.0.0\"\n\
             publisher = \"{PUBLISHER}\"\n\n[runtime]\nloader = \"wasm\"\n\
             entry = \"artifacts/wasi_probe_wasm.wasm\"\n\n\
             [runtime.lifecycle]\nrestart = \"never\"\n\n\
             [runtime.wasm]\nfuel = 200000\n\n\
             [contracts]\n\"test.echo\" = \"^1\"\n\n\
             [[provides]]\ninterface = \"test.echo/echo@1.0.0\"\n"
        );
        app.install_wasm("fuel-small", &manifest_1000, wasi_probe_wasm_path());
        app.install_wasm("fuel-probe", &manifest_200k, wasi_probe_wasm_path());
        app.write_profile(
            &["zpf.loader.wasm", "test.fuel-small", "test.fuel-probe"],
            None,
        );

        let driver = DriverFactory::new();
        let kernel = app
            .boot()
            .static_plugin(&zpf_loader_wasm::PLUGIN)
            .into_builder()
            .unwrap()
            .plugin(driver.spec())
            .build()
            .unwrap();
        kernel.start().await.unwrap();

        let host = driver.host();
        let small = host
            .lookup_one(
                "test.echo/echo@^1",
                Some("zpf.provider=test.fuel-small"),
                BindMode::Rebindable,
            )
            .unwrap();
        let err_1000 = tokio::time::timeout(
            Duration::from_secs(2),
            host.invoke(
                small,
                "spin",
                Bytes::new(),
                Codec::Raw,
                InvokeOpts::default(),
            ),
        )
        .await
        .expect("fuel = 1000 应打断 spin")
        .expect_err("spin 应耗尽 fuel");
        assert_eq!(err_1000.code, ErrorCode::ResourceExhausted, "{err_1000}");
        assert!(!err_1000.retryable);
        assert_eq!(
            kernel
                .status()
                .into_iter()
                .find(|s| s.name == "test.fuel-small")
                .unwrap()
                .state,
            PluginState::Active
        );

        let svc = host
            .lookup_one(
                "test.echo/echo@^1",
                Some("zpf.provider=test.fuel-probe"),
                BindMode::Rebindable,
            )
            .unwrap();
        let fuel_err = tokio::time::timeout(
            Duration::from_secs(2),
            host.invoke(svc, "spin", Bytes::new(), Codec::Raw, InvokeOpts::default()),
        )
        .await
        .expect("fuel 应打断 spin")
        .expect_err("spin 应耗尽 fuel");
        assert_eq!(fuel_err.code, ErrorCode::ResourceExhausted);
        assert!(!fuel_err.retryable);

        // 重建后普通调用与流调用均恢复正常，插件保持 Active
        let ping_ok = host
            .invoke(
                svc,
                "slot-ping",
                Bytes::from_static(b"after-fuel"),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await
            .expect("fuel 重建后普通调用应成功");
        assert_eq!(
            String::from_utf8_lossy(&ping_ok.payload),
            "seq=1;started=true;config=;tag=after-fuel"
        );

        let stream_err = match host
            .open_stream(
                svc,
                "stream-spin-open",
                Bytes::new(),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await
        {
            Err(err) => err,
            Ok(_) => panic!("stream-spin-open 必须在打开时耗尽 fuel 失败"),
        };
        assert_eq!(stream_err.code, ErrorCode::ResourceExhausted);

        let mut end = host
            .open_stream(
                svc,
                "stream-echo",
                Bytes::new(),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await
            .expect("流耗尽重建后 stream-echo 应打开成功");
        end.tx
            .send(Frame::Data(Bytes::from_static(b"stream-ok")))
            .await
            .unwrap();
        end.tx.send(Frame::End).await.unwrap();
        match end.rx.recv().await {
            Some(Frame::Data(d)) => assert_eq!(&d[..], b"seq=1;started=true:stream-ok"),
            other => panic!("期望流回显数据帧，实际 {other:?}"),
        }
        assert!(matches!(end.rx.recv().await, Some(Frame::End)));
        assert_eq!(
            kernel
                .status()
                .into_iter()
                .find(|s| s.name == "test.fuel-probe")
                .unwrap()
                .state,
            PluginState::Active
        );

        // 武装重建时 start 失败，再触发一次 fuel 打断 -> 返回 fatal PluginFault，插件进入 Failed
        host.invoke(
            svc,
            "arm-rebuild-fault",
            Bytes::from_static(b"fail-start"),
            Codec::Raw,
            InvokeOpts::default(),
        )
        .await
        .expect("武装重建故障");
        let fault = host
            .invoke(svc, "spin", Bytes::new(), Codec::Raw, InvokeOpts::default())
            .await
            .expect_err("换实例 start 失败必须返回 PluginFault");
        assert_eq!(fault.code, ErrorCode::PluginFault, "{fault}");
        assert!(fault.fatal, "换实例生命周期失败必须是 fatal PluginFault");

        // 等待异步故障上报把插件状态推进到 Failed
        let wait_failed = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let st = kernel
                    .status()
                    .into_iter()
                    .find(|s| s.name == "test.fuel-probe")
                    .unwrap();
                if st.state == PluginState::Failed {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert!(
            wait_failed.is_ok(),
            "插件应在 fatal PluginFault 后进入 Failed"
        );

        let _ = host.release(small);
        let _ = host.release(svc);
        kernel.shutdown().await;
    }
}

async fn build_wasm_echo_with_lifecycle(restart: &str, max_restarts: u32) -> common::Env {
    use common::dynamic::{library_path, provider_wasm_path, App};
    use common::start_env;
    use zpf_conformance::DriverFactory;

    let raw_manifest = include_str!("../plugins/echo-provider-wasm/zpf.toml");
    let manifest = raw_manifest.replace(
        "restart = \"never\"",
        &format!("restart = \"{restart}\"\nmax_restarts = {max_restarts}"),
    );
    assert_ne!(
        manifest, raw_manifest,
        "应当替换 echo-provider-wasm 清单中的 restart 配置"
    );

    let app = App::new();
    app.install_wasm("echo", &manifest, provider_wasm_path());
    app.install(
        "consumer",
        echo_consumer::PLUGIN.manifest,
        &library_path("echo-consumer"),
    );
    app.write_profile(&["zpf.loader.wasm", "test.echo", "test.consumer"], None);

    let builder = app
        .boot()
        .static_plugin(&zpf_loader_wasm::PLUGIN)
        .into_builder()
        .expect("Boot 解析清单成功");
    start_env(Mode::Dynamic, builder, DriverFactory::new(), Some(app)).await
}

/// spec 8 & 9.1：`restart = "on-failure"` 且 `max_restarts = 1` 时，
/// 第一次 trap 原地重建实例并返回 `fatal = false` 的 `PluginFault`（消息含 `trap`），插件保持 `Active` 且随后 `echo` 成功；
/// 当连续发生超过 `max_restarts = 1` 次无成功调用穿插的 trap 时，第二次返回 `fatal = true` 的 `PluginFault`，
/// 插件进入 `Failed`、能力撤回、再调 `echo` 得到 `Unavailable`。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_trap_is_rebuilt_when_on_failure_allows_it() {
    use zpf_kernel::error::ErrorCode;
    use zpf_kernel::state::PluginState;

    // 阶段 A：连续两次无成功调用穿插的 panic，验证第一次重建成功（Active）、紧接着第二次超上限（Failed）
    {
        let env = build_wasm_echo_with_lifecycle("on-failure", 1).await;

        let err1 = env.call(env.echo, "panic", b"").await.unwrap_err();
        assert_eq!(err1.code, ErrorCode::PluginFault, "{err1}");
        assert!(err1.retryable, "{err1}");
        assert!(!err1.fatal, "额度内首次 trap 应返回 non-fatal: {err1}");
        assert!(
            err1.message.contains("trap"),
            "trap 错误消息应包含 `trap`: {err1}"
        );
        tokio::task::yield_now().await;
        assert_eq!(env.state("test.echo"), PluginState::Active);

        let err2 = env.call(env.echo, "panic", b"").await.unwrap_err();
        assert_eq!(err2.code, ErrorCode::PluginFault, "{err2}");
        assert!(err2.retryable, "{err2}");
        assert!(err2.fatal, "连续第二次 trap 达到上限应返回 fatal: {err2}");

        env.wait_state("test.echo", PluginState::Failed).await;
        assert!(env
            .kernel
            .registry()
            .list()
            .iter()
            .all(|entry| entry.plugin.name != "test.echo"));
        let unavail = env
            .call(env.echo, "echo", b"after-failed")
            .await
            .unwrap_err();
        assert_eq!(unavail.code, ErrorCode::Unavailable, "{unavail}");

        env.finish().await;
    }

    // 阶段 B：第一次 panic 后随后调 echo 成功（确认新换出的实例健康可用），紧接着连续两次 panic 使插件 Failed
    {
        let env = build_wasm_echo_with_lifecycle("on-failure", 1).await;

        let err1 = env.call(env.echo, "panic", b"").await.unwrap_err();
        assert_eq!(err1.code, ErrorCode::PluginFault, "{err1}");
        assert!(!err1.fatal, "{err1}");
        assert!(err1.message.contains("trap"), "{err1}");
        assert_eq!(env.state("test.echo"), PluginState::Active);

        // 随后 echo 成功（同时按规格将连续 trap 计数清零）
        assert_eq!(
            env.call_text(env.echo, "echo", b"rebuilt-ok").await,
            "test.echo:rebuilt-ok"
        );
        assert_eq!(env.state("test.echo"), PluginState::Active);

        // 接下来连续两次无成功调用穿插的 panic：第一次消耗额度（non-fatal），紧接着第二次达到上限（fatal -> Failed）
        let trap_a = env.call(env.echo, "panic", b"").await.unwrap_err();
        assert_eq!(trap_a.code, ErrorCode::PluginFault, "{trap_a}");
        assert!(!trap_a.fatal, "{trap_a}");

        let trap_b = env.call(env.echo, "panic", b"").await.unwrap_err();
        assert_eq!(trap_b.code, ErrorCode::PluginFault, "{trap_b}");
        assert!(trap_b.fatal, "{trap_b}");

        env.wait_state("test.echo", PluginState::Failed).await;
        assert!(env
            .kernel
            .registry()
            .list()
            .iter()
            .all(|entry| entry.plugin.name != "test.echo"));
        let unavail = env.call(env.echo, "echo", b"x").await.unwrap_err();
        assert_eq!(unavail.code, ErrorCode::Unavailable, "{unavail}");

        env.finish().await;
    }
}

/// spec 8 & 9.1：`max_restarts = 1` 下，成功的 `invoke` 与成功的 `open_stream` 都会把连续 trap 计数清零：
/// `panic` -> `echo` 成功 -> 再 `panic`（仍是 non-fatal，`Active`） -> 流打开成功 -> 再 `panic`（仍是 non-fatal，`Active`） -> `echo` 仍成功。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_successful_call_resets_the_trap_count() {
    use bytes::Bytes;
    use zpf_kernel::error::ErrorCode;
    use zpf_kernel::instance::Codec;
    use zpf_kernel::router::InvokeOpts;
    use zpf_kernel::state::PluginState;
    use zpf_kernel::stream::Frame;

    let env = build_wasm_echo_with_lifecycle("on-failure", 1).await;

    // 1. 第一次 panic：重建 1 次（连续计数 = 1），返回 non-fatal
    let err1 = env.call(env.echo, "panic", b"").await.unwrap_err();
    assert_eq!(err1.code, ErrorCode::PluginFault, "{err1}");
    assert!(!err1.fatal, "{err1}");
    assert!(err1.message.contains("trap"), "{err1}");
    assert_eq!(env.state("test.echo"), PluginState::Active);

    // 2. 一次成功的 invoke（echo）：将连续 trap 计数清零
    assert_eq!(
        env.call_text(env.echo, "echo", b"reset-by-invoke").await,
        "test.echo:reset-by-invoke"
    );

    // 3. 第二次 panic：因计数已清零，再次重建成功（连续计数 = 1），仍是 non-fatal，插件保持 Active
    let err2 = env.call(env.echo, "panic", b"").await.unwrap_err();
    assert_eq!(err2.code, ErrorCode::PluginFault, "{err2}");
    assert!(
        !err2.fatal,
        "成功 invoke 清零计数后再次 panic 应仍为 non-fatal: {err2}"
    );
    assert!(err2.message.contains("trap"), "{err2}");
    tokio::task::yield_now().await;
    assert_eq!(env.state("test.echo"), PluginState::Active);

    // 4. 一次成功的流打开（open_stream）：同样把连续 trap 计数清零
    let mut stream = env
        .host()
        .open_stream(
            env.echo,
            "echo",
            Bytes::new(),
            Codec::Raw,
            InvokeOpts::default(),
        )
        .await
        .expect("重建后打开 echo 流应成功");
    stream
        .tx
        .send(Frame::Data(Bytes::from_static(b"stream-reset")))
        .await
        .unwrap();
    stream.tx.send(Frame::End).await.unwrap();
    match stream.rx.recv().await {
        Some(Frame::Data(data)) => assert_eq!(&data[..], b"stream-reset"),
        other => panic!("期望收到回显数据帧，实际 {other:?}"),
    }
    assert!(matches!(stream.rx.recv().await, Some(Frame::End)));
    drop(stream);

    // 5. 第三次 panic：因成功的流打开已将连续 trap 计数清零，再次重建成功，仍是 non-fatal 且插件保持 Active
    let err3 = env.call(env.echo, "panic", b"").await.unwrap_err();
    assert_eq!(err3.code, ErrorCode::PluginFault, "{err3}");
    assert!(
        !err3.fatal,
        "成功流打开清零计数后再次 panic 应仍为 non-fatal: {err3}"
    );
    assert_eq!(env.state("test.echo"), PluginState::Active);

    // 6. 随后再调 echo 依然成功
    assert_eq!(
        env.call_text(env.echo, "echo", b"still-alive").await,
        "test.echo:still-alive"
    );

    env.wait_idle().await;
    env.finish().await;
}

/// 设计规格完成标准第 1 条：`zpf.loader.wasm` 作为动态库（`cdylib` + `zpf_export`）安装进应用目录，
/// 不调用 `.static_plugin(&zpf_loader_wasm::PLUGIN)`，经 `Boot` / `DynamicFactory` `dlopen` 装入并登记 `kind = wasm`，
/// 成功装入 wasm echo 提供者，完成一元调用、流调用并在 `shutdown` 后全部卸载为 `Unloaded`。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wasm_loader_works_when_loaded_dynamically_as_cdylib() {
    use bytes::Bytes;
    use common::dynamic::{library_path, loader_wasm_library_path, provider_wasm_path, App};
    use common::start_env;
    use zpf_conformance::DriverFactory;
    use zpf_kernel::boot::DynamicFactory;
    use zpf_kernel::router::InvokeOpts;
    use zpf_kernel::state::PluginState;
    use zpf_kernel::stream::Frame;

    let loader_lib = loader_wasm_library_path();
    let direct_factory = DynamicFactory::load(&loader_lib)
        .expect("zpf-loader-wasm cdylib 应能经 DynamicFactory 装入");
    assert!(direct_factory.path().is_absolute());

    let app = App::new();
    app.install("loader-wasm", zpf_loader_wasm::PLUGIN.manifest, &loader_lib);
    app.install_wasm(
        "echo",
        include_str!("../plugins/echo-provider-wasm/zpf.toml"),
        provider_wasm_path(),
    );
    app.install(
        "consumer",
        echo_consumer::PLUGIN.manifest,
        &library_path("echo-consumer"),
    );
    app.write_profile(&["zpf.loader.wasm", "test.echo", "test.consumer"], None);

    // 不调用 `.static_plugin(&zpf_loader_wasm::PLUGIN)`：由 Boot 经 DynamicFactory 动态装入
    let builder = app
        .boot()
        .into_builder()
        .expect("Boot 应经动态库装入 zpf.loader.wasm 与 wasm 组件");
    let env = start_env(Mode::Dynamic, builder, DriverFactory::new(), Some(app)).await;

    assert_eq!(env.state("zpf.loader.wasm"), PluginState::Active);
    assert_eq!(env.state("test.echo"), PluginState::Active);
    assert_eq!(env.state("test.consumer"), PluginState::Active);

    // 1. 一元调用（直接调用 wasm 提供者 + 经 native consumer 转调）
    assert_eq!(
        env.call_text(env.echo, "echo", b"cdylib-unary").await,
        "test.echo:cdylib-unary"
    );
    assert_eq!(
        env.call_text(env.relay, "ping", b"cdylib-relay").await,
        "test.echo:cdylib-relay"
    );

    // 2. 双向流调用与服务端流调用
    let mut echo_stream = env
        .open_stream(env.echo, "echo", b"", InvokeOpts::default())
        .await
        .expect("经动态装入的 wasm 加载器打开双向流应成功");
    for chunk in [&b"alpha"[..], &b"beta"[..]] {
        echo_stream
            .tx
            .send(Frame::Data(Bytes::copy_from_slice(chunk)))
            .await
            .unwrap();
    }
    echo_stream.tx.send(Frame::End).await.unwrap();
    for expected in [&b"alpha"[..], &b"beta"[..]] {
        match echo_stream.rx.recv().await {
            Some(Frame::Data(data)) => assert_eq!(&data[..], expected),
            other => panic!("期望流回显数据帧，实际 {other:?}"),
        }
    }
    assert!(matches!(echo_stream.rx.recv().await, Some(Frame::End)));
    drop(echo_stream);

    let mut count_stream = env
        .open_stream(env.echo, "count", b"3", InvokeOpts::default())
        .await
        .expect("打开 count 流应成功");
    for expected in [&b"0"[..], &b"1"[..], &b"2"[..]] {
        match count_stream.rx.recv().await {
            Some(Frame::Data(data)) => assert_eq!(&data[..], expected),
            other => panic!("期望 count 数据帧，实际 {other:?}"),
        }
    }
    assert!(matches!(count_stream.rx.recv().await, Some(Frame::End)));
    drop(count_stream);

    // 3. 排空并正常 shutdown，全部插件（含动态装入的 zpf.loader.wasm 与 wasm 组件）卸载为 Unloaded
    env.wait_idle().await;
    env.kernel.shutdown().await;
    assert_eq!(env.state("zpf.loader.wasm"), PluginState::Unloaded);
    assert_eq!(env.state("test.echo"), PluginState::Unloaded);
    assert_eq!(env.state("test.consumer"), PluginState::Unloaded);
    for status in env.kernel.status() {
        assert_eq!(
            status.state,
            PluginState::Unloaded,
            "关闭后插件 {} 应当为 Unloaded: {:?}",
            status.name,
            status.reason
        );
    }
}
