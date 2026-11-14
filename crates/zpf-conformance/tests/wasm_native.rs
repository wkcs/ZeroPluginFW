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

    static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    struct ScopedEnv(Vec<(String, Option<String>)>);
    impl ScopedEnv {
        fn set(vars: &[(&str, &str)]) -> Self {
            let mut saved = Vec::with_capacity(vars.len());
            for &(k, v) in vars {
                saved.push((k.to_string(), std::env::var(k).ok()));
                std::env::set_var(k, v);
            }
            Self(saved)
        }
    }
    impl Drop for ScopedEnv {
        fn drop(&mut self) {
            for (k, old) in self.0.drain(..).rev() {
                match old {
                    Some(v) => std::env::set_var(&k, v),
                    None => std::env::remove_var(&k),
                }
            }
        }
    }

    let app = App::new();
    let ro_granted = app.path().join("granted-ro");
    let ro_declared_only = app.path().join("declared-only-ro");
    fs::create_dir_all(&ro_granted).unwrap();
    fs::create_dir_all(&ro_declared_only).unwrap();
    fs::write(ro_granted.join("ok.txt"), b"granted-file").unwrap();
    fs::write(ro_declared_only.join("secret.txt"), b"ungranted-file").unwrap();

    // 清单声明了两个网络目标、两个只读目录与两个环境变量
    let manifest = format!(
        "schema = 1\n\n[plugin]\nname = \"test.wasi-probe\"\nversion = \"1.0.0\"\n\
         publisher = \"{PUBLISHER}\"\n\n[runtime]\nloader = \"wasm\"\n\
         entry = \"artifacts/wasi_probe_wasm.wasm\"\n\n[runtime.lifecycle]\nrestart = \"never\"\n\n\
         [contracts]\n\"test.echo\" = \"^1\"\n\n\
         [[provides]]\ninterface = \"test.echo/echo@1.0.0\"\n\n\
         [permissions]\n\
         net = [\"127.0.0.1:9\", \"127.0.0.1:10\"]\n\
         \"fs.read\" = [{ro1:?}, {ro2:?}]\n\
         env = [\"ZPF_E2E_GRANTED_KEY\", \"ZPF_E2E_DECLARED_ONLY_KEY\"]\n",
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
         env = [\"ZPF_E2E_GRANTED_KEY\"]\n",
        ro1 = ro_granted.display().to_string(),
    );
    fs::write(app.profile_path(), profile).unwrap();

    let driver = DriverFactory::new();
    let kernel = {
        let _guard = ENV_LOCK.lock().await;
        let _env = ScopedEnv::set(&[
            ("ZPF_E2E_GRANTED_KEY", "granted-secret-42"),
            ("ZPF_E2E_DECLARED_ONLY_KEY", "not-granted"),
            ("ZPF_E2E_UNDECLARED_KEY", "host-private"),
        ]);
        let kernel = app
            .boot()
            .static_plugin(&zpf_loader_wasm::PLUGIN)
            .into_builder()
            .expect("Boot 成功")
            .plugin(driver.spec())
            .build()
            .expect("构建内核");
        kernel.start().await.expect("启动内核");
        kernel
    };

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

    // 3. 环境变量：只有声明 ∩ 授予的变量可读
    let granted_env = invoke("read-env", b"ZPF_E2E_GRANTED_KEY")
        .await
        .expect("read-env");
    assert_eq!(&granted_env.payload[..], b"granted-secret-42");

    for blocked_key in ["ZPF_E2E_DECLARED_ONLY_KEY", "ZPF_E2E_UNDECLARED_KEY"] {
        let blocked = invoke("read-env", blocked_key.as_bytes())
            .await
            .expect("read-env");
        assert!(
            blocked.payload.is_empty(),
            "环境变量 {blocked_key} 不应暴露给 guest"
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
