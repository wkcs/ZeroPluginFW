//! 动态加载（dlopen）方式的集成测试。
//!
//! 测试插件的 cdylib 由测试自己构建（见 `common/dynamic.rs`），`Boot` 从临时应用目录里的
//! `zpf.app.toml` 和插件包加载它们。分两部分：
//!
//! 1. `tests/common/cases.rs` 里与加载方式无关的用例，与 `static_native.rs` **共用同一组**，
//!    一个不少，断言也完全相同；
//! 2. 只有动态加载才有的行为：ABI 不兼容、符号缺失、缺少当前目标三元组、产物路径越界、
//!    静态与动态混用。

mod common;

use common::dynamic::{library_path, App};
use common::{cases, start_env, Env, Mode};
use zpf_conformance::manifests::{echo2_manifest, with_native_target};
use zpf_conformance::DriverFactory;
use zpf_kernel::boot::{Boot, DynamicFactory, HOST_TARGET};
use zpf_kernel::error::ErrorCode;
use zpf_kernel::instance::Codec;
use zpf_kernel::kernel::Kernel;
use zpf_kernel::router::{BindMode, InvokeOpts};
use zpf_kernel::state::PluginState;

macro_rules! dynamic_cases {
    ($($name:ident),+ $(,)?) => {
        $(
            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            async fn $name() {
                cases::$name(Mode::Dynamic).await;
            }
        )+
    };
}

// 必须与 static_native.rs 里的清单保持一致
dynamic_cases!(
    case_unary_roundtrip,
    case_stream_and_backpressure,
    case_cancel,
    case_deadline_unary,
    case_deadline_stream,
    case_deadline_propagates_downstream,
    case_rebindable_rebinding,
    case_acl_denied,
    case_panic_isolation,
    case_lifecycle_order,
    case_whoami_metadata,
    case_i4_downstream_fault_is_unavailable,
    case_shutdown,
    case_object_reply_invoke_and_release,
    case_object_borrow,
    case_object_own_transfer,
    case_object_provider_gone,
);

// ---------------------------------------------------------------------------
// 只有动态加载才有的行为
// ---------------------------------------------------------------------------

/// 被拒绝插件的状态与原因：`Boot::build` 成功后、内核启动前就能查到。
fn rejected(kernel: &Kernel, name: &str) -> String {
    let status = kernel
        .status()
        .into_iter()
        .find(|s| s.name == name)
        .unwrap_or_else(|| panic!("内核里没有插件 {name}: {:?}", kernel.status()));
    assert_eq!(
        status.state,
        PluginState::Failed,
        "插件 {name} 应当在装入阶段就被拒绝"
    );
    status.reason.unwrap_or_default()
}

#[test]
fn abi_major_mismatch_is_rejected_at_boot() {
    let app = App::new();
    let root = app.install_bare("badabi", "test.badabi", "bad-abi");
    let file = std::fs::read_dir(root.join("artifacts"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .file_name()
        .to_string_lossy()
        .into_owned();
    app.write_profile(&["test.badabi"], None);

    // 单个插件 ABI 不兼容：build 成功，插件在启动之前就被记为 Failed
    let kernel = app.boot().build().expect("单个插件的问题不应让 build 失败");
    let reason = rejected(&kernel, "test.badabi");
    assert!(reason.contains("Incompatible"), "{reason}");
    assert!(reason.contains("ABI"), "{reason}");
    assert!(reason.contains(&file), "应带上动态库路径: {reason}");
}

#[test]
fn dynamic_factory_maps_load_failures_to_error_codes() {
    // ABI 主版本不一致
    let err = DynamicFactory::load(library_path("bad-abi"))
        .err()
        .expect("ABI 不兼容应当失败");
    assert_eq!(err.code, ErrorCode::Incompatible);
    assert!(err.message.contains("ABI"), "{err}");

    // 合法的动态库，但缺少入口符号
    let err = DynamicFactory::load(library_path("no-entry"))
        .err()
        .expect("缺少入口符号应当失败");
    assert_eq!(err.code, ErrorCode::Incompatible);
    assert!(err.message.contains("zpf_plugin_entry_v1"), "{err}");

    // 正常的插件库能装入
    let factory =
        DynamicFactory::load(library_path("echo-provider")).expect("echo-provider 应当能装入");
    assert!(factory.path().is_absolute());

    // 文件不存在
    let missing = library_path("echo-provider").with_file_name("libnothing-here.so");
    let err = DynamicFactory::load(&missing)
        .err()
        .expect("文件不存在应当失败");
    assert_eq!(err.code, ErrorCode::NotFound);
    assert!(err.message.contains("libnothing-here.so"), "{err}");
}

#[test]
fn missing_entry_symbol_is_rejected_at_boot() {
    let app = App::new();
    app.install_bare("noentry", "test.noentry", "no-entry");
    app.write_profile(&["test.noentry"], None);

    let kernel = app.boot().build().unwrap();
    let reason = rejected(&kernel, "test.noentry");
    assert!(reason.contains("zpf_plugin_entry_v1"), "{reason}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn manifest_without_the_host_target_is_rejected_and_dependents_fail() {
    let app = App::new();
    // provider 的清单只给了一个不存在的目标三元组；consumer 正常，它的启动期能力依赖要求 echo
    let provider = echo_provider::PLUGIN.manifest;
    app.install_manifest(
        "echo",
        &with_native_target(provider, "fake-unknown-none", "artifacts/libfake.so"),
    );
    app.install(
        "consumer",
        echo_consumer::PLUGIN.manifest,
        &library_path("echo-consumer"),
    );
    app.write_profile(&["test.echo", "test.consumer"], None);

    let kernel = app.boot().build().expect("缺目标三元组不应让 build 失败");
    let reason = rejected(&kernel, "test.echo");
    assert!(
        reason.contains("fake-unknown-none"),
        "应列出可用目标: {reason}"
    );
    assert!(reason.contains(HOST_TARGET), "应写明当前目标: {reason}");

    // 依赖被拒绝插件的 consumer：被拒绝者不进入依赖图，所以在启动第一阶段因“提供者不足”失败；
    // 内核本身照常启动，不会因此报错
    kernel
        .start()
        .await
        .expect("单个插件失败不应让内核启动报错");
    let status = kernel
        .status()
        .into_iter()
        .find(|s| s.name == "test.consumer")
        .unwrap();
    assert_eq!(status.state, PluginState::Failed);
    assert!(
        status.reason.as_deref().unwrap_or("").contains("test.echo"),
        "{status:?}"
    );
    kernel.shutdown().await;
}

#[test]
fn artifact_path_escaping_the_plugin_root_is_rejected_even_if_the_library_is_valid() {
    let app = App::new();
    // 一份完全合法的动态库放在 `echo/` 里；`evil/` 的清单用 `..` 指向它
    app.install(
        "echo",
        echo_provider::PLUGIN.manifest,
        &library_path("echo-provider"),
    );
    let lib = library_path("echo-provider");
    let file = lib.file_name().unwrap().to_string_lossy().into_owned();
    let renamed = |name: &str| {
        echo2_manifest(echo_provider::PLUGIN.manifest)
            .replace("name = \"test.echo2\"", &format!("name = \"{name}\""))
    };
    let evil = renamed("test.evil");
    app.install_manifest(
        "evil",
        &with_native_target(&evil, HOST_TARGET, &format!("../echo/artifacts/{file}")),
    );
    // 绝对路径同理
    let absolute = app.plugins_dir().join("echo").join("artifacts").join(&file);
    let abs = renamed("test.abs");
    app.install_manifest(
        "abs",
        &with_native_target(&abs, HOST_TARGET, &absolute.display().to_string()),
    );
    app.write_profile(&["test.echo", "test.evil", "test.abs"], None);

    let kernel = app.boot().build().unwrap();
    for name in ["test.evil", "test.abs"] {
        let reason = rejected(&kernel, name);
        assert!(reason.contains("不合法"), "{name}: {reason}");
    }
    // 守规矩的那个没有被拒绝
    let echo = kernel
        .status()
        .into_iter()
        .find(|s| s.name == "test.echo")
        .unwrap();
    assert_eq!(echo.state, PluginState::Discovered, "{echo:?}");
}

/// 静态与动态混用：echo-provider 静态链接（应用目录里没有它的包，只靠 `Boot::static_plugin`），
/// echo-consumer 动态加载。跨 ABI 边界的调用在两种装入方式之间照常工作。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn static_provider_with_dynamic_consumer() {
    let app = App::new();
    app.install(
        "consumer",
        echo_consumer::PLUGIN.manifest,
        &library_path("echo-consumer"),
    );
    app.write_profile(&["test.echo", "test.consumer"], None);
    let builder = Boot::new()
        .static_plugin(&echo_provider::PLUGIN)
        .profile(app.profile_path())
        .into_builder()
        .unwrap_or_else(|e| panic!("Boot 失败: {e}"));

    let env: Env = start_env(Mode::Dynamic, builder, DriverFactory::new(), Some(app)).await;
    let relay = env.bind("test.consumer/relay@^1", None, BindMode::Rebindable);
    let reply = env
        .invoke(relay, "ping", b"hello", Codec::Raw, InvokeOpts::default())
        .await
        .unwrap_or_else(|e| panic!("经 consumer 转调 provider 失败: {e}"));
    let text = common::text(&reply);
    assert!(text.contains("hello"), "{text}");
    env.finish().await;
}
