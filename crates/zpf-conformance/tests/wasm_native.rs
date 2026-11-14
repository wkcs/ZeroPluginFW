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
