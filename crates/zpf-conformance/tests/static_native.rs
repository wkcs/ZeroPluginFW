//! 静态链接方式的集成测试：`PluginSpec::static_native(&PLUGIN)` 装入测试插件，
//! 逐个运行 `tests/common/cases.rs` 里与加载方式无关的用例。
//!
//! 用多线程运行时：插件通过 `Handle::try_current()` 复用测试的运行时，
//! 多个工作线程更接近真实部署，也更容易暴露同步方面的问题。

mod common;

use common::cases;
use common::Mode;

macro_rules! static_cases {
    ($($name:ident),+ $(,)?) => {
        $(
            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            async fn $name() {
                cases::$name(Mode::Static).await;
            }
        )+
    };
}

static_cases!(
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
