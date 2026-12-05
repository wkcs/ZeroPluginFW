//! 双 `rustc` 版本 C ABI 交叉兼容性测试（10 章第 5 节）。
//!
//! - 在 CI 的 `abi-cross-rustc` 任务中，`echo-provider` 与 `echo-consumer` 的 `cdylib` 由最低支持版本
//!   `rustc 1.94.0` 预先编译并通过 `ZPF_PREBUILT_CDYLIB_DIR` 注入，宿主测试二进制由 `stable` `rustc` 编译；
//! - 在本地默认 `cargo test` 下，自动回退使用测试进程构建的动态库；
//! - 覆盖进程内 `dlopen`（`loader = "native"`）与进程外 `zpf-plugin-host`（`loader = "proc"`）两条路径的
//!   一元调用、双向流背压、取消传播与能力对象句柄传递/`$release` 回收。

mod common;

use common::{cases, Mode, Options, Runtime};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_rustc_c_abi_inproc_roundtrip_streams_and_handles() {
    if let Ok(dir) = std::env::var("ZPF_PREBUILT_CDYLIB_DIR") {
        let p = common::dynamic::library_path("echo-provider");
        assert!(
            p.starts_with(&dir),
            "应命中 ZPF_PREBUILT_CDYLIB_DIR 下的预编译插件: {}",
            p.display()
        );
    }
    cases::case_unary_roundtrip(Mode::Dynamic).await;
    cases::case_stream_and_backpressure(Mode::Dynamic).await;
    cases::case_cancel(Mode::Dynamic).await;
    cases::case_object_reply_invoke_and_release(Mode::Dynamic).await;
    cases::case_object_own_transfer(Mode::Dynamic).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_rustc_c_abi_out_of_proc_host_roundtrip_and_handles() {
    let opts = Options {
        provider: Runtime::Proc,
        consumer: Runtime::Native,
        ..Options::default()
    };
    cases::case_unary_roundtrip_with(Mode::Dynamic, opts.clone()).await;
    cases::case_stream_and_backpressure_with(Mode::Dynamic, opts.clone()).await;
    cases::case_object_reply_invoke_and_release_with(Mode::Dynamic, opts).await;
}
