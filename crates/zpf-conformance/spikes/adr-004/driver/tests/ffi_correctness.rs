//! 方案 B 原型（async-ffi）的基本正确性：宿主 `.await` 动态库导出的 `FfiFuture`。
//!
//! 快速、确定，进入默认的 `cargo test --workspace`。

use adr004_driver::ffi::FfiPlugin;
use adr004_driver::plugins::{build_plugin_libs, Profile};
use bytes::Bytes;

fn load() -> FfiPlugin {
    FfiPlugin::load(&build_plugin_libs(Profile::Debug).path("spike-ffi"))
}

fn payload_1k() -> Bytes {
    Bytes::from((0..1024u32).map(|i| (i % 251) as u8).collect::<Vec<u8>>())
}

#[tokio::test]
async fn 回显_1_kib_载荷() {
    let plugin = load();
    let payload = payload_1k();
    assert_eq!(plugin.echo(&payload).await, payload);
}

#[tokio::test]
async fn 空载荷与大载荷都能往返() {
    let plugin = load();
    assert_eq!(plugin.echo(&Bytes::new()).await, Bytes::new());
    let big = Bytes::from(vec![7u8; 1 << 20]);
    assert_eq!(plugin.echo(&big).await, big);
}

/// 插件的 Future 先返回 `Pending` 并唤醒自己：唤醒要经由 async-ffi 的 waker 回到宿主运行时，
/// 宿主再 poll 一次才能完成。
#[tokio::test]
async fn 让出一次的_future_由宿主重新_poll_后完成() {
    let plugin = load();
    let payload = payload_1k();
    assert_eq!(plugin.echo_yield(&payload).await, payload);
}

/// 多线程运行时里大量并发的 FfiFuture 互不干扰（它们可能被不同的工作线程 poll）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn 并发的_ffi_future_互不干扰() {
    let plugin = std::sync::Arc::new(load());
    let mut tasks = Vec::new();
    for i in 0..200u32 {
        let plugin = plugin.clone();
        tasks.push(tokio::spawn(async move {
            let payload = Bytes::from(vec![(i % 256) as u8; 1024 + i as usize]);
            let out = if i.is_multiple_of(2) {
                plugin.echo(&payload).await
            } else {
                plugin.echo_yield(&payload).await
            };
            assert_eq!(out, payload);
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
}
