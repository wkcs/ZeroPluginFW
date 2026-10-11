//! 延迟基准里三条“方案 A”路径与方案 B 路径的快速正确性测试：
//! 基准测的每条路径都要先证明它真的在做它声称的事（回显 1 KiB 载荷、跑在插件自己的运行时线程上）。
//!
//! 全部在默认的 `cargo test --workspace` 里运行，只用 debug 构建的 3 份拷贝，耗时约一秒。

use adr004_driver::app::{AppDir, Env, Kind};
use adr004_driver::boundary::RawPlugin;
use adr004_driver::plugins::{build_plugin_libs, Profile};
use bytes::Bytes;

fn payload_1k() -> Bytes {
    Bytes::from((0..1024u32).map(|i| (i % 251) as u8).collect::<Vec<u8>>())
}

/// 内核全链路：3 份拷贝各自应答，且映像互不相同、处理函数跑在插件自建运行时的工作线程上。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn 全链路回显并且三份拷贝是独立映像() {
    let libs = build_plugin_libs(Profile::Debug);
    let env = Env::start(AppDir::create(&libs, Kind::Echo, 3, Some(1))).await;
    let payload = payload_1k();
    for index in 0..3 {
        let reply = env
            .call(index, "echo", payload.clone())
            .await
            .expect("echo 失败");
        assert_eq!(
            reply.payload, payload,
            "第 {index} 个插件应当原样回显 1 KiB 载荷"
        );
        let thread = env.call(index, "thread_name", Bytes::new()).await.unwrap();
        assert_eq!(
            &thread.payload[..],
            b"zpf-sdk-worker",
            "处理函数应当跑在插件自建运行时的线程上"
        );
    }
    let addrs = env.distinct_static_addrs().await;
    assert_eq!(addrs.len(), 3);
    env.shutdown().await;
}

/// 仅边界原型：直接走 vtable，同样回显 1 KiB；tokio 与阻塞两种等待方式都正确。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn 仅边界路径回显() {
    let libs = build_plugin_libs(Profile::Debug);
    let app = AppDir::create(&libs, Kind::Echo, 1, Some(1));
    let artifact = std::fs::read_dir(app.root().join("plugins/p00/artifacts"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let plugin = RawPlugin::load(&artifact, 1);
    let payload = payload_1k();
    assert_eq!(plugin.invoke("echo", &payload).await.unwrap(), payload);
    let blocking = {
        let payload = payload.clone();
        let plugin = std::sync::Arc::new(plugin);
        let p2 = plugin.clone();
        let out = tokio::task::spawn_blocking(move || p2.invoke_blocking("echo", &payload))
            .await
            .unwrap();
        // 未知方法的错误也要原样传回（说明失败路径正常）
        let err = plugin.invoke("nope", &Bytes::new()).await.unwrap_err();
        assert!(err.1.contains("方法不存在"), "{err:?}");
        out
    };
    assert_eq!(blocking.unwrap(), payload_1k());
}
