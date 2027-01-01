//! 常驻库和物理卸载计数属于整个进程。此集成测试单独编译为一个测试程序，
//! 在同一个用例中依次验证两种插件，避免其他用例并发装入动态库干扰计数。

use std::collections::HashSet;

use adr004_driver::app::{AppDir, DriverFactory, Env, Kind, INTERFACE_REQ};
use adr004_driver::plugins::{build_plugin_libs, Profile};
use bytes::Bytes;
use zpf_kernel::boot::dynamic::{physical_unload_count, retained_library_count};
use zpf_kernel::boot::Boot;
use zpf_kernel::instance::Codec;
use zpf_kernel::router::InvokeOpts;

const COPIES: usize = 3;

/// 即使编译时启用了独立映像特性，普通引导仍应让所有同内容拷贝共享一个地址。
async fn shared_address(app: AppDir) -> usize {
    let driver = DriverFactory::new();
    let kernel = Boot::new()
        .profile(app.profile_path())
        .into_builder()
        .unwrap()
        .plugin(driver.spec())
        .build()
        .unwrap();
    kernel.start().await.unwrap();
    let host = driver.host();
    let members = host.lookup_all(INTERFACE_REQ, None).unwrap().members();
    assert_eq!(members.len(), COPIES);
    let mut addresses = HashSet::new();
    for member in members {
        let target = host.bind_member(&member).unwrap();
        let reply = host
            .invoke(
                target,
                "static_addr",
                Bytes::new(),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        let text = std::str::from_utf8(&reply.payload).unwrap();
        addresses.insert(text.parse::<usize>().unwrap());
    }
    kernel.shutdown().await;
    assert_eq!(addresses.len(), 1, "默认引导没有按内容复用映像");
    addresses.into_iter().next().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn 同内容拷贝默认共用一份映像且预研逐份常驻() {
    let libs = build_plugin_libs(Profile::Debug);
    for kind in [Kind::Echo, Kind::Fetch] {
        let retained = retained_library_count();
        let unloaded = physical_unload_count();
        let shared = shared_address(AppDir::create(&libs, kind, COPIES, Some(1))).await;
        assert_eq!(
            retained_library_count(),
            retained + 1,
            "{kind:?} 默认常驻数"
        );

        // 换一批路径，排除系统加载器对同一文件的复用，只对比内核的装入策略。
        let env = Env::start(AppDir::create(&libs, kind, COPIES, Some(1))).await;
        let independent = env.distinct_static_addrs().await;
        assert_eq!(independent.len(), COPIES);
        assert!(
            !independent.contains(&shared),
            "{kind:?} 预研误用了共享映像"
        );
        env.shutdown().await;
        assert_eq!(
            retained_library_count(),
            retained + 1 + COPIES,
            "{kind:?} 总常驻数"
        );
        assert_eq!(physical_unload_count(), unloaded, "{kind:?} 不应物理卸载");
    }
}
