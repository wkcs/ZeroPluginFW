//! 运行时选择与 `destroy` 的运行时行为。

use std::sync::atomic::Ordering;
use std::time::Duration;

use zpf_abi::status;

use super::fake_kernel::{wait_until, CallSpec, Harness};
use super::fixture::{env, with_handle};

fn thread_info(h: &Harness) -> (String, usize) {
    let out = h.call(1, "thread", b"");
    assert_eq!(out.code, status::OK);
    let text = out.text();
    let (name, workers) = text.split_once('|').unwrap();
    (name.to_string(), workers.parse().unwrap())
}

#[test]
fn 在宿主运行时里创建_复用宿主运行时() {
    let host_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(3)
        .thread_name("host-rt")
        .enable_all()
        .build()
        .unwrap();
    // 在运行时上下文里 `create`：能拿到当前运行时，就不自建
    let mut h = host_rt.block_on(async { Harness::new("t.rt-shared@1.0.0", 5) });
    assert_eq!(h.init(b"").code, status::OK);

    let (name, workers) = thread_info(&h);
    assert!(
        name.starts_with("host-rt"),
        "处理函数应当跑在宿主运行时上: {name}"
    );
    assert_eq!(workers, 3, "worker_threads 只对自建运行时有意义");

    h.destroy();
    assert_eq!(h.late_calls(), 0);
    // 宿主运行时不受 destroy 影响
    assert_eq!(host_rt.block_on(async { 1 + 1 }), 2);
}

#[test]
fn 在没有运行时的线程里创建_自建运行时() {
    let h = Harness::new("t.rt-own-default@1.0.0", 0);
    assert_eq!(h.init(b"").code, status::OK);
    let (name, workers) = thread_info(&h);
    assert!(name.starts_with("zpf-sdk-worker"), "{name}");
    assert_eq!(workers, 2, "worker_threads = 0 用默认的 2");
}

#[test]
fn 自建运行时按_worker_threads_配置线程数() {
    let h = Harness::new("t.rt-own-3@1.0.0", 3);
    assert_eq!(h.init(b"").code, status::OK);
    let (name, workers) = thread_info(&h);
    assert!(name.starts_with("zpf-sdk-worker"), "{name}");
    assert_eq!(workers, 3);
}

#[test]
fn 自建运行时的_destroy_中止在途任务并等待线程退出() {
    let id = "t.rt-own-destroy@1.0.0";
    let mut h = Harness::new(id, 0);
    assert_eq!(h.init(b"").code, status::OK);
    let e = env(id);
    let probe = h.invoke(&CallSpec::new(1, "hold", b""));
    wait_until("处理函数已挂起", || {
        e.parked.load(Ordering::SeqCst) == 1
    });

    h.destroy();
    // destroy 返回时运行时已经关闭，任务的 Future 已被丢弃
    assert_eq!(e.drops.load(Ordering::SeqCst), 1);
    assert_eq!(probe.wait().code, status::CANCELLED);
    assert_eq!(probe.count(), 1);
    assert_eq!(h.late_calls(), 0);
}

#[test]
fn 共享运行时的_destroy_之后任务不再碰内核() {
    let host_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let id = "t.rt-shared-destroy@1.0.0";
    let mut h = host_rt.block_on(async { Harness::new(id, 0) });
    assert_eq!(h.init(b"").code, status::OK);
    let e = env(id);
    h.kernel.hold_invokes();
    let relay = h.invoke(&CallSpec::new(1, "relay", &with_handle(1, b"x")));
    let hold = h.invoke(&CallSpec::new(2, "hold", b""));
    wait_until("就绪", || {
        h.kernel.outbound_calls().len() == 1 && e.parked.load(Ordering::SeqCst) == 1
    });

    h.destroy();
    // 共享运行时无法等任务排空，但它们最终会被丢弃，且全程不会再调用内核
    wait_until("任务被丢弃", || e.drops.load(Ordering::SeqCst) == 1);
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(h.late_calls(), 0);
    assert_eq!(relay.wait().code, status::CANCELLED);
    assert_eq!(hold.wait().code, status::CANCELLED);
    assert_eq!((relay.count(), hold.count()), (1, 1));
}

#[test]
fn 在运行时上下文里_destroy_自建运行时不会_panic() {
    // 自建运行时的实例，却在另一个 tokio 运行时的上下文里被销毁：
    // tokio 禁止在运行时上下文里阻塞式关闭运行时，SDK 要换线程去做
    let h = Harness::new("t.rt-destroy-in-ctx@1.0.0", 0);
    assert_eq!(h.init(b"").code, status::OK);
    let outer = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    outer.block_on(async move {
        let mut h = h;
        h.destroy();
        assert_eq!(h.late_calls(), 0);
    });
}
