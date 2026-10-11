//! `HostContext` 的同步函数、销毁之后的行为。

use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use zpf_abi::status;

use super::fake_kernel::{wait_until, CallSpec, Harness};
use super::fixture::{env, with_handle};
use crate::{BindMode, Codec, ErrorCode, InvokeOpts, LogLevel, ServiceRef};

fn started(id: &str) -> Harness {
    let h = Harness::new(id, 0);
    assert_eq!(h.init(b"").code, status::OK);
    assert_eq!(h.start().code, status::OK);
    h
}

#[test]
fn register_lookup_release_log_往返() {
    let h = started("t.host-api@1.0.0");

    let out = h.call(1, "register", b"");
    assert_eq!(out.code, status::OK);
    assert_eq!(out.payload, 7u64.to_le_bytes());
    let registers = h.kernel.registers.lock().unwrap().clone();
    assert_eq!(
        registers,
        [(
            "test.iface/x@1.0.0".to_string(),
            vec!["vendor".into(), "zpf".into(), "k".into(), "v".into()]
        )]
    );

    let out = h.call(2, "lookup", b"");
    assert_eq!(out.payload, 42u64.to_le_bytes());
    assert_eq!(
        h.kernel.lookups.lock().unwrap().clone(),
        [("test.iface/x@^1".to_string(), "vendor=zpf".to_string(), 1)],
        "sticky 编码为 1"
    );

    // 内核的错误原样返回
    let out = h.call(3, "lookup-missing", b"");
    assert_eq!(out.code, status::NOT_FOUND);
    assert_eq!(out.text(), "没有提供者");

    assert_eq!(h.call(4, "lookup-all", b"").text(), "1,2");

    assert_eq!(h.call(5, "release", b"42").code, status::OK);
    assert_eq!(h.kernel.released.lock().unwrap().clone(), [42]);

    assert_eq!(h.call(6, "log", "你好".as_bytes()).code, status::OK);
    assert!(h
        .kernel
        .logs
        .lock()
        .unwrap()
        .contains(&(LogLevel::Info as u32, "你好".to_string())));
}

#[test]
fn rebindable_编码为_0() {
    let id = "t.host-api-mode@1.0.0";
    let h = started(id);
    let ctx = env(id).ctx();
    ctx.lookup_one("a.b/c@^1", "", BindMode::Rebindable)
        .unwrap();
    assert_eq!(h.kernel.lookups.lock().unwrap()[0].2, 0);
}

#[test]
fn destroy_之后所有_hostcontext_方法返回_unavailable且不再调用内核() {
    let id = "t.after-destroy@1.0.0";
    let mut h = started(id);
    let ctx = env(id).ctx();
    // 先确认销毁前是通的
    assert_eq!(ctx.register("a.b/c@1.0.0", &[]).unwrap(), 7);

    h.destroy();
    let before = h.kernel.outbound_calls().len();

    let unavailable = |what: &str, code: ErrorCode| {
        assert_eq!(code, ErrorCode::Unavailable, "{what}");
    };
    unavailable(
        "register",
        ctx.register("a.b/c@1.0.0", &[]).unwrap_err().code,
    );
    unavailable(
        "lookup_one",
        ctx.lookup_one("a.b/c@^1", "", BindMode::Sticky)
            .unwrap_err()
            .code,
    );
    unavailable(
        "lookup_all",
        ctx.lookup_all("a.b/c@^1", "").unwrap_err().code,
    );
    unavailable("release", ctx.release(ServiceRef(1)).unwrap_err().code);
    ctx.log(LogLevel::Error, "销毁之后的日志");

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let err = rt
        .block_on(ctx.invoke(
            ServiceRef(1),
            "m",
            Bytes::new(),
            Codec::Raw,
            InvokeOpts::default(),
        ))
        .unwrap_err();
    unavailable("invoke", err.code);
    let err = rt
        .block_on(ctx.open_stream(
            ServiceRef(1),
            "m",
            Bytes::new(),
            Codec::Raw,
            InvokeOpts::default(),
        ))
        .err()
        .unwrap();
    unavailable("open_stream", err.code);

    assert_eq!(h.late_calls(), 0, "destroy 之后不能再调用 ZHostApi");
    assert_eq!(h.kernel.outbound_calls().len(), before);
}

#[test]
fn destroy_让在途调用以_cancelled_完成且之后不再调用内核() {
    let id = "t.destroy-inflight@1.0.0";
    let mut h = started(id);
    let e = env(id);
    h.kernel.hold_invokes();

    // 一个卡在出站调用里，一个卡在自己的挂起里，一个已经接受的流
    let relaying = h.invoke(&CallSpec::new(1, "relay", &with_handle(1, b"x")));
    let holding = h.invoke(&CallSpec::new(2, "hold", b""));
    let open = h.stream_open(&CallSpec::new(3, "hold", b""), 2, 4, 1024);
    assert_eq!(open.wait().code, status::OK);
    wait_until("全部就绪", || {
        h.kernel.outbound_calls().len() == 1 && e.parked.load(Ordering::SeqCst) == 2
    });

    h.destroy();
    assert_eq!(relaying.wait().code, status::CANCELLED);
    assert_eq!(holding.wait().code, status::CANCELLED);
    wait_until("处理函数全部被中止", || {
        e.drops.load(Ordering::SeqCst) == 2
    });
    // 每个 done 恰好一次
    assert_eq!(relaying.count(), 1);
    assert_eq!(holding.count(), 1);
    assert_eq!(open.count(), 1);

    // 内核在销毁期间会同步以 CANCELLED 完成还在等待的 done；这里在 destroy 之后补一次，
    // 确认迟到的完成安全地被忽略
    let held: Vec<_> = h.kernel.held.lock().unwrap().drain().collect();
    for (_, done) in held {
        done.err(status::CANCELLED, "插件实例已销毁");
    }
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(h.late_calls(), 0);
    assert_eq!(relaying.count(), 1);
}
