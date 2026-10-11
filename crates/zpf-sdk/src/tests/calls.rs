//! 一元调用：往返、错误、取消、panic 隔离、origin 传播、并发。

use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use zpf_abi::{codec, status};

use super::fake_kernel::{wait_until, CallSpec, Harness};
use super::fixture::{env, with_handle};
use crate::entry::task_count;
use crate::{Codec, InvokeOpts, ServiceRef};

use super::fixture::TestPlugin;

fn started(id: &str) -> Harness {
    let h = Harness::new(id, 0);
    assert_eq!(h.init(b"").code, status::OK);
    assert_eq!(h.start().code, status::OK);
    h
}

fn tasks(h: &Harness) -> usize {
    task_count::<TestPlugin>(h.this())
}

#[test]
fn 一元调用往返_载荷与编码() {
    let h = started("t.unary@1.0.0");
    let mut spec = CallSpec::new(1, "echo", b"hello");
    spec.codec = codec::JSON;
    let out = h.invoke(&spec).wait();
    assert_eq!(out.code, status::OK);
    assert_eq!(out.text(), "echo:hello");
    assert_eq!(out.codec, codec::JSON);
    // 调用的全部缓冲都被释放，且恰好一次
    wait_until("缓冲释放", || {
        h.released.load(Ordering::SeqCst) >= spec.buffer_count()
    });
    assert_eq!(h.released.load(Ordering::SeqCst), spec.buffer_count());
    wait_until("任务表清空", || tasks(&h) == 0);
}

#[test]
fn 入站元数据完整送达处理函数() {
    let h = started("t.meta@1.0.0");
    let mut spec = CallSpec::new(1, "meta", b"");
    spec.caller = "caller.plugin@1.0.0#abcd".into();
    spec.origin = vec![
        ("a.plugin".into(), "1.0.0".into(), "fp-a".into()),
        ("b.plugin".into(), "2.1.0".into(), "fp-b".into()),
    ];
    spec.traceparent = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01".into();
    spec.headers = vec![("k1".into(), "v1".into()), ("k2".into(), "v2".into())];
    spec.deadline_ms = 5000;
    let out = h.invoke(&spec).wait();
    assert_eq!(out.code, status::OK);
    assert_eq!(
        out.text(),
        "caller=caller.plugin@1.0.0#abcd;origin=a.plugin/1.0.0/fp-a,b.plugin/2.1.0/fp-b;\
         trace=00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01;headers=k1=v1,k2=v2;deadline=true"
    );

    // 没有这些元数据时都是空
    let out = h.call(2, "meta", b"");
    assert_eq!(out.text(), "caller=;origin=;trace=;headers=;deadline=false");
}

#[test]
fn 处理函数返回的错误原样传给内核() {
    let h = started("t.err@1.0.0");
    for code in 1..=10u32 {
        let out = h.call(u64::from(code), "fail", code.to_string().as_bytes());
        assert_eq!(out.code, code);
        assert!(out.retryable, "处理函数显式要求可重试");
        assert_eq!(out.text(), "处理函数返回的错误");
    }
    // 未知方法
    let out = h.call(100, "no-such-method", b"");
    assert_eq!(out.code, status::INVALID_ARGUMENT);
}

#[test]
fn 非法输入以_invalid_argument_完成且不泄漏缓冲() {
    let h = started("t.bad-input@1.0.0");
    let mut spec = CallSpec::new(1, "echo", b"x");
    spec.codec = 9;
    let mut total = spec.buffer_count();
    let out = h.invoke(&spec).wait();
    assert_eq!(out.code, status::INVALID_ARGUMENT);
    assert!(out.text().contains("编码"));

    let mut spec = CallSpec::new(2, "echo", b"x");
    // 4 项，不是 3 的倍数
    spec.origin_raw = Some(super::fake_kernel::encode(&[b"a", b"b", b"c", b"d"]));
    total += spec.buffer_count();
    let out = h.invoke(&spec).wait();
    assert_eq!(out.code, status::INVALID_ARGUMENT);
    assert!(out.text().contains("origin"));

    let mut spec = CallSpec::new(3, "echo", b"x");
    spec.origin_raw = Some(vec![9, 0, 0, 0, 1]); // 声明 9 字节，只有 1 字节
    total += spec.buffer_count();
    assert_eq!(h.invoke(&spec).wait().code, status::INVALID_ARGUMENT);

    assert_eq!(h.released.load(Ordering::SeqCst), total);
}

#[test]
fn cancel_中止处理函数且_done_以_cancelled_完成() {
    let id = "t.cancel@1.0.0";
    let h = started(id);
    let e = env(id);
    let probe = h.invoke(&CallSpec::new(7, "hold", b""));
    wait_until("处理函数已挂起", || {
        e.parked.load(Ordering::SeqCst) == 1
    });
    assert_eq!(probe.count(), 0);

    h.cancel(7);
    let out = probe.wait();
    assert_eq!(out.code, status::CANCELLED);
    // 处理函数的 Future 被丢弃了（局部变量被析构）
    wait_until("处理函数被中止", || {
        e.drops.load(Ordering::SeqCst) == 1
    });
    wait_until("任务表清空", || tasks(&h) == 0);

    // 之后不会有第二次完成；重复取消与取消未知调用无害
    h.cancel(7);
    h.cancel(12345);
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(probe.count(), 1);
    assert_eq!(h.call(8, "echo", b"x").code, status::OK);
}

#[test]
fn 完成之后再_cancel_不产生第二次完成() {
    let h = started("t.cancel-late@1.0.0");
    let probe = h.invoke(&CallSpec::new(1, "echo", b"x"));
    assert_eq!(probe.wait().code, status::OK);
    h.cancel(1);
    std::thread::sleep(Duration::from_millis(30));
    assert_eq!(probe.count(), 1);
}

#[test]
fn 处理函数_panic_以_plugin_fault_完成且后续调用可用() {
    let h = started("t.panic@1.0.0");
    // 一个正在进行的慢调用不受别的调用 panic 的影响
    let slow = h.invoke(&CallSpec::new(1, "sleep", b"80"));
    let out = h.call(2, "panic", b"");
    assert_eq!(out.code, status::PLUGIN_FAULT);
    assert!(out.retryable);
    assert!(out.text().contains("处理函数炸了"), "{}", out.text());
    assert_eq!(slow.wait().code, status::OK);

    // panic 之后实例继续工作，多次 panic 也一样
    for i in 3..8 {
        assert_eq!(h.call(i, "panic", b"").code, status::PLUGIN_FAULT);
        assert_eq!(h.call(100 + i, "echo", b"ok").text(), "echo:ok");
    }
    wait_until("任务表清空", || tasks(&h) == 0);
}

#[test]
fn 并发调用互不干扰() {
    let h = started("t.concurrent@1.0.0");
    const THREADS: u64 = 8;
    const PER_THREAD: u64 = 24;
    std::thread::scope(|scope| {
        for t in 0..THREADS {
            let h = &h;
            scope.spawn(move || {
                let mut pending = Vec::new();
                for i in 0..PER_THREAD {
                    let id = t * 1000 + i + 1;
                    // 睡眠时长错开，让完成顺序与发起顺序不同
                    let (method, payload) = match i % 4 {
                        0 => ("echo", format!("p{id}")),
                        1 => ("sleep", format!("{}", (id % 7) * 5)),
                        2 => ("fail", "4".to_string()),
                        _ => ("echo", format!("q{id}")),
                    };
                    let probe = h.invoke(&CallSpec::new(id, method, payload.as_bytes()));
                    pending.push((id, method, payload, probe));
                }
                for (id, method, payload, probe) in pending {
                    let out = probe.wait();
                    match method {
                        "echo" => {
                            assert_eq!(out.code, status::OK, "调用 {id}");
                            assert_eq!(out.text(), format!("echo:{payload}"), "调用 {id}");
                        }
                        "sleep" => {
                            assert_eq!(out.code, status::OK, "调用 {id}");
                            assert_eq!(out.text(), payload, "调用 {id}");
                        }
                        _ => assert_eq!(out.code, status::INVALID_ARGUMENT, "调用 {id}"),
                    }
                    // 恰好完成一次
                    assert_eq!(probe.count(), 1, "调用 {id}");
                }
            });
        }
    });
    wait_until("任务表清空", || tasks(&h) == 0);
    let total_buffers: usize = (0..THREADS)
        .flat_map(|t| (0..PER_THREAD).map(move |i| (t, i)))
        .map(|(t, i)| {
            let (method, payload) = match i % 4 {
                0 => ("echo", format!("p{}", t * 1000 + i + 1)),
                1 => ("sleep", format!("{}", ((t * 1000 + i + 1) % 7) * 5)),
                2 => ("fail", "4".to_string()),
                _ => ("echo", format!("q{}", t * 1000 + i + 1)),
            };
            CallSpec::new(t * 1000 + i + 1, method, payload.as_bytes()).buffer_count()
        })
        .sum();
    assert_eq!(h.released.load(Ordering::SeqCst), total_buffers);
}

#[test]
fn 并发的出站调用各自拿到自己的应答() {
    let h = started("t.concurrent-out@1.0.0");
    let probes: Vec<_> = (0..48u64)
        .map(|i| {
            let payload = with_handle(9, format!("req-{i}").as_bytes());
            (i, h.invoke(&CallSpec::new(i + 1, "relay", &payload)))
        })
        .collect();
    for (i, probe) in &probes {
        let out = probe.wait();
        assert_eq!(out.code, status::OK, "调用 {i}");
        assert_eq!(out.text(), format!("k:req-{i}"));
    }
    let out_calls = h.kernel.outbound_calls();
    assert_eq!(out_calls.len(), 48);
    let mut ids: Vec<u64> = out_calls.iter().map(|c| c.call_id).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), 48, "出站 call_id 必须唯一");
    assert!(out_calls.iter().all(|c| c.handle == 9 && c.method == "m"));
}

#[test]
fn ctx_invoke_带上入站的_origin_traceparent_与_deadline() {
    let h = started("t.origin@1.0.0");
    let mut spec = CallSpec::new(1, "relay", &with_handle(5, b"payload"));
    spec.origin = vec![
        ("a.plugin".into(), "1.0.0".into(), "fp-a".into()),
        ("b.plugin".into(), "2.1.0".into(), "fp-b".into()),
    ];
    spec.traceparent = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01".into();
    spec.deadline_ms = 10_000;
    spec.headers = vec![("out-header".into(), "v".into())];
    let out = h.invoke(&spec).wait();
    assert_eq!(out.code, status::OK);
    assert_eq!(out.text(), "k:payload");

    let calls = h.kernel.outbound_calls();
    assert_eq!(calls.len(), 1);
    let call = &calls[0];
    assert_eq!(call.handle, 5);
    assert_eq!(call.method, "m");
    // origin 原样回传（三项一组，不含自己；内核会追加调用方）
    assert_eq!(
        call.origin,
        ["a.plugin", "1.0.0", "fp-a", "b.plugin", "2.1.0", "fp-b"]
    );
    assert_eq!(call.traceparent, spec.traceparent);
    // deadline 是入站的剩余时间（略少于 10s），不是 0
    assert!(
        (1..=10_000).contains(&call.deadline_ms),
        "deadline_ms = {}",
        call.deadline_ms
    );
    assert!(call.deadline_ms > 5_000, "不应该凭空缩短太多");
    // 请求头只带本次出站指定的，不继承入站的
    assert_eq!(call.headers, ["x-out", "v"]);
    assert_eq!(call.caller, "", "插件发起时 caller 由内核填写");
}

#[test]
fn 出站_deadline_取入站剩余时间与选项中较小者() {
    let h = started("t.deadline@1.0.0");

    // 选项更早
    let mut spec = CallSpec::new(1, "relay", &with_handle(5, b"a"));
    spec.deadline_ms = 10_000;
    spec.headers = vec![("timeout-ms".into(), "400".into())];
    assert_eq!(h.invoke(&spec).wait().code, status::OK);
    // 入站更早
    let mut spec = CallSpec::new(2, "relay", &with_handle(5, b"b"));
    spec.deadline_ms = 300;
    spec.headers = vec![("timeout-ms".into(), "9000".into())];
    assert_eq!(h.invoke(&spec).wait().code, status::OK);
    // 只有选项
    let mut spec = CallSpec::new(3, "relay", &with_handle(5, b"c"));
    spec.headers = vec![("timeout-ms".into(), "700".into())];
    assert_eq!(h.invoke(&spec).wait().code, status::OK);
    // 都没有
    let spec = CallSpec::new(4, "relay", &with_handle(5, b"d"));
    assert_eq!(h.invoke(&spec).wait().code, status::OK);

    let calls = h.kernel.outbound_calls();
    let by_payload = |p: &str| {
        calls
            .iter()
            .find(|c| c.payload == p.as_bytes())
            .unwrap_or_else(|| panic!("没有载荷为 {p} 的出站调用"))
            .deadline_ms
    };
    assert!((1..=400).contains(&by_payload("a")), "{}", by_payload("a"));
    assert!((1..=300).contains(&by_payload("b")), "{}", by_payload("b"));
    assert!((1..=700).contains(&by_payload("c")), "{}", by_payload("c"));
    assert_eq!(by_payload("d"), 0);
}

#[test]
fn 处理函数之外的出站调用没有_origin() {
    let id = "t.outside@1.0.0";
    let h = started(id);
    let ctx = env(id).ctx();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let reply = rt
        .block_on(ctx.invoke(
            ServiceRef(3),
            "m",
            Bytes::from_static(b"x"),
            Codec::Json,
            InvokeOpts::default().with_header("h", "1"),
        ))
        .unwrap();
    assert_eq!(
        (&reply.payload[..], reply.codec),
        (&b"k:x"[..], Codec::Json)
    );
    let call = &h.kernel.outbound_calls()[0];
    assert!(call.origin.is_empty());
    assert_eq!(call.traceparent, "");
    assert_eq!(call.deadline_ms, 0);
    assert_eq!(call.headers, ["h", "1"]);
    assert_eq!(call.codec, codec::JSON);
}

#[test]
fn 下游的错误原样返回给插件代码() {
    let h = started("t.downstream@1.0.0");
    // 内核已经把下游的 PLUGIN_FAULT 转成了 UNAVAILABLE（消息带前缀），SDK 不再改写
    h.kernel.set_invoke_hook(|_, _, done| {
        done.err(status::UNAVAILABLE, "下游插件故障: boom");
    });
    let out = h.call(1, "relay", &with_handle(1, b""));
    assert_eq!(out.code, status::UNAVAILABLE);
    assert!(out.text().contains("下游插件故障: boom"), "{}", out.text());

    // 其他错误码也原样透传（不会被误当成本插件的故障）
    for code in [
        status::NOT_FOUND,
        status::PERMISSION_DENIED,
        status::DEADLINE_EXCEEDED,
    ] {
        h.kernel
            .set_invoke_hook(move |_, _, done| done.err(code, "下游的错误"));
        let out = h.call(2, "relay", &with_handle(1, b""));
        assert_eq!(out.code, code);
    }
    // 即使内核（按某个版本的行为）真的送来 PLUGIN_FAULT，SDK 也只是原样转交
    h.kernel
        .set_invoke_hook(|_, _, done| done.err(status::PLUGIN_FAULT, "原样"));
    assert_eq!(
        h.call(3, "relay", &with_handle(1, b"")).code,
        status::PLUGIN_FAULT
    );
    // 未知的状态码按 INTERNAL 处理
    h.kernel
        .set_invoke_hook(|_, _, done| done.err(77, "未知码"));
    let out = h.call(4, "relay", &with_handle(1, b""));
    assert_eq!(out.code, status::INTERNAL);
    assert!(out.text().contains("77"));
}

#[test]
fn 处理函数被取消时出站调用也被取消() {
    let h = started("t.cancel-out@1.0.0");
    h.kernel.hold_invokes();
    let probe = h.invoke(&CallSpec::new(9, "relay", &with_handle(1, b"x")));
    wait_until("出站调用到达内核", || {
        h.kernel.outbound_calls().len() == 1
    });
    let out_id = h.kernel.outbound_calls()[0].call_id;

    h.cancel(9);
    assert_eq!(probe.wait().code, status::CANCELLED);
    // 丢弃处理函数里等待中的 `ctx.invoke` Future 会通知内核取消
    wait_until("内核收到取消", || {
        h.kernel.cancels.lock().unwrap().contains(&out_id)
    });
    assert!(
        h.kernel.held.lock().unwrap().is_empty(),
        "内核已完成被取消的调用"
    );
    wait_until("任务表清空", || tasks(&h) == 0);
}

#[test]
fn 内核重复完成同一个出站调用只有第一次生效() {
    let h = started("t.double-complete@1.0.0");
    h.kernel.set_invoke_hook(|_, _, done| {
        done.ok(b"first", codec::RAW);
        // 真内核有完成表兜底；SDK 一侧同样用表键做 ctx，重复完成查不到表项，只是被忽略
        done.ok(b"second", codec::RAW);
        done.err(status::INTERNAL, "third");
    });
    let out = h.call(1, "relay", &with_handle(1, b""));
    assert_eq!((out.code, out.text().as_str()), (status::OK, "first"));
}
