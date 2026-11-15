//! `native` 模块的测试：用手写的假插件（`testing.rs`）驱动 `NativeInstance`，
//! 并让假插件通过 `ZHostApi` 回调真实的内核（注册表、路由、`Kernel`）。

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use zpf_abi::{codec, frame_kind, status, ZBytes, ZFrame, ZResult, ZStreamParams};

use super::host_api::set_inject_panic;
use super::testing::*;
use super::*;
use crate::error::ErrorCode;
use crate::host::PluginFactory;
use crate::instance::{Call, Metadata};
use crate::kernel::{Kernel, PluginSpec};
use crate::manifest::Manifest;
use crate::router::BindMode;
use crate::state::PluginState;
use crate::stream::{self, Frame, StreamEnd, StreamLimits};
use crate::testutil::{looks_up, manifest_toml, plugin_id, MockFactory, MockInstance};

fn limits(initial_credit: u32, max_frame_size: usize) -> StreamLimits {
    StreamLimits {
        initial_credit,
        max_frame_size,
    }
}

fn mk_call(method: &str, payload: &[u8]) -> Call {
    Call {
        method: method.to_string(),
        payload: Bytes::copy_from_slice(payload),
        codec: Codec::Raw,
        meta: Metadata::default(),
        handles: Vec::new(),
        object_id: 0,
    }
}

/// 以消费者身份向假提供者打开一条流，返回消费者端点。
async fn open_provider_stream(
    run: &Running,
    method: &str,
    payload: &[u8],
    limits: StreamLimits,
) -> StreamEnd {
    let (consumer, provider, _control) = stream::pair(limits, &no_cancel(), ());
    within(run.instance.open_stream(mk_call(method, payload), provider))
        .await
        .unwrap();
    consumer
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

// ===========================================================================
// 1. 生命周期
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lifecycle_runs_in_order_and_destroy_happens_on_drop() {
    let env = Env::new();
    let run = load(&env, "test.fk-life", "").await;
    run.instance
        .init(Bytes::from_static(b"a = 1"))
        .await
        .unwrap();
    run.instance.start().await.unwrap();
    run.instance.stop().await.unwrap();
    assert_eq!(run.fake.events(), ["init", "start", "stop"]);
    assert_eq!(
        run.fake.config.lock().unwrap().as_deref(),
        Some(&b"a = 1"[..]),
        "配置原样传给插件"
    );
    assert_eq!(run.fake.destroyed.load(Ordering::SeqCst), 0);

    let fake = run.fake.clone();
    drop(run);
    assert_eq!(
        fake.destroyed.load(Ordering::SeqCst),
        1,
        "Drop 调用了 destroy"
    );
    assert_eq!(fake.events(), ["init", "start", "stop", "destroy"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lifecycle_failures_carry_code_and_message() {
    let env = Env::new();
    let run = load(&env, "test.fk-life-fail", "").await;
    run.fake.fail_init.store(true, Ordering::SeqCst);
    run.fake.fail_start.store(true, Ordering::SeqCst);
    run.fake.fail_stop.store(true, Ordering::SeqCst);

    let err = run.instance.init(Bytes::new()).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::Internal);
    assert!(
        err.message.contains("init") && err.message.contains("测试注入"),
        "{err}"
    );
    let err = run.instance.start().await.unwrap_err();
    assert_eq!(err.code, ErrorCode::Unavailable);
    assert!(err.retryable);
    let err = run.instance.stop().await.unwrap_err();
    assert_eq!(err.code, ErrorCode::Internal);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kernel_runs_a_native_plugin_through_its_whole_life() {
    // 假插件扮演 test.echo，纯 Rust 的消费者通过内核调用它
    let fake = Fake::named("test.echo");
    fake.register
        .lock()
        .unwrap()
        .push("test.echo/echo@1.0.0".into());
    let provider = PluginSpec::new(
        Manifest::parse(
            &manifest_toml("test.echo", "1.0.0", PROVIDES_ECHO),
            "t.toml",
        )
        .unwrap(),
        Arc::new(factory()),
    );
    let consumer_factory = Arc::new(
        MockFactory::new(MockInstance::new("test.consumer"))
            .with_init(looks_up("test.echo/echo@^1")),
    );
    let consumer = PluginSpec::new(
        Manifest::parse(
            &manifest_toml("test.consumer", "1.0.0", REQUIRES_ECHO),
            "t.toml",
        )
        .unwrap(),
        consumer_factory.clone(),
    );
    let kernel = Kernel::builder()
        .plugin(provider)
        .plugin(consumer)
        .build()
        .unwrap();
    kernel.start().await.unwrap();
    assert_eq!(kernel.state("test.echo"), Some(PluginState::Active));
    assert_eq!(kernel.state("test.consumer"), Some(PluginState::Active));

    let host = consumer_factory.host();
    let handle = host
        .lookup_one("test.echo/echo@^1", None, BindMode::Rebindable)
        .unwrap();
    let reply = within(host.invoke(
        handle,
        "echo",
        Bytes::from_static(b"hi"),
        Codec::Raw,
        InvokeOpts::default(),
    ))
    .await
    .unwrap();
    assert_eq!(text(&reply.payload), "fake:hi");

    kernel.shutdown().await;
    assert_eq!(kernel.state("test.echo"), Some(PluginState::Unloaded));
    wait_until("实例被销毁", || {
        fake.destroyed.load(Ordering::SeqCst) == 1
    })
    .await;
    assert_eq!(fake.events(), ["init", "start", "stop", "destroy"]);
}

// ===========================================================================
// 2. 一元调用与元数据
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unary_call_round_trips_payload_and_metadata() {
    let env = Env::new();
    let run = load_and_start(&env, "test.fk-unary", "").await;

    let call = Call {
        method: "echo".into(),
        payload: Bytes::from_static(b"hello"),
        codec: Codec::Json,
        meta: Metadata {
            caller: Some(plugin_id("test.a")),
            origin: vec![plugin_id("test.x"), plugin_id("test.a")],
            traceparent: Some("00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01".into()),
            deadline: Some(tokio::time::Instant::now() + Duration::from_secs(5)),
            headers: [
                ("k1".to_string(), "v1".to_string()),
                ("k2".into(), "v2".into()),
            ]
            .into_iter()
            .collect(),
        },
        handles: Vec::new(),
        object_id: 0,
    };
    let reply = within(run.instance.invoke(call)).await.unwrap();
    assert_eq!(text(&reply.payload), "fake:hello");
    assert_eq!(reply.codec, Codec::Json, "应答编码原样带回");

    let seen = run.fake.call(0);
    assert!(seen.call_id > 0);
    assert_eq!(seen.method, "echo");
    assert_eq!(seen.payload, b"hello");
    assert_eq!(seen.codec, codec::JSON);
    assert_eq!(seen.caller, plugin_id("test.a").to_string());
    assert_eq!(
        seen.origin,
        [
            (
                "test.x".to_string(),
                "1.0.0".to_string(),
                plugin_id("test.x").publisher
            ),
            (
                "test.a".to_string(),
                "1.0.0".to_string(),
                plugin_id("test.a").publisher
            ),
        ],
        "origin 每个插件占三项：名称、版本、发布者完整指纹"
    );
    assert_eq!(
        seen.traceparent,
        "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"
    );
    assert_eq!(
        seen.headers,
        [("k1".into(), "v1".into()), ("k2".into(), "v2".into())]
    );
    assert!(
        (4000..=5000).contains(&seen.deadline_ms),
        "剩余毫秒数，实际 {}",
        seen.deadline_ms
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unary_call_without_optional_metadata_sends_empty_fields() {
    let env = Env::new();
    let run = load_and_start(&env, "test.fk-unary-empty", "").await;
    within(run.instance.invoke(mk_call("echo", b"")))
        .await
        .unwrap();
    let seen = run.fake.call(0);
    assert_eq!(seen.caller, "");
    assert!(seen.origin.is_empty());
    assert_eq!(seen.traceparent, "");
    assert!(seen.headers.is_empty());
    assert_eq!(seen.deadline_ms, 0, "没有 deadline 时为 0");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_deadline_is_sent_as_one_millisecond_not_as_no_deadline() {
    let mut call = mk_call("echo", b"");
    call.meta.deadline = Some(tokio::time::Instant::now());
    let zcall = build_zcall(1, call);
    assert_eq!(
        zcall.deadline_ms, 1,
        "0 表示没有 deadline，已经到期的不能变成 0"
    );
    let mut zcall = zcall;
    // SAFETY: `zcall` 的缓冲都是 `owned_bytes` 生成的，各释放一次。
    unsafe {
        zcall.method.release();
        zcall.payload.release();
        zcall.caller.release();
        zcall.origin.release();
        zcall.traceparent.release();
        zcall.headers.release();
        zcall.handles.release();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn completion_before_invoke_returns_is_supported() {
    let env = Env::new();
    let run = load_and_start(&env, "test.fk-sync-done", "").await;
    let reply = within(run.instance.invoke(mk_call("sync", b"")))
        .await
        .unwrap();
    assert_eq!(text(&reply.payload), "sync");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_method_is_reported_by_the_plugin() {
    let env = Env::new();
    let run = load_and_start(&env, "test.fk-unknown-method", "").await;
    let err = within(run.instance.invoke(mk_call("nope", b"")))
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert!(err.message.contains("nope"));
}

// ===========================================================================
// 3. 取消
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_the_invoke_future_sends_cancel_to_the_plugin() {
    let env = Env::new();
    let run = load_and_start(&env, "test.fk-cancel", "").await;

    let outcome = tokio::time::timeout(
        Duration::from_millis(100),
        run.instance.invoke(mk_call("hold", b"")),
    )
    .await;
    assert!(outcome.is_err(), "插件一直不完成，应当超时");

    wait_until("插件收到 cancel", || {
        !run.fake.cancels.lock().unwrap().is_empty()
    })
    .await;
    let call_id = run.fake.call(0).call_id;
    assert_eq!(*run.fake.cancels.lock().unwrap(), [call_id]);
    // 插件按约定以 CANCELLED 完成了 `done`：此时处理器已被注销，这次完成被忽略，不应有任何副作用
    wait_until("被取消的 done 已经调用", || {
        run.fake.held_completed.load(Ordering::SeqCst) == 1
    })
    .await;
    // 实例仍然可用
    let reply = within(run.instance.invoke(mk_call("echo", b"x")))
        .await
        .unwrap();
    assert_eq!(text(&reply.payload), "fake:x");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finished_calls_do_not_send_cancel() {
    let env = Env::new();
    let run = load_and_start(&env, "test.fk-no-cancel", "").await;
    for _ in 0..5 {
        within(run.instance.invoke(mk_call("echo", b"x")))
            .await
            .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(run.fake.cancels.lock().unwrap().is_empty());
}

// ===========================================================================
// 4. 完成回调的安全性
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn duplicate_done_is_ignored() {
    let env = Env::new();
    let run = load_and_start(&env, "test.fk-dup", "").await;
    for _ in 0..20 {
        run.fake.dup_finished.store(false, Ordering::SeqCst);
        let reply = within(run.instance.invoke(mk_call("dup", b"")))
            .await
            .unwrap();
        assert_eq!(text(&reply.payload), "first", "只有第一次完成有效");
        wait_until("插件把三次 done 都调完", || {
            run.fake.dup_finished.load(Ordering::SeqCst)
        })
        .await;
    }
    // 实例没有被重复完成搞坏
    let reply = within(run.instance.invoke(mk_call("echo", b"ok")))
        .await
        .unwrap();
    assert_eq!(text(&reply.payload), "fake:ok");
}

#[test]
fn completion_table_runs_a_handler_once_and_releases_every_buffer() {
    let ran = Arc::new(AtomicUsize::new(0));
    let released = Arc::new(AtomicUsize::new(0));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (_key, done) = completion::register({
        let (ran, seen) = (ran.clone(), seen.clone());
        Box::new(move |r| {
            ran.fetch_add(1, Ordering::SeqCst);
            seen.lock().unwrap().push(r.payload.clone());
        })
    });
    let mk = || {
        let mut result = ZResult::ok(counted(b"payload", &released), codec::RAW);
        result.details = counted(b"details", &released);
        result
    };
    // SAFETY: 完成回调按 ABI 约定接收所有权；重复调用正是要验证的场景。
    unsafe {
        (done.complete)(done.ctx, mk());
        (done.complete)(done.ctx, mk());
        (done.complete)(done.ctx, mk());
    }
    assert_eq!(ran.load(Ordering::SeqCst), 1, "处理器只运行一次");
    assert_eq!(seen.lock().unwrap()[0], Bytes::from_static(b"payload"));
    assert_eq!(released.load(Ordering::SeqCst), 6, "三次完成的缓冲都被释放");
}

#[test]
fn unregistered_completion_is_ignored_but_buffers_are_released() {
    let ran = Arc::new(AtomicUsize::new(0));
    let released = Arc::new(AtomicUsize::new(0));
    let (key, done) = completion::register({
        let ran = ran.clone();
        Box::new(move |_| {
            ran.fetch_add(1, Ordering::SeqCst);
        })
    });
    assert!(completion::unregister(key), "第一次注销取到了处理器");
    assert!(!completion::unregister(key), "第二次什么也没有");
    let mut late = ZResult::ok(counted(b"late", &released), codec::RAW);
    late.details = counted(b"details", &released);
    // SAFETY: 同上。
    unsafe { (done.complete)(done.ctx, late) };
    assert_eq!(ran.load(Ordering::SeqCst), 0);
    assert_eq!(
        released.load(Ordering::SeqCst),
        2,
        "payload 与 details 都已释放"
    );
}

#[test]
fn completion_with_a_bogus_ctx_is_harmless() {
    let released = Arc::new(AtomicUsize::new(0));
    let (_key, done) = completion::register(Box::new(|_| {}));
    // 构造一个从未登记过的键：回调必须只忽略，不能把它当指针使用
    let bogus = zpf_abi::ZCompletion {
        ctx: usize::MAX as *mut std::ffi::c_void,
        complete: done.complete,
    };
    // SAFETY: 同上。
    unsafe { (bogus.complete)(bogus.ctx, ZResult::ok(counted(b"x", &released), codec::RAW)) };
    assert_eq!(released.load(Ordering::SeqCst), 1, "迟到的结果也要释放缓冲");
}

#[test]
fn panicking_completion_handler_does_not_cross_the_ffi_boundary() {
    let (_key, done) = completion::register(Box::new(|_| panic!("处理器 panic（测试注入）")));
    // SAFETY: 同上；如果 panic 逃出来，这个测试会失败。
    unsafe { (done.complete)(done.ctx, ZResult::ok(ZBytes::EMPTY, codec::RAW)) };
}

// ===========================================================================
// 5. 错误码转换
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn done_with_plugin_fault_becomes_plugin_fault_error() {
    let env = Env::new();
    let run = load_and_start(&env, "test.fk-fault", "").await;
    let err = within(run.instance.invoke(mk_call("status", b"9")))
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PluginFault);
    assert!(err.retryable, "PluginFault 默认可重试");
    assert!(err.message.contains("测试注入"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_status_code_maps_to_the_matching_error_code() {
    let env = Env::new();
    let run = load_and_start(&env, "test.fk-codes", "").await;
    for n in 1..=10u32 {
        let err = within(
            run.instance
                .invoke(mk_call("status", n.to_string().as_bytes())),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::from_u32(n).unwrap(), "状态码 {n}");
    }
    let err = within(run.instance.invoke(mk_call("status", b"99")))
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Internal, "未知状态码不能冒充已知错误");
    assert!(err.message.contains("99"));
}

// ===========================================================================
// 6. 流：内核为消费者，插件为提供者
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn provider_stream_is_gated_by_credit_and_delivers_in_order() {
    let env = Env::with_limits(limits(2, 1024));
    let run = load_and_start(&env, "test.fk-count", "").await;
    let mut consumer = open_provider_stream(&run, "count", b"10", limits(2, 1024)).await;

    // 消费者一直不读：假提供者只有 2 点初始额度，内核向消费者最多再放 2 个帧，
    // 所以最多发出 4 个，之后被 `stream_grant` 门控
    wait_until("提供者发满额度", || {
        run.fake.sent.load(Ordering::SeqCst) >= 4
    })
    .await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        run.fake.sent.load(Ordering::SeqCst),
        4,
        "额度用完后发送被门控"
    );

    // 消费者开始读并归还额度，全部 10 个帧按序到达，然后是 End
    for i in 0..10 {
        match within(consumer.rx.recv()).await {
            Some(Frame::Data(data)) => assert_eq!(text(&data), i.to_string()),
            other => panic!("第 {i} 帧期望数据，实际是 {other:?}"),
        }
        consumer.rx.grant(1);
    }
    assert_eq!(within(consumer.rx.recv()).await, Some(Frame::End));
    assert_eq!(run.fake.sent.load(Ordering::SeqCst), 10);
    within(consumer.tx.send(Frame::End)).await.unwrap();
    // 消费者也结束它的方向之后，两个方向都结束，流表被清空
    wait_until("流表清空", || {
        run.native.host_state().stream_count() == 0
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kernel_assigns_even_sids_starting_at_two() {
    let env = Env::new();
    let run = load_and_start(&env, "test.fk-sids", "").await;
    let _a = open_provider_stream(&run, "idle", b"", limits(4, 1024)).await;
    let _b = open_provider_stream(&run, "idle", b"", limits(4, 1024)).await;
    let sids: Vec<u64> = run
        .fake
        .stream_opens
        .lock()
        .unwrap()
        .iter()
        .map(|(sid, _, _)| *sid)
        .collect();
    assert_eq!(sids, [2, 4]);
    let params = run.fake.stream_opens.lock().unwrap()[0].1;
    assert_eq!(
        params,
        ZStreamParams {
            initial_credit: 16,
            max_frame_size: 1024 * 1024
        },
        "流参数来自内核配置"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn frames_to_the_plugin_are_gated_by_its_stream_grant() {
    let env = Env::with_limits(limits(2, 1024));
    let run = load_and_start(&env, "test.fk-nogrant", "").await;
    let mut consumer = open_provider_stream(&run, "sink-nogrant", b"", limits(2, 1024)).await;

    consumer
        .tx
        .send(Frame::Data(Bytes::from_static(b"1")))
        .await
        .unwrap();
    consumer
        .tx
        .send(Frame::Data(Bytes::from_static(b"2")))
        .await
        .unwrap();
    let blocked = tokio::time::timeout(
        Duration::from_millis(150),
        consumer.tx.send(Frame::Data(Bytes::from_static(b"3"))),
    )
    .await;
    assert!(blocked.is_err(), "插件没有 stream_grant，第三帧应当被挡住");

    // 假插件通过 ZHostApi.stream_grant 授予额度：对应 `rx.grant`
    FakeHost::new(&run.fake).stream_grant(2, 1);
    within(consumer.tx.send(Frame::Data(Bytes::from_static(b"3"))))
        .await
        .unwrap();
    wait_until("插件收到三帧", || {
        run.fake.stream(2).data().len() == 3
    })
    .await;
    assert_eq!(run.fake.stream(2).data(), [b"1", b"2", b"3"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn frames_flow_both_ways_and_end_is_echoed() {
    let env = Env::with_limits(limits(2, 1024));
    let run = load_and_start(&env, "test.fk-sink", "").await;
    let mut consumer = open_provider_stream(&run, "sink", b"", limits(2, 1024)).await;
    for i in 0..6 {
        within(consumer.tx.send(Frame::Data(Bytes::from(i.to_string()))))
            .await
            .unwrap();
    }
    within(consumer.tx.send(Frame::End)).await.unwrap();
    assert_eq!(within(consumer.rx.recv()).await, Some(Frame::End));
    let stream = run.fake.stream(2);
    assert_eq!(
        stream.data(),
        [b"0", b"1", b"2", b"3", b"4", b"5"],
        "6 帧都用额度换来了"
    );
    assert_eq!(stream.kinds().last(), Some(&frame_kind::END));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejected_stream_open_fails_and_leaves_no_entry() {
    let env = Env::new();
    let run = load_and_start(&env, "test.fk-reject", "").await;
    let (_consumer, provider, _c) = stream::pair(limits(4, 1024), &no_cancel(), ());
    let err = within(run.instance.open_stream(mk_call("reject", b""), provider))
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert_eq!(
        run.native.host_state().stream_count(),
        0,
        "失败的流不留条目"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plugin_error_frame_terminates_the_stream_for_the_peer() {
    let env = Env::new();
    let run = load_and_start(&env, "test.fk-err-frame", "").await;
    let mut consumer = open_provider_stream(&run, "idle", b"", limits(4, 1024)).await;
    FakeHost::new(&run.fake).stream_frame(
        2,
        frame_kind::ERROR,
        status::RESOURCE_EXHAUSTED,
        b"boom",
    );
    match within(consumer.rx.recv()).await {
        Some(Frame::Error(e)) => {
            assert_eq!(e.code, ErrorCode::ResourceExhausted);
            assert_eq!(e.message, "boom");
        }
        other => panic!("期望错误帧，实际是 {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_leaving_the_stream_notifies_the_plugin() {
    let env = Env::new();
    let run = load_and_start(&env, "test.fk-peer-left", "").await;
    let consumer = open_provider_stream(&run, "idle", b"", limits(4, 1024)).await;
    drop(consumer); // 没有发送 End 就离开
    wait_until("插件收到错误帧", || {
        run.fake.stream(2).kinds().contains(&frame_kind::ERROR)
    })
    .await;
    let frames = run.fake.stream(2).frames();
    let error = frames.iter().find(|f| f.kind == frame_kind::ERROR).unwrap();
    assert_eq!(error.code, status::CANCELLED);
    wait_until("流表清空", || {
        run.native.host_state().stream_count() == 0
    })
    .await;
}

// ===========================================================================
// 7. 流：插件为消费者（ZHostApi.open_stream）
// ===========================================================================

async fn consumer_with_mock(env: &Env, name: &str) -> (Running, FakeHost, u64) {
    let run = load_and_start(env, name, REQUIRES_ECHO).await;
    let host = FakeHost::new(&run.fake);
    let handle = le_u64(&host.lookup_one("test.echo/echo@^1", "", 0));
    (run, host, handle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plugin_can_open_a_stream_and_receive_frames() {
    let env = Env::with_limits(limits(4, 1024));
    env.publish_mock(MockInstance::new("test.echo"));
    let (run, host, handle) = consumer_with_mock(&env, "test.fk-consumer-count").await;

    let stream = run.fake.expect_stream(1, 0, true);
    let result = within(host.open_stream(handle, &CallSpec::new(1, "count", b"3"), 1))
        .await
        .unwrap();
    assert_eq!(result.code, status::OK);
    assert_eq!(
        ZStreamParams::from_le_bytes(&result.payload),
        Some(ZStreamParams {
            initial_credit: 4,
            max_frame_size: 1024
        })
    );

    wait_until("收到 3 个数据帧和 End", || stream.kinds().len() == 4).await;
    assert_eq!(stream.data(), [b"0", b"1", b"2"]);
    assert_eq!(stream.kinds().last(), Some(&frame_kind::END));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plugin_stream_echo_round_trip_uses_credit_both_ways() {
    let env = Env::with_limits(limits(4, 1024));
    env.publish_mock(MockInstance::new("test.echo"));
    let (run, host, handle) = consumer_with_mock(&env, "test.fk-consumer-echo").await;

    let stream = run.fake.expect_stream(3, 4, true);
    let result = within(host.open_stream(handle, &CallSpec::new(2, "echo", b""), 3))
        .await
        .unwrap();
    assert_eq!(result.code, status::OK);

    for payload in [&b"a"[..], b"b", b"c"] {
        // 与 SDK 的 `StreamSender::send` 一致：先在本地信号量取额度，再发帧
        assert!(stream.take_credit(&run.fake));
        host.stream_frame(3, frame_kind::DATA, 0, payload);
    }
    host.stream_frame(3, frame_kind::END, 0, b"");

    wait_until("回显了 3 个帧和 End", || stream.kinds().len() == 4).await;
    assert_eq!(stream.data(), [b"a", b"b", b"c"]);
    assert_eq!(stream.kinds().last(), Some(&frame_kind::END));
    wait_until("流表清空", || {
        run.native.host_state().stream_count() == 0
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plugin_stream_open_validates_sid_and_cleans_up_on_failure() {
    let env = Env::new();
    env.publish_mock(MockInstance::new("test.echo"));
    let (run, host, handle) = consumer_with_mock(&env, "test.fk-consumer-sid").await;

    // 偶数 sid 属于内核
    let result = within(host.open_stream(handle, &CallSpec::new(1, "count", b"1"), 2))
        .await
        .unwrap();
    assert_eq!(result.code, status::INVALID_ARGUMENT);

    // 提供者不认识的流方法：失败，条目被回收，同一个 sid 可以重新使用
    let result = within(host.open_stream(handle, &CallSpec::new(2, "nope", b""), 5))
        .await
        .unwrap();
    assert_eq!(result.code, status::INVALID_ARGUMENT);
    assert_eq!(run.native.host_state().stream_count(), 0);

    let _ = run.fake.expect_stream(5, 0, true);
    let result = within(host.open_stream(handle, &CallSpec::new(3, "echo", b""), 5))
        .await
        .unwrap();
    assert_eq!(result.code, status::OK, "失败的 sid 可以复用");
    // 5 号流仍在使用，重复打开被拒绝
    let result = within(host.open_stream(handle, &CallSpec::new(4, "echo", b""), 5))
        .await
        .unwrap();
    assert_eq!(result.code, status::INVALID_ARGUMENT);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oversized_plugin_frame_terminates_the_stream_with_invalid_argument() {
    let env = Env::with_limits(limits(4, 4));
    env.publish_mock(MockInstance::new("test.echo"));
    let (run, host, handle) = consumer_with_mock(&env, "test.fk-oversize").await;
    let stream = run.fake.expect_stream(1, 4, true);
    let result = within(host.open_stream(handle, &CallSpec::new(1, "echo", b""), 1))
        .await
        .unwrap();
    assert_eq!(result.code, status::OK);

    host.stream_frame(1, frame_kind::DATA, 0, b"12345");
    wait_until("插件收到错误帧", || {
        stream.kinds().contains(&frame_kind::ERROR)
    })
    .await;
    let error = stream
        .frames()
        .into_iter()
        .find(|f| f.kind == frame_kind::ERROR)
        .unwrap();
    assert_eq!(error.code, status::INVALID_ARGUMENT);
    wait_until("流表清空", || {
        run.native.host_state().stream_count() == 0
    })
    .await;
}

// 单线程运行时：测试线程连续调用宿主函数期间桥接任务得不到运行机会，排队的帧数是确定的
#[tokio::test]
async fn plugin_sending_beyond_its_credit_is_a_protocol_violation() {
    let env = Env::with_limits(limits(1, 1024));
    env.publish_mock(MockInstance::new("test.echo"));
    let (run, host, handle) = consumer_with_mock(&env, "test.fk-overcredit").await;
    let stream = run.fake.expect_stream(1, 1, false);
    let result = within(host.open_stream(handle, &CallSpec::new(1, "echo", b""), 1))
        .await
        .unwrap();
    assert_eq!(result.code, status::OK);

    // 额度只有 1，却连续发 3 帧
    for _ in 0..3 {
        host.stream_frame(1, frame_kind::DATA, 0, b"x");
    }
    within(async {
        while !stream.kinds().contains(&frame_kind::ERROR) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    let error = stream
        .frames()
        .into_iter()
        .find(|f| f.kind == frame_kind::ERROR)
        .unwrap();
    assert_eq!(error.code, status::RESOURCE_EXHAUSTED);
}

// ===========================================================================
// 8. ZHostApi：注册、查找、调用
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn register_lookup_and_release_through_the_host_api() {
    let env = Env::new();
    env.publish_mock(MockInstance::new("test.echo"));
    let extra = format!(
        "{REQUIRES_ECHO}\n[[provides]]\ninterface = \"test.fk-api/api@1.0.0\"\nattributes = {{ tier = \"d\" }}"
    );
    // 只装入、不启动：能力只能在 init 阶段（发布之前）注册
    let run = load(&env, "test.fk-api", &extra).await;
    let host = FakeHost::new(&run.fake);

    // register：声明过的接口成功，返回 8 字节小端的注册号；没声明的被拒绝
    let result = host.register("test.fk-api/api@1.0.0", &[("tier", "gold")]);
    assert_eq!(result.code, status::OK);
    assert_eq!(result.payload.len(), 8);
    assert_eq!(
        host.register("test.fk-api/other@1.0.0", &[]).code,
        status::PERMISSION_DENIED
    );
    assert_eq!(host.register("bad", &[]).code, status::INVALID_ARGUMENT);

    // register_anonymous：token 为 0 无效；成功时返回 8 字节小端的句柄，句柄可以释放一次
    assert_eq!(host.register_anonymous(0).code, status::INVALID_ARGUMENT);
    let object = host.register_anonymous(7);
    assert_eq!(object.code, status::OK);
    assert_eq!(object.payload.len(), 8);
    assert_eq!(host.release_handle(le_u64(&object)).code, status::OK);

    // lookup_one：两种模式；未知模式、坏选择器、未声明的包
    let rebindable = le_u64(&host.lookup_one("test.echo/echo@^1", "", 0));
    let sticky = le_u64(&host.lookup_one("test.echo/echo@^1", "vendor=zpf", 1));
    assert_ne!(rebindable, sticky);
    assert_eq!(
        host.lookup_one("test.echo/echo@^1", "", 7).code,
        status::INVALID_ARGUMENT
    );
    assert_eq!(
        host.lookup_one("test.echo/echo@^1", "novalue", 0).code,
        status::INVALID_ARGUMENT
    );
    assert_eq!(
        host.lookup_one("test.other/x@^1", "", 0).code,
        status::PERMISSION_DENIED
    );
    assert_eq!(
        host.lookup_one("test.echo/echo@^1", "vendor=nobody", 0)
            .code,
        status::NOT_FOUND
    );

    // lookup_all：当前成员的 sticky 句柄快照，每个 8 字节
    let all = host.lookup_all("test.echo/echo@^1", "");
    assert_eq!(all.code, status::OK);
    assert_eq!(all.payload.len(), 8);
    let member = u64::from_le_bytes(all.payload[..8].try_into().unwrap());
    let reply = within(host.invoke(member, &CallSpec::new(1, "echo", b"m")))
        .await
        .unwrap();
    assert_eq!(text(&reply.payload), "test.echo:m");

    // release_handle：成功一次，第二次 NotFound
    assert_eq!(host.release_handle(rebindable).code, status::OK);
    assert_eq!(host.release_handle(rebindable).code, status::NOT_FOUND);
    let result = within(host.invoke(rebindable, &CallSpec::new(2, "echo", b"")))
        .await
        .unwrap();
    assert_eq!(result.code, status::NOT_FOUND, "释放后的句柄不可再用");

    // log：全部级别（含越界级别）都不会出问题
    for level in 0..6 {
        host.log(level, "来自假插件的日志");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_invoke_forwards_metadata_and_adds_the_caller_to_origin() {
    let env = Env::new();
    let provider = env.publish_mock(MockInstance::new("test.echo"));
    let (run, host, handle) = consumer_with_mock(&env, "test.fk-meta").await;

    let spec = CallSpec::new(1, "echo", b"hi")
        .origin(&[plugin_id("test.x"), plugin_id("test.y")])
        .headers(&[("h", "1")])
        .traceparent("00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01")
        .deadline_ms(5000);
    let result = within(host.invoke(handle, &spec)).await.unwrap();
    assert_eq!(result.code, status::OK);
    assert_eq!(text(&result.payload), "test.echo:hi");
    assert_eq!(result.codec, codec::RAW);

    let seen = provider.last_call.lock().unwrap().clone().unwrap();
    assert_eq!(
        seen.meta.caller,
        Some(run.host.plugin_id().clone()),
        "caller 由内核按实例身份填写"
    );
    assert_eq!(
        seen.meta.origin,
        [
            plugin_id("test.x"),
            plugin_id("test.y"),
            run.host.plugin_id().clone()
        ],
        "origin 是入站链加上调用方自己"
    );
    assert_eq!(seen.meta.headers["h"], "1");
    assert_eq!(
        seen.meta.traceparent.as_deref(),
        Some("00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01")
    );
    let remaining = seen.meta.deadline.unwrap() - tokio::time::Instant::now();
    assert!(remaining > Duration::from_secs(3) && remaining <= Duration::from_secs(5));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_invoke_completes_done_with_errors_for_bad_arguments() {
    let env = Env::new();
    env.publish_mock(MockInstance::new("test.echo"));
    let (_run, host, handle) = consumer_with_mock(&env, "test.fk-bad-args").await;

    let cases: Vec<(&str, CallSpec, u64)> = vec![
        // origin 项数不是 3 的倍数
        (
            "origin 项数",
            CallSpec::new(1, "echo", b"").raw_origin(&["a", "1.0.0"]),
            handle,
        ),
        // origin 里的版本无效
        (
            "origin 版本",
            CallSpec::new(2, "echo", b"").raw_origin(&[
                "test.x",
                "not-a-version",
                &plugin_id("x").publisher,
            ]),
            handle,
        ),
        // origin 里的发布者不是合法指纹
        (
            "origin 指纹",
            CallSpec::new(3, "echo", b"").raw_origin(&["test.x", "1.0.0", "ed25519:short"]),
            handle,
        ),
        // 列表编码被截断
        (
            "origin 截断",
            CallSpec::new(4, "echo", b"").raw_origin_bytes(vec![9, 0, 0, 0, b'a']),
            handle,
        ),
        // 路由拒绝坏的 traceparent
        (
            "traceparent",
            CallSpec::new(5, "echo", b"").traceparent("nope"),
            handle,
        ),
        // 保留的请求头前缀
        (
            "保留头",
            CallSpec::new(6, "echo", b"").headers(&[("zpf-x", "1")]),
            handle,
        ),
    ];
    for (what, spec, handle) in cases {
        let result = within(host.invoke(handle, &spec)).await.unwrap();
        assert_eq!(result.code, status::INVALID_ARGUMENT, "{what}");
    }

    // 未知的编码字节
    let mut spec = CallSpec::new(7, "echo", b"");
    spec.codec = 9;
    assert_eq!(
        within(host.invoke(handle, &spec)).await.unwrap().code,
        status::INVALID_ARGUMENT
    );
    // 句柄不存在
    let result = within(host.invoke(987_654, &CallSpec::new(8, "echo", b"")))
        .await
        .unwrap();
    assert_eq!(result.code, status::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn downstream_plugin_fault_is_translated_to_unavailable() {
    let env = Env::new();
    env.publish_mock(MockInstance::new("test.echo").with_fail_code(ErrorCode::PluginFault));
    let (_run, host, handle) = consumer_with_mock(&env, "test.fk-i4").await;

    let result = within(host.invoke(handle, &CallSpec::new(1, "fail", b"")))
        .await
        .unwrap();
    assert_eq!(
        result.code,
        status::UNAVAILABLE,
        "遗留事项 I-4：下游故障不原样传给调用方插件"
    );
    assert!(result.retryable);
    assert!(
        text(&result.payload).starts_with("下游插件故障: "),
        "{}",
        text(&result.payload)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn other_downstream_errors_pass_through_unchanged() {
    let env = Env::new();
    env.publish_mock(MockInstance::new("test.echo").with_fail_code(ErrorCode::ResourceExhausted));
    let (_run, host, handle) = consumer_with_mock(&env, "test.fk-passthrough").await;
    let result = within(host.invoke(handle, &CallSpec::new(1, "fail", b"")))
        .await
        .unwrap();
    assert_eq!(result.code, status::RESOURCE_EXHAUSTED);
    assert!(!text(&result.payload).starts_with("下游插件故障"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn downstream_plugin_fault_is_reported_to_the_router_exactly_once() {
    // 下游的故障仍然由路由登记给内核（用于把下游标记为 Failed），只是不传给调用方插件
    let mut env = Env::new();
    env.publish_mock(MockInstance::new("test.echo").with_fail_code(ErrorCode::PluginFault));
    let (_run, host, handle) = consumer_with_mock(&env, "test.fk-i4-report").await;
    within(host.invoke(handle, &CallSpec::new(1, "fail", b"")))
        .await
        .unwrap();
    assert!(env.faults.try_recv().is_ok(), "路由收到了故障报告");
    assert!(
        env.faults.try_recv().is_err(),
        "只有一份：调用方插件没有被连带报告"
    );
}

// ===========================================================================
// 9. ZHostApi.cancel
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_cancel_completes_done_with_cancelled_and_stops_the_downstream_call() {
    let env = Env::new();
    // 默认的 `sleep` 要睡很久
    let provider = env.publish_mock(MockInstance::new("test.echo"));
    let (run, host, handle) = consumer_with_mock(&env, "test.fk-host-cancel").await;

    let mut pending = host.invoke(handle, &CallSpec::new(7, "sleep", b""));
    wait_until("下游开始处理", || {
        provider.invoked.load(Ordering::SeqCst) == 1
    })
    .await;
    // 重复的 call_id：被拒绝，并且已有的那次不受影响
    let dup = within(host.invoke(handle, &CallSpec::new(7, "echo", b"")))
        .await
        .unwrap();
    assert_eq!(dup.code, status::INVALID_ARGUMENT);
    assert!(pending.try_recv().is_err(), "第一次调用仍在进行");
    assert_eq!(run.native.host_state().call_count(), 1);

    host.cancel(99); // 不存在的 call_id：无副作用
    host.cancel(7);
    let result = within(&mut pending).await.unwrap();
    assert_eq!(result.code, status::CANCELLED);
    wait_until("下游的调用被丢弃（取消）", || {
        provider.cancelled.load(Ordering::SeqCst) == 1
    })
    .await;
    assert_eq!(
        run.native.host_state().call_count(),
        0,
        "完成后出站调用表被清空"
    );

    // call_id 完成之后可以复用
    let result = within(host.invoke(handle, &CallSpec::new(7, "echo", b"again")))
        .await
        .unwrap();
    assert_eq!(result.code, status::OK);
}

// ===========================================================================
// 10. 实例销毁
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_the_instance_completes_pending_dones_before_destroy_and_aborts_streams() {
    let env = Env::with_limits(limits(4, 1024));
    env.publish_mock(MockInstance::new("test.echo"));
    let (run, host, handle) = consumer_with_mock(&env, "test.fk-drop").await;

    // 1) 插件发起、仍在进行的出站调用
    let pending_call = host.invoke(handle, &CallSpec::new(7, "sleep", b""));
    // 2) 插件作为消费者、尚未结束的流
    let _ = run.fake.expect_stream(1, 4, true);
    let opened = within(host.open_stream(handle, &CallSpec::new(8, "echo", b""), 1))
        .await
        .unwrap();
    assert_eq!(opened.code, status::OK);
    // 3) 内核作为消费者、插件作为提供者的、尚未结束的流
    let mut consumer = open_provider_stream(&run, "idle", b"", limits(4, 1024)).await;
    wait_until("下游已经在睡", || {
        run.native.host_state().call_count() == 1
    })
    .await;

    let fake = run.fake.clone();
    drop(host);
    drop(run);

    assert_eq!(
        fake.destroyed.load(Ordering::SeqCst),
        1,
        "Drop 调用了 destroy"
    );
    let result = within(pending_call).await.unwrap();
    assert_eq!(result.code, status::CANCELLED);
    let done_at = fake.event_index("host-done:7").expect("done 被调用了");
    let destroy_at = fake.event_index("destroy").unwrap();
    assert!(
        done_at < destroy_at,
        "待办的 done 必须在 destroy 之前完成，否则插件释放 ctx 之后再调用就是释放后使用: {:?}",
        fake.events()
    );
    // 提供者一侧的流：消费者得到取消
    match within(consumer.rx.recv()).await {
        Some(Frame::Error(e)) => assert_eq!(e.code, ErrorCode::Cancelled),
        other => panic!("期望消费者收到 Cancelled，实际是 {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_an_instance_that_was_never_started_is_clean() {
    let env = Env::new();
    let run = load(&env, "test.fk-drop-early", "").await;
    let fake = run.fake.clone();
    drop(run);
    assert_eq!(fake.destroyed.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closed_instance_rejects_calls_from_both_sides() {
    let env = Env::new();
    env.publish_mock(MockInstance::new("test.echo"));
    let (run, host, handle) = consumer_with_mock(&env, "test.fk-closed").await;
    run.native.host_state().close_and_cancel_all();

    let err = within(run.instance.invoke(mk_call("echo", b"")))
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Unavailable);
    let result = within(host.invoke(handle, &CallSpec::new(1, "echo", b"")))
        .await
        .unwrap();
    assert_eq!(result.code, status::UNAVAILABLE);
    assert_eq!(
        host.lookup_one("test.echo/echo@^1", "", 0).code,
        status::UNAVAILABLE
    );
    assert_eq!(
        host.register("test.fk-closed/x@1.0.0", &[]).code,
        status::UNAVAILABLE
    );
    assert_eq!(
        host.register_anonymous(7).code,
        status::UNAVAILABLE,
        "实例关闭之后不能再登记匿名服务"
    );
}

// ===========================================================================
// 宿主函数的 panic 防线
// ===========================================================================

/// 让当前线程上的宿主函数 panic，离开作用域时恢复。
struct InjectPanic;

impl InjectPanic {
    fn on() -> Self {
        set_inject_panic(true);
        Self
    }
}

impl Drop for InjectPanic {
    fn drop(&mut self) {
        set_inject_panic(false);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn panics_in_host_functions_never_cross_the_ffi_boundary() {
    let env = Env::new();
    env.publish_mock(MockInstance::new("test.echo"));
    let (run, host, handle) = consumer_with_mock(&env, "test.fk-panic").await;

    // 同步函数：以 INTERNAL 状态返回
    {
        let _inject = InjectPanic::on();
        assert_eq!(
            host.register("test.fk-panic/x@1.0.0", &[]).code,
            status::INTERNAL
        );
        assert_eq!(host.register_anonymous(7).code, status::INTERNAL);
        assert_eq!(
            host.lookup_one("test.echo/echo@^1", "", 0).code,
            status::INTERNAL
        );
        assert_eq!(
            host.lookup_all("test.echo/echo@^1", "").code,
            status::INTERNAL
        );
        assert_eq!(host.release_handle(handle).code, status::INTERNAL);
    }

    // 带 `done` 的函数：以 INTERNAL 完成，且 `done` 恰好调用一次（oneshot 只会收到一次结果）
    let rx_invoke = {
        let _inject = InjectPanic::on();
        host.invoke(handle, &CallSpec::new(1, "echo", b""))
    };
    assert_eq!(within(rx_invoke).await.unwrap().code, status::INTERNAL);
    let rx_open = {
        let _inject = InjectPanic::on();
        host.open_stream(handle, &CallSpec::new(2, "echo", b""), 1)
    };
    assert_eq!(within(rx_open).await.unwrap().code, status::INTERNAL);

    // 没有返回值的函数：panic 被拦截；帧缓冲照样被释放
    let released = Arc::new(AtomicUsize::new(0));
    {
        let _inject = InjectPanic::on();
        host.cancel(1);
        host.log(2, "x");
        host.stream_grant(1, 1);
        host.stream_frame_z(
            1,
            ZFrame {
                kind: frame_kind::DATA,
                code: 0,
                retryable: 0,
                _pad: [0; 7],
                data: counted(b"payload", &released),
            },
        );
    }
    assert_eq!(
        released.load(Ordering::SeqCst),
        1,
        "panic 路径也释放了帧缓冲"
    );

    // 拦截之后宿主函数照常工作，状态没有被破坏
    assert_eq!(host.lookup_one("test.echo/echo@^1", "", 0).code, status::OK);
    let result = within(host.invoke(handle, &CallSpec::new(3, "echo", b"ok")))
        .await
        .unwrap();
    assert_eq!(result.code, status::OK);
    assert_eq!(run.native.host_state().call_count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_functions_release_every_buffer_they_take_ownership_of() {
    let env = Env::new();
    env.publish_mock(MockInstance::new("test.echo"));
    let (_run, host, handle) = consumer_with_mock(&env, "test.fk-release").await;
    let released = Arc::new(AtomicUsize::new(0));

    // 成功路径：ZCall 的 6 个缓冲全部释放
    let spec = CallSpec::new(1, "echo", b"x");
    let result = within(host.invoke_z(handle, spec.to_counted_z(&released)))
        .await
        .unwrap();
    assert_eq!(result.code, status::OK);
    assert_eq!(released.load(Ordering::SeqCst), 6);

    // 解析失败路径
    let mut spec = CallSpec::new(2, "echo", b"x");
    spec.codec = 9;
    let result = within(host.invoke_z(handle, spec.to_counted_z(&released)))
        .await
        .unwrap();
    assert_eq!(result.code, status::INVALID_ARGUMENT);
    assert_eq!(released.load(Ordering::SeqCst), 12);

    // 帧：未知流与未知类型
    for kind in [frame_kind::DATA, 77] {
        host.stream_frame_z(
            999,
            ZFrame {
                kind,
                code: 0,
                retryable: 0,
                _pad: [0; 7],
                data: counted(b"d", &released),
            },
        );
    }
    assert_eq!(released.load(Ordering::SeqCst), 14);
}

// ===========================================================================
// 工厂
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn factory_rejects_bad_entries_without_leaking_or_panicking() {
    let env = Env::new();
    let host = || env.host_for("test.fk-factory", "");

    let err = err_of(NativeFactory::new(failing_entry(), None), host()).await;
    assert_eq!(
        err.code,
        ErrorCode::Unavailable,
        "create 的状态码映射成错误码"
    );

    let mut entry = fake_entry();
    entry.abi_major += 1;
    let err = err_of(NativeFactory::new(entry, None), host()).await;
    assert_eq!(err.code, ErrorCode::Incompatible);

    let mut entry = fake_entry();
    entry.size = 1;
    let err = err_of(NativeFactory::new(entry, None), host()).await;
    assert_eq!(err.code, ErrorCode::Incompatible);

    let err = err_of(NativeFactory::new(small_vtable_entry(), None), host()).await;
    assert_eq!(err.code, ErrorCode::Incompatible);
    assert!(err.message.contains("函数表"));

    let err = err_of(NativeFactory::new(null_vtable_entry(), None), host()).await;
    assert_eq!(err.code, ErrorCode::Incompatible);
}

async fn err_of(factory: NativeFactory, host: crate::host::HostCtx) -> crate::error::ZpfError {
    match factory.create(host).await {
        Ok(_) => panic!("期望创建失败"),
        Err(e) => e,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keepalive_lives_as_long_as_the_instance() {
    let env = Env::new();
    let keepalive = Arc::new(());
    let factory = NativeFactory::new(fake_entry(), Some(keepalive.clone()));
    let instance = factory
        .create(env.host_for("test.fk-keepalive", ""))
        .await
        .unwrap();
    drop(factory);
    assert_eq!(Arc::strong_count(&keepalive), 2, "实例持有 keepalive");
    drop(instance);
    assert_eq!(Arc::strong_count(&keepalive), 1, "实例销毁后释放");
}

#[test]
fn worker_threads_comes_from_the_manifest() {
    // 没有配置时为 0，由 SDK 取默认值
    let env_rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    env_rt.block_on(async {
        let env = Env::new();
        assert_eq!(env.host_for("test.fk-wt", "").worker_threads(), 0);
        let extra = "[runtime.native]\nworker_threads = 3";
        let manifest = manifest_toml("test.fk-wt", "1.0.0", "").replace(
            "loader = \"native\"\n",
            &format!("loader = \"native\"\n{extra}\n"),
        );
        let manifest = Arc::new(Manifest::parse(&manifest, "t.toml").unwrap());
        let host = crate::host::HostCtx::new(
            crate::router::Caller {
                plugin: manifest.identity(),
                instance: crate::slot::InstanceId::next(),
            },
            manifest,
            env.registry.clone(),
            env.router.clone(),
        );
        assert_eq!(host.worker_threads(), 3);
    });
}

// ===========================================================================
// 转换函数
// ===========================================================================

#[test]
fn string_lists_round_trip() {
    let encoded = encode_list([&b"a"[..], b"", "中文".as_bytes()]);
    assert_eq!(decode_list(&encoded, "x").unwrap(), ["a", "", "中文"]);
    assert!(decode_list(&[], "x").unwrap().is_empty());
    assert_eq!(
        decode_list(&[1, 0], "x").unwrap_err().code,
        ErrorCode::InvalidArgument
    );
    assert_eq!(
        decode_list(&[5, 0, 0, 0, 1], "x").unwrap_err().code,
        ErrorCode::InvalidArgument
    );
    let not_utf8 = encode_list([&[0xff, 0xfe][..]]);
    assert_eq!(
        decode_list(&not_utf8, "x").unwrap_err().code,
        ErrorCode::InvalidArgument
    );
}

#[test]
fn owned_bytes_are_zero_copy_and_release_once() {
    let payload = Bytes::from_static(b"payload");
    let mut z = owned_bytes(payload.clone());
    // SAFETY: `z` 是刚生成的、带所有权的缓冲。
    unsafe {
        assert_eq!(z.as_slice(), b"payload");
        z.release();
        z.release(); // 幂等
    }
    assert!(owned_bytes(Bytes::new()).release.is_none(), "空载荷不分配");
}

#[test]
fn native_result_with_unknown_code_is_internal() {
    let result = NativeResult::from_raw(ZResult::err(77, true, owned_string("怪")));
    let err = result.into_result().unwrap_err();
    assert_eq!(err.code, ErrorCode::Internal);
    assert!(err.message.contains("77") && err.message.contains('怪'));
    let ok = NativeResult::from_raw(ZResult::ok(owned_string("v"), codec::JSON));
    assert_eq!(
        ok.into_result().unwrap(),
        (Bytes::from_static(b"v"), codec::JSON)
    );
}

#[test]
fn error_details_survive_the_round_trip() {
    let err = crate::error::ZpfError::new(ErrorCode::NotFound, "没有")
        .with_details(Bytes::from_static(b"d"));
    let back = NativeResult::from_raw(zresult_err(&err))
        .into_result()
        .unwrap_err();
    assert_eq!(back, err);
}

#[test]
fn plugin_fault_nonfatal_round_trips_via_zresult_pad0() {
    // 1. non_fatal() 的 PluginFault 经 zresult_err 写出 _pad[0] == 1，还原后 !fatal
    let non_fatal_fault = crate::error::ZpfError::new(ErrorCode::PluginFault, "x").non_fatal();
    let raw_non_fatal = zresult_err(&non_fatal_fault);
    assert_eq!(raw_non_fatal._pad, [1, 0]);
    let back_non_fatal = NativeResult::from_raw(raw_non_fatal)
        .into_result()
        .unwrap_err();
    assert_eq!(back_non_fatal.code, ErrorCode::PluginFault);
    assert!(!back_non_fatal.fatal);
    assert!(back_non_fatal.retryable);
    assert_eq!(back_non_fatal, non_fatal_fault);

    // 2. 默认 PluginFault 写出 _pad[0] == 0，还原后 fatal == true
    let fatal_fault = crate::error::ZpfError::new(ErrorCode::PluginFault, "x");
    let raw_fatal = zresult_err(&fatal_fault);
    assert_eq!(raw_fatal._pad, [0, 0]);
    let back_fatal = NativeResult::from_raw(raw_fatal).into_result().unwrap_err();
    assert_eq!(back_fatal.code, ErrorCode::PluginFault);
    assert!(back_fatal.fatal);
    assert_eq!(back_fatal, fatal_fault);

    // 3. _pad[0] 为其它值（2..=255）一律当作 0 处理，即 fatal == true
    for invalid_flag in [2u8, 42, 255] {
        let mut raw_other = ZResult::err(status::PLUGIN_FAULT, true, owned_string("x"));
        raw_other._pad[0] = invalid_flag;
        let back_other = NativeResult::from_raw(raw_other).into_result().unwrap_err();
        assert_eq!(back_other.code, ErrorCode::PluginFault);
        assert!(
            back_other.fatal,
            "_pad[0] = {invalid_flag} 应按默认致命处理"
        );
    }

    // 4. 非 PluginFault 错误码：zresult_err 保持 _pad[0] == 0；即使入站 _pad[0] = 1 还原后仍为 fatal == false
    let unavail = crate::error::ZpfError::new(ErrorCode::Unavailable, "u");
    let raw_unavail = zresult_err(&unavail);
    assert_eq!(raw_unavail._pad, [0, 0]);
    let mut raw_unavail_pad1 = ZResult::err(status::UNAVAILABLE, true, owned_string("u"));
    raw_unavail_pad1._pad[0] = 1;
    let back_unavail = NativeResult::from_raw(raw_unavail_pad1)
        .into_result()
        .unwrap_err();
    assert_eq!(back_unavail.code, ErrorCode::Unavailable);
    assert!(!back_unavail.fatal);
}

// ===========================================================================
// 句柄与匿名服务（通过 C ABI）
// ===========================================================================

/// 提供者（假插件，提供 `{pkg}/svc@1.0.0`）与消费者（假插件）两个实例，
/// 双方都通过 `ZHostApi` 回调真实的路由。
struct Pair {
    prov: Running,
    prov_host: FakeHost,
    cons: Running,
    cons_host: FakeHost,
    /// 消费者名下指向提供者接口的句柄
    handle: u64,
}

async fn pair(env: &Env, tag: &str) -> Pair {
    let pkg = format!("test.fkp-{tag}");
    let provides = format!("[[provides]]\ninterface = \"{pkg}/svc@1.0.0\"");
    Fake::named(&pkg)
        .register
        .lock()
        .unwrap()
        .push(format!("{pkg}/svc@1.0.0"));
    let prov = load_and_start(env, &pkg, &provides).await;
    let requires =
        format!("[contracts]\n\"{pkg}\" = \"^1\"\n[[requires]]\ninterface = \"{pkg}/svc@^1\"");
    let cons = load_and_start(env, &format!("test.fkc-{tag}"), &requires).await;
    let prov_host = FakeHost::new(&prov.fake);
    let cons_host = FakeHost::new(&cons.fake);
    let handle = le_u64(&cons_host.lookup_one(&format!("{pkg}/svc@^1"), "", 0));
    Pair {
        prov,
        prov_host,
        cons,
        cons_host,
        handle,
    }
}

/// 等某个假插件收到恰好 `n` 次 `$release`，并确认之后不会再多。
async fn expect_releases(fake: &Fake, n: usize) -> Vec<SeenCall> {
    wait_until("收到 $release", || fake.calls_of("$release").len() >= n).await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    let got = fake.calls_of("$release");
    assert_eq!(got.len(), n, "$release 的次数");
    got
}

async fn call_ok(host: &FakeHost, handle: u64, spec: CallSpec) -> NativeResult {
    let result = within(host.invoke(handle, &spec)).await.unwrap();
    assert_eq!(result.code, status::OK, "{}", text(&result.payload));
    result
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn anonymous_object_travels_over_the_c_abi_and_release_is_sent_exactly_once() {
    let env = Env::new();
    let p = pair(&env, "anon").await;

    // 提供者登记匿名服务，句柄放进应答转移给消费者
    let object = le_u64(&p.prov_host.register_anonymous(7));
    let reply = call_ok(
        &p.cons_host,
        p.handle,
        CallSpec::new(1, "reply-handles", object.to_string().as_bytes()),
    )
    .await;
    assert_eq!(handles_of(&reply), [object], "编号不变，所有者变成消费者");
    let seen = &p.prov.fake.calls_of("reply-handles")[0];
    assert_eq!(
        seen.object_id, 0,
        "调用接口本身，插件传入的 object_id 被忽略"
    );
    assert!(seen.handles.is_empty());

    // 消费者在句柄上调用：提供者收到 object_id == token
    let echoed = call_ok(&p.cons_host, object, CallSpec::new(2, "echo", b"x")).await;
    assert_eq!(text(&echoed.payload), "fake:x");
    let seen = &p.prov.fake.calls_of("echo")[0];
    assert_eq!(seen.object_id, 7);

    // 提供者名下没有这个句柄了
    assert_eq!(
        within(p.prov_host.invoke(object, &CallSpec::new(3, "echo", b"")))
            .await
            .unwrap()
            .code,
        status::NOT_FOUND
    );

    // 消费者释放：提供者收到恰好一次 `$release`
    assert_eq!(p.cons_host.release_handle(object).code, status::OK);
    let released = expect_releases(&p.prov.fake, 1).await;
    assert_eq!(released[0].object_id, 7);
    assert!(released[0].payload.is_empty());
    assert_eq!(released[0].codec, codec::RAW);

    // 释放之后不可再用，重复释放也是 NotFound
    assert_eq!(
        within(p.cons_host.invoke(object, &CallSpec::new(4, "echo", b"")))
            .await
            .unwrap()
            .code,
        status::NOT_FOUND
    );
    assert_eq!(p.cons_host.release_handle(object).code, status::NOT_FOUND);
    assert_eq!(env.router.handle_count(), 1, "只剩消费者查找得到的那个句柄");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn borrowed_handle_works_during_the_call_and_is_gone_afterwards() {
    let env = Env::new();
    let p = pair(&env, "borrow").await;
    // 消费者自己提供一个匿名服务，借给提供者；提供者在调用期间通过它回调消费者
    let object = le_u64(&p.cons_host.register_anonymous(9));

    let spec = CallSpec::new(1, "relay", b"").handles(&[object | zpf_abi::handle::BORROW_FLAG]);
    let reply = call_ok(&p.cons_host, p.handle, spec).await;
    assert_eq!(
        text(&reply.payload),
        "fake:relay",
        "提供者在调用期间用临时句柄回调成功"
    );
    assert_eq!(p.cons.fake.calls_of("echo")[0].object_id, 9);

    let temp = p.prov.fake.calls_of("relay")[0].handles.clone();
    assert_eq!(temp.len(), 1);
    assert_ne!(temp[0], object, "borrow 给被调用方的是临时编号");

    // 调用结束：临时句柄失效，调用方的原句柄仍然有效
    assert_eq!(p.prov_host.release_handle(temp[0]).code, status::NOT_FOUND);
    assert_eq!(
        within(p.prov_host.invoke(temp[0], &CallSpec::new(2, "echo", b"")))
            .await
            .unwrap()
            .code,
        status::NOT_FOUND
    );
    call_ok(&p.cons_host, object, CallSpec::new(3, "echo", b"again")).await;
    assert_eq!(p.cons.fake.calls_of("echo").len(), 2);

    // borrow 没有触发 `$release`；真正释放时才发
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(p.cons.fake.calls_of("$release").is_empty());
    assert_eq!(p.cons_host.release_handle(object).code, status::OK);
    let released = expect_releases(&p.cons.fake, 1).await;
    assert_eq!(released[0].object_id, 9);
    assert_eq!(env.router.handle_count(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn own_handle_is_transferred_by_the_call_and_the_caller_loses_it() {
    let env = Env::new();
    let p = pair(&env, "own").await;
    let object = le_u64(&p.cons_host.register_anonymous(9));

    call_ok(
        &p.cons_host,
        p.handle,
        CallSpec::new(1, "echo", b"").handles(&[object]),
    )
    .await;
    let seen = &p.prov.fake.calls_of("echo")[0];
    assert_eq!(seen.handles, [object], "own 传递的是原编号");
    assert_eq!(seen.object_id, 0);

    // 调用方再使用：NotFound（调用目标或 release 无效沿用 NotFound），再次作为参数：InvalidArgument
    assert_eq!(
        within(p.cons_host.invoke(object, &CallSpec::new(2, "echo", b"")))
            .await
            .unwrap()
            .code,
        status::NOT_FOUND
    );
    assert_eq!(p.cons_host.release_handle(object).code, status::NOT_FOUND);
    let again = CallSpec::new(3, "echo", b"").handles(&[object]);
    assert_eq!(
        within(p.cons_host.invoke(p.handle, &again))
            .await
            .unwrap()
            .code,
        status::INVALID_ARGUMENT
    );

    // 新持有者（提供者）可以使用它：消费者收到 object_id == 9 的调用
    let relayed = call_ok(&p.prov_host, object, CallSpec::new(4, "echo", b"")).await;
    assert_eq!(text(&relayed.payload), "fake:");
    assert_eq!(p.cons.fake.calls_of("echo")[0].object_id, 9);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        p.cons.fake.calls_of("$release").is_empty(),
        "转移不会触发 $release"
    );

    // 新持有者释放，对象的提供者（消费者）收到恰好一次 `$release`
    assert_eq!(p.prov_host.release_handle(object).code, status::OK);
    let released = expect_releases(&p.cons.fake, 1).await;
    assert_eq!(released[0].object_id, 9);
    assert_eq!(env.router.handle_count(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_handle_arguments_complete_done_with_errors_and_move_nothing() {
    let env = Env::new();
    let p = pair(&env, "badargs").await;
    let object = le_u64(&p.cons_host.register_anonymous(9));
    let released = Arc::new(AtomicUsize::new(0));

    // 长度不是 8 的倍数：解析失败，四个带缓冲的字段加 handles 共 7 个缓冲都释放
    let spec = CallSpec::new(1, "echo", b"").raw_handles(vec![1, 2, 3, 4, 5]);
    let result = within(p.cons_host.invoke_z(p.handle, spec.to_counted_z(&released)))
        .await
        .unwrap();
    assert_eq!(result.code, status::INVALID_ARGUMENT, "handles 长度");
    assert_eq!(released.load(Ordering::SeqCst), 7);

    // 不存在 / 不属于调用方 / 重复 / own 与 borrow 混用同一个编号：InvalidArgument，什么也没有转移
    for (what, list) in [
        ("不存在", vec![object, 999_999]),
        ("重复", vec![object, object | zpf_abi::handle::BORROW_FLAG]),
        (
            "别人的句柄",
            vec![object, le_u64(&p.prov_host.register_anonymous(5))],
        ),
    ] {
        let spec = CallSpec::new(2, "echo", b"").handles(&list);
        let result = within(p.cons_host.invoke(p.handle, &spec)).await.unwrap();
        assert_eq!(result.code, status::INVALID_ARGUMENT, "{what}");
    }
    assert!(
        p.prov.fake.calls_of("echo").is_empty(),
        "校验失败的调用不应到达提供者"
    );
    call_ok(&p.cons_host, object, CallSpec::new(3, "echo", b"")).await;

    // open_stream 的请求可以带句柄：与一元调用一样转移，提供者收到打开
    let spec = CallSpec::new(4, "echo", b"").handles(&[object]);
    let result = within(p.cons_host.open_stream(p.handle, &spec, 1))
        .await
        .unwrap();
    assert_eq!(result.code, status::OK, "{}", text(&result.payload));
    assert!(
        !p.prov.fake.stream_opens.lock().unwrap().is_empty(),
        "打开请求里的句柄不应阻止流建立"
    );
    let again = within(p.cons_host.invoke(object, &CallSpec::new(5, "echo", b"x")))
        .await
        .unwrap();
    assert_eq!(again.code, status::NOT_FOUND, "own 转移后调用方不能再用");

    // open_stream 的 handles 长度非法：同样以 INVALID_ARGUMENT 完成，缓冲全部释放
    let spec = CallSpec::new(6, "echo", b"").raw_handles(vec![9; 3]);
    let result = within(
        p.cons_host
            .open_stream_z(p.handle, spec.to_counted_z(&released), 3),
    )
    .await
    .unwrap();
    assert_eq!(
        result.code,
        status::INVALID_ARGUMENT,
        "open_stream handles 长度"
    );
    assert_eq!(released.load(Ordering::SeqCst), 14);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_reply_handles_are_a_plugin_fault_and_nothing_leaks() {
    let mut env = Env::new();
    let p = pair(&env, "badreply").await;
    let fake = &p.prov.fake;
    let held = le_u64(&p.cons_host.register_anonymous(9));

    // 1) 应答里夹带了带 borrow 标志的句柄：整条应答作废，合法的那个从提供者名下回收（并通知提供者）
    let good = le_u64(&p.prov_host.register_anonymous(7));
    let flagged = le_u64(&p.prov_host.register_anonymous(8));
    let payload = format!("{good},{}", flagged | zpf_abi::handle::BORROW_FLAG);
    let result = within(p.cons_host.invoke(
        p.handle,
        &CallSpec::new(1, "reply-handles", payload.as_bytes()),
    ))
    .await
    .unwrap();
    assert_eq!(
        result.code,
        status::UNAVAILABLE,
        "下游 PluginFault 对调用方插件转成 Unavailable"
    );
    assert!(
        text(&result.payload).contains("下游插件故障"),
        "{}",
        text(&result.payload)
    );
    assert!(env.faults.try_recv().is_ok(), "提供者被登记为故障");
    assert_eq!(
        fake.handles_released.load(Ordering::SeqCst),
        1,
        "handles 缓冲恰好释放一次"
    );
    let released = expect_releases(fake, 1).await;
    assert_eq!(released[0].object_id, 7, "合法的句柄已经回收");
    // 带标志的那个没有被当成句柄回收（仍在提供者名下），好句柄已不在表里
    assert_eq!(p.prov_host.release_handle(good).code, status::NOT_FOUND);
    assert_eq!(p.prov_host.release_handle(flagged).code, status::OK);

    // 2) 长度非法
    let result = within(
        p.cons_host
            .invoke(p.handle, &CallSpec::new(2, "reply-bad-length", b"")),
    )
    .await
    .unwrap();
    assert_eq!(result.code, status::UNAVAILABLE);
    assert_eq!(fake.handles_released.load(Ordering::SeqCst), 2);
    assert!(env.faults.try_recv().is_ok());

    // 3) 应答里是别人（消费者）的句柄：由路由判为 PluginFault，消费者的句柄不受影响
    let result = within(p.cons_host.invoke(
        p.handle,
        &CallSpec::new(3, "reply-handles", held.to_string().as_bytes()),
    ))
    .await
    .unwrap();
    assert_eq!(result.code, status::UNAVAILABLE);
    assert!(env.faults.try_recv().is_ok());
    call_ok(&p.cons_host, held, CallSpec::new(4, "echo", b"")).await;

    // 4) 失败应答里的句柄：随错误丢弃，提供者收到 `$release`
    let doomed = le_u64(&p.prov_host.register_anonymous(10));
    let result = within(p.cons_host.invoke(
        p.handle,
        &CallSpec::new(5, "fail-with-handles", doomed.to_string().as_bytes()),
    ))
    .await
    .unwrap();
    assert_eq!(result.code, status::INTERNAL);
    assert_eq!(fake.handles_released.load(Ordering::SeqCst), 4);
    // 之前已经有 7（作废应答里的合法句柄）与 8（测试里主动释放的 flagged）两次
    let released = expect_releases(fake, 3).await;
    assert_eq!(released[2].object_id, 10);

    assert_eq!(p.cons_host.release_handle(held).code, status::OK);
    assert_eq!(env.router.handle_count(), 1, "没有句柄泄漏");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn late_completion_after_cancel_releases_the_handles_buffer_exactly_once() {
    let env = Env::new();
    let run = load_and_start(&env, "test.fk-late-handles", "").await;

    // 调用在插件完成之前被放弃（超时）：内核注销完成处理器并通知取消，插件随后带着句柄完成
    let outcome = tokio::time::timeout(
        Duration::from_millis(100),
        run.instance.invoke(mk_call("late-handles", b"123,456")),
    )
    .await;
    assert!(outcome.is_err(), "调用应当超时被放弃");
    wait_until("插件迟到的完成", || {
        run.fake.late_done.load(Ordering::SeqCst) == 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        run.fake.handles_released.load(Ordering::SeqCst),
        1,
        "迟到的 ZResult.handles 缓冲被释放，且只释放一次"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handles_given_to_an_instance_that_cannot_take_the_call_are_returned() {
    let env = Env::new();
    let p = pair(&env, "closed").await;
    let object = le_u64(&p.cons_host.register_anonymous(9));
    // 提供者的 NativeInstance 已经关闭，但路由还认为它在接受调用：
    // 路由已经把句柄转到它名下，`NativeInstance` 在构造 ZCall 之前失败，必须把句柄还回去
    p.prov.native.host_state().close_and_cancel_all();

    let spec = CallSpec::new(1, "echo", b"").handles(&[object]);
    let result = within(p.cons_host.invoke(p.handle, &spec)).await.unwrap();
    assert_eq!(result.code, status::UNAVAILABLE);
    assert!(p.prov.fake.calls_of("echo").is_empty());

    // 句柄没有留在提供者名下：表里只剩消费者查找得到的那个；对象的提供者（消费者）收到 `$release`
    let released = expect_releases(&p.cons.fake, 1).await;
    assert_eq!(released[0].object_id, 9);
    assert_eq!(env.router.handle_count(), 1);
    assert_eq!(
        within(p.cons_host.invoke(object, &CallSpec::new(2, "echo", b"")))
            .await
            .unwrap()
            .code,
        status::NOT_FOUND
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn panic_in_invoke_with_handles_releases_every_buffer_and_moves_nothing() {
    let env = Env::new();
    let p = pair(&env, "panic").await;
    let object = le_u64(&p.cons_host.register_anonymous(9));
    let released = Arc::new(AtomicUsize::new(0));

    let spec = CallSpec::new(1, "echo", b"").handles(&[object]);
    let rx = {
        let _inject = InjectPanic::on();
        p.cons_host.invoke_z(p.handle, spec.to_counted_z(&released))
    };
    assert_eq!(within(rx).await.unwrap().code, status::INTERNAL);
    assert_eq!(
        released.load(Ordering::SeqCst),
        7,
        "含 handles 在内的 7 个缓冲都释放了"
    );

    // 没有转移：句柄仍属于消费者
    assert!(p.prov.fake.calls_of("echo").is_empty());
    call_ok(&p.cons_host, object, CallSpec::new(2, "echo", b"")).await;
    assert_eq!(env.router.handle_count(), 2);
}

// ===========================================================================
// 句柄数组的编解码
// ===========================================================================

#[test]
fn request_handles_distinguish_own_and_borrow() {
    use crate::router::HandleArg::{Borrow, Own};
    let bytes = encode_handles(&[3, 4 | zpf_abi::handle::BORROW_FLAG, 5]);
    assert_eq!(
        decode_request_handles(&bytes).unwrap(),
        [Own(3), Borrow(4), Own(5)]
    );
    assert!(decode_request_handles(&[]).unwrap().is_empty());
    assert_eq!(
        decode_request_handles(&[1; 9]).unwrap_err().code,
        ErrorCode::InvalidArgument
    );
}

#[test]
fn reply_handles_reject_borrow_flag_and_truncation() {
    assert_eq!(
        decode_reply_handles(&encode_handles(&[1, 2])).unwrap(),
        [1, 2]
    );
    assert!(decode_reply_handles(&[]).unwrap().is_empty());
    let flagged = encode_handles(&[1, 2 | zpf_abi::handle::BORROW_FLAG]);
    assert!(decode_reply_handles(&flagged).is_err());
    assert!(decode_reply_handles(&[1; 12]).is_err());

    // 宽松解码只保留合法的 own 编号，用于应答作废时回收
    let mut mixed = flagged.to_vec();
    mixed.extend_from_slice(&[7; 3]);
    assert_eq!(lenient_reply_handles(&mixed), [1]);
}

#[test]
fn kernel_replies_and_calls_carry_handles_over_the_abi() {
    let reply = crate::instance::Reply {
        payload: Bytes::from_static(b"p"),
        codec: Codec::Raw,
        handles: vec![11, 12],
    };
    let result = NativeResult::from_raw(zresult_reply(reply));
    assert_eq!(result.code, status::OK);
    assert_eq!(decode_reply_handles(&result.handles).unwrap(), [11, 12]);
    let empty = NativeResult::from_raw(zresult_reply(crate::instance::Reply {
        payload: Bytes::new(),
        codec: Codec::Raw,
        handles: Vec::new(),
    }));
    assert!(empty.handles.is_empty());

    let mut call = mk_call("m", b"");
    call.handles = vec![21, 22];
    call.object_id = 7;
    let mut zcall = build_zcall(1, call);
    assert_eq!(zcall.object_id, 7);
    // SAFETY: `zcall` 的缓冲都是 `owned_bytes` 生成的，各释放一次。
    unsafe {
        assert_eq!(
            decode_reply_handles(zcall.handles.as_slice()).unwrap(),
            [21, 22]
        );
        zcall.method.release();
        zcall.payload.release();
        zcall.caller.release();
        zcall.origin.release();
        zcall.traceparent.release();
        zcall.headers.release();
        zcall.handles.release();
    }
}
