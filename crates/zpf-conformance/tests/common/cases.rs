//! 静态与动态加载共用的集成测试用例。
//!
//! 每个用例是 `pub async fn case_xxx(mode: Mode)`，自己构造内核、通过驱动插件的 `HostCtx` 发起调用，
//! 断言与加载方式无关。对应 spec 第 9.2 节“集成测试”一行（除“整体停止时的排空”与 CLI 之外）。
//!
//! 同步原则：能用计数器、事件同步的就不靠 `sleep` 猜时间。需要等异步状态收敛时用
//! `zpf_conformance::wait::eventually`（带超时）。唯一的 `sleep` 出现在“确认没有继续发生”的负向断言里，
//! 而且被断言的上界是由额度算出来的硬上限，等多久都不会让正确的实现失败。
//!
//! “ZCompletion 兜底”已经在 `zpf-sdk` 的假内核测试里覆盖（见该 crate 的 `tests/calls.rs`），这里不重复。

use std::time::Duration;

use bytes::Bytes;
use zpf_conformance::manifests::PUBLISHER;
use zpf_conformance::wait::eventually;
use zpf_kernel::error::ErrorCode;
use zpf_kernel::instance::Codec;
use zpf_kernel::router::{BindMode, InvokeOpts};
use zpf_kernel::state::PluginState;
use zpf_kernel::stream::{Frame, StreamEnd};

use super::{
    assert_valid_traceparent, build_env, deadline_in, event_index, parse_whoami, text, Env, Mode,
    Options, Runtime, FIXED_TRACEPARENT,
};

/// 只设置 deadline（距现在多少毫秒）的调用选项。
fn opts_with_deadline(millis: u64) -> InvokeOpts {
    InvokeOpts {
        deadline: Some(deadline_in(millis)),
        ..InvokeOpts::default()
    }
}

/// 在限定时间内读完一条流直到终止帧，返回收到的数据帧文本与终止帧。
/// 每收到一个数据帧就归还 1 点额度。
async fn drain_stream(mut end: StreamEnd) -> (Vec<String>, Frame) {
    let mut data = Vec::new();
    loop {
        let frame = tokio::time::timeout(Duration::from_secs(20), end.rx.recv())
            .await
            .expect("读流超时")
            .expect("流在终止帧之前被丢弃");
        match frame {
            Frame::Data(bytes) => {
                end.rx.grant(1);
                data.push(String::from_utf8(bytes.to_vec()).expect("数据帧应当是 UTF-8"));
            }
            terminal => return (data, terminal),
        }
    }
}

// ---------------------------------------------------------------------------
// 1. 一元调用往返
// ---------------------------------------------------------------------------

/// 一元调用往返：直连 provider、经 consumer 转调、编码与载荷原样往返、错误码与方法不存在、并发调用。
pub async fn case_unary_roundtrip(mode: Mode) {
    case_unary_roundtrip_with(mode, Options::default()).await;
}

pub async fn case_unary_roundtrip_with(mode: Mode, options: Options) {
    let env = build_env(mode, options).await;

    // 直连 provider
    let reply = env.call(env.echo, "echo", b"hello").await.unwrap();
    assert_eq!(text(&reply), "test.echo:hello");
    assert_eq!(reply.codec, Codec::Raw);

    // 经 consumer 转调（驱动 -> consumer -> provider）
    let reply = env.call(env.relay, "ping", b"hi").await.unwrap();
    assert_eq!(text(&reply), "test.echo:hi");

    // 编码标记原样往返，空载荷与大载荷都不受影响
    for codec in [Codec::Cbor, Codec::Json, Codec::Raw] {
        let reply = env
            .invoke(env.echo, "echo", b"{}", codec, InvokeOpts::default())
            .await
            .unwrap();
        assert_eq!(reply.codec, codec);
        assert_eq!(text(&reply), "test.echo:{}");
    }
    assert_eq!(env.call_text(env.echo, "echo", b"").await, "test.echo:");
    let big = vec![b'x'; 256 * 1024];
    let reply = env.call(env.echo, "echo", &big).await.unwrap();
    assert_eq!(reply.payload.len(), "test.echo:".len() + big.len());

    // 插件返回的错误码与可重试标记原样传回
    for (number, code, retryable) in [
        (2, ErrorCode::Unavailable, true),
        (4, ErrorCode::InvalidArgument, false),
        (8, ErrorCode::ResourceExhausted, false),
        (10, ErrorCode::Internal, false),
    ] {
        let err = env
            .call(env.echo, "fail", number.to_string().as_bytes())
            .await
            .unwrap_err();
        assert_eq!(err.code, code, "{err}");
        assert_eq!(err.retryable, retryable, "{err}");
        assert!(err.message.contains("fail 方法按请求失败"), "{err}");
    }

    // 方法不存在、载荷不合法：InvalidArgument，且插件仍然健康
    let err = env.call(env.echo, "no-such-method", b"").await.unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument, "{err}");
    let err = env
        .call(env.relay, "no-such-method", b"")
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument, "{err}");
    let err = env.call(env.echo, "sleep", b"abc").await.unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument, "{err}");
    assert_eq!(env.state("test.echo"), PluginState::Active);

    // 并发调用互不串扰
    let calls = (0..32).map(|i| {
        let env = &env;
        async move {
            let payload = format!("n{i}");
            let direct = env.call_text(env.echo, "echo", payload.as_bytes()).await;
            let relayed = env.call_text(env.relay, "ping", payload.as_bytes()).await;
            (payload, direct, relayed)
        }
    });
    for (payload, direct, relayed) in futures_util::future::join_all(calls).await {
        assert_eq!(direct, format!("test.echo:{payload}"));
        assert_eq!(relayed, format!("test.echo:{payload}"));
    }

    env.wait_idle().await;
    env.finish().await;
}

// ---------------------------------------------------------------------------
// 2. 流与背压
// ---------------------------------------------------------------------------

/// 流与背压：双向流回显；小额度下提供者在额度用完后被挂起，消费者 `grant` 之后继续。
pub async fn case_stream_and_backpressure(mode: Mode) {
    case_stream_and_backpressure_with(mode, Options::default()).await;
}

pub async fn case_stream_and_backpressure_with(mode: Mode, options: Options) {
    const CREDIT: u32 = 2;
    let env = build_env(mode, options.with_initial_credit(CREDIT)).await;

    // 打开失败：载荷不合法、流方法不存在，都在打开阶段就被拒绝
    let err = env
        .open_stream(env.echo, "count", b"abc", InvokeOpts::default())
        .await
        .err()
        .expect("非法载荷应当打不开流");
    assert_eq!(err.code, ErrorCode::InvalidArgument, "{err}");
    let err = env
        .open_stream(env.echo, "no-such-stream", b"", InvokeOpts::default())
        .await
        .err()
        .expect("不存在的流方法应当打不开流");
    assert_eq!(err.code, ErrorCode::InvalidArgument, "{err}");

    // 双向流：一发一收（每收一帧归还一点额度），然后由消费者结束
    let mut end = env
        .open_stream(env.echo, "echo", b"", InvokeOpts::default())
        .await
        .unwrap();
    for i in 0..6 {
        let message = Bytes::from(format!("m{i}"));
        end.tx.send(Frame::Data(message.clone())).await.unwrap();
        assert_eq!(end.rx.recv().await, Some(Frame::Data(message)));
        end.rx.grant(1);
    }
    end.tx.send(Frame::End).await.unwrap();
    assert_eq!(end.rx.recv().await, Some(Frame::End));
    drop(end);

    // 背压：提供者要发 100 帧，消费者一帧都不读也不归还额度。
    // 提供者最多发出 2 × 初始额度 个数据帧：内核一侧的接收队列占一份额度，
    // 提供者自己的发送额度（被内核转发后归还）占另一份，之后就被挂起。
    let plateau = 2 * CREDIT as usize;
    let mut end = env
        .open_stream(env.echo, "count", b"100", InvokeOpts::default())
        .await
        .unwrap();
    eventually("count 流发满额度后挂起", || async {
        env.counter(env.echo, "stream_sent_count").await >= plateau
    })
    .await;
    // 负向断言：再等一会儿，发送计数不会超过硬上限
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        env.counter(env.echo, "stream_sent_count").await,
        plateau,
        "额度用完之后提供者应当被挂起"
    );

    // grant 之后继续：读一帧并归还一点额度，提供者恰好多发出一帧
    assert_eq!(
        end.rx.recv().await,
        Some(Frame::Data(Bytes::from_static(b"0")))
    );
    end.rx.grant(1);
    eventually("归还额度后提供者继续发送", || async {
        env.counter(env.echo, "stream_sent_count").await == plateau + 1
    })
    .await;

    // 读完剩下的帧：顺序完整，以 End 结束
    let (rest, terminal) = drain_stream(end).await;
    assert_eq!(terminal, Frame::End);
    let expected: Vec<String> = (1..100).map(|i| i.to_string()).collect();
    assert_eq!(rest, expected);
    assert_eq!(env.counter(env.echo, "stream_sent_count").await, 100);
    assert_eq!(env.counter(env.echo, "stream_stopped_count").await, 0);

    env.wait_idle().await;
    env.finish().await;
}

// ---------------------------------------------------------------------------
// 3. 取消
// ---------------------------------------------------------------------------

/// 取消：丢弃调用的 Future，插件一侧的取消计数增加；经 consumer 两跳传播；丢弃流则提供者停止。
pub async fn case_cancel(mode: Mode) {
    case_cancel_with(mode, Options::default()).await;
}

pub async fn case_cancel_with(mode: Mode, options: Options) {
    const CREDIT: u32 = 2;
    let env = build_env(mode, options.with_initial_credit(CREDIT)).await;
    assert_eq!(env.counter(env.echo, "cancelled_count").await, 0);

    // 直连：先等调用真的到达插件，再丢弃
    let call = env.spawn_call(env.echo, "sleep", b"600000", InvokeOpts::default());
    eventually("sleep 调用到达插件", || async {
        env.counter(env.echo, "started_count").await == 1
    })
    .await;
    call.abort();
    assert!(call.await.unwrap_err().is_cancelled());
    eventually("取消到达插件（直连）", || async {
        env.counter(env.echo, "cancelled_count").await == 1
    })
    .await;

    // 经 consumer 转调：驱动 -> consumer -> provider，取消要传到最末端
    let call = env.spawn_call(env.relay, "relay-sleep", b"600000", InvokeOpts::default());
    eventually("relay-sleep 调用到达最末端的插件", || async {
        env.counter(env.echo, "started_count").await == 2
    })
    .await;
    call.abort();
    assert!(call.await.unwrap_err().is_cancelled());
    eventually("取消到达插件（经 consumer 两跳）", || async {
        env.counter(env.echo, "cancelled_count").await == 2
    })
    .await;

    // 流：提供者因额度被挂起，丢弃消费者的两个端点，提供者得知并停止
    let end = env
        .open_stream(env.echo, "count", b"1000000", InvokeOpts::default())
        .await
        .unwrap();
    eventually("count 流发满额度后挂起", || async {
        env.counter(env.echo, "stream_sent_count").await >= 2 * CREDIT as usize
    })
    .await;
    assert_eq!(env.counter(env.echo, "stream_stopped_count").await, 0);
    drop(end);
    eventually("提供者得知消费者离开并停止", || async {
        env.counter(env.echo, "stream_stopped_count").await == 1
    })
    .await;

    // 取消没有把任何东西遗留在途
    env.wait_idle().await;
    // 正常完成的调用不会被记成取消
    assert_eq!(env.call_text(env.echo, "echo", b"x").await, "test.echo:x");
    assert_eq!(env.counter(env.echo, "cancelled_count").await, 2);
    env.finish().await;
}

// ---------------------------------------------------------------------------
// 4. deadline
// ---------------------------------------------------------------------------

/// deadline（一元）：超时得到 `DeadlineExceeded`，插件一侧能观察到取消。
pub async fn case_deadline_unary(mode: Mode) {
    case_deadline_unary_with(mode, Options::default()).await;
}

pub async fn case_deadline_unary_with(mode: Mode, options: Options) {
    let env = build_env(mode, options).await;

    let err = env
        .invoke(
            env.echo,
            "sleep",
            b"600000",
            Codec::Raw,
            opts_with_deadline(300),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::DeadlineExceeded, "{err}");
    eventually("deadline 到期的取消到达插件", || async {
        env.counter(env.echo, "cancelled_count").await == 1
    })
    .await;

    // 时间充裕的 deadline 不影响正常调用
    let reply = env
        .invoke(
            env.echo,
            "echo",
            b"ok",
            Codec::Raw,
            opts_with_deadline(60_000),
        )
        .await
        .unwrap();
    assert_eq!(text(&reply), "test.echo:ok");

    env.wait_idle().await;
    env.finish().await;
}

/// deadline（流）：流在 deadline 到期时被终止，消费者读到 `DeadlineExceeded`，提供者得知并停止。
pub async fn case_deadline_stream(mode: Mode) {
    case_deadline_stream_with(mode, Options::default()).await;
}

pub async fn case_deadline_stream_with(mode: Mode, options: Options) {
    const CREDIT: u32 = 2;
    let env = build_env(mode, options.with_initial_credit(CREDIT)).await;

    // deadline 作用于整条流：提供者被额度挂起，消费者不读
    let mut end = env
        .open_stream(env.echo, "count", b"1000000", opts_with_deadline(1_000))
        .await
        .unwrap();
    let mut received = 0usize;
    let error = loop {
        let frame = tokio::time::timeout(Duration::from_secs(20), end.rx.recv())
            .await
            .expect("读流超时")
            .expect("流在终止帧之前被丢弃");
        match frame {
            // 不归还额度：到期之前最多只能收到已经排队的那几帧
            Frame::Data(_) => received += 1,
            Frame::Error(e) => break e,
            Frame::End => panic!("流不应当正常结束"),
        }
    };
    assert_eq!(error.code, ErrorCode::DeadlineExceeded, "{error}");
    assert!(received <= 2 * CREDIT as usize, "收到了 {received} 帧");
    eventually("提供者得知 deadline 到期并停止", || async {
        env.counter(env.echo, "stream_stopped_count").await == 1
    })
    .await;
    drop(end);

    env.wait_idle().await;
    env.finish().await;
}

/// deadline 与取消向下游传播：驱动 -> consumer -> provider，驱动一侧到期后最末端的插件也被取消。
pub async fn case_deadline_propagates_downstream(mode: Mode) {
    case_deadline_propagates_downstream_with(mode, Options::default()).await;
}

pub async fn case_deadline_propagates_downstream_with(mode: Mode, options: Options) {
    let env = build_env(mode, options).await;

    let err = env
        .invoke(
            env.relay,
            "relay-sleep",
            b"600000",
            Codec::Raw,
            opts_with_deadline(300),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::DeadlineExceeded, "{err}");
    assert_eq!(env.counter(env.echo, "started_count").await, 1);
    eventually("到期的取消传到最末端的插件", || async {
        env.counter(env.echo, "cancelled_count").await == 1
    })
    .await;
    assert_eq!(env.state("test.consumer"), PluginState::Active);

    env.wait_idle().await;
    env.finish().await;
}

// ---------------------------------------------------------------------------
// 5. rebindable 重新绑定
// ---------------------------------------------------------------------------

/// rebindable：先落在先激活的 provider 上；它失败后调用落在第二个；全部失败后得到 `Unavailable`。
///
/// 内核没有“单独停止某个插件”的接口，这里让 provider 的 `panic` 方法触发 `PluginFault`，
/// 插件由此进入 `Failed`、能力被撤回，对重新绑定而言与“停掉”等价。
pub async fn case_rebindable_rebinding(mode: Mode) {
    case_rebindable_rebinding_with(mode, Options::default()).await;
}

pub async fn case_rebindable_rebinding_with(mode: Mode, options: Options) {
    let env = build_env(mode, options.with_second_provider()).await;
    let first_sticky = env.bind(
        "test.echo/echo@^1",
        Some("zpf.provider=test.echo"),
        BindMode::Sticky,
    );
    let second_sticky = env.bind(
        "test.echo/echo@^1",
        Some("zpf.provider=test.echo2"),
        BindMode::Sticky,
    );

    // 两个实例共用代码、各有独立实例，回显前缀区分是谁应答；先激活者优先
    assert_eq!(env.call_text(env.echo, "echo", b"a").await, "test.echo:a");
    assert_eq!(
        env.call_text(second_sticky, "echo", b"a").await,
        "test.echo2:a"
    );
    assert_eq!(env.call_text(env.relay, "ping", b"b").await, "test.echo:b");

    // 第一个 provider 失败
    let err = env.call(env.echo, "panic", b"").await.unwrap_err();
    assert_eq!(err.code, ErrorCode::PluginFault, "{err}");
    env.wait_state("test.echo", PluginState::Failed).await;
    assert_eq!(env.state("test.echo2"), PluginState::Active);

    // rebindable 句柄（驱动的和 consumer 的）自动换到第二个；指向失败者的 sticky 句柄永久失效
    assert_eq!(env.call_text(env.echo, "echo", b"c").await, "test.echo2:c");
    assert_eq!(env.call_text(env.relay, "ping", b"d").await, "test.echo2:d");
    let err = env.call(first_sticky, "echo", b"e").await.unwrap_err();
    assert_eq!(err.code, ErrorCode::Unavailable, "{err}");

    // 第二个也失败：没有任何提供者，得到可重试的 Unavailable
    let err = env.call(env.echo, "panic", b"").await.unwrap_err();
    assert_eq!(err.code, ErrorCode::PluginFault, "{err}");
    env.wait_state("test.echo2", PluginState::Failed).await;
    let err = env.call(env.echo, "echo", b"f").await.unwrap_err();
    assert_eq!(err.code, ErrorCode::Unavailable, "{err}");
    assert!(err.retryable, "{err}");
    let err = env.call(env.relay, "ping", b"g").await.unwrap_err();
    assert_eq!(err.code, ErrorCode::Unavailable, "{err}");

    // consumer 本身不受影响
    assert_eq!(env.state("test.consumer"), PluginState::Active);
    assert!(env
        .call_text(env.relay, "self-check", b"")
        .await
        .starts_with("consumer:ok"));
    env.finish().await;
}

// ---------------------------------------------------------------------------
// 6. ACL 拒绝
// ---------------------------------------------------------------------------

/// ACL：没有声明的包不能查找，没有声明的接口不能注册（都返回 `PermissionDenied`）；
/// consumer 一侧的拒绝也能原样穿过 ABI 边界。
pub async fn case_acl_denied(mode: Mode) {
    case_acl_denied_with(mode, Options::default()).await;
}

pub async fn case_acl_denied_with(mode: Mode, options: Options) {
    let env = build_env(mode, options).await;
    let host = env.host();

    // 驱动插件只声明了 test.echo 与 test.consumer
    let err = host
        .lookup_one("test.forbidden/x@^1", None, BindMode::Rebindable)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied, "{err}");
    assert!(!err.retryable);
    let err = host
        .lookup_all("test.forbidden/x@^1", None)
        .err()
        .expect("lookup_all 也应当被拒绝");
    assert_eq!(err.code, ErrorCode::PermissionDenied, "{err}");
    // 驱动没有声明该接口，不能注册能力
    let err = host.register("test.echo/echo@1.0.0", &[]).unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied, "{err}");

    // 声明过的包下不存在的接口：NotFound，不是 PermissionDenied
    let err = host
        .lookup_one("test.echo/missing@^1", None, BindMode::Rebindable)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::NotFound, "{err}");

    // consumer 自己的 ACL：它只声明了 test.echo，查找别的包被拒绝，错误码穿过 ABI 回到驱动
    let err = env.call(env.relay, "acl-probe", b"").await.unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied, "{err}");

    // 不存在（或不属于自己）的句柄编号：NotFound
    let forged = zpf_kernel::host::ServiceRef(env.echo.0 + 10_000);
    let err = env.call(forged, "echo", b"").await.unwrap_err();
    assert_eq!(err.code, ErrorCode::NotFound, "{err}");

    env.finish().await;
}

// ---------------------------------------------------------------------------
// 7. panic 隔离
// ---------------------------------------------------------------------------

/// panic 隔离：provider 的处理函数 panic，调用方得到 `PluginFault`，该插件 `Failed`，其他插件不受影响。
pub async fn case_panic_isolation(mode: Mode) {
    case_panic_isolation_with(mode, Options::default()).await;
}

pub async fn case_panic_isolation_with(mode: Mode, options: Options) {
    let env = build_env(mode, options).await;

    let err = env.call(env.echo, "panic", b"").await.unwrap_err();
    assert_eq!(err.code, ErrorCode::PluginFault, "{err}");
    assert!(err.retryable, "{err}");
    if matches!(
        env.options.provider,
        Runtime::Native | Runtime::Proc | Runtime::Js
    ) {
        assert!(
            err.message.contains("test.echo 的 panic 方法被调用"),
            "错误消息应当带 panic 文本: {err}"
        );
    }

    env.wait_state("test.echo", PluginState::Failed).await;
    let status = env
        .kernel
        .status()
        .into_iter()
        .find(|s| s.name == "test.echo")
        .unwrap();
    assert!(
        status
            .reason
            .as_deref()
            .unwrap_or("")
            .contains("PluginFault"),
        "{status:?}"
    );
    // 其他插件不受影响
    assert_eq!(env.state("test.consumer"), PluginState::Active);
    assert_eq!(env.state("test.driver"), PluginState::Active);
    assert!(env
        .call_text(env.relay, "self-check", b"")
        .await
        .starts_with("consumer:ok"));
    // 失败者的能力已经撤回
    assert!(env
        .kernel
        .registry()
        .list()
        .iter()
        .all(|entry| entry.plugin.name != "test.echo"));
    let err = env.call(env.echo, "echo", b"x").await.unwrap_err();
    assert_eq!(err.code, ErrorCode::Unavailable, "{err}");

    env.finish().await;
}

// ---------------------------------------------------------------------------
// 8. 启停顺序
// ---------------------------------------------------------------------------

/// 启停顺序：被依赖方先 `Active`、后停止；consumer 的 `init` 里确实调用到了先启动的 echo。
pub async fn case_lifecycle_order(mode: Mode) {
    case_lifecycle_order_with(mode, Options::default()).await;
}

pub async fn case_lifecycle_order_with(mode: Mode, options: Options) {
    let env = build_env(mode, options.with_second_provider()).await;

    // consumer 在 init 里调用了 echo：只有 echo 已经先启动才会成功
    assert_eq!(
        env.call_text(env.relay, "self-check", b"").await,
        "consumer:ok;init-echo=test.echo:init"
    );
    let started = env.drain_events();
    // consumer 在两个提供者都 Active 之后才开始装入
    let consumer_loaded = event_index(&started, "test.consumer", PluginState::Loaded);
    for provider in ["test.echo", "test.echo2"] {
        assert!(
            event_index(&started, provider, PluginState::Active) < consumer_loaded,
            "{provider} 应当先于 test.consumer 进入 Active"
        );
    }
    // 每个插件的迁移序列合法：Discovered -> Resolved -> Loaded -> Initialized -> Active
    for plugin in ["test.echo", "test.echo2", "test.consumer", "test.driver"] {
        let path: Vec<PluginState> = started
            .iter()
            .filter(|e| e.plugin == plugin)
            .map(|e| e.to)
            .collect();
        assert_eq!(
            path,
            [
                PluginState::Resolved,
                PluginState::Loaded,
                PluginState::Initialized,
                PluginState::Active
            ],
            "{plugin}"
        );
    }

    // 停止：consumer 完全卸载之后，它依赖的提供者才开始停止
    env.kernel.shutdown().await;
    let stopped = env.drain_events();
    let consumer_unloaded = event_index(&stopped, "test.consumer", PluginState::Unloaded);
    for provider in ["test.echo", "test.echo2"] {
        assert!(
            consumer_unloaded < event_index(&stopped, provider, PluginState::Stopping),
            "{provider} 应当在 test.consumer 卸载之后才停止"
        );
    }
    for status in env.kernel.status() {
        assert_eq!(status.state, PluginState::Unloaded, "{}", status.name);
    }
}

// ---------------------------------------------------------------------------
// 9. whoami：caller、origin、traceparent
// ---------------------------------------------------------------------------

/// `whoami`：provider 看到的 `caller`、`origin` 链与 `traceparent` 正确；
/// 经 consumer 转调时 `origin` 链里有入口调用方与 consumer，显式指定的 `traceparent` 一路传到末端。
pub async fn case_whoami_metadata(mode: Mode) {
    case_whoami_metadata_with(mode, Options::default()).await;
}

pub async fn case_whoami_metadata_with(mode: Mode, options: Options) {
    let env = build_env(mode, options).await;
    let driver_id = env.host().plugin_id().to_string();
    let driver_origin = format!("test.driver@1.0.0#{PUBLISHER}");
    let consumer_origin = format!("test.consumer@1.0.0#{PUBLISHER}");

    // 直连：caller 是驱动，origin 只有驱动自己，traceparent 由内核生成
    let direct = parse_whoami(&env.call_text(env.echo, "whoami", b"").await);
    assert_eq!(direct.caller, driver_id);
    assert_eq!(direct.origin, vec![driver_origin.clone()]);
    assert_valid_traceparent(&direct.traceparent);

    // 经 consumer：caller 是 consumer，origin 链是 [驱动, consumer]
    let relayed = parse_whoami(&env.call_text(env.relay, "whoami", b"").await);
    assert!(
        relayed.caller.starts_with("test.consumer@1.0.0#"),
        "{relayed:?}"
    );
    assert_eq!(
        relayed.origin,
        [driver_origin.clone(), consumer_origin.clone()]
    );
    assert_valid_traceparent(&relayed.traceparent);
    assert_ne!(
        relayed.traceparent, direct.traceparent,
        "没有指定时，每次入口调用由内核生成新的 traceparent"
    );

    // 显式指定的 traceparent：直连与经 consumer 转调都原样到达末端
    for target_method in [(env.echo, "whoami"), (env.relay, "whoami")] {
        let reply = env
            .invoke(
                target_method.0,
                target_method.1,
                b"",
                Codec::Raw,
                InvokeOpts {
                    traceparent: Some(FIXED_TRACEPARENT.to_string()),
                    ..InvokeOpts::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(parse_whoami(&text(&reply)).traceparent, FIXED_TRACEPARENT);
    }

    // 不合法的 traceparent 在入口就被拒绝
    let err = env
        .invoke(
            env.echo,
            "whoami",
            b"",
            Codec::Raw,
            InvokeOpts {
                traceparent: Some("not-a-traceparent".to_string()),
                ..InvokeOpts::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument, "{err}");

    env.finish().await;
}

// ---------------------------------------------------------------------------
// 10. I-4：下游的 PluginFault 不牵连中间插件
// ---------------------------------------------------------------------------

/// I-4：驱动 -> consumer（`relay-panic`）-> provider（处理函数 panic）。
/// provider 变 `Failed`，consumer 保持 `Active`；驱动得到 `Unavailable`
/// （内核把下游的 `PluginFault` 转成可重试的 `Unavailable` 再交给 consumer）；
/// consumer 之后仍能处理不依赖 provider 的调用。
pub async fn case_i4_downstream_fault_is_unavailable(mode: Mode) {
    case_i4_downstream_fault_is_unavailable_with(mode, Options::default()).await;
}

pub async fn case_i4_downstream_fault_is_unavailable_with(mode: Mode, options: Options) {
    let env = build_env(mode, options).await;

    let err = env.call(env.relay, "relay-panic", b"").await.unwrap_err();
    assert_eq!(err.code, ErrorCode::Unavailable, "{err}");
    assert!(err.retryable, "{err}");
    assert!(err.message.contains("下游插件故障"), "{err}");

    env.wait_state("test.echo", PluginState::Failed).await;
    assert_eq!(env.state("test.consumer"), PluginState::Active);
    assert_eq!(env.state("test.driver"), PluginState::Active);

    // consumer 仍然健康：不依赖 provider 的方法照常工作
    assert_eq!(
        env.call_text(env.relay, "self-check", b"").await,
        "consumer:ok;init-echo=test.echo:init"
    );
    // 依赖 provider 的方法得到 Unavailable，而不是 consumer 变成 PluginFault
    let err = env.call(env.relay, "ping", b"x").await.unwrap_err();
    assert_eq!(err.code, ErrorCode::Unavailable, "{err}");
    assert_eq!(env.state("test.consumer"), PluginState::Active);

    env.finish().await;
}

// ---------------------------------------------------------------------------
// 11. 关闭
// ---------------------------------------------------------------------------

/// 关闭（简化版，不含在途调用的排空）：`shutdown` 之后所有插件 `Unloaded`，没有残留在途调用，
/// 能力全部撤回，旧句柄不再可用。
pub async fn case_shutdown(mode: Mode) {
    case_shutdown_with(mode, Options::default()).await;
}

pub async fn case_shutdown_with(mode: Mode, options: Options) {
    let env = build_env(mode, options.with_second_provider()).await;

    // 用一遍各种调用，包括一条走完的流
    assert_eq!(env.call_text(env.relay, "ping", b"x").await, "test.echo:x");
    let mut end = env
        .open_stream(env.echo, "count", b"3", InvokeOpts::default())
        .await
        .unwrap();
    for _ in 0..3 {
        assert!(matches!(end.rx.recv().await, Some(Frame::Data(_))));
        end.rx.grant(1);
    }
    assert_eq!(end.rx.recv().await, Some(Frame::End));
    drop(end);
    env.wait_idle().await;

    // 记下关闭前的提供者槽位，关闭后检查它们都没有残留的在途调用
    let slots: Vec<_> = env
        .kernel
        .registry()
        .list()
        .iter()
        .map(|entry| entry.slot.clone())
        .collect();
    assert!(!slots.is_empty());

    env.kernel.shutdown().await;
    for status in env.kernel.status() {
        assert_eq!(status.state, PluginState::Unloaded, "{}", status.name);
    }
    for slot in &slots {
        assert_eq!(slot.inflight(), 0, "{} 关闭后仍有在途调用", slot.plugin());
    }
    assert!(env.kernel.registry().list().is_empty());

    // 驱动已经卸载，旧句柄不能再用
    let err = env.call(env.echo, "echo", b"x").await.unwrap_err();
    assert!(
        matches!(err.code, ErrorCode::NotFound | ErrorCode::Unavailable),
        "{err}"
    );
    // 重复关闭是空操作
    env.kernel.shutdown().await;
}

// ---------------------------------------------------------------------------
// 12. 能力对象（匿名服务与句柄）
// ---------------------------------------------------------------------------
//
// 这一组是 SDK 与真实内核之间的第一条端到端路径：驱动只调用 consumer（`env.relay`）的 `obj-*` 方法，
// 句柄始终由两个 SDK 插件持有（consumer 按名字保存收到的对象，provider 最多保留一个句柄），
// 驱动通过 provider（`env.echo`）的 `obj-release-count` 观察 `$release`。

/// provider 收到的、token 为 `token` 的对象的 `$release` 次数。
async fn release_count(env: &Env, token: u64) -> usize {
    env.call_text(env.echo, "obj-release-count", token.to_string().as_bytes())
        .await
        .parse()
        .expect("obj-release-count 返回十进制数字")
}

/// consumer 让 provider 造一个 token 为 `token` 的对象，经应答收下并以 `name` 保存，返回句柄编号。
async fn make_object(env: &Env, name: &str, token: u64) -> u64 {
    env.call_text(env.relay, "obj-make", format!("{name}:{token}").as_bytes())
        .await
        .parse()
        .expect("obj-make 返回句柄编号")
}

/// 对象经应答传递、在匿名服务上调用与开流（`object_id` 送达提供者）、
/// 持有者释放后提供者恰好收到一次 `$release`。
pub async fn case_object_reply_invoke_and_release(mode: Mode) {
    case_object_reply_invoke_and_release_with(mode, Options::default()).await;
}

pub async fn case_object_reply_invoke_and_release_with(mode: Mode, options: Options) {
    let env = build_env(mode, options).await;

    // 接口本身上的调用 object_id 为 0：对象的方法在接口上不存在
    let err = env.call(env.echo, "obj-whoami", b"").await.unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument, "{err}");

    let a = make_object(&env, "a", 7).await;
    let b = make_object(&env, "b", 8).await;
    assert_ne!(a, b);
    assert_eq!(env.call_text(env.relay, "obj-call", b"a").await, "object=7");
    assert_eq!(env.call_text(env.relay, "obj-call", b"b").await, "object=8");
    // 流方法打在匿名服务上，object_id 照常传递
    assert_eq!(
        env.call_text(env.relay, "obj-stream", b"a").await,
        "object=7"
    );
    // 持有期间不会有 $release
    assert_eq!(release_count(&env, 7).await, 0);
    assert_eq!(release_count(&env, 8).await, 0);

    // consumer 释放 a：provider 恰好收到一次 $release(7)，b 不受影响
    assert_eq!(env.call_text(env.relay, "obj-drop", b"a").await, "dropped");
    eventually("provider 收到 a 的 $release", || async {
        release_count(&env, 7).await == 1
    })
    .await;
    assert_eq!(env.call_text(env.relay, "obj-call", b"b").await, "object=8");
    assert_eq!(release_count(&env, 8).await, 0);
    let err = env.call(env.relay, "obj-call", b"a").await.unwrap_err();
    assert_eq!(
        err.code,
        ErrorCode::InvalidArgument,
        "consumer 已经没有 a: {err}"
    );

    assert_eq!(env.call_text(env.relay, "obj-drop", b"b").await, "dropped");
    eventually("provider 收到 b 的 $release", || async {
        release_count(&env, 8).await == 1
    })
    .await;
    // 负向断言：再等一会儿也不会有第二次
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(release_count(&env, 7).await, 1);
    assert_eq!(release_count(&env, 8).await, 1);

    env.wait_idle().await;
    env.finish().await;
}

/// `borrow` 参数：被调用方能在调用期间使用借来的句柄，但不能转移它；调用结束后借来的编号失效
/// （被调用方释放它也不报错），调用方的原句柄始终有效，对象的生命周期不受影响。
///
/// 对象由 `test.echo` 创建，借给独立的第二个实例 `test.echo2` 使用，避免借入方回调对象时形成自调用。
pub async fn case_object_borrow(mode: Mode) {
    case_object_borrow_with(mode, Options::default()).await;
}

pub async fn case_object_borrow_with(mode: Mode, options: Options) {
    let env = build_env(mode, options.with_second_provider()).await;
    let echo2 = env.bind(
        "test.echo/echo@^1",
        Some("zpf.provider=test.echo2"),
        BindMode::Sticky,
    );
    let a = make_object(&env, "a", 11).await;

    // echo2 在调用期间用借来的句柄调用 echo 上的对象，再试图把它当作 own 转移：内核拒绝
    assert_eq!(
        env.call_text(env.relay, "obj-borrow-probe", b"a").await,
        "used=object=11;transfer=InvalidArgument"
    );
    // 调用方的原句柄仍然有效
    assert_eq!(
        env.call_text(env.relay, "obj-call", b"a").await,
        "object=11"
    );

    // echo2 把借来的句柄留到调用结束之后：它是一个新的临时编号，调用结束时被内核删除
    let kept: u64 = env
        .call_text(env.relay, "obj-borrow-keep", b"a")
        .await
        .parse()
        .unwrap();
    assert_ne!(kept, a, "borrow 是被调用方名下的临时编号");
    let err = env.call(echo2, "obj-kept-call", b"").await.unwrap_err();
    assert_eq!(err.code, ErrorCode::NotFound, "{err}");
    // 释放已经被内核删除的临时条目：被调用方忽略内核错误，保持健康
    assert_eq!(env.call_text(echo2, "obj-kept-drop", b"").await, "dropped");
    assert_eq!(env.state("test.echo2"), PluginState::Active);
    assert_eq!(env.state("test.echo"), PluginState::Active);

    // 借出不影响对象的生命周期：只有持有者释放时才有 $release
    assert_eq!(release_count(&env, 11).await, 0);
    assert_eq!(
        env.call_text(env.relay, "obj-call", b"a").await,
        "object=11"
    );
    assert_eq!(env.call_text(env.relay, "obj-drop", b"a").await, "dropped");
    eventually("provider 收到 $release", || async {
        release_count(&env, 11).await == 1
    })
    .await;

    env.wait_idle().await;
    env.finish().await;
}

/// `own` 参数：句柄转移给被调用方（编号不变），调用方再用原编号得到 `NotFound`；
/// 新持有者能使用它，并在释放时让提供者恰好收到一次 `$release`。
///
/// 对象由 `test.echo` 创建，经 `consumer` 以 `own` 转移给独立的 `test.echo2` 持有，避免自调用。
pub async fn case_object_own_transfer(mode: Mode) {
    case_object_own_transfer_with(mode, Options::default()).await;
}

pub async fn case_object_own_transfer_with(mode: Mode, options: Options) {
    let env = build_env(mode, options.with_second_provider()).await;
    let echo2 = env.bind(
        "test.echo/echo@^1",
        Some("zpf.provider=test.echo2"),
        BindMode::Sticky,
    );
    let a = make_object(&env, "a", 21).await;

    assert_eq!(
        env.call_text(env.relay, "obj-give", b"a").await,
        format!("kept={a};after-give=NotFound")
    );
    let err = env.call(env.relay, "obj-call", b"a").await.unwrap_err();
    assert_eq!(
        err.code,
        ErrorCode::InvalidArgument,
        "consumer 已经交出 a: {err}"
    );

    // 新持有者（echo2）在对象上调用，路由到提供者 echo
    assert_eq!(
        env.call_text(echo2, "obj-kept-call", b"").await,
        "object=21"
    );
    assert_eq!(release_count(&env, 21).await, 0);

    assert_eq!(env.call_text(echo2, "obj-kept-drop", b"").await, "dropped");
    eventually("provider 收到 $release", || async {
        release_count(&env, 21).await == 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(release_count(&env, 21).await, 1);

    env.wait_idle().await;
    env.finish().await;
}

/// 提供者失败（卸载）之后：持有者在对象上调用与开流都得到 `Unavailable`，释放句柄不报错，持有者不受牵连。
pub async fn case_object_provider_gone(mode: Mode) {
    case_object_provider_gone_with(mode, Options::default()).await;
}

pub async fn case_object_provider_gone_with(mode: Mode, options: Options) {
    let env = build_env(mode, options).await;
    make_object(&env, "a", 31).await;
    assert_eq!(
        env.call_text(env.relay, "obj-call", b"a").await,
        "object=31"
    );

    let err = env.call(env.echo, "panic", b"").await.unwrap_err();
    assert_eq!(err.code, ErrorCode::PluginFault, "{err}");
    env.wait_state("test.echo", PluginState::Failed).await;
    // 状态先变成 Failed，槽位随后停止接受调用
    eventually("对象上的调用得到 Unavailable", || async {
        matches!(
            env.call(env.relay, "obj-call", b"a").await,
            Err(e) if e.code == ErrorCode::Unavailable
        )
    })
    .await;
    let err = env.call(env.relay, "obj-call", b"a").await.unwrap_err();
    assert_eq!(err.code, ErrorCode::Unavailable, "{err}");
    let err = env.call(env.relay, "obj-stream", b"a").await.unwrap_err();
    assert_eq!(err.code, ErrorCode::Unavailable, "{err}");

    // 持有者释放句柄：不报错，自己保持健康
    assert_eq!(env.call_text(env.relay, "obj-drop", b"a").await, "dropped");
    assert_eq!(env.state("test.consumer"), PluginState::Active);
    assert!(env
        .call_text(env.relay, "self-check", b"")
        .await
        .starts_with("consumer:ok"));

    env.finish().await;
}
