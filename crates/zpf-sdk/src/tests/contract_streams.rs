//! `contract` 的类型化流：计划 M2-B“流的形态”表里的每一行，客户端与服务端各一半。
//!
//! 客户端一半由假内核扮演提供者（直接注入帧），服务端一半由假内核扮演消费者（`stream_open` 后
//! 读插件发出的帧）。两半对同一形态使用同一套帧序列，合起来就是一次往返。

use std::future::Future;
use std::time::Duration;

use async_trait::async_trait;
use zpf_abi::{codec, frame_kind, status};
use zpf_codec::serde::{Deserialize, Serialize};
use zpf_codec::serde_support::{from_slice, to_vec};
use zpf_codec::WitResult;

use super::fake_kernel::{wait_until, CallSpec, FrameRec, Harness};
use super::fixture::{env, PEER};
use crate::contract::{
    decode_args, finish_with_value, in_process, open, open_client_stream, open_duplex,
    open_duplex_result, open_result, result_stream, ClientStream, OwnSlot, TypedReceiver,
    TypedSender,
};
use crate::entry::create;
use crate::{Call, ErrorCode, HostContext, InvokeOpts, LogLevel, Plugin, Reply, Result, StreamEnd};

// ---------------------------------------------------------------------------
// 类型
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(crate = "::zpf_codec::serde")]
struct Event {
    #[serde(rename = "seq")]
    seq: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(crate = "::zpf_codec::serde")]
struct ModeArgs {
    #[serde(rename = "mode")]
    mode: u8,
}

#[derive(Serialize)]
#[serde(crate = "::zpf_codec::serde")]
struct HandleArgs {
    #[serde(rename = "r")]
    r: OwnSlot,
}

fn ev(seq: u32) -> Event {
    Event { seq }
}

fn data(v: &impl Serialize) -> Vec<u8> {
    to_vec(v).unwrap()
}

fn ok_header() -> Vec<u8> {
    data(&WitResult::<(), String>::Ok(()))
}

fn err_header(e: &str) -> Vec<u8> {
    data(&WitResult::<(), String>::Err(e.to_string()))
}

// ---------------------------------------------------------------------------
// 服务端插件：每个方法模拟生成的 `dispatch_stream` 加上用户的 trait 方法
// ---------------------------------------------------------------------------

struct StreamPlugin {
    ctx: HostContext,
}

/// 模拟 `async fn watch(&self, mode, out: TypedSender<Event>) -> Result<Result<(), String>>`。
async fn watch_result(
    mode: u8,
    out: TypedSender<Event>,
) -> Result<std::result::Result<(), String>> {
    match mode {
        0 => {
            out.send(&ev(1)).await?;
            out.send(&ev(2)).await?;
            Ok(Ok(()))
        }
        1 => Ok(Err("bad".into())),
        2 => {
            out.send(&ev(1)).await?;
            Ok(Err("late".into()))
        }
        3 => Ok(Ok(())),
        4 => {
            out.end()?;
            let late = out.send(&ev(9)).await.map_err(|e| e.code);
            assert_eq!(late, Err(ErrorCode::InvalidArgument));
            assert!(out.end().is_err(), "只能结束一次");
            Ok(Ok(()))
        }
        5 => Err(crate::Error::not_found("没有这个主题")),
        6 => {
            out.end()?;
            Ok(Err("e".into()))
        }
        7 => {
            std::future::pending::<()>().await;
            unreachable!()
        }
        8 => {
            let (one, two) = (ev(1), ev(2));
            let (a, b) = tokio::join!(out.send(&one), out.send(&two));
            a?;
            b?;
            Ok(Ok(()))
        }
        _ => unreachable!(),
    }
}

/// 模拟 `async fn upload(&self, input: TypedReceiver<Event>) -> Result<u64>`。
async fn upload(mut input: TypedReceiver<Event>) -> Result<u64> {
    let mut total = 0u64;
    while let Some(item) = input.recv().await {
        total += u64::from(item?.seq);
    }
    Ok(total)
}

#[async_trait]
impl Plugin for StreamPlugin {
    async fn init(ctx: &HostContext) -> Result<Self> {
        Ok(StreamPlugin { ctx: ctx.clone() })
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        Err(crate::Error::invalid_argument(format!(
            "未知方法 {}",
            call.method
        )))
    }

    async fn open_stream(&self, mut call: Call, end: StreamEnd) -> Result<()> {
        let StreamEnd { tx, rx } = end;
        let m = call.method.clone();
        match m.as_str() {
            // f(mode) -> result<stream<event>, string>
            "watch-result" => {
                let args: ModeArgs = decode_args(&self.ctx, &mut call)?;
                let (out, finisher) = result_stream::<Event, String>(tx, &m);
                let outcome = watch_result(args.mode, out).await;
                finisher.finish(outcome).await
            }
            // f(input: stream<event>) -> u64
            "upload" => {
                let outcome = upload(TypedReceiver::new(rx, &m)).await;
                finish_with_value(&tx, &m, outcome).await
            }
            // f(input: stream<event>) -> result<u64, string>
            "upload-result" => {
                let total = upload(TypedReceiver::new(rx, &m)).await;
                let outcome = total.map(|t| match t {
                    0 => WitResult::Err("empty".to_string()),
                    t => WitResult::Ok(t),
                });
                finish_with_value(&tx, &m, outcome).await
            }
            // f(input: stream<event>) -> stream<event>
            "chat" => {
                let mut input = TypedReceiver::<Event>::new(rx, &m);
                let out = TypedSender::<Event>::new(tx, &m);
                while let Some(item) = input.recv().await {
                    out.send(&ev(item?.seq * 2)).await?;
                }
                Ok(())
            }
            // f(input: stream<event>) -> result<stream<event>, string>：先读完输入再决定首帧
            "chat-result" => {
                let input = TypedReceiver::<Event>::new(rx, &m);
                let (out, finisher) = result_stream::<Event, String>(tx, &m);
                let outcome = async {
                    let total = upload(input).await?;
                    if total == 0 {
                        return Ok(Err("empty".to_string()));
                    }
                    out.send(&ev(total as u32)).await?;
                    Ok(Ok(()))
                }
                .await;
                finisher.finish(outcome).await
            }
            other => Err(crate::Error::invalid_argument(format!("未知方法 {other}"))),
        }
    }
}

// ---------------------------------------------------------------------------
// 辅助
// ---------------------------------------------------------------------------

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

fn client(id: &str) -> (Harness, HostContext) {
    let h = Harness::new(id, 0);
    assert_eq!(h.init(b"").code, status::OK);
    assert_eq!(h.start().code, status::OK);
    let ctx = env(id).ctx();
    (h, ctx)
}

fn server(id: &str) -> Harness {
    let h = Harness::with_create(id, 0, create::<StreamPlugin>);
    assert_eq!(h.init(b"").code, status::OK);
    assert_eq!(h.start().code, status::OK);
    h
}

fn spec(call_id: u64, method: &str, payload: &[u8]) -> CallSpec {
    let mut s = CallSpec::new(call_id, method, payload);
    s.codec = codec::CBOR;
    s
}

/// 服务端发往 `sid` 的帧，等到出现终止帧为止。
fn frames_until_terminal(h: &Harness, sid: u64) -> Vec<FrameRec> {
    wait_until("终止帧", || {
        h.kernel
            .kinds_of(sid)
            .last()
            .is_some_and(|k| *k != frame_kind::DATA)
    });
    h.kernel.frames_of(sid)
}

fn data_frame(d: Vec<u8>) -> FrameRec {
    FrameRec {
        kind: frame_kind::DATA,
        code: 0,
        data: d,
    }
}

fn end_frame() -> FrameRec {
    FrameRec {
        kind: frame_kind::END,
        code: 0,
        data: Vec::new(),
    }
}

fn settle() {
    std::thread::sleep(Duration::from_millis(50));
}

/// 驱动 `fut` 直到它向内核发起了打开，再用新流的 sid 注入帧，然后等它完成。
///
/// 发往未知 sid 的帧会被丢弃，所以帧只能在打开之后注入；`open_result` 要等到首帧才返回。
fn open_then<T>(
    rt: &tokio::runtime::Runtime,
    h: &Harness,
    fut: impl Future<Output = T>,
    inject: impl FnOnce(u64),
) -> T {
    let before = h.kernel.outbound_calls().len();
    rt.block_on(async {
        tokio::pin!(fut);
        let sid = loop {
            tokio::select! {
                biased;
                _ = &mut fut => panic!("注入帧之前打开就完成了"),
                _ = tokio::time::sleep(Duration::from_millis(1)) => {}
            }
            if let Some(opened) = h.kernel.outbound_calls().get(before) {
                break opened.sid;
            }
        };
        inject(sid);
        fut.await
    })
}

// ---------------------------------------------------------------------------
// 首帧的编码
// ---------------------------------------------------------------------------

#[test]
fn 首帧的线上形式() {
    assert_eq!(ok_header(), [0xa1, 0x62, b'o', b'k', 0xf6]);
    assert_eq!(err_header("x")[..5], [0xa1, 0x63, b'e', b'r', b'r']);
}

// ---------------------------------------------------------------------------
// f(a) -> result<stream<T>, E>
// ---------------------------------------------------------------------------

#[test]
fn 客户端_result_stream_首帧成功后读数据帧() {
    let (h, ctx) = client("t.cs-result-ok@1.0.0");
    let rt = runtime();
    let open_fut = open_result::<_, Event, String>(
        &ctx,
        PEER,
        "watch-result",
        &ModeArgs { mode: 0 },
        InvokeOpts::default(),
    );
    let mut rx = open_then(&rt, &h, open_fut, |sid| {
        h.send_data(sid, &ok_header());
        h.send_data(sid, &data(&ev(1)));
        h.send_data(sid, &data(&ev(2)));
        h.send_end(sid);
    })
    .unwrap()
    .unwrap();
    let opened = h.kernel.outbound_calls().remove(0);
    assert_eq!(opened.method, "watch-result");
    assert_eq!(opened.codec, codec::CBOR);
    assert_eq!(opened.payload, data(&ModeArgs { mode: 0 }));
    assert!(opened.handles.is_empty());
    assert_eq!(rt.block_on(rx.recv()).unwrap().unwrap(), ev(1));
    assert_eq!(rt.block_on(rx.recv()).unwrap().unwrap(), ev(2));
    assert!(rt.block_on(rx.recv()).is_none());
}

#[test]
fn 客户端_result_stream_首帧为业务错误() {
    let (h, ctx) = client("t.cs-result-err@1.0.0");
    let rt = runtime();
    let open_fut = open_result::<_, Event, String>(
        &ctx,
        PEER,
        "watch-result",
        &ModeArgs { mode: 1 },
        InvokeOpts::default(),
    );
    let got = open_then(&rt, &h, open_fut, |sid| {
        h.send_data(sid, &err_header("bad"));
        h.send_end(sid);
    })
    .unwrap();
    assert_eq!(got.unwrap_err(), "bad");
}

#[test]
fn 客户端_result_stream_首帧缺失_错误帧_无法解码() {
    let (h, ctx) = client("t.cs-result-bad@1.0.0");
    let rt = runtime();
    let open = |inject: &dyn Fn(u64)| {
        let fut = open_result::<_, Event, String>(
            &ctx,
            PEER,
            "watch-result",
            &ModeArgs { mode: 0 },
            InvokeOpts::default(),
        );
        open_then(&rt, &h, fut, inject)
    };

    let err = open(&|sid| h.send_end(sid)).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert!(err.message.contains("首帧之前结束"), "{}", err.message);

    let err = open(&|sid| {
        h.stream_frame(
            sid,
            frame_kind::ERROR,
            status::CANCELLED,
            "被取消".as_bytes(),
        )
    })
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::Cancelled);
    assert_eq!(err.message, "被取消");

    let err = open(&|sid| h.send_data(sid, &data(&ev(1)))).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert!(err.message.contains("watch-result"), "{}", err.message);
    assert!(err.message.contains("首帧"), "{}", err.message);
}

#[test]
fn 服务端_result_stream_第一次发送前补发首帧() {
    let h = server("t.ss-result-ok@1.0.0");
    let open = h.stream_open(
        &spec(1, "watch-result", &data(&ModeArgs { mode: 0 })),
        2,
        16,
        1024,
    );
    assert_eq!(open.wait().code, status::OK);
    assert_eq!(
        frames_until_terminal(&h, 2),
        [
            data_frame(ok_header()),
            data_frame(data(&ev(1))),
            data_frame(data(&ev(2))),
            end_frame()
        ]
    );
}

#[test]
fn 服务端_result_stream_并发发送时首帧只发一次且在最前() {
    let h = server("t.ss-result-concurrent@1.0.0");
    let open = h.stream_open(
        &spec(1, "watch-result", &data(&ModeArgs { mode: 8 })),
        2,
        16,
        1024,
    );
    assert_eq!(open.wait().code, status::OK);
    let frames = frames_until_terminal(&h, 2);
    assert_eq!(frames.len(), 4, "{frames:?}");
    assert_eq!(frames[0], data_frame(ok_header()));
    let mut seqs: Vec<u32> = frames[1..3]
        .iter()
        .map(|f| from_slice::<Event>(&f.data).unwrap().seq)
        .collect();
    seqs.sort_unstable();
    assert_eq!(seqs, [1, 2]);
    assert_eq!(frames[3], end_frame());
}

#[test]
fn 服务端_result_stream_没有发送就返回业务错误时发错误首帧() {
    let h = server("t.ss-result-err@1.0.0");
    let open = h.stream_open(
        &spec(1, "watch-result", &data(&ModeArgs { mode: 1 })),
        2,
        16,
        1024,
    );
    assert_eq!(open.wait().code, status::OK);
    assert_eq!(
        frames_until_terminal(&h, 2),
        [data_frame(err_header("bad")), end_frame()]
    );
}

#[test]
fn 服务端_result_stream_发送过数据帧后返回业务错误是协议违规() {
    let h = server("t.ss-result-late-err@1.0.0");
    let open = h.stream_open(
        &spec(1, "watch-result", &data(&ModeArgs { mode: 2 })),
        2,
        16,
        1024,
    );
    assert_eq!(open.wait().code, status::OK);
    let frames = frames_until_terminal(&h, 2);
    assert_eq!(
        frames[..2],
        [data_frame(ok_header()), data_frame(data(&ev(1)))]
    );
    assert_eq!(frames.len(), 3);
    assert_eq!(frames[2].kind, frame_kind::ERROR);
    assert_eq!(frames[2].code, status::INTERNAL);
    assert!(String::from_utf8_lossy(&frames[2].data).contains("协议违规"));
    let warns: Vec<String> = crate::wire::lock(&h.kernel.logs)
        .iter()
        .filter(|(level, _)| *level == LogLevel::Warn as u32)
        .map(|(_, m)| m.clone())
        .collect();
    assert_eq!(warns.len(), 1, "{warns:?}");
    assert!(warns[0].contains("watch-result"), "{warns:?}");
}

#[test]
fn 服务端_result_stream_没有数据也成功时只发首帧() {
    let h = server("t.ss-result-empty@1.0.0");
    let open = h.stream_open(
        &spec(1, "watch-result", &data(&ModeArgs { mode: 3 })),
        2,
        16,
        1024,
    );
    assert_eq!(open.wait().code, status::OK);
    assert_eq!(
        frames_until_terminal(&h, 2),
        [data_frame(ok_header()), end_frame()]
    );
}

#[test]
fn 服务端_result_stream_首帧之前的_end_推迟到首帧之后() {
    let h = server("t.ss-result-end-early@1.0.0");
    let open = h.stream_open(
        &spec(1, "watch-result", &data(&ModeArgs { mode: 4 })),
        2,
        16,
        1024,
    );
    assert_eq!(open.wait().code, status::OK);
    assert_eq!(
        frames_until_terminal(&h, 2),
        [data_frame(ok_header()), end_frame()]
    );

    let h = server("t.ss-result-end-then-err@1.0.0");
    let open = h.stream_open(
        &spec(1, "watch-result", &data(&ModeArgs { mode: 6 })),
        2,
        16,
        1024,
    );
    assert_eq!(open.wait().code, status::OK);
    assert_eq!(
        frames_until_terminal(&h, 2),
        [data_frame(err_header("e")), end_frame()]
    );
}

#[test]
fn 服务端_result_stream_传输错误让打开失败且不发帧() {
    let h = server("t.ss-result-transport@1.0.0");
    let open = h.stream_open(
        &spec(1, "watch-result", &data(&ModeArgs { mode: 5 })),
        2,
        16,
        1024,
    );
    let out = open.wait();
    assert_eq!(out.code, status::NOT_FOUND);
    settle();
    assert!(h.kernel.frames_of(2).is_empty());
}

#[test]
fn 服务端_result_stream_在首帧之前被取消() {
    let h = server("t.ss-result-cancel@1.0.0");
    let open = h.stream_open(
        &spec(7, "watch-result", &data(&ModeArgs { mode: 7 })),
        2,
        16,
        1024,
    );
    settle();
    h.cancel(7);
    assert_eq!(open.wait().code, status::CANCELLED);
    settle();
    assert!(h.kernel.frames_of(2).is_empty(), "被取消的流不补发首帧");
}

// ---------------------------------------------------------------------------
// f(a, input: stream<I>) -> R / result<R, E>
// ---------------------------------------------------------------------------

#[test]
fn 客户端流_finish_先结束发送方向再读返回值() {
    let (h, ctx) = client("t.cs-upload@1.0.0");
    let rt = runtime();
    let cs: ClientStream<Event, u64> = rt
        .block_on(open_client_stream(
            &ctx,
            PEER,
            "upload",
            &(),
            InvokeOpts::default(),
        ))
        .unwrap();
    let sid = h.kernel.outbound_calls()[0].sid;
    for seq in [1, 2, 3] {
        rt.block_on(cs.sender().send(&ev(seq))).unwrap();
    }
    assert_eq!(
        h.kernel.kinds_of(sid),
        [frame_kind::DATA, frame_kind::DATA, frame_kind::DATA],
        "finish 之前不结束"
    );
    h.send_data(sid, &data(&6u64));
    h.send_end(sid);
    assert_eq!(rt.block_on(cs.finish()).unwrap(), 6);
    assert_eq!(
        h.kernel.kinds_of(sid),
        [
            frame_kind::DATA,
            frame_kind::DATA,
            frame_kind::DATA,
            frame_kind::END
        ]
    );
    let sent: Vec<Event> = h
        .kernel
        .data_of(sid)
        .iter()
        .map(|d| from_slice(d).unwrap())
        .collect();
    assert_eq!(sent, [ev(1), ev(2), ev(3)]);
}

#[test]
fn 客户端流_result_返回值与_into_parts() {
    let (h, ctx) = client("t.cs-upload-result@1.0.0");
    let rt = runtime();
    let cs: ClientStream<Event, WitResult<u64, String>> = rt
        .block_on(open_client_stream(
            &ctx,
            PEER,
            "upload-result",
            &(),
            InvokeOpts::default(),
        ))
        .unwrap();
    let sid = h.kernel.outbound_calls()[0].sid;
    let (tx, reply) = cs.into_parts();
    drop(tx);
    assert_eq!(
        h.kernel.kinds_of(sid),
        [frame_kind::END],
        "发送端丢弃时补发 End"
    );
    h.send_data(sid, &data(&WitResult::<u64, String>::Err("empty".into())));
    h.send_end(sid);
    let got: std::result::Result<u64, String> = rt.block_on(reply.wait()).unwrap().into();
    assert_eq!(got, Err("empty".to_string()));
}

#[test]
fn 客户端流_返回值缺失_多余数据帧_错误帧与被取消() {
    let (h, ctx) = client("t.cs-upload-bad@1.0.0");
    let rt = runtime();
    let open = |rt: &tokio::runtime::Runtime| -> (ClientStream<Event, u64>, u64) {
        let cs = rt
            .block_on(open_client_stream(
                &ctx,
                PEER,
                "upload",
                &(),
                InvokeOpts::default(),
            ))
            .unwrap();
        (cs, h.kernel.outbound_calls().last().unwrap().sid)
    };

    let (cs, sid) = open(&rt);
    h.send_end(sid);
    let err = rt.block_on(cs.finish()).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert!(err.message.contains("返回值之前结束"), "{}", err.message);

    let (cs, sid) = open(&rt);
    h.send_data(sid, &data(&1u64));
    h.send_data(sid, &data(&2u64));
    let err = rt.block_on(cs.finish()).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert!(err.message.contains("还有数据帧"), "{}", err.message);

    let (cs, sid) = open(&rt);
    h.send_data(sid, &data(&"不是整数"));
    let err = rt.block_on(cs.finish()).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert!(err.message.contains("返回值解码失败"), "{}", err.message);

    // 提供者那边被取消：发送端与 finish 都得到取消的原因
    let (cs, sid) = open(&rt);
    h.stream_frame(
        sid,
        frame_kind::ERROR,
        status::CANCELLED,
        "调用被取消".as_bytes(),
    );
    let err = rt.block_on(cs.sender().send(&ev(1))).unwrap_err();
    assert_eq!(err.code, ErrorCode::Cancelled);
    let err = rt.block_on(cs.finish()).unwrap_err();
    assert_eq!(err.code, ErrorCode::Cancelled);
    assert_eq!(err.message, "调用被取消");
}

#[test]
fn 服务端客户端流_返回值作为最后一帧() {
    let h = server("t.ss-upload@1.0.0");
    let open = h.stream_open(&spec(1, "upload", &data(&())), 2, 16, 1024);
    assert_eq!(open.wait().code, status::OK);
    for seq in [1, 2, 3] {
        h.send_data(2, &data(&ev(seq)));
    }
    h.send_end(2);
    assert_eq!(
        frames_until_terminal(&h, 2),
        [data_frame(data(&6u64)), end_frame()]
    );

    let h = server("t.ss-upload-result@1.0.0");
    let open = h.stream_open(&spec(1, "upload-result", &data(&())), 2, 16, 1024);
    h.send_end(2);
    assert_eq!(open.wait().code, status::OK);
    assert_eq!(
        frames_until_terminal(&h, 2),
        [
            data_frame(data(&WitResult::<u64, String>::Err("empty".into()))),
            end_frame()
        ]
    );
}

// ---------------------------------------------------------------------------
// f(a, input: stream<I>) -> stream<T> / result<stream<T>, E>
// ---------------------------------------------------------------------------

#[test]
fn 客户端双向流() {
    let (h, ctx) = client("t.cs-chat@1.0.0");
    let rt = runtime();
    let (tx, mut rx): (TypedSender<Event>, TypedReceiver<Event>) = rt
        .block_on(open_duplex(&ctx, PEER, "chat", &(), InvokeOpts::default()))
        .unwrap();
    let sid = h.kernel.outbound_calls()[0].sid;
    rt.block_on(tx.send(&ev(1))).unwrap();
    rt.block_on(tx.send(&ev(2))).unwrap();
    tx.end().unwrap();
    h.send_data(sid, &data(&ev(2)));
    h.send_data(sid, &data(&ev(4)));
    h.send_end(sid);
    assert_eq!(rt.block_on(rx.recv()).unwrap().unwrap(), ev(2));
    assert_eq!(rt.block_on(rx.recv()).unwrap().unwrap(), ev(4));
    assert!(rt.block_on(rx.recv()).is_none());
    assert_eq!(
        h.kernel.kinds_of(sid),
        [frame_kind::DATA, frame_kind::DATA, frame_kind::END]
    );
}

#[test]
fn 客户端双向_result_流_先交出发送端再读首帧() {
    let (h, ctx) = client("t.cs-chat-result@1.0.0");
    let rt = runtime();
    // 打开时提供者还没有发任何帧：立即得到发送端
    let (tx, pending) = rt
        .block_on(open_duplex_result::<_, Event, Event, String>(
            &ctx,
            PEER,
            "chat-result",
            &(),
            InvokeOpts::default(),
        ))
        .unwrap();
    let sid = h.kernel.outbound_calls()[0].sid;
    assert!(h.kernel.kinds_of(sid).is_empty());
    rt.block_on(tx.send(&ev(3))).unwrap();
    drop(tx);
    assert_eq!(h.kernel.kinds_of(sid), [frame_kind::DATA, frame_kind::END]);
    h.send_data(sid, &ok_header());
    h.send_data(sid, &data(&ev(3)));
    h.send_end(sid);
    let mut rx = rt.block_on(pending.ready()).unwrap().unwrap();
    assert_eq!(rt.block_on(rx.recv()).unwrap().unwrap(), ev(3));
    assert!(rt.block_on(rx.recv()).is_none());

    let (tx, pending) = rt
        .block_on(open_duplex_result::<_, Event, Event, String>(
            &ctx,
            PEER,
            "chat-result",
            &(),
            InvokeOpts::default(),
        ))
        .unwrap();
    drop(tx);
    let sid = h.kernel.outbound_calls()[1].sid;
    h.send_data(sid, &err_header("empty"));
    h.send_end(sid);
    assert_eq!(rt.block_on(pending.ready()).unwrap().unwrap_err(), "empty");
}

#[test]
fn 服务端双向流() {
    let h = server("t.ss-chat@1.0.0");
    let open = h.stream_open(&spec(1, "chat", &data(&())), 2, 16, 1024);
    h.send_data(2, &data(&ev(1)));
    h.send_data(2, &data(&ev(2)));
    h.send_end(2);
    assert_eq!(open.wait().code, status::OK);
    assert_eq!(
        frames_until_terminal(&h, 2),
        [
            data_frame(data(&ev(2))),
            data_frame(data(&ev(4))),
            end_frame()
        ]
    );
}

#[test]
fn 服务端双向_result_流_读完输入后再决定首帧() {
    let h = server("t.ss-chat-result@1.0.0");
    let open = h.stream_open(&spec(1, "chat-result", &data(&())), 2, 16, 1024);
    // 读输入就接受了流：首帧还没有发，对端的打开已经成功
    h.send_data(2, &data(&ev(1)));
    assert_eq!(open.wait().code, status::OK);
    settle();
    assert!(h.kernel.frames_of(2).is_empty());
    h.send_data(2, &data(&ev(2)));
    h.send_end(2);
    assert_eq!(
        frames_until_terminal(&h, 2),
        [
            data_frame(ok_header()),
            data_frame(data(&ev(3))),
            end_frame()
        ]
    );

    let h = server("t.ss-chat-result-err@1.0.0");
    let open = h.stream_open(&spec(1, "chat-result", &data(&())), 2, 16, 1024);
    h.send_end(2);
    assert_eq!(open.wait().code, status::OK);
    assert_eq!(
        frames_until_terminal(&h, 2),
        [data_frame(err_header("empty")), end_frame()]
    );
}

// ---------------------------------------------------------------------------
// 流不带句柄
// ---------------------------------------------------------------------------

#[test]
fn 流的打开请求可以带句柄但数据帧不行() {
    let (h, ctx) = client("t.cs-open-handles@1.0.0");
    let rt = runtime();
    let slot = OwnSlot::new(ctx.register_anonymous(1).unwrap());
    let id = slot.handle().expect("句柄还在").id();
    rt.block_on(open::<_, Event>(
        &ctx,
        PEER,
        "watch",
        &HandleArgs { r: slot },
        InvokeOpts::default(),
    ))
    .unwrap();
    let calls = h.kernel.outbound_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].method, "watch");
    assert_eq!(calls[0].handles, vec![id], "打开请求应转移句柄");
    assert_eq!(h.kernel.release_count(id), 0, "转移不是释放");

    let (tx, _rx): (TypedSender<OwnSlot>, TypedReceiver<Event>) = rt
        .block_on(open_duplex(&ctx, PEER, "chat", &(), InvokeOpts::default()))
        .unwrap();
    let err = rt
        .block_on(tx.send(&OwnSlot::new(ctx.register_anonymous(2).unwrap())))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert!(err.message.contains("句柄"), "{}", err.message);
}

#[test]
fn 进程内流端点发送后丢弃会结束() {
    let rt = runtime();
    rt.block_on(async {
        let (tx, mut rx) = in_process::<Event>("watch");
        tx.send(&ev(1)).await.unwrap();
        drop(tx);
        assert_eq!(rx.recv().await.unwrap().unwrap(), ev(1));
        assert!(rx.recv().await.is_none());
    });
}
