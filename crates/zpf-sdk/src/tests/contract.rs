//! `contract` 模块：用假内核驱动类型化的出站调用、流与入站解码。
//!
//! 测试里的类型按 bindgen 生成代码的形状手写：只经 `::zpf_codec::serde` 引用 serde
//! （本 crate 不直接依赖 serde，能编译就说明使用者不需要自己依赖它），字段按编码后键的字节序声明。

use std::future::Future;
use std::sync::atomic::Ordering;
use std::time::Duration;

use async_trait::async_trait;
use zpf_abi::handle::BORROW_FLAG;
use zpf_abi::{codec, frame_kind, status};
use zpf_codec::serde::{Deserialize, Serialize};
use zpf_codec::serde_support::{from_slice, to_vec, HandleIndex, F64};
use zpf_codec::WitResult;

use super::fake_kernel::{wait_until, CallSpec, Harness};
use super::fixture::{env, PEER};
use crate::contract::{
    call, decode_args, encode_args, open, reply, BorrowSlot, OwnSlot, TypedReceiver, TypedSender,
};
use crate::entry::create;
use crate::wire::lock;
use crate::{
    Call, Codec, ErrorCode, HostContext, InvokeOpts, LogLevel, Metadata, Plugin, Reply, Result,
    StreamEnd,
};

// ---------------------------------------------------------------------------
// 生成代码形状的类型
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(crate = "::zpf_codec::serde", rename_all = "kebab-case")]
enum Shape {
    Dot,
    Circle(F64),
    Label((String, u8)),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(crate = "::zpf_codec::serde")]
struct Point {
    #[serde(rename = "x")]
    x: i32,
    #[serde(rename = "data", with = "::zpf_codec::serde_support::serde_bytes")]
    data: Vec<u8>,
    #[serde(rename = "shape")]
    shape: Shape,
    #[serde(rename = "weight", with = "::zpf_codec::serde_support::f64_shortest")]
    weight: f64,
    #[serde(rename = "maybe-tag", default)]
    maybe_tag: Option<String>,
}

/// `move: func(p: point, mode: result<u8, string>, steps: list<f64>) -> move-reply`
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(crate = "::zpf_codec::serde")]
struct MoveArgs {
    #[serde(rename = "p")]
    p: Point,
    #[serde(rename = "mode")]
    mode: WitResult<u8, String>,
    #[serde(rename = "steps")]
    steps: Vec<F64>,
}

/// `move-with: func(p: point, own: own<r>, lent: borrow<r>) -> move-reply`（客户端方向）
#[derive(Serialize)]
#[serde(crate = "::zpf_codec::serde")]
struct MoveWithArgs<'a> {
    #[serde(rename = "p")]
    p: Point,
    #[serde(rename = "own")]
    own: OwnSlot,
    #[serde(rename = "lent")]
    lent: BorrowSlot<'a>,
}

/// 与 `MoveWithArgs` 同形，句柄写成 `HandleIndex`：对照字节用。
#[derive(Serialize)]
#[serde(crate = "::zpf_codec::serde")]
struct MoveWithArgsIdx {
    #[serde(rename = "p")]
    p: Point,
    #[serde(rename = "own")]
    own: HandleIndex,
    #[serde(rename = "lent")]
    lent: HandleIndex,
}

#[derive(Debug, Deserialize)]
#[serde(crate = "::zpf_codec::serde")]
struct MoveReply {
    #[serde(rename = "moved")]
    moved: Point,
    #[serde(rename = "objects")]
    objects: Vec<OwnSlot>,
}

/// `MoveReply` 的线上形式（句柄写成 `HandleIndex`）：假内核用它构造应答。
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(crate = "::zpf_codec::serde")]
struct MoveReplyIdx {
    #[serde(rename = "moved")]
    moved: Point,
    #[serde(rename = "objects")]
    objects: Vec<HandleIndex>,
}

/// 与 `MoveReply` 同形，但 `moved.x` 是字符串：用来构造解码失败的应答。
#[derive(Serialize)]
#[serde(crate = "::zpf_codec::serde")]
struct BadMoveReply {
    #[serde(rename = "moved")]
    moved: BadPoint,
    #[serde(rename = "objects")]
    objects: Vec<HandleIndex>,
}

#[derive(Serialize)]
#[serde(crate = "::zpf_codec::serde")]
struct BadPoint {
    #[serde(rename = "x")]
    x: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(crate = "::zpf_codec::serde")]
struct Event {
    #[serde(rename = "seq")]
    seq: u32,
    #[serde(rename = "text")]
    text: String,
}

#[derive(Serialize)]
#[serde(crate = "::zpf_codec::serde")]
struct BadEvent {
    #[serde(rename = "seq")]
    seq: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(crate = "::zpf_codec::serde")]
struct CountArgs {
    #[serde(rename = "n")]
    n: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(crate = "::zpf_codec::serde")]
struct AddArgs {
    #[serde(rename = "a")]
    a: u32,
    #[serde(rename = "b")]
    b: u32,
}

#[derive(Serialize)]
#[serde(crate = "::zpf_codec::serde")]
struct BadAddArgs {
    #[serde(rename = "a")]
    a: u32,
    #[serde(rename = "b")]
    b: String,
}

fn point() -> Point {
    Point {
        x: -7,
        data: vec![0, 1, 0xff],
        shape: Shape::Label(("角".to_string(), 3)),
        weight: 0.5,
        maybe_tag: None,
    }
}

fn move_args() -> MoveArgs {
    MoveArgs {
        p: point(),
        mode: WitResult::Err("慢".to_string()),
        steps: vec![F64(1.5), F64(-0.0), F64(f64::INFINITY)],
    }
}

fn event(seq: u32) -> Event {
    Event {
        seq,
        text: format!("e{seq}"),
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

fn block_on<F: Future>(f: F) -> F::Output {
    runtime().block_on(f)
}

/// 用 `TestPlugin` 起一个实例，返回线束与它的 `HostContext`（用来发起出站调用）。
fn client(id: &str) -> (Harness, HostContext) {
    let h = Harness::new(id, 0);
    assert_eq!(h.init(b"").code, status::OK);
    assert_eq!(h.start().code, status::OK);
    let ctx = env(id).ctx();
    (h, ctx)
}

/// 用 `ContractPlugin` 起一个实例（入站方向：服务端用法）。
fn server(id: &str) -> Harness {
    let h = Harness::with_create(id, 0, create::<ContractPlugin>);
    assert_eq!(h.init(b"").code, status::OK);
    assert_eq!(h.start().code, status::OK);
    h
}

fn settle() {
    std::thread::sleep(Duration::from_millis(50));
}

/// 构造一个入站调用（不带句柄）。
fn inbound(method: &str, payload: &[u8]) -> Call {
    Call {
        method: method.to_string(),
        payload: payload.to_vec().into(),
        codec: Codec::Cbor,
        meta: Metadata::default(),
        handles: Vec::new(),
        object_id: 0,
    }
}

// ---------------------------------------------------------------------------
// 服务端用法的测试插件
// ---------------------------------------------------------------------------

struct ContractPlugin {
    ctx: HostContext,
}

#[async_trait]
impl Plugin for ContractPlugin {
    async fn init(ctx: &HostContext) -> Result<Self> {
        Ok(ContractPlugin { ctx: ctx.clone() })
    }

    async fn invoke(&self, mut call: Call) -> Result<Reply> {
        match call.method.as_str() {
            "add" => {
                let args: AddArgs = decode_args(&self.ctx, &mut call)?;
                reply(&(u64::from(args.a) + u64::from(args.b)))
            }
            "anon" => {
                let args: CountArgs = decode_args(&self.ctx, &mut call)?;
                let handle = self.ctx.register_anonymous(u64::from(args.n))?;
                reply(&OwnSlot::new(handle))
            }
            other => Err(crate::Error::invalid_argument(format!("未知方法 {other}"))),
        }
    }

    async fn open_stream(&self, mut call: Call, end: StreamEnd) -> Result<()> {
        let StreamEnd { tx, rx } = end;
        match call.method.as_str() {
            "count" => {
                let args: CountArgs = decode_args(&self.ctx, &mut call)?;
                let out = TypedSender::<Event>::new(tx, &call.method);
                for seq in 0..args.n {
                    out.send(&event(seq)).await?;
                }
                Ok(())
            }
            "end-early" => {
                let out = TypedSender::<Event>::new(tx, &call.method);
                out.send(&event(0)).await?;
                out.end()?;
                let late = out.send(&event(1)).await.map_err(|e| e.code);
                self.ctx.log(LogLevel::Info, &format!("late={late:?}"));
                Ok(())
            }
            "sum" => {
                let mut input = TypedReceiver::<Event>::new(rx, &call.method);
                let out = TypedSender::<Event>::new(tx, &call.method);
                let mut total = 0;
                while let Some(item) = input.recv().await {
                    total += item?.seq;
                }
                out.send(&event(total)).await
            }
            other => Err(crate::Error::invalid_argument(format!("未知方法 {other}"))),
        }
    }
}

// ---------------------------------------------------------------------------
// 参数编解码
// ---------------------------------------------------------------------------

#[test]
fn 参数按生成代码的形状往返且与_to_vec_逐字节一致() {
    let args = move_args();
    let bytes = encode_args(&args).unwrap();
    assert_eq!(bytes.as_ref(), to_vec(&args).unwrap().as_slice());
    // 三个键的 map，第一个键是最短的 "p"
    assert_eq!(&bytes[..3], &[0xa3, 0x61, b'p']);
    let (_h, ctx) = client("t.contract-args@1.0.0");
    let back: MoveArgs = decode_args(&ctx, &mut inbound("move", &bytes)).unwrap();
    assert_eq!(back, args);
}

#[test]
fn 参数解码失败映射为_invalid_argument_且带方法名与路径() {
    let (_h, ctx) = client("t.contract-args-bad@1.0.0");
    let bad = to_vec(&BadAddArgs {
        a: 1,
        b: "x".into(),
    })
    .unwrap();
    let err = decode_args::<AddArgs>(&ctx, &mut inbound("add", &bad)).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert!(err.message.contains("add"), "{}", err.message);
    assert!(err.message.contains(".b"), "{}", err.message);

    // 尾随字节、根上的类型不符同样是 InvalidArgument
    let mut trailing = to_vec(&AddArgs { a: 1, b: 2 }).unwrap();
    trailing.push(0);
    let err = decode_args::<AddArgs>(&ctx, &mut inbound("add", &trailing)).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert!(err.message.contains("add"), "{}", err.message);
    let err = decode_args::<AddArgs>(&ctx, &mut inbound("add", &[0x01])).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
}

// ---------------------------------------------------------------------------
// 一元调用（客户端）
// ---------------------------------------------------------------------------

#[test]
fn call_编码参数_转交句柄并解码带句柄的应答() {
    let (h, ctx) = client("t.contract-call@1.0.0");
    let want = MoveReplyIdx {
        moved: point(),
        objects: vec![HandleIndex(0), HandleIndex(1)],
    };
    let reply_bytes = to_vec(&want).unwrap();
    h.kernel.set_invoke_hook(move |_, _, done| {
        done.ok_with_handles(&reply_bytes, codec::CBOR, &[31, 32]);
    });

    let own = OwnSlot::new(ctx.register_anonymous(1).unwrap());
    let lent = OwnSlot::new(ctx.register_anonymous(2).unwrap());
    let (own_id, lent_id) = (own.handle().unwrap().id(), lent.handle().unwrap().id());
    let got: MoveReply = block_on(call(
        &ctx,
        PEER,
        "move",
        &MoveWithArgs {
            p: point(),
            own,
            lent: lent.borrow(),
        },
        InvokeOpts::default(),
    ))
    .unwrap();

    assert_eq!(got.moved, want.moved);
    let ids: Vec<u64> = got
        .objects
        .iter()
        .map(|s| s.handle().unwrap().id())
        .collect();
    assert_eq!(ids, [31, 32]);

    let calls = h.kernel.outbound_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].handle, PEER.0);
    assert_eq!(calls[0].method, "move");
    assert_eq!(calls[0].codec, codec::CBOR);
    assert_eq!(
        calls[0].payload,
        to_vec(&MoveWithArgsIdx {
            p: point(),
            own: HandleIndex(0),
            lent: HandleIndex(1),
        })
        .unwrap()
    );
    assert_eq!(calls[0].handles, [own_id, lent_id | BORROW_FLAG]);

    // 应答里的句柄归调用方，丢弃时释放；借出的句柄仍归调用方，转移出去的不再释放
    drop(got);
    wait_until("应答里的句柄被释放", || {
        h.kernel.release_count(31) == 1 && h.kernel.release_count(32) == 1
    });
    drop(lent);
    wait_until("借出的句柄在丢弃时释放", || {
        h.kernel.release_count(lent_id) == 1
    });
    settle();
    assert_eq!(h.kernel.release_count(own_id), 0);
}

#[test]
fn call_的传输错误原样返回() {
    let (h, ctx) = client("t.contract-call-err@1.0.0");
    h.kernel
        .set_invoke_hook(|_, _, done| done.err(status::UNAVAILABLE, "下游不可用"));
    let err = block_on(call::<_, MoveReply>(
        &ctx,
        PEER,
        "move",
        &move_args(),
        InvokeOpts::default(),
    ))
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::Unavailable);
    assert_eq!(err.message, "下游不可用");
    assert!(err.retryable);
}

#[test]
fn call_的应答解码失败映射为_invalid_argument_且释放应答里的句柄() {
    let (h, ctx) = client("t.contract-call-bad-reply@1.0.0");
    let bad = to_vec(&BadMoveReply {
        moved: BadPoint {
            x: "不是整数".into(),
        },
        objects: vec![HandleIndex(0)],
    })
    .unwrap();
    h.kernel.set_invoke_hook(move |_, _, done| {
        done.ok_with_handles(&bad, codec::CBOR, &[41]);
    });
    let err = block_on(call::<_, MoveReply>(
        &ctx,
        PEER,
        "move",
        &move_args(),
        InvokeOpts::default(),
    ))
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert!(err.message.contains("move"), "{}", err.message);
    assert!(err.message.contains(".moved.x"), "{}", err.message);
    wait_until("应答里的句柄被释放", || {
        h.kernel.release_count(41) == 1
    });
}

#[test]
fn call_的应答不是_cbor_时报错() {
    let (h, ctx) = client("t.contract-call-raw-reply@1.0.0");
    let bytes = to_vec(&MoveReplyIdx {
        moved: point(),
        objects: Vec::new(),
    })
    .unwrap();
    h.kernel
        .set_invoke_hook(move |_, _, done| done.ok(&bytes, codec::JSON));
    let err = block_on(call::<_, MoveReply>(
        &ctx,
        PEER,
        "move",
        &move_args(),
        InvokeOpts::default(),
    ))
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert!(err.message.contains("move"), "{}", err.message);
    assert!(err.message.contains("CBOR"), "{}", err.message);
}

// ---------------------------------------------------------------------------
// 流（客户端）
// ---------------------------------------------------------------------------

#[test]
fn open_的类型化接收_数据帧解码且结束后返回_none() {
    let (h, ctx) = client("t.contract-open@1.0.0");
    let rt = runtime();
    let mut rx: TypedReceiver<Event> = rt
        .block_on(open(
            &ctx,
            PEER,
            "watch",
            &CountArgs { n: 3 },
            InvokeOpts::default(),
        ))
        .unwrap();

    let opened = h.kernel.outbound_calls().remove(0);
    let sid = opened.sid;
    assert_eq!(opened.handle, PEER.0);
    assert_eq!(opened.method, "watch");
    assert_eq!(opened.codec, codec::CBOR);
    assert_eq!(opened.payload, to_vec(&CountArgs { n: 3 }).unwrap());
    assert!(opened.handles.is_empty(), "流不携带句柄");
    // 只读的流：本端的发送方向立即结束
    assert_eq!(h.kernel.kinds_of(sid), [frame_kind::END]);

    h.send_data(sid, &to_vec(&event(1)).unwrap());
    h.send_data(sid, &to_vec(&event(2)).unwrap());
    h.send_end(sid);
    assert_eq!(rt.block_on(rx.recv()).unwrap().unwrap(), event(1));
    assert_eq!(rt.block_on(rx.recv()).unwrap().unwrap(), event(2));
    assert!(rt.block_on(rx.recv()).is_none());
    assert!(rt.block_on(rx.recv()).is_none());
    assert_eq!(h.kernel.grants_of(sid), 2, "每取出一个数据帧归还 1 点额度");
}

#[test]
fn typed_receiver_解码失败带方法名与路径_错误帧转为_err() {
    let (h, ctx) = client("t.contract-open-err@1.0.0");
    let rt = runtime();
    let mut rx: TypedReceiver<Event> = rt
        .block_on(open(
            &ctx,
            PEER,
            "watch",
            &CountArgs { n: 1 },
            InvokeOpts::default(),
        ))
        .unwrap();
    let sid = h.kernel.outbound_calls()[0].sid;

    h.send_data(sid, &to_vec(&event(1)).unwrap());
    h.send_data(sid, &to_vec(&BadEvent { seq: "x".into() }).unwrap());
    h.stream_frame(
        sid,
        frame_kind::ERROR,
        status::NOT_FOUND,
        "没有了".as_bytes(),
    );

    assert_eq!(rt.block_on(rx.recv()).unwrap().unwrap(), event(1));
    let err = rt.block_on(rx.recv()).unwrap().unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert!(err.message.contains("watch"), "{}", err.message);
    assert!(err.message.contains(".seq"), "{}", err.message);
    let err = rt.block_on(rx.recv()).unwrap().unwrap_err();
    assert_eq!(err.code, ErrorCode::NotFound);
    assert_eq!(err.message, "没有了");
    assert!(rt.block_on(rx.recv()).is_none());
}

#[test]
fn open_的传输错误原样返回() {
    let (h, ctx) = client("t.contract-open-fail@1.0.0");
    *lock(&h.kernel.open_error) = Some((status::UNAVAILABLE, "没有提供者".into()));
    let err = block_on(open::<_, Event>(
        &ctx,
        PEER,
        "watch",
        &CountArgs { n: 1 },
        InvokeOpts::default(),
    ))
    .expect_err("假内核让打开失败");
    assert_eq!(err.code, ErrorCode::Unavailable);
    assert_eq!(err.message, "没有提供者");
}

// ---------------------------------------------------------------------------
// 服务端用法
// ---------------------------------------------------------------------------

#[test]
fn 入站参数解码与应答() {
    let h = server("t.contract-serve-add@1.0.0");
    let mut spec = CallSpec::new(1, "add", &to_vec(&AddArgs { a: 2, b: 40 }).unwrap());
    spec.codec = codec::CBOR;
    let out = h.invoke(&spec).wait();
    assert_eq!(out.code, status::OK, "{}", out.text());
    assert_eq!(out.codec, codec::CBOR);
    assert_eq!(from_slice::<u64>(&out.payload).unwrap(), 42);
    assert!(out.handles.is_empty());
}

#[test]
fn 入站参数解码失败以_invalid_argument_完成且带方法名与路径() {
    let h = server("t.contract-serve-bad@1.0.0");
    let bad = to_vec(&BadAddArgs {
        a: 2,
        b: "x".into(),
    })
    .unwrap();
    let out = h.call(1, "add", &bad);
    assert_eq!(out.code, status::INVALID_ARGUMENT);
    assert!(out.text().contains("add"), "{}", out.text());
    assert!(out.text().contains(".b"), "{}", out.text());
}

#[test]
fn reply_携带句柄() {
    let h = server("t.contract-serve-anon@1.0.0");
    let out = h.call(1, "anon", &to_vec(&CountArgs { n: 5 }).unwrap());
    assert_eq!(out.code, status::OK, "{}", out.text());
    assert_eq!(out.codec, codec::CBOR);
    let anonymous = lock(&h.kernel.anonymous).clone();
    assert_eq!(anonymous.len(), 1);
    let (token, handle) = anonymous[0];
    assert_eq!(token, 5);
    assert_eq!(out.handles, [handle]);
    assert_eq!(
        from_slice::<HandleIndex>(&out.payload).unwrap(),
        HandleIndex(0)
    );
    settle();
    assert_eq!(h.kernel.release_count(handle), 0, "已随应答转移");
}

#[test]
fn typed_sender_逐帧发送类型化的值() {
    let h = server("t.contract-serve-count@1.0.0");
    let spec = CallSpec::new(1, "count", &to_vec(&CountArgs { n: 3 }).unwrap());
    assert_eq!(h.stream_open(&spec, 2, 16, 1024).wait().code, status::OK);
    wait_until("流结束", || {
        h.kernel.kinds_of(2).last() == Some(&frame_kind::END)
    });
    let got: Vec<Event> = h
        .kernel
        .data_of(2)
        .iter()
        .map(|d| from_slice(d).unwrap())
        .collect();
    assert_eq!(got, [event(0), event(1), event(2)]);
    assert_eq!(
        h.kernel.kinds_of(2),
        [
            frame_kind::DATA,
            frame_kind::DATA,
            frame_kind::DATA,
            frame_kind::END
        ]
    );
}

#[test]
fn typed_sender_显式结束后不能再发送且只有一个_end() {
    let h = server("t.contract-serve-end@1.0.0");
    let spec = CallSpec::new(1, "end-early", b"");
    assert_eq!(h.stream_open(&spec, 2, 16, 1024).wait().code, status::OK);
    wait_until("日志", || {
        h.kernel.log_texts().iter().any(|t| t.starts_with("late="))
    });
    assert!(
        h.kernel.log_texts().contains(&format!(
            "late={:?}",
            Err::<(), _>(ErrorCode::InvalidArgument)
        )),
        "{:?}",
        h.kernel.log_texts()
    );
    settle();
    assert_eq!(h.kernel.kinds_of(2), [frame_kind::DATA, frame_kind::END]);
}

#[test]
fn typed_receiver_用在服务端的输入流() {
    let h = server("t.contract-serve-sum@1.0.0");
    let spec = CallSpec::new(1, "sum", b"");
    assert_eq!(h.stream_open(&spec, 2, 16, 1024).wait().code, status::OK);
    for seq in [1, 2, 3] {
        h.send_data(2, &to_vec(&event(seq)).unwrap());
    }
    h.send_end(2);
    wait_until("流结束", || {
        h.kernel.kinds_of(2).last() == Some(&frame_kind::END)
    });
    let got: Vec<Event> = h
        .kernel
        .data_of(2)
        .iter()
        .map(|d| from_slice(d).unwrap())
        .collect();
    assert_eq!(got, [event(6)]);
    assert_eq!(h.kernel.credit_violations.load(Ordering::SeqCst), 0);
}

#[test]
fn 服务端的类型化应答使用_cbor_编码() {
    let r = reply(&event(9)).unwrap();
    assert_eq!(r.codec, Codec::Cbor);
    assert_eq!(from_slice::<Event>(&r.payload).unwrap(), event(9));
}
