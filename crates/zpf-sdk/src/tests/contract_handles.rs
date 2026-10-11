//! `contract` 的句柄：任意嵌套位置的 own/borrow、资源类型 `R` 的两种形态、本地对象的登记与回滚。
//!
//! `Counter` 按计划 M2-B“资源”一节手写生成代码的形状：内部是 `Resource<dyn CounterResource>`
//! （`Remote { ctx, Handle }` 或 `Local(Arc<dyn CounterResource>)`），方法在 `Remote` 时发起调用、
//! 在 `Local` 时直接调用对象。服务端插件 `ResourcePlugin` 按 B4 将要生成的 `dispatch` 手写，
//! 用 `ObjectTable` 做对象表兼登记器。所有载荷都与把句柄写成 `HandleIndex` 的对照类型逐字节比较
//! （`HandleIndex` 与动态路径的一致性由 `zpf-codec` 的测试保证）。

use std::future::Future;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use zpf_abi::handle::BORROW_FLAG;
use zpf_abi::{codec, status};
use zpf_codec::handle_scope;
use zpf_codec::serde::{Deserialize, Serialize, Serializer};
use zpf_codec::serde_support::{from_slice, to_vec, HandleIndex};
use zpf_codec::WitResult;

use super::fake_kernel::{wait_until, CallSpec, Harness, Outcome};
use super::fixture::{env, TestEnv, PEER};
use crate::contract::{
    call, call_with_registrar, decode_args, reply, reply_with, AsResource, Borrowed, LocalObject,
    LocalRegistrar, LocalTransfer, ObjectTable, Resource,
};
use crate::entry::create;
use crate::wire::lock;
use crate::{Call, ErrorCode, Handle, HostContext, InvokeOpts, Plugin, Reply, Result, ServiceRef};

// ---------------------------------------------------------------------------
// 手写的“生成代码”：资源 counter
// ---------------------------------------------------------------------------

#[async_trait]
trait CounterResource: Send + Sync + 'static {
    async fn add(&self, n: u32) -> Result<u32>;
    async fn on_release(&self) {}
}

/// `resource counter`：远端代理或本地对象。
#[derive(Debug, Serialize, Deserialize)]
#[serde(crate = "::zpf_codec::serde", transparent)]
struct Counter(Resource<dyn CounterResource>);

impl AsResource for Counter {
    type Object = dyn CounterResource;
    fn as_resource(&self) -> &Resource<dyn CounterResource> {
        &self.0
    }
}

impl Counter {
    fn local(obj: impl CounterResource) -> Self {
        Counter(Resource::local("counter", Arc::new(obj)))
    }

    fn handle(&self) -> Option<&Handle> {
        self.0.handle()
    }

    fn service(&self) -> Option<ServiceRef> {
        self.0.service()
    }

    async fn add(&self, n: u32, opts: InvokeOpts) -> Result<u32> {
        match &self.0 {
            Resource::Remote(r) => {
                call(
                    r.ctx(),
                    r.service()?,
                    "counter.add",
                    &CounterAddArgs { n },
                    opts,
                )
                .await
            }
            Resource::Local { object, .. } => object.add(n).await,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(crate = "::zpf_codec::serde")]
struct CounterAddArgs {
    #[serde(rename = "n")]
    n: u32,
}

#[derive(Serialize, Deserialize)]
#[serde(crate = "::zpf_codec::serde")]
struct CounterNewArgs {
    #[serde(rename = "start")]
    start: u32,
}

/// 本地对象：累加器。
struct Tally {
    total: AtomicU32,
    env: Arc<TestEnv>,
}

impl Tally {
    fn new(start: u32, env: &Arc<TestEnv>) -> Self {
        Self {
            total: AtomicU32::new(start),
            env: env.clone(),
        }
    }
}

#[async_trait]
impl CounterResource for Tally {
    async fn add(&self, n: u32) -> Result<u32> {
        Ok(self.total.fetch_add(n, Ordering::SeqCst) + n)
    }

    async fn on_release(&self) {
        let total = self.total.load(Ordering::SeqCst);
        self.env.event(&format!("on_release:{total}"));
    }
}

// ---------------------------------------------------------------------------
// 嵌套位置的类型与对照类型（字段按编码后键的字节序声明）
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize)]
#[serde(crate = "::zpf_codec::serde")]
struct Rec {
    #[serde(rename = "c")]
    c: Counter,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(crate = "::zpf_codec::serde")]
struct RecIdx {
    #[serde(rename = "c")]
    c: HandleIndex,
}

/// record 内、`result<own<r>, string>`、顶层、`list<own<r>>`、`option<own<r>>`。
#[derive(Debug, Serialize, Deserialize)]
#[serde(crate = "::zpf_codec::serde")]
struct Nested {
    #[serde(rename = "rec")]
    rec: Rec,
    #[serde(rename = "res")]
    res: WitResult<Counter, String>,
    #[serde(rename = "top")]
    top: Counter,
    #[serde(rename = "list")]
    list: Vec<Counter>,
    #[serde(rename = "maybe")]
    maybe: Option<Counter>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(crate = "::zpf_codec::serde")]
struct NestedIdx {
    #[serde(rename = "rec")]
    rec: RecIdx,
    #[serde(rename = "res")]
    res: WitResult<HandleIndex, String>,
    #[serde(rename = "top")]
    top: HandleIndex,
    #[serde(rename = "list")]
    list: Vec<HandleIndex>,
    #[serde(rename = "maybe")]
    maybe: Option<HandleIndex>,
}

fn nested_idx_in_order() -> NestedIdx {
    NestedIdx {
        rec: RecIdx { c: HandleIndex(0) },
        res: WitResult::Ok(HandleIndex(1)),
        top: HandleIndex(2),
        list: vec![HandleIndex(3), HandleIndex(4)],
        maybe: Some(HandleIndex(5)),
    }
}

/// 客户端方向的 borrow 参数：顶层 own 与顶层、`list`、`option` 里的 borrow 共用一个下标数组。
#[derive(Serialize)]
#[serde(crate = "::zpf_codec::serde")]
struct BorrowArgs<'a> {
    #[serde(rename = "own")]
    own: Counter,
    #[serde(rename = "lent")]
    lent: Borrowed<'a, Counter>,
    #[serde(rename = "many")]
    many: Vec<Borrowed<'a, Counter>>,
    #[serde(rename = "maybe")]
    maybe: Option<Borrowed<'a, Counter>>,
}

#[derive(Serialize)]
#[serde(crate = "::zpf_codec::serde")]
struct BorrowArgsIdx {
    #[serde(rename = "own")]
    own: HandleIndex,
    #[serde(rename = "lent")]
    lent: HandleIndex,
    #[serde(rename = "many")]
    many: Vec<HandleIndex>,
    #[serde(rename = "maybe")]
    maybe: Option<HandleIndex>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(crate = "::zpf_codec::serde")]
struct OneArg {
    #[serde(rename = "r")]
    r: Counter,
}

#[derive(Serialize)]
#[serde(crate = "::zpf_codec::serde")]
struct OneArgIdx {
    #[serde(rename = "r")]
    r: HandleIndex,
}

/// 序列化总是失败的字段。
struct Failing;

impl Serialize for Failing {
    fn serialize<S: Serializer>(&self, _: S) -> std::result::Result<S::Ok, S::Error> {
        Err(zpf_codec::serde::ser::Error::custom("故意失败"))
    }
}

/// 序列化时 panic 的字段。
struct Boom;

impl Serialize for Boom {
    fn serialize<S: Serializer>(&self, _: S) -> std::result::Result<S::Ok, S::Error> {
        panic!("序列化时 panic")
    }
}

#[derive(Serialize)]
#[serde(crate = "::zpf_codec::serde")]
struct WithFailing<T> {
    #[serde(rename = "r")]
    r: Counter,
    #[serde(rename = "bad")]
    bad: T,
}

// ---------------------------------------------------------------------------
// 服务端：按 B4 的 dispatch 手写
// ---------------------------------------------------------------------------

struct ResourcePlugin {
    ctx: HostContext,
    table: ObjectTable,
    env: Arc<TestEnv>,
}

impl ResourcePlugin {
    fn ids(counters: &[&Counter]) -> Vec<u64> {
        counters
            .iter()
            .map(|c| c.handle().map_or(0, Handle::id))
            .collect()
    }
}

#[async_trait]
impl Plugin for ResourcePlugin {
    async fn init(ctx: &HostContext) -> Result<Self> {
        Ok(ResourcePlugin {
            ctx: ctx.clone(),
            table: ObjectTable::new(ctx),
            env: env(ctx.plugin_id()),
        })
    }

    async fn invoke(&self, mut call: Call) -> Result<Reply> {
        if call.object_id != 0 {
            if call.method == "$release" {
                match self.table.remove(call.object_id) {
                    Some(obj) => {
                        let obj = obj.downcast::<dyn CounterResource>().expect("counter");
                        obj.on_release().await;
                    }
                    None => self
                        .env
                        .event(&format!("release-missing:{}", call.object_id)),
                }
                return reply(&());
            }
            let obj = self
                .table
                .get(call.object_id)
                .ok_or_else(|| crate::Error::invalid_argument("对象不存在"))?;
            return match (obj.resource(), call.method.as_str()) {
                ("counter", "counter.add") => {
                    let obj = obj.downcast::<dyn CounterResource>().expect("counter");
                    let args: CounterAddArgs = decode_args(&self.ctx, &mut call)?;
                    reply(&obj.add(args.n).await?)
                }
                (_, m) => Err(crate::Error::invalid_argument(format!("方法不存在: {m}"))),
            };
        }
        match call.method.as_str() {
            "counter.new" => {
                let args: CounterNewArgs = decode_args(&self.ctx, &mut call)?;
                reply_with(
                    &Counter::local(Tally::new(args.start, &self.env)),
                    &self.table,
                )
            }
            "make-many" => {
                let args: CounterNewArgs = decode_args(&self.ctx, &mut call)?;
                let many: Vec<Counter> = (0..args.start)
                    .map(|i| Counter::local(Tally::new(i, &self.env)))
                    .collect();
                reply_with(&many, &self.table)
            }
            "make-nested" => {
                let local = |n| Counter::local(Tally::new(n, &self.env));
                let value = Nested {
                    rec: Rec { c: local(0) },
                    res: WitResult::Ok(local(1)),
                    top: local(2),
                    list: vec![local(3), local(4)],
                    maybe: Some(local(5)),
                };
                reply_with(&value, &self.table)
            }
            "inspect" => {
                let args: Nested = decode_args(&self.ctx, &mut call)?;
                let WitResult::Ok(res) = &args.res else {
                    unreachable!("测试只发 ok")
                };
                let maybe = args.maybe.as_ref().expect("测试总是带 maybe");
                let ids = Self::ids(&[
                    &args.rec.c,
                    res,
                    &args.top,
                    &args.list[0],
                    &args.list[1],
                    maybe,
                ]);
                let remote = [&args.rec.c, &args.top]
                    .iter()
                    .all(|c| c.as_resource().as_remote().is_some());
                self.env.event(&format!("remote={remote}"));
                reply(&ids)
            }
            "table-len" => reply(&(self.table.len() as u64)),
            "echo-own" => {
                let args: OneArg = decode_args(&self.ctx, &mut call)?;
                reply(&args.r)
            }
            "reply-borrow" => {
                let args: OneArg = decode_args(&self.ctx, &mut call)?;
                reply(&Borrowed(&args.r))
            }
            "reply-local-unregistered" => reply(&Counter::local(Tally::new(0, &self.env))),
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

fn block_on<F: Future>(f: F) -> F::Output {
    runtime().block_on(f)
}

fn client(id: &str) -> (Harness, HostContext) {
    let h = Harness::new(id, 0);
    assert_eq!(h.init(b"").code, status::OK);
    assert_eq!(h.start().code, status::OK);
    let ctx = env(id).ctx();
    (h, ctx)
}

fn server(id: &str) -> Harness {
    let h = Harness::with_create(id, 0, create::<ResourcePlugin>);
    assert_eq!(h.init(b"").code, status::OK);
    assert_eq!(h.start().code, status::OK);
    h
}

/// 让每次出站调用都以 CBOR 的 `null` 成功。
fn reply_null(h: &Harness) {
    let null = to_vec(&()).unwrap();
    h.kernel
        .set_invoke_hook(move |_, _, done| done.ok(&null, codec::CBOR));
}

fn remote(ctx: &HostContext, token: u64) -> Counter {
    Counter(Resource::remote(
        ctx.clone(),
        ctx.register_anonymous(token).unwrap(),
    ))
}

fn id(c: &Counter) -> u64 {
    c.handle().expect("句柄还在").id()
}

fn inbound(h: &Harness, call_id: u64, method: &str, payload: &[u8], handles: &[u64]) -> Outcome {
    let mut spec = CallSpec::new(call_id, method, payload);
    spec.codec = codec::CBOR;
    spec.handles = handles.to_vec();
    h.invoke(&spec).wait()
}

fn on_object(h: &Harness, call_id: u64, token: u64, method: &str, payload: &[u8]) -> Outcome {
    let mut spec = CallSpec::new(call_id, method, payload);
    spec.codec = codec::CBOR;
    spec.object_id = token;
    h.invoke(&spec).wait()
}

fn settle() {
    std::thread::sleep(Duration::from_millis(50));
}

fn assert_send<T: Send>(_: &T) {}
fn assert_send_sync<T: Send + Sync>() {}

// ---------------------------------------------------------------------------
// 客户端：参数里的 own
// ---------------------------------------------------------------------------

#[test]
fn 生成代码形状的类型与调用_future_满足_send_sync() {
    assert_send_sync::<Counter>();
    assert_send_sync::<Nested>();
    assert_send_sync::<ObjectTable>();
    assert_send_sync::<LocalObject>();
    let (_h, ctx) = client("t.contract-h-send@1.0.0");
    let c = remote(&ctx, 1);
    let fut = c.add(1, InvokeOpts::default());
    assert_send(&fut);
    let lent = remote(&ctx, 2);
    let args = BorrowArgs {
        own: remote(&ctx, 3),
        lent: Borrowed(&lent),
        many: Vec::new(),
        maybe: None,
    };
    let table = ObjectTable::new(&ctx);
    let fut = call_with_registrar::<_, ()>(&ctx, PEER, "m", &args, InvokeOpts::default(), &table);
    assert_send(&fut);
}

#[test]
fn 顶层与嵌套位置的_own_参数按写出顺序转移且字节与_handle_index_一致() {
    let (h, ctx) = client("t.contract-h-own@1.0.0");
    reply_null(&h);
    let args = Nested {
        rec: Rec { c: remote(&ctx, 1) },
        res: WitResult::Ok(remote(&ctx, 2)),
        top: remote(&ctx, 3),
        list: vec![remote(&ctx, 4), remote(&ctx, 5)],
        maybe: Some(remote(&ctx, 6)),
    };
    let ids = [
        id(&args.rec.c),
        match &args.res {
            WitResult::Ok(c) => id(c),
            WitResult::Err(_) => unreachable!(),
        },
        id(&args.top),
        id(&args.list[0]),
        id(&args.list[1]),
        id(args.maybe.as_ref().unwrap()),
    ];

    block_on(call::<_, ()>(
        &ctx,
        PEER,
        "inspect",
        &args,
        InvokeOpts::default(),
    ))
    .unwrap();

    let calls = h.kernel.outbound_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls[0].handles, ids,
        "own 不置位 borrow 标志，顺序即写出顺序"
    );
    assert_eq!(calls[0].payload, to_vec(&nested_idx_in_order()).unwrap());

    // 全部被取走：再用返回 InvalidArgument，丢弃时不释放
    assert!(args.top.handle().is_none());
    assert!(args.list.iter().all(|c| c.service().is_none()));
    let err = block_on(args.rec.c.add(1, InvokeOpts::default())).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    drop(args);
    settle();
    for i in ids {
        assert_eq!(h.kernel.release_count(i), 0, "句柄 {i} 已经转移");
    }
}

#[test]
fn 取走后再用返回_invalid_argument_且不能再次传递() {
    let (h, ctx) = client("t.contract-h-taken@1.0.0");
    reply_null(&h);
    let args = OneArg { r: remote(&ctx, 1) };
    let taken = id(&args.r);
    block_on(call::<_, ()>(
        &ctx,
        PEER,
        "take",
        &args,
        InvokeOpts::default(),
    ))
    .unwrap();
    assert_eq!(h.kernel.outbound_calls()[0].handles, [taken]);
    assert_eq!(
        h.kernel.outbound_calls()[0].payload,
        to_vec(&OneArgIdx { r: HandleIndex(0) }).unwrap()
    );

    assert!(args.r.handle().is_none());
    assert!(args.r.service().is_none());
    let err = block_on(args.r.add(1, InvokeOpts::default())).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert!(err.message.contains("转移"), "{}", err.message);

    let err = block_on(call::<_, ()>(
        &ctx,
        PEER,
        "take",
        &args,
        InvokeOpts::default(),
    ))
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert!(err.message.contains("take"), "{}", err.message);
    assert_eq!(h.kernel.outbound_calls().len(), 1, "第二次没有发出");
    drop(args);
    settle();
    assert_eq!(h.kernel.release_count(taken), 0);
}

#[test]
fn 编码失败时不转移任何句柄() {
    let (h, ctx) = client("t.contract-h-encode-fail@1.0.0");
    reply_null(&h);
    let args = WithFailing {
        r: remote(&ctx, 1),
        bad: Failing,
    };
    let kept = id(&args.r);
    let err = block_on(call::<_, ()>(&ctx, PEER, "m", &args, InvokeOpts::default())).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert!(err.message.contains("故意失败"), "{}", err.message);
    assert!(h.kernel.outbound_calls().is_empty());
    assert_eq!(id(&args.r), kept, "句柄仍在调用方手里");
    drop(args);
    wait_until("未转移的句柄在丢弃时释放", || {
        h.kernel.release_count(kept) == 1
    });
}

#[test]
fn 编码过程中_panic_后作用域被清理且句柄没有转移() {
    let (h, ctx) = client("t.contract-h-panic@1.0.0");
    reply_null(&h);
    let args = WithFailing {
        r: remote(&ctx, 1),
        bad: Boom,
    };
    let kept = id(&args.r);
    let rt = runtime();
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        rt.block_on(call::<_, ()>(&ctx, PEER, "m", &args, InvokeOpts::default()))
    }));
    assert!(outcome.is_err());
    assert_eq!(handle_scope::current(), None, "线程局部的作用域已经拆除");
    assert!(h.kernel.outbound_calls().is_empty());
    assert_eq!(id(&args.r), kept);
    settle();
    assert_eq!(h.kernel.release_count(kept), 0, "作用域里的条目只是引用");

    // 同一线程上之后的调用照常
    block_on(call::<_, ()>(
        &ctx,
        PEER,
        "m",
        &OneArg { r: args.r },
        InvokeOpts::default(),
    ))
    .unwrap();
    assert_eq!(h.kernel.outbound_calls()[0].handles, [kept]);
}

#[test]
fn 多线程并发调用的句柄互不干扰() {
    let (h, ctx) = client("t.contract-h-threads@1.0.0");
    reply_null(&h);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .build()
        .unwrap();
    let tasks: Vec<_> = (0..32u64)
        .map(|i| {
            let ctx = ctx.clone();
            rt.spawn(async move {
                let a = remote(&ctx, 100 + i);
                let b = remote(&ctx, 200 + i);
                let ids = (id(&a), id(&b));
                let args = BorrowArgs {
                    own: a,
                    lent: Borrowed(&b),
                    many: Vec::new(),
                    maybe: None,
                };
                call::<_, ()>(&ctx, PEER, "m", &args, InvokeOpts::default())
                    .await
                    .unwrap();
                ids
            })
        })
        .collect();
    let mut want: Vec<Vec<u64>> = tasks
        .into_iter()
        .map(|t| {
            let (a, b) = rt.block_on(t).unwrap();
            vec![a, b | BORROW_FLAG]
        })
        .collect();
    let mut got: Vec<Vec<u64>> = h
        .kernel
        .outbound_calls()
        .into_iter()
        .map(|c| {
            assert_eq!(
                c.payload,
                to_vec(&BorrowArgsIdx {
                    own: HandleIndex(0),
                    lent: HandleIndex(1),
                    many: Vec::new(),
                    maybe: None,
                })
                .unwrap()
            );
            c.handles
        })
        .collect();
    want.sort();
    got.sort();
    assert_eq!(got, want);
}

// ---------------------------------------------------------------------------
// 客户端：参数里的 borrow
// ---------------------------------------------------------------------------

#[test]
fn borrow_参数含嵌套位置_调用后原句柄仍然有效() {
    let (h, ctx) = client("t.contract-h-borrow@1.0.0");
    reply_null(&h);
    let own = remote(&ctx, 1);
    let lent = remote(&ctx, 2);
    let many = [remote(&ctx, 3), remote(&ctx, 4)];
    let maybe = remote(&ctx, 5);
    let own_id = id(&own);
    let lent_ids = [id(&lent), id(&many[0]), id(&many[1]), id(&maybe)];

    block_on(call::<_, ()>(
        &ctx,
        PEER,
        "m",
        &BorrowArgs {
            own,
            lent: Borrowed(&lent),
            many: many.iter().map(Borrowed).collect(),
            maybe: Some(Borrowed(&maybe)),
        },
        InvokeOpts::default(),
    ))
    .unwrap();

    let call0 = h.kernel.outbound_calls().remove(0);
    let mut want = vec![own_id];
    want.extend(lent_ids.iter().map(|i| i | BORROW_FLAG));
    assert_eq!(call0.handles, want, "own 与 borrow 共用一个下标数组");
    assert_eq!(
        call0.payload,
        to_vec(&BorrowArgsIdx {
            own: HandleIndex(0),
            lent: HandleIndex(1),
            many: vec![HandleIndex(2), HandleIndex(3)],
            maybe: Some(HandleIndex(4)),
        })
        .unwrap()
    );

    // 借出的句柄仍然可用：在它上面发起调用
    let reply_7 = to_vec(&7u32).unwrap();
    h.kernel
        .set_invoke_hook(move |_, _, done| done.ok(&reply_7, codec::CBOR));
    assert_eq!(block_on(lent.add(1, InvokeOpts::default())).unwrap(), 7);
    let call1 = h.kernel.outbound_calls().remove(1);
    assert_eq!(call1.handle, lent_ids[0]);
    assert_eq!(call1.method, "counter.add");
    assert!(call1.handles.is_empty());

    settle();
    for i in lent_ids {
        assert_eq!(h.kernel.release_count(i), 0, "借出不释放");
    }
    drop((lent, many, maybe));
    wait_until("借出的句柄在丢弃时各释放一次", || {
        lent_ids.iter().all(|i| h.kernel.release_count(*i) == 1)
    });
    assert_eq!(h.kernel.release_count(own_id), 0);
}

// ---------------------------------------------------------------------------
// 客户端：应答里的句柄
// ---------------------------------------------------------------------------

#[test]
fn 应答携带多个句柄_按下标交给嵌套位置_未引用的被释放() {
    let (h, ctx) = client("t.contract-h-reply@1.0.0");
    let wire = NestedIdx {
        rec: RecIdx { c: HandleIndex(4) },
        res: WitResult::Ok(HandleIndex(0)),
        top: HandleIndex(2),
        list: vec![HandleIndex(5), HandleIndex(1)],
        maybe: None,
    };
    let bytes = to_vec(&wire).unwrap();
    // 下标 3（编号 54）没有被载荷引用
    h.kernel.set_invoke_hook(move |_, _, done| {
        done.ok_with_handles(&bytes, codec::CBOR, &[51, 52, 53, 54, 55, 56]);
    });
    let got: Nested = block_on(call(&ctx, PEER, "make", &(), InvokeOpts::default())).unwrap();
    assert_eq!(id(&got.rec.c), 55);
    assert!(matches!(&got.res, WitResult::Ok(c) if id(c) == 51));
    assert_eq!(id(&got.top), 53);
    assert_eq!(got.list.iter().map(id).collect::<Vec<_>>(), [56, 52]);
    assert!(got.maybe.is_none());
    wait_until("未引用的句柄被释放", || {
        h.kernel.release_count(54) == 1
    });

    // 得到的是可以直接使用的远端代理
    let reply_3 = to_vec(&3u32).unwrap();
    h.kernel
        .set_invoke_hook(move |_, _, done| done.ok(&reply_3, codec::CBOR));
    assert_eq!(block_on(got.top.add(3, InvokeOpts::default())).unwrap(), 3);
    assert_eq!(h.kernel.outbound_calls()[1].handle, 53);

    drop(got);
    wait_until("应答里的句柄归调用方，丢弃时释放", || {
        [51, 52, 53, 55, 56]
            .iter()
            .all(|i| h.kernel.release_count(*i) == 1)
    });
}

#[test]
fn 应答里的句柄下标越界或重复时报错并释放全部句柄() {
    let (h, ctx) = client("t.contract-h-reply-bad@1.0.0");
    let bytes = to_vec(&NestedIdx {
        rec: RecIdx { c: HandleIndex(0) },
        res: WitResult::Ok(HandleIndex(0)),
        top: HandleIndex(1),
        list: Vec::new(),
        maybe: None,
    })
    .unwrap();
    h.kernel.set_invoke_hook(move |_, _, done| {
        done.ok_with_handles(&bytes, codec::CBOR, &[61, 62]);
    });
    let err = block_on(call::<_, Nested>(
        &ctx,
        PEER,
        "make",
        &(),
        InvokeOpts::default(),
    ))
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert!(err.message.contains(".res.ok"), "{}", err.message);
    assert!(err.message.contains("已经被取用"), "{}", err.message);
    wait_until("全部句柄被释放", || {
        h.kernel.release_count(61) == 1 && h.kernel.release_count(62) == 1
    });

    let bytes = to_vec(&OneArgIdx { r: HandleIndex(3) }).unwrap();
    h.kernel.set_invoke_hook(move |_, _, done| {
        done.ok_with_handles(&bytes, codec::CBOR, &[63]);
    });
    let err = block_on(call::<_, OneArg>(
        &ctx,
        PEER,
        "make",
        &(),
        InvokeOpts::default(),
    ))
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert!(err.message.contains(".r"), "{}", err.message);
    assert!(err.message.contains("越界"), "{}", err.message);
    wait_until("句柄被释放", || h.kernel.release_count(63) == 1);
}

// ---------------------------------------------------------------------------
// 客户端：参数里的本地对象
// ---------------------------------------------------------------------------

#[test]
fn 本地对象直接调用_trait_方法() {
    let e = env("t.contract-h-local-direct@1.0.0");
    let c = Counter::local(Tally::new(10, &e));
    assert!(c.handle().is_none());
    assert!(c.service().is_none());
    assert_eq!(block_on(c.add(5, InvokeOpts::default())).unwrap(), 15);
    assert_eq!(block_on(c.add(1, InvokeOpts::default())).unwrap(), 16);
}

#[test]
fn 参数里的本地对象需要登记器_有登记器时登记并转移或借出() {
    let id_ = "t.contract-h-local-arg@1.0.0";
    let (h, ctx) = client(id_);
    let e = env(id_);
    reply_null(&h);

    let err = block_on(call::<_, ()>(
        &ctx,
        PEER,
        "m",
        &OneArg {
            r: Counter::local(Tally::new(0, &e)),
        },
        InvokeOpts::default(),
    ))
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert!(err.message.contains("登记器"), "{}", err.message);
    assert!(h.kernel.outbound_calls().is_empty());
    assert!(lock(&h.kernel.anonymous).is_empty());

    let table = ObjectTable::new(&ctx);
    let lent = Counter::local(Tally::new(0, &e));
    block_on(call_with_registrar::<_, ()>(
        &ctx,
        PEER,
        "m",
        &BorrowArgs {
            own: Counter::local(Tally::new(0, &e)),
            lent: Borrowed(&lent),
            many: Vec::new(),
            maybe: None,
        },
        InvokeOpts::default(),
        &table,
    ))
    .unwrap();
    let anonymous = lock(&h.kernel.anonymous).clone();
    assert_eq!(anonymous, [(1, 1000), (2, 1001)], "按下标顺序登记");
    assert_eq!(
        h.kernel.outbound_calls()[0].handles,
        [1000, 1001 | BORROW_FLAG]
    );
    assert_eq!(table.len(), 2);
    // 借出的本地对象：调用结束后释放本端的句柄（对象等 `$release` 时再从表里移除）
    wait_until("借出的临时句柄被释放", || {
        h.kernel.release_count(1001) == 1
    });
    settle();
    assert_eq!(h.kernel.release_count(1000), 0, "转移出去的不释放");
}

// ---------------------------------------------------------------------------
// 服务端：应答里的本地对象
// ---------------------------------------------------------------------------

#[test]
fn 服务端返回本地对象时登记为匿名服务_之后按_token_分派并处理_release() {
    let id_ = "t.contract-h-serve-new@1.0.0";
    let h = server(id_);
    let e = env(id_);

    let out = inbound(
        &h,
        1,
        "counter.new",
        &to_vec(&CounterNewArgs { start: 10 }).unwrap(),
        &[],
    );
    assert_eq!(out.code, status::OK, "{}", out.text());
    assert_eq!(*lock(&h.kernel.anonymous), [(1, 1000)]);
    assert_eq!(out.handles, [1000]);
    assert_eq!(out.payload, to_vec(&HandleIndex(0)).unwrap());

    let add = to_vec(&CounterAddArgs { n: 5 }).unwrap();
    let out = on_object(&h, 2, 1, "counter.add", &add);
    assert_eq!(out.code, status::OK, "{}", out.text());
    assert_eq!(from_slice::<u32>(&out.payload).unwrap(), 15);

    let out = on_object(&h, 3, 1, "counter.nope", &add);
    assert_eq!(out.code, status::INVALID_ARGUMENT);
    assert!(out.text().contains("方法不存在"), "{}", out.text());

    let out = on_object(&h, 4, 1, "$release", b"");
    assert_eq!(out.code, status::OK, "{}", out.text());
    assert!(e.events().contains(&"on_release:15".to_string()));
    let out = on_object(&h, 5, 1, "counter.add", &add);
    assert_eq!(out.code, status::INVALID_ARGUMENT);
    assert!(out.text().contains("对象不存在"), "{}", out.text());
    settle();
    assert_eq!(h.kernel.release_count(1000), 0, "已随应答转移");
}

#[test]
fn 服务端应答里嵌套位置的多个本地对象按写出顺序登记() {
    let h = server("t.contract-h-serve-nested@1.0.0");
    let out = inbound(&h, 1, "make-nested", &to_vec(&()).unwrap(), &[]);
    assert_eq!(out.code, status::OK, "{}", out.text());
    let anonymous = lock(&h.kernel.anonymous).clone();
    let tokens: Vec<u64> = anonymous.iter().map(|(t, _)| *t).collect();
    let handles: Vec<u64> = anonymous.iter().map(|(_, h)| *h).collect();
    assert_eq!(tokens, [1, 2, 3, 4, 5, 6]);
    assert_eq!(out.handles, handles);
    assert_eq!(out.payload, to_vec(&nested_idx_in_order()).unwrap());

    // token 与写出顺序一一对应：`list[1]` 是第 5 个（Tally(4)）
    let out = on_object(
        &h,
        2,
        5,
        "counter.add",
        &to_vec(&CounterAddArgs { n: 1 }).unwrap(),
    );
    assert_eq!(from_slice::<u32>(&out.payload).unwrap(), 5);
}

#[test]
fn 本地对象登记失败时回滚本次已登记的对象且应答以_internal_失败() {
    let id_ = "t.contract-h-serve-rollback@1.0.0";
    let h = server(id_);
    let e = env(id_);
    lock(&h.kernel.anonymous_fail).insert(3);
    let out = inbound(
        &h,
        1,
        "make-many",
        &to_vec(&CounterNewArgs { start: 4 }).unwrap(),
        &[],
    );
    assert_eq!(out.code, status::INTERNAL, "{}", out.text());
    assert!(out.text().contains("登记失败"), "{}", out.text());
    assert!(out.handles.is_empty());
    assert_eq!(*lock(&h.kernel.anonymous), [(1, 1000), (2, 1001)]);
    wait_until("已登记的匿名服务被释放", || {
        h.kernel.release_count(1000) == 1 && h.kernel.release_count(1001) == 1
    });
    let out = inbound(&h, 2, "table-len", &to_vec(&()).unwrap(), &[]);
    assert_eq!(from_slice::<u64>(&out.payload).unwrap(), 0, "不留表项");
    // 释放之后内核发来的 `$release` 找不到对象，被忽略
    let out = on_object(&h, 3, 1, "$release", b"");
    assert_eq!(out.code, status::OK);
    assert!(e.events().contains(&"release-missing:1".to_string()));
}

#[test]
fn 应答里的_borrow_与未登记的本地对象以_internal_失败() {
    let h = server("t.contract-h-serve-bad-reply@1.0.0");
    let arg = to_vec(&OneArgIdx { r: HandleIndex(0) }).unwrap();
    let out = inbound(&h, 1, "reply-borrow", &arg, &[71]);
    assert_eq!(out.code, status::INTERNAL, "{}", out.text());
    assert!(out.text().contains("borrow"), "{}", out.text());
    assert!(out.handles.is_empty());
    wait_until("收到的句柄随参数丢弃而释放", || {
        h.kernel.release_count(71) == 1
    });

    let out = inbound(
        &h,
        2,
        "reply-local-unregistered",
        &to_vec(&()).unwrap(),
        &[],
    );
    assert_eq!(out.code, status::INTERNAL, "{}", out.text());
    assert!(out.text().contains("登记器"), "{}", out.text());
    assert!(lock(&h.kernel.anonymous).is_empty());
}

// ---------------------------------------------------------------------------
// 服务端：参数里的句柄
// ---------------------------------------------------------------------------

#[test]
fn 服务端按下标把入站句柄交给嵌套位置的参数_调用结束后释放() {
    let id_ = "t.contract-h-serve-inspect@1.0.0";
    let h = server(id_);
    let e = env(id_);
    let wire = NestedIdx {
        rec: RecIdx { c: HandleIndex(5) },
        res: WitResult::Ok(HandleIndex(0)),
        top: HandleIndex(3),
        list: vec![HandleIndex(1), HandleIndex(4)],
        maybe: Some(HandleIndex(2)),
    };
    let handles = [81, 82, 83, 84, 85, 86, 87];
    let out = inbound(&h, 1, "inspect", &to_vec(&wire).unwrap(), &handles);
    assert_eq!(out.code, status::OK, "{}", out.text());
    let ids: Vec<u64> = from_slice(&out.payload).unwrap();
    assert_eq!(ids, [86, 81, 84, 82, 85, 83]);
    assert!(e.events().contains(&"remote=true".to_string()));
    wait_until(
        "参数里的句柄与未引用的句柄都被释放",
        || handles.iter().all(|i| h.kernel.release_count(*i) == 1),
    );
}

#[test]
fn 服务端参数的句柄下标越界以_invalid_argument_完成() {
    let h = server("t.contract-h-serve-oob@1.0.0");
    let arg = to_vec(&OneArgIdx { r: HandleIndex(9) }).unwrap();
    let out = inbound(&h, 1, "echo-own", &arg, &[91]);
    assert_eq!(out.code, status::INVALID_ARGUMENT);
    assert!(out.text().contains("echo-own"), "{}", out.text());
    assert!(out.text().contains(".r"), "{}", out.text());
    assert!(out.text().contains("越界"), "{}", out.text());
    wait_until("句柄被释放", || h.kernel.release_count(91) == 1);
}

#[test]
fn 服务端把收到的远端对象放进应答_所有权随应答转回() {
    let h = server("t.contract-h-serve-echo@1.0.0");
    let arg = to_vec(&OneArgIdx { r: HandleIndex(0) }).unwrap();
    let out = inbound(&h, 1, "echo-own", &arg, &[95]);
    assert_eq!(out.code, status::OK, "{}", out.text());
    assert_eq!(out.handles, [95]);
    assert_eq!(out.payload, to_vec(&HandleIndex(0)).unwrap());
    settle();
    assert_eq!(h.kernel.release_count(95), 0);
}

#[test]
fn 借来的代理丢弃时不释放调用方的句柄也不登记匿名服务() {
    let (h, ctx) = client("t.borrowed-proxy@1.0.0");
    let original = remote(&ctx, 7);
    let kept = id(&original);
    let proxy = Counter(Resource::borrowed_proxy(original.as_resource()).unwrap());
    assert_eq!(proxy.handle().expect("观察句柄还在").id(), kept);
    drop(proxy);
    assert_eq!(h.kernel.release_count(kept), 0, "观察代理不释放");
    drop(original);
    wait_until("原句柄被释放", || h.kernel.release_count(kept) == 1);

    let (h, _ctx) = client("t.borrowed-proxy-local@1.0.0");
    let e = env("t.borrowed-proxy-local@1.0.0");
    let local = Counter::local(Tally::new(0, &e));
    let again = Counter(Resource::borrowed_proxy(local.as_resource()).unwrap());
    assert!(again.handle().is_none(), "本地代理没有句柄");
    drop(again);
    drop(local);
    assert!(
        lock(&h.kernel.anonymous).is_empty(),
        "本地代理不登记匿名服务"
    );
}

#[test]
fn 转移代理拿走远端句柄_可以再序列化_原句柄丢弃不释放() {
    let (h, ctx) = client("t.transferred-proxy@1.0.0");
    reply_null(&h);
    let original = remote(&ctx, 7);
    let kept = id(&original);
    let proxy = Counter(Resource::transferred_proxy(original.as_resource()).unwrap());
    assert_eq!(proxy.handle().expect("转移后的句柄还在").id(), kept);
    assert!(original.handle().is_none(), "原句柄已经转移");
    drop(original);
    assert_eq!(h.kernel.release_count(kept), 0, "原句柄丢弃不释放");

    block_on(call::<_, ()>(
        &ctx,
        PEER,
        "pass",
        &OneArg { r: proxy },
        InvokeOpts::default(),
    ))
    .unwrap();
    let calls = h.kernel.outbound_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].handles, [kept], "转移代理按 own 交出句柄");
    settle();
    assert_eq!(h.kernel.release_count(kept), 0, "序列化后由对方持有");
}

#[test]
fn 观察代理不能再转移_再次转移失败_本地转移代理不登记() {
    let (h, ctx) = client("t.transferred-proxy-view@1.0.0");
    let original = remote(&ctx, 8);
    let kept = id(&original);
    let view = Counter(Resource::borrowed_proxy(original.as_resource()).unwrap());
    let err = Resource::transferred_proxy(view.as_resource()).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert!(
        err.message.contains("借来的代理"),
        "观察代理不能转移：{err}"
    );
    drop(view);
    assert_eq!(h.kernel.release_count(kept), 0, "失败的转移不释放调用方");
    let taken = Counter(Resource::transferred_proxy(original.as_resource()).unwrap());
    let again = Resource::transferred_proxy(original.as_resource()).unwrap_err();
    assert_eq!(again.code, ErrorCode::InvalidArgument);
    assert!(again.message.contains("转移"), "已经转移：{again}");
    drop(original);
    assert_eq!(h.kernel.release_count(kept), 0, "原句柄丢弃不释放");
    drop(taken);
    wait_until("转移后的句柄被释放", || {
        h.kernel.release_count(kept) == 1
    });

    let (h, _ctx) = client("t.transferred-proxy-local@1.0.0");
    let e = env("t.transferred-proxy-local@1.0.0");
    let local = Counter::local(Tally::new(0, &e));
    let proxy = Counter(Resource::transferred_proxy(local.as_resource()).unwrap());
    assert!(proxy.handle().is_none(), "本地代理没有句柄");
    drop(proxy);
    drop(local);
    assert!(
        lock(&h.kernel.anonymous).is_empty(),
        "本地转移代理不登记匿名服务"
    );
}

#[test]
fn 本地参数后一字段失败时先前的_own_不释放也不标成已转移() {
    let (h, ctx) = client("t.local-transfer-rollback@1.0.0");
    let original = remote(&ctx, 11);
    let kept = id(&original);
    let other = remote(&ctx, 12);
    let view = Counter(Resource::borrowed_proxy(other.as_resource()).unwrap());

    let err = LocalTransfer::build(|tx| {
        let _first = Counter(LocalTransfer::stage(tx, original.as_resource())?);
        let _second = Counter(LocalTransfer::stage(tx, view.as_resource())?);
        Ok((_first, _second))
    })
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert!(
        err.message.contains("借来的代理"),
        "后一字段应因观察代理失败：{err}"
    );
    assert_eq!(
        h.kernel.release_count(kept),
        0,
        "前面的 own 在失败时被释放了"
    );
    assert!(
        original.handle().is_some(),
        "前面的 own 被标成已转移，调用方不能再使用"
    );

    let taken =
        LocalTransfer::build(|tx| LocalTransfer::stage(tx, original.as_resource()).map(Counter))
            .unwrap();
    assert!(
        original.handle().is_none(),
        "整棵参数树成功后原句柄才标成已转移"
    );
    drop(original);
    assert_eq!(h.kernel.release_count(kept), 0, "原句柄丢弃不释放");
    drop(taken);
    wait_until("转移后的句柄被释放", || {
        h.kernel.release_count(kept) == 1
    });
    drop(view);
    drop(other);
}

// ---------------------------------------------------------------------------
// 登记器
// ---------------------------------------------------------------------------

#[test]
fn local_object_按资源_trait_还原() {
    let e = env("t.contract-h-local-object@1.0.0");
    let obj = LocalObject::new::<dyn CounterResource>("counter", Arc::new(Tally::new(3, &e)));
    assert_eq!(obj.resource(), "counter");
    assert!(obj.downcast::<dyn CounterResource>().is_some());
    assert!(obj.downcast::<Tally>().is_none(), "只能还原为构造时的类型");
}

#[test]
fn object_table_登记失败不留表项() {
    let (h, ctx) = client("t.contract-h-table@1.0.0");
    let e = env("t.contract-h-table@1.0.0");
    let table = ObjectTable::new(&ctx);
    lock(&h.kernel.anonymous_fail).insert(1);
    let obj = LocalObject::new::<dyn CounterResource>("counter", Arc::new(Tally::new(0, &e)));
    let err = table.register(obj.clone()).unwrap_err();
    assert_eq!(err.code, ErrorCode::Unavailable);
    assert!(table.is_empty());
    let (token, handle) = table.register(obj).unwrap();
    assert_eq!(token, 2);
    assert_eq!(handle.id(), 1000);
    assert_eq!(table.get(2).unwrap().resource(), "counter");
    table.unregister(2);
    assert!(table.get(2).is_none());
}

/// 声明在“接口 A”上、由“接口 B”返回的资源。释放回调不靠 A 的分发代码。
struct Widget {
    hits: AtomicU32,
    released: AtomicBool,
}

impl Widget {
    fn new() -> Self {
        Self {
            hits: AtomicU32::new(0),
            released: AtomicBool::new(false),
        }
    }
}

#[async_trait]
trait WidgetResource: Send + Sync + 'static {
    async fn ping(&self) -> u32;
    async fn on_release(&self) {}
}

#[async_trait]
impl WidgetResource for Widget {
    async fn ping(&self) -> u32 {
        self.hits.fetch_add(1, Ordering::SeqCst) + 1
    }

    async fn on_release(&self) {
        self.released.store(true, Ordering::SeqCst);
    }
}

#[test]
fn 同一上下文的两个对象表token不重复且能互相找到() {
    let id_ = "t.contract-h-shared-table@1.0.0";
    let (h, ctx) = client(id_);
    let e = env(id_);
    // 两个 serve_* 各自取表，必须是同一张。
    let alpha = ctx.object_table();
    let beta = ObjectTable::new(&ctx);

    let tally = Arc::new(Tally::new(11, &e));
    let item_obj: Arc<dyn CounterResource> = Arc::clone(&tally) as _;
    let hooked = Arc::clone(&item_obj);
    let item = Resource::local_with_release("item", item_obj, move || {
        let hooked = Arc::clone(&hooked);
        async move { hooked.on_release().await }
    });
    let _reply_a = reply_with(&item, &alpha).unwrap();

    let widget = Arc::new(Widget::new());
    let widget_obj: Arc<dyn WidgetResource> = Arc::clone(&widget) as _;
    let hooked = Arc::clone(&widget_obj);
    let foreign = Resource::local_with_release("widget", widget_obj, move || {
        let hooked = Arc::clone(&hooked);
        async move { hooked.on_release().await }
    });
    let _reply_b = reply_with(&foreign, &beta).unwrap();

    assert_eq!(
        *lock(&h.kernel.anonymous),
        [(1, 1000), (2, 1001)],
        "两个接口的第一个对象应是 token 1 和 2，不能都是 1"
    );
    assert_eq!(alpha.get(1).unwrap().resource(), "item");
    assert_eq!(beta.get(2).unwrap().resource(), "widget");

    // own<widget> 由 beta 登记，alpha 的表（同一张）要能调用它。
    let got = alpha.get(2).unwrap();
    let called = got.downcast::<dyn WidgetResource>().unwrap();
    assert_eq!(block_on(called.ping()), 1);

    // 登记失败只回滚这一次应答，不能拆掉已经在共享表里的 1 和 2。
    lock(&h.kernel.anonymous_fail).insert(4);
    let extra = vec![
        Resource::<dyn WidgetResource>::local("widget", Arc::new(Widget::new())),
        Resource::<dyn WidgetResource>::local("widget", Arc::new(Widget::new())),
    ];
    let err = reply_with(&extra, &alpha).unwrap_err();
    assert_eq!(err.code, ErrorCode::Internal);
    assert!(err.message.contains("登记失败"), "{err}");
    assert_eq!(alpha.len(), 2);
    assert_eq!(beta.len(), 2);
    assert!(alpha.get(3).is_none(), "失败的应答不能留下表项");
    assert!(beta.get(1).is_some());

    // $release(1) 只跑第一个对象的 on_release，哪怕是从 beta 这张句柄上移除的。
    let gone = beta.remove(1).unwrap();
    block_on(gone.release());
    assert!(
        e.events().contains(&"on_release:11".to_string()),
        "应调用 item 的 on_release：{:?}",
        e.events()
    );
    assert!(
        !widget.released.load(Ordering::SeqCst),
        "释放 token 1 不能跑 widget 的 on_release"
    );
    assert!(alpha.get(2).is_some());

    let gone = alpha.remove(2).unwrap();
    block_on(gone.release());
    assert!(
        widget.released.load(Ordering::SeqCst),
        "别的接口返回的 own 也要跑到自己的 on_release"
    );
    assert!(alpha.is_empty());
    assert!(beta.is_empty());
}
