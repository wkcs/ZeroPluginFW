//! 面向 bindgen 生成代码的运行时辅助：类型化的参数、调用、应答、句柄与流。
//!
//! 载荷一律是 CBOR，经 `zpf_codec::serde_support` 的 `to_vec` / `from_slice` 编解码
//! （与内核的动态路径逐字节一致）。生成代码调用这里的函数，插件作者一般不直接使用。
//!
//! # 句柄
//!
//! 句柄可以出现在参数与返回值的任意嵌套位置，经由 [`zpf_codec::handle_scope`] 收集与还原：
//!
//! - 出站调用 [`call`] 与打开流（[`stream::open`] 等）：编码参数时建立编码作用域，收集到的条目按下标顺序变成请求的 `handles`
//!   （`own` 转移、`borrow` 置位 `BORROW_FLAG`、本地对象先经 [`LocalRegistrar`] 登记）；
//!   应答在解码作用域里解码，`Reply.handles` 按下标交给应答里的句柄字段。流的数据帧仍然不带句柄；
//! - 入站调用 [`decode_args`]：用 `Call.handles` 建立解码作用域；
//! - 应答 [`reply`] / [`reply_with`]：编码作用域收集到的 `own` 句柄放进 `Reply.handles`。
//!
//! 句柄字段的类型见 [`OwnSlot`]、[`BorrowSlot`]、[`RemoteObject`]、[`Resource`]、[`Borrowed`]。
//! 载荷里没有被引用的句柄在解码后丢弃（释放）。
//!
//! # 错误映射
//!
//! - 解码失败（入站参数、出站调用的应答、流上的数据帧）→ `InvalidArgument`，消息带方法名与
//!   `CodecError` 的路径（根为 `<根>`）；句柄下标越界、重复取用同样如此；
//! - 出站调用参数、流上数据帧的编码失败 → `InvalidArgument`（调用方给出的值无法编码），
//!   含使用已经转移的句柄、参数里的本地对象没有登记器；
//! - 应答的编码失败 → `Internal`（提供者自身的问题），含本地对象登记失败、应答里出现 `borrow`；
//! - 传输错误（`invoke` / `open_stream` 失败、流上的错误帧）原样返回，不改写。

mod resource;
mod stream;

pub use resource::{
    AsResource, BorrowSlot, Borrowed, LocalObject, LocalRegistrar, LocalTransfer, ObjectTable,
    OwnSlot, ReleaseHook, RemoteObject, Resource,
};
pub use stream::{
    finish_local_value, finish_with_value, in_process, in_process_gated, local_result_stream, open,
    open_client_stream, open_duplex, open_duplex_result, open_result, result_stream,
    settle_local_result_direction, settle_local_result_stream, spawn_local, ClientStream,
    DirectionEnd, PendingReceiver, ResultStreamFinisher, StreamReply, TypedReceiver, TypedSender,
};

use bytes::Bytes;
use zpf_codec::handle_scope::{self, Entry};
use zpf_codec::serde::de::DeserializeOwned;
use zpf_codec::serde::Serialize;
use zpf_codec::serde_support::{from_slice, to_vec};
use zpf_codec::CodecError;

use crate::error::{Error, Result};
use crate::host::HostContext;
use crate::types::{Arg, Call, Codec, Handle, InvokeOpts, Reply, ServiceRef};
use resource::{prepare, Inbound, OutEntry, Prepared, Side};

// ---------------------------------------------------------------------------
// 参数与应答
// ---------------------------------------------------------------------------

/// 把参数（生成的命名参数结构体）编码为 CBOR 载荷，不建立句柄作用域（含句柄时失败）。
pub fn encode_args<A: Serialize + ?Sized>(args: &A) -> Result<Bytes> {
    to_vec(args)
        .map(Bytes::from)
        .map_err(|e| codec_error(Error::invalid_argument, "参数编码失败", &e))
}

/// 解码入站调用（一元调用或流的打开请求）的参数。
///
/// 在解码作用域里解码 `call.payload`：`call.handles` 被取走，参数里的句柄字段按下标取用，
/// 得到的远端对象以 `ctx` 发起调用；没有被引用的句柄随即释放。失败时返回 `InvalidArgument`，
/// 消息带方法名与出错位置。
pub fn decode_args<A: DeserializeOwned>(ctx: &HostContext, call: &mut Call) -> Result<A> {
    let handles = std::mem::take(&mut call.handles);
    decode_scoped(
        ctx,
        &call.payload,
        handles,
        &format!("方法 {} 的参数解码失败", call.method),
    )
}

/// 构造类型化的应答：`value` 在编码作用域里编码为 CBOR，其中的 `own` 句柄随应答转移给调用方。
///
/// 应答里出现本地对象（`Resource::Local`）时需要登记器，用 [`reply_with`]。失败一律返回
/// `Internal`，已经收集的句柄不转移。
pub fn reply<R: Serialize + ?Sized>(value: &R) -> Result<Reply> {
    reply_inner(value, None)
}

/// 同 [`reply`]，应答里的本地对象由 `registrar` 按下标顺序登记为匿名服务；任何一个登记失败时
/// 撤销本次已经登记的对象（不留表项），应答整体以 `Internal` 失败。
pub fn reply_with<R: Serialize + ?Sized>(
    value: &R,
    registrar: &dyn LocalRegistrar,
) -> Result<Reply> {
    reply_inner(value, Some(registrar))
}

fn reply_inner<R: Serialize + ?Sized>(
    value: &R,
    registrar: Option<&dyn LocalRegistrar>,
) -> Result<Reply> {
    let what = "应答编码失败";
    let (payload, entries) = encode_scoped(value, Error::internal, what)?;
    let handles = prepare(entries, registrar, Side::Reply, what)?
        .into_iter()
        .map(Prepared::into_reply_handle)
        .collect();
    Ok(Reply::with_handles(payload, Codec::Cbor, handles))
}

// ---------------------------------------------------------------------------
// 一元调用
// ---------------------------------------------------------------------------

/// 类型化的一元调用：在编码作用域里编码参数、随调用交出收集到的句柄、在解码作用域里解码应答。
///
/// - 参数里的 `own` 句柄在编码与（本地对象的）登记都成功之后才标记为已转移；调用一旦发出，
///   无论成败都不归还（与 [`HostContext::invoke_with_handles`] 一致）；
/// - 参数里的本地对象需要登记器，用 [`call_with_registrar`]；
/// - 应答里的句柄交给应答类型里的句柄字段（得到以 `ctx` 发起调用的远端对象），没有被引用的随即释放。
///
/// 传输错误原样返回；参数无法编码返回 `InvalidArgument`（此时没有任何句柄被转移）；
/// 应答不是 CBOR 或解码失败返回 `InvalidArgument`，应答里的句柄被释放。
pub async fn call<A: Serialize + ?Sized, R: DeserializeOwned>(
    ctx: &HostContext,
    svc: ServiceRef,
    method: &str,
    args: &A,
    opts: InvokeOpts,
) -> Result<R> {
    call_inner(ctx, svc, method, args, opts, None).await
}

/// 同 [`call`]，参数里的本地对象由 `registrar` 登记为匿名服务（`own` 转移给被调用方，
/// `borrow` 在调用结束后释放本端的句柄）。
pub async fn call_with_registrar<A: Serialize + ?Sized, R: DeserializeOwned>(
    ctx: &HostContext,
    svc: ServiceRef,
    method: &str,
    args: &A,
    opts: InvokeOpts,
    registrar: &dyn LocalRegistrar,
) -> Result<R> {
    call_inner(ctx, svc, method, args, opts, Some(registrar)).await
}

async fn call_inner<A: Serialize + ?Sized, R: DeserializeOwned>(
    ctx: &HostContext,
    svc: ServiceRef,
    method: &str,
    args: &A,
    opts: InvokeOpts,
    registrar: Option<&dyn LocalRegistrar>,
) -> Result<R> {
    let mut outgoing = encode_outgoing(method, args, registrar)?;
    let reply = {
        let handles: Vec<Arg<'_>> = outgoing.prepared.iter_mut().map(Prepared::as_arg).collect();
        ctx.invoke_with_handles(
            svc,
            method,
            outgoing.payload.clone(),
            Codec::Cbor,
            opts,
            handles,
        )
        .await?
    };
    // 借出的本地对象：调用已经结束，本端的句柄随之释放
    drop(outgoing);
    decode_reply(ctx, method, reply)
}

/// 出站参数：载荷，以及按下标顺序准备好的句柄。
pub(crate) struct Outgoing {
    pub(crate) payload: Bytes,
    pub(crate) prepared: Vec<Prepared>,
}

/// 在编码作用域里编码出站参数，并提交 `own` 转移与本地对象登记。一元调用和打开流共用。
pub(crate) fn encode_outgoing<A: Serialize + ?Sized>(
    method: &str,
    args: &A,
    registrar: Option<&dyn LocalRegistrar>,
) -> Result<Outgoing> {
    let what = format!("方法 {method} 的参数编码失败");
    let (payload, entries) = encode_scoped(args, Error::invalid_argument, &what)?;
    let prepared = prepare(entries, registrar, Side::Request, &what)?;
    Ok(Outgoing { payload, prepared })
}

/// 检查应答的编码，并在解码作用域里解码载荷。
fn decode_reply<R: DeserializeOwned>(ctx: &HostContext, method: &str, reply: Reply) -> Result<R> {
    if reply.codec != Codec::Cbor {
        return Err(Error::invalid_argument(format!(
            "方法 {method} 的应答编码是 {:?}，期望 CBOR",
            reply.codec
        )));
    }
    decode_scoped(
        ctx,
        &reply.payload,
        reply.handles,
        &format!("方法 {method} 的应答解码失败"),
    )
}

// ---------------------------------------------------------------------------
// 作用域
// ---------------------------------------------------------------------------

/// 在编码作用域里编码 `value`，返回载荷与按下标顺序收集到的条目。
fn encode_scoped<A: Serialize + ?Sized>(
    value: &A,
    make: fn(String) -> Error,
    what: &str,
) -> Result<(Bytes, Vec<OutEntry>)> {
    let (encoded, entries) =
        handle_scope::with_encode(|| to_vec(value)).map_err(|e| codec_error(make, what, &e))?;
    let payload = encoded.map_err(|e| codec_error(make, what, &e))?;
    let entries = entries
        .into_iter()
        .map(|e| {
            e.downcast::<OutEntry>()
                .map(|b| *b)
                .map_err(|_| make(format!("{what}：载荷里有不属于 zpf_sdk 的句柄条目")))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok((Bytes::from(payload), entries))
}

/// 在解码作用域里解码 `payload`：`handles[i]` 对应载荷里的下标 `i`，没有被取用的句柄随即释放。
fn decode_scoped<A: DeserializeOwned>(
    ctx: &HostContext,
    payload: &[u8],
    handles: Vec<Handle>,
    what: &str,
) -> Result<A> {
    let entries: Vec<Entry> = handles
        .into_iter()
        .map(|handle| -> Entry {
            Box::new(Inbound {
                ctx: ctx.clone(),
                handle,
            })
        })
        .collect();
    let (decoded, unused) = handle_scope::with_decode(entries, || from_slice(payload))
        .map_err(|e| codec_error(Error::invalid_argument, what, &e))?;
    drop(unused);
    decoded.map_err(|e| codec_error(Error::invalid_argument, what, &e))
}

// ---------------------------------------------------------------------------
// 错误
// ---------------------------------------------------------------------------

/// 把编解码错误转成 SDK 的错误：`{what}（位置 {path}）：{message}`，根位置写作 `<根>`。
pub(crate) fn codec_error(make: fn(String) -> Error, what: &str, e: &CodecError) -> Error {
    let path = if e.path.is_empty() { "<根>" } else { &e.path };
    make(format!("{what}（位置 {path}）：{}", e.message))
}
