//! 面向 bindgen 生成代码的运行时辅助：类型化的参数、调用、应答与流。
//!
//! 载荷一律是 CBOR，经 `zpf_codec::serde_support` 的 `to_vec` / `from_slice` 编解码
//! （与内核的动态路径逐字节一致）。生成代码调用这里的函数，插件作者一般不直接使用。
//!
//! # 错误映射
//!
//! - 解码失败（入站参数、出站调用的应答、流上的数据帧）→ `InvalidArgument`，消息带方法名与
//!   `CodecError` 的路径（根为 `<根>`）；
//! - 出站调用参数、流上数据帧的编码失败 → `InvalidArgument`（调用方给出的值无法编码）；
//! - 应答的编码失败 → `Internal`（提供者自身的问题）；
//! - 传输错误（`invoke` / `open_stream` 失败、流上的错误帧）原样返回，不改写。

use std::marker::PhantomData;

use bytes::Bytes;
use zpf_codec::serde::de::DeserializeOwned;
use zpf_codec::serde::Serialize;
use zpf_codec::serde_support::{from_slice, to_vec};
use zpf_codec::CodecError;

use crate::error::{Error, Result};
use crate::host::HostContext;
use crate::stream::{StreamEnd, StreamReceiver, StreamSender};
use crate::types::{Arg, Codec, Frame, Handle, InvokeOpts, Reply, ServiceRef};

// ---------------------------------------------------------------------------
// 参数与应答
// ---------------------------------------------------------------------------

/// 把参数（生成的命名参数结构体）编码为 CBOR 载荷。
pub fn encode_args<A: Serialize + ?Sized>(args: &A) -> Result<Bytes> {
    to_vec(args)
        .map(Bytes::from)
        .map_err(|e| codec_error(Error::invalid_argument, "参数编码失败", &e))
}

/// 解码入站调用的参数。失败时返回 `InvalidArgument`，消息带方法名与出错位置。
pub fn decode_args<A: DeserializeOwned>(method: &str, call_payload: &[u8]) -> Result<A> {
    from_slice(call_payload).map_err(|e| {
        codec_error(
            Error::invalid_argument,
            &format!("方法 {method} 的参数解码失败"),
            &e,
        )
    })
}

/// 构造类型化的应答：`value` 编码为 CBOR，`handles` 随应答转移给调用方。
///
/// 编码失败返回 `Internal`，`handles` 随之丢弃（释放）。
pub fn reply<R: Serialize + ?Sized>(value: &R, handles: Vec<Handle>) -> Result<Reply> {
    let payload = to_vec(value).map_err(|e| codec_error(Error::internal, "应答编码失败", &e))?;
    Ok(Reply::with_handles(payload, Codec::Cbor, handles))
}

// ---------------------------------------------------------------------------
// 一元调用
// ---------------------------------------------------------------------------

/// 类型化的一元调用：编码参数、随调用交出 `handles`、解码应答。
///
/// 返回解码后的应答与应答携带的句柄（已经收养，顺序与提供者给出的一致；
/// 应答里的句柄下标指向这个数组）。传输错误原样返回；应答不是 CBOR 或解码失败返回
/// `InvalidArgument`，此时应答里的句柄被释放。`handles` 的转移规则见
/// [`HostContext::invoke_with_handles`]。
pub async fn call<A: Serialize + ?Sized, R: DeserializeOwned>(
    ctx: &HostContext,
    svc: ServiceRef,
    method: &str,
    args: &A,
    handles: Vec<Arg<'_>>,
    opts: InvokeOpts,
) -> Result<(R, Vec<Handle>)> {
    let payload = encode_request(method, args)?;
    let reply = invoke_encoded(ctx, svc, method, payload, handles, opts).await?;
    decode_reply(method, reply)
}

/// 编码出站请求的参数，错误信息带方法名。
pub(crate) fn encode_request<A: Serialize + ?Sized>(method: &str, args: &A) -> Result<Bytes> {
    to_vec(args).map(Bytes::from).map_err(|e| {
        codec_error(
            Error::invalid_argument,
            &format!("方法 {method} 的参数编码失败"),
            &e,
        )
    })
}

/// 发出已经编码好的一元调用（CBOR）。
pub(crate) async fn invoke_encoded(
    ctx: &HostContext,
    svc: ServiceRef,
    method: &str,
    payload: Bytes,
    handles: Vec<Arg<'_>>,
    opts: InvokeOpts,
) -> Result<Reply> {
    ctx.invoke_with_handles(svc, method, payload, Codec::Cbor, opts, handles)
        .await
}

/// 检查应答的编码并解码载荷，交出应答里的句柄。
pub(crate) fn decode_reply<R: DeserializeOwned>(
    method: &str,
    reply: Reply,
) -> Result<(R, Vec<Handle>)> {
    if reply.codec != Codec::Cbor {
        return Err(Error::invalid_argument(format!(
            "方法 {method} 的应答编码是 {:?}，期望 CBOR",
            reply.codec
        )));
    }
    let value = from_slice(&reply.payload).map_err(|e| {
        codec_error(
            Error::invalid_argument,
            &format!("方法 {method} 的应答解码失败"),
            &e,
        )
    })?;
    Ok((value, reply.handles))
}

// ---------------------------------------------------------------------------
// 流
// ---------------------------------------------------------------------------

/// 打开一条只读的类型化流（WIT 返回 `stream<T>` 的函数）：载荷是参数的 CBOR 编码。
///
/// 本端的发送方向立即以 `End` 结束；传输错误原样返回。
pub async fn open<A: Serialize + ?Sized, T: DeserializeOwned>(
    ctx: &HostContext,
    svc: ServiceRef,
    method: &str,
    args: &A,
    opts: InvokeOpts,
) -> Result<TypedReceiver<T>> {
    let StreamEnd { tx, rx } = open_encoded(ctx, svc, method, args, opts).await?;
    // 消费者的 `StreamSender` 在丢弃时补发 `End`
    drop(tx);
    Ok(TypedReceiver::new(rx, method))
}

/// 编码参数并打开流，返回未加类型的两个端点。
pub(crate) async fn open_encoded<A: Serialize + ?Sized>(
    ctx: &HostContext,
    svc: ServiceRef,
    method: &str,
    args: &A,
    opts: InvokeOpts,
) -> Result<StreamEnd> {
    let payload = encode_request(method, args)?;
    ctx.open_stream(svc, method, payload, Codec::Cbor, opts)
        .await
}

/// 类型化的流接收端：每个数据帧是一个独立的 CBOR 值 `T`。
pub struct TypedReceiver<T> {
    rx: StreamReceiver,
    method: String,
    _marker: PhantomData<fn() -> T>,
}

impl<T: DeserializeOwned> TypedReceiver<T> {
    /// 包装一个接收端。`method` 只用于错误信息。
    pub fn new(rx: StreamReceiver, method: impl Into<String>) -> Self {
        Self {
            rx,
            method: method.into(),
            _marker: PhantomData,
        }
    }

    /// 接收下一个值。
    ///
    /// - 数据帧：解码为 `T`；解码失败返回 `Some(Err(InvalidArgument))`（消息带方法名与路径），
    ///   之后仍可继续接收；
    /// - 错误帧：返回 `Some(Err(e))`，之后返回 `None`；
    /// - `End`（或流被丢弃而没有终止帧）：返回 `None`。
    pub async fn recv(&mut self) -> Option<Result<T>> {
        match self.rx.recv().await? {
            Frame::Data(data) => Some(from_slice(&data).map_err(|e| {
                codec_error(
                    Error::invalid_argument,
                    &format!("方法 {} 的流数据帧解码失败", self.method),
                    &e,
                )
            })),
            Frame::End => None,
            Frame::Error(err) => Some(Err(err)),
        }
    }

    /// 取回未加类型的接收端。
    pub fn into_inner(self) -> StreamReceiver {
        self.rx
    }
}

impl<T> std::fmt::Debug for TypedReceiver<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TypedReceiver")
            .field("method", &self.method)
            .finish_non_exhaustive()
    }
}

/// 类型化的流发送端：每个值编码为一个独立的 CBOR 数据帧。
///
/// 结束方式与 [`StreamSender`] 相同：提供者一侧由处理函数的返回值决定终止帧
/// （`dispatch_stream` 结束时由框架补 `End`），消费者一侧丢弃时补发 `End`；
/// 需要提前结束时调用 [`TypedSender::end`]。
pub struct TypedSender<T> {
    tx: StreamSender,
    method: String,
    _marker: PhantomData<fn(&T)>,
}

impl<T: Serialize> TypedSender<T> {
    /// 包装一个发送端。`method` 只用于错误信息。
    pub fn new(tx: StreamSender, method: impl Into<String>) -> Self {
        Self {
            tx,
            method: method.into(),
            _marker: PhantomData,
        }
    }

    /// 发送一个值。编码失败返回 `InvalidArgument`；其余同 [`StreamSender::send`]
    /// （额度用完时等待、超过帧大小上限返回 `InvalidArgument`、流被终止后返回终止原因）。
    pub async fn send(&self, value: &T) -> Result<()> {
        let data = to_vec(value).map_err(|e| {
            codec_error(
                Error::invalid_argument,
                &format!("方法 {} 的流数据帧编码失败", self.method),
                &e,
            )
        })?;
        self.tx.send(data).await
    }

    /// 正常结束本端的发送方向。每个方向只能结束一次。
    pub fn end(&self) -> Result<()> {
        self.tx.end()
    }

    /// 以错误终止整条流。
    pub fn fail(&self, error: Error) -> Result<()> {
        self.tx.fail(error)
    }

    /// 单帧数据的最大字节数。
    pub fn max_frame_size(&self) -> usize {
        self.tx.max_frame_size()
    }

    /// 取回未加类型的发送端。
    pub fn into_inner(self) -> StreamSender {
        self.tx
    }
}

impl<T> std::fmt::Debug for TypedSender<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TypedSender")
            .field("method", &self.method)
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------
// 错误
// ---------------------------------------------------------------------------

/// 把编解码错误转成 SDK 的错误：`{what}（位置 {path}）：{message}`，根位置写作 `<根>`。
fn codec_error(make: fn(String) -> Error, what: &str, e: &CodecError) -> Error {
    let path = if e.path.is_empty() { "<根>" } else { &e.path };
    make(format!("{what}（位置 {path}）：{}", e.message))
}
