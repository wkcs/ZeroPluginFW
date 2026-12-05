//! 类型化的流：全部 WIT 流形态的客户端与服务端辅助。
//!
//! | WIT 函数 | 客户端 | 服务端（框架） |
//! | --- | --- | --- |
//! | `f(a) -> stream<T>` | [`open`] → [`TypedReceiver<T>`] | `TypedSender::new`；方法返回后框架补 `End` |
//! | `f(a) -> result<stream<T>, E>` | [`open_result`]：先读首帧 `result<_, E>` | [`result_stream`]：首帧延迟补发，[`ResultStreamFinisher::finish`] 处理返回值 |
//! | `f(a, input: stream<I>) -> R` | [`open_client_stream`] → [`ClientStream<I, R>`] | `TypedReceiver::new`；[`finish_with_value`] 把返回值作为最后一帧 |
//! | `f(a, input: stream<I>) -> stream<T>` | [`open_duplex`] | `TypedReceiver::new` + `TypedSender::new` |
//! | `f(a, input: stream<I>) -> result<stream<T>, E>` | [`open_duplex_result`] → `(TypedSender<I>, PendingReceiver<T, E>)` | 同第二行 |
//!
//! 打开流时的载荷是**除 stream 参数外**的参数命名 map，句柄走与一元 [`super::call`] 相同的作用域
//! （`own` 转移、`borrow` 借出）。流上每个数据帧是一个独立的 CBOR 值，帧不带句柄：帧的编解码
//! 不建立句柄作用域，含句柄的值会编码/解码失败。
//!
//! # `result<stream<T>, E>` 的首帧
//!
//! 第一帧永远是 `result<_, E>`：成功为 `{"ok": null}`，之后是 `T` 帧；失败为 `{"err": E}`，之后是
//! `End`。服务端由框架负责：发送端第一次 `send` 时先补发 `{"ok": null}`；方法返回 `Ok(Err(e))`
//! 且尚未发送过任何帧时发 `{"err": e}`；已经发送过数据帧才返回 `Ok(Err(_))` 是协议违规，
//! 以 `Internal` 终止流并记 `warn` 日志。

use std::future::Future;
use std::marker::PhantomData;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use zpf_codec::serde::de::DeserializeOwned;
use zpf_codec::serde::Serialize;
use zpf_codec::serde_support::{from_slice, to_vec};
use zpf_codec::WitResult;

use super::resource::Prepared;
use super::{codec_error, encode_outgoing};
use crate::error::{Error, Result};
use crate::host::HostContext;
use crate::stream::{StreamEnd, StreamReceiver, StreamSender};
use crate::types::{Arg, Codec, Frame, InvokeOpts, LogLevel, ServiceRef};
use crate::wire::lock;

// ---------------------------------------------------------------------------
// 接收端
// ---------------------------------------------------------------------------

/// 类型化的流接收端：每个数据帧是一个独立的 CBOR 值 `T`。
pub struct TypedReceiver<T> {
    rx: StreamReceiver,
    method: String,
    _marker: PhantomData<fn() -> T>,
}

impl<T> TypedReceiver<T> {
    /// 包装一个接收端。`method` 只用于错误信息。
    pub fn new(rx: StreamReceiver, method: impl Into<String>) -> Self {
        Self {
            rx,
            method: method.into(),
            _marker: PhantomData,
        }
    }

    /// 取回未加类型的接收端。
    pub fn into_inner(self) -> StreamReceiver {
        self.rx
    }
}

impl<T: DeserializeOwned> TypedReceiver<T> {
    /// 接收下一个值。
    ///
    /// - 数据帧：解码为 `T`；解码失败返回 `Some(Err(InvalidArgument))`（消息带方法名与路径），
    ///   之后仍可继续接收；
    /// - 错误帧：返回 `Some(Err(e))`，之后返回 `None`；
    /// - `End`（或流被丢弃而没有终止帧）：返回 `None`。
    pub async fn recv(&mut self) -> Option<Result<T>> {
        match self.rx.recv().await? {
            Frame::Data(data) => Some(decode_frame(&self.method, "流数据帧", &data)),
            Frame::End => None,
            Frame::Error(err) => Some(Err(err)),
        }
    }
}

impl<T> std::fmt::Debug for TypedReceiver<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TypedReceiver")
            .field("method", &self.method)
            .finish_non_exhaustive()
    }
}

fn decode_frame<T: DeserializeOwned>(method: &str, what: &str, data: &[u8]) -> Result<T> {
    from_slice(data).map_err(|e| {
        codec_error(
            Error::invalid_argument,
            &format!("方法 {method} 的{what}解码失败"),
            &e,
        )
    })
}

// ---------------------------------------------------------------------------
// 发送端
// ---------------------------------------------------------------------------

/// `result<stream<T>, E>` 的首帧状态，发送端与 [`ResultStreamFinisher`] 共享。
struct Header {
    /// 串行化首帧的发送：首帧必须先于任何数据帧
    gate: tokio::sync::Mutex<()>,
    state: Mutex<HeaderState>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HeaderState {
    /// 还没有发送任何帧
    Pending,
    /// 已经发送过 `{"ok": null}`
    Sent,
    /// 还没有发送任何帧时调用了 `end`：首帧要等方法返回才能确定，`End` 随之推迟到那时
    EndDeferred,
}

/// 类型化的流发送端：每个值编码为一个独立的 CBOR 数据帧。
///
/// 结束方式与 [`StreamSender`] 相同：提供者一侧由处理函数的返回值决定终止帧
/// （`dispatch_stream` 结束时由框架补 `End`），消费者一侧丢弃时补发 `End`；
/// 需要提前结束时调用 [`TypedSender::end`]。
pub struct TypedSender<T> {
    tx: StreamSender,
    method: String,
    header: Option<Arc<Header>>,
    _marker: PhantomData<fn(&T)>,
}

impl<T> TypedSender<T> {
    /// 包装一个发送端。`method` 只用于错误信息。
    pub fn new(tx: StreamSender, method: impl Into<String>) -> Self {
        Self {
            tx,
            method: method.into(),
            header: None,
            _marker: PhantomData,
        }
    }

    /// 显式接受入站流，使调用方 `open_stream` 无需等待首条数据即可返回（适用于 `watch` / `tail` / `subscribe` 订阅流）。
    pub fn accept(&self) {
        self.tx.accept();
    }

    /// 等待对端离开、流被取消或插件实例停止。
    pub async fn closed(&self) {
        self.tx.closed().await;
    }
}

impl<T: Serialize> TypedSender<T> {
    /// 发送一个值。编码失败返回 `InvalidArgument`；其余同 [`StreamSender::send`]
    /// （额度用完时等待、超过帧大小上限返回 `InvalidArgument`、流被终止后返回终止原因）。
    ///
    /// `result<stream<T>, E>` 的发送端（[`result_stream`]）第一次发送前先补发首帧 `{"ok": null}`。
    pub async fn send(&self, value: &T) -> Result<()> {
        let data = to_vec(value).map_err(|e| {
            codec_error(
                Error::invalid_argument,
                &format!("方法 {} 的流数据帧编码失败", self.method),
                &e,
            )
        })?;
        if let Some(header) = &self.header {
            let _gate = header.gate.lock().await;
            let state = *lock(&header.state);
            match state {
                HeaderState::Sent => {}
                HeaderState::EndDeferred => {
                    return Err(Error::invalid_argument("这个方向已经发送过终止帧"))
                }
                HeaderState::Pending => {
                    self.tx.send(ok_header()).await?;
                    *lock(&header.state) = HeaderState::Sent;
                }
            }
        }
        self.tx.send(data).await
    }

    /// 正常结束本端的发送方向。每个方向只能结束一次。
    ///
    /// `result<stream<T>, E>` 的发送端还没有发送过任何帧时，首帧要等方法返回才能确定，
    /// 所以 `End` 推迟到框架处理返回值之后再发；之后的 `send` 返回 `InvalidArgument`。
    pub fn end(&self) -> Result<()> {
        if let Some(header) = &self.header {
            let mut state = lock(&header.state);
            match *state {
                HeaderState::Pending => {
                    *state = HeaderState::EndDeferred;
                    return Ok(());
                }
                HeaderState::EndDeferred => {
                    return Err(Error::invalid_argument("这个方向已经发送过终止帧"))
                }
                HeaderState::Sent => {}
            }
        }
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

    /// 取回未加类型的发送端。`result<stream<T>, E>` 的首帧不再由这个发送端补发。
    pub fn into_inner(self) -> StreamSender {
        self.tx
    }
}

impl<T> std::fmt::Debug for TypedSender<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TypedSender")
            .field("method", &self.method)
            .field("result_header", &self.header.is_some())
            .finish_non_exhaustive()
    }
}

/// 首帧 `{"ok": null}` 的编码。
fn ok_header() -> Bytes {
    Bytes::from_static(&[0xa1, 0x62, b'o', b'k', 0xf6])
}

// ---------------------------------------------------------------------------
// 服务端辅助
// ---------------------------------------------------------------------------

/// 服务端 `result<stream<T>, E>`：返回交给处理函数的发送端（第一次 `send` 时补发 `{"ok": null}`）
/// 与框架用来处理返回值的 [`ResultStreamFinisher`]。
pub fn result_stream<T: Serialize, E: Serialize>(
    tx: StreamSender,
    method: impl Into<String>,
) -> (TypedSender<T>, ResultStreamFinisher<E>) {
    let method = method.into();
    let header = Arc::new(Header {
        gate: tokio::sync::Mutex::new(()),
        state: Mutex::new(HeaderState::Pending),
    });
    let finisher = ResultStreamFinisher {
        tx: tx.share(),
        method: method.clone(),
        header: header.clone(),
        _marker: PhantomData,
    };
    let sender = TypedSender {
        tx,
        method,
        header: Some(header),
        _marker: PhantomData,
    };
    (sender, finisher)
}

/// 处理 `result<stream<T>, E>` 方法的返回值（见 [`result_stream`]）。
pub struct ResultStreamFinisher<E> {
    tx: StreamSender,
    method: String,
    header: Arc<Header>,
    _marker: PhantomData<fn(&E)>,
}

impl<E: Serialize> ResultStreamFinisher<E> {
    /// 按首帧语义处理方法的返回值，结果交给 `dispatch_stream` 返回（`Ok` 时框架补 `End`，
    /// `Err` 时以错误帧终止或让打开失败）：
    ///
    /// - `Err(e)`（传输错误）：原样返回；
    /// - `Ok(Ok(()))`：还没有发送过任何帧时先补发 `{"ok": null}`；
    /// - `Ok(Err(e))`：还没有发送过任何帧时发 `{"err": e}`；已经发送过数据帧则是协议违规，
    ///   记 `warn` 日志并返回 `Internal`。
    pub async fn finish(self, outcome: Result<std::result::Result<(), E>>) -> Result<()> {
        let business = outcome?;
        let _gate = self.header.gate.lock().await;
        let sent = *lock(&self.header.state) == HeaderState::Sent;
        match business {
            Ok(()) if sent => Ok(()),
            Ok(()) => self.tx.send(ok_header()).await,
            Err(_) if sent => {
                let message = format!(
                    "协议违规：方法 {} 已经发送过数据帧，不能再返回业务错误",
                    self.method
                );
                self.tx.log(LogLevel::Warn, &message);
                Err(Error::internal(message))
            }
            Err(e) => {
                let data = to_vec(&WitResult::<(), E>::Err(e)).map_err(|e| {
                    codec_error(
                        Error::internal,
                        &format!("方法 {} 的首帧编码失败", self.method),
                        &e,
                    )
                })?;
                self.tx.send(data).await
            }
        }
    }
}

impl<E> std::fmt::Debug for ResultStreamFinisher<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResultStreamFinisher")
            .field("method", &self.method)
            .finish_non_exhaustive()
    }
}

/// 服务端客户端流（`f(a, input: stream<I>) -> R`）：把方法的返回值作为最后一帧数据发送。
///
/// `Ok(v)` 编码后发送（编码失败返回 `Internal`），随后由框架补 `End`；`Err(e)` 原样返回。
/// `result<R, E>` 的返回值用 `WitResult<R, E>` 作为 `R`。
pub async fn finish_with_value<R: Serialize>(
    tx: &StreamSender,
    method: &str,
    outcome: Result<R>,
) -> Result<()> {
    let value = outcome?;
    let data = to_vec(&value).map_err(|e| {
        codec_error(
            Error::internal,
            &format!("方法 {method} 的返回值编码失败"),
            &e,
        )
    })?;
    tx.send(data).await
}

// ---------------------------------------------------------------------------
// 客户端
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

/// 打开 `result<stream<T>, E>` 的流：先读首帧 `result<_, E>`。
///
/// 首帧为 `{"ok": null}` 返回 `Ok(Ok(接收端))`；为 `{"err": e}` 返回 `Ok(Err(e))`；
/// 首帧是错误帧时返回该错误；首帧缺失或无法解码返回 `InvalidArgument`。
pub async fn open_result<A: Serialize + ?Sized, T: DeserializeOwned, E: DeserializeOwned>(
    ctx: &HostContext,
    svc: ServiceRef,
    method: &str,
    args: &A,
    opts: InvokeOpts,
) -> Result<std::result::Result<TypedReceiver<T>, E>> {
    let StreamEnd { tx, rx } = open_encoded(ctx, svc, method, args, opts).await?;
    drop(tx);
    PendingReceiver::<T, E>::new(rx, method).ready().await
}

/// 打开客户端流（`f(a, input: stream<I>) -> R`）。
pub async fn open_client_stream<A: Serialize + ?Sized, I: Serialize, R: DeserializeOwned>(
    ctx: &HostContext,
    svc: ServiceRef,
    method: &str,
    args: &A,
    opts: InvokeOpts,
) -> Result<ClientStream<I, R>> {
    let StreamEnd { tx, rx } = open_encoded(ctx, svc, method, args, opts).await?;
    Ok(ClientStream {
        tx: TypedSender::new(tx, method),
        reply: StreamReply::new(rx, method),
    })
}

/// 打开双向流（`f(a, input: stream<I>) -> stream<T>`）。
pub async fn open_duplex<A: Serialize + ?Sized, I: Serialize, T: DeserializeOwned>(
    ctx: &HostContext,
    svc: ServiceRef,
    method: &str,
    args: &A,
    opts: InvokeOpts,
) -> Result<(TypedSender<I>, TypedReceiver<T>)> {
    let StreamEnd { tx, rx } = open_encoded(ctx, svc, method, args, opts).await?;
    Ok((TypedSender::new(tx, method), TypedReceiver::new(rx, method)))
}

/// 打开 `f(a, input: stream<I>) -> result<stream<T>, E>` 的双向流。
///
/// 立即返回输入方向的发送端与尚未读首帧的 [`PendingReceiver`]：提供者可能要先读完输入才决定
/// 首帧（第一次发送数据时才补发 `{"ok": null}`），所以客户端不能在交出发送端之前等待首帧，
/// 否则双方互相等待。
pub async fn open_duplex_result<
    A: Serialize + ?Sized,
    I: Serialize,
    T: DeserializeOwned,
    E: DeserializeOwned,
>(
    ctx: &HostContext,
    svc: ServiceRef,
    method: &str,
    args: &A,
    opts: InvokeOpts,
) -> Result<(TypedSender<I>, PendingReceiver<T, E>)> {
    let StreamEnd { tx, rx } = open_encoded(ctx, svc, method, args, opts).await?;
    Ok((
        TypedSender::new(tx, method),
        PendingReceiver::new(rx, method),
    ))
}

/// 编码参数并打开流，返回未加类型的两个端点。
///
/// 非流参数里的句柄与一元 [`super::call`] 一样收集：`own` 转移，`borrow` 借出。数据帧不带句柄。
pub(crate) async fn open_encoded<A: Serialize + ?Sized>(
    ctx: &HostContext,
    svc: ServiceRef,
    method: &str,
    args: &A,
    opts: InvokeOpts,
) -> Result<StreamEnd> {
    let mut outgoing = encode_outgoing(method, args, None)?;
    let opened = {
        let handles: Vec<Arg<'_>> = outgoing.prepared.iter_mut().map(Prepared::as_arg).collect();
        ctx.open_stream_with_handles(
            svc,
            method,
            outgoing.payload.clone(),
            Codec::Cbor,
            opts,
            handles,
        )
        .await?
    };
    // 借出的本地对象：打开已经结束，本端的临时句柄随之释放
    drop(outgoing);
    Ok(opened)
}

// ---------------------------------------------------------------------------
// 进程内端点（本地对象直接调用 trait 时用）
// ---------------------------------------------------------------------------

/// 进程内相连的发送端与接收端。发送端丢弃且尚未结束时补发 `End`。不经过内核。
pub fn in_process<T>(method: impl Into<String>) -> (TypedSender<T>, TypedReceiver<T>) {
    let method = method.into();
    let (tx, rx) = crate::stream::StreamShared::loopback(true);
    (
        TypedSender::new(tx, method.clone()),
        TypedReceiver::new(rx, method),
    )
}

/// 同 [`in_process`]，但发送端丢弃时不补发 `End`。第三个值在方法返回后 [`DirectionEnd::close`]。
///
/// 用来避免发送端先被 trait 丢弃、框架还没补首帧或返回值就发出 `End`。
pub fn in_process_gated<T>(
    method: impl Into<String>,
) -> (TypedSender<T>, TypedReceiver<T>, DirectionEnd) {
    let method = method.into();
    let (tx, rx) = crate::stream::StreamShared::loopback(false);
    let ender = DirectionEnd {
        tx: tx.share(),
        armed: true,
    };
    (
        TypedSender::new(tx, method.clone()),
        TypedReceiver::new(rx, method),
        ender,
    )
}

/// 本地 `result<stream<T>, E>` 的发送端、收尾器、结束句柄和原始接收端。发送端丢弃时不补发 `End`。
pub fn local_result_stream<T: Serialize, E: Serialize>(
    method: impl Into<String>,
) -> (
    TypedSender<T>,
    ResultStreamFinisher<E>,
    DirectionEnd,
    StreamReceiver,
) {
    let method = method.into();
    let (tx, rx) = crate::stream::StreamShared::loopback(false);
    let ender = DirectionEnd {
        tx: tx.share(),
        armed: true,
    };
    let (out, finisher) = result_stream::<T, E>(tx, method);
    (out, finisher, ender, rx)
}

/// 在当前运行时上执行本地对象的流方法，调用方可以同时拿到另一端。
pub fn spawn_local(task: impl Future<Output = ()> + Send + 'static) {
    drop(tokio::spawn(task));
}

/// 方法返回后补发 `result<stream>` 的首帧，再结束发送方向。
pub async fn settle_local_result_direction<E: Serialize>(
    finisher: ResultStreamFinisher<E>,
    ender: DirectionEnd,
    outcome: Result<std::result::Result<(), E>>,
) -> Result<()> {
    match finisher.finish(outcome).await {
        Ok(()) => ender.close(Ok(())),
        Err(e) => ender.close(Err(e)),
    }
}

/// 同 [`settle_local_result_direction`]，然后按 [`open_result`] 读首帧。
pub async fn settle_local_result_stream<T: DeserializeOwned, E: Serialize + DeserializeOwned>(
    method: &str,
    finisher: ResultStreamFinisher<E>,
    ender: DirectionEnd,
    rx: StreamReceiver,
    outcome: Result<std::result::Result<(), E>>,
) -> Result<std::result::Result<TypedReceiver<T>, E>> {
    settle_local_result_direction(finisher, ender, outcome).await?;
    PendingReceiver::<T, E>::new(rx, method).ready().await
}

/// 把本地客户端流的返回值写成最后一帧。`tx` 本身不在丢弃时补 `End`，由 [`DirectionEnd`] 结束。
pub async fn finish_local_value<R: Serialize>(
    tx: &TypedSender<R>,
    method: &str,
    outcome: Result<R>,
) -> Result<()> {
    finish_with_value(&tx.tx, method, outcome).await
}

/// 本地流的发送方向：方法返回后再结束，避免 trait 丢弃发送端时抢先发出 `End`。
pub struct DirectionEnd {
    tx: StreamSender,
    armed: bool,
}

impl DirectionEnd {
    /// `Ok` 发 `End`，`Err` 以该错误终止整条流并把错误返回给调用方。
    pub fn close(mut self, outcome: Result<()>) -> Result<()> {
        self.armed = false;
        match outcome {
            Ok(()) => {
                let _ = self.tx.end();
                Ok(())
            }
            Err(e) => {
                let _ = self.tx.fail(e.clone());
                Err(e)
            }
        }
    }
}

impl Drop for DirectionEnd {
    fn drop(&mut self) {
        if self.armed && !std::thread::panicking() {
            let _ = self.tx.end();
        }
    }
}

impl std::fmt::Debug for DirectionEnd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectionEnd")
            .field("armed", &self.armed)
            .finish_non_exhaustive()
    }
}

/// 还没有读首帧的 `result<stream<T>, E>` 接收端。
pub struct PendingReceiver<T, E> {
    rx: StreamReceiver,
    method: String,
    _marker: PhantomData<fn() -> (T, E)>,
}

impl<T: DeserializeOwned, E: DeserializeOwned> PendingReceiver<T, E> {
    /// 包装一个接收端。`method` 只用于错误信息。
    pub fn new(rx: StreamReceiver, method: impl Into<String>) -> Self {
        Self {
            rx,
            method: method.into(),
            _marker: PhantomData,
        }
    }

    /// 读首帧，规则见 [`open_result`]。
    pub async fn ready(mut self) -> Result<std::result::Result<TypedReceiver<T>, E>> {
        match self.rx.recv().await {
            Some(Frame::Data(data)) => {
                let first: WitResult<(), E> = decode_frame(&self.method, "首帧", &data)?;
                Ok(match first {
                    WitResult::Ok(()) => Ok(TypedReceiver::new(self.rx, self.method)),
                    WitResult::Err(e) => Err(e),
                })
            }
            Some(Frame::Error(err)) => Err(err),
            Some(Frame::End) | None => Err(Error::invalid_argument(format!(
                "方法 {} 的流在首帧之前结束",
                self.method
            ))),
        }
    }
}

impl<T, E> std::fmt::Debug for PendingReceiver<T, E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingReceiver")
            .field("method", &self.method)
            .finish_non_exhaustive()
    }
}

/// 客户端流：向提供者发送 `I`，结束后等待返回值 `R`（提供者发的最后一帧数据）。
pub struct ClientStream<I, R> {
    tx: TypedSender<I>,
    reply: StreamReply<R>,
}

impl<I, R> ClientStream<I, R> {
    /// 用进程内的两端拼出客户端流。`rx` 上应只有一个数据帧（返回值）随后是 `End`。
    pub fn from_local(tx: TypedSender<I>, rx: TypedReceiver<R>) -> Self {
        let method = rx.method.clone();
        Self {
            tx,
            reply: StreamReply {
                rx: rx.into_inner(),
                method,
                _marker: PhantomData,
            },
        }
    }
}

impl<I: Serialize, R: DeserializeOwned> ClientStream<I, R> {
    /// 输入方向的发送端。
    pub fn sender(&self) -> &TypedSender<I> {
        &self.tx
    }

    /// 结束输入方向（还没有结束时发 `End`），再等待提供者的返回值。
    pub async fn finish(self) -> Result<R> {
        let Self { tx, reply } = self;
        // 已经结束过、或流已被终止时 `end` 报错：终止原因会从接收方向读到
        let _ = tx.end();
        drop(tx);
        reply.wait().await
    }

    /// 拆成发送端与等待返回值的一半（例如把发送端交给另一个任务）。发送端被丢弃时补发 `End`。
    pub fn into_parts(self) -> (TypedSender<I>, StreamReply<R>) {
        (self.tx, self.reply)
    }
}

impl<I, R> std::fmt::Debug for ClientStream<I, R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientStream")
            .field("method", &self.reply.method)
            .finish_non_exhaustive()
    }
}

/// 客户端流的返回值：提供者发的唯一一个数据帧，之后是 `End`。
pub struct StreamReply<R> {
    rx: StreamReceiver,
    method: String,
    _marker: PhantomData<fn() -> R>,
}

impl<R: DeserializeOwned> StreamReply<R> {
    fn new(rx: StreamReceiver, method: &str) -> Self {
        Self {
            rx,
            method: method.to_string(),
            _marker: PhantomData,
        }
    }

    /// 等待返回值：
    ///
    /// - 数据帧后接 `End`：解码为 `R`（失败返回 `InvalidArgument`）；
    /// - 错误帧：返回该错误；
    /// - 没有数据帧就结束、或返回值之后还有数据帧：协议违规，返回 `InvalidArgument`。
    pub async fn wait(mut self) -> Result<R> {
        let data = match self.rx.recv().await {
            Some(Frame::Data(data)) => data,
            Some(Frame::Error(err)) => return Err(err),
            Some(Frame::End) | None => {
                return Err(Error::invalid_argument(format!(
                    "方法 {} 的流在返回值之前结束",
                    self.method
                )))
            }
        };
        let value = decode_frame(&self.method, "返回值", &data)?;
        match self.rx.recv().await {
            Some(Frame::End) | None => Ok(value),
            Some(Frame::Error(err)) => Err(err),
            Some(Frame::Data(_)) => Err(Error::invalid_argument(format!(
                "方法 {} 的返回值之后还有数据帧",
                self.method
            ))),
        }
    }
}

impl<R> std::fmt::Debug for StreamReply<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamReply")
            .field("method", &self.method)
            .finish_non_exhaustive()
    }
}
