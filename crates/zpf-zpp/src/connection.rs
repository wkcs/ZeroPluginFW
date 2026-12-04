//! 对称异步 JSON-RPC 2.0 多路复用连接 [`Connection`]。
//!
//! 读写循环拆分为独立 Tokio 任务：
//! - 写循环从有界队列取帧写出；
//! - 读循环绝不阻塞等待写通道或下游业务完成：收到 `Request` 一律 `tokio::spawn` 异步执行，
//!   收到 `Notification` 同步非阻塞投递以严格保持同一条流上帧/额度的先后顺序；
//! - 任一侧遇到 EOF、IO 失败或协议违规（如超大帧、畸形封包）立即幂等触发断连，
//!   唤醒全部在途 `request` 等待者并回调 `RpcHandler::on_closed`。

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde::de::DeserializeOwned;
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot, watch};

use crate::codec::{Envelope, RpcError, WireValue, ZppCodec};
use crate::error::{status, ConnectionError};
use crate::frame::{read_frame, write_frame};

const WRITE_QUEUE_CAPACITY: usize = 1024;

/// 异步请求处理返回类型。
pub type BoxRpcFuture<'a> = Pin<Box<dyn Future<Output = Result<WireValue, RpcError>> + Send + 'a>>;

/// 对称连接的入站请求、通知与断连回调接口。
pub trait RpcHandler: Send + Sync + 'static {
    /// 处理对端发来的 JSON-RPC 请求（在独立 spawn 的任务中调用，可自由重入回调对端）。
    fn on_request(&self, id: u64, method: String, params: WireValue) -> BoxRpcFuture<'_>;

    /// 处理对端发来的单向通知（在读循环中按序非阻塞调用，实现方不得在此长时间阻塞）。
    fn on_notification(&self, method: String, params: WireValue);

    /// 连接断开或协议故障时调用（最多调用一次）。
    fn on_closed(&self, _reason: &str) {}
}

/// 空处理器：对所有入站请求返回 `NOT_FOUND`，忽略所有通知。
pub struct NoopHandler;

impl RpcHandler for NoopHandler {
    fn on_request(&self, _id: u64, method: String, _params: WireValue) -> BoxRpcFuture<'_> {
        Box::pin(async move {
            Err(RpcError::new(
                status::NOT_FOUND,
                format!("未实现的方法：{method}"),
            ))
        })
    }

    fn on_notification(&self, _method: String, _params: WireValue) {}
}

type PendingMap = HashMap<u64, oneshot::Sender<Result<WireValue, ConnectionError>>>;

struct Shared<H: RpcHandler> {
    codec: ZppCodec,
    max_frame_size: AtomicU32,
    next_id: AtomicU64,
    pending: Mutex<PendingMap>,
    closed_reason: Mutex<Option<String>>,
    closed_tx: watch::Sender<Option<String>>,
    handler: Arc<H>,
}

impl<H: RpcHandler> Shared<H> {
    fn current_max_frame(&self) -> u32 {
        self.max_frame_size.load(Ordering::Acquire)
    }

    fn closed_err(&self) -> Option<ConnectionError> {
        self.closed_reason
            .lock()
            .unwrap()
            .as_ref()
            .cloned()
            .map(ConnectionError::Closed)
    }

    /// 幂等标记连接已关闭：首次调用记录原因、排空所有在途请求、发通知并回调 `on_closed`。
    fn fail_once(&self, reason: impl Into<String>) {
        let reason = reason.into();
        {
            let mut guard = self.closed_reason.lock().unwrap();
            if guard.is_some() {
                return;
            }
            *guard = Some(reason.clone());
        }

        let drained: Vec<_> = self
            .pending
            .lock()
            .unwrap()
            .drain()
            .map(|(_, tx)| tx)
            .collect();
        for tx in drained {
            let _ = tx.send(Err(ConnectionError::Closed(reason.clone())));
        }

        let _ = self.closed_tx.send(Some(reason.clone()));
        self.handler.on_closed(&reason);
    }
}

/// 可廉价克隆、跨任务并发使用的对称 ZPP 多路复用连接。
pub struct Connection {
    inner: Arc<dyn ConnOps>,
    write_tx: mpsc::Sender<Vec<u8>>,
    closed_rx: watch::Receiver<Option<String>>,
}

impl Clone for Connection {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            write_tx: self.write_tx.clone(),
            closed_rx: self.closed_rx.clone(),
        }
    }
}

trait ConnOps: Send + Sync {
    fn codec(&self) -> ZppCodec;
    fn max_frame_size(&self) -> u32;
    fn set_max_frame_size(&self, max_frame_size: u32);
    fn allocate_id(&self) -> u64;
    fn close(&self, reason: &str);
    fn register_pending(
        &self,
        id: u64,
    ) -> Result<oneshot::Receiver<Result<WireValue, ConnectionError>>, ConnectionError>;
    fn remove_pending(&self, id: u64);
    fn closed_error(&self) -> ConnectionError;
}

impl<H: RpcHandler> ConnOps for Shared<H> {
    fn codec(&self) -> ZppCodec {
        self.codec
    }

    fn max_frame_size(&self) -> u32 {
        self.current_max_frame()
    }

    fn set_max_frame_size(&self, max_frame_size: u32) {
        self.max_frame_size.store(max_frame_size, Ordering::Release);
    }

    fn allocate_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    fn close(&self, reason: &str) {
        self.fail_once(reason);
    }

    fn register_pending(
        &self,
        id: u64,
    ) -> Result<oneshot::Receiver<Result<WireValue, ConnectionError>>, ConnectionError> {
        let mut pending = self.pending.lock().unwrap();
        if let Some(err) = self.closed_err() {
            return Err(err);
        }
        let (tx, rx) = oneshot::channel();
        pending.insert(id, tx);
        Ok(rx)
    }

    fn remove_pending(&self, id: u64) {
        self.pending.lock().unwrap().remove(&id);
    }

    fn closed_error(&self) -> ConnectionError {
        self.closed_err()
            .unwrap_or_else(|| ConnectionError::Closed("连接已关闭".into()))
    }
}

struct DropPending<'a> {
    ops: &'a dyn ConnOps,
    id: u64,
    active: bool,
}

impl Drop for DropPending<'_> {
    fn drop(&mut self) {
        if self.active {
            self.ops.remove_pending(self.id);
        }
    }
}

async fn wait_closed(rx: &mut watch::Receiver<Option<String>>) {
    loop {
        if rx.borrow_and_update().is_some() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

impl Connection {
    /// 在当前 Tokio 运行时上启动独立的读写循环并返回多路复用连接句柄。
    pub fn spawn<R, W, H>(
        mut reader: R,
        mut writer: W,
        codec: ZppCodec,
        max_frame_size: u32,
        handler: Arc<H>,
    ) -> Self
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
        H: RpcHandler,
    {
        let (closed_tx, closed_rx) = watch::channel(None);
        let shared = Arc::new(Shared {
            codec,
            max_frame_size: AtomicU32::new(max_frame_size),
            next_id: AtomicU64::new(1),
            pending: Mutex::new(HashMap::new()),
            closed_reason: Mutex::new(None),
            closed_tx,
            handler,
        });

        let (write_tx, mut write_rx) = mpsc::channel::<Vec<u8>>(WRITE_QUEUE_CAPACITY);

        // 写循环任务
        let write_shared = Arc::clone(&shared);
        let mut write_stop = closed_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    maybe_frame = write_rx.recv() => {
                        let Some(frame) = maybe_frame else {
                            break;
                        };
                        let limit = write_shared.current_max_frame();
                        if let Err(e) = write_frame(&mut writer, &frame, limit).await {
                            write_shared.fail_once(e.to_string());
                            break;
                        }
                    }
                    _ = wait_closed(&mut write_stop) => {
                        // 关闭前尽力把已在队列中的尾帧（如 zpp/shutdown）刷出
                        while let Ok(frame) = write_rx.try_recv() {
                            let limit = write_shared.current_max_frame();
                            if write_frame(&mut writer, &frame, limit).await.is_err() {
                                break;
                            }
                        }
                        break;
                    }
                }
            }
        });

        // 读循环任务
        let read_shared = Arc::clone(&shared);
        let reply_tx = write_tx.clone();
        let mut read_stop = closed_rx.clone();
        tokio::spawn(async move {
            loop {
                let limit = read_shared.current_max_frame();
                let frame_res = tokio::select! {
                    biased;
                    _ = wait_closed(&mut read_stop) => break,
                    res = read_frame(&mut reader, limit) => res,
                };

                let raw = match frame_res {
                    Ok(Some(bytes)) => bytes,
                    Ok(None) => {
                        read_shared.fail_once("对端关闭连接（EOF）");
                        break;
                    }
                    Err(e) => {
                        read_shared.fail_once(e.to_string());
                        break;
                    }
                };

                let env = match read_shared.codec.decode_envelope(&raw) {
                    Ok(env) => env,
                    Err(e) => {
                        read_shared.fail_once(e.to_string());
                        break;
                    }
                };

                match env {
                    Envelope::Response { id, result } => {
                        let tx = read_shared.pending.lock().unwrap().remove(&id);
                        if let Some(tx) = tx {
                            let _ = tx.send(Ok(result));
                        }
                    }
                    Envelope::Error { id, error } => {
                        let tx = read_shared.pending.lock().unwrap().remove(&id);
                        if let Some(tx) = tx {
                            let _ = tx.send(Err(ConnectionError::Rpc(error)));
                        }
                    }
                    Envelope::Notification { method, params } => {
                        read_shared.handler.on_notification(method, params);
                    }
                    Envelope::Request { id, method, params } => {
                        let req_shared = Arc::clone(&read_shared);
                        let tx = reply_tx.clone();
                        tokio::spawn(async move {
                            let outcome = req_shared.handler.on_request(id, method, params).await;
                            let reply_env = match outcome {
                                Ok(result) => Envelope::Response { id, result },
                                Err(error) => Envelope::Error { id, error },
                            };
                            match req_shared.codec.encode_envelope(&reply_env) {
                                Ok(bytes) => {
                                    let max = req_shared.current_max_frame();
                                    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
                                    if len > max {
                                        // 应答本身超出单帧上限时回传 RESOURCE_EXHAUSTED 错误帧
                                        let fallback = Envelope::Error {
                                            id,
                                            error: RpcError::new(
                                                status::RESOURCE_EXHAUSTED,
                                                format!("应答帧长度 {len} 超过上限 {max}"),
                                            ),
                                        };
                                        if let Ok(err_bytes) =
                                            req_shared.codec.encode_envelope(&fallback)
                                        {
                                            let _ = tx.send(err_bytes).await;
                                        }
                                        return;
                                    }
                                    let _ = tx.send(bytes).await;
                                }
                                Err(e) => {
                                    req_shared.fail_once(e.to_string());
                                }
                            }
                        });
                    }
                }
            }
        });

        Self {
            inner: shared,
            write_tx,
            closed_rx,
        }
    }

    /// 当前连接的编码格式。
    pub fn codec(&self) -> ZppCodec {
        self.inner.codec()
    }

    /// 当前单帧大小上限。
    pub fn max_frame_size(&self) -> u32 {
        self.inner.max_frame_size()
    }

    /// 动态更新单帧最大字节数（例如 `zpp/hello` 握手完成后切换到协商值）。
    pub fn set_max_frame_size(&self, max_frame_size: u32) {
        self.inner.set_max_frame_size(max_frame_size);
    }

    /// 分配一个单调递增的出站请求 `id`（从 1 开始）。
    pub fn allocate_id(&self) -> u64 {
        self.inner.allocate_id()
    }

    /// 发送 JSON-RPC 请求并等待对端应答。
    pub async fn request<P: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        params: &P,
    ) -> Result<R, ConnectionError> {
        let id = self.allocate_id();
        self.request_with_id(id, method, params).await
    }

    /// 使用预先分配的 `id` 发送 JSON-RPC 请求（便于调用方在发送前记录 `call_id -> id` 供取消使用）。
    pub async fn request_with_id<P: Serialize, R: DeserializeOwned>(
        &self,
        id: u64,
        method: &str,
        params: &P,
    ) -> Result<R, ConnectionError> {
        let wire_params = WireValue::from_typed(params)?;
        let env = Envelope::Request {
            id,
            method: method.to_owned(),
            params: wire_params,
        };
        let bytes = self.inner.codec().encode_envelope(&env)?;
        let limit = self.inner.max_frame_size();
        let size = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        if size > limit {
            return Err(ConnectionError::Protocol(
                crate::error::ProtocolError::FrameTooLarge { size, max: limit },
            ));
        }

        let rx = self.inner.register_pending(id)?;
        let mut guard = DropPending {
            ops: &*self.inner,
            id,
            active: true,
        };

        if self.write_tx.send(bytes).await.is_err() {
            return Err(self.inner.closed_error());
        }

        let raw_result = match rx.await {
            Ok(res) => res,
            Err(_) => Err(self.inner.closed_error()),
        };
        guard.active = false;
        let wire = raw_result?;
        Ok(wire.into_typed()?)
    }

    /// 发送单向 JSON-RPC 通知。
    pub async fn notify<P: Serialize>(
        &self,
        method: &str,
        params: &P,
    ) -> Result<(), ConnectionError> {
        let wire_params = WireValue::from_typed(params)?;
        let env = Envelope::Notification {
            method: method.to_owned(),
            params: wire_params,
        };
        let bytes = self.inner.codec().encode_envelope(&env)?;
        let limit = self.inner.max_frame_size();
        let size = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        if size > limit {
            return Err(ConnectionError::Protocol(
                crate::error::ProtocolError::FrameTooLarge { size, max: limit },
            ));
        }
        self.write_tx
            .send(bytes)
            .await
            .map_err(|_| self.inner.closed_error())
    }

    /// 主动关闭连接并唤醒所有等待者。
    pub fn close(&self, reason: &str) {
        self.inner.close(reason);
    }

    /// 等待连接关闭并返回断开原因（若已关闭则立即返回）。
    pub async fn closed(&self) -> String {
        let mut rx = self.closed_rx.clone();
        loop {
            if let Some(reason) = rx.borrow_and_update().clone() {
                return reason;
            }
            if rx.changed().await.is_err() {
                return "连接已关闭".into();
            }
        }
    }
}
