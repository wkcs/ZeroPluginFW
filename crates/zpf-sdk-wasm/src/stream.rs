//! 双向流：[`StreamEnd`]、[`StreamSender`]、[`StreamReceiver`]。
//!
//! 同时支持两类通道：
//! - 跨组件宿主流（经 `zpf:guest@1` 的 `stream-open` / `stream-read` / `stream-write` / `stream-cancel`）；
//! - 组件内进程回路流（`loopback`，经 `runtime::unbounded_channel` 在同一实例内异步传递，供本地对象直接调用 trait 使用）。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;

use crate::error::{Error, Result};
use crate::host::{build_wire_meta, lock, HostInner};
use crate::runtime::{unbounded_channel, LocalRx, LocalTx};
use crate::types::{Codec, Frame, InvokeOpts, LogLevel, ServiceRef};

#[derive(Default)]
struct State {
    send_done: bool,
    recv_done: bool,
    terminated: Option<Error>,
}

enum TransportTx {
    Host { host: Arc<HostInner>, sid: u64 },
    Local { tx: LocalTx<Frame> },
}

enum TransportRx {
    Host {
        host: Arc<HostInner>,
        sid: u64,
        is_consumer: bool,
    },
    Local {
        rx: LocalRx<Frame>,
    },
}

pub(crate) struct StreamShared {
    tx_kind: TransportTx,
    auto_end_on_drop: bool,
    accepted: AtomicBool,
    state: Mutex<State>,
}

impl StreamShared {
    fn new_host(
        host: Arc<HostInner>,
        sid: u64,
        is_consumer: bool,
    ) -> (StreamSender, StreamReceiver) {
        let shared = Arc::new(Self {
            tx_kind: TransportTx::Host {
                host: Arc::clone(&host),
                sid,
            },
            auto_end_on_drop: is_consumer,
            accepted: AtomicBool::new(is_consumer),
            state: Mutex::new(State::default()),
        });
        let tx = StreamSender {
            shared: Arc::clone(&shared),
        };
        let rx = StreamReceiver {
            shared,
            rx_kind: TransportRx::Host {
                host,
                sid,
                is_consumer,
            },
            finished: false,
        };
        (tx, rx)
    }

    pub(crate) fn loopback(auto_end_on_drop: bool) -> (StreamSender, StreamReceiver) {
        let (ltx, lrx) = unbounded_channel();
        let shared = Arc::new(Self {
            tx_kind: TransportTx::Local { tx: ltx },
            auto_end_on_drop,
            accepted: AtomicBool::new(true),
            state: Mutex::new(State::default()),
        });
        (
            StreamSender {
                shared: Arc::clone(&shared),
            },
            StreamReceiver {
                shared,
                rx_kind: TransportRx::Local { rx: lrx },
                finished: false,
            },
        )
    }

    pub(crate) fn accept(&self) {
        self.accepted.store(true, Ordering::SeqCst);
    }

    fn send_data(&self, data: Bytes) -> Result<()> {
        self.accept();
        {
            let st = lock(&self.state);
            if st.send_done {
                return Err(st
                    .terminated
                    .clone()
                    .unwrap_or_else(|| Error::invalid_argument("该方向已发送过终止帧")));
            }
        }
        match &self.tx_kind {
            TransportTx::Host { host, sid } => {
                host.ensure_open()?;
                host.backend.stream_write(*sid, &Frame::Data(data))
            }
            TransportTx::Local { tx } => {
                let _ = tx.send(Frame::Data(data));
                Ok(())
            }
        }
    }

    pub(crate) fn send_terminal(&self, frame: Frame) -> Result<()> {
        self.accept();
        {
            let mut st = lock(&self.state);
            if st.send_done {
                return Err(st
                    .terminated
                    .clone()
                    .unwrap_or_else(|| Error::invalid_argument("该方向已发送过终止帧")));
            }
            st.send_done = true;
            if let Frame::Error(err) = &frame {
                st.recv_done = true;
                st.terminated.get_or_insert_with(|| err.clone());
            }
        }
        match &self.tx_kind {
            TransportTx::Host { host, sid } => {
                host.ensure_open()?;
                host.backend.stream_write(*sid, &frame)
            }
            TransportTx::Local { tx } => {
                let _ = tx.send(frame);
                Ok(())
            }
        }
    }

    fn can_auto_end(&self) -> bool {
        self.auto_end_on_drop
            && self.accepted.load(Ordering::SeqCst)
            && !lock(&self.state).send_done
    }
}

/// 流的发送端。
pub struct StreamSender {
    pub(crate) shared: Arc<StreamShared>,
}

impl StreamSender {
    /// 单帧最大字节数（宿主侧按协商帧上限校验）。
    pub fn max_frame_size(&self) -> usize {
        16 * 1024 * 1024
    }

    /// 发送一个数据帧。
    pub async fn send(&self, data: impl Into<Bytes>) -> Result<()> {
        self.shared.send_data(data.into())
    }

    /// 发送任意帧。
    pub async fn send_frame(&self, frame: Frame) -> Result<()> {
        match frame {
            Frame::Data(d) => self.send(d).await,
            Frame::End => self.end(),
            Frame::Error(e) => self.fail(e),
        }
    }

    /// 正常结束本端发送方向。
    pub fn end(&self) -> Result<()> {
        self.shared.send_terminal(Frame::End)
    }

    /// 以错误终止整条流。
    pub fn fail(&self, error: Error) -> Result<()> {
        self.shared.send_terminal(Frame::Error(error))
    }

    #[cfg(feature = "contract")]
    pub(crate) fn share(&self) -> StreamSender {
        StreamSender {
            shared: Arc::clone(&self.shared),
        }
    }

    #[cfg(feature = "contract")]
    pub(crate) fn log(&self, level: LogLevel, message: &str) {
        if let TransportTx::Host { host, .. } = &self.shared.tx_kind {
            host.backend.log(level, message);
        }
    }
}

impl Drop for StreamSender {
    fn drop(&mut self) {
        if !std::thread::panicking() && self.shared.can_auto_end() {
            let _ = self.shared.send_terminal(Frame::End);
        }
    }
}

/// 流的接收端。
pub struct StreamReceiver {
    shared: Arc<StreamShared>,
    rx_kind: TransportRx,
    finished: bool,
}

impl StreamReceiver {
    /// 接收下一帧。收到 `End` 或 `Error` 后再调用返回 `None`。
    pub async fn recv(&mut self) -> Option<Frame> {
        self.shared.accept();
        if self.finished {
            return None;
        }
        let frame = match &mut self.rx_kind {
            TransportRx::Host { host, sid, .. } => match host.backend.stream_read(*sid) {
                Ok(f) => f,
                Err(err) => Frame::Error(err),
            },
            TransportRx::Local { rx } => match rx.recv().await {
                Some(f) => f,
                None => {
                    self.finished = true;
                    lock(&self.shared.state).recv_done = true;
                    return None;
                }
            },
        };
        match &frame {
            Frame::Data(_) => {}
            Frame::End => {
                self.finished = true;
                lock(&self.shared.state).recv_done = true;
            }
            Frame::Error(err) => {
                self.finished = true;
                let mut st = lock(&self.shared.state);
                st.recv_done = true;
                st.send_done = true;
                st.terminated.get_or_insert_with(|| err.clone());
            }
        }
        Some(frame)
    }
}

impl Drop for StreamReceiver {
    fn drop(&mut self) {
        if let TransportRx::Host {
            host,
            sid,
            is_consumer,
        } = &self.rx_kind
        {
            if *is_consumer && !self.finished && !lock(&self.shared.state).recv_done {
                host.backend.stream_cancel(*sid);
            }
        }
    }
}

/// 一条流在本端的两个端点。
pub struct StreamEnd {
    /// 发送端
    pub tx: StreamSender,
    /// 接收端
    pub rx: StreamReceiver,
}

impl StreamEnd {
    /// 显式接受这条流（提供者一侧）。
    pub fn accept(&self) {
        self.tx.shared.accept();
    }
}

pub(crate) fn open_host_stream(
    host: &Arc<HostInner>,
    service: ServiceRef,
    method: &str,
    payload: Bytes,
    codec: Codec,
    opts: InvokeOpts,
) -> Result<StreamEnd> {
    let call_id = host.next_call_id();
    let meta = build_wire_meta(&opts);
    let sid =
        host.backend
            .stream_open(service.0, call_id, method, &payload, codec, meta.as_ref())?;
    let (tx, rx) = StreamShared::new_host(Arc::clone(host), sid, true);
    Ok(StreamEnd { tx, rx })
}

#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) fn provider_stream_end(host: Arc<HostInner>, sid: u64) -> StreamEnd {
    let (tx, rx) = StreamShared::new_host(host, sid, false);
    StreamEnd { tx, rx }
}
