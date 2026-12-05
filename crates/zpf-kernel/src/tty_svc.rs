//! 内核内置终端能力服务 `zpf.kernel/tty@1.0.0`（`host.tty` 独占权限与终端尺寸/信号转发）。
//!
//! 仅向持有生效权限 `host.tty` 的当前独占活跃插件开放（由路由 ACL 与服务自身双重校验）：
//! - 一元方法 `size`：返回当前终端尺寸 `{ cols: u16, rows: u16 }`（确定性 CBOR）；
//! - 流方法 `events`（及别名 `watch`）：向持有者实时推送终端窗口尺寸变化（`resize`，对应 `SIGWINCH`）、
//!   中断信号（`interrupt`，对应 `SIGINT`）与挂断信号（`hangup`，对应 `SIGHUP`/EOF）。

use std::sync::{Mutex, PoisonError, Weak};

use async_trait::async_trait;
use bytes::Bytes;
use tokio::sync::broadcast;

use crate::cbor_wire::{sorted_map_bytes, text_bytes, u64_bytes};
use crate::error::{ErrorCode, Result, ZpfError};
use crate::instance::{Call, Codec, Instance, Reply};
use crate::kernel::Inner;
use crate::stream::{Frame, StreamEnd};

const TTY_EVENT_CAPACITY: usize = 64;

/// 终端尺寸（列数 × 行数）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TtySize {
    pub cols: u16,
    pub rows: u16,
}

impl Default for TtySize {
    fn default() -> Self {
        Self { cols: 80, rows: 24 }
    }
}

/// 转发给 `host.tty` 持有插件的终端事件。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TtyEvent {
    /// 终端窗口尺寸变化（如 `SIGWINCH`）。
    Resize { cols: u16, rows: u16 },
    /// 用户中断信号（如 `SIGINT` / Ctrl-C）。
    Interrupt,
    /// 终端挂断或输入结束（如 `SIGHUP`）。
    Hangup,
}

/// 内核持有的终端尺寸与信号广播状态。
pub(crate) struct TtyHub {
    size: Mutex<TtySize>,
    tx: broadcast::Sender<TtyEvent>,
}

impl TtyHub {
    pub(crate) fn new() -> Self {
        let (tx, _) = broadcast::channel(TTY_EVENT_CAPACITY);
        Self {
            size: Mutex::new(TtySize::default()),
            tx,
        }
    }

    pub(crate) fn size(&self) -> TtySize {
        *self.size.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn notify_resize(&self, cols: u16, rows: u16) {
        let next = TtySize { cols, rows };
        *self.size.lock().unwrap_or_else(PoisonError::into_inner) = next;
        let _ = self.tx.send(TtyEvent::Resize { cols, rows });
    }

    pub(crate) fn notify_event(&self, ev: TtyEvent) {
        if let TtyEvent::Resize { cols, rows } = ev {
            *self.size.lock().unwrap_or_else(PoisonError::into_inner) = TtySize { cols, rows };
        }
        let _ = self.tx.send(ev);
    }

    pub(crate) fn subscribe(&self) -> broadcast::Receiver<TtyEvent> {
        self.tx.subscribe()
    }
}

pub(crate) fn encode_tty_size(sz: TtySize) -> Bytes {
    Bytes::from(sorted_map_bytes(vec![
        (text_bytes("cols"), u64_bytes(u64::from(sz.cols))),
        (text_bytes("rows"), u64_bytes(u64::from(sz.rows))),
    ]))
}

pub(crate) fn encode_tty_event(ev: TtyEvent) -> Bytes {
    match ev {
        TtyEvent::Resize { cols, rows } => Bytes::from(sorted_map_bytes(vec![(
            text_bytes("resize"),
            sorted_map_bytes(vec![
                (text_bytes("cols"), u64_bytes(u64::from(cols))),
                (text_bytes("rows"), u64_bytes(u64::from(rows))),
            ]),
        )])),
        TtyEvent::Interrupt => Bytes::from(text_bytes("interrupt")),
        TtyEvent::Hangup => Bytes::from(text_bytes("hangup")),
    }
}

pub(crate) struct TtySystemService {
    pub(crate) inner: Weak<Inner>,
}

impl TtySystemService {
    fn ensure_current_tty_owner(&self, inner: &Inner, call: &Call) -> Result<()> {
        let Some(caller) = &call.meta.caller else {
            return Err(ZpfError::new(
                ErrorCode::PermissionDenied,
                "调用 zpf.kernel/tty 缺少调用方身份",
            ));
        };
        if !inner.is_tty_owner_plugin(&caller.name) {
            return Err(ZpfError::new(
                ErrorCode::PermissionDenied,
                format!("插件 `{}` 当前未持有 `host.tty` 独占所有权", caller.name),
            ));
        }
        Ok(())
    }
}

#[async_trait]
impl Instance for TtySystemService {
    async fn init(&self, _config: Bytes) -> Result<()> {
        Ok(())
    }

    async fn start(&self) -> Result<()> {
        Ok(())
    }

    async fn stop(&self) -> Result<()> {
        Ok(())
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        let inner = self
            .inner
            .upgrade()
            .ok_or_else(|| ZpfError::new(ErrorCode::Unavailable, "内核已关闭"))?;
        self.ensure_current_tty_owner(&inner, &call)?;
        match call.method.as_str() {
            "size" => Ok(Reply {
                payload: encode_tty_size(inner.tty_hub().size()),
                codec: Codec::Cbor,
                handles: Vec::new(),
            }),
            other => Err(ZpfError::new(
                ErrorCode::NotFound,
                format!("zpf.kernel/tty 不存在一元方法 `{other}`"),
            )),
        }
    }

    async fn open_stream(&self, call: Call, mut end: StreamEnd) -> Result<()> {
        let inner = self
            .inner
            .upgrade()
            .ok_or_else(|| ZpfError::new(ErrorCode::Unavailable, "内核已关闭"))?;
        self.ensure_current_tty_owner(&inner, &call)?;
        match call.method.as_str() {
            "events" | "watch" => {
                let mut rx = inner.tty_hub().subscribe();
                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            biased;
                            peer_frame = end.rx.recv() => {
                                if matches!(peer_frame, None | Some(Frame::End) | Some(Frame::Error(_))) {
                                    break;
                                }
                            }
                            ev = rx.recv() => match ev {
                                Ok(tty_ev) => {
                                    if end.tx.send(Frame::Data(encode_tty_event(tty_ev))).await.is_err() {
                                        break;
                                    }
                                }
                                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                                Err(broadcast::error::RecvError::Closed) => {
                                    let _ = end.tx.send(Frame::End).await;
                                    break;
                                }
                            }
                        }
                    }
                });
                Ok(())
            }
            other => Err(ZpfError::new(
                ErrorCode::NotFound,
                format!("zpf.kernel/tty 不存在流方法 `{other}`"),
            )),
        }
    }
}
