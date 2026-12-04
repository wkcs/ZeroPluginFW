//! 内核内置系统能力 `zpf.kernel/lifecycle@1.0.0` 服务实例实现（04 章、07 章第 4 节、ADR-016）。

use std::sync::Weak;

use async_trait::async_trait;
use bytes::Bytes;
use tokio::sync::broadcast::error::RecvError;

use crate::cbor_wire;
use crate::error::{ErrorCode, Result, ZpfError};
use crate::instance::{Call, Codec, Instance, Reply};
use crate::kernel::KernelInnerHandle;
use crate::stream::{Frame, StreamEnd};

pub(crate) struct LifecycleSystemService {
    pub(crate) inner: Weak<KernelInnerHandle>,
}

impl LifecycleSystemService {
    fn upgrade_inner(&self) -> Result<std::sync::Arc<KernelInnerHandle>> {
        self.inner
            .upgrade()
            .ok_or_else(|| ZpfError::new(ErrorCode::Unavailable, "内核已关闭"))
    }
}

#[async_trait]
impl Instance for LifecycleSystemService {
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
        let inner = self.upgrade_inner()?;
        let caller_name = call
            .meta
            .caller
            .as_ref()
            .map(|p| p.name.as_str())
            .unwrap_or("unknown");

        let payload = match call.method.as_str() {
            "status" => {
                cbor_wire::decode_empty_args(&call.payload)?;
                let list = inner.status_snapshot();
                cbor_wire::encode_plugin_status_list(&list)
            }
            "install" => {
                let spec = cbor_wire::decode_install_args(&call.payload)?;
                let res = inner.runtime_install(caller_name, &spec).await;
                cbor_wire::encode_unit_result(&res)
            }
            "unload" => {
                let (plugin, policy) = cbor_wire::decode_unload_args(&call.payload)?;
                let res = inner.runtime_unload(caller_name, &plugin, policy).await;
                cbor_wire::encode_unit_result(&res)
            }
            "upgrade" => {
                let (plugin, spec) = cbor_wire::decode_upgrade_args(&call.payload)?;
                let res = inner.runtime_upgrade(caller_name, &plugin, &spec).await;
                cbor_wire::encode_unit_result(&res)
            }
            "restart" => {
                let plugin = cbor_wire::decode_restart_args(&call.payload)?;
                let res = inner.runtime_restart(caller_name, &plugin).await;
                cbor_wire::encode_unit_result(&res)
            }
            "update-grants" => {
                let (plugin, grants) = cbor_wire::decode_update_grants_args(&call.payload)?;
                let res = inner
                    .runtime_update_grants_from_caller(caller_name, &plugin, grants)
                    .await;
                cbor_wire::encode_grant_outcome_result(&res)
            }
            other => {
                return Err(ZpfError::new(
                    ErrorCode::InvalidArgument,
                    format!("`zpf.kernel/lifecycle` 不存在一元方法 `{other}`"),
                ));
            }
        };

        Ok(Reply {
            payload,
            codec: Codec::Cbor,
            handles: Vec::new(),
        })
    }

    async fn open_stream(&self, call: Call, mut end: StreamEnd) -> Result<()> {
        let inner = self.upgrade_inner()?;
        match call.method.as_str() {
            "watch" => {
                cbor_wire::decode_empty_args(&call.payload)?;
                let mut rx = inner.subscribe_lifecycle();
                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            biased;
                            ev = rx.recv() => match ev {
                                Ok(event) => {
                                    let bytes = cbor_wire::encode_lifecycle_event(&event);
                                    if end.tx.send(Frame::Data(bytes)).await.is_err() {
                                        break;
                                    }
                                }
                                Err(RecvError::Lagged(missed)) => {
                                    tracing::warn!("lifecycle.watch 订阅滞后，跳过 {missed} 条事件");
                                }
                                Err(RecvError::Closed) => {
                                    let _ = end.tx.send(Frame::End).await;
                                    break;
                                }
                            },
                            inbound = end.rx.recv() => {
                                if matches!(inbound, None | Some(Frame::End) | Some(Frame::Error(_))) {
                                    break;
                                }
                            }
                        }
                    }
                });
                Ok(())
            }
            "audit" => {
                cbor_wire::decode_empty_args(&call.payload)?;
                let mut rx = inner.subscribe_audit();
                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            biased;
                            ev = rx.recv() => match ev {
                                Ok(event) => {
                                    let bytes = cbor_wire::encode_audit_event(&event);
                                    if end.tx.send(Frame::Data(bytes)).await.is_err() {
                                        break;
                                    }
                                }
                                Err(RecvError::Lagged(missed)) => {
                                    tracing::warn!("lifecycle.audit 订阅滞后，跳过 {missed} 条事件");
                                }
                                Err(RecvError::Closed) => {
                                    let _ = end.tx.send(Frame::End).await;
                                    break;
                                }
                            },
                            inbound = end.rx.recv() => {
                                if matches!(inbound, None | Some(Frame::End) | Some(Frame::Error(_))) {
                                    break;
                                }
                            }
                        }
                    }
                });
                Ok(())
            }
            other => Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                format!("`zpf.kernel/lifecycle` 不存在流方法 `{other}`"),
            )),
        }
    }
}
