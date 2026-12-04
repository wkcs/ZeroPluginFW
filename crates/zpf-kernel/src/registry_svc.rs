//! 内核内置系统能力 `zpf.kernel/registry@1.0.0` 服务实例实现（01 章第 2、4 节，07 章第 4 节）。
//!
//! 同时承载两项运行期动态能力扩展（零 C ABI 破坏）：
//! 1. `lookup-all` 返回归调用方持有的匿名 `ServiceSet` 对象句柄，支持在该对象上调用
//!    `version`、`snapshot`（同时在应答 `handles` 中返回各成员 `Sticky` 句柄）及打开 `watch` 变更流；
//! 2. `watch-handle` 流：接收调用方借入的 `Sticky` 或匿名能力对象句柄（由路由层强校验所有权），
//!    在目标提供者实例停止、卸载、升级退役或崩溃时立即推送失效事件（收口 `M-13`）。

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use async_trait::async_trait;
use bytes::Bytes;
use tokio::sync::broadcast::error::RecvError;

use crate::cbor_wire;
use crate::error::{ErrorCode, Result, ZpfError};
use crate::instance::{Call, Codec, Instance, Reply};
use crate::kernel::KernelInnerHandle;
use crate::registry::{Entry, ServiceSet};
use crate::router::{BindMode, Caller, RELEASE_METHOD};
use crate::slot::InstanceSlot;
use crate::stream::{Frame, StreamEnd};

pub(crate) struct RegistrySystemService {
    pub(crate) inner: Weak<KernelInnerHandle>,
    next_set_token: AtomicU64,
    sets: Mutex<HashMap<u64, ServiceSet>>,
}

impl RegistrySystemService {
    pub(crate) fn new(inner: Weak<KernelInnerHandle>) -> Self {
        Self {
            inner,
            next_set_token: AtomicU64::new(1),
            sets: Mutex::new(HashMap::new()),
        }
    }

    fn upgrade_inner(&self) -> Result<Arc<KernelInnerHandle>> {
        self.inner
            .upgrade()
            .ok_or_else(|| ZpfError::new(ErrorCode::Unavailable, "内核已关闭"))
    }

    fn get_set(&self, token: u64) -> Result<ServiceSet> {
        self.sets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&token)
            .cloned()
            .ok_or_else(|| {
                ZpfError::new(
                    ErrorCode::NotFound,
                    format!("ServiceSet 对象 #{token} 不存在或已释放"),
                )
            })
    }

    fn invoke_object(
        &self,
        inner: &Arc<KernelInnerHandle>,
        slot: &Arc<InstanceSlot>,
        call: Call,
    ) -> Result<Reply> {
        let token = call.object_id;
        match call.method.as_str() {
            RELEASE_METHOD => {
                self.sets
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&token);
                Ok(Reply {
                    payload: Bytes::new(),
                    codec: Codec::Raw,
                    handles: Vec::new(),
                })
            }
            "version" => {
                cbor_wire::decode_empty_args(&call.payload)?;
                let set = self.get_set(token)?;
                Ok(Reply {
                    payload: cbor_wire::encode_u64_val(set.version()),
                    codec: Codec::Cbor,
                    handles: Vec::new(),
                })
            }
            "snapshot" => {
                cbor_wire::decode_empty_args(&call.payload)?;
                let set = self.get_set(token)?;
                let (version, entries) = set.snapshot();
                let self_caller = Caller {
                    plugin: slot.plugin().clone(),
                    instance: slot.id(),
                };
                let mut handles = Vec::with_capacity(entries.len());
                for entry in &entries {
                    match inner.router().bind_entry(&self_caller, entry) {
                        Ok(h) => handles.push(h),
                        Err(err) => {
                            for created in handles {
                                let _ = inner.router().release(slot.id(), created);
                            }
                            return Err(err);
                        }
                    }
                }
                Ok(Reply {
                    payload: cbor_wire::encode_serviceset_snapshot(version, &entries),
                    codec: Codec::Cbor,
                    handles,
                })
            }
            other => Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                format!("ServiceSet 对象不支持一元方法 `{other}`"),
            )),
        }
    }
}

#[async_trait]
impl Instance for RegistrySystemService {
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
        let reg_slot = inner.builtin_registry_slot()?;
        if call.object_id != 0 {
            return self.invoke_object(&inner, &reg_slot, call);
        }

        let (caller_ctx, full_visibility) = inner.caller_host_ctx(call.meta.caller.as_ref())?;

        let payload = match call.method.as_str() {
            "register" => {
                let (iface, attrs) = cbor_wire::decode_register_args(&call.payload)?;
                let pairs: Vec<(&str, &str)> = attrs
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .collect();
                let res = caller_ctx.register(&iface, &pairs);
                cbor_wire::encode_u64_result(&res)
            }
            "unregister" => {
                let reg_id = cbor_wire::decode_unregister_args(&call.payload)?;
                let res = caller_ctx.unregister(reg_id);
                cbor_wire::encode_unit_result(&res)
            }
            "lookup-one" => {
                let (req, selector, mode_opt) = cbor_wire::decode_lookup_args(&call.payload)?;
                let mode = match mode_opt.as_deref() {
                    None | Some("rebindable") => Ok(BindMode::Rebindable),
                    Some("sticky") => Ok(BindMode::Sticky),
                    Some(other) => Err(ZpfError::new(
                        ErrorCode::InvalidArgument,
                        format!("未知的绑定模式 `{other}`（支持 rebindable、sticky）"),
                    )),
                };
                let res = mode.and_then(|m| {
                    caller_ctx
                        .lookup_one(&req, selector.as_deref(), m)
                        .map(|sr| sr.0)
                });
                cbor_wire::encode_u64_result(&res)
            }
            "lookup-all" => {
                let (req, selector, _) = cbor_wire::decode_lookup_args(&call.payload)?;
                let res = caller_ctx
                    .lookup_all(&req, selector.as_deref())
                    .and_then(|set| {
                        let token = self.next_set_token.fetch_add(1, Ordering::Relaxed);
                        self.sets
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .insert(token, set);
                        match inner.router().register_anonymous_for_owner(
                            &reg_slot,
                            caller_ctx.instance_id(),
                            token,
                        ) {
                            Ok(h) => Ok(h),
                            Err(e) => {
                                self.sets
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .remove(&token);
                                Err(e)
                            }
                        }
                    });
                cbor_wire::encode_u64_result(&res)
            }
            "list" => {
                let req = cbor_wire::decode_interface_req_args(&call.payload)?;
                let entries: Vec<Arc<Entry>> = if req.is_empty() {
                    let all = inner.registry().list();
                    if full_visibility {
                        all
                    } else {
                        all.into_iter()
                            .filter(|e| caller_ctx.can_lookup_entry(e))
                            .collect()
                    }
                } else {
                    caller_ctx.lookup_all(&req, None)?.members()
                };
                cbor_wire::encode_capability_info_list(&entries)
            }
            other => {
                return Err(ZpfError::new(
                    ErrorCode::InvalidArgument,
                    format!("`zpf.kernel/registry` 不存在一元方法 `{other}`"),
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
        let reg_slot = inner.builtin_registry_slot()?;

        if call.object_id != 0 {
            if call.method != "watch" {
                return Err(ZpfError::new(
                    ErrorCode::InvalidArgument,
                    format!("ServiceSet 对象不支持流方法 `{}`", call.method),
                ));
            }
            cbor_wire::decode_empty_args(&call.payload)?;
            let set = self.get_set(call.object_id)?;
            let mut watch = set.watch();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        ev = watch.next() => match ev {
                            Some(event) => {
                                let bytes = cbor_wire::encode_capability_event(&event);
                                if end.tx.send(Frame::Data(bytes)).await.is_err() {
                                    break;
                                }
                            }
                            None => {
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
            return Ok(());
        }

        match call.method.as_str() {
            "watch" => {
                let (caller_ctx, full_visibility) =
                    inner.caller_host_ctx(call.meta.caller.as_ref())?;
                let req = cbor_wire::decode_interface_req_args(&call.payload)?;
                if req.is_empty() {
                    let mut rx = inner.registry().watch();
                    tokio::spawn(async move {
                        loop {
                            tokio::select! {
                                biased;
                                ev = rx.recv() => match ev {
                                    Ok(event) => {
                                        let entry = match &event {
                                            crate::registry::RegistryEvent::Added(e)
                                            | crate::registry::RegistryEvent::Removed(e) => e,
                                        };
                                        if full_visibility || caller_ctx.can_lookup_entry(entry) {
                                            let bytes = cbor_wire::encode_capability_event(&event);
                                            if end.tx.send(Frame::Data(bytes)).await.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                    Err(RecvError::Lagged(missed)) => {
                                        tracing::warn!("registry.watch 订阅滞后，跳过 {missed} 条事件");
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
                } else {
                    let set = caller_ctx.lookup_all(&req, None)?;
                    let mut watch = set.watch();
                    tokio::spawn(async move {
                        loop {
                            tokio::select! {
                                biased;
                                ev = watch.next() => match ev {
                                    Some(event) => {
                                        let bytes = cbor_wire::encode_capability_event(&event);
                                        if end.tx.send(Frame::Data(bytes)).await.is_err() {
                                            break;
                                        }
                                    }
                                    None => {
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
                }
                Ok(())
            }
            "watch-handle" => {
                cbor_wire::decode_empty_args(&call.payload)?;
                if call.handles.len() != 1 {
                    return Err(ZpfError::new(
                        ErrorCode::InvalidArgument,
                        format!(
                            "`watch-handle` 必须通过 borrow 携带恰好 1 个目标句柄，实际收到 {} 个",
                            call.handles.len()
                        ),
                    ));
                }
                let borrowed = call.handles[0];
                let token_res = inner.router().invalidation_token(reg_slot.id(), borrowed);
                // 立即释放本端借入的临时句柄，避免在等待期间人为延长匿名对象的引用计数
                let _ = inner.router().release(reg_slot.id(), borrowed);
                let token = token_res?;
                tokio::spawn(async move {
                    tokio::select! {
                        biased;
                        () = token.cancelled() => {
                            if end.tx.send(Frame::Data(cbor_wire::encode_handle_invalidated())).await.is_ok() {
                                let _ = end.tx.send(Frame::End).await;
                            }
                        }
                        inbound = end.rx.recv() => {
                            let _ = inbound;
                        }
                    }
                });
                Ok(())
            }
            other => Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                format!("`zpf.kernel/registry` 不存在流方法 `{other}`"),
            )),
        }
    }
}
