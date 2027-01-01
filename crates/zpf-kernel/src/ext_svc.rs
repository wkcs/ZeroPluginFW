//! 内核内置系统能力 `zpf.kernel/ext@2.0.0` 服务实例实现（ADR-022）。
//!
//! 承载 `zpf:kernel/ext@2.0.0` 全部 10 个一元方法与 1 个流方法：
//! - 一元方法：`declare-point`、`subscribe`、`unsubscribe`、`fire`、
//!   `declare-extension-point`、`contribute`、`withdraw`、
//!   `list-points`、`list-subscriptions`、`list-contributions`；
//! - 流方法：`watch(prefix)`（推送确定性 CBOR 编码的 `ext-event` 帧）。

#[cfg(test)]
use std::collections::HashMap;
#[cfg(test)]
use std::sync::OnceLock;
use std::sync::{Arc, Weak};

use async_trait::async_trait;
use bytes::Bytes;

use crate::cbor_wire::{self, WireContributionInfo, WireSubscriptionInfo};
use crate::error::{ErrorCode, Result, ZpfError};
use crate::ext::{ExtRegistry, FireContext, HookPointSpec, SubscriptionSpec};
use crate::grants::KernelPermissions;
use crate::ids::PluginId;
use crate::instance::{Call, Codec, Instance, Reply};
use crate::kernel::KernelInnerHandle;
use crate::router::{Caller, Router};
use crate::scope::{ScopeId, ScopeTree};
use crate::slot::{InstanceId, InstanceSlot};
use crate::stream::{Frame, StreamEnd};

#[cfg(test)]
pub(crate) struct DirectCallerInfo {
    pub(crate) slot: Arc<InstanceSlot>,
    pub(crate) perms: KernelPermissions,
    pub(crate) is_kernel_internal: bool,
}

enum ExtBackend {
    Kernel(Weak<KernelInnerHandle>),
    #[cfg(test)]
    Direct {
        ext: Arc<ExtRegistry>,
        scopes: Arc<ScopeTree>,
        router: Arc<Router>,
        ext_slot: Arc<OnceLock<Arc<InstanceSlot>>>,
        scope_slot: Arc<OnceLock<Arc<InstanceSlot>>>,
        callers: HashMap<PluginId, DirectCallerInfo>,
    },
}

/// 内核内置 `zpf.kernel/ext@2.0.0` 服务实例。
#[allow(dead_code)] // 完整内核启动挂载留给 Task 7
pub(crate) struct ExtSystemService {
    backend: ExtBackend,
}

struct ExtServiceDeps {
    ext: Arc<ExtRegistry>,
    scopes: Arc<ScopeTree>,
    router: Arc<Router>,
    ext_slot: Arc<InstanceSlot>,
    scope_slot: Option<Arc<InstanceSlot>>,
}

struct ResolvedCaller {
    caller: Caller,
    perms: KernelPermissions,
    is_kernel_internal: bool,
    slot: Option<Arc<InstanceSlot>>,
}

impl ExtSystemService {
    #[allow(dead_code)] // 供 Task 7 挂载使用
    pub(crate) fn new(inner: Weak<KernelInnerHandle>) -> Self {
        Self {
            backend: ExtBackend::Kernel(inner),
        }
    }

    #[cfg(test)]
    pub(crate) fn new_direct(
        ext: Arc<ExtRegistry>,
        scopes: Arc<ScopeTree>,
        router: Arc<Router>,
        ext_slot: Arc<OnceLock<Arc<InstanceSlot>>>,
        scope_slot: Arc<OnceLock<Arc<InstanceSlot>>>,
        callers: HashMap<PluginId, DirectCallerInfo>,
    ) -> Self {
        Self {
            backend: ExtBackend::Direct {
                ext,
                scopes,
                router,
                ext_slot,
                scope_slot,
                callers,
            },
        }
    }

    fn resolve_deps(&self) -> Result<ExtServiceDeps> {
        match &self.backend {
            ExtBackend::Kernel(weak) => {
                let inner = weak
                    .upgrade()
                    .ok_or_else(|| ZpfError::new(ErrorCode::Unavailable, "内核已关闭"))?;
                Ok(ExtServiceDeps {
                    ext: inner.ext().clone(),
                    scopes: inner.scopes().clone(),
                    router: inner.router().clone(),
                    ext_slot: inner.builtin_ext_slot()?,
                    scope_slot: inner.builtin_scope_slot().ok(),
                })
            }
            #[cfg(test)]
            ExtBackend::Direct {
                ext,
                scopes,
                router,
                ext_slot,
                scope_slot,
                ..
            } => {
                let es = ext_slot.get().cloned().ok_or_else(|| {
                    ZpfError::new(ErrorCode::Internal, "内置 ext 服务槽位未初始化")
                })?;
                Ok(ExtServiceDeps {
                    ext: ext.clone(),
                    scopes: scopes.clone(),
                    router: router.clone(),
                    ext_slot: es,
                    scope_slot: scope_slot.get().cloned(),
                })
            }
        }
    }

    fn resolve_caller(&self, caller: Option<&PluginId>) -> Result<ResolvedCaller> {
        match &self.backend {
            ExtBackend::Kernel(weak) => {
                let inner = weak
                    .upgrade()
                    .ok_or_else(|| ZpfError::new(ErrorCode::Unavailable, "内核已关闭"))?;
                let (c, perms, is_kernel_internal) = inner.caller_ext_context(caller)?;
                let slot = inner.node_slot_by_instance(c.instance);
                Ok(ResolvedCaller {
                    caller: c,
                    perms,
                    is_kernel_internal,
                    slot,
                })
            }
            #[cfg(test)]
            ExtBackend::Direct { callers, .. } => {
                let Some(pid) = caller else {
                    return Err(ZpfError::new(
                        ErrorCode::PermissionDenied,
                        "调用缺少可信的调用方身份标识",
                    ));
                };
                let Some(info) = callers.get(pid) else {
                    return Err(ZpfError::new(
                        ErrorCode::Unavailable,
                        format!("调用方插件 `{pid}` 当前不存在或已退役"),
                    ));
                };
                Ok(ResolvedCaller {
                    caller: Caller {
                        plugin: pid.clone(),
                        instance: info.slot.id(),
                    },
                    perms: info.perms.clone(),
                    is_kernel_internal: info.is_kernel_internal,
                    slot: Some(info.slot.clone()),
                })
            }
        }
    }

    fn resolve_scope(
        deps: &ExtServiceDeps,
        caller_inst: InstanceId,
        call_handles: &[u64],
        handle_index: Option<u32>,
    ) -> Result<ScopeId> {
        let Some(idx) = handle_index else {
            return Ok(deps.scopes.root_of(caller_inst));
        };
        let Some(&borrowed_handle) = call_handles.get(idx as usize) else {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                format!(
                    "作用域句柄下标 {idx} 超出请求携带的句柄数量 {}",
                    call_handles.len()
                ),
            ));
        };
        let scope_slot = deps
            .scope_slot
            .as_ref()
            .ok_or_else(|| ZpfError::new(ErrorCode::Internal, "内置 scope 服务槽位未初始化"))?;
        let raw_token = deps.router.resolve_borrowed_anonymous_token(
            deps.ext_slot.id(),
            borrowed_handle,
            scope_slot.id(),
        )?;
        let scope_id = ScopeId(raw_token);
        deps.scopes.verify_owner(scope_id, caller_inst)?;
        Ok(scope_id)
    }
}

#[async_trait]
impl Instance for ExtSystemService {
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
        if call.object_id != 0 {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                format!(
                    "`zpf.kernel/ext` 不支持匿名对象调用（object_id = {}）",
                    call.object_id
                ),
            ));
        }

        let deps = self.resolve_deps()?;
        let rc = self.resolve_caller(call.meta.caller.as_ref())?;

        let payload = match call.method.as_str() {
            "declare-point" => {
                let (wire_point, scope_idx) = cbor_wire::decode_declare_point_args(&call.payload)?;
                let res = Self::resolve_scope(&deps, rc.caller.instance, &call.handles, scope_idx)
                    .and_then(|scope_id| {
                        deps.ext.declare_point(
                            &rc.caller,
                            scope_id,
                            HookPointSpec::from_wire(wire_point),
                            rc.is_kernel_internal,
                            &rc.perms,
                        )
                    });
                cbor_wire::encode_unit_result(&res)
            }
            "subscribe" => {
                let (wire_sub, scope_idx) = cbor_wire::decode_subscribe_args(&call.payload)?;
                let res = Self::resolve_scope(&deps, rc.caller.instance, &call.handles, scope_idx)
                    .and_then(|scope_id| {
                        let slot = rc.slot.ok_or_else(|| {
                            ZpfError::new(
                                ErrorCode::Unavailable,
                                format!(
                                    "调用方 `{}` 无可用的运行中插件槽位，不能订阅 Hook",
                                    rc.caller.plugin
                                ),
                            )
                        })?;
                        deps.ext.subscribe_slot(
                            &rc.caller,
                            scope_id,
                            slot,
                            SubscriptionSpec::from_wire(wire_sub),
                            rc.is_kernel_internal,
                            &rc.perms,
                        )
                    });
                cbor_wire::encode_u64_result(&res)
            }
            "unsubscribe" => {
                let id = cbor_wire::decode_id_args(&call.payload)?;
                let res = deps.ext.unsubscribe(rc.caller.instance, id);
                cbor_wire::encode_unit_result(&res)
            }
            "fire" => {
                let (point, payload, wire_ctx) = cbor_wire::decode_fire_args(&call.payload)?;
                // `Router::finish_prepare` 已将 caller.plugin 追加至入站 `origin` 末尾；
                // 下发给 `invoke_slot` 时会再次追加，此处剥离末尾同一调用方避免重复计数。
                let mut origin = call.meta.origin;
                if origin.last() == Some(&rc.caller.plugin) {
                    origin.pop();
                }
                let res = deps
                    .ext
                    .fire(
                        &rc.caller,
                        &rc.perms,
                        rc.is_kernel_internal,
                        &point,
                        payload.to_vec(),
                        FireContext::from_wire(wire_ctx),
                        origin,
                        call.meta.traceparent,
                        call.meta.deadline,
                    )
                    .await
                    .map(|outcome| outcome.to_wire());
                cbor_wire::encode_hook_outcome_result(&res)
            }
            "declare-extension-point" => {
                let (id, schema, doc, scope_idx) =
                    cbor_wire::decode_declare_extension_point_args(&call.payload)?;
                let res = Self::resolve_scope(&deps, rc.caller.instance, &call.handles, scope_idx)
                    .and_then(|scope_id| {
                        deps.ext.declare_extension_point(
                            &rc.caller,
                            scope_id,
                            id,
                            schema,
                            doc,
                            rc.is_kernel_internal,
                            &rc.perms,
                        )
                    });
                cbor_wire::encode_unit_result(&res)
            }
            "contribute" => {
                let (point, descriptor, scope_idx) =
                    cbor_wire::decode_contribute_args(&call.payload)?;
                let res = Self::resolve_scope(&deps, rc.caller.instance, &call.handles, scope_idx)
                    .and_then(|scope_id| {
                        deps.ext
                            .contribute(&rc.caller, scope_id, &point, descriptor.to_vec())
                    });
                cbor_wire::encode_u64_result(&res)
            }
            "withdraw" => {
                let id = cbor_wire::decode_id_args(&call.payload)?;
                let res = deps.ext.withdraw(rc.caller.instance, id);
                cbor_wire::encode_unit_result(&res)
            }
            "list-points" => {
                let prefix = cbor_wire::decode_opt_prefix_args(&call.payload)?;
                let list: Vec<_> = deps
                    .ext
                    .list_points(prefix.as_deref())
                    .into_iter()
                    .map(|p| p.to_wire())
                    .collect();
                cbor_wire::encode_hook_point_list(&list)
            }
            "list-subscriptions" => {
                let point = cbor_wire::decode_point_args(&call.payload)?;
                let list: Vec<WireSubscriptionInfo> = deps
                    .ext
                    .list_subscriptions(&point)
                    .into_iter()
                    .map(|info| WireSubscriptionInfo {
                        id: info.id,
                        subscriber: info.subscriber,
                        sub: info.sub.to_wire(),
                        dormant: info.dormant,
                    })
                    .collect();
                cbor_wire::encode_subscription_info_list(&list)
            }
            "list-contributions" => {
                let point = cbor_wire::decode_point_args(&call.payload)?;
                let list: Vec<WireContributionInfo> = deps
                    .ext
                    .list_contributions(&point)
                    .into_iter()
                    .map(|info| WireContributionInfo {
                        id: info.id,
                        owner: info.owner,
                        point: info.point,
                        descriptor: Bytes::from(info.descriptor),
                    })
                    .collect();
                cbor_wire::encode_contribution_info_list(&list)
            }
            other => {
                return Err(ZpfError::new(
                    ErrorCode::InvalidArgument,
                    format!("`zpf.kernel/ext` 不存在一元方法 `{other}`"),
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
        if call.object_id != 0 {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                format!(
                    "`zpf.kernel/ext` 不支持匿名对象流调用（object_id = {}）",
                    call.object_id
                ),
            ));
        }
        if call.method != "watch" {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                format!("`zpf.kernel/ext` 不支持流方法 `{}`", call.method),
            ));
        }

        let deps = self.resolve_deps()?;
        let _rc = self.resolve_caller(call.meta.caller.as_ref())?;
        let prefix = cbor_wire::decode_opt_prefix_args(&call.payload)?;
        let mut watch = deps.ext.watch(prefix);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    inbound = end.rx.recv() => {
                        if matches!(inbound, None | Some(Frame::End) | Some(Frame::Error(_))) {
                            break;
                        }
                    }
                    ev = watch.next() => match ev {
                        Some(event) => {
                            let wire_ev = event.to_wire();
                            let bytes = cbor_wire::encode_ext_event(&wire_ev);
                            if end.tx.send(Frame::Data(bytes)).await.is_err() {
                                break;
                            }
                        }
                        None => {
                            let _ = end.tx.send(Frame::End).await;
                            break;
                        }
                    },
                }
            }
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use ciborium::value::Value as CValue;
    use tokio::sync::mpsc;

    use super::*;
    use crate::cbor_wire::{
        self, WireDecision, WireDecisionOutcome, WireFailPolicy, WireFireContext, WireHookMode,
        WireHookOutcome, WireHookPoint, WireSubscription,
    };
    use crate::grants::HookPermissions;
    use crate::ids::{InterfaceId, InterfaceReq};
    use crate::instance::{Codec, Metadata};
    use crate::registry::{Query, Registry};
    use crate::router::{BindMode, Caller, HandleArg, InvokeOpts};
    use crate::scope_svc::ScopeSystemService;
    use crate::selector::Selector;
    use crate::slot::{InstanceId, PluginLimits};
    use crate::stream::{Frame, StreamLimits};
    use crate::testutil::{plugin_id, MockInstance};

    struct BobHookInstance {
        hook_calls: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl Instance for BobHookInstance {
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
            assert_eq!(call.method, "zpf-hook-handle");
            self.hook_calls.fetch_add(1, Ordering::SeqCst);
            let (point, handler, payload, _ctx) =
                cbor_wire::decode_hook_handle_args(&call.payload)?;
            assert_eq!(point, "alice.tool.before");
            assert_eq!(handler, "bob-guard");
            let out = WireHookOutcome {
                decision: Some(WireDecisionOutcome {
                    kind: WireDecision::Ask,
                    reason: Some("bob 要求确认".into()),
                }),
                replace: None,
                patch: None,
                updated_input: Some(payload),
                context: vec![Bytes::from_static(b"from-bob")],
                halt: None,
                message: Some("checked".into()),
            };
            Ok(Reply {
                payload: cbor_wire::encode_hook_outcome_result(&Ok(out)),
                codec: Codec::Cbor,
                handles: Vec::new(),
            })
        }
        async fn open_stream(&self, _call: Call, _end: StreamEnd) -> Result<()> {
            Err(ZpfError::new(ErrorCode::InvalidArgument, "不支持流"))
        }
    }

    struct TestEnv {
        scopes: Arc<ScopeTree>,
        router: Arc<Router>,
        ext_slot: Arc<InstanceSlot>,
        scope_slot: Arc<InstanceSlot>,
        alice_caller: Caller,
        alice_ext_handle: u64,
        alice_scope_svc_handle: u64,
        bob_caller: Caller,
        bob_ext_handle: u64,
        bob_hook_calls: Arc<AtomicUsize>,
        _faults: mpsc::UnboundedReceiver<InstanceId>,
    }

    fn setup_env() -> TestEnv {
        let registry = Arc::new(Registry::new());
        let scopes = Arc::new(ScopeTree::new(registry.clone()));
        let (tx, faults) = mpsc::unbounded_channel();
        let router = Arc::new(Router::new(registry.clone(), StreamLimits::default(), tx));
        let ext = Arc::new(ExtRegistry::new(router.clone(), scopes.clone(), None));

        let alice_pid = plugin_id("alice");
        let alice_slot = InstanceSlot::with_limits(
            InstanceId::next(),
            alice_pid.clone(),
            Arc::new(MockInstance::new("alice")),
            PluginLimits {
                default_deadline: None,
                ..PluginLimits::default()
            },
        );
        router.attach_slot(&alice_slot);

        let bob_hook_calls = Arc::new(AtomicUsize::new(0));
        let bob_pid = plugin_id("bob");
        let bob_slot = InstanceSlot::with_limits(
            InstanceId::next(),
            bob_pid.clone(),
            Arc::new(BobHookInstance {
                hook_calls: bob_hook_calls.clone(),
            }),
            PluginLimits {
                default_deadline: None,
                ..PluginLimits::default()
            },
        );
        router.attach_slot(&bob_slot);

        // 内置 scope@2.0.0 服务
        let scope_slot_cell = Arc::new(OnceLock::new());
        let mut scope_callers = HashMap::new();
        scope_callers.insert(alice_pid.clone(), alice_slot.id());
        scope_callers.insert(bob_pid.clone(), bob_slot.id());
        let scope_svc = Arc::new(ScopeSystemService::new_direct(
            scopes.clone(),
            router.clone(),
            scope_slot_cell.clone(),
            scope_callers,
        ));
        let kernel_pid = PluginId {
            name: "zpf.kernel".into(),
            version: semver::Version::new(2, 0, 0),
            publisher: String::new(),
        };
        let scope_slot = InstanceSlot::with_limits(
            InstanceId::next(),
            kernel_pid.clone(),
            scope_svc,
            PluginLimits {
                default_deadline: None,
                ..PluginLimits::default()
            },
        );
        let _ = scope_slot_cell.set(scope_slot.clone());
        router.attach_slot(&scope_slot);
        router.mark_kernel_builtin(scope_slot.id());
        registry.register_builtin(
            &scope_slot,
            InterfaceId::parse("zpf.kernel/scope@2.0.0").unwrap(),
        );

        // 内置 ext@2.0.0 服务
        let ext_slot_cell = Arc::new(OnceLock::new());
        let mut ext_callers = HashMap::new();
        ext_callers.insert(
            alice_pid.clone(),
            DirectCallerInfo {
                slot: alice_slot.clone(),
                perms: KernelPermissions {
                    hooks: HookPermissions {
                        declare: vec!["other.>".into(), "legacy:tool".into()],
                        fire: vec!["alice.>".into()],
                        observe: vec!["*".into()],
                        ..Default::default()
                    },
                    ..Default::default()
                },
                is_kernel_internal: false,
            },
        );
        ext_callers.insert(
            bob_pid.clone(),
            DirectCallerInfo {
                slot: bob_slot.clone(),
                perms: KernelPermissions {
                    hooks: HookPermissions {
                        gate: vec!["alice.>".into()],
                        ..Default::default()
                    },
                    ..Default::default()
                },
                is_kernel_internal: false,
            },
        );
        let ext_svc = Arc::new(ExtSystemService::new_direct(
            ext,
            scopes.clone(),
            router.clone(),
            ext_slot_cell.clone(),
            scope_slot_cell,
            ext_callers,
        ));
        let ext_slot = InstanceSlot::with_limits(
            InstanceId::next(),
            kernel_pid,
            ext_svc,
            PluginLimits {
                default_deadline: None,
                ..PluginLimits::default()
            },
        );
        let _ = ext_slot_cell.set(ext_slot.clone());
        router.attach_slot(&ext_slot);
        router.mark_kernel_builtin(ext_slot.id());
        registry.register_builtin(
            &ext_slot,
            InterfaceId::parse("zpf.kernel/ext@2.0.0").unwrap(),
        );

        let alice_caller = Caller {
            plugin: alice_pid,
            instance: alice_slot.id(),
        };
        let bob_caller = Caller {
            plugin: bob_pid,
            instance: bob_slot.id(),
        };
        let ext_q = Query {
            publisher: String::new(),
            req: InterfaceReq::parse("zpf.kernel/ext@^2").unwrap(),
            selector: Selector::parse("").unwrap(),
        };
        let scope_q = Query {
            publisher: String::new(),
            req: InterfaceReq::parse("zpf.kernel/scope@^2").unwrap(),
            selector: Selector::parse("").unwrap(),
        };
        let alice_ext_handle = router
            .bind(&alice_caller, ext_q.clone(), BindMode::Rebindable)
            .unwrap();
        let alice_scope_svc_handle = router
            .bind(&alice_caller, scope_q, BindMode::Rebindable)
            .unwrap();
        let bob_ext_handle = router
            .bind(&bob_caller, ext_q, BindMode::Rebindable)
            .unwrap();

        TestEnv {
            scopes,
            router,
            ext_slot,
            scope_slot,
            alice_caller,
            alice_ext_handle,
            alice_scope_svc_handle,
            bob_caller,
            bob_ext_handle,
            bob_hook_calls,
            _faults: faults,
        }
    }

    fn decode_unit_result(bytes: &[u8]) -> std::result::Result<(), ErrorCode> {
        let fields = cbor_wire::parse_cbor_map(bytes).unwrap();
        assert_eq!(fields.len(), 1);
        match fields[0].0.as_str() {
            "ok" => Ok(()),
            "err" => Err(cbor_wire::decode_kernel_error_value(&fields[0].1)
                .unwrap()
                .code),
            other => panic!("未知 result 键: {other}"),
        }
    }

    fn decode_u64_result(bytes: &[u8]) -> std::result::Result<u64, ErrorCode> {
        let fields = cbor_wire::parse_cbor_map(bytes).unwrap();
        assert_eq!(fields.len(), 1);
        match fields[0].0.as_str() {
            "ok" => {
                let CValue::Integer(i) = fields[0].1 else {
                    panic!("预期 u64");
                };
                Ok(u64::try_from(i128::from(i)).unwrap())
            }
            "err" => Err(cbor_wire::decode_kernel_error_value(&fields[0].1)
                .unwrap()
                .code),
            other => panic!("未知 result 键: {other}"),
        }
    }

    fn decode_cbor_array_len(bytes: &[u8]) -> usize {
        let mut rest = bytes;
        let cv: CValue = ciborium::de::from_reader(&mut rest).unwrap();
        assert!(rest.is_empty());
        let CValue::Array(arr) = cv else {
            panic!("预期 CBOR 数组");
        };
        arr.len()
    }

    #[tokio::test]
    async fn ext_svc_full_unary_flow_and_borrow_scope_auto_cleanup() {
        let env = setup_env();

        // 1. alice 通过 scope@2.0.0 创建子作用域
        let scope_reply = env
            .router
            .invoke(
                &env.alice_caller,
                env.alice_scope_svc_handle,
                "root",
                Bytes::new(),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        let scope_h = scope_reply.handles[0];

        // 2. alice 携带 borrow<scope> 声明 Hook 点
        let point = WireHookPoint {
            id: "alice.tool.before".into(),
            mode: WireHookMode::Gate,
            payload_type: "tool-call".into(),
            matcher_field: Some("tool".into()),
            timeout_ms: Some(1000),
            fail: WireFailPolicy::Closed,
            aliases: vec!["legacy:tool".into()],
            doc: "工具执行前闸门".into(),
        };
        let decl_reply = env
            .router
            .invoke(
                &env.alice_caller,
                env.alice_ext_handle,
                "declare-point",
                cbor_wire::encode_declare_point_args(&point, Some(0)),
                Codec::Cbor,
                InvokeOpts {
                    handles: vec![HandleArg::Borrow(scope_h)],
                    ..InvokeOpts::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(decode_unit_result(&decl_reply.payload), Ok(()));

        // 3. bob 订阅 alice.tool.before（不传 scope，挂在 bob 根作用域）
        let sub = WireSubscription {
            point: "alice.tool.before".into(),
            handler: "bob-guard".into(),
            matcher: Some("^bash$".into()),
            filter: vec![("env".into(), "prod".into())],
            priority: 10,
            timeout_ms: None,
        };
        let sub_reply = env
            .router
            .invoke(
                &env.bob_caller,
                env.bob_ext_handle,
                "subscribe",
                cbor_wire::encode_subscribe_args(&sub, None),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        let sub_id = decode_u64_result(&sub_reply.payload).unwrap();
        assert!(sub_id > 0);

        // 4. list-points 与 list-subscriptions
        let pts_reply = env
            .router
            .invoke(
                &env.alice_caller,
                env.alice_ext_handle,
                "list-points",
                cbor_wire::encode_opt_prefix_args(Some("alice.")),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        assert_eq!(decode_cbor_array_len(&pts_reply.payload), 1);

        let subs_reply = env
            .router
            .invoke(
                &env.alice_caller,
                env.alice_ext_handle,
                "list-subscriptions",
                cbor_wire::encode_point_args("legacy:tool"),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        assert_eq!(decode_cbor_array_len(&subs_reply.payload), 1);

        // 5. alice 触发 fire -> 经 Router::invoke_slot 回调 bob 的 zpf-hook-handle
        let payload = cbor_wire::encode_json_value_canonical(&serde_json::json!({"tool": "bash"}));
        let fire_reply = env
            .router
            .invoke(
                &env.alice_caller,
                env.alice_ext_handle,
                "fire",
                cbor_wire::encode_fire_args(
                    "alice.tool.before",
                    &payload,
                    &WireFireContext {
                        attrs: vec![("env".into(), "prod".into())],
                        await_observers: false,
                    },
                ),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        let outcome = cbor_wire::decode_hook_outcome_result(&fire_reply.payload)
            .unwrap()
            .unwrap();
        assert_eq!(
            outcome.decision.as_ref().map(|d| d.kind),
            Some(WireDecision::Ask)
        );
        assert_eq!(outcome.context, vec![Bytes::from_static(b"from-bob")]);
        assert_eq!(env.bob_hook_calls.load(Ordering::SeqCst), 1);

        // 6. declare-extension-point + contribute（均绑在 scope_h 上）+ list-contributions
        let ep_reply = env
            .router
            .invoke(
                &env.alice_caller,
                env.alice_ext_handle,
                "declare-extension-point",
                cbor_wire::encode_declare_extension_point_args(
                    "alice.tools",
                    None,
                    "工具扩展点",
                    Some(0),
                ),
                Codec::Cbor,
                InvokeOpts {
                    handles: vec![HandleArg::Borrow(scope_h)],
                    ..InvokeOpts::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(decode_unit_result(&ep_reply.payload), Ok(()));

        let contrib_reply = env
            .router
            .invoke(
                &env.alice_caller,
                env.alice_ext_handle,
                "contribute",
                cbor_wire::encode_contribute_args("alice.tools", b"desc-1", Some(0)),
                Codec::Cbor,
                InvokeOpts {
                    handles: vec![HandleArg::Borrow(scope_h)],
                    ..InvokeOpts::default()
                },
            )
            .await
            .unwrap();
        let cid = decode_u64_result(&contrib_reply.payload).unwrap();
        assert!(cid > 0);

        let contribs_reply = env
            .router
            .invoke(
                &env.alice_caller,
                env.alice_ext_handle,
                "list-contributions",
                cbor_wire::encode_point_args("alice.tools"),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        assert_eq!(decode_cbor_array_len(&contribs_reply.payload), 1);

        // 7. 跨实例 unsubscribe / withdraw 应返回 result.err(PermissionDenied)
        let bad_unsub = env
            .router
            .invoke(
                &env.alice_caller,
                env.alice_ext_handle,
                "unsubscribe",
                cbor_wire::encode_id_args(sub_id),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            decode_unit_result(&bad_unsub.payload),
            Err(ErrorCode::PermissionDenied)
        );
        let bad_withdraw = env
            .router
            .invoke(
                &env.bob_caller,
                env.bob_ext_handle,
                "withdraw",
                cbor_wire::encode_id_args(cid),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            decode_unit_result(&bad_withdraw.payload),
            Err(ErrorCode::PermissionDenied)
        );

        // bob 自己合法退订
        let ok_unsub = env
            .router
            .invoke(
                &env.bob_caller,
                env.bob_ext_handle,
                "unsubscribe",
                cbor_wire::encode_id_args(sub_id),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        assert_eq!(decode_unit_result(&ok_unsub.payload), Ok(()));

        // 8. 释放 scope_h -> 触发 $release -> 绑定其上的点与贡献自动撤销
        env.router
            .release(env.alice_caller.instance, scope_h)
            .unwrap();
        let mut cleaned = false;
        for _ in 0..40 {
            let pts = env
                .router
                .invoke(
                    &env.alice_caller,
                    env.alice_ext_handle,
                    "list-points",
                    cbor_wire::encode_opt_prefix_args(None),
                    Codec::Cbor,
                    InvokeOpts::default(),
                )
                .await
                .unwrap();
            let cs = env
                .router
                .invoke(
                    &env.alice_caller,
                    env.alice_ext_handle,
                    "list-contributions",
                    cbor_wire::encode_point_args("alice.tools"),
                    Codec::Cbor,
                    InvokeOpts::default(),
                )
                .await
                .unwrap();
            if decode_cbor_array_len(&pts.payload) == 0 && decode_cbor_array_len(&cs.payload) == 0 {
                cleaned = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(cleaned, "释放作用域句柄后应自动回收绑定的 Hook 点与贡献");
    }

    #[tokio::test]
    async fn ext_svc_rejects_foreign_or_non_scope_borrowed_handles_and_enforces_acl() {
        let env = setup_env();
        let svc = env.ext_slot.instance().unwrap();

        // 1. 传入非 scope 服务签发的普通匿名句柄作为 borrow<scope> 应被拒绝
        let fake_anon = env
            .router
            .register_anonymous(&env.alice_caller, 999)
            .unwrap();
        let pt = WireHookPoint {
            id: "alice.bad-scope".into(),
            mode: WireHookMode::Observe,
            payload_type: String::new(),
            matcher_field: None,
            timeout_ms: None,
            fail: WireFailPolicy::Open,
            aliases: Vec::new(),
            doc: String::new(),
        };
        let bad_kind = env
            .router
            .invoke(
                &env.alice_caller,
                env.alice_ext_handle,
                "declare-point",
                cbor_wire::encode_declare_point_args(&pt, Some(0)),
                Codec::Cbor,
                InvokeOpts {
                    handles: vec![HandleArg::Borrow(fake_anon)],
                    ..InvokeOpts::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            decode_unit_result(&bad_kind.payload),
            Err(ErrorCode::InvalidArgument)
        );
        env.router
            .release(env.alice_caller.instance, fake_anon)
            .unwrap();

        // 2. 越权作用域归属校验：以 bob 身份借入属于 alice 的 scope token（模拟直接调用服务层）
        let alice_root = env.scopes.root_of(env.alice_caller.instance);
        let alice_child = env
            .scopes
            .create_child(env.alice_caller.instance, alice_root, "alice-only".into())
            .unwrap();
        let borrowed_in_ext = env
            .router
            .register_owner_only_anonymous(&env.scope_slot, env.ext_slot.id(), alice_child.0)
            .unwrap();
        let bob_pt = WireHookPoint {
            id: "bob.hijack".into(),
            mode: WireHookMode::Observe,
            payload_type: String::new(),
            matcher_field: None,
            timeout_ms: None,
            fail: WireFailPolicy::Open,
            aliases: Vec::new(),
            doc: String::new(),
        };
        let cross_owner = svc
            .invoke(Call {
                method: "declare-point".into(),
                payload: cbor_wire::encode_declare_point_args(&bob_pt, Some(0)),
                codec: Codec::Cbor,
                meta: Metadata {
                    caller: Some(env.bob_caller.plugin.clone()),
                    ..Metadata::default()
                },
                handles: vec![borrowed_in_ext],
                object_id: 0,
            })
            .await
            .unwrap();
        assert_eq!(
            decode_unit_result(&cross_owner.payload),
            Err(ErrorCode::PermissionDenied)
        );
        env.router
            .release(env.ext_slot.id(), borrowed_in_ext)
            .unwrap();

        // 3. 句柄下标越界返回 result.err(InvalidArgument)
        let oob = env
            .router
            .invoke(
                &env.alice_caller,
                env.alice_ext_handle,
                "declare-point",
                cbor_wire::encode_declare_point_args(&pt, Some(2)),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            decode_unit_result(&oob.payload),
            Err(ErrorCode::InvalidArgument)
        );

        // 4. bob 无权限声明外部命名空间 Hook 点与扩展点均返回 result.err(PermissionDenied)
        let foreign_decl = env
            .router
            .invoke(
                &env.bob_caller,
                env.bob_ext_handle,
                "declare-point",
                cbor_wire::encode_declare_point_args(&pt, None),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            decode_unit_result(&foreign_decl.payload),
            Err(ErrorCode::PermissionDenied)
        );
        let foreign_ep = env
            .router
            .invoke(
                &env.bob_caller,
                env.bob_ext_handle,
                "declare-extension-point",
                cbor_wire::encode_declare_extension_point_args("alice.hijack", None, "", None),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            decode_unit_result(&foreign_ep.payload),
            Err(ErrorCode::PermissionDenied)
        );

        // 5. 未知方法与非零 object_id 返回传输层 InvalidArgument
        let bad_method = env
            .router
            .invoke(
                &env.alice_caller,
                env.alice_ext_handle,
                "no-such-method",
                Bytes::new(),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(bad_method.code, ErrorCode::InvalidArgument);

        let bad_obj = svc
            .invoke(Call {
                method: "list-points".into(),
                payload: Bytes::new(),
                codec: Codec::Cbor,
                meta: Metadata {
                    caller: Some(env.alice_caller.plugin.clone()),
                    ..Metadata::default()
                },
                handles: Vec::new(),
                object_id: 7,
            })
            .await
            .unwrap_err();
        assert_eq!(bad_obj.code, ErrorCode::InvalidArgument);
    }

    #[tokio::test]
    async fn ext_svc_watch_stream_filters_prefix_and_closes_cleanly() {
        let env = setup_env();
        let mut stream = env
            .router
            .open_stream(
                &env.alice_caller,
                env.alice_ext_handle,
                "watch",
                cbor_wire::encode_opt_prefix_args(Some("alice.")),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap();

        // 声明不匹配前缀的点（应被过滤）和匹配前缀的点（应推送）
        let other_pt = WireHookPoint {
            id: "other.ignored".into(),
            mode: WireHookMode::Observe,
            payload_type: String::new(),
            matcher_field: None,
            timeout_ms: None,
            fail: WireFailPolicy::Open,
            aliases: Vec::new(),
            doc: String::new(),
        };
        let alice_pt = WireHookPoint {
            id: "alice.watched".into(),
            mode: WireHookMode::Observe,
            payload_type: String::new(),
            matcher_field: None,
            timeout_ms: None,
            fail: WireFailPolicy::Open,
            aliases: Vec::new(),
            doc: "被监听点".into(),
        };
        env.router
            .invoke(
                &env.alice_caller,
                env.alice_ext_handle,
                "declare-point",
                cbor_wire::encode_declare_point_args(&other_pt, None),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        env.router
            .invoke(
                &env.alice_caller,
                env.alice_ext_handle,
                "declare-point",
                cbor_wire::encode_declare_point_args(&alice_pt, None),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap();

        let frame = tokio::time::timeout(Duration::from_secs(1), stream.rx.recv())
            .await
            .expect("应及时收到 watch 事件帧")
            .unwrap();
        let Frame::Data(bytes) = frame else {
            panic!("预期数据帧，实际是 {frame:?}");
        };
        let fields = cbor_wire::parse_cbor_map(&bytes).unwrap();
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].0, "point-declared");
        let dec = cbor_wire::decode_hook_point_value(&fields[0].1).unwrap();
        assert_eq!(dec.id, "alice.watched");

        // 消费端发送 End 关闭流
        let _ = stream.tx.send(Frame::End).await;
        drop(stream);
    }
}
