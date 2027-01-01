//! 内核内置系统能力 `zpf.kernel/scope@2.0.0` 服务实例实现（ADR-022 / F2）。
//!
//! 严格遵循 `zpf-bindgen` 对 WIT `resource` 的线上方法命名规范（`resource-name.method-name`）：
//! - `object_id == 0`：
//!   - `"root"`：在调用方实例根作用域下创建受管子作用域，签发 `owner_only` 句柄并返回 `Tag(40101, 0)`；
//! - `object_id != 0`（`token = ScopeId(call.object_id)`）：
//!   - `"$release"`：幂等销毁作用域子树（无需 `meta.caller`，由 `AnonGuard::drop` 触发）；
//!   - `"scope.child"`：校验归属并创建子作用域，签发新的 `owner_only` 句柄；
//!   - `"scope.id"`：校验归属并返回 `u64` 作用域编号；
//!   - `"scope.label"`：校验归属并返回作用域标签文本；
//!   - `"scope.bind-registration"`：绑定本实例已注册的能力编号，返回 `result<_, kernel-error>`。

#[cfg(test)]
use std::collections::HashMap;
#[cfg(test)]
use std::sync::OnceLock;
use std::sync::{Arc, Weak};

use async_trait::async_trait;
use bytes::Bytes;

use crate::cbor_wire;
use crate::error::{ErrorCode, Result, ZpfError};
use crate::ids::PluginId;
use crate::instance::{Call, Codec, Instance, Reply};
use crate::kernel::KernelInnerHandle;
use crate::router::{Router, RELEASE_METHOD};
use crate::scope::{ScopeId, ScopeTree};
use crate::slot::{InstanceId, InstanceSlot};
use crate::stream::StreamEnd;

enum ScopeBackend {
    Kernel(Weak<KernelInnerHandle>),
    #[cfg(test)]
    Direct {
        scopes: Arc<ScopeTree>,
        router: Arc<Router>,
        scope_slot: Arc<OnceLock<Arc<InstanceSlot>>>,
        callers: HashMap<PluginId, InstanceId>,
    },
}

/// 内核内置 `zpf.kernel/scope@2.0.0` 服务实例。
#[allow(dead_code)] // 完整内核启动挂载与生命周期接入在 Task 7 完成
pub(crate) struct ScopeSystemService {
    backend: ScopeBackend,
}

impl ScopeSystemService {
    #[allow(dead_code)] // 供 Task 7 挂载使用
    pub(crate) fn new(inner: Weak<KernelInnerHandle>) -> Self {
        Self {
            backend: ScopeBackend::Kernel(inner),
        }
    }

    #[cfg(test)]
    pub(crate) fn new_direct(
        scopes: Arc<ScopeTree>,
        router: Arc<Router>,
        scope_slot: Arc<OnceLock<Arc<InstanceSlot>>>,
        callers: HashMap<PluginId, InstanceId>,
    ) -> Self {
        Self {
            backend: ScopeBackend::Direct {
                scopes,
                router,
                scope_slot,
                callers,
            },
        }
    }

    fn resolve_deps(&self) -> Result<(Arc<ScopeTree>, Arc<Router>, Arc<InstanceSlot>)> {
        match &self.backend {
            ScopeBackend::Kernel(weak) => {
                let inner = weak
                    .upgrade()
                    .ok_or_else(|| ZpfError::new(ErrorCode::Unavailable, "内核已关闭"))?;
                Ok((
                    inner.scopes().clone(),
                    inner.router().clone(),
                    inner.builtin_scope_slot()?,
                ))
            }
            #[cfg(test)]
            ScopeBackend::Direct {
                scopes,
                router,
                scope_slot,
                ..
            } => {
                let slot = scope_slot.get().cloned().ok_or_else(|| {
                    ZpfError::new(ErrorCode::Internal, "内置 scope 服务槽位未初始化")
                })?;
                Ok((scopes.clone(), router.clone(), slot))
            }
        }
    }

    fn resolve_caller_instance(&self, caller: Option<&PluginId>) -> Result<InstanceId> {
        match &self.backend {
            ScopeBackend::Kernel(weak) => {
                let inner = weak
                    .upgrade()
                    .ok_or_else(|| ZpfError::new(ErrorCode::Unavailable, "内核已关闭"))?;
                Ok(inner.caller_host_ctx(caller)?.0.instance_id())
            }
            #[cfg(test)]
            ScopeBackend::Direct { callers, .. } => {
                let Some(pid) = caller else {
                    return Err(ZpfError::new(
                        ErrorCode::PermissionDenied,
                        "调用缺少可信的调用方身份标识",
                    ));
                };
                callers.get(pid).copied().ok_or_else(|| {
                    ZpfError::new(
                        ErrorCode::Unavailable,
                        format!("调用方插件 `{pid}` 当前不存在或已退役"),
                    )
                })
            }
        }
    }

    fn issue_scope_handle(
        scopes: &ScopeTree,
        router: &Router,
        scope_slot: &Arc<InstanceSlot>,
        child: ScopeId,
    ) -> Result<Reply> {
        let handle =
            match router.register_owner_only_anonymous(scope_slot, scope_slot.id(), child.0) {
                Ok(h) => h,
                Err(err) => {
                    scopes.dispose_scope(child);
                    return Err(err);
                }
            };
        Ok(Reply {
            payload: cbor_wire::encode_handle_slot(0),
            codec: Codec::Cbor,
            handles: vec![handle],
        })
    }
}

#[async_trait]
impl Instance for ScopeSystemService {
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
        let (scopes, router, scope_slot) = self.resolve_deps()?;

        // `$release` 由 `AnonGuard::drop` 在无 `meta.caller` 的内核上下文中触发，必须在校验 caller 之前处理
        if call.object_id != 0 && call.method == RELEASE_METHOD {
            scopes.dispose_scope(ScopeId(call.object_id));
            return Ok(Reply {
                payload: Bytes::new(),
                codec: Codec::Raw,
                handles: Vec::new(),
            });
        }

        let caller_inst = self.resolve_caller_instance(call.meta.caller.as_ref())?;

        if call.object_id == 0 {
            return match call.method.as_str() {
                "root" => {
                    let label = cbor_wire::decode_scope_root_args(&call.payload)?;
                    let root = scopes.root_of(caller_inst);
                    let child = scopes.create_child(
                        caller_inst,
                        root,
                        label.unwrap_or_else(|| "root".into()),
                    )?;
                    Self::issue_scope_handle(&scopes, &router, &scope_slot, child)
                }
                other => Err(ZpfError::new(
                    ErrorCode::InvalidArgument,
                    format!("`zpf.kernel/scope` 不存在一元方法 `{other}`"),
                )),
            };
        }

        let token = ScopeId(call.object_id);
        match call.method.as_str() {
            "scope.child" => {
                let label = cbor_wire::decode_scope_child_args(&call.payload)?;
                let child = scopes.create_child(caller_inst, token, label)?;
                Self::issue_scope_handle(&scopes, &router, &scope_slot, child)
            }
            "scope.id" => {
                cbor_wire::decode_empty_args(&call.payload)?;
                scopes.verify_owner(token, caller_inst)?;
                Ok(Reply {
                    payload: cbor_wire::encode_u64_val(token.0),
                    codec: Codec::Cbor,
                    handles: Vec::new(),
                })
            }
            "scope.label" => {
                cbor_wire::decode_empty_args(&call.payload)?;
                let label = scopes.label_of(token, caller_inst)?;
                Ok(Reply {
                    payload: cbor_wire::encode_text_val(&label),
                    codec: Codec::Cbor,
                    handles: Vec::new(),
                })
            }
            "scope.bind-registration" => {
                let reg_id = cbor_wire::decode_scope_bind_registration_args(&call.payload)?;
                let res = scopes.bind_registration(token, caller_inst, reg_id);
                Ok(Reply {
                    payload: cbor_wire::encode_unit_result(&res),
                    codec: Codec::Cbor,
                    handles: Vec::new(),
                })
            }
            other => Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                format!("`zpf.kernel/scope` 资源对象不支持一元方法 `{other}`"),
            )),
        }
    }

    async fn open_stream(&self, call: Call, _end: StreamEnd) -> Result<()> {
        Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("`zpf.kernel/scope` 不支持流方法 `{}`", call.method),
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use ciborium::value::Value as CValue;
    use tokio::sync::mpsc;

    use super::*;
    use crate::ids::{InterfaceId, InterfaceReq};
    use crate::instance::Metadata;
    use crate::registry::{Query, Registry};
    use crate::router::{Caller, HandleArg, InvokeOpts};
    use crate::selector::Selector;
    use crate::slot::PluginLimits;
    use crate::stream::StreamLimits;
    use crate::testutil::{fp, mock_slot, plugin_id};

    struct TestEnv {
        registry: Arc<Registry>,
        scopes: Arc<ScopeTree>,
        router: Arc<Router>,
        scope_slot: Arc<InstanceSlot>,
        alice_caller: Caller,
        alice_slot: Arc<InstanceSlot>,
        bob_caller: Caller,
        bob_slot: Arc<InstanceSlot>,
        _faults: mpsc::UnboundedReceiver<InstanceId>,
    }

    fn setup_env() -> TestEnv {
        let registry = Arc::new(Registry::new());
        let scopes = Arc::new(ScopeTree::new(registry.clone()));
        let (tx, faults) = mpsc::unbounded_channel();
        let router = Arc::new(Router::new(registry.clone(), StreamLimits::default(), tx));

        let (_ma, alice_slot) = mock_slot("alice");
        let (_mb, bob_slot) = mock_slot("bob");
        router.attach_slot(&alice_slot);
        router.attach_slot(&bob_slot);

        let slot_cell = Arc::new(OnceLock::new());
        let mut callers = HashMap::new();
        callers.insert(alice_slot.plugin().clone(), alice_slot.id());
        callers.insert(bob_slot.plugin().clone(), bob_slot.id());

        let svc = Arc::new(ScopeSystemService::new_direct(
            scopes.clone(),
            router.clone(),
            slot_cell.clone(),
            callers,
        ));
        let svc_id = PluginId {
            name: "zpf.kernel".into(),
            version: semver::Version::new(2, 0, 0),
            publisher: String::new(),
        };
        let scope_slot =
            InstanceSlot::with_limits(InstanceId::next(), svc_id, svc, PluginLimits::default());
        let _ = slot_cell.set(scope_slot.clone());
        router.attach_slot(&scope_slot);
        router.mark_kernel_builtin(scope_slot.id());

        let alice_caller = Caller {
            plugin: alice_slot.plugin().clone(),
            instance: alice_slot.id(),
        };
        let bob_caller = Caller {
            plugin: bob_slot.plugin().clone(),
            instance: bob_slot.id(),
        };
        TestEnv {
            registry,
            scopes,
            router,
            scope_slot,
            alice_caller,
            alice_slot,
            bob_caller,
            bob_slot,
            _faults: faults,
        }
    }

    fn decode_u64_payload(bytes: &[u8]) -> u64 {
        let mut rest = bytes;
        let cv: CValue = ciborium::de::from_reader(&mut rest).unwrap();
        assert!(rest.is_empty());
        let CValue::Integer(i) = cv else {
            panic!("预期 u64 整数，实际是 {cv:?}");
        };
        u64::try_from(i128::from(i)).unwrap()
    }

    fn decode_text_payload(bytes: &[u8]) -> String {
        let mut rest = bytes;
        let cv: CValue = ciborium::de::from_reader(&mut rest).unwrap();
        assert!(rest.is_empty());
        let CValue::Text(s) = cv else {
            panic!("预期字符串，实际是 {cv:?}");
        };
        s
    }

    fn decode_unit_result_payload(bytes: &[u8]) -> std::result::Result<(), (u32, String)> {
        let fields = cbor_wire::parse_cbor_map(bytes).unwrap();
        assert_eq!(fields.len(), 1);
        match fields[0].0.as_str() {
            "ok" => {
                assert!(matches!(fields[0].1, CValue::Null));
                Ok(())
            }
            "err" => {
                let err = cbor_wire::decode_kernel_error_value(&fields[0].1).unwrap();
                Err((err.code.as_u32(), err.message))
            }
            other => panic!("未知 result 键: {other}"),
        }
    }

    fn scope_query(req: &str) -> Query {
        Query {
            publisher: fp(),
            req: InterfaceReq::parse(req).unwrap(),
            selector: Selector::parse("").unwrap(),
        }
    }

    #[tokio::test]
    async fn root_child_id_label_bind_and_release_end_to_end() {
        let env = setup_env();
        let svc = env.scope_slot.instance().unwrap();

        // 1. 通过 Router::invoke_slot 调 root，验证签发 owner-only 句柄与 d9 9c a5 00 线编码
        let root_args = cbor_wire::sorted_map_bytes(vec![(
            cbor_wire::text_bytes("label"),
            cbor_wire::text_bytes("session-1"),
        )]);
        let root_reply = env
            .router
            .invoke_slot(
                &env.alice_caller,
                &env.scope_slot,
                "root",
                Bytes::from(root_args),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        assert_eq!(root_reply.payload.as_ref(), &[0xd9, 0x9c, 0xa5, 0x00]);
        assert_eq!(root_reply.handles.len(), 1);
        let root_handle = root_reply.handles[0];

        // owner-only 锁定校验：alice 不能 Own 转移给内置服务或普通插件，也不能 Borrow 给非内置插件 bob
        let own_err = env
            .router
            .invoke_slot(
                &env.alice_caller,
                &env.scope_slot,
                "scope.id",
                Bytes::new(),
                Codec::Cbor,
                InvokeOpts {
                    handles: vec![HandleArg::Own(root_handle)],
                    ..InvokeOpts::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(own_err.code, ErrorCode::PermissionDenied);

        let borrow_non_builtin = env
            .router
            .invoke_slot(
                &env.alice_caller,
                &env.bob_slot,
                "echo",
                Bytes::new(),
                Codec::Cbor,
                InvokeOpts {
                    handles: vec![HandleArg::Borrow(root_handle)],
                    ..InvokeOpts::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(borrow_non_builtin.code, ErrorCode::PermissionDenied);

        let root_id_reply = env
            .router
            .invoke(
                &env.alice_caller,
                root_handle,
                "scope.id",
                Bytes::new(),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        let root_scope_id = decode_u64_payload(&root_id_reply.payload);
        assert!(root_scope_id > 0);

        let root_label_reply = env
            .router
            .invoke(
                &env.alice_caller,
                root_handle,
                "scope.label",
                Bytes::new(),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        assert_eq!(decode_text_payload(&root_label_reply.payload), "session-1");

        // 2. 在 root 下创建 child 子作用域
        let child_args = cbor_wire::sorted_map_bytes(vec![(
            cbor_wire::text_bytes("label"),
            cbor_wire::text_bytes("sub-task"),
        )]);
        let child_reply = env
            .router
            .invoke(
                &env.alice_caller,
                root_handle,
                "scope.child",
                Bytes::from(child_args),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        assert_eq!(child_reply.payload.as_ref(), &[0xd9, 0x9c, 0xa5, 0x00]);
        let child_handle = child_reply.handles[0];

        let child_id = decode_u64_payload(
            &env.router
                .invoke(
                    &env.alice_caller,
                    child_handle,
                    "scope.id",
                    Bytes::new(),
                    Codec::Cbor,
                    InvokeOpts::default(),
                )
                .await
                .unwrap()
                .payload,
        );
        assert_ne!(child_id, root_scope_id);

        let child_label = decode_text_payload(
            &env.router
                .invoke(
                    &env.alice_caller,
                    child_handle,
                    "scope.label",
                    Bytes::new(),
                    Codec::Cbor,
                    InvokeOpts::default(),
                )
                .await
                .unwrap()
                .payload,
        );
        assert_eq!(child_label, "sub-task");

        // 3. bind-registration：先注册并发布能力，绑定到 child
        let reg_id = env
            .registry
            .register(
                env.alice_slot.id(),
                InterfaceId::parse("test.scopesvc/ephemeral@1.0.0").unwrap(),
                BTreeMap::new(),
            )
            .unwrap();
        env.registry.publish(&env.alice_slot);
        assert!(env
            .registry
            .lookup_one(&scope_query("test.scopesvc/ephemeral@^1"))
            .is_some());

        let bind_args = cbor_wire::sorted_map_bytes(vec![(
            cbor_wire::text_bytes("registration"),
            cbor_wire::u64_bytes(reg_id),
        )]);
        let bind_reply = env
            .router
            .invoke(
                &env.alice_caller,
                child_handle,
                "scope.bind-registration",
                Bytes::from(bind_args),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        assert_eq!(decode_unit_result_payload(&bind_reply.payload), Ok(()));

        // 绑定不存在的注册号应返回 result.err(NotFound)
        let bad_bind_args = cbor_wire::sorted_map_bytes(vec![(
            cbor_wire::text_bytes("registration"),
            cbor_wire::u64_bytes(888_888),
        )]);
        let bad_bind_reply = env
            .router
            .invoke(
                &env.alice_caller,
                child_handle,
                "scope.bind-registration",
                Bytes::from(bad_bind_args),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        let (code, _) = decode_unit_result_payload(&bad_bind_reply.payload).unwrap_err();
        assert_eq!(code, ErrorCode::NotFound.as_u32());

        // 4. 跨实例直接伪造 object_id 调用应被拒绝
        let cross_err = svc
            .invoke(Call {
                method: "scope.id".into(),
                payload: Bytes::new(),
                codec: Codec::Cbor,
                meta: Metadata {
                    caller: Some(env.bob_caller.plugin.clone()),
                    ..Metadata::default()
                },
                handles: Vec::new(),
                object_id: root_scope_id,
            })
            .await
            .unwrap_err();
        assert_eq!(cross_err.code, ErrorCode::PermissionDenied);

        // 5. 直接向服务发 $release（无 caller）应幂等销毁子树并注销绑定能力
        let log = Arc::new(Mutex::new(Vec::new()));
        let l = log.clone();
        env.scopes
            .register_cleanup(
                ScopeId(child_id),
                env.alice_slot.id(),
                Box::new(move || l.lock().unwrap().push("child-released")),
            )
            .unwrap();

        let rel_reply = svc
            .invoke(Call {
                method: RELEASE_METHOD.into(),
                payload: Bytes::new(),
                codec: Codec::Raw,
                meta: Metadata::default(),
                handles: Vec::new(),
                object_id: child_id,
            })
            .await
            .unwrap();
        assert!(rel_reply.payload.is_empty());
        assert_eq!(*log.lock().unwrap(), vec!["child-released"]);
        assert!(env
            .registry
            .lookup_one(&scope_query("test.scopesvc/ephemeral@^1"))
            .is_none());

        // 重复释放幂等
        assert!(svc
            .invoke(Call {
                method: RELEASE_METHOD.into(),
                payload: Bytes::new(),
                codec: Codec::Raw,
                meta: Metadata::default(),
                handles: Vec::new(),
                object_id: child_id,
            })
            .await
            .is_ok());

        // 6. 释放 root_handle 触发 AnonGuard::drop 真实异步 `$release` 打回 ScopeSystemService
        env.router
            .release(env.alice_slot.id(), root_handle)
            .unwrap();
        let mut disposed = false;
        for _ in 0..40 {
            if matches!(
                env.scopes
                    .verify_owner(ScopeId(root_scope_id), env.alice_slot.id()),
                Err(ref e) if e.code == ErrorCode::NotFound
            ) {
                disposed = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(
            disposed,
            "释放 root 句柄后 AnonGuard::$release 应自动销毁作用域"
        );

        let _ = env.router.release(env.alice_slot.id(), child_handle);
    }

    #[tokio::test]
    async fn root_without_label_defaults_and_rejects_unknown_methods_and_streams() {
        let env = setup_env();
        let svc = env.scope_slot.instance().unwrap();

        let root_reply = env
            .router
            .invoke_slot(
                &env.alice_caller,
                &env.scope_slot,
                "root",
                Bytes::new(),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        let h = root_reply.handles[0];
        let label = decode_text_payload(
            &env.router
                .invoke(
                    &env.alice_caller,
                    h,
                    "scope.label",
                    Bytes::new(),
                    Codec::Cbor,
                    InvokeOpts::default(),
                )
                .await
                .unwrap()
                .payload,
        );
        assert_eq!(label, "root");

        // 缺失 caller 的普通方法必须被拒绝
        let no_caller = svc
            .invoke(Call {
                method: "root".into(),
                payload: Bytes::new(),
                codec: Codec::Cbor,
                meta: Metadata::default(),
                handles: Vec::new(),
                object_id: 0,
            })
            .await
            .unwrap_err();
        assert_eq!(no_caller.code, ErrorCode::PermissionDenied);

        // 未知方法与未知流方法
        let bad_root = env
            .router
            .invoke_slot(
                &env.alice_caller,
                &env.scope_slot,
                "nope",
                Bytes::new(),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(bad_root.code, ErrorCode::InvalidArgument);

        let bad_obj = env
            .router
            .invoke(
                &env.alice_caller,
                h,
                "scope.unknown",
                Bytes::new(),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(bad_obj.code, ErrorCode::InvalidArgument);

        let bad_stream = env
            .router
            .open_stream(
                &env.alice_caller,
                h,
                "watch",
                Bytes::new(),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await;
        match bad_stream {
            Err(e) => assert_eq!(e.code, ErrorCode::InvalidArgument),
            Ok(_) => panic!("预期 `zpf.kernel/scope` 拒绝流方法"),
        }

        // 确认未注册的插件身份返回 Unavailable
        let stranger = plugin_id("stranger");
        let unknown_caller = svc
            .invoke(Call {
                method: "root".into(),
                payload: Bytes::new(),
                codec: Codec::Cbor,
                meta: Metadata {
                    caller: Some(stranger),
                    ..Metadata::default()
                },
                handles: Vec::new(),
                object_id: 0,
            })
            .await
            .unwrap_err();
        assert_eq!(unknown_caller.code, ErrorCode::Unavailable);

        let _ = env.router.release(env.alice_slot.id(), h);
    }
}
