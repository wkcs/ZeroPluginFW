//! `zpf` Wasm 组件（`zpf:guest@1`）插件侧 SDK。
//!
//! 公开类型与模块路径同 [`zpf-sdk`] 100% 对齐。Wasm 组件 crate 在 `Cargo.toml` 中通过包别名：
//!
//! ```toml
//! [dependencies]
//! zpf-codec = { path = "...", default-features = false }
//! zpf-sdk = { package = "zpf-sdk-wasm", path = "..." }
//! ```
//!
//! 即可**零改动**编译运行 `zpf bindgen --lang rust` 生成的强类型客户端、服务端 trait 与资源对象代码，
//! 并通过 [`export_wasm_plugin!`] 一行导出 `world zpf-plugin` 所需的全部入口。

pub mod backend;
#[cfg(feature = "contract")]
pub mod contract;
mod error;
pub mod ext;
pub mod guest;
mod host;
mod plugin;
pub mod runtime;
mod stream;
mod types;

pub use async_trait::async_trait;
pub use error::{Error, ErrorCode, Result};
pub use ext::{
    ContributionInfo, Decision, DecisionOutcome, ExtClient, ExtEvent, ExtWatch, FailPolicy,
    FireContext, HookDispatcher, HookMode, HookOutcome, HookPointSpec, HookRequest, ScopeHandle,
    SubscriptionInfo, SubscriptionSpec,
};
pub use host::HostContext;
pub use plugin::Plugin;
pub use stream::{StreamEnd, StreamReceiver, StreamSender};
pub use types::{
    Arg, BindMode, Call, Codec, Frame, Handle, InvokeOpts, LogLevel, Metadata, OriginEntry, Reply,
    ServiceRef,
};
pub use zpf_abi as abi;

/// 常用类型集合，`use zpf_sdk::prelude::*;` 即可。
pub mod prelude {
    pub use crate::{
        export_wasm_plugin, Arg, BindMode, Call, Codec, ContributionInfo, Decision,
        DecisionOutcome, Error, ErrorCode, ExtClient, ExtEvent, ExtWatch, FailPolicy, FireContext,
        Frame, Handle, HookMode, HookOutcome, HookPointSpec, HookRequest, HostContext, InvokeOpts,
        LogLevel, Metadata, OriginEntry, Plugin, Reply, Result, ScopeHandle, ServiceRef, StreamEnd,
        StreamReceiver, StreamSender, SubscriptionInfo, SubscriptionSpec,
    };
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use bytes::Bytes;

    use super::*;
    use crate::backend::{GuestBackend, WireOutMeta, WireReply};

    struct MockBackend {
        released: Mutex<Vec<u64>>,
        next_anon: AtomicUsize,
    }

    impl Default for MockBackend {
        fn default() -> Self {
            Self {
                released: Mutex::new(Vec::new()),
                next_anon: AtomicUsize::new(100),
            }
        }
    }

    impl GuestBackend for MockBackend {
        fn register(&self, _interface: &str, _attrs: &[(&str, &str)]) -> Result<u64> {
            Ok(1)
        }
        fn register_anonymous(&self, _token: u64) -> Result<u64> {
            Ok(self.next_anon.fetch_add(1, Ordering::SeqCst) as u64)
        }
        fn unregister(&self, _h: u64) -> Result<()> {
            Ok(())
        }
        fn lookup_one(&self, _interface_req: &str, _selector: Option<&str>) -> Result<u64> {
            Ok(42)
        }
        fn lookup_all(&self, _interface_req: &str, _selector: Option<&str>) -> Result<Vec<u64>> {
            Ok(vec![42])
        }
        fn release(&self, h: u64) {
            self.released.lock().unwrap().push(h);
        }
        fn invoke(
            &self,
            _target: u64,
            _call_id: u64,
            method: &str,
            payload: &[u8],
            codec: Codec,
            _handles: &[u64],
            _meta: Option<&WireOutMeta>,
        ) -> Result<WireReply> {
            if method == "echo" {
                Ok(WireReply {
                    payload: Bytes::copy_from_slice(payload),
                    codec,
                    handles: Vec::new(),
                })
            } else {
                Err(Error::not_found("unknown"))
            }
        }
        fn cancel(&self, _call_id: u64) {}
        fn stream_open(
            &self,
            _target: u64,
            _call_id: u64,
            _method: &str,
            _payload: &[u8],
            _codec: Codec,
            _meta: Option<&WireOutMeta>,
        ) -> Result<u64> {
            Ok(1)
        }
        fn stream_read(&self, _sid: u64) -> Result<Frame> {
            Ok(Frame::End)
        }
        fn stream_write(&self, _sid: u64, _frame: &Frame) -> Result<()> {
            Ok(())
        }
        fn stream_cancel(&self, _sid: u64) {}
        fn log(&self, _level: LogLevel, _message: &str) {}
    }

    #[test]
    fn wasm_sdk_scope_ext_client_and_hook_dispatch_unit() {
        use crate::ext::{
            Decision, DecisionOutcome, ExtEvent, FireContext, HookMode, HookOutcome, HookPointSpec,
            SubscriptionSpec, HOOK_HANDLE_METHOD,
        };
        use crate::guest::instantiate_plugin;
        use std::collections::VecDeque;
        use zpf_abi::handle::BORROW_FLAG;

        struct RecordedInvoke {
            method: String,
            handles: Vec<u64>,
            deadline_ms: Option<u64>,
        }

        struct ExtMockBackend {
            released: Mutex<Vec<u64>>,
            unregistered: Mutex<Vec<u64>>,
            invokes: Mutex<Vec<RecordedInvoke>>,
            fail_bind: std::sync::atomic::AtomicBool,
            stream_frames: Mutex<VecDeque<Frame>>,
        }

        impl ExtMockBackend {
            fn new(frames: Vec<Frame>) -> Self {
                Self {
                    released: Mutex::new(Vec::new()),
                    unregistered: Mutex::new(Vec::new()),
                    invokes: Mutex::new(Vec::new()),
                    fail_bind: std::sync::atomic::AtomicBool::new(false),
                    stream_frames: Mutex::new(VecDeque::from(frames)),
                }
            }
        }

        impl GuestBackend for ExtMockBackend {
            fn register(&self, _interface: &str, _attrs: &[(&str, &str)]) -> Result<u64> {
                Ok(77)
            }
            fn register_anonymous(&self, _token: u64) -> Result<u64> {
                Ok(101)
            }
            fn unregister(&self, h: u64) -> Result<()> {
                self.unregistered.lock().unwrap().push(h);
                Ok(())
            }
            fn lookup_one(&self, interface_req: &str, _selector: Option<&str>) -> Result<u64> {
                match interface_req {
                    "zpf.kernel/scope@^2" => Ok(10),
                    "zpf.kernel/ext@^2" => Ok(20),
                    _ => Err(Error::not_found(interface_req)),
                }
            }
            fn lookup_all(
                &self,
                _interface_req: &str,
                _selector: Option<&str>,
            ) -> Result<Vec<u64>> {
                Ok(vec![])
            }
            fn release(&self, h: u64) {
                self.released.lock().unwrap().push(h);
            }
            fn invoke(
                &self,
                target: u64,
                _call_id: u64,
                method: &str,
                _payload: &[u8],
                _codec: Codec,
                handles: &[u64],
                meta: Option<&WireOutMeta>,
            ) -> Result<WireReply> {
                self.invokes.lock().unwrap().push(RecordedInvoke {
                    method: method.to_string(),
                    handles: handles.to_vec(),
                    deadline_ms: meta.and_then(|m| m.deadline_ms),
                });
                let ok_unit = vec![0xa1, 0x62, b'o', b'k', 0xf6];
                let slot_0 = vec![0xd9, 0x9c, 0xa5, 0x00];
                match method {
                    "root" => Ok(WireReply {
                        payload: Bytes::from(slot_0),
                        codec: Codec::Cbor,
                        handles: vec![301],
                    }),
                    "scope.child" => Ok(WireReply {
                        payload: Bytes::from(slot_0),
                        codec: Codec::Cbor,
                        handles: vec![302],
                    }),
                    "scope.id" => Ok(WireReply {
                        payload: Bytes::from(vec![if target == 301 { 1 } else { 2 }]),
                        codec: Codec::Cbor,
                        handles: vec![],
                    }),
                    "scope.label" => {
                        let s = if target == 301 { "root-s" } else { "child-s" };
                        let mut b = vec![0x60 | s.len() as u8];
                        b.extend_from_slice(s.as_bytes());
                        Ok(WireReply {
                            payload: Bytes::from(b),
                            codec: Codec::Cbor,
                            handles: vec![],
                        })
                    }
                    "scope.bind-registration" => {
                        if self.fail_bind.load(Ordering::SeqCst) {
                            let mut out = vec![0xa1, 0x63, b'e', b'r', b'r', 0xa4];
                            out.extend_from_slice(&[0x64, b'c', b'o', b'd', b'e', 1]);
                            out.extend_from_slice(&[
                                0x67, b'd', b'e', b't', b'a', b'i', b'l', b's', 0xf6,
                            ]);
                            out.extend_from_slice(&[
                                0x67, b'm', b'e', b's', b's', b'a', b'g', b'e', 0x63, b'b', b'a',
                                b'd',
                            ]);
                            out.extend_from_slice(&[
                                0x69, b'r', b'e', b't', b'r', b'y', b'a', b'b', b'l', b'e', 0xf4,
                            ]);
                            Ok(WireReply {
                                payload: Bytes::from(out),
                                codec: Codec::Cbor,
                                handles: vec![],
                            })
                        } else {
                            Ok(WireReply {
                                payload: Bytes::from(ok_unit),
                                codec: Codec::Cbor,
                                handles: vec![],
                            })
                        }
                    }
                    "declare-point" | "unsubscribe" | "declare-extension-point" | "withdraw" => {
                        Ok(WireReply {
                            payload: Bytes::from(ok_unit),
                            codec: Codec::Cbor,
                            handles: vec![],
                        })
                    }
                    "subscribe" => Ok(WireReply {
                        payload: Bytes::from(vec![0xa1, 0x62, b'o', b'k', 12]),
                        codec: Codec::Cbor,
                        handles: vec![],
                    }),
                    "contribute" => Ok(WireReply {
                        payload: Bytes::from(vec![0xa1, 0x62, b'o', b'k', 18]),
                        codec: Codec::Cbor,
                        handles: vec![],
                    }),
                    "fire" => Ok(WireReply {
                        payload: crate::ext::encode_hook_outcome_result(&Ok(HookOutcome::allow())),
                        codec: Codec::Cbor,
                        handles: vec![],
                    }),
                    "list-points" | "list-subscriptions" | "list-contributions" => Ok(WireReply {
                        payload: Bytes::from_static(&[0x80]),
                        codec: Codec::Cbor,
                        handles: vec![],
                    }),
                    other => Err(Error::invalid_argument(other)),
                }
            }
            fn cancel(&self, _call_id: u64) {}
            fn stream_open(
                &self,
                _target: u64,
                _call_id: u64,
                _method: &str,
                _payload: &[u8],
                _codec: Codec,
                _meta: Option<&WireOutMeta>,
            ) -> Result<u64> {
                Ok(5)
            }
            fn stream_read(&self, _sid: u64) -> Result<Frame> {
                Ok(self
                    .stream_frames
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or(Frame::End))
            }
            fn stream_write(&self, _sid: u64, _frame: &Frame) -> Result<()> {
                Ok(())
            }
            fn stream_cancel(&self, _sid: u64) {}
            fn log(&self, _level: LogLevel, _message: &str) {}
        }

        struct HookTestPlugin;

        #[async_trait]
        impl Plugin for HookTestPlugin {
            async fn init(ctx: &HostContext) -> Result<Self> {
                ctx.register_hook_handler("wasm-guard", |req| async move {
                    assert_eq!(req.point, "tool.before");
                    Ok(HookOutcome::deny("blocked-in-wasm"))
                });
                Ok(Self)
            }

            async fn invoke(&self, call: Call) -> Result<Reply> {
                Ok(Reply::new(format!("fallback:{}", call.method), Codec::Raw))
            }
        }

        let ev_bytes = crate::ext::encode_ext_event(&ExtEvent::Unsubscribed(12));
        let mock = Arc::new(ExtMockBackend::new(vec![
            Frame::Data(Bytes::from(ev_bytes)),
            Frame::End,
        ]));
        let ctx = HostContext::with_backend(mock.clone(), "demo.wasm.ext", Bytes::new());

        runtime::block_on(async {
            let root = ctx.scope_root(Some("root-s")).await.unwrap();
            assert_eq!(root.id().await.unwrap(), 1);
            assert_eq!(root.label().await.unwrap(), "root-s");

            let child = root.child("child-s").await.unwrap();
            assert_eq!(child.id().await.unwrap(), 2);
            assert_eq!(child.label().await.unwrap(), "child-s");

            let reg_id = ctx
                .register_scoped(&child, "demo.svc/api@1.0.0", &[])
                .await
                .unwrap();
            assert_eq!(reg_id, 77);
            assert!(mock.unregistered.lock().unwrap().is_empty());

            // 绑定失败自动回滚 unregister
            mock.fail_bind.store(true, Ordering::SeqCst);
            let bind_err = ctx
                .register_scoped(&child, "demo.svc/fail@1.0.0", &[])
                .await
                .unwrap_err();
            assert_eq!(bind_err.code, ErrorCode::NotFound);
            assert_eq!(mock.unregistered.lock().unwrap().as_slice(), &[77]);
            mock.fail_bind.store(false, Ordering::SeqCst);

            let ext = ctx.ext();
            ext.declare_point(
                &HookPointSpec::new("tool.before", HookMode::Gate),
                Some(&child),
            )
            .await
            .unwrap();
            let sub_id = ext
                .subscribe(
                    &SubscriptionSpec::new("tool.before", "wasm-guard"),
                    Some(&child),
                )
                .await
                .unwrap();
            assert_eq!(sub_id, 12);
            let out = ext
                .fire("tool.before", b"in", &FireContext::default())
                .await
                .unwrap();
            assert_eq!(
                out.decision,
                Some(DecisionOutcome {
                    kind: Decision::Allow,
                    reason: None
                })
            );
            ext.declare_extension_point("ext.x", None, "doc", Some(&child))
                .await
                .unwrap();
            assert_eq!(ext.contribute("ext.x", b"d", None).await.unwrap(), 18);
            assert!(ext.list_points(None).await.unwrap().is_empty());
            assert!(ext
                .list_subscriptions("tool.before")
                .await
                .unwrap()
                .is_empty());
            assert!(ext.list_contributions("ext.x").await.unwrap().is_empty());
            ext.unsubscribe(12).await.unwrap();
            ext.withdraw(18).await.unwrap();

            let mut watch = ext.watch(None).await.unwrap();
            assert_eq!(
                watch.next().await.unwrap(),
                Some(ExtEvent::Unsubscribed(12))
            );
            assert_eq!(watch.next().await.unwrap(), None);

            drop(child);
            drop(root);
        });

        // 核验 borrow 句柄传递与 Drop 释放
        let invokes = mock.invokes.lock().unwrap();
        let sub_inv = invokes.iter().find(|i| i.method == "subscribe").unwrap();
        assert_eq!(sub_inv.handles, vec![302 | BORROW_FLAG]);
        let fire_inv = invokes.iter().find(|i| i.method == "fire").unwrap();
        assert_eq!(fire_inv.deadline_ms, Some(zpf_abi::DEADLINE_NONE));
        let released = mock.released.lock().unwrap();
        assert!(released.contains(&301) && released.contains(&302));

        // 核验 guest::PluginBox::invoke 优先拦截 zpf-hook-handle，未命中则回落 Plugin::invoke
        let erased = instantiate_plugin::<HookTestPlugin>(&ctx).unwrap();
        let hit_args = crate::ext::encode_hook_handle_args(
            "tool.before",
            "wasm-guard",
            b"payload",
            &FireContext::default(),
        );
        let hit_reply = erased
            .invoke(Call {
                method: HOOK_HANDLE_METHOD.into(),
                payload: Bytes::from(hit_args),
                codec: Codec::Cbor,
                meta: Metadata::default(),
                handles: vec![],
                object_id: 0,
            })
            .unwrap();
        let decoded = crate::ext::decode_hook_outcome_result(&hit_reply.payload).unwrap();
        assert_eq!(
            decoded.decision,
            Some(DecisionOutcome {
                kind: Decision::Deny,
                reason: Some("blocked-in-wasm".into()),
            })
        );

        let miss_args = crate::ext::encode_hook_handle_args(
            "tool.before",
            "other-handler",
            b"payload",
            &FireContext::default(),
        );
        let miss_reply = erased
            .invoke(Call {
                method: HOOK_HANDLE_METHOD.into(),
                payload: Bytes::from(miss_args),
                codec: Codec::Cbor,
                meta: Metadata::default(),
                handles: vec![],
                object_id: 0,
            })
            .unwrap();
        assert_eq!(miss_reply.payload.as_ref(), b"fallback:zpf-hook-handle");
    }

    #[test]
    fn wasm_sdk_cbor_security_unknown_event_and_scope_hook_cleanup() {
        use crate::ext::{ExtEvent, FireContext, HookOutcome, SubscriptionSpec};
        use std::sync::atomic::AtomicBool;

        // 1. CBOR 边界安全：len = u64::MAX / u32::MAX 不 panic、嵌套深度超 64、f16 0xf9 0x00 0x15 不误判为 Bool
        let max_u64_bytes = [0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        let max_u64_text = [0x7b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        let max_u32_bytes = [0x5a, 0xff, 0xff, 0xff, 0xff];
        let max_u32_text = [0x7a, 0xff, 0xff, 0xff, 0xff];
        for malicious in [
            max_u64_bytes.as_slice(),
            max_u64_text.as_slice(),
            max_u32_bytes.as_slice(),
            max_u32_text.as_slice(),
        ] {
            assert!(crate::ext::decode_hook_outcome_result(malicious).is_err());
            assert!(crate::ext::decode_ext_event(malicious).is_err());
        }

        let mut deep = vec![0x81; 65];
        deep.push(0x00);
        assert!(crate::ext::decode_hook_outcome_result(&deep).is_err());

        let bad_bool = [
            0xa4, 0x63, b'c', b't', b'x', 0xa2, 0x65, b'a', b't', b't', b'r', b's', 0x80, 0x6f,
            b'a', b'w', b'a', b'i', b't', b'-', b'o', b'b', b's', b'e', b'r', b'v', b'e', b'r',
            b's', 0xf9, 0x00, 0x15, 0x67, b'h', b'a', b'n', b'd', b'l', b'e', b'r', 0x61, b'h',
            0x67, b'p', b'a', b'y', b'l', b'o', b'a', b'd', 0x40, 0x65, b'p', b'o', b'i', b'n',
            b't', 0x61, b'p',
        ];
        assert!(crate::ext::decode_hook_handle_args(&bad_bool).is_err());
        assert!(crate::ext::decode_ext_event(&[0xa1, 0x61, b'u', 0xf8, 0x15]).is_err());

        // 2. ExtEvent::Unknown（无载荷 Text、带载荷单键 Map、拒绝内嵌 Tag 40101 句柄）
        let unit_ev = crate::ext::encode_ext_event(&ExtEvent::Unknown {
            tag: "future-empty".into(),
            payload: None,
        });
        assert_eq!(
            crate::ext::decode_ext_event(&unit_ev).unwrap(),
            ExtEvent::Unknown {
                tag: "future-empty".into(),
                payload: None,
            }
        );

        let raw_payload = vec![0x82, 0xf9, 0x00, 0x15, 0xf8, 0x20];
        let map_ev = crate::ext::encode_ext_event(&ExtEvent::Unknown {
            tag: "future-data".into(),
            payload: Some(raw_payload.clone()),
        });
        assert_eq!(
            crate::ext::decode_ext_event(&map_ev).unwrap(),
            ExtEvent::Unknown {
                tag: "future-data".into(),
                payload: Some(raw_payload),
            }
        );
        assert!(crate::ext::decode_ext_event(&[0xa1, 0x61, b'x', 0xd9, 0x9c, 0xa5, 0x00]).is_err());
        assert!(crate::ext::decode_ext_event(&[
            0xa1, 0x61, b'x', 0x81, 0xa1, 0x61, b'h', 0xd9, 0x9c, 0xa5, 0x01
        ])
        .is_err());
        for known in [
            "point-declared",
            "point-removed",
            "subscribed",
            "unsubscribed",
            "contributed",
            "withdrawn",
        ] {
            let mut bare = vec![0x60 | (known.len() as u8)];
            bare.extend_from_slice(known.as_bytes());
            assert!(crate::ext::decode_ext_event(&bare).is_err());
        }

        // 3. 失败回滚、复用显式 handler 名、drop(child_scope) 与 drop(parent_scope) 级联清理
        struct CleanupMockBackend {
            fail_sub: AtomicBool,
            next_sub: AtomicUsize,
        }

        impl GuestBackend for CleanupMockBackend {
            fn register(&self, _interface: &str, _attrs: &[(&str, &str)]) -> Result<u64> {
                Ok(1)
            }
            fn register_anonymous(&self, _token: u64) -> Result<u64> {
                Ok(1)
            }
            fn unregister(&self, _h: u64) -> Result<()> {
                Ok(())
            }
            fn lookup_one(&self, interface_req: &str, _selector: Option<&str>) -> Result<u64> {
                match interface_req {
                    "zpf.kernel/scope@^2" => Ok(10),
                    "zpf.kernel/ext@^2" => Ok(20),
                    _ => Err(Error::not_found(interface_req)),
                }
            }
            fn lookup_all(
                &self,
                _interface_req: &str,
                _selector: Option<&str>,
            ) -> Result<Vec<u64>> {
                Ok(vec![])
            }
            fn release(&self, _h: u64) {}
            fn invoke(
                &self,
                _target: u64,
                _call_id: u64,
                method: &str,
                _payload: &[u8],
                _codec: Codec,
                _handles: &[u64],
                _meta: Option<&WireOutMeta>,
            ) -> Result<WireReply> {
                let slot_0 = vec![0xd9, 0x9c, 0xa5, 0x00];
                let ok_unit = vec![0xa1, 0x62, b'o', b'k', 0xf6];
                match method {
                    "root" => Ok(WireReply {
                        payload: Bytes::from(slot_0),
                        codec: Codec::Cbor,
                        handles: vec![401],
                    }),
                    "scope.child" => Ok(WireReply {
                        payload: Bytes::from(slot_0),
                        codec: Codec::Cbor,
                        handles: vec![402],
                    }),
                    "subscribe" => {
                        if self.fail_sub.load(Ordering::SeqCst) {
                            let mut out = vec![0xa1, 0x63, b'e', b'r', b'r', 0xa4];
                            out.extend_from_slice(&[0x64, b'c', b'o', b'd', b'e', 3]);
                            out.extend_from_slice(&[
                                0x67, b'd', b'e', b't', b'a', b'i', b'l', b's', 0xf6,
                            ]);
                            out.extend_from_slice(&[
                                0x67, b'm', b'e', b's', b's', b'a', b'g', b'e', 0x64, b'd', b'e',
                                b'n', b'y',
                            ]);
                            out.extend_from_slice(&[
                                0x69, b'r', b'e', b't', b'r', b'y', b'a', b'b', b'l', b'e', 0xf4,
                            ]);
                            Ok(WireReply {
                                payload: Bytes::from(out),
                                codec: Codec::Cbor,
                                handles: vec![],
                            })
                        } else {
                            let id = self.next_sub.fetch_add(1, Ordering::SeqCst) as u8;
                            Ok(WireReply {
                                payload: Bytes::from(vec![0xa1, 0x62, b'o', b'k', id]),
                                codec: Codec::Cbor,
                                handles: vec![],
                            })
                        }
                    }
                    "unsubscribe" => Ok(WireReply {
                        payload: Bytes::from(ok_unit),
                        codec: Codec::Cbor,
                        handles: vec![],
                    }),
                    other => Err(Error::invalid_argument(other)),
                }
            }
            fn cancel(&self, _call_id: u64) {}
            fn stream_open(
                &self,
                _target: u64,
                _call_id: u64,
                _method: &str,
                _payload: &[u8],
                _codec: Codec,
                _meta: Option<&WireOutMeta>,
            ) -> Result<u64> {
                Ok(1)
            }
            fn stream_read(&self, _sid: u64) -> Result<Frame> {
                Ok(Frame::End)
            }
            fn stream_write(&self, _sid: u64, _frame: &Frame) -> Result<()> {
                Ok(())
            }
            fn stream_cancel(&self, _sid: u64) {}
            fn log(&self, _level: LogLevel, _message: &str) {}
        }

        let mock = Arc::new(CleanupMockBackend {
            fail_sub: AtomicBool::new(true),
            next_sub: AtomicUsize::new(1),
        });
        let ctx = HostContext::with_backend(mock.clone(), "demo.wasm.cleanup", Bytes::new());

        let call_dispatch = |name: &str| {
            let args =
                crate::ext::encode_hook_handle_args("demo.pt", name, b"", &FireContext::default());
            runtime::block_on(ctx.try_dispatch_hook(&Call {
                method: crate::ext::HOOK_HANDLE_METHOD.into(),
                payload: Bytes::from(args),
                codec: Codec::Cbor,
                meta: Metadata::default(),
                handles: vec![],
                object_id: 0,
            }))
            .unwrap()
            .map(|r| crate::ext::decode_hook_outcome_result(&r.payload).unwrap())
        };

        ctx.register_hook_handler("shared", |_req| async move {
            Ok(HookOutcome {
                message: Some("explicit".into()),
                ..HookOutcome::default()
            })
        });
        assert!(runtime::block_on(ctx.ext().subscribe_with_fn(
            SubscriptionSpec::new("demo.pt", "shared"),
            None,
            |_req| async move {
                Ok(HookOutcome {
                    message: Some("fail".into()),
                    ..HookOutcome::default()
                })
            },
        ))
        .is_err());
        assert_eq!(
            call_dispatch("shared").unwrap().message.as_deref(),
            Some("explicit")
        );

        mock.fail_sub.store(false, Ordering::SeqCst);
        let sub1 = runtime::block_on(ctx.ext().subscribe_with_fn(
            SubscriptionSpec::new("demo.pt", "shared"),
            None,
            |_req| async move {
                Ok(HookOutcome {
                    message: Some("sub1".into()),
                    ..HookOutcome::default()
                })
            },
        ))
        .unwrap();
        let sub2 = runtime::block_on(ctx.ext().subscribe_with_fn(
            SubscriptionSpec::new("demo.pt", "shared"),
            None,
            |_req| async move {
                Ok(HookOutcome {
                    message: Some("sub2".into()),
                    ..HookOutcome::default()
                })
            },
        ))
        .unwrap();
        runtime::block_on(ctx.ext().unsubscribe(sub1)).unwrap();
        assert_eq!(
            call_dispatch("shared").unwrap().message.as_deref(),
            Some("sub2")
        );
        runtime::block_on(ctx.ext().unsubscribe(sub2)).unwrap();
        assert_eq!(
            call_dispatch("shared").unwrap().message.as_deref(),
            Some("explicit")
        );

        // LIFO 顺序退订：先退 sub_b 切回 sub_a，再退 sub_a 恢复显式处理器
        let sub_a = runtime::block_on(ctx.ext().subscribe_with_fn(
            SubscriptionSpec::new("demo.pt", "shared"),
            None,
            |_req| async move {
                Ok(HookOutcome {
                    message: Some("sub_a".into()),
                    ..HookOutcome::default()
                })
            },
        ))
        .unwrap();
        let sub_b = runtime::block_on(ctx.ext().subscribe_with_fn(
            SubscriptionSpec::new("demo.pt", "shared"),
            None,
            |_req| async move {
                Ok(HookOutcome {
                    message: Some("sub_b".into()),
                    ..HookOutcome::default()
                })
            },
        ))
        .unwrap();
        runtime::block_on(ctx.ext().unsubscribe(sub_b)).unwrap();
        assert_eq!(
            call_dispatch("shared").unwrap().message.as_deref(),
            Some("sub_a")
        );
        runtime::block_on(ctx.ext().unsubscribe(sub_a)).unwrap();
        assert_eq!(
            call_dispatch("shared").unwrap().message.as_deref(),
            Some("explicit")
        );

        runtime::block_on(async {
            let root = ctx.scope_root(Some("r")).await.unwrap();
            let child = root.child("c").await.unwrap();
            let early_id = ctx
                .ext()
                .subscribe_with_fn(
                    SubscriptionSpec::new("demo.pt", "early-detach"),
                    Some(&child),
                    |_req| async move { Ok(HookOutcome::allow()) },
                )
                .await
                .unwrap();
            assert_eq!(child.local_cleanup_count(), 1);
            ctx.ext().unsubscribe(early_id).await.unwrap();
            assert_eq!(child.local_cleanup_count(), 0);
            assert!(!ctx.hook_dispatcher().has_handler("early-detach"));

            // 同一子作用域挂两条同名订阅，drop 后干净恢复显式或彻底移除
            ctx.ext()
                .subscribe_with_fn(
                    SubscriptionSpec::new("demo.pt", "shared"),
                    Some(&child),
                    |_req| async move {
                        Ok(HookOutcome {
                            message: Some("s1".into()),
                            ..HookOutcome::default()
                        })
                    },
                )
                .await
                .unwrap();
            ctx.ext()
                .subscribe_with_fn(
                    SubscriptionSpec::new("demo.pt", "shared"),
                    Some(&child),
                    |_req| async move {
                        Ok(HookOutcome {
                            message: Some("s2".into()),
                            ..HookOutcome::default()
                        })
                    },
                )
                .await
                .unwrap();
            ctx.ext()
                .subscribe_with_fn(
                    SubscriptionSpec::new("demo.pt", "child-local"),
                    Some(&child),
                    |_req| async move { Ok(HookOutcome::allow()) },
                )
                .await
                .unwrap();
            assert!(ctx.hook_dispatcher().has_handler("child-local"));
            drop(child);
            assert!(!ctx.hook_dispatcher().has_handler("child-local"));

            let child2 = root.child("c2").await.unwrap();
            ctx.ext()
                .subscribe_with_fn(
                    SubscriptionSpec::new("demo.pt", "cascade-local"),
                    Some(&child2),
                    |_req| async move { Ok(HookOutcome::allow()) },
                )
                .await
                .unwrap();
            assert!(ctx.hook_dispatcher().has_handler("cascade-local"));
            drop(root);
            assert!(!ctx.hook_dispatcher().has_handler("cascade-local"));
            drop(child2);
        });
        assert_eq!(
            call_dispatch("shared").unwrap().message.as_deref(),
            Some("explicit")
        );
    }

    #[test]
    fn host_unit_test_invoke_handle_drop_and_local_loopback_stream() {
        let mock = Arc::new(MockBackend::default());
        let ctx =
            HostContext::with_backend(mock.clone(), "demo.wasm", Bytes::from_static(b"a = 1"));
        assert_eq!(ctx.plugin_id(), "demo.wasm");
        assert_eq!(ctx.config().as_ref(), b"a = 1");

        runtime::block_on(async {
            let svc = ctx
                .lookup_one("demo.calc/api@^1", "", BindMode::Sticky)
                .unwrap();
            let rep = ctx
                .invoke(
                    svc,
                    "echo",
                    Bytes::from_static(b"hello"),
                    Codec::Raw,
                    InvokeOpts::default(),
                )
                .await
                .unwrap();
            assert_eq!(rep.payload.as_ref(), b"hello");

            let anon = ctx.register_anonymous(7).unwrap();
            let hid = anon.id();
            drop(anon);
            assert_eq!(mock.released.lock().unwrap().as_slice(), &[hid]);

            // 验证单线程协作式执行器推进 spawn_local + 进程内回路流
            let (tx, mut rx) = contract::in_process::<u32>("nums");
            contract::spawn_local(async move {
                tx.send(&10).await.unwrap();
                tx.send(&20).await.unwrap();
            });
            assert_eq!(rx.recv().await.unwrap().unwrap(), 10);
            assert_eq!(rx.recv().await.unwrap().unwrap(), 20);
            assert!(rx.recv().await.is_none());
        });
    }
}
