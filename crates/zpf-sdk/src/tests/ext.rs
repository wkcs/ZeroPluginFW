//! `zpf.kernel/scope@2.0.0`、`zpf.kernel/ext@2.0.0` 与 `zpf-hook-handle` 自动分发的单元测试。

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use zpf_abi::handle::BORROW_FLAG;
use zpf_abi::{codec, frame_kind, status, DEADLINE_NONE};

use super::fake_kernel::{wait_until, CallSpec, Harness};
use super::fixture::env;
use crate::ext::{
    ContributionInfo, Decision, DecisionOutcome, ExtEvent, FailPolicy, FireContext, HookMode,
    HookOutcome, HookPointSpec, SubscriptionInfo, SubscriptionSpec,
};
use crate::{Error, ErrorCode};

fn started(id: &str) -> Harness {
    let h = Harness::new(id, 0);
    assert_eq!(h.init(b"").code, status::OK);
    assert_eq!(h.start().code, status::OK);
    h
}

fn block_on<F: std::future::Future>(fut: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(fut)
}

/// 构造单键 Map `{ "ok": null }` 的 CBOR 字节。
fn cbor_ok_unit() -> Vec<u8> {
    // a1 62 "ok" f6
    vec![0xa1, 0x62, b'o', b'k', 0xf6]
}

/// 构造单键 Map `{ "ok": u64 }`（仅支持 0..24）。
fn cbor_ok_small_u64(v: u8) -> Vec<u8> {
    assert!(v < 24);
    vec![0xa1, 0x62, b'o', b'k', v]
}

/// 构造 `{ "err": { "code": c, "details": null, "message": msg, "retryable": false } }`。
fn cbor_err_kernel(code: u8, msg: &str) -> Vec<u8> {
    let mut out = vec![0xa1, 0x63, b'e', b'r', b'r', 0xa4];
    // 键按编码字节序排序："code"(4), "details"(7), "message"(7), "retryable"(9)
    out.push(0x64);
    out.extend_from_slice(b"code");
    out.push(code);
    out.push(0x67);
    out.extend_from_slice(b"details");
    out.push(0xf6);
    out.push(0x67);
    out.extend_from_slice(b"message");
    out.push(0x60 | (msg.len() as u8));
    out.extend_from_slice(msg.as_bytes());
    out.push(0x69);
    out.extend_from_slice(b"retryable");
    out.push(0xf4);
    out
}

/// 构造 `Tag(40101, 0)`。
fn cbor_handle_slot_0() -> Vec<u8> {
    vec![0xd9, 0x9c, 0xa5, 0x00]
}

#[test]
fn scope_root_child_id_label_bind_and_drop_release() {
    let id = "t.ext-scope@1.0.0";
    let h = started(id);
    let ctx = env(id).ctx();

    let seen = Arc::new(Mutex::new(Vec::<(u64, String, Vec<u8>)>::new()));
    let seen_cb = seen.clone();
    h.kernel.set_invoke_hook(move |_st, call, done| {
        seen_cb
            .lock()
            .unwrap()
            .push((call.handle, call.method.clone(), call.payload.clone()));
        match call.method.as_str() {
            "root" => done.ok_with_handles(&cbor_handle_slot_0(), codec::CBOR, &[501]),
            "scope.child" => done.ok_with_handles(&cbor_handle_slot_0(), codec::CBOR, &[502]),
            "scope.id" => {
                // 返回 u64 = 123 (0x18 0x7b)
                let val: u8 = if call.handle == 501 { 11 } else { 12 };
                done.ok(&[val], codec::CBOR);
            }
            "scope.label" => {
                let s = if call.handle == 501 { "sess" } else { "sub" };
                let mut buf = vec![0x60 | s.len() as u8];
                buf.extend_from_slice(s.as_bytes());
                done.ok(&buf, codec::CBOR);
            }
            "scope.bind-registration" => done.ok(&cbor_ok_unit(), codec::CBOR),
            other => done.err(status::INVALID_ARGUMENT, &format!("unexpected {other}")),
        }
    });

    block_on(async {
        let root = ctx.scope_root(Some("sess")).await.unwrap();
        assert_eq!(root.as_service_ref().0, 501);
        assert_eq!(root.id().await.unwrap(), 11);
        assert_eq!(root.label().await.unwrap(), "sess");

        let child = root.child("sub").await.unwrap();
        assert_eq!(child.as_service_ref().0, 502);
        assert_eq!(child.id().await.unwrap(), 12);
        assert_eq!(child.label().await.unwrap(), "sub");
        child.bind_registration(7).await.unwrap();

        drop(child);
        drop(root);
    });

    wait_until("scope 句柄已释放", || {
        h.kernel.release_count(501) == 1 && h.kernel.release_count(502) == 1
    });

    // 校验查找的是 zpf.kernel/scope@^2，且用完释放了服务句柄
    let lookups = h.kernel.lookups.lock().unwrap().clone();
    assert_eq!(lookups[0].0, "zpf.kernel/scope@^2");

    // 校验 root 入参为确定性 CBOR {"label": "sess"}
    let calls = seen.lock().unwrap();
    assert_eq!(calls[0].1, "root");
    assert_eq!(
        calls[0].2,
        vec![0xa1, 0x65, b'l', b'a', b'b', b'e', b'l', 0x64, b's', b'e', b's', b's']
    );
    // 校验 bind-registration 入参为 {"registration": 7}
    let bind_call = calls
        .iter()
        .find(|(_, m, _)| m == "scope.bind-registration")
        .unwrap();
    let mut expected_bind = vec![0xa1, 0x6c];
    expected_bind.extend_from_slice(b"registration");
    expected_bind.push(7);
    assert_eq!(bind_call.2, expected_bind);
}

#[test]
fn register_scoped_succeeds_and_rolls_back_on_bind_failure() {
    let id = "t.ext-reg-scoped@1.0.0";
    let h = started(id);
    let ctx = env(id).ctx();

    let fail_bind = Arc::new(AtomicBool::new(false));
    let fail_bind_cb = fail_bind.clone();
    h.kernel
        .set_invoke_hook(move |_st, call, done| match call.method.as_str() {
            "root" => done.ok_with_handles(&cbor_handle_slot_0(), codec::CBOR, &[601]),
            "scope.bind-registration" => {
                if fail_bind_cb.load(Ordering::SeqCst) {
                    done.ok(
                        &cbor_err_kernel(status::NOT_FOUND as u8, "gone"),
                        codec::CBOR,
                    );
                } else {
                    done.ok(&cbor_ok_unit(), codec::CBOR);
                }
            }
            other => done.err(status::INVALID_ARGUMENT, other),
        });

    block_on(async {
        let scope = ctx.scope_root(None).await.unwrap();
        let reg_ok = ctx
            .register_scoped(&scope, "demo.svc/api@1.0.0", &[("k", "v")])
            .await
            .unwrap();
        assert_eq!(reg_ok, 7);
        assert!(h.kernel.withdrawn.lock().unwrap().is_empty());

        fail_bind.store(true, Ordering::SeqCst);
        let err = ctx
            .register_scoped(&scope, "demo.svc/api2@1.0.0", &[])
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::NotFound);
        assert_eq!(err.message, "gone");
        // 绑定失败后必须自动 unregister 回滚！
        assert!(h.kernel.withdrawn.lock().unwrap().contains(&7));
    });
}

#[test]
fn ext_client_unary_methods_wire_format_and_borrow_scope() {
    let id = "t.ext-client@1.0.0";
    let h = started(id);
    let ctx = env(id).ctx();

    let recorded = Arc::new(Mutex::new(Vec::<(String, Vec<u8>, Vec<u64>, u64)>::new()));
    let rec_cb = recorded.clone();
    h.kernel.set_invoke_hook(move |_st, call, done| {
        rec_cb.lock().unwrap().push((
            call.method.clone(),
            call.payload.clone(),
            call.handles.clone(),
            call.deadline_ms,
        ));
        match call.method.as_str() {
            "root" => done.ok_with_handles(&cbor_handle_slot_0(), codec::CBOR, &[701]),
            "declare-point" | "unsubscribe" | "declare-extension-point" | "withdraw" => {
                done.ok(&cbor_ok_unit(), codec::CBOR);
            }
            "subscribe" => done.ok(&cbor_ok_small_u64(15), codec::CBOR),
            "contribute" => done.ok(&cbor_ok_small_u64(21), codec::CBOR),
            "fire" => {
                // 构造一个包含全部字段的 HookOutcome 应答
                let outcome = HookOutcome {
                    decision: Some(DecisionOutcome {
                        kind: Decision::Ask,
                        reason: Some("confirm".into()),
                    }),
                    replace: Some(b"new-payload".to_vec()),
                    patch: Some(r#"[{"op":"add","path":"/a","value":1}]"#.into()),
                    updated_input: Some(b"inp".to_vec()),
                    context: vec![b"ctx-1".to_vec(), b"ctx-2".to_vec()],
                    halt: Some("stop-here".into()),
                    message: Some("note".into()),
                };
                let bytes = crate::ext::encode_hook_outcome_result(&Ok(outcome));
                done.ok(&bytes, codec::CBOR);
            }
            "list-points" => {
                let bytes = crate::ext::encode_hook_point_list(&[HookPointSpec {
                    id: "tool.before".into(),
                    mode: HookMode::Gate,
                    payload_type: "".into(),
                    matcher_field: Some("tool".into()),
                    timeout_ms: Some(3000),
                    fail: FailPolicy::Closed,
                    aliases: vec!["legacy.tool".into()],
                    doc: "doc".into(),
                }]);
                done.ok(&bytes, codec::CBOR);
            }
            "list-subscriptions" => {
                let bytes = crate::ext::encode_subscription_info_list(&[SubscriptionInfo {
                    id: 15,
                    subscriber: "demo.sub@1.0.0".into(),
                    sub: SubscriptionSpec {
                        point: "tool.before".into(),
                        handler: "guard".into(),
                        matcher: Some("^bash$".into()),
                        filter: vec![("env".into(), "prod".into())],
                        priority: -50,
                        timeout_ms: Some(500),
                    },
                    dormant: false,
                }]);
                done.ok(&bytes, codec::CBOR);
            }
            "list-contributions" => {
                let bytes = crate::ext::encode_contribution_info_list(&[ContributionInfo {
                    id: 21,
                    owner: "demo.tool@1.0.0".into(),
                    point: "ext.tools".into(),
                    descriptor: b"desc-bytes".to_vec(),
                }]);
                done.ok(&bytes, codec::CBOR);
            }
            other => done.err(status::INVALID_ARGUMENT, other),
        }
    });

    block_on(async {
        let scope = ctx.scope_root(Some("s1")).await.unwrap();
        let ext = ctx.ext();

        let point = HookPointSpec {
            id: "tool.before".into(),
            mode: HookMode::Gate,
            payload_type: "".into(),
            matcher_field: Some("tool".into()),
            timeout_ms: Some(3000),
            fail: FailPolicy::Closed,
            aliases: vec!["legacy.tool".into()],
            doc: "doc".into(),
        };
        ext.declare_point(&point, Some(&scope)).await.unwrap();

        let sub = SubscriptionSpec {
            point: "tool.before".into(),
            handler: "guard".into(),
            matcher: Some("^bash$".into()),
            filter: vec![("env".into(), "prod".into())],
            priority: -50,
            timeout_ms: Some(500),
        };
        let sub_id = ext.subscribe(&sub, Some(&scope)).await.unwrap();
        assert_eq!(sub_id, 15);

        let outcome = ext
            .fire(
                "tool.before",
                b"raw-in",
                &FireContext {
                    attrs: vec![("env".into(), "prod".into())],
                    await_observers: true,
                },
            )
            .await
            .unwrap();
        assert_eq!(
            outcome.decision,
            Some(DecisionOutcome {
                kind: Decision::Ask,
                reason: Some("confirm".into())
            })
        );
        assert_eq!(outcome.replace.as_deref(), Some(b"new-payload".as_slice()));
        assert_eq!(outcome.updated_input.as_deref(), Some(b"inp".as_slice()));
        assert_eq!(outcome.context, vec![b"ctx-1".to_vec(), b"ctx-2".to_vec()]);
        assert_eq!(outcome.halt.as_deref(), Some("stop-here"));
        assert_eq!(outcome.message.as_deref(), Some("note"));

        ext.declare_extension_point("ext.tools", Some("schema"), "tools", Some(&scope))
            .await
            .unwrap();
        let cid = ext
            .contribute("ext.tools", b"desc-bytes", None)
            .await
            .unwrap();
        assert_eq!(cid, 21);

        let pts = ext.list_points(Some("tool.")).await.unwrap();
        assert_eq!(pts, vec![point]);
        let subs = ext.list_subscriptions("tool.before").await.unwrap();
        assert_eq!(subs.len(), 1);
        assert_eq!(subs[0].sub.priority, -50);
        let contribs = ext.list_contributions("ext.tools").await.unwrap();
        assert_eq!(contribs.len(), 1);
        assert_eq!(contribs[0].descriptor, b"desc-bytes");

        ext.unsubscribe(15).await.unwrap();
        ext.withdraw(21).await.unwrap();
    });

    let calls = recorded.lock().unwrap();
    // declare-point 与 subscribe 携带 Borrow 句柄 (701 | BORROW_FLAG)
    let dp = calls.iter().find(|c| c.0 == "declare-point").unwrap();
    assert_eq!(dp.2, vec![701 | BORROW_FLAG]);
    let sub_call = calls.iter().find(|c| c.0 == "subscribe").unwrap();
    assert_eq!(sub_call.2, vec![701 | BORROW_FLAG]);
    // contribute 传 None，不携带句柄
    let contrib_call = calls.iter().find(|c| c.0 == "contribute").unwrap();
    assert!(contrib_call.2.is_empty());
    // fire 必须设置 DEADLINE_NONE（@timeout(none)）
    let fire_call = calls.iter().find(|c| c.0 == "fire").unwrap();
    assert_eq!(fire_call.3, DEADLINE_NONE);
}

#[test]
fn ext_client_watch_stream_decodes_events() {
    let id = "t.ext-watch@1.0.0";
    let h = started(id);
    let ctx = env(id).ctx();

    let ev1 = ExtEvent::PointDeclared(HookPointSpec {
        id: "demo.ev".into(),
        mode: HookMode::Observe,
        payload_type: "".into(),
        matcher_field: None,
        timeout_ms: None,
        fail: FailPolicy::Open,
        aliases: vec![],
        doc: "d".into(),
    });
    let ev2 = ExtEvent::Subscribed(9, "p.sub@1.0.0".into());
    let ev3 = ExtEvent::Unsubscribed(9);
    let ev4 = ExtEvent::Contributed(4, "ext.p".into());
    let ev5 = ExtEvent::Withdrawn(4);
    let ev6 = ExtEvent::PointRemoved("demo.ev".into());
    let expected = vec![
        ev1.clone(),
        ev2.clone(),
        ev3.clone(),
        ev4.clone(),
        ev5.clone(),
        ev6.clone(),
    ];

    let frames: Vec<Vec<u8>> = expected.iter().map(crate::ext::encode_ext_event).collect();

    let (tx_ready, rx_ready) = std::sync::mpsc::channel();
    let rt_handle = std::thread::spawn(move || {
        block_on(async {
            let mut watch = ctx.ext().watch(Some("demo.")).await.unwrap();
            let _ = tx_ready.send(());
            let mut got = Vec::new();
            while let Some(ev) = watch.next().await.unwrap() {
                got.push(ev);
            }
            got
        })
    });

    rx_ready.recv().unwrap();
    let out_calls = h.kernel.outbound_calls();
    let watch_call = out_calls.iter().find(|c| c.method == "watch").unwrap();
    assert_eq!(watch_call.deadline_ms, DEADLINE_NONE);
    let sid = watch_call.sid;

    for f in frames {
        h.stream_frame(sid, frame_kind::DATA, status::OK, &f);
    }
    h.stream_frame(sid, frame_kind::END, status::OK, b"");

    let got = rt_handle.join().unwrap();
    assert_eq!(got, expected);
}

#[test]
fn entry_auto_dispatches_zpf_hook_handle_and_falls_back_when_unregistered() {
    let id = "t.ext-dispatch@1.0.0";
    let h = started(id);
    let ctx = env(id).ctx();

    let hit_count = Arc::new(AtomicUsize::new(0));
    let hit_cb = hit_count.clone();
    ctx.register_hook_handler("guard", move |req| {
        let hit_cb = hit_cb.clone();
        async move {
            hit_cb.fetch_add(1, Ordering::SeqCst);
            assert_eq!(req.point, "tool.before");
            assert_eq!(req.handler, "guard");
            assert_eq!(req.payload, b"rm -rf");
            assert_eq!(req.ctx.attrs, vec![("env".into(), "prod".into())]);
            Ok(HookOutcome {
                decision: Some(DecisionOutcome {
                    kind: Decision::Deny,
                    reason: Some("blocked".into()),
                }),
                ..HookOutcome::default()
            })
        }
    });

    ctx.register_hook_handler("boom", |_req| async move {
        Err(Error::permission_denied("no access"))
    });

    // 1. 命中已注册的 guard 处理器：自动分发返回 result.ok(hook-outcome)
    let args = crate::ext::encode_hook_handle_args(
        "tool.before",
        "guard",
        b"rm -rf",
        &FireContext {
            attrs: vec![("env".into(), "prod".into())],
            await_observers: false,
        },
    );
    let mut spec = CallSpec::new(10, "zpf-hook-handle", &args);
    spec.codec = codec::CBOR;
    let out = h.invoke(&spec).wait();
    assert_eq!(out.code, status::OK, "{}", out.text());
    assert_eq!(out.codec, codec::CBOR);
    assert_eq!(hit_count.load(Ordering::SeqCst), 1);
    let decoded = crate::ext::decode_hook_outcome_result(&out.payload).unwrap();
    assert_eq!(
        decoded.decision,
        Some(DecisionOutcome {
            kind: Decision::Deny,
            reason: Some("blocked".into()),
        })
    );

    // 2. 处理器返回 Err 时编码为 result.err(kernel-error)
    let args_err =
        crate::ext::encode_hook_handle_args("tool.before", "boom", b"", &FireContext::default());
    let mut spec_err = CallSpec::new(11, "zpf-hook-handle", &args_err);
    spec_err.codec = codec::CBOR;
    let out_err = h.invoke(&spec_err).wait();
    assert_eq!(out_err.code, status::OK);
    let decoded_err = crate::ext::decode_hook_outcome_result(&out_err.payload).unwrap_err();
    assert_eq!(decoded_err.code, ErrorCode::PermissionDenied);
    assert_eq!(decoded_err.message, "no access");

    // 3. 未注册的 handler 必须回落到 Plugin::invoke(call)
    let args_miss = crate::ext::encode_hook_handle_args(
        "tool.before",
        "unregistered",
        b"",
        &FireContext::default(),
    );
    let mut spec_miss = CallSpec::new(12, "zpf-hook-handle", &args_miss);
    spec_miss.codec = codec::CBOR;
    let out_miss = h.invoke(&spec_miss).wait();
    assert_eq!(out_miss.code, status::INVALID_ARGUMENT);
    assert!(
        out_miss.text().contains("未知方法 zpf-hook-handle"),
        "应回落到 TestPlugin::invoke，实际: {}",
        out_miss.text()
    );
}

#[test]
fn subscribe_with_fn_registers_and_cleans_up_on_unsubscribe_or_error() {
    let id = "t.ext-sub-fn@1.0.0";
    let h = started(id);
    let ctx = env(id).ctx();

    let fail_sub = Arc::new(AtomicBool::new(false));
    let fail_sub_cb = fail_sub.clone();
    let captured_handler = Arc::new(Mutex::new(String::new()));
    let cap_cb = captured_handler.clone();
    h.kernel
        .set_invoke_hook(move |_st, call, done| match call.method.as_str() {
            "subscribe" => {
                if fail_sub_cb.load(Ordering::SeqCst) {
                    done.ok(
                        &cbor_err_kernel(status::PERMISSION_DENIED as u8, "denied"),
                        codec::CBOR,
                    );
                } else {
                    let (sub, _) =
                        crate::ext::decode_subscribe_args_for_test(&call.payload).unwrap();
                    *cap_cb.lock().unwrap() = sub.handler;
                    done.ok(&cbor_ok_small_u64(9), codec::CBOR);
                }
            }
            "unsubscribe" => done.ok(&cbor_ok_unit(), codec::CBOR),
            other => done.err(status::INVALID_ARGUMENT, other),
        });

    let sub_id = block_on(async {
        ctx.ext()
            .subscribe_with_fn(
                SubscriptionSpec::new("demo.pt", ""),
                None,
                |req| async move {
                    Ok(HookOutcome {
                        replace: Some(req.payload),
                        ..HookOutcome::default()
                    })
                },
            )
            .await
            .unwrap()
    });
    assert_eq!(sub_id, 9);
    let auto_name = captured_handler.lock().unwrap().clone();
    assert!(!auto_name.is_empty());

    // 入站能命中该自动生成的 handler
    let args = crate::ext::encode_hook_handle_args(
        "demo.pt",
        &auto_name,
        b"echo-me",
        &FireContext::default(),
    );
    let mut spec = CallSpec::new(20, "zpf-hook-handle", &args);
    spec.codec = codec::CBOR;
    let out = h.invoke(&spec).wait();
    assert_eq!(out.code, status::OK);
    let decoded = crate::ext::decode_hook_outcome_result(&out.payload).unwrap();
    assert_eq!(decoded.replace.as_deref(), Some(b"echo-me".as_slice()));

    // unsubscribe 后自动清理本地 handler，再打入站回落到 Plugin::invoke
    block_on(ctx.ext().unsubscribe(9)).unwrap();
    let mut spec2 = CallSpec::new(21, "zpf-hook-handle", &args);
    spec2.codec = codec::CBOR;
    let out2 = h.invoke(&spec2).wait();
    assert_eq!(out2.code, status::INVALID_ARGUMENT);

    // 订阅失败时不能泄漏本地 handler
    fail_sub.store(true, Ordering::SeqCst);
    let err = block_on(ctx.ext().subscribe_with_fn(
        SubscriptionSpec::new("demo.pt", "explicit-fail"),
        None,
        |_req| async move { Ok(HookOutcome::default()) },
    ))
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);
    let args_fail = crate::ext::encode_hook_handle_args(
        "demo.pt",
        "explicit-fail",
        b"",
        &FireContext::default(),
    );
    let mut spec3 = CallSpec::new(22, "zpf-hook-handle", &args_fail);
    spec3.codec = codec::CBOR;
    assert_eq!(h.invoke(&spec3).wait().code, status::INVALID_ARGUMENT);
}

#[test]
fn cbor_decoder_rejects_overflow_deep_nesting_and_float_bool_confusion() {
    // 1. len = u64::MAX / u32::MAX 的字节串与文本串均安全返回 Err，绝不 panic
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

    // 2. 嵌套深度超过 64 层返回 Err
    let mut deep = vec![0x81; 65];
    deep.push(0x00);
    assert!(crate::ext::decode_hook_outcome_result(&deep).is_err());
    let mut deep_ev = vec![0xa1, 0x61, b'x'];
    deep_ev.extend(std::iter::repeat_n(0x81, 64));
    deep_ev.push(0x00);
    assert!(crate::ext::decode_ext_event(&deep_ev).is_err());

    // 3. 半精度浮点 0xf9 0x00 0x15 不得误判为 Bool(true)
    let bad_bool = vec![
        0xa4, // map(4)
        0x63, b'c', b't', b'x', 0xa2, 0x65, b'a', b't', b't', b'r', b's', 0x80, 0x6f, b'a', b'w',
        b'a', b'i', b't', b'-', b'o', b'b', b's', b'e', b'r', b'v', b'e', b'r', b's', 0xf9, 0x00,
        0x15, 0x67, b'h', b'a', b'n', b'd', b'l', b'e', b'r', 0x61, b'h', 0x67, b'p', b'a', b'y',
        b'l', b'o', b'a', b'd', 0x40, 0x65, b'p', b'o', b'i', b'n', b't', 0x61, b'p',
    ];
    assert!(
        crate::ext::decode_hook_handle_args(&bad_bool).is_err(),
        "半精度浮点 0xf9 0x00 0x15 不得被解析为 Bool(true)"
    );
    // 1 字节 simple value < 32（0xf8 0x15）同样非法
    let mut bad_simple = bad_bool;
    let f16_pos = bad_simple
        .windows(3)
        .position(|w| w == [0xf9, 0x00, 0x15])
        .unwrap();
    bad_simple.splice(f16_pos..f16_pos + 3, [0xf8, 0x15]);
    assert!(crate::ext::decode_hook_handle_args(&bad_simple).is_err());
    // 直接验证 0xf8 0x15 在 unknown 分支内也被拒绝
    assert!(crate::ext::decode_ext_event(&[0xa1, 0x61, b'u', 0xf8, 0x15]).is_err());
}

#[test]
fn ext_event_unknown_open_variant_and_rejects_handle_tag() {
    // 1. 无载荷 Text 分支
    let unit_bytes = crate::ext::encode_ext_event(&ExtEvent::Unknown {
        tag: "future-ping".into(),
        payload: None,
    });
    assert_eq!(
        crate::ext::decode_ext_event(&unit_bytes).unwrap(),
        ExtEvent::Unknown {
            tag: "future-ping".into(),
            payload: None,
        }
    );

    // 2. 单键 Map 分支：保留原始 CBOR 载荷字节（含 f16 浮点 0xf9 0x00 0x15 与 simple(32) 0xf8 0x20）
    let raw_payload = vec![0x82, 0xf9, 0x00, 0x15, 0xf8, 0x20];
    let map_bytes = crate::ext::encode_ext_event(&ExtEvent::Unknown {
        tag: "future-rich".into(),
        payload: Some(raw_payload.clone()),
    });
    assert_eq!(
        crate::ext::decode_ext_event(&map_bytes).unwrap(),
        ExtEvent::Unknown {
            tag: "future-rich".into(),
            payload: Some(raw_payload),
        }
    );

    // 3. 未知分支载荷内嵌 Tag 40101 句柄必须被拒绝（直接及嵌套数组/Map）
    let direct_handle = [0xa1, 0x61, b'x', 0xd9, 0x9c, 0xa5, 0x00];
    assert!(crate::ext::decode_ext_event(&direct_handle).is_err());
    let nested_handle = [
        0xa1, 0x61, b'x', 0x81, 0xa1, 0x61, b'h', 0xd9, 0x9c, 0xa5, 0x01,
    ];
    assert!(crate::ext::decode_ext_event(&nested_handle).is_err());

    // 4. 已知带载荷分支若以无载荷纯文本 Text 形式出现必须被拒绝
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
        assert!(
            crate::ext::decode_ext_event(&bare).is_err(),
            "已知分支 `{known}` 不得接受无载荷纯文本"
        );
    }
}

#[test]
fn subscribe_with_fn_preserves_explicit_and_reused_handlers_and_cleans_with_scopes() {
    let id = "t.ext-scope-cleanup@1.0.0";
    let h = started(id);
    let ctx = env(id).ctx();

    let fail_sub = Arc::new(AtomicBool::new(false));
    let fail_sub_cb = fail_sub.clone();
    let next_sub = Arc::new(AtomicUsize::new(1));
    let next_sub_cb = next_sub.clone();
    h.kernel
        .set_invoke_hook(move |_st, call, done| match call.method.as_str() {
            "root" => done.ok_with_handles(&cbor_handle_slot_0(), codec::CBOR, &[801]),
            "scope.child" => done.ok_with_handles(&cbor_handle_slot_0(), codec::CBOR, &[802]),
            "subscribe" => {
                if fail_sub_cb.load(Ordering::SeqCst) {
                    done.ok(
                        &cbor_err_kernel(status::PERMISSION_DENIED as u8, "denied"),
                        codec::CBOR,
                    );
                } else {
                    let sub_id = next_sub_cb.fetch_add(1, Ordering::SeqCst) as u8;
                    done.ok(&cbor_ok_small_u64(sub_id), codec::CBOR);
                }
            }
            "unsubscribe" => done.ok(&cbor_ok_unit(), codec::CBOR),
            other => done.err(status::INVALID_ARGUMENT, other),
        });

    let invoke_hook = |call_id: u64, handler: &str| {
        let args =
            crate::ext::encode_hook_handle_args("demo.pt", handler, b"", &FireContext::default());
        let mut spec = CallSpec::new(call_id, "zpf-hook-handle", &args);
        spec.codec = codec::CBOR;
        h.invoke(&spec).wait()
    };

    // 1. 订阅失败时必须保留既有显式 register_hook_handler 处理器
    ctx.register_hook_handler("shared", |_req| async move {
        Ok(HookOutcome {
            message: Some("explicit".into()),
            ..HookOutcome::default()
        })
    });
    fail_sub.store(true, Ordering::SeqCst);
    assert!(block_on(ctx.ext().subscribe_with_fn(
        SubscriptionSpec::new("demo.pt", "shared"),
        None,
        |_req| async move {
            Ok(HookOutcome {
                message: Some("failed-override".into()),
                ..HookOutcome::default()
            })
        },
    ))
    .is_err());
    let out = invoke_hook(100, "shared");
    assert_eq!(out.code, status::OK);
    assert_eq!(
        crate::ext::decode_hook_outcome_result(&out.payload)
            .unwrap()
            .message
            .as_deref(),
        Some("explicit")
    );

    // 2. 同一显式名复用两次 subscribe_with_fn：退订其一时不破坏另一条，最后一条退订恢复显式处理器
    fail_sub.store(false, Ordering::SeqCst);
    let sub1 = block_on(ctx.ext().subscribe_with_fn(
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
    let sub2 = block_on(ctx.ext().subscribe_with_fn(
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

    block_on(ctx.ext().unsubscribe(sub1)).unwrap();
    let still_active = invoke_hook(101, "shared");
    assert_eq!(still_active.code, status::OK);
    assert_eq!(
        crate::ext::decode_hook_outcome_result(&still_active.payload)
            .unwrap()
            .message
            .as_deref(),
        Some("sub2")
    );

    block_on(ctx.ext().unsubscribe(sub2)).unwrap();
    let restored = invoke_hook(102, "shared");
    assert_eq!(restored.code, status::OK);
    assert_eq!(
        crate::ext::decode_hook_outcome_result(&restored.payload)
            .unwrap()
            .message
            .as_deref(),
        Some("explicit")
    );

    // 2b. LIFO 顺序退订：先退 sub2 切回 sub1，再退 sub1 恢复显式处理器
    let sub_a = block_on(ctx.ext().subscribe_with_fn(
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
    let sub_b = block_on(ctx.ext().subscribe_with_fn(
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
    block_on(ctx.ext().unsubscribe(sub_b)).unwrap();
    let back_to_a = invoke_hook(103, "shared");
    assert_eq!(
        crate::ext::decode_hook_outcome_result(&back_to_a.payload)
            .unwrap()
            .message
            .as_deref(),
        Some("sub_a")
    );
    block_on(ctx.ext().unsubscribe(sub_a)).unwrap();
    let back_to_explicit = invoke_hook(104, "shared");
    assert_eq!(
        crate::ext::decode_hook_outcome_result(&back_to_explicit.payload)
            .unwrap()
            .message
            .as_deref(),
        Some("explicit")
    );

    // 2c. 失败回滚时若此前已有活跃订阅 sub_keep，切回 sub_keep
    let sub_keep = block_on(ctx.ext().subscribe_with_fn(
        SubscriptionSpec::new("demo.pt", "shared"),
        None,
        |_req| async move {
            Ok(HookOutcome {
                message: Some("sub_keep".into()),
                ..HookOutcome::default()
            })
        },
    ))
    .unwrap();
    fail_sub.store(true, Ordering::SeqCst);
    assert!(block_on(ctx.ext().subscribe_with_fn(
        SubscriptionSpec::new("demo.pt", "shared"),
        None,
        |_req| async move {
            Ok(HookOutcome {
                message: Some("sub_fail_after_keep".into()),
                ..HookOutcome::default()
            })
        },
    ))
    .is_err());
    fail_sub.store(false, Ordering::SeqCst);
    let kept = invoke_hook(105, "shared");
    assert_eq!(
        crate::ext::decode_hook_outcome_result(&kept.payload)
            .unwrap()
            .message
            .as_deref(),
        Some("sub_keep")
    );
    block_on(ctx.ext().unsubscribe(sub_keep)).unwrap();

    // 2d. 同一子作用域挂两条同名订阅：drop 作用域后干净恢复显式处理器或彻底移除
    let (root_shared, child_shared) = block_on(async {
        let root = ctx.scope_root(Some("root-shared")).await.unwrap();
        let child = root.child("child-shared").await.unwrap();
        ctx.ext()
            .subscribe_with_fn(
                SubscriptionSpec::new("demo.pt", "shared"),
                Some(&child),
                |_req| async move {
                    Ok(HookOutcome {
                        message: Some("scoped1".into()),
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
                        message: Some("scoped2".into()),
                        ..HookOutcome::default()
                    })
                },
            )
            .await
            .unwrap();
        ctx.ext()
            .subscribe_with_fn(
                SubscriptionSpec::new("demo.pt", "no-exp"),
                Some(&child),
                |_req| async move { Ok(HookOutcome::allow()) },
            )
            .await
            .unwrap();
        ctx.ext()
            .subscribe_with_fn(
                SubscriptionSpec::new("demo.pt", "no-exp"),
                Some(&child),
                |_req| async move { Ok(HookOutcome::allow()) },
            )
            .await
            .unwrap();
        (root, child)
    });
    assert!(ctx.hook_dispatcher().has_handler("no-exp"));
    drop(child_shared);
    assert!(!ctx.hook_dispatcher().has_handler("no-exp"));
    let after_scope_drop = invoke_hook(106, "shared");
    assert_eq!(
        crate::ext::decode_hook_outcome_result(&after_scope_drop.payload)
            .unwrap()
            .message
            .as_deref(),
        Some("explicit")
    );
    drop(root_shared);

    // 3. drop(child_scope) 自动清理绑定到 child_scope 的本地回调，提前 unsubscribe 会摘除清理条目
    block_on(async {
        let root = ctx.scope_root(Some("root")).await.unwrap();
        let child = root.child("child").await.unwrap();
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

        ctx.ext()
            .subscribe_with_fn(
                SubscriptionSpec::new("demo.pt", "child-only"),
                Some(&child),
                |_req| async move { Ok(HookOutcome::allow()) },
            )
            .await
            .unwrap();
        assert!(ctx.hook_dispatcher().has_handler("child-only"));
        drop(child);
        assert!(!ctx.hook_dispatcher().has_handler("child-only"));
        drop(root);
    });

    // 4. drop(parent_scope) 级联清理仍存活的 child_scope 上绑定的本地回调
    let (parent, child) = block_on(async {
        let parent = ctx.scope_root(Some("parent")).await.unwrap();
        let child = parent.child("child-alive").await.unwrap();
        ctx.ext()
            .subscribe_with_fn(
                SubscriptionSpec::new("demo.pt", "cascade-only"),
                Some(&child),
                |_req| async move { Ok(HookOutcome::allow()) },
            )
            .await
            .unwrap();
        (parent, child)
    });
    assert!(ctx.hook_dispatcher().has_handler("cascade-only"));
    drop(parent);
    assert!(!ctx.hook_dispatcher().has_handler("cascade-only"));
    drop(child);
}
