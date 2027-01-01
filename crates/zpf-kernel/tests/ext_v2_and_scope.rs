//! `zpf.kernel/ext@2.0.0` 与层级 `EffectScope` 内核集成测试套件。
//!
//! 完整覆盖 12 个核心回归场景：
//! 1. 四种模式完整语义（`observe` / `transform` / `gate` / `collect`）；
//! 2. 别名与 Dormant 自动激活；
//! 3. Matcher 与 Filter 下推零调用证明；
//! 4. 超时与失败策略（`min(point_timeout, sub_timeout)`、`fail = open/closed` 与审计事件）；
//! 5. ACL 强约束与 `Core` 静态核心插件自动授权；
//! 6. 层级 `EffectScope` 嵌套 LIFO 回收与 `watch` 事件流；
//! 7. `owner-only` 作用域句柄防越权转移；
//! 8. 并发 `fire` 期间撤销作用域的快照语义；
//! 9. 懒激活插件首次命中 matcher 才激活；
//! 10. `PayloadValidator` 在 `strict` / `dev` 模式下调用前拦截非法载荷；
//! 11. 递归深度防环（达到 `MAX_CALL_DEPTH = 32` 熔断并返回 `PermissionDenied`，不栈溢出）；
//! 12. 热卸载零残留与别名释放复用。

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use serde_json::{json, Value as JsonValue};
use tokio::sync::{Barrier, Notify};
use zpf_codec::serde_support::{from_slice as cbor_from_slice, to_vec as cbor_to_vec};
use zpf_kernel::acl::MAX_CALL_DEPTH;
use zpf_kernel::embedded::EmbeddedKernel;
use zpf_kernel::error::{ErrorCode, Result as KernelResult, ZpfError};
use zpf_kernel::ext::{
    Decision, DecisionOutcome, FailPolicy, FireContext, HookInvocation, HookMode, HookOutcome,
    HookPointSpec, NativeHookHandler, PayloadValidator, SubscriptionSpec,
};
use zpf_kernel::grants::{HookPermissions, KernelPermissions};
use zpf_kernel::kernel::{AuditEvent, Kernel, PluginSpec, UnloadPolicy};
use zpf_kernel::security::SecurityPolicy;
use zpf_kernel::state::PluginState;
use zpf_sdk::{
    async_trait, static_plugin, Arg, BindMode, Call, Codec, Decision as SdkDecision,
    DecisionOutcome as SdkDecisionOutcome, Error as SdkError, ErrorCode as SdkErrorCode,
    ExtEvent as SdkExtEvent, FailPolicy as SdkFailPolicy, FireContext as SdkFireContext,
    HookMode as SdkHookMode, HookOutcome as SdkHookOutcome, HookPointSpec as SdkHookPointSpec,
    HostContext as SdkHostContext, InvokeOpts as SdkInvokeOpts, Plugin as SdkPlugin,
    Reply as SdkReply, Result as SdkResult, StaticPlugin, SubscriptionSpec as SdkSubscriptionSpec,
};

fn cbor_json(val: &JsonValue) -> Vec<u8> {
    cbor_to_vec(val).expect("编码确定性 CBOR 失败")
}

fn cbor_str_map(pairs: &[(&str, &str)]) -> Vec<u8> {
    let map: BTreeMap<&str, &str> = pairs.iter().copied().collect();
    cbor_to_vec(&map).expect("编码字符串 CBOR Map 失败")
}

fn decode_cbor_json(bytes: &[u8]) -> JsonValue {
    cbor_from_slice(bytes).expect("解码 CBOR 为 JSON 值失败")
}

fn native_handler<F, Fut>(f: F) -> NativeHookHandler
where
    F: Fn(HookInvocation) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = KernelResult<HookOutcome>> + Send + 'static,
{
    Arc::new(move |inv| Box::pin(f(inv)))
}

async fn host_fire(
    ek: &EmbeddedKernel,
    point: &str,
    payload: Vec<u8>,
    ctx: FireContext,
) -> KernelResult<HookOutcome> {
    let host = ek.kernel().host_context();
    ek.ext()
        .fire(
            host.caller(),
            &KernelPermissions::full_host(),
            true,
            point,
            payload,
            ctx,
            Vec::new(),
            None,
            None,
        )
        .await
}

async fn wait_until<F>(timeout: Duration, desc: &str, mut cond: F)
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + timeout;
    loop {
        if cond() {
            return;
        }
        assert!(Instant::now() < deadline, "等待超时: {desc}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn full_hook_perms() -> KernelPermissions {
    KernelPermissions {
        hooks: HookPermissions::allow_all(),
        ..KernelPermissions::default()
    }
}

// ===========================================================================
// 场景 1：四种模式完整语义（observe / transform / gate / collect）
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_01_four_hook_modes_complete_semantics() {
    let obs_hits = Arc::new(AtomicUsize::new(0));
    let obs_seen_points = Arc::new(Mutex::new(Vec::<String>::new()));
    let slow_obs_started = Arc::new(Notify::new());
    let slow_obs_gate = Arc::new(Notify::new());
    let slow_obs_finished = Arc::new(AtomicBool::new(false));
    let await_obs_done = Arc::new(AtomicBool::new(false));

    let tx_after_halt_hits = Arc::new(AtomicUsize::new(0));
    let gate_after_deny_hits = Arc::new(AtomicUsize::new(0));
    let gate_seen_by_p20 = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let gate_seen_by_p30 = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let collect_barrier = Arc::new(Barrier::new(3));

    let obs_hits_c = obs_hits.clone();
    let obs_seen_c = obs_seen_points.clone();
    let slow_started_c = slow_obs_started.clone();
    let slow_gate_c = slow_obs_gate.clone();
    let slow_finished_c = slow_obs_finished.clone();
    let await_done_c = await_obs_done.clone();

    let tx_after_halt_c = tx_after_halt_hits.clone();
    let gate_after_deny_c = gate_after_deny_hits.clone();
    let gate_seen_p20_c = gate_seen_by_p20.clone();
    let gate_seen_p30_c = gate_seen_by_p30.clone();
    let collect_b1 = collect_barrier.clone();
    let collect_b2 = collect_barrier.clone();
    let collect_b3 = collect_barrier.clone();

    let ek = EmbeddedKernel::builder()
        // 1) Observe 点组：等价覆盖原进程内事件总线的通配点名与 attrs 过滤
        .declare_hook_point(HookPointSpec {
            id: "demo.ev.tool.start".into(),
            mode: HookMode::Observe,
            payload_type: String::new(),
            matcher_field: None,
            timeout_ms: Some(2000),
            fail: FailPolicy::Open,
            aliases: Vec::new(),
            doc: "工具启动事件".into(),
        })
        .declare_hook_point(HookPointSpec {
            id: "demo.ev.tool.done".into(),
            mode: HookMode::Observe,
            payload_type: String::new(),
            matcher_field: None,
            timeout_ms: Some(2000),
            fail: FailPolicy::Open,
            aliases: Vec::new(),
            doc: "工具结束事件".into(),
        })
        .declare_hook_point(HookPointSpec {
            id: "demo.ev.async".into(),
            mode: HookMode::Observe,
            payload_type: String::new(),
            matcher_field: None,
            timeout_ms: Some(2000),
            fail: FailPolicy::Open,
            aliases: Vec::new(),
            doc: "异步观察事件".into(),
        })
        .declare_hook_point(HookPointSpec {
            id: "demo.ev.sync".into(),
            mode: HookMode::Observe,
            payload_type: String::new(),
            matcher_field: None,
            timeout_ms: Some(2000),
            fail: FailPolicy::Open,
            aliases: Vec::new(),
            doc: "同步等待观察事件".into(),
        })
        // 2) Transform 点：优先级瀑布 + replace + RFC 6902 patch + halt
        .declare_hook_point(HookPointSpec {
            id: "demo.tx.pipeline".into(),
            mode: HookMode::Transform,
            payload_type: String::new(),
            matcher_field: None,
            timeout_ms: Some(2000),
            fail: FailPolicy::Closed,
            aliases: Vec::new(),
            doc: "转换管线".into(),
        })
        // 3) Gate 点（无 deny 与遇 deny 短路两组）
        .declare_hook_point(HookPointSpec {
            id: "demo.gate.lattice".into(),
            mode: HookMode::Gate,
            payload_type: String::new(),
            matcher_field: None,
            timeout_ms: Some(2000),
            fail: FailPolicy::Closed,
            aliases: Vec::new(),
            doc: "决策格门禁".into(),
        })
        .declare_hook_point(HookPointSpec {
            id: "demo.gate.shortcircuit".into(),
            mode: HookMode::Gate,
            payload_type: String::new(),
            matcher_field: None,
            timeout_ms: Some(2000),
            fail: FailPolicy::Closed,
            aliases: Vec::new(),
            doc: "拒绝短路门禁".into(),
        })
        .declare_hook_point(HookPointSpec {
            id: "demo.gate.defer_vs_allow".into(),
            mode: HookMode::Gate,
            payload_type: String::new(),
            matcher_field: None,
            timeout_ms: Some(2000),
            fail: FailPolicy::Closed,
            aliases: Vec::new(),
            doc: "defer 压过 allow 决策格门禁".into(),
        })
        // 4) Collect 点：并发收集按优先级排序拼接
        .declare_hook_point(HookPointSpec {
            id: "demo.collect.ctx".into(),
            mode: HookMode::Collect,
            payload_type: String::new(),
            matcher_field: None,
            timeout_ms: Some(2000),
            fail: FailPolicy::Closed,
            aliases: Vec::new(),
            doc: "并发上下文收集".into(),
        })
        // Observe 通配订阅 `demo.ev.>` + `attrs` 过滤
        .subscribe_native(
            SubscriptionSpec {
                point: "demo.ev.>".into(),
                handler: "wild-prod-observer".into(),
                matcher: None,
                filter: vec![("env".into(), "prod".into())],
                priority: 10,
                timeout_ms: None,
            },
            native_handler(move |inv| {
                let hits = obs_hits_c.clone();
                let seen = obs_seen_c.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    seen.lock().unwrap().push(inv.point);
                    Ok(HookOutcome::default())
                }
            }),
        )
        // Observe 后台非阻塞观察者（await_observers = false）
        .subscribe_native(
            SubscriptionSpec {
                point: "demo.ev.async".into(),
                handler: "slow-bg-observer".into(),
                matcher: None,
                filter: Vec::new(),
                priority: 10,
                timeout_ms: None,
            },
            native_handler(move |_inv| {
                let started = slow_started_c.clone();
                let gate = slow_gate_c.clone();
                let finished = slow_finished_c.clone();
                async move {
                    started.notify_one();
                    gate.notified().await;
                    finished.store(true, Ordering::SeqCst);
                    Ok(HookOutcome::default())
                }
            }),
        )
        // Observe 同步等待观察者（await_observers = true）
        .subscribe_native(
            SubscriptionSpec {
                point: "demo.ev.sync".into(),
                handler: "awaited-observer".into(),
                matcher: None,
                filter: Vec::new(),
                priority: 10,
                timeout_ms: None,
            },
            native_handler(move |_inv| {
                let done = await_done_c.clone();
                async move {
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    done.store(true, Ordering::SeqCst);
                    Ok(HookOutcome::default())
                }
            }),
        )
        // Transform 处理器：故意按乱序优先级 (20, -10, 10, 0) 注册，验证内核严格按 priority (-10 -> 0 -> 10 -> 20) 执行
        .subscribe_native(
            SubscriptionSpec {
                point: "demo.tx.pipeline".into(),
                handler: "tx-p-20-unreachable".into(),
                matcher: None,
                filter: Vec::new(),
                priority: 20,
                timeout_ms: None,
            },
            native_handler(move |_inv| {
                let hits = tx_after_halt_c.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    Ok(HookOutcome::default())
                }
            }),
        )
        .subscribe_native(
            SubscriptionSpec {
                point: "demo.tx.pipeline".into(),
                handler: "tx-p-neg10-replace".into(),
                matcher: None,
                filter: Vec::new(),
                priority: -10,
                timeout_ms: None,
            },
            native_handler(|_inv| async move {
                let replaced = cbor_json(&json!({
                    "step": 1,
                    "msg": "replaced",
                    "tags": ["a"],
                }));
                Ok(HookOutcome {
                    replace: Some(replaced),
                    context: vec![b"tx-1".to_vec()],
                    ..HookOutcome::default()
                })
            }),
        )
        .subscribe_native(
            SubscriptionSpec {
                point: "demo.tx.pipeline".into(),
                handler: "tx-p-10-halt".into(),
                matcher: None,
                filter: Vec::new(),
                priority: 10,
                timeout_ms: None,
            },
            native_handler(|inv| async move {
                let cur = decode_cbor_json(&inv.payload);
                assert_eq!(cur["step"], 2);
                assert_eq!(cur["tags"], json!(["a", "b"]));
                Ok(HookOutcome {
                    patch: Some(r#"[{"op":"add","path":"/halted","value":true}]"#.into()),
                    halt: Some("stopped-at-p10".into()),
                    context: vec![b"tx-3".to_vec()],
                    ..HookOutcome::default()
                })
            }),
        )
        .subscribe_native(
            SubscriptionSpec {
                point: "demo.tx.pipeline".into(),
                handler: "tx-p-0-patch".into(),
                matcher: None,
                filter: Vec::new(),
                priority: 0,
                timeout_ms: None,
            },
            native_handler(|inv| async move {
                let cur = decode_cbor_json(&inv.payload);
                assert_eq!(cur["step"], 1);
                Ok(HookOutcome {
                    patch: Some(
                        r#"[{"op":"replace","path":"/step","value":2},{"op":"add","path":"/tags/-","value":"b"}]"#
                            .into(),
                    ),
                    context: vec![b"tx-2".to_vec()],
                    ..HookOutcome::default()
                })
            }),
        )
        // Gate 决策格（故意按乱序 40, 10, 30, 20 注册，验证按 priority 升序执行且 allow < defer < ask、updated_input 传给后续复核）
        .subscribe_native(
            SubscriptionSpec {
                point: "demo.gate.lattice".into(),
                handler: "gate-p40-allow".into(),
                matcher: None,
                filter: Vec::new(),
                priority: 40,
                timeout_ms: None,
            },
            native_handler(|_inv| async move {
                Ok(HookOutcome {
                    decision: Some(DecisionOutcome {
                        kind: Decision::Allow,
                        reason: None,
                    }),
                    context: vec![b"g-40".to_vec()],
                    ..HookOutcome::default()
                })
            }),
        )
        .subscribe_native(
            SubscriptionSpec {
                point: "demo.gate.lattice".into(),
                handler: "gate-p10-allow-rewrite".into(),
                matcher: None,
                filter: Vec::new(),
                priority: 10,
                timeout_ms: None,
            },
            native_handler(|_inv| async move {
                Ok(HookOutcome {
                    decision: Some(DecisionOutcome {
                        kind: Decision::Allow,
                        reason: Some("allow-p10".into()),
                    }),
                    updated_input: Some(b"rewritten-by-p10".to_vec()),
                    context: vec![b"g-10".to_vec()],
                    message: Some("m10".into()),
                    ..HookOutcome::default()
                })
            }),
        )
        .subscribe_native(
            SubscriptionSpec {
                point: "demo.gate.lattice".into(),
                handler: "gate-p30-ask".into(),
                matcher: None,
                filter: Vec::new(),
                priority: 30,
                timeout_ms: None,
            },
            native_handler(move |inv| {
                let seen = gate_seen_p30_c.clone();
                async move {
                    seen.lock().unwrap().push(inv.payload);
                    Ok(HookOutcome {
                        decision: Some(DecisionOutcome {
                            kind: Decision::Ask,
                            reason: Some("confirm-p30".into()),
                        }),
                        context: vec![b"g-30".to_vec()],
                        ..HookOutcome::default()
                    })
                }
            }),
        )
        .subscribe_native(
            SubscriptionSpec {
                point: "demo.gate.lattice".into(),
                handler: "gate-p20-defer".into(),
                matcher: None,
                filter: Vec::new(),
                priority: 20,
                timeout_ms: None,
            },
            native_handler(move |inv| {
                let seen = gate_seen_p20_c.clone();
                async move {
                    seen.lock().unwrap().push(inv.payload);
                    Ok(HookOutcome {
                        decision: Some(DecisionOutcome {
                            kind: Decision::Defer,
                            reason: Some("defer-p20".into()),
                        }),
                        // 较低优先级的二次改写不覆盖高优先级已生效的改写
                        updated_input: Some(b"ignored-p20".to_vec()),
                        context: vec![b"g-20".to_vec()],
                        message: Some("m20".into()),
                        ..HookOutcome::default()
                    })
                }
            }),
        )
        // Gate 独立点明确验证决策格 defer > allow（乱序注册 20, 5, 10）
        .subscribe_native(
            SubscriptionSpec {
                point: "demo.gate.defer_vs_allow".into(),
                handler: "gate-da-p20-allow".into(),
                matcher: None,
                filter: Vec::new(),
                priority: 20,
                timeout_ms: None,
            },
            native_handler(|_inv| async move {
                Ok(HookOutcome {
                    decision: Some(DecisionOutcome {
                        kind: Decision::Allow,
                        reason: Some("allow-p20".into()),
                    }),
                    context: vec![b"da-20".to_vec()],
                    ..HookOutcome::default()
                })
            }),
        )
        .subscribe_native(
            SubscriptionSpec {
                point: "demo.gate.defer_vs_allow".into(),
                handler: "gate-da-p5-allow".into(),
                matcher: None,
                filter: Vec::new(),
                priority: 5,
                timeout_ms: None,
            },
            native_handler(|_inv| async move {
                Ok(HookOutcome {
                    decision: Some(DecisionOutcome {
                        kind: Decision::Allow,
                        reason: Some("allow-p5".into()),
                    }),
                    context: vec![b"da-5".to_vec()],
                    ..HookOutcome::default()
                })
            }),
        )
        .subscribe_native(
            SubscriptionSpec {
                point: "demo.gate.defer_vs_allow".into(),
                handler: "gate-da-p10-defer".into(),
                matcher: None,
                filter: Vec::new(),
                priority: 10,
                timeout_ms: None,
            },
            native_handler(|_inv| async move {
                Ok(HookOutcome {
                    decision: Some(DecisionOutcome {
                        kind: Decision::Defer,
                        reason: Some("defer-wins-over-allow".into()),
                    }),
                    context: vec![b"da-10".to_vec()],
                    ..HookOutcome::default()
                })
            }),
        )
        // Gate 短路：遇 deny 立刻终止，后续处理器绝不被调用
        .subscribe_native(
            SubscriptionSpec {
                point: "demo.gate.shortcircuit".into(),
                handler: "gate-sc-p10-ask".into(),
                matcher: None,
                filter: Vec::new(),
                priority: 10,
                timeout_ms: None,
            },
            native_handler(|_inv| async move {
                Ok(HookOutcome {
                    decision: Some(DecisionOutcome {
                        kind: Decision::Ask,
                        reason: Some("ask-first".into()),
                    }),
                    context: vec![b"sc-10".to_vec()],
                    ..HookOutcome::default()
                })
            }),
        )
        .subscribe_native(
            SubscriptionSpec {
                point: "demo.gate.shortcircuit".into(),
                handler: "gate-sc-p20-deny".into(),
                matcher: None,
                filter: Vec::new(),
                priority: 20,
                timeout_ms: None,
            },
            native_handler(|_inv| async move {
                Ok(HookOutcome {
                    decision: Some(DecisionOutcome {
                        kind: Decision::Deny,
                        reason: Some("denied-at-20".into()),
                    }),
                    context: vec![b"sc-20".to_vec()],
                    ..HookOutcome::default()
                })
            }),
        )
        .subscribe_native(
            SubscriptionSpec {
                point: "demo.gate.shortcircuit".into(),
                handler: "gate-sc-p30-unreachable".into(),
                matcher: None,
                filter: Vec::new(),
                priority: 30,
                timeout_ms: None,
            },
            native_handler(move |_inv| {
                let hits = gate_after_deny_c.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    Ok(HookOutcome {
                        context: vec![b"sc-30".to_vec()],
                        ..HookOutcome::default()
                    })
                }
            }),
        )
        // Collect：使用 Barrier(3) 确定性证明 3 个处理器并发运行，结果严格按优先级排序拼接
        .subscribe_native(
            SubscriptionSpec {
                point: "demo.collect.ctx".into(),
                handler: "collect-p30".into(),
                matcher: None,
                filter: Vec::new(),
                priority: 30,
                timeout_ms: None,
            },
            native_handler(move |_inv| {
                let b = collect_b1.clone();
                async move {
                    b.wait().await;
                    Ok(HookOutcome {
                        context: vec![b"ctx-p30".to_vec()],
                        ..HookOutcome::default()
                    })
                }
            }),
        )
        .subscribe_native(
            SubscriptionSpec {
                point: "demo.collect.ctx".into(),
                handler: "collect-p-neg5".into(),
                matcher: None,
                filter: Vec::new(),
                priority: -5,
                timeout_ms: None,
            },
            native_handler(move |_inv| {
                let b = collect_b2.clone();
                async move {
                    b.wait().await;
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    Ok(HookOutcome {
                        context: vec![b"ctx-p-neg5".to_vec()],
                        ..HookOutcome::default()
                    })
                }
            }),
        )
        .subscribe_native(
            SubscriptionSpec {
                point: "demo.collect.ctx".into(),
                handler: "collect-p10".into(),
                matcher: None,
                filter: Vec::new(),
                priority: 10,
                timeout_ms: None,
            },
            native_handler(move |_inv| {
                let b = collect_b3.clone();
                async move {
                    b.wait().await;
                    Ok(HookOutcome {
                        context: vec![b"ctx-p10".to_vec()],
                        ..HookOutcome::default()
                    })
                }
            }),
        )
        .build()
        .await
        .unwrap();

    // 验证 Observe：通配匹配 + attrs 过滤
    host_fire(
        &ek,
        "demo.ev.tool.start",
        b"e1".to_vec(),
        FireContext {
            attrs: vec![("env".into(), "dev".into())],
            await_observers: true,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        obs_hits.load(Ordering::SeqCst),
        0,
        "env=dev 不应命中 prod 过滤器"
    );

    host_fire(
        &ek,
        "demo.ev.tool.start",
        b"e2".to_vec(),
        FireContext {
            attrs: vec![("env".into(), "prod".into())],
            await_observers: true,
        },
    )
    .await
    .unwrap();
    host_fire(
        &ek,
        "demo.ev.tool.done",
        b"e3".to_vec(),
        FireContext {
            attrs: vec![("env".into(), "prod".into())],
            await_observers: true,
        },
    )
    .await
    .unwrap();
    assert_eq!(obs_hits.load(Ordering::SeqCst), 2);
    assert_eq!(
        *obs_seen_points.lock().unwrap(),
        vec!["demo.ev.tool.start", "demo.ev.tool.done"]
    );

    // 验证 Observe await_observers = false：fire 立即返回，后台任务稍后完成
    host_fire(
        &ek,
        "demo.ev.async",
        b"bg".to_vec(),
        FireContext {
            attrs: Vec::new(),
            await_observers: false,
        },
    )
    .await
    .unwrap();
    assert!(
        !slow_obs_finished.load(Ordering::SeqCst),
        "await_observers=false 时不应等待后台观察者"
    );
    tokio::time::timeout(Duration::from_secs(2), slow_obs_started.notified())
        .await
        .expect("后台观察者应已启动");
    slow_obs_gate.notify_one();
    wait_until(Duration::from_secs(2), "后台观察者完成", || {
        slow_obs_finished.load(Ordering::SeqCst)
    })
    .await;

    // 验证 Observe await_observers = true：等待完成后才返回
    host_fire(
        &ek,
        "demo.ev.sync",
        b"fg".to_vec(),
        FireContext {
            attrs: Vec::new(),
            await_observers: true,
        },
    )
    .await
    .unwrap();
    assert!(await_obs_done.load(Ordering::SeqCst));

    // 验证 Transform：replace + RFC 6902 patch + halt 中断
    let tx_out = host_fire(
        &ek,
        "demo.tx.pipeline",
        cbor_json(&json!({"step": 0})),
        FireContext::default(),
    )
    .await
    .unwrap();
    assert_eq!(tx_out.halt.as_deref(), Some("stopped-at-p10"));
    assert_eq!(tx_after_halt_hits.load(Ordering::SeqCst), 0);
    assert_eq!(
        tx_out.context,
        vec![b"tx-1".to_vec(), b"tx-2".to_vec(), b"tx-3".to_vec()]
    );
    let final_doc = decode_cbor_json(tx_out.replace.as_deref().unwrap());
    assert_eq!(
        final_doc,
        json!({
            "step": 2,
            "msg": "replaced",
            "tags": ["a", "b"],
            "halted": true,
        })
    );

    // 验证 Gate 决策格与 updated_input 传递
    let lattice_out = host_fire(
        &ek,
        "demo.gate.lattice",
        b"original-input".to_vec(),
        FireContext::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        lattice_out.decision,
        Some(DecisionOutcome {
            kind: Decision::Ask,
            reason: Some("confirm-p30".into()),
        })
    );
    assert_eq!(
        lattice_out.updated_input.as_deref(),
        Some(b"rewritten-by-p10".as_slice())
    );
    assert_eq!(
        *gate_seen_by_p20.lock().unwrap(),
        vec![b"rewritten-by-p10".to_vec()]
    );
    assert_eq!(
        *gate_seen_by_p30.lock().unwrap(),
        vec![b"rewritten-by-p10".to_vec()]
    );
    assert_eq!(
        lattice_out.context,
        vec![
            b"g-10".to_vec(),
            b"g-20".to_vec(),
            b"g-30".to_vec(),
            b"g-40".to_vec()
        ]
    );
    assert_eq!(lattice_out.message.as_deref(), Some("m10\nm20"));

    // 独立验证决策格 defer > allow（且按优先级排序返回上下文）
    let defer_out = host_fire(
        &ek,
        "demo.gate.defer_vs_allow",
        b"check-defer".to_vec(),
        FireContext::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        defer_out.decision,
        Some(DecisionOutcome {
            kind: Decision::Defer,
            reason: Some("defer-wins-over-allow".into()),
        })
    );
    assert_eq!(
        defer_out.context,
        vec![b"da-5".to_vec(), b"da-10".to_vec(), b"da-20".to_vec()]
    );

    // 验证 Gate 遇 deny 短路
    let deny_out = host_fire(
        &ek,
        "demo.gate.shortcircuit",
        b"danger".to_vec(),
        FireContext::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        deny_out.decision,
        Some(DecisionOutcome {
            kind: Decision::Deny,
            reason: Some("denied-at-20".into()),
        })
    );
    assert_eq!(gate_after_deny_hits.load(Ordering::SeqCst), 0);
    assert_eq!(deny_out.context, vec![b"sc-10".to_vec(), b"sc-20".to_vec()]);

    // 验证 Collect 并发执行且按优先级排序拼接
    let collect_out = tokio::time::timeout(
        Duration::from_secs(2),
        host_fire(
            &ek,
            "demo.collect.ctx",
            b"req".to_vec(),
            FireContext::default(),
        ),
    )
    .await
    .expect("Collect 3 个处理器必须并发运行以通过 Barrier(3)")
    .unwrap();
    assert_eq!(
        collect_out.context,
        vec![
            b"ctx-p-neg5".to_vec(),
            b"ctx-p10".to_vec(),
            b"ctx-p30".to_vec(),
        ]
    );

    ek.shutdown().await.unwrap();
}

// ===========================================================================
// 场景 2：别名与 Dormant 自动激活
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_02_alias_and_dormant_auto_activation() {
    let ek = EmbeddedKernel::builder().build().await.unwrap();
    let host = ek.kernel().host_context();
    let host_root = ek.scopes().root_of(host.instance_id());
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_c = hits.clone();

    // 1. 点尚未声明前，先按别名订阅
    let sub_id = ek
        .ext()
        .subscribe_native(
            host.caller(),
            host_root,
            SubscriptionSpec {
                point: "legacy:PreTool".into(),
                handler: "alias-listener".into(),
                matcher: None,
                filter: Vec::new(),
                priority: 10,
                timeout_ms: None,
            },
            native_handler(move |inv| {
                let hits = hits_c.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    Ok(HookOutcome {
                        decision: Some(DecisionOutcome {
                            kind: Decision::Allow,
                            reason: Some(format!("hit:{}", inv.point)),
                        }),
                        ..HookOutcome::default()
                    })
                }
            }),
        )
        .unwrap();

    let dormant_subs = ek.ext().list_subscriptions("legacy:PreTool");
    assert_eq!(dormant_subs.len(), 1);
    assert_eq!(dormant_subs[0].id, sub_id);
    assert!(dormant_subs[0].dormant, "点未声明前订阅必须为 dormant");

    // 2. 在子作用域中声明规范点并挂接别名 `legacy:PreTool`
    let decl_scope = ek
        .scopes()
        .create_child(host.instance_id(), host_root, "decl-scope".into())
        .unwrap();
    ek.ext()
        .declare_point(
            host.caller(),
            decl_scope,
            HookPointSpec {
                id: "demo.tool.pre".into(),
                mode: HookMode::Gate,
                payload_type: String::new(),
                matcher_field: None,
                timeout_ms: Some(1000),
                fail: FailPolicy::Closed,
                aliases: vec!["legacy:PreTool".into()],
                doc: "带旧别名的前置工具门禁".into(),
            },
            true,
            &KernelPermissions::full_host(),
        )
        .unwrap();

    // 3. 别名订阅自动唤醒（dormant -> false）
    for query in ["demo.tool.pre", "legacy:PreTool"] {
        let active_subs = ek.ext().list_subscriptions(query);
        assert_eq!(active_subs.len(), 1, "query={query}");
        assert_eq!(active_subs[0].id, sub_id, "query={query}");
        assert!(!active_subs[0].dormant, "声明后应自动激活: query={query}");
    }

    // 4. 分别通过规范名与别名 fire 均命中同一订阅者
    let r1 = host_fire(&ek, "demo.tool.pre", b"p1".to_vec(), FireContext::default())
        .await
        .unwrap();
    assert_eq!(
        r1.decision.as_ref().and_then(|d| d.reason.as_deref()),
        Some("hit:demo.tool.pre")
    );
    let r2 = host_fire(
        &ek,
        "legacy:PreTool",
        b"p2".to_vec(),
        FireContext::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        r2.decision.as_ref().and_then(|d| d.reason.as_deref()),
        Some("hit:demo.tool.pre")
    );
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    // 5. 销毁声明作用域后，该订阅自动回退为 dormant
    ek.scopes().dispose_scope(decl_scope);
    let back_to_dormant = ek.ext().list_subscriptions("legacy:PreTool");
    assert_eq!(back_to_dormant.len(), 1);
    assert!(back_to_dormant[0].dormant);

    ek.shutdown().await.unwrap();
}

// ===========================================================================
// 场景 3：Matcher 与 Filter 下推零调用证明（走真实插件槽位）
// ===========================================================================

static T3_HITS: AtomicUsize = AtomicUsize::new(0);
static T3_CTX: Mutex<Option<SdkHostContext>> = Mutex::new(None);

struct Test03MatcherPlugin;

const T3_MANIFEST: &str = r#"schema = 1

[plugin]
name = "test.matcher.sub"
version = "1.0.0"
publisher = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k"

[runtime]
loader = "native"

[runtime.native.targets]
"placeholder-target" = "placeholder/libt3"

[permissions.hooks]
gate = ["demo.guard.>"]
"#;

#[async_trait]
impl SdkPlugin for Test03MatcherPlugin {
    async fn init(ctx: &SdkHostContext) -> SdkResult<Self> {
        *T3_CTX.lock().unwrap() = Some(ctx.clone());
        Ok(Self)
    }

    async fn invoke(&self, call: Call) -> SdkResult<SdkReply> {
        Err(SdkError::invalid_argument(format!(
            "未处理 {}",
            call.method
        )))
    }
}

static T3_STATIC: StaticPlugin = static_plugin::<Test03MatcherPlugin>(T3_MANIFEST);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_03_matcher_and_filter_pushdown_zero_invocations() {
    T3_HITS.store(0, Ordering::SeqCst);
    let ek = EmbeddedKernel::builder()
        .declare_hook_point(HookPointSpec {
            id: "demo.guard.exec".into(),
            mode: HookMode::Gate,
            payload_type: String::new(),
            matcher_field: Some("tool".into()),
            timeout_ms: Some(1000),
            fail: FailPolicy::Closed,
            aliases: Vec::new(),
            doc: "命令执行门禁".into(),
        })
        .static_core_plugin(&T3_STATIC)
        .build()
        .await
        .unwrap();

    let sub_ctx = T3_CTX.lock().unwrap().take().unwrap();
    let mut sub = SdkSubscriptionSpec::new("demo.guard.exec", "shell-guard");
    sub.matcher = Some("bash|sh".into());
    sub.filter = vec![("env".into(), "prod".into())];
    sub_ctx
        .ext()
        .subscribe_with_fn(sub, None, |_req| async move {
            T3_HITS.fetch_add(1, Ordering::SeqCst);
            Ok(SdkHookOutcome::deny("shell-blocked"))
        })
        .await
        .unwrap();

    // 不匹配 matcher（tool = "read"）-> 计数器严格为 0
    let r1 = host_fire(
        &ek,
        "demo.guard.exec",
        cbor_str_map(&[("tool", "read")]),
        FireContext {
            attrs: vec![("env".into(), "prod".into())],
            await_observers: false,
        },
    )
    .await
    .unwrap();
    assert!(r1.decision.is_none());
    assert_eq!(T3_HITS.load(Ordering::SeqCst), 0);

    // 不匹配 filter（env = "dev"）-> 计数器严格为 0
    let r2 = host_fire(
        &ek,
        "demo.guard.exec",
        cbor_str_map(&[("tool", "bash")]),
        FireContext {
            attrs: vec![("env".into(), "dev".into())],
            await_observers: false,
        },
    )
    .await
    .unwrap();
    assert!(r2.decision.is_none());
    assert_eq!(T3_HITS.load(Ordering::SeqCst), 0);

    // 同时命中 matcher 与 filter -> 调用真实插件槽位并阻断
    let r3 = host_fire(
        &ek,
        "demo.guard.exec",
        cbor_str_map(&[("tool", "bash")]),
        FireContext {
            attrs: vec![("env".into(), "prod".into())],
            await_observers: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(r3.decision.as_ref().map(|d| d.kind), Some(Decision::Deny));
    assert_eq!(T3_HITS.load(Ordering::SeqCst), 1);

    let r4 = host_fire(
        &ek,
        "demo.guard.exec",
        cbor_str_map(&[("tool", "sh")]),
        FireContext {
            attrs: vec![("env".into(), "prod".into())],
            await_observers: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(r4.decision.as_ref().map(|d| d.kind), Some(Decision::Deny));
    assert_eq!(T3_HITS.load(Ordering::SeqCst), 2);

    ek.shutdown().await.unwrap();
}

// ===========================================================================
// 场景 4：超时与失败策略（min(point_timeout, sub_timeout) + open/closed + 审计）
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_04_timeout_and_fail_policy_with_audit() {
    let ek = EmbeddedKernel::builder()
        .declare_hook_point(HookPointSpec {
            id: "demo.timeout.open".into(),
            mode: HookMode::Gate,
            payload_type: String::new(),
            matcher_field: None,
            timeout_ms: Some(1500),
            fail: FailPolicy::Open,
            aliases: Vec::new(),
            doc: "fail-open 超时测试点".into(),
        })
        .declare_hook_point(HookPointSpec {
            id: "demo.timeout.closed".into(),
            mode: HookMode::Gate,
            payload_type: String::new(),
            matcher_field: None,
            timeout_ms: Some(80),
            fail: FailPolicy::Closed,
            aliases: Vec::new(),
            doc: "fail-closed 超时测试点".into(),
        })
        // 点 1：min(1500, 80) = 80ms，慢处理器超时后 fail-open 放行并继续执行低优先级处理器
        .subscribe_native(
            SubscriptionSpec {
                point: "demo.timeout.open".into(),
                handler: "slow-open".into(),
                matcher: None,
                filter: Vec::new(),
                priority: 10,
                timeout_ms: Some(80),
            },
            native_handler(|_inv| async move {
                tokio::time::sleep(Duration::from_millis(2000)).await;
                Ok(HookOutcome {
                    decision: Some(DecisionOutcome {
                        kind: Decision::Deny,
                        reason: Some("不应生效".into()),
                    }),
                    ..HookOutcome::default()
                })
            }),
        )
        .subscribe_native(
            SubscriptionSpec {
                point: "demo.timeout.open".into(),
                handler: "fast-survivor".into(),
                matcher: None,
                filter: Vec::new(),
                priority: 20,
                timeout_ms: None,
            },
            native_handler(|_inv| async move {
                Ok(HookOutcome {
                    decision: Some(DecisionOutcome {
                        kind: Decision::Allow,
                        reason: Some("open-survived".into()),
                    }),
                    context: vec![b"survivor".to_vec()],
                    ..HookOutcome::default()
                })
            }),
        )
        // 点 2：min(80, 1500) = 80ms，慢处理器超时后 fail-closed 转为 Deny
        .subscribe_native(
            SubscriptionSpec {
                point: "demo.timeout.closed".into(),
                handler: "slow-closed".into(),
                matcher: None,
                filter: Vec::new(),
                priority: 10,
                timeout_ms: Some(1500),
            },
            native_handler(|_inv| async move {
                tokio::time::sleep(Duration::from_millis(2000)).await;
                Ok(HookOutcome {
                    decision: Some(DecisionOutcome {
                        kind: Decision::Allow,
                        reason: None,
                    }),
                    ..HookOutcome::default()
                })
            }),
        )
        .build()
        .await
        .unwrap();

    let mut audit_rx = ek.kernel().subscribe_audit();

    // 1. fail = open：验证 min(1500, 80) 生效、放行并产出审计事件
    let t0 = Instant::now();
    let open_out = host_fire(
        &ek,
        "demo.timeout.open",
        b"ping".to_vec(),
        FireContext::default(),
    )
    .await
    .unwrap();
    let elapsed_open = t0.elapsed();
    assert!(
        elapsed_open < Duration::from_millis(800),
        "应按 sub_timeout=80ms 提前超时而非等待 point_timeout=1500ms，实际耗时 {elapsed_open:?}"
    );
    assert_eq!(
        open_out.decision.as_ref().map(|d| d.kind),
        Some(Decision::Allow)
    );
    assert_eq!(open_out.context, vec![b"survivor".to_vec()]);

    let ev_open = tokio::time::timeout(Duration::from_secs(1), audit_rx.recv())
        .await
        .expect("fail-open 超时必须产出审计事件")
        .unwrap();
    match ev_open {
        AuditEvent::ManagementOp(msg) => {
            assert!(msg.contains("demo.timeout.open"), "意外审计内容: {msg}");
            assert!(msg.contains("slow-open"), "意外审计内容: {msg}");
        }
        other => panic!("期望 ManagementOp 审计事件，实际 {other:?}"),
    }

    // 2. fail = closed：验证 min(80, 1500) 生效、在 gate 下转为 Deny 并产出审计事件
    let t1 = Instant::now();
    let closed_out = host_fire(
        &ek,
        "demo.timeout.closed",
        b"ping".to_vec(),
        FireContext::default(),
    )
    .await
    .unwrap();
    let elapsed_closed = t1.elapsed();
    assert!(
        elapsed_closed < Duration::from_millis(800),
        "应按 point_timeout=80ms 提前超时而非等待 sub_timeout=1500ms，实际耗时 {elapsed_closed:?}"
    );
    let dec = closed_out
        .decision
        .expect("fail-closed gate 超时必须返回 Deny");
    assert_eq!(dec.kind, Decision::Deny);
    assert!(
        dec.reason
            .as_deref()
            .is_some_and(|r| r.contains("fail-closed")),
        "拒绝原因应标明 fail-closed: {:?}",
        dec.reason
    );

    let ev_closed = tokio::time::timeout(Duration::from_secs(1), audit_rx.recv())
        .await
        .expect("fail-closed 超时必须产出审计事件")
        .unwrap();
    match ev_closed {
        AuditEvent::ManagementOp(msg) => {
            assert!(msg.contains("demo.timeout.closed"), "意外审计内容: {msg}");
            assert!(msg.contains("slow-closed"), "意外审计内容: {msg}");
        }
        other => panic!("期望 ManagementOp 审计事件，实际 {other:?}"),
    }

    ek.shutdown().await.unwrap();
}

// ===========================================================================
// 场景 5：ACL 强约束 + Core 静态核心插件自动获得清单声明的 hooks.* 权限
// ===========================================================================

static T5_CORE_CTX: Mutex<Option<SdkHostContext>> = Mutex::new(None);
static T5_PLAIN_A_CTX: Mutex<Option<SdkHostContext>> = Mutex::new(None);
static T5_PLAIN_B_CTX: Mutex<Option<SdkHostContext>> = Mutex::new(None);
static T5_FIRE_C_CTX: Mutex<Option<SdkHostContext>> = Mutex::new(None);

struct Test05CorePlugin;
struct Test05PlainAPlugin;
struct Test05PlainBPlugin;
struct Test05FireCPlugin;

const T5_CORE_MANIFEST: &str = r#"schema = 1

[plugin]
name = "test.acl.core"
version = "1.0.0"
publisher = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k"

[runtime]
loader = "native"

[runtime.native.targets]
"placeholder-target" = "placeholder/libt5core"

[permissions.hooks]
declare = ["shared.ext.>"]
gate = ["shared.ext.>"]
fire = ["shared.ext.>"]
"#;

const T5_PLAIN_A_MANIFEST: &str = r#"schema = 1

[plugin]
name = "test.acl.plain-a"
version = "1.0.0"
publisher = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k"

[runtime]
loader = "native"

[runtime.native.targets]
"placeholder-target" = "placeholder/libt5a"
"#;

const T5_PLAIN_B_MANIFEST: &str = r#"schema = 1

[plugin]
name = "test.acl.plain-b"
version = "1.0.0"
publisher = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k"

[runtime]
loader = "native"

[runtime.native.targets]
"placeholder-target" = "placeholder/libt5b"
"#;

const T5_FIRE_C_MANIFEST: &str = r#"schema = 1

[plugin]
name = "test.acl.fire-c"
version = "1.0.0"
publisher = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k"

[runtime]
loader = "native"

[runtime.native.targets]
"placeholder-target" = "placeholder/libt5c"

[permissions.hooks]
fire = ["test.acl.plain-a.>"]
"#;

#[async_trait]
impl SdkPlugin for Test05CorePlugin {
    async fn init(ctx: &SdkHostContext) -> SdkResult<Self> {
        *T5_CORE_CTX.lock().unwrap() = Some(ctx.clone());
        Ok(Self)
    }
    async fn invoke(&self, call: Call) -> SdkResult<SdkReply> {
        Err(SdkError::invalid_argument(call.method))
    }
}

#[async_trait]
impl SdkPlugin for Test05PlainAPlugin {
    async fn init(ctx: &SdkHostContext) -> SdkResult<Self> {
        *T5_PLAIN_A_CTX.lock().unwrap() = Some(ctx.clone());
        Ok(Self)
    }
    async fn invoke(&self, call: Call) -> SdkResult<SdkReply> {
        Err(SdkError::invalid_argument(call.method))
    }
}

#[async_trait]
impl SdkPlugin for Test05PlainBPlugin {
    async fn init(ctx: &SdkHostContext) -> SdkResult<Self> {
        *T5_PLAIN_B_CTX.lock().unwrap() = Some(ctx.clone());
        Ok(Self)
    }
    async fn invoke(&self, call: Call) -> SdkResult<SdkReply> {
        Err(SdkError::invalid_argument(call.method))
    }
}

#[async_trait]
impl SdkPlugin for Test05FireCPlugin {
    async fn init(ctx: &SdkHostContext) -> SdkResult<Self> {
        *T5_FIRE_C_CTX.lock().unwrap() = Some(ctx.clone());
        Ok(Self)
    }
    async fn invoke(&self, call: Call) -> SdkResult<SdkReply> {
        Err(SdkError::invalid_argument(call.method))
    }
}

static T5_CORE_STATIC: StaticPlugin = static_plugin::<Test05CorePlugin>(T5_CORE_MANIFEST);
static T5_PLAIN_A_STATIC: StaticPlugin = static_plugin::<Test05PlainAPlugin>(T5_PLAIN_A_MANIFEST);
static T5_PLAIN_B_STATIC: StaticPlugin = static_plugin::<Test05PlainBPlugin>(T5_PLAIN_B_MANIFEST);
static T5_FIRE_C_STATIC: StaticPlugin = static_plugin::<Test05FireCPlugin>(T5_FIRE_C_MANIFEST);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_05_acl_enforcement_and_core_auto_grants() {
    let ek = EmbeddedKernel::builder()
        .static_core_plugin(&T5_CORE_STATIC)
        .build()
        .await
        .unwrap();

    // 安装无 hooks.* 权限的普通插件 A、B，以及仅具 hooks.fire 权限的插件 C
    let spec_a = PluginSpec::static_native(&T5_PLAIN_A_STATIC).unwrap();
    let spec_b = PluginSpec::static_native(&T5_PLAIN_B_STATIC).unwrap();
    let mut c_perms = KernelPermissions::default();
    c_perms.hooks.fire = vec!["test.acl.plain-a.>".into()];
    let spec_c = PluginSpec::static_native(&T5_FIRE_C_STATIC)
        .unwrap()
        .with_kernel_permissions(c_perms);

    ek.kernel().install_spec(spec_a).await.unwrap();
    ek.kernel().install_spec(spec_b).await.unwrap();
    ek.kernel().install_spec(spec_c).await.unwrap();

    let core_ctx = T5_CORE_CTX.lock().unwrap().take().unwrap();
    let plain_a = T5_PLAIN_A_CTX.lock().unwrap().take().unwrap();
    let plain_b = T5_PLAIN_B_CTX.lock().unwrap().take().unwrap();
    let fire_c = T5_FIRE_C_CTX.lock().unwrap().take().unwrap();

    // 1. Core 静态核心插件自动获得其清单声明的 hooks.* 权限：可声明外部命名空间点、订阅 gate 与触发
    let core_gate = SdkHookPointSpec::new("shared.ext.gate", SdkHookMode::Gate);
    core_ctx
        .ext()
        .declare_point(&core_gate, None)
        .await
        .unwrap();
    core_ctx
        .ext()
        .subscribe_with_fn(
            SdkSubscriptionSpec::new("shared.ext.gate", "core-guard"),
            None,
            |_req| async move { Ok(SdkHookOutcome::allow()) },
        )
        .await
        .unwrap();
    let core_fire = core_ctx
        .ext()
        .fire("shared.ext.gate", b"ok", &SdkFireContext::default())
        .await
        .unwrap();
    assert_eq!(
        core_fire.decision.as_ref().map(|d| d.kind),
        Some(SdkDecision::Allow)
    );

    // 2. 无 hooks.declare 不可声明外部命名空间点
    let err_declare = plain_a
        .ext()
        .declare_point(
            &SdkHookPointSpec::new("external.ns.point", SdkHookMode::Observe),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err_declare.code, SdkErrorCode::PermissionDenied);

    // 但允许声明自身命名空间前缀下的点
    plain_a
        .ext()
        .declare_point(
            &SdkHookPointSpec::new("test.acl.plain-a.own", SdkHookMode::Observe),
            None,
        )
        .await
        .unwrap();

    // 3. 无 hooks.gate 不可订阅 gate 点
    let err_gate_sub = plain_a
        .ext()
        .subscribe(
            &SdkSubscriptionSpec::new("shared.ext.gate", "unpriv-gate"),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err_gate_sub.code, SdkErrorCode::PermissionDenied);

    // 4. 非声明者且无 hooks.fire 不可触发点
    let err_fire = plain_b
        .ext()
        .fire("test.acl.plain-a.own", b"x", &SdkFireContext::default())
        .await
        .unwrap_err();
    assert_eq!(err_fire.code, SdkErrorCode::PermissionDenied);

    // 声明者本人触发放行
    plain_a
        .ext()
        .fire("test.acl.plain-a.own", b"x", &SdkFireContext::default())
        .await
        .unwrap();

    // 具备 hooks.fire 权限的插件 C 触发放行
    fire_c
        .ext()
        .fire("test.acl.plain-a.own", b"x", &SdkFireContext::default())
        .await
        .unwrap();

    ek.shutdown().await.unwrap();
}

// ===========================================================================
// 场景 6：层级 EffectScope 嵌套 LIFO 回收与 watch 事件流
// ===========================================================================

static T6_CTX: Mutex<Option<SdkHostContext>> = Mutex::new(None);

struct Test06ScopePlugin;

const T6_MANIFEST: &str = r#"schema = 1

[plugin]
name = "test.scope.owner"
version = "1.0.0"
publisher = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k"

[runtime]
loader = "native"

[runtime.native.targets]
"placeholder-target" = "placeholder/libt6"

[permissions.hooks]
declare = ["demo.scope.>"]
observe = ["demo.scope.>"]
fire = ["demo.scope.>"]

[[provides]]
interface = "test.scope.owner/root-svc@1.0.0"

[[provides]]
interface = "test.scope.owner/sess-svc@1.0.0"

[[provides]]
interface = "test.scope.owner/turn-svc@1.0.0"
"#;

#[async_trait]
impl SdkPlugin for Test06ScopePlugin {
    async fn init(ctx: &SdkHostContext) -> SdkResult<Self> {
        *T6_CTX.lock().unwrap() = Some(ctx.clone());
        Ok(Self)
    }
    async fn invoke(&self, call: Call) -> SdkResult<SdkReply> {
        Err(SdkError::invalid_argument(call.method))
    }
}

static T6_STATIC: StaticPlugin = static_plugin::<Test06ScopePlugin>(T6_MANIFEST);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_06_hierarchical_effect_scope_lifo_and_watch() {
    let ek = EmbeddedKernel::builder()
        .declare_hook_point(HookPointSpec {
            id: "demo.scope.ev".into(),
            mode: HookMode::Observe,
            payload_type: String::new(),
            matcher_field: None,
            timeout_ms: Some(1000),
            fail: FailPolicy::Open,
            aliases: Vec::new(),
            doc: "作用域观测点".into(),
        })
        .declare_extension_point("demo.scope.ext", None)
        .static_core_plugin(&T6_STATIC)
        .build()
        .await
        .unwrap();

    let ctx = T6_CTX.lock().unwrap().take().unwrap();
    let mut watch = ctx.ext().watch(Some("demo.scope.")).await.unwrap();

    // 建立 root -> session -> turn 三层作用域
    let root = ctx.scope_root(Some("root")).await.unwrap();
    let session = root.child("session").await.unwrap();
    let turn = session.child("turn").await.unwrap();

    // 每层依次绑定：能力注册 -> ext.subscribe -> ext.contribute
    let _reg_root = ctx
        .register_scoped(&root, "test.scope.owner/root-svc@1.0.0", &[])
        .await
        .unwrap();
    let sub_root = ctx
        .ext()
        .subscribe_with_fn(
            SdkSubscriptionSpec::new("demo.scope.ev", "on-root"),
            Some(&root),
            |_| async { Ok(SdkHookOutcome::empty()) },
        )
        .await
        .unwrap();
    let contrib_root = ctx
        .ext()
        .contribute("demo.scope.ext", b"root-item", Some(&root))
        .await
        .unwrap();

    let _reg_sess = ctx
        .register_scoped(&session, "test.scope.owner/sess-svc@1.0.0", &[])
        .await
        .unwrap();
    let sub_sess = ctx
        .ext()
        .subscribe_with_fn(
            SdkSubscriptionSpec::new("demo.scope.ev", "on-sess"),
            Some(&session),
            |_| async { Ok(SdkHookOutcome::empty()) },
        )
        .await
        .unwrap();
    let contrib_sess = ctx
        .ext()
        .contribute("demo.scope.ext", b"sess-item", Some(&session))
        .await
        .unwrap();

    let _reg_turn = ctx
        .register_scoped(&turn, "test.scope.owner/turn-svc@1.0.0", &[])
        .await
        .unwrap();
    let sub_turn = ctx
        .ext()
        .subscribe_with_fn(
            SdkSubscriptionSpec::new("demo.scope.ev", "on-turn"),
            Some(&turn),
            |_| async { Ok(SdkHookOutcome::empty()) },
        )
        .await
        .unwrap();
    let contrib_turn = ctx
        .ext()
        .contribute("demo.scope.ext", b"turn-item", Some(&turn))
        .await
        .unwrap();

    // 排空此前注册产生的 6 条 Subscribed/Contributed 事件
    for _ in 0..6 {
        let ev = tokio::time::timeout(Duration::from_secs(1), watch.next())
            .await
            .expect("应收到注册事件")
            .unwrap()
            .unwrap();
        assert!(matches!(
            ev,
            SdkExtEvent::Subscribed(_, _) | SdkExtEvent::Contributed(_, _)
        ));
    }

    assert_eq!(ek.ext().list_subscriptions("demo.scope.ev").len(), 3);
    assert_eq!(ek.ext().list_contributions("demo.scope.ext").len(), 3);
    assert!(ctx
        .lookup_one("test.scope.owner/turn-svc@^1", "", BindMode::Rebindable)
        .is_ok());

    // 1. 丢弃 turn 层：仅撤销 turn 层（且按 LIFO：Withdrawn 先于 Unsubscribed），保留 session 与 root
    drop(turn);
    let mut turn_events = Vec::new();
    for _ in 0..2 {
        let ev = tokio::time::timeout(Duration::from_secs(2), watch.next())
            .await
            .expect("丢弃 turn 应产生 2 条撤销事件")
            .unwrap()
            .unwrap();
        turn_events.push(ev);
    }
    assert_eq!(
        turn_events,
        vec![
            SdkExtEvent::Withdrawn(contrib_turn),
            SdkExtEvent::Unsubscribed(sub_turn),
        ],
        "turn 层必须按 LIFO 逆序撤销（先 Withdrawn 后 Unsubscribed）"
    );
    assert_eq!(
        ctx.lookup_one("test.scope.owner/turn-svc@^1", "", BindMode::Rebindable)
            .unwrap_err()
            .code,
        SdkErrorCode::NotFound
    );
    assert!(ctx
        .lookup_one("test.scope.owner/sess-svc@^1", "", BindMode::Rebindable)
        .is_ok());
    assert!(ctx
        .lookup_one("test.scope.owner/root-svc@^1", "", BindMode::Rebindable)
        .is_ok());
    assert_eq!(ek.ext().list_subscriptions("demo.scope.ev").len(), 2);
    assert_eq!(ek.ext().list_contributions("demo.scope.ext").len(), 2);

    // 2. 丢弃 session 层：按 LIFO 撤销 session 层并保留 root 层
    drop(session);
    let mut sess_events = Vec::new();
    for _ in 0..2 {
        let ev = tokio::time::timeout(Duration::from_secs(2), watch.next())
            .await
            .expect("丢弃 session 应产生 2 条撤销事件")
            .unwrap()
            .unwrap();
        sess_events.push(ev);
    }
    assert_eq!(
        sess_events,
        vec![
            SdkExtEvent::Withdrawn(contrib_sess),
            SdkExtEvent::Unsubscribed(sub_sess),
        ],
        "session 层必须按 LIFO 逆序撤销"
    );
    assert_eq!(
        ctx.lookup_one("test.scope.owner/sess-svc@^1", "", BindMode::Rebindable)
            .unwrap_err()
            .code,
        SdkErrorCode::NotFound
    );
    assert!(ctx
        .lookup_one("test.scope.owner/root-svc@^1", "", BindMode::Rebindable)
        .is_ok());

    let remaining_subs = ek.ext().list_subscriptions("demo.scope.ev");
    assert_eq!(remaining_subs.len(), 1);
    assert_eq!(remaining_subs[0].id, sub_root);
    let remaining_contribs = ek.ext().list_contributions("demo.scope.ext");
    assert_eq!(remaining_contribs.len(), 1);
    assert_eq!(remaining_contribs[0].id, contrib_root);

    // 3. 最后丢弃 root 层：全部清空
    drop(root);
    let mut root_events = Vec::new();
    for _ in 0..2 {
        let ev = tokio::time::timeout(Duration::from_secs(2), watch.next())
            .await
            .expect("丢弃 root 应产生 2 条撤销事件")
            .unwrap()
            .unwrap();
        root_events.push(ev);
    }
    assert_eq!(
        root_events,
        vec![
            SdkExtEvent::Withdrawn(contrib_root),
            SdkExtEvent::Unsubscribed(sub_root),
        ]
    );
    assert_eq!(
        ctx.lookup_one("test.scope.owner/root-svc@^1", "", BindMode::Rebindable)
            .unwrap_err()
            .code,
        SdkErrorCode::NotFound
    );
    assert!(ek.ext().list_subscriptions("demo.scope.ev").is_empty());
    assert!(ek.ext().list_contributions("demo.scope.ext").is_empty());

    drop(watch);
    ek.shutdown().await.unwrap();
}

// ===========================================================================
// 场景 7：`owner-only` 作用域句柄防越权转移
// ===========================================================================

static T7_A_CTX: Mutex<Option<SdkHostContext>> = Mutex::new(None);
static T7_B_CALLS: AtomicUsize = AtomicUsize::new(0);

struct Test07PluginA;
struct Test07PluginB;

const T7_A_MANIFEST: &str = r#"schema = 1

[plugin]
name = "test.ownonly.a"
version = "1.0.0"
publisher = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k"

[runtime]
loader = "native"

[runtime.native.targets]
"placeholder-target" = "placeholder/libt7a"

[contracts]
"test.ownonly.b" = "^1"

[[requires]]
interface = "test.ownonly.b/sink@^1"

[permissions.hooks]
observe = ["demo.ownonly.>"]
"#;

const T7_B_MANIFEST: &str = r#"schema = 1

[plugin]
name = "test.ownonly.b"
version = "1.0.0"
publisher = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k"

[runtime]
loader = "native"

[runtime.native.targets]
"placeholder-target" = "placeholder/libt7b"

[[provides]]
interface = "test.ownonly.b/sink@1.0.0"
"#;

#[async_trait]
impl SdkPlugin for Test07PluginA {
    async fn init(ctx: &SdkHostContext) -> SdkResult<Self> {
        *T7_A_CTX.lock().unwrap() = Some(ctx.clone());
        Ok(Self)
    }
    async fn invoke(&self, call: Call) -> SdkResult<SdkReply> {
        Err(SdkError::invalid_argument(call.method))
    }
}

#[async_trait]
impl SdkPlugin for Test07PluginB {
    async fn init(ctx: &SdkHostContext) -> SdkResult<Self> {
        ctx.register("test.ownonly.b/sink@1.0.0", &[])?;
        Ok(Self)
    }
    async fn invoke(&self, _call: Call) -> SdkResult<SdkReply> {
        T7_B_CALLS.fetch_add(1, Ordering::SeqCst);
        Ok(SdkReply::new("received", Codec::Raw))
    }
}

static T7_A_STATIC: StaticPlugin = static_plugin::<Test07PluginA>(T7_A_MANIFEST);
static T7_B_STATIC: StaticPlugin = static_plugin::<Test07PluginB>(T7_B_MANIFEST);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_07_owner_only_scope_handle_transfer_restrictions() {
    T7_B_CALLS.store(0, Ordering::SeqCst);
    let ek = EmbeddedKernel::builder()
        .declare_hook_point(HookPointSpec {
            id: "demo.ownonly.ev".into(),
            mode: HookMode::Observe,
            payload_type: String::new(),
            matcher_field: None,
            timeout_ms: Some(1000),
            fail: FailPolicy::Open,
            aliases: Vec::new(),
            doc: "owner-only 借用测试点".into(),
        })
        .static_core_plugin(&T7_B_STATIC)
        .static_core_plugin(&T7_A_STATIC)
        .build()
        .await
        .unwrap();

    let ctx_a = T7_A_CTX.lock().unwrap().take().unwrap();
    let sink_b = ctx_a
        .lookup_one("test.ownonly.b/sink@^1", "", BindMode::Rebindable)
        .unwrap();

    // 1. 尝试把 borrow<scope> 传给非内置插件 B -> 路由器以 PermissionDenied 拒绝
    let scope_for_borrow = ctx_a.scope_root(Some("private-borrow")).await.unwrap();
    let borrow_err = ctx_a
        .invoke_with_handles(
            sink_b,
            "steal-borrow",
            Bytes::new(),
            Codec::Raw,
            SdkInvokeOpts::default(),
            vec![Arg::Borrow(scope_for_borrow.handle())],
        )
        .await
        .unwrap_err();
    assert_eq!(borrow_err.code, SdkErrorCode::PermissionDenied);

    // 2. 尝试把 own<scope> 传给非内置插件 B 与内置服务 zpf.kernel/ext -> 均以 PermissionDenied 拒绝
    let scope_svc = ctx_a
        .lookup_one("zpf.kernel/scope@^2", "", BindMode::Rebindable)
        .unwrap();
    let mut raw_root_reply = ctx_a
        .invoke(
            scope_svc,
            "root",
            Bytes::from(cbor_str_map(&[("label", "private-own")])),
            Codec::Cbor,
            SdkInvokeOpts::default(),
        )
        .await
        .unwrap();
    let raw_own_scope = raw_root_reply.handles.remove(0);
    let own_err = ctx_a
        .invoke_with_handles(
            sink_b,
            "steal-own",
            Bytes::new(),
            Codec::Raw,
            SdkInvokeOpts::default(),
            vec![Arg::Own(raw_own_scope)],
        )
        .await
        .unwrap_err();
    assert_eq!(own_err.code, SdkErrorCode::PermissionDenied);
    assert_eq!(
        T7_B_CALLS.load(Ordering::SeqCst),
        0,
        "被拒绝的句柄转移绝不能触达目标插件 B"
    );

    let mut raw_root_reply_ext = ctx_a
        .invoke(
            scope_svc,
            "root",
            Bytes::from(cbor_str_map(&[("label", "private-own-ext")])),
            Codec::Cbor,
            SdkInvokeOpts::default(),
        )
        .await
        .unwrap();
    let _ = ctx_a.release(scope_svc);
    let raw_own_for_ext = raw_root_reply_ext.handles.remove(0);
    let ext_svc = ctx_a
        .lookup_one("zpf.kernel/ext@^2", "", BindMode::Rebindable)
        .unwrap();
    let own_ext_err = ctx_a
        .invoke_with_handles(
            ext_svc,
            "list-points",
            Bytes::from_static(&[0xa0]),
            Codec::Cbor,
            SdkInvokeOpts::default(),
            vec![Arg::Own(raw_own_for_ext)],
        )
        .await
        .unwrap_err();
    let _ = ctx_a.release(ext_svc);
    assert_eq!(own_ext_err.code, SdkErrorCode::PermissionDenied);

    // 3. 借给内核内置服务 zpf.kernel/ext -> 放行并成功绑定作用域
    let sub_id = ctx_a
        .ext()
        .subscribe_with_fn(
            SdkSubscriptionSpec::new("demo.ownonly.ev", "legit-ext-borrow"),
            Some(&scope_for_borrow),
            |_| async { Ok(SdkHookOutcome::empty()) },
        )
        .await
        .unwrap();
    assert!(ek
        .ext()
        .list_subscriptions("demo.ownonly.ev")
        .iter()
        .any(|s| s.id == sub_id));
    assert_eq!(scope_for_borrow.label().await.unwrap(), "private-borrow");

    drop(scope_for_borrow);
    wait_until(
        Duration::from_secs(2),
        "作用域丢弃后订阅应撤销",
        || ek.ext().list_subscriptions("demo.ownonly.ev").is_empty(),
    )
    .await;

    let _ = ctx_a.release(sink_b);
    ek.shutdown().await.unwrap();
}

// ===========================================================================
// 场景 8：并发 fire 期间撤销作用域的快照语义
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_08_concurrent_fire_scope_revocation_snapshot_semantics() {
    let ek = EmbeddedKernel::builder()
        .declare_hook_point(HookPointSpec {
            id: "demo.snap.tx".into(),
            mode: HookMode::Transform,
            payload_type: String::new(),
            matcher_field: None,
            timeout_ms: Some(3000),
            fail: FailPolicy::Closed,
            aliases: Vec::new(),
            doc: "并发快照测试点".into(),
        })
        .build()
        .await
        .unwrap();

    let host = ek.kernel().host_context();
    let host_root = ek.scopes().root_of(host.instance_id());
    let sub_scope = ek
        .scopes()
        .create_child(host.instance_id(), host_root, "ephemeral-sub".into())
        .unwrap();

    let entered = Arc::new(Notify::new());
    let proceed = Arc::new(Notify::new());
    let call_count = Arc::new(AtomicUsize::new(0));

    let entered_c = entered.clone();
    let proceed_c = proceed.clone();
    let call_count_c = call_count.clone();

    ek.ext()
        .subscribe_native(
            host.caller(),
            sub_scope,
            SubscriptionSpec {
                point: "demo.snap.tx".into(),
                handler: "slow-snap-tx".into(),
                matcher: None,
                filter: Vec::new(),
                priority: 10,
                timeout_ms: None,
            },
            native_handler(move |inv| {
                let entered = entered_c.clone();
                let proceed = proceed_c.clone();
                let calls = call_count_c.clone();
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    entered.notify_one();
                    proceed.notified().await;
                    let mut out = inv.payload;
                    out.extend_from_slice(b":completed");
                    Ok(HookOutcome {
                        replace: Some(out),
                        ..HookOutcome::default()
                    })
                }
            }),
        )
        .unwrap();

    // 1. 发起在途 fire 并确认慢处理器已进入执行
    let ext_bg = ek.ext().clone();
    let caller_bg = host.caller().clone();
    let inflight_task = tokio::spawn(async move {
        ext_bg
            .fire(
                &caller_bg,
                &KernelPermissions::full_host(),
                true,
                "demo.snap.tx",
                b"inflight".to_vec(),
                FireContext::default(),
                Vec::new(),
                None,
                None,
            )
            .await
    });

    tokio::time::timeout(Duration::from_secs(2), entered.notified())
        .await
        .expect("慢处理器应进入执行");

    // 2. 在处理器中途销毁其作用域
    ek.scopes().dispose_scope(sub_scope);
    assert!(
        ek.ext().list_subscriptions("demo.snap.tx").is_empty(),
        "作用域销毁后订阅必须立刻从注册表移除"
    );

    // 3. 发起新的 fire：必须立刻返回原载荷且绝不再命中已撤销订阅者
    let fresh = host_fire(
        &ek,
        "demo.snap.tx",
        b"after-revoke".to_vec(),
        FireContext::default(),
    )
    .await
    .unwrap();
    assert_eq!(fresh.replace.as_deref(), Some(b"after-revoke".as_slice()));
    assert_eq!(
        call_count.load(Ordering::SeqCst),
        1,
        "新 fire 不得命中已撤销的订阅者"
    );

    // 4. 放行在途处理器：在途 fire 安全收尾
    proceed.notify_one();
    let inflight_out = tokio::time::timeout(Duration::from_secs(2), inflight_task)
        .await
        .expect("在途 fire 应正常收尾")
        .unwrap()
        .unwrap();
    assert_eq!(
        inflight_out.replace.as_deref(),
        Some(b"inflight:completed".as_slice())
    );
    assert_eq!(call_count.load(Ordering::SeqCst), 1);

    ek.shutdown().await.unwrap();
}

// ===========================================================================
// 场景 9：懒激活插件首次 fire 命中 matcher 时激活，不命中不激活
// ===========================================================================

static T9_INIT_COUNT: AtomicUsize = AtomicUsize::new(0);
static T9_HANDLER_HITS: AtomicUsize = AtomicUsize::new(0);

struct Test09LazyHookPlugin;

const T9_LAZY_MANIFEST: &str = r#"schema = 1

[plugin]
name = "test.lazy.guard"
version = "1.0.0"
publisher = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k"

[runtime]
loader = "native"

[runtime.native.targets]
"placeholder-target" = "placeholder/libt9lazy"

[runtime.lifecycle]
activation = "lazy"

[permissions.hooks]
gate = ["demo.lazy.>"]

[[hooks]]
point = "demo.lazy.gate"
handler = "lazy-deploy-guard"
matcher = "deploy|release"
priority = 10
"#;

#[async_trait]
impl SdkPlugin for Test09LazyHookPlugin {
    async fn init(ctx: &SdkHostContext) -> SdkResult<Self> {
        T9_INIT_COUNT.fetch_add(1, Ordering::SeqCst);
        ctx.register_hook_handler("lazy-deploy-guard", |_req| async move {
            T9_HANDLER_HITS.fetch_add(1, Ordering::SeqCst);
            Ok(SdkHookOutcome::deny("lazy-blocked"))
        });
        Ok(Self)
    }

    async fn invoke(&self, call: Call) -> SdkResult<SdkReply> {
        Err(SdkError::invalid_argument(call.method))
    }
}

static T9_LAZY_STATIC: StaticPlugin = static_plugin::<Test09LazyHookPlugin>(T9_LAZY_MANIFEST);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_09_lazy_plugin_activates_on_matching_fire_only() {
    T9_INIT_COUNT.store(0, Ordering::SeqCst);
    T9_HANDLER_HITS.store(0, Ordering::SeqCst);

    let ek = EmbeddedKernel::builder()
        .declare_hook_point(HookPointSpec {
            id: "demo.lazy.gate".into(),
            mode: HookMode::Gate,
            payload_type: String::new(),
            matcher_field: Some("action".into()),
            timeout_ms: Some(2000),
            fail: FailPolicy::Closed,
            aliases: Vec::new(),
            doc: "懒激活门禁点".into(),
        })
        .static_core_plugin(&T9_LAZY_STATIC)
        .build()
        .await
        .unwrap();

    // 1. 启动后保持 Resolved，未执行 init，但静态 [[hooks]] 订阅已预发布且活跃
    assert_eq!(
        ek.kernel().state("test.lazy.guard"),
        Some(PluginState::Resolved)
    );
    assert_eq!(T9_INIT_COUNT.load(Ordering::SeqCst), 0);
    let subs = ek.ext().list_subscriptions("demo.lazy.gate");
    assert_eq!(subs.len(), 1);
    assert!(!subs[0].dormant);

    // 2. 不命中 matcher 的 fire 绝不触发懒激活
    let miss_out = host_fire(
        &ek,
        "demo.lazy.gate",
        cbor_str_map(&[("action", "read")]),
        FireContext::default(),
    )
    .await
    .unwrap();
    assert!(miss_out.decision.is_none());
    assert_eq!(
        ek.kernel().state("test.lazy.guard"),
        Some(PluginState::Resolved)
    );
    assert_eq!(T9_INIT_COUNT.load(Ordering::SeqCst), 0);
    assert_eq!(T9_HANDLER_HITS.load(Ordering::SeqCst), 0);

    // 3. 首次命中 matcher 的 fire 自动单飞激活并进入 Active，返回预期裁决
    let hit_out = host_fire(
        &ek,
        "demo.lazy.gate",
        cbor_str_map(&[("action", "deploy")]),
        FireContext::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        hit_out.decision,
        Some(DecisionOutcome {
            kind: Decision::Deny,
            reason: Some("lazy-blocked".into()),
        })
    );
    assert_eq!(
        ek.kernel().state("test.lazy.guard"),
        Some(PluginState::Active)
    );
    assert_eq!(T9_INIT_COUNT.load(Ordering::SeqCst), 1);
    assert_eq!(T9_HANDLER_HITS.load(Ordering::SeqCst), 1);

    // 4. 再次命中复用已激活实例，不再重复 init
    let hit2 = host_fire(
        &ek,
        "demo.lazy.gate",
        cbor_str_map(&[("action", "release")]),
        FireContext::default(),
    )
    .await
    .unwrap();
    assert_eq!(hit2.decision.as_ref().map(|d| d.kind), Some(Decision::Deny));
    assert_eq!(T9_INIT_COUNT.load(Ordering::SeqCst), 1);
    assert_eq!(T9_HANDLER_HITS.load(Ordering::SeqCst), 2);

    ek.shutdown().await.unwrap();
}

// ===========================================================================
// 场景 10：`PayloadValidator` 在 strict / dev 模式下调用前拦截非法载荷
// ===========================================================================

struct RequiredCmdValidator {
    checked: Arc<AtomicUsize>,
}

impl PayloadValidator for RequiredCmdValidator {
    fn validate(&self, payload_type: &str, cbor_payload: &[u8]) -> KernelResult<()> {
        self.checked.fetch_add(1, Ordering::SeqCst);
        if payload_type != "demo:tool/req" {
            return Ok(());
        }
        let val: JsonValue = cbor_from_slice(cbor_payload).map_err(|e| {
            ZpfError::new(ErrorCode::InvalidArgument, format!("CBOR 解码失败: {e}"))
        })?;
        let ok = val
            .get("cmd")
            .and_then(JsonValue::as_str)
            .is_some_and(|s| !s.is_empty());
        if ok {
            Ok(())
        } else {
            Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                "载荷缺少非空字符串字段 `cmd`",
            ))
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_10_payload_validator_strict_and_dev_rejection() {
    for policy in [
        SecurityPolicy::strict_default(),
        SecurityPolicy::dev_default(),
    ] {
        let checked = Arc::new(AtomicUsize::new(0));
        let subscriber_hits = Arc::new(AtomicUsize::new(0));
        let sub_hits_c = subscriber_hits.clone();

        let ek = EmbeddedKernel::builder()
            .security_policy(policy.clone())
            .declare_hook_point(HookPointSpec {
                id: "demo.val.gate".into(),
                mode: HookMode::Gate,
                payload_type: "demo:tool/req".into(),
                matcher_field: None,
                timeout_ms: Some(1000),
                fail: FailPolicy::Closed,
                aliases: Vec::new(),
                doc: "载荷校验门禁点".into(),
            })
            .subscribe_native(
                SubscriptionSpec {
                    point: "demo.val.gate".into(),
                    handler: "counted-sub".into(),
                    matcher: None,
                    filter: Vec::new(),
                    priority: 10,
                    timeout_ms: None,
                },
                native_handler(move |_inv| {
                    let hits = sub_hits_c.clone();
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        Ok(HookOutcome {
                            decision: Some(DecisionOutcome {
                                kind: Decision::Allow,
                                reason: None,
                            }),
                            ..HookOutcome::default()
                        })
                    }
                }),
            )
            .payload_validator(Arc::new(RequiredCmdValidator {
                checked: checked.clone(),
            }))
            .build()
            .await
            .unwrap();

        // 连续 3 次非法载荷均在调用订阅者前被拦截（strict/dev 均为全量校验）
        for bad_payload in [
            cbor_json(&json!({"other": 1})),
            cbor_json(&json!({"cmd": ""})),
            vec![0xff, 0xff],
        ] {
            let err = host_fire(&ek, "demo.val.gate", bad_payload, FireContext::default())
                .await
                .unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::InvalidArgument,
                "mode={:?}",
                policy.mode
            );
        }
        assert_eq!(
            subscriber_hits.load(Ordering::SeqCst),
            0,
            "非法载荷必须在调用订阅者之前被拦截（mode={:?}）",
            policy.mode
        );
        assert_eq!(checked.load(Ordering::SeqCst), 3);

        // 合法载荷放行并调用订阅者
        let ok = host_fire(
            &ek,
            "demo.val.gate",
            cbor_json(&json!({"cmd": "ls -la"})),
            FireContext::default(),
        )
        .await
        .unwrap();
        assert_eq!(ok.decision.as_ref().map(|d| d.kind), Some(Decision::Allow));
        assert_eq!(subscriber_hits.load(Ordering::SeqCst), 1);
        assert_eq!(checked.load(Ordering::SeqCst), 4);

        ek.shutdown().await.unwrap();
    }
}

// ===========================================================================
// 场景 11：递归深度防环（达到 MAX_CALL_DEPTH = 32 返回 PermissionDenied 且不栈溢出）
// ===========================================================================

static T11_CTX: Mutex<Option<SdkHostContext>> = Mutex::new(None);
static T11_DEPTH_HITS: AtomicUsize = AtomicUsize::new(0);

struct Test11LoopPlugin;

const T11_MANIFEST: &str = r#"schema = 1

[plugin]
name = "test.loop.reentrant"
version = "1.0.0"
publisher = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k"

[runtime]
loader = "native"

[runtime.native.targets]
"placeholder-target" = "placeholder/libt11loop"

[permissions.hooks]
transform = ["demo.loop.>"]
fire = ["demo.loop.>"]
"#;

#[async_trait]
impl SdkPlugin for Test11LoopPlugin {
    async fn init(ctx: &SdkHostContext) -> SdkResult<Self> {
        *T11_CTX.lock().unwrap() = Some(ctx.clone());
        Ok(Self)
    }

    async fn invoke(&self, call: Call) -> SdkResult<SdkReply> {
        Err(SdkError::invalid_argument(call.method))
    }
}

static T11_STATIC: StaticPlugin = static_plugin::<Test11LoopPlugin>(T11_MANIFEST);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_11_recursive_fire_depth_limit_breaks_loop() {
    T11_DEPTH_HITS.store(0, Ordering::SeqCst);

    let ek = EmbeddedKernel::builder()
        .declare_hook_point(HookPointSpec {
            id: "demo.loop.ping".into(),
            mode: HookMode::Transform,
            payload_type: String::new(),
            matcher_field: None,
            timeout_ms: Some(5000),
            fail: FailPolicy::Closed,
            aliases: Vec::new(),
            doc: "递归防环测试点".into(),
        })
        .static_core_plugin(&T11_STATIC)
        .build()
        .await
        .unwrap();

    let ctx = T11_CTX.lock().unwrap().take().unwrap();
    let ctx_for_cb = ctx.clone();
    ctx.ext()
        .subscribe_with_fn(
            SdkSubscriptionSpec::new("demo.loop.ping", "recursive-reenter"),
            None,
            move |req| {
                let ctx = ctx_for_cb.clone();
                async move {
                    T11_DEPTH_HITS.fetch_add(1, Ordering::SeqCst);
                    ctx.ext()
                        .fire("demo.loop.ping", &req.payload, &SdkFireContext::default())
                        .await
                }
            },
        )
        .await
        .unwrap();

    let err = ctx
        .ext()
        .fire("demo.loop.ping", b"seed", &SdkFireContext::default())
        .await
        .expect_err("自递归 Hook 必须在达到 MAX_CALL_DEPTH = 32 时熔断");
    assert_eq!(
        err.code,
        SdkErrorCode::PermissionDenied,
        "内核 acl::check_depth 应返回 PermissionDenied，实际 {err}"
    );
    assert!(
        err.message.contains("32"),
        "错误信息应包含深度上限 32: {}",
        err.message
    );
    let hits = T11_DEPTH_HITS.load(Ordering::SeqCst);
    assert!(
        hits > 0 && hits <= MAX_CALL_DEPTH,
        "递归命中次数应受限于 MAX_CALL_DEPTH ({MAX_CALL_DEPTH})，实际 {hits}"
    );

    ek.shutdown().await.unwrap();
}

// ===========================================================================
// 场景 12：热卸载零残留与别名释放复用
// ===========================================================================

static T12_DECL_CTX: Mutex<Option<SdkHostContext>> = Mutex::new(None);
static T12_SUB_CTX: Mutex<Option<SdkHostContext>> = Mutex::new(None);
static T12_REDECL_CTX: Mutex<Option<SdkHostContext>> = Mutex::new(None);

struct Test12DeclarerPlugin;
struct Test12SubscriberPlugin;
struct Test12RedeclarerPlugin;

const T12_DECL_MANIFEST: &str = r#"schema = 1

[plugin]
name = "test.hot.declarer"
version = "1.0.0"
publisher = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k"

[runtime]
loader = "native"

[runtime.native.targets]
"placeholder-target" = "placeholder/libt12decl"

[permissions.hooks]
declare = ["demo.hot.>", "legacy:HotGate"]
fire = ["demo.hot.>"]
"#;

const T12_SUB_MANIFEST: &str = r#"schema = 1

[plugin]
name = "test.hot.subscriber"
version = "1.0.0"
publisher = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k"

[runtime]
loader = "native"

[runtime.native.targets]
"placeholder-target" = "placeholder/libt12sub"

[permissions.hooks]
gate = ["demo.hot.>"]
"#;

const T12_REDECL_MANIFEST: &str = r#"schema = 1

[plugin]
name = "test.hot.redeclarer"
version = "1.0.0"
publisher = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k"

[runtime]
loader = "native"

[runtime.native.targets]
"placeholder-target" = "placeholder/libt12redecl"

[permissions.hooks]
declare = ["demo.hot.>", "legacy:HotGate"]
gate = ["demo.hot.>"]
fire = ["demo.hot.>"]
"#;

#[async_trait]
impl SdkPlugin for Test12DeclarerPlugin {
    async fn init(ctx: &SdkHostContext) -> SdkResult<Self> {
        *T12_DECL_CTX.lock().unwrap() = Some(ctx.clone());
        Ok(Self)
    }
    async fn invoke(&self, call: Call) -> SdkResult<SdkReply> {
        Err(SdkError::invalid_argument(call.method))
    }
}

#[async_trait]
impl SdkPlugin for Test12SubscriberPlugin {
    async fn init(ctx: &SdkHostContext) -> SdkResult<Self> {
        *T12_SUB_CTX.lock().unwrap() = Some(ctx.clone());
        Ok(Self)
    }
    async fn invoke(&self, call: Call) -> SdkResult<SdkReply> {
        Err(SdkError::invalid_argument(call.method))
    }
}

#[async_trait]
impl SdkPlugin for Test12RedeclarerPlugin {
    async fn init(ctx: &SdkHostContext) -> SdkResult<Self> {
        *T12_REDECL_CTX.lock().unwrap() = Some(ctx.clone());
        Ok(Self)
    }
    async fn invoke(&self, call: Call) -> SdkResult<SdkReply> {
        Err(SdkError::invalid_argument(call.method))
    }
}

static T12_DECL_STATIC: StaticPlugin = static_plugin::<Test12DeclarerPlugin>(T12_DECL_MANIFEST);
static T12_SUB_STATIC: StaticPlugin = static_plugin::<Test12SubscriberPlugin>(T12_SUB_MANIFEST);
static T12_REDECL_STATIC: StaticPlugin =
    static_plugin::<Test12RedeclarerPlugin>(T12_REDECL_MANIFEST);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_12_hot_unload_zero_residual_and_alias_reuse() {
    let kernel = Kernel::builder()
        .plugin(
            PluginSpec::static_native(&T12_DECL_STATIC)
                .unwrap()
                .with_kernel_permissions(full_hook_perms()),
        )
        .plugin(
            PluginSpec::static_native(&T12_SUB_STATIC)
                .unwrap()
                .with_kernel_permissions(full_hook_perms()),
        )
        .build()
        .unwrap();
    kernel.start().await.unwrap();

    let decl_ctx = T12_DECL_CTX.lock().unwrap().take().unwrap();
    let sub_ctx = T12_SUB_CTX.lock().unwrap().take().unwrap();

    // 1. 声明带别名的 Hook 点与扩展点，并各自提交贡献和订阅
    let mut pt = SdkHookPointSpec::new("demo.hot.gate", SdkHookMode::Gate);
    pt.aliases = vec!["legacy:HotGate".into()];
    pt.fail = SdkFailPolicy::Closed;
    decl_ctx.ext().declare_point(&pt, None).await.unwrap();
    decl_ctx
        .ext()
        .declare_extension_point("demo.hot.ext", None, "热卸载扩展点", None)
        .await
        .unwrap();
    decl_ctx
        .ext()
        .contribute("demo.hot.ext", b"from-declarer", None)
        .await
        .unwrap();

    sub_ctx
        .ext()
        .subscribe_with_fn(
            SdkSubscriptionSpec::new("demo.hot.gate", "sub-guard"),
            None,
            |_| async { Ok(SdkHookOutcome::allow()) },
        )
        .await
        .unwrap();
    sub_ctx
        .ext()
        .contribute("demo.hot.ext", b"from-subscriber", None)
        .await
        .unwrap();

    assert_eq!(kernel.ext().list_points(Some("demo.hot.")).len(), 1);
    assert_eq!(kernel.ext().list_subscriptions("demo.hot.gate").len(), 1);
    assert_eq!(kernel.ext().list_contributions("demo.hot.ext").len(), 2);

    // 2. 热卸载订阅者插件：其订阅与贡献立刻清空，声明者的点与贡献保留
    drop(sub_ctx);
    kernel
        .unload("test.hot.subscriber", UnloadPolicy::Block)
        .await
        .unwrap();
    assert_eq!(kernel.ext().list_points(Some("demo.hot.")).len(), 1);
    assert!(kernel.ext().list_subscriptions("demo.hot.gate").is_empty());
    let contribs_mid = kernel.ext().list_contributions("demo.hot.ext");
    assert_eq!(contribs_mid.len(), 1);
    assert_eq!(contribs_mid[0].owner, "test.hot.declarer");

    // 3. 热卸载声明者插件：点、订阅、贡献全部归零
    drop(decl_ctx);
    kernel
        .unload("test.hot.declarer", UnloadPolicy::Block)
        .await
        .unwrap();
    assert!(kernel.ext().list_points(Some("demo.hot.")).is_empty());
    assert!(kernel.ext().list_subscriptions("demo.hot.gate").is_empty());
    assert!(kernel.ext().list_subscriptions("legacy:HotGate").is_empty());
    assert!(kernel.ext().list_contributions("demo.hot.ext").is_empty());

    // 4. 新插件重新声明同一别名 `legacy:HotGate` 成功并可正常触发
    kernel
        .install_spec(
            PluginSpec::static_native(&T12_REDECL_STATIC)
                .unwrap()
                .with_kernel_permissions(full_hook_perms()),
        )
        .await
        .unwrap();
    let redecl_ctx = T12_REDECL_CTX.lock().unwrap().take().unwrap();
    let mut pt2 = SdkHookPointSpec::new("demo.hot.v2", SdkHookMode::Gate);
    pt2.aliases = vec!["legacy:HotGate".into()];
    redecl_ctx.ext().declare_point(&pt2, None).await.unwrap();
    redecl_ctx
        .ext()
        .subscribe_with_fn(
            SdkSubscriptionSpec::new("legacy:HotGate", "v2-handler"),
            None,
            |_| async {
                Ok(SdkHookOutcome {
                    decision: Some(SdkDecisionOutcome {
                        kind: SdkDecision::Allow,
                        reason: Some("redeclared-ok".into()),
                    }),
                    ..SdkHookOutcome::default()
                })
            },
        )
        .await
        .unwrap();

    let out = redecl_ctx
        .ext()
        .fire("legacy:HotGate", b"reused", &SdkFireContext::default())
        .await
        .unwrap();
    assert_eq!(
        out.decision,
        Some(SdkDecisionOutcome {
            kind: SdkDecision::Allow,
            reason: Some("redeclared-ok".into()),
        })
    );

    drop(redecl_ctx);
    kernel.shutdown().await;
}
