//! 属性测试：在随机的“发布、撤回、绑定、调用、后台慢调用、释放”序列下，
//! 注册表与路由必须保持三条不变量（M1 完成标准第 3 条）：
//!
//! 1. **句柄不泄漏**：释放全部句柄之后，绑定表为空；
//! 2. **在途数最终归零**：所有调用结束之后，每个槽位的在途数都是 0；
//! 3. **`sticky` 句柄失效后不会被重新绑定**：绑定的提供者离开之后，该句柄的调用只会返回
//!    `Unavailable`，绝不会由别的提供者应答；`rebindable` 句柄的应答总是来自当前最匹配的提供者。
//!
//! 4. **取消、超时、流与强制排空之后在途数同样归零**：随机地放弃后台调用、带 deadline 的调用、
//!    打开与丢弃流、排空超时后被强制取消的提供者；
//! 5. **已经卸载的调用方不能再创建句柄**。
//!
//! 另外每一步之后都检查：注册表里的能力与存活的提供者一一对应。

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use proptest::prelude::*;
use tokio::sync::mpsc;

use crate::error::ErrorCode;
use crate::ids::{InterfaceId, InterfaceReq};
use crate::instance::Codec;
use crate::registry::{Query, Registry};
use crate::router::{BindMode, Caller, InvokeOpts, Router};
use crate::selector::Selector;
use crate::slot::{InstanceId, InstanceSlot};
use crate::stream::{StreamEnd, StreamLimits};
use crate::testutil::{fp, mock_slot_from, plugin_id, MockInstance};

const PROVIDERS: usize = 3;

#[derive(Debug, Clone)]
enum Op {
    Publish(usize),
    Leave(usize),
    Bind {
        sticky: bool,
    },
    Call(usize),
    CallSlow(usize),
    /// 放弃一个后台慢调用（中止任务，相当于丢弃调用的 Future）
    CancelSlow(usize),
    /// 带 2 秒 deadline 的慢调用，必须以 DeadlineExceeded 或 Unavailable 结束
    CallDeadline(usize),
    OpenStream(usize),
    DropStream(usize),
    /// 先撤回再排空：在途调用超时后被强制取消
    ForcedLeave(usize),
    Release(usize),
}

fn op_strategy() -> impl Strategy<Value = Op> {
    prop_oneof![
        3 => (0..PROVIDERS).prop_map(Op::Publish),
        2 => (0..PROVIDERS).prop_map(Op::Leave),
        2 => any::<bool>().prop_map(|sticky| Op::Bind { sticky }),
        4 => any::<usize>().prop_map(Op::Call),
        2 => any::<usize>().prop_map(Op::CallSlow),
        1 => any::<usize>().prop_map(Op::CancelSlow),
        1 => any::<usize>().prop_map(Op::CallDeadline),
        2 => any::<usize>().prop_map(Op::OpenStream),
        1 => any::<usize>().prop_map(Op::DropStream),
        1 => (0..PROVIDERS).prop_map(Op::ForcedLeave),
        1 => any::<usize>().prop_map(Op::Release),
    ]
}

struct Handle {
    id: u64,
    /// `sticky` 句柄绑定时的提供者名（含代数，全局唯一）；`rebindable` 为 `None`
    sticky_to: Option<String>,
}

fn query() -> Query {
    Query {
        publisher: fp(),
        req: InterfaceReq::parse("test.echo/echo@^1").unwrap(),
        selector: Selector::default(),
    }
}

fn reply_provider(reply: &crate::instance::Reply) -> String {
    let text = String::from_utf8(reply.payload.to_vec()).unwrap();
    text.split(':').next().unwrap().to_string()
}

async fn run(ops: Vec<Op>) {
    let registry = Arc::new(Registry::new());
    let (fault_tx, _fault_rx) = mpsc::unbounded_channel();
    let router = Arc::new(Router::new(
        registry.clone(),
        StreamLimits::default(),
        fault_tx,
    ));
    let consumer = Caller {
        plugin: plugin_id("consumer"),
        instance: InstanceId::next(),
    };

    let mut live: Vec<Option<Arc<InstanceSlot>>> = vec![None; PROVIDERS];
    let mut all_slots: Vec<Arc<InstanceSlot>> = Vec::new();
    let mut generation = 0u32;
    let mut handles: Vec<Handle> = Vec::new();
    let mut background = Vec::new();
    let mut streams: Vec<StreamEnd> = Vec::new();

    for op in ops {
        match op {
            Op::Publish(k) => {
                if live[k].is_none() {
                    generation += 1;
                    let name = format!("p{k}g{generation}");
                    let mock = MockInstance::new(&name).with_delay(Duration::from_secs(5));
                    let (_mock, slot) = mock_slot_from(mock);
                    registry
                        .register(
                            slot.id(),
                            InterfaceId::parse("test.echo/echo@1.0.0").unwrap(),
                            Default::default(),
                        )
                        .unwrap();
                    registry.publish(&slot);
                    all_slots.push(slot.clone());
                    live[k] = Some(slot);
                }
            }
            Op::Leave(k) => {
                if let Some(slot) = live[k].take() {
                    registry.withdraw(slot.id());
                    slot.close();
                }
            }
            Op::Bind { sticky } => {
                let best = registry.lookup_one(&query());
                let mode = if sticky {
                    BindMode::Sticky
                } else {
                    BindMode::Rebindable
                };
                match router.bind(&consumer, query(), mode) {
                    Ok(id) => {
                        let best = best.expect("绑定成功意味着当前有提供者");
                        handles.push(Handle {
                            id,
                            sticky_to: sticky.then(|| best.plugin.name.clone()),
                        });
                    }
                    Err(e) => {
                        assert_eq!(e.code, ErrorCode::NotFound);
                        assert!(best.is_none(), "有提供者时绑定不应失败");
                    }
                }
            }
            Op::Call(i) => {
                if handles.is_empty() {
                    continue;
                }
                let h = &handles[i % handles.len()];
                let best = registry.lookup_one(&query()).map(|e| e.plugin.name.clone());
                let result = router
                    .invoke(
                        &consumer,
                        h.id,
                        "echo",
                        Bytes::new(),
                        Codec::Raw,
                        InvokeOpts::default(),
                    )
                    .await;
                match (&h.sticky_to, result) {
                    (Some(bound), Ok(reply)) => {
                        assert_eq!(
                            &reply_provider(&reply),
                            bound,
                            "sticky 只能由绑定的提供者应答"
                        );
                        assert!(
                            live.iter().flatten().any(|s| &s.plugin().name == bound),
                            "绑定的提供者已经离开，不应成功"
                        );
                    }
                    (Some(bound), Err(e)) => {
                        assert_eq!(e.code, ErrorCode::Unavailable);
                        assert!(
                            !live.iter().flatten().any(|s| &s.plugin().name == bound),
                            "绑定的提供者仍然存活，不应失败"
                        );
                    }
                    (None, Ok(reply)) => {
                        assert_eq!(
                            Some(reply_provider(&reply)),
                            best,
                            "rebindable 由当前最匹配的提供者应答"
                        );
                    }
                    (None, Err(e)) => {
                        assert_eq!(e.code, ErrorCode::Unavailable);
                        assert!(best.is_none(), "有提供者时 rebindable 不应失败");
                    }
                }
            }
            Op::CallSlow(i) => {
                if handles.is_empty() {
                    continue;
                }
                let id = handles[i % handles.len()].id;
                let router = router.clone();
                let consumer = consumer.clone();
                background.push(tokio::spawn(async move {
                    // 结果可能成功，也可能因为提供者已经离开而是 Unavailable，两者都合法
                    let _ = router
                        .invoke(
                            &consumer,
                            id,
                            "sleep",
                            Bytes::new(),
                            Codec::Raw,
                            InvokeOpts::default(),
                        )
                        .await;
                }));
            }
            Op::CancelSlow(i) => {
                if !background.is_empty() {
                    let task: tokio::task::JoinHandle<()> = background.remove(i % background.len());
                    task.abort();
                    let _ = task.await;
                }
            }
            Op::CallDeadline(i) => {
                if handles.is_empty() {
                    continue;
                }
                let opts = InvokeOpts {
                    deadline: Some(tokio::time::Instant::now() + Duration::from_secs(2)),
                    ..Default::default()
                };
                let result = router
                    .invoke(
                        &consumer,
                        handles[i % handles.len()].id,
                        "sleep",
                        Bytes::new(),
                        Codec::Raw,
                        opts,
                    )
                    .await;
                let err = result.expect_err("慢调用不可能在 deadline 之前成功");
                assert!(
                    matches!(
                        err.code,
                        ErrorCode::DeadlineExceeded | ErrorCode::Unavailable
                    ),
                    "意外的错误 {err:?}"
                );
            }
            Op::OpenStream(i) => {
                if handles.is_empty() {
                    continue;
                }
                let result = router
                    .open_stream(
                        &consumer,
                        handles[i % handles.len()].id,
                        "count",
                        Bytes::from_static(b"3"),
                        Codec::Raw,
                        InvokeOpts::default(),
                    )
                    .await;
                match result {
                    Ok(end) => streams.push(end),
                    Err(e) => assert_eq!(e.code, ErrorCode::Unavailable),
                }
            }
            Op::DropStream(i) => {
                if !streams.is_empty() {
                    drop(streams.remove(i % streams.len()));
                }
            }
            Op::ForcedLeave(k) => {
                if let Some(slot) = live[k].take() {
                    registry.withdraw(slot.id());
                    // 持有的流和慢调用会让排空超时；结果是 Clean、Forced 或 Stuck 都合法
                    slot.drain(Duration::from_secs(1), Duration::from_secs(1))
                        .await;
                }
            }
            Op::Release(i) => {
                if !handles.is_empty() {
                    let h = handles.remove(i % handles.len());
                    router.release(consumer.instance, h.id).unwrap();
                }
            }
        }
        tokio::task::yield_now().await;

        // 注册表里的能力与存活的提供者一一对应
        let mut listed: Vec<String> = registry
            .list()
            .iter()
            .map(|e| e.plugin.name.clone())
            .collect();
        let mut alive: Vec<String> = live
            .iter()
            .flatten()
            .map(|s| s.plugin().name.clone())
            .collect();
        listed.sort();
        alive.sort();
        assert_eq!(listed, alive);
    }

    for h in handles.drain(..) {
        router.release(consumer.instance, h.id).unwrap();
    }
    assert_eq!(router.handle_count(), 0, "句柄泄漏");
    assert_eq!(router.release_owner(consumer.instance), 0);
    // 卸载之后的调用方不能再创建句柄
    if registry.lookup_one(&query()).is_some() {
        let err = router
            .bind(&consumer, query(), BindMode::Sticky)
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Unavailable);
    }
    assert_eq!(router.handle_count(), 0);

    streams.clear();
    for task in background {
        task.await.unwrap();
    }
    tokio::task::yield_now().await;
    for slot in &all_slots {
        assert_eq!(slot.inflight(), 0, "{} 的在途数没有归零", slot.plugin());
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn registry_and_router_invariants_hold(ops in prop::collection::vec(op_strategy(), 1..60)) {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap()
            .block_on(run(ops));
    }
}
