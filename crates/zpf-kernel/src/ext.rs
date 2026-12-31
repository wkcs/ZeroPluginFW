//! 内核级 `EffectScope` 与动态扩展点、瀑布流/决策 Hook 及并行事件总线（`zpf.kernel/ext`）。

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::slot::InstanceId;

/// 钩子点执行模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookMode {
    /// 瀑布流：按优先级升序串联，前者输出作为后者输入。
    Waterfall,
    /// 并行广播：并发/逐个通知观察者，不改写载荷。
    Parallel,
    /// 封闭决策：按安全优先级聚合裁决（`Deny` > `RequireApproval` > `Rewrite` > `Allow`）。
    Decision,
}

#[derive(Debug, Clone)]
pub struct ExtensionPointSpec {
    pub name: String,
    /// 预留 JSON Schema，当前未执行运行时校验。
    pub schema: Option<serde_json::Value>,
}

#[derive(Debug, Clone)]
pub struct ContributionEntry {
    pub id: u64,
    pub owner: InstanceId,
    pub point: String,
    pub descriptor: serde_json::Value,
}

/// 封闭安全决策输出（严禁扩展非确定性变体）。
#[derive(Debug, Clone, PartialEq)]
pub enum DecisionOutcome {
    Allow,
    Deny(String),
    Rewrite(serde_json::Value),
    RequireApproval(String),
}

pub type WaterfallHandler = Arc<dyn Fn(serde_json::Value) -> serde_json::Value + Send + Sync>;
pub type DecisionHandler = Arc<dyn Fn(&serde_json::Value) -> DecisionOutcome + Send + Sync>;
pub type EventHandler = Arc<dyn Fn(&serde_json::Value) + Send + Sync>;
pub type CleanupFn = Box<dyn FnOnce() + Send + 'static>;

struct WaterfallSlot {
    id: u64,
    owner: InstanceId,
    priority: i32,
    handler: WaterfallHandler,
}

struct DecisionSlot {
    id: u64,
    owner: InstanceId,
    priority: i32,
    handler: DecisionHandler,
}

struct EventSlot {
    /// 订阅 ID（预留供按 ID 退订使用）。
    #[allow(dead_code)]
    id: u64,
    owner: InstanceId,
    handler: EventHandler,
}

#[derive(Default)]
struct ExtState {
    extension_points: BTreeMap<String, ExtensionPointSpec>,
    hook_points: BTreeMap<String, HookMode>,
    contributions: Vec<ContributionEntry>,
    waterfalls: HashMap<String, Vec<WaterfallSlot>>,
    decisions: HashMap<String, Vec<DecisionSlot>>,
    events: HashMap<String, Vec<EventSlot>>,
    cleanups: HashMap<InstanceId, Vec<CleanupFn>>,
}

/// 内核全局动态扩展与 EffectScope 注册表。
#[derive(Default)]
pub struct ExtRegistry {
    next_id: AtomicU64,
    state: Mutex<ExtState>,
}

impl ExtRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    fn alloc_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// 宿主声明一个动态扩展点。
    pub fn declare_extension_point(&self, name: &str, schema: Option<serde_json::Value>) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.extension_points.insert(
            name.to_string(),
            ExtensionPointSpec {
                name: name.to_string(),
                schema,
            },
        );
    }

    /// 宿主声明一个钩子点及其执行模式。
    pub fn declare_hook_point(&self, name: &str, mode: HookMode) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.hook_points.insert(name.to_string(), mode);
    }

    /// 插件向已声明扩展点贡献能力（自动纳入 `owner` 的 EffectScope）。
    pub fn contribute(
        &self,
        owner: InstanceId,
        point: &str,
        descriptor: serde_json::Value,
    ) -> Result<u64, String> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !st.extension_points.contains_key(point) {
            return Err(format!("扩展点 `{point}` 未由宿主声明"));
        }
        let id = self.alloc_id();
        st.contributions.push(ContributionEntry {
            id,
            owner,
            point: point.to_string(),
            descriptor,
        });
        Ok(id)
    }

    /// 查询指定扩展点的全部当前活跃贡献。
    pub fn list_contributions(&self, point: &str) -> Vec<ContributionEntry> {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.contributions
            .iter()
            .filter(|c| c.point == point)
            .cloned()
            .collect()
    }

    /// 注册瀑布流 Hook（priority 越小越先执行）。
    pub fn register_waterfall(
        &self,
        owner: InstanceId,
        point: &str,
        priority: i32,
        handler: WaterfallHandler,
    ) -> Result<u64, String> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match st.hook_points.get(point) {
            Some(HookMode::Waterfall) => {}
            Some(other) => {
                return Err(format!("钩子点 `{point}` 模式为 `{other:?}`，不是 Waterfall"));
            }
            None => return Err(format!("钩子点 `{point}` 未由宿主声明")),
        }
        let id = self.alloc_id();
        let slots = st.waterfalls.entry(point.to_string()).or_default();
        slots.push(WaterfallSlot {
            id,
            owner,
            priority,
            handler,
        });
        slots.sort_by_key(|s| (s.priority, s.id));
        Ok(id)
    }

    /// 注册封闭决策 Hook（priority 越小越先执行）。
    pub fn register_decision(
        &self,
        owner: InstanceId,
        point: &str,
        priority: i32,
        handler: DecisionHandler,
    ) -> Result<u64, String> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match st.hook_points.get(point) {
            Some(HookMode::Decision) => {}
            Some(other) => {
                return Err(format!("钩子点 `{point}` 模式为 `{other:?}`，不是 Decision"));
            }
            None => return Err(format!("钩子点 `{point}` 未由宿主声明")),
        }
        let id = self.alloc_id();
        let slots = st.decisions.entry(point.to_string()).or_default();
        slots.push(DecisionSlot {
            id,
            owner,
            priority,
            handler,
        });
        slots.sort_by_key(|s| (s.priority, s.id));
        Ok(id)
    }

    /// 订阅并行事件主题。
    pub fn subscribe_event(&self, owner: InstanceId, topic: &str, handler: EventHandler) -> u64 {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let id = self.alloc_id();
        st.events
            .entry(topic.to_string())
            .or_default()
            .push(EventSlot { id, owner, handler });
        id
    }

    /// 向插件实例的 EffectScope 登记自定义清理回调（卸载时 LIFO 逆序执行）。
    pub fn register_cleanup(&self, owner: InstanceId, cleanup: CleanupFn) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.cleanups.entry(owner).or_default().push(cleanup);
    }

    /// 按优先级串联执行瀑布流 Hook（在释放锁后再调用用户回调，避免重入死锁）。
    pub fn run_waterfall(&self, point: &str, initial: serde_json::Value) -> serde_json::Value {
        let handlers: Vec<WaterfallHandler> = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.waterfalls
                .get(point)
                .map(|v| v.iter().map(|s| Arc::clone(&s.handler)).collect())
                .unwrap_or_default()
        };
        handlers.into_iter().fold(initial, |acc, h| h(acc))
    }

    /// 按安全优先级执行封闭决策 Hook（遇 `Deny` 立即短路；在释放锁后再调用用户回调）。
    pub fn run_decision(&self, point: &str, payload: &serde_json::Value) -> DecisionOutcome {
        let handlers: Vec<DecisionHandler> = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.decisions
                .get(point)
                .map(|v| v.iter().map(|s| Arc::clone(&s.handler)).collect())
                .unwrap_or_default()
        };
        let mut final_decision = DecisionOutcome::Allow;
        for h in handlers {
            match h(payload) {
                DecisionOutcome::Allow => {}
                DecisionOutcome::Deny(reason) => return DecisionOutcome::Deny(reason),
                DecisionOutcome::RequireApproval(reason) => {
                    if !matches!(final_decision, DecisionOutcome::RequireApproval(_)) {
                        final_decision = DecisionOutcome::RequireApproval(reason);
                    }
                }
                DecisionOutcome::Rewrite(val) => {
                    if matches!(final_decision, DecisionOutcome::Allow) {
                        final_decision = DecisionOutcome::Rewrite(val);
                    }
                }
            }
        }
        final_decision
    }

    /// 向指定主题的所有订阅者广播事件（在释放锁后再调用用户回调，并隔离单个观察者 panic）。
    pub fn emit_event(&self, topic: &str, payload: &serde_json::Value) {
        let handlers: Vec<EventHandler> = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.events
                .get(topic)
                .map(|v| v.iter().map(|s| Arc::clone(&s.handler)).collect())
                .unwrap_or_default()
        };
        for h in handlers {
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| h(payload))).is_err() {
                tracing::error!(topic = %topic, "事件观察者 panic，已隔离并继续广播");
            }
        }
    }

    /// 原子回收指定插件实例的 EffectScope（先释放锁再逆序执行自定义清理回调，清除贡献、Hook、事件订阅及空键）。
    pub fn dispose_instance(&self, owner: InstanceId) {
        let cleanups: Vec<CleanupFn> = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.contributions.retain(|c| c.owner != owner);
            st.waterfalls.retain(|_, slots| {
                slots.retain(|s| s.owner != owner);
                !slots.is_empty()
            });
            st.decisions.retain(|_, slots| {
                slots.retain(|s| s.owner != owner);
                !slots.is_empty()
            });
            st.events.retain(|_, slots| {
                slots.retain(|s| s.owner != owner);
                !slots.is_empty()
            });
            st.cleanups.remove(&owner).unwrap_or_default()
        };
        for f in cleanups.into_iter().rev() {
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).is_err() {
                tracing::error!(owner = ?owner, "EffectScope 清理回调 panic，已隔离并继续清理");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn waterfall_runs_by_priority_and_disposes_atomically_on_unload() {
        let reg = ExtRegistry::new();
        reg.declare_hook_point("prompt:transform", HookMode::Waterfall);

        let a = InstanceId::next();
        let b = InstanceId::next();
        reg.register_waterfall(
            a,
            "prompt:transform",
            20,
            Arc::new(|mut v| {
                let s = v["text"].as_str().unwrap().to_string();
                v["text"] = serde_json::Value::String(format!("{s}+A"));
                v
            }),
        )
        .unwrap();
        reg.register_waterfall(
            b,
            "prompt:transform",
            10,
            Arc::new(|mut v| {
                let s = v["text"].as_str().unwrap().to_string();
                v["text"] = serde_json::Value::String(format!("{s}+B"));
                v
            }),
        )
        .unwrap();

        let out = reg.run_waterfall("prompt:transform", serde_json::json!({"text": "root"}));
        assert_eq!(out["text"], "root+B+A");

        reg.dispose_instance(b);
        let out_after = reg.run_waterfall("prompt:transform", serde_json::json!({"text": "root"}));
        assert_eq!(out_after["text"], "root+A");
    }

    #[test]
    fn decision_hook_short_circuits_on_deny_and_effect_scope_runs_cleanups_lifo() {
        let reg = ExtRegistry::new();
        reg.declare_hook_point("tool:before", HookMode::Decision);

        let owner = InstanceId::next();
        let order = Arc::new(Mutex::new(Vec::new()));
        let o1 = order.clone();
        reg.register_cleanup(owner, Box::new(move || o1.lock().unwrap().push(1)));
        let o2 = order.clone();
        reg.register_cleanup(owner, Box::new(move || o2.lock().unwrap().push(2)));

        reg.register_decision(
            owner,
            "tool:before",
            1,
            Arc::new(|_| DecisionOutcome::Deny("禁止危险命令".into())),
        )
        .unwrap();
        assert_eq!(
            reg.run_decision("tool:before", &serde_json::json!({"tool": "bash"})),
            DecisionOutcome::Deny("禁止危险命令".into())
        );

        let hits = Arc::new(AtomicUsize::new(0));
        let h_clone = hits.clone();
        reg.subscribe_event(
            owner,
            "flow:completed",
            Arc::new(move |_| {
                h_clone.fetch_add(1, Ordering::Relaxed);
            }),
        );
        reg.emit_event("flow:completed", &serde_json::json!({"flowId": "f1"}));
        assert_eq!(hits.load(Ordering::Relaxed), 1);

        reg.declare_extension_point("tool", None);
        reg.contribute(owner, "tool", serde_json::json!({"name": "jira_get"}))
            .unwrap();
        assert_eq!(reg.list_contributions("tool").len(), 1);

        // 卸载原子清理：全部贡献、钩子、事件、自定义清理函数逆序回收
        reg.dispose_instance(owner);
        assert_eq!(*order.lock().unwrap(), vec![2, 1]);
        assert!(reg.list_contributions("tool").is_empty());
        assert_eq!(
            reg.run_decision("tool:before", &serde_json::json!({"tool": "bash"})),
            DecisionOutcome::Allow
        );
        reg.emit_event("flow:completed", &serde_json::json!({"flowId": "f2"}));
        assert_eq!(hits.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn decision_hook_short_circuits_and_aggregates_priority() {
        let reg = ExtRegistry::new();
        reg.declare_hook_point("tool:before", HookMode::Decision);
        let owner = InstanceId::next();

        // Rewrite + RequireApproval 混合：RequireApproval 优先级高于 Rewrite
        reg.register_decision(
            owner,
            "tool:before",
            10,
            Arc::new(|_| DecisionOutcome::Rewrite(serde_json::json!({"cmd": "safe"}))),
        )
        .unwrap();
        reg.register_decision(
            owner,
            "tool:before",
            20,
            Arc::new(|_| DecisionOutcome::RequireApproval("需要人工审批".into())),
        )
        .unwrap();
        assert_eq!(
            reg.run_decision("tool:before", &serde_json::json!({"cmd": "rm"})),
            DecisionOutcome::RequireApproval("需要人工审批".into())
        );

        // 更低优先级的处理器在遇到 Deny 后必须短路，不得被调用
        let low_prio_calls = Arc::new(AtomicUsize::new(0));
        let low_clone = low_prio_calls.clone();
        reg.register_decision(
            owner,
            "tool:before",
            15,
            Arc::new(|_| DecisionOutcome::Deny("命中安全红线".into())),
        )
        .unwrap();
        reg.register_decision(
            owner,
            "tool:before",
            30,
            Arc::new(move |_| {
                low_clone.fetch_add(1, Ordering::Relaxed);
                DecisionOutcome::Allow
            }),
        )
        .unwrap();
        assert_eq!(
            reg.run_decision("tool:before", &serde_json::json!({"cmd": "rm -rf /"})),
            DecisionOutcome::Deny("命中安全红线".into())
        );
        assert_eq!(low_prio_calls.load(Ordering::Relaxed), 0);

        // 单独验证 RequireApproval 后跟 Rewrite 时仍保留 RequireApproval
        let owner2 = InstanceId::next();
        reg.declare_hook_point("tool:review", HookMode::Decision);
        reg.register_decision(
            owner2,
            "tool:review",
            1,
            Arc::new(|_| DecisionOutcome::RequireApproval("先审批".into())),
        )
        .unwrap();
        reg.register_decision(
            owner2,
            "tool:review",
            2,
            Arc::new(|_| DecisionOutcome::Rewrite(serde_json::json!({"cmd": "rewritten"}))),
        )
        .unwrap();
        assert_eq!(
            reg.run_decision("tool:review", &serde_json::json!({})),
            DecisionOutcome::RequireApproval("先审批".into())
        );
    }

    #[test]
    fn undeclared_or_mismatched_points_return_err() {
        let reg = ExtRegistry::new();
        let owner = InstanceId::next();

        assert!(reg
            .contribute(owner, "missing_ext", serde_json::json!({}))
            .is_err());
        assert!(reg
            .register_waterfall(owner, "missing_wf", 1, Arc::new(|v| v))
            .is_err());
        assert!(reg
            .register_decision(owner, "missing_dec", 1, Arc::new(|_| DecisionOutcome::Allow))
            .is_err());

        reg.declare_hook_point("only_waterfall", HookMode::Waterfall);
        reg.declare_hook_point("only_decision", HookMode::Decision);
        assert!(reg
            .register_decision(
                owner,
                "only_waterfall",
                1,
                Arc::new(|_| DecisionOutcome::Allow),
            )
            .is_err());
        assert!(reg
            .register_waterfall(owner, "only_decision", 1, Arc::new(|v| v))
            .is_err());
    }

    #[test]
    fn dispose_and_emit_isolate_panics_and_prune_empty_keys() {
        let reg = ExtRegistry::new();
        let owner = InstanceId::next();

        let order = Arc::new(Mutex::new(Vec::new()));
        let o1 = order.clone();
        reg.register_cleanup(owner, Box::new(move || o1.lock().unwrap().push(1)));
        // LIFO 第二个执行该回调并故意 panic，后续的 `1` 仍必须完成
        reg.register_cleanup(owner, Box::new(|| panic!("清理回调故障")));
        let o3 = order.clone();
        reg.register_cleanup(owner, Box::new(move || o3.lock().unwrap().push(3)));

        let event_hits = Arc::new(AtomicUsize::new(0));
        let eh = event_hits.clone();
        reg.subscribe_event(owner, "evt", Arc::new(|_| panic!("观察者故障")));
        reg.subscribe_event(
            owner,
            "evt",
            Arc::new(move |_| {
                eh.fetch_add(1, Ordering::Relaxed);
            }),
        );
        reg.emit_event("evt", &serde_json::json!({}));
        assert_eq!(event_hits.load(Ordering::Relaxed), 1);

        reg.declare_hook_point("wf", HookMode::Waterfall);
        reg.register_waterfall(owner, "wf", 1, Arc::new(|v| v))
            .unwrap();
        reg.declare_hook_point("dec", HookMode::Decision);
        reg.register_decision(owner, "dec", 1, Arc::new(|_| DecisionOutcome::Allow))
            .unwrap();

        reg.dispose_instance(owner);
        assert_eq!(*order.lock().unwrap(), vec![3, 1]);

        let st = reg.state.lock().unwrap();
        assert!(!st.waterfalls.contains_key("wf"));
        assert!(!st.decisions.contains_key("dec"));
        assert!(!st.events.contains_key("evt"));
        assert!(!st.cleanups.contains_key(&owner));
    }
}
