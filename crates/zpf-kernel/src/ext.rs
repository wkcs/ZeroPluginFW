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

    /// 向指定主题的所有订阅者广播事件（在释放锁后再调用用户回调）。
    pub fn emit_event(&self, topic: &str, payload: &serde_json::Value) {
        let handlers: Vec<EventHandler> = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.events
                .get(topic)
                .map(|v| v.iter().map(|s| Arc::clone(&s.handler)).collect())
                .unwrap_or_default()
        };
        for h in handlers {
            h(payload);
        }
    }

    /// 原子回收指定插件实例的 EffectScope（先释放锁再逆序执行自定义清理回调，清除贡献、Hook 与事件订阅）。
    pub fn dispose_instance(&self, owner: InstanceId) {
        let cleanups: Vec<CleanupFn> = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.contributions.retain(|c| c.owner != owner);
            for slots in st.waterfalls.values_mut() {
                slots.retain(|s| s.owner != owner);
            }
            for slots in st.decisions.values_mut() {
                slots.retain(|s| s.owner != owner);
            }
            for slots in st.events.values_mut() {
                slots.retain(|s| s.owner != owner);
            }
            st.cleanups.remove(&owner).unwrap_or_default()
        };
        for f in cleanups.into_iter().rev() {
            f();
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
}
