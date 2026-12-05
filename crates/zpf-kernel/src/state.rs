//! 插件状态机（04 章第 1 节）与生命周期事件。
//!
//! M1 不含两条“回退”迁移：`Stopping -> Active`（升级回滚）和 `Failed -> Loaded`（重启策略），
//! 它们在 M5 加入。

use std::time::SystemTime;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PluginState {
    /// 包已获取、校验通过、清单已解析
    Discovered,
    /// 依赖求解成功
    Resolved,
    /// 制品已装入
    Loaded,
    /// `init` 已成功，能力已注册但还没有发布
    Initialized,
    /// `start` 已成功，能力已发布
    Active,
    /// 不再接受新调用，正在排空在途调用
    Stopping,
    /// `stop` 已返回，实例仍然保留
    Stopped,
    Unloaded,
    Failed,
}

impl PluginState {
    pub const ALL: [PluginState; 9] = [
        PluginState::Discovered,
        PluginState::Resolved,
        PluginState::Loaded,
        PluginState::Initialized,
        PluginState::Active,
        PluginState::Stopping,
        PluginState::Stopped,
        PluginState::Unloaded,
        PluginState::Failed,
    ];

    pub fn can_transition_to(self, to: PluginState) -> bool {
        use PluginState::*;
        matches!(
            (self, to),
            (Discovered, Resolved)
                | (Discovered, Failed)
                | (Resolved, Loaded)
                | (Resolved, Unloaded)
                | (Resolved, Failed)
                | (Loaded, Initialized)
                | (Loaded, Failed)
                | (Initialized, Active)
                | (Initialized, Failed)
                | (Active, Stopping)
                | (Active, Failed)
                | (Stopping, Active)
                | (Stopping, Stopped)
                | (Stopped, Initialized)
                | (Stopped, Unloaded)
                | (Failed, Loaded)
                | (Failed, Unloaded)
        )
    }
}

/// 每次状态迁移产生一个事件，通过生命周期事件流推送。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifecycleEvent {
    pub plugin: String,
    pub from: PluginState,
    pub to: PluginState,
    pub reason: Option<String>,
    pub at: SystemTime,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("插件 {plugin} 的状态迁移 {from:?} -> {to:?} 非法")]
pub struct IllegalTransition {
    pub plugin: String,
    pub from: PluginState,
    pub to: PluginState,
}

#[derive(Debug, Clone)]
pub struct StateMachine {
    plugin: String,
    state: PluginState,
}

impl StateMachine {
    /// 新插件从 `Discovered` 开始。
    pub fn new(plugin: impl Into<String>) -> Self {
        Self {
            plugin: plugin.into(),
            state: PluginState::Discovered,
        }
    }

    pub fn plugin(&self) -> &str {
        &self.plugin
    }

    /// 清单校验失败等“还没成为 Discovered 就失败”的插件（状态图中的 `[*] -> Failed`）。
    ///
    /// 事件仍然写成 `Discovered -> Failed`：`LifecycleEvent` 的 `from` 不是可选的，
    /// 订阅者只需要知道这个插件失败了以及原因。
    pub fn failed_on_arrival(
        plugin: impl Into<String>,
        reason: impl Into<String>,
    ) -> (Self, LifecycleEvent) {
        let mut machine = Self::new(plugin);
        let event = machine
            .transition(PluginState::Failed, Some(reason.into()))
            .expect("Discovered -> Failed 是合法迁移");
        (machine, event)
    }

    pub fn state(&self) -> PluginState {
        self.state
    }

    /// 执行迁移。非法迁移返回错误，状态保持不变。
    pub fn transition(
        &mut self,
        to: PluginState,
        reason: Option<String>,
    ) -> Result<LifecycleEvent, IllegalTransition> {
        if !self.state.can_transition_to(to) {
            return Err(IllegalTransition {
                plugin: self.plugin.clone(),
                from: self.state,
                to,
            });
        }
        let event = LifecycleEvent {
            plugin: self.plugin.clone(),
            from: self.state,
            to,
            reason,
            at: SystemTime::now(),
        };
        self.state = to;
        Ok(event)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use PluginState::*;

    /// 04 章第 1 节状态图中的全部合法迁移（含 M5 升级回滚 `Stopping -> Active` 与故障重启 `Failed -> Loaded`）。
    const ALLOWED: &[(PluginState, PluginState)] = &[
        (Discovered, Resolved),
        (Discovered, Failed),
        (Resolved, Loaded),
        (Resolved, Unloaded),
        (Resolved, Failed),
        (Loaded, Initialized),
        (Loaded, Failed),
        (Initialized, Active),
        (Initialized, Failed),
        (Active, Stopping),
        (Active, Failed),
        (Stopping, Active),
        (Stopping, Stopped),
        (Stopped, Initialized),
        (Stopped, Unloaded),
        (Failed, Loaded),
        (Failed, Unloaded),
    ];

    #[test]
    fn transition_table_matches_the_state_diagram_exhaustively() {
        for from in PluginState::ALL {
            for to in PluginState::ALL {
                let expected = ALLOWED.contains(&(from, to));
                assert_eq!(
                    from.can_transition_to(to),
                    expected,
                    "{from:?} -> {to:?} 应该 {}",
                    if expected { "合法" } else { "非法" }
                );
            }
        }
    }

    #[test]
    fn all_lists_nine_distinct_states() {
        let set: std::collections::BTreeSet<_> = PluginState::ALL.into_iter().collect();
        assert_eq!(set.len(), 9);
    }

    #[test]
    fn happy_path_emits_events_in_order() {
        let mut sm = StateMachine::new("test.a");
        assert_eq!(sm.state(), Discovered);
        let mut events = Vec::new();
        for to in [
            Resolved,
            Loaded,
            Initialized,
            Active,
            Stopping,
            Stopped,
            Unloaded,
        ] {
            events.push(sm.transition(to, None).unwrap());
        }
        assert_eq!(sm.state(), Unloaded);
        assert_eq!(events[0].plugin, "test.a");
        assert_eq!(events[0].from, Discovered);
        assert_eq!(events[0].to, Resolved);
        assert_eq!(events[3].from, Initialized);
        assert_eq!(events[3].to, Active);
    }

    #[test]
    fn illegal_transition_is_rejected_and_state_is_unchanged() {
        let mut sm = StateMachine::new("test.a");
        let err = sm.transition(Active, None).unwrap_err();
        assert_eq!(err.from, Discovered);
        assert_eq!(err.to, Active);
        assert!(err.to_string().contains("test.a"));
        assert_eq!(sm.state(), Discovered);
    }

    #[test]
    fn failure_records_the_reason() {
        let mut sm = StateMachine::new("test.a");
        sm.transition(Resolved, None).unwrap();
        let ev = sm.transition(Failed, Some("配置校验失败".into())).unwrap();
        assert_eq!(ev.reason.as_deref(), Some("配置校验失败"));
        assert_eq!(sm.state(), Failed);
    }

    #[test]
    fn unloaded_is_terminal() {
        for to in PluginState::ALL {
            assert!(!Unloaded.can_transition_to(to));
        }
    }

    #[test]
    fn failed_on_arrival_starts_in_failed_with_reason() {
        let (machine, event) = StateMachine::failed_on_arrival("zero.bad", "清单校验失败");
        assert_eq!(machine.state(), Failed);
        assert_eq!(machine.plugin(), "zero.bad");
        assert_eq!(event.plugin, "zero.bad");
        assert_eq!((event.from, event.to), (Discovered, Failed));
        assert_eq!(event.reason.as_deref(), Some("清单校验失败"));
    }

    #[test]
    fn failed_on_arrival_can_only_be_unloaded_afterwards() {
        let (mut machine, _) = StateMachine::failed_on_arrival("zero.bad", "x");
        assert!(machine.transition(Resolved, None).is_err());
        assert!(machine.transition(Unloaded, None).is_ok());
    }
}
