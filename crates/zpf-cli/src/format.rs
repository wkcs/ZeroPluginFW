//! 纯逻辑：stdout 事件行与状态行的格式化、退出码的计算、错误链的展开。
//!
//! 这些函数不做任何 I/O，所以可以直接写单元测试；输出格式是对外约定（写在 README 里），
//! 测试和脚本会解析它，改动需要同步文档。
//!
//! # stdout 行格式
//!
//! 每行一条记录，字段以单个空格分隔，格式为 `<种类> <键>=<值> ...`：
//!
//! ```text
//! event plugin=test.echo from=Resolved to=Loaded
//! event plugin=test.missing from=Discovered to=Failed reason="无法解析: ..."
//! status plugin=test.echo state=Stopped
//! ```
//!
//! - `event`：一次生命周期迁移，字段依次是 `plugin`、`from`、`to`，有原因时再追加 `reason`；
//! - `status`：停止之后每个插件的最终状态，字段依次是 `plugin`、`state`，有原因时再追加 `reason`；
//! - 状态取值是 [`PluginState`] 的名字（`Discovered`、`Resolved`、`Loaded`、`Initialized`、`Active`、
//!   `Stopping`、`Stopped`、`Unloaded`、`Failed`）；
//! - `reason` 的值是 Rust 字符串的调试写法：双引号包围，内部的 `"`、`\` 与换行等被转义，
//!   所以一条记录**永远只占一行**；插件名由内核校验，不含空白，可以直接按空格切分。

use zpf_kernel::kernel::PluginStatus;
use zpf_kernel::state::{LifecycleEvent, PluginState};

/// 退出码：正常停止，没有插件处于 `Failed`。
pub const EXIT_OK: u8 = 0;
/// 退出码：停止之后至少有一个插件处于 `Failed`（或启动编排本身出错）。
pub const EXIT_PLUGIN_FAILED: u8 = 1;
/// 退出码：引导失败（应用配置无法读取或无效、来源不可用、内核构建失败）。
/// 命令行用法错误时 clap 也使用 2。
pub const EXIT_BOOT_FAILED: u8 = 2;

/// 运行的结果，决定退出码。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// 全部正常。
    Clean,
    /// 有插件处于 `Failed`，或者 `start` 本身返回了错误。
    PluginFailed,
}

impl Outcome {
    /// 对应的进程退出码。
    pub fn exit_code(self) -> u8 {
        match self {
            Outcome::Clean => EXIT_OK,
            Outcome::PluginFailed => EXIT_PLUGIN_FAILED,
        }
    }
}

/// 由最终状态和 `start` 是否出错得出结果：任一插件处于 `Failed` 即 [`Outcome::PluginFailed`]。
pub fn outcome_of(statuses: &[PluginStatus], start_failed: bool) -> Outcome {
    if start_failed || statuses.iter().any(|s| s.state == PluginState::Failed) {
        Outcome::PluginFailed
    } else {
        Outcome::Clean
    }
}

/// 状态名，与 [`PluginState`] 的变体名一致（输出格式的一部分，不要随意改动）。
pub fn state_name(state: PluginState) -> &'static str {
    match state {
        PluginState::Discovered => "Discovered",
        PluginState::Resolved => "Resolved",
        PluginState::Loaded => "Loaded",
        PluginState::Initialized => "Initialized",
        PluginState::Active => "Active",
        PluginState::Stopping => "Stopping",
        PluginState::Stopped => "Stopped",
        PluginState::Unloaded => "Unloaded",
        PluginState::Failed => "Failed",
    }
}

/// 一条生命周期事件对应的 stdout 行（不含换行）。
pub fn format_event(event: &LifecycleEvent) -> String {
    let mut line = format!(
        "event plugin={} from={} to={}",
        event.plugin,
        state_name(event.from),
        state_name(event.to)
    );
    push_reason(&mut line, event.reason.as_deref());
    line
}

/// 一个插件的最终状态对应的 stdout 行（不含换行）。
pub fn format_status(status: &PluginStatus) -> String {
    let mut line = format!(
        "status plugin={} state={}",
        status.name,
        state_name(status.state)
    );
    push_reason(&mut line, status.reason.as_deref());
    line
}

fn push_reason(line: &mut String, reason: Option<&str>) {
    if let Some(reason) = reason {
        line.push_str(&format!(" reason={reason:?}"));
    }
}

/// 展开错误链：第一行是错误本身，之后每个底层原因一行（缩进两格）。
///
/// 许多错误的 `Display` 已经把底层原因拼进了自己的消息里（`#[error("...: {0}")]` 加 `#[from]`），
/// 逐层原样打印会重复；所以消息已被上层完整包含的原因会被跳过。
pub fn format_error_chain(error: &(dyn std::error::Error + 'static)) -> String {
    let mut lines = vec![format!("错误: {error}")];
    let mut shown = error.to_string();
    let mut current = error.source();
    while let Some(cause) = current {
        let text = cause.to_string();
        if !shown.contains(&text) {
            lines.push(format!("  原因: {text}"));
            shown = text;
        }
        current = cause.source();
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use std::fmt;
    use std::time::SystemTime;

    use super::*;

    fn event(from: PluginState, to: PluginState, reason: Option<&str>) -> LifecycleEvent {
        LifecycleEvent {
            plugin: "test.echo".into(),
            from,
            to,
            reason: reason.map(str::to_string),
            at: SystemTime::now(),
        }
    }

    fn status(name: &str, state: PluginState, reason: Option<&str>) -> PluginStatus {
        PluginStatus {
            name: name.into(),
            state,
            reason: reason.map(str::to_string),
        }
    }

    #[test]
    fn state_names_match_debug_names_for_every_state() {
        for state in PluginState::ALL {
            assert_eq!(state_name(state), format!("{state:?}"));
        }
    }

    #[test]
    fn event_line_without_reason() {
        let line = format_event(&event(PluginState::Initialized, PluginState::Active, None));
        assert_eq!(line, "event plugin=test.echo from=Initialized to=Active");
    }

    #[test]
    fn event_line_with_reason_is_quoted_and_single_line() {
        let line = format_event(&event(
            PluginState::Discovered,
            PluginState::Failed,
            Some("找不到 \"x\"\n第二行\\"),
        ));
        assert_eq!(
            line,
            "event plugin=test.echo from=Discovered to=Failed reason=\"找不到 \\\"x\\\"\\n第二行\\\\\""
        );
        assert!(!line.contains('\n'));
    }

    #[test]
    fn status_line_formats() {
        assert_eq!(
            format_status(&status("test.a", PluginState::Stopped, None)),
            "status plugin=test.a state=Stopped"
        );
        assert_eq!(
            format_status(&status("test.b", PluginState::Failed, Some("坏了"))),
            "status plugin=test.b state=Failed reason=\"坏了\""
        );
    }

    #[test]
    fn exit_code_is_one_only_when_something_failed() {
        let ok = [
            status("a", PluginState::Stopped, None),
            status("b", PluginState::Unloaded, None),
        ];
        assert_eq!(outcome_of(&ok, false), Outcome::Clean);
        assert_eq!(outcome_of(&[], false), Outcome::Clean);

        let failed = [
            status("a", PluginState::Stopped, None),
            status("b", PluginState::Failed, Some("x")),
        ];
        assert_eq!(outcome_of(&failed, false), Outcome::PluginFailed);
        assert_eq!(outcome_of(&ok, true), Outcome::PluginFailed);
    }

    #[test]
    fn outcome_maps_to_documented_exit_codes() {
        assert_eq!(Outcome::Clean.exit_code(), 0);
        assert_eq!(Outcome::PluginFailed.exit_code(), 1);
        assert_eq!(EXIT_BOOT_FAILED, 2);
    }

    #[derive(Debug)]
    struct Layer {
        message: &'static str,
        source: Option<Box<Layer>>,
    }

    impl fmt::Display for Layer {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(self.message)
        }
    }

    impl std::error::Error for Layer {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            self.source.as_deref().map(|e| e as _)
        }
    }

    #[test]
    fn error_chain_lists_each_distinct_cause() {
        let error = Layer {
            message: "读取应用配置失败",
            source: Some(Box::new(Layer {
                message: "No such file or directory",
                source: None,
            })),
        };
        assert_eq!(
            format_error_chain(&error),
            "错误: 读取应用配置失败\n  原因: No such file or directory"
        );
    }

    #[test]
    fn error_chain_skips_causes_already_contained_in_the_parent_message() {
        let error = Layer {
            message: "应用配置无效: 缺少字段 app",
            source: Some(Box::new(Layer {
                message: "缺少字段 app",
                source: None,
            })),
        };
        assert_eq!(
            format_error_chain(&error),
            "错误: 应用配置无效: 缺少字段 app"
        );
    }
}
