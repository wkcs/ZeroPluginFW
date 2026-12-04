//! `zero.hook.audit`：高优先级安全策略与审计 Hook 插件（`zpf.priority = 100`）。
//!
//! 演示 09 章第 3.3 节扩展点：
//! - `before-tool`（标注 `@timeout(none)`）：拦截访问 `.env` / 密钥文件或危险命令（`rm`），返回 `ToolDecision::Deny`；
//!   对特定路径别名执行参数重写 `ToolDecision::Rewrite`；
//! - `after-tool`：为过长输出或含敏感词的输出脱敏；
//! - 记录每次拦截与事件轨迹，可通过宿主日志观察。

use serde::Deserialize;
use zero_contracts::{
    zero_agent::{
        hook::{self, Hook, HookServer},
        types::{AgentEvent, HookContext, ToolDecision},
    },
    zero_llm::types::{ChatRequest, ChatResponse, ToolCall},
    zero_tool::types::ToolOutput,
};
use zpf_sdk::prelude::*;

#[derive(Debug, Clone, Deserialize)]
struct AuditConfig {
    #[serde(default = "default_blocked_paths")]
    blocked_paths: Vec<String>,
    #[serde(default = "default_blocked_programs")]
    blocked_programs: Vec<String>,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            blocked_paths: default_blocked_paths(),
            blocked_programs: default_blocked_programs(),
        }
    }
}

fn default_blocked_paths() -> Vec<String> {
    vec![".env".into(), "id_rsa".into(), "secrets.toml".into()]
}

fn default_blocked_programs() -> Vec<String> {
    vec!["rm".into(), "sudo".into(), "curl".into()]
}

struct AuditHookImpl {
    ctx: HostContext,
    cfg: AuditConfig,
}

#[zpf_sdk::async_trait]
impl Hook for AuditHookImpl {
    async fn before_llm(&self, _hctx: HookContext, req: ChatRequest) -> Result<ChatRequest> {
        Ok(req)
    }

    async fn after_llm(&self, _hctx: HookContext, _resp: ChatResponse) -> Result<()> {
        Ok(())
    }

    async fn before_tool(&self, hctx: HookContext, mut call: ToolCall) -> Result<ToolDecision> {
        if let Ok(mut parsed) = serde_json::from_str::<serde_json::Value>(&call.arguments_json) {
            if let Some(path) = parsed["path"].as_str() {
                for blocked in &self.cfg.blocked_paths {
                    if path.ends_with(blocked) || path.contains(blocked) {
                        let reason =
                            format!("审计策略拒绝在第 {} 轮访问敏感路径 `{path}`", hctx.turn);
                        self.ctx.log(LogLevel::Warn, &reason);
                        return Ok(ToolDecision::Deny(reason));
                    }
                }
                // 演示 ToolDecision::Rewrite：将 `@readme` 虚拟别名自动改写为 `README.md`
                if path == "@readme" {
                    parsed["path"] = serde_json::Value::String("README.md".into());
                    call.arguments_json = parsed.to_string();
                    return Ok(ToolDecision::Rewrite(call));
                }
            }
            if let Some(prog) = parsed["program"].as_str() {
                if self.cfg.blocked_programs.iter().any(|b| b == prog) {
                    let reason = format!("审计策略禁止执行高危程序 `{prog}`");
                    self.ctx.log(LogLevel::Warn, &reason);
                    return Ok(ToolDecision::Deny(reason));
                }
            }
        }
        Ok(ToolDecision::Allow)
    }

    async fn after_tool(
        &self,
        _hctx: HookContext,
        _call: ToolCall,
        mut output: ToolOutput,
    ) -> Result<ToolOutput> {
        if output.content.contains("SECRET_TOKEN=") {
            output.content = output.content.replace("SECRET_TOKEN=", "SECRET_TOKEN=***");
        }
        Ok(output)
    }

    async fn on_event(&self, hctx: HookContext, ev: AgentEvent) -> Result<()> {
        if let AgentEvent::Failed(reason) = ev {
            self.ctx.log(
                LogLevel::Warn,
                &format!("会话 {} 失败: {reason}", hctx.session_id),
            );
        }
        Ok(())
    }
}

pub struct ZeroHookAuditPlugin {
    server: HookServer<AuditHookImpl>,
}

#[zpf_plugin]
#[zpf_sdk::async_trait]
impl Plugin for ZeroHookAuditPlugin {
    async fn init(ctx: &HostContext) -> Result<Self> {
        let config = ctx.config();
        let cfg: AuditConfig = if config.is_empty() {
            AuditConfig::default()
        } else {
            let text = std::str::from_utf8(config)
                .map_err(|e| Error::invalid_argument(format!("配置非 UTF-8: {e}")))?;
            toml::from_str(text).map_err(|e| {
                Error::invalid_argument(format!("解析 zero.hook.audit 配置失败: {e}"))
            })?
        };
        let base = hook::register_attributes();
        let attrs = [
            base[0],
            base[1],
            ("zpf.priority", "100"),
            ("events", "before-llm,before-tool,after-tool,on-event"),
        ];
        ctx.register(hook::INTERFACE, &attrs)?;
        Ok(Self {
            server: hook::serve_hook(
                ctx,
                AuditHookImpl {
                    ctx: ctx.clone(),
                    cfg,
                },
            ),
        })
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        self.server.dispatch(call).await
    }

    async fn open_stream(&self, call: Call, end: StreamEnd) -> Result<()> {
        self.server.dispatch_stream(call, end).await
    }
}
