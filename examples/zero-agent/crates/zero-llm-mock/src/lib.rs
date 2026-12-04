//! `zero.llm.mock`：确定性本地模拟大模型供应商插件。
//!
//! 根据对话消息与工具输出自动驱动 ReAct 多轮编码工作流（无需外部 API Key 即可完整运行终端演示与端到端测试）：
//! - 支持指令驱动工具调用：`@read <path>`、`@write <path> <content>`、`@edit <path> <old>=><new>`、
//!   `@grep <pattern>`、`@shell <program> [args...]`、`@mcp <tool_name> <json>`；
//! - 拿到工具执行结果后自动汇总生成流式 `text-delta` 回复与 `done(usage)`。

use zero_contracts::zero_llm::{
    provider::{self, Provider, ProviderServer},
    types::{
        ChatChunk, ChatRequest, ChatResponse, ContentPart, LlmError, Message, ModelInfo, Role,
        ToolCall, Usage,
    },
};
use zpf_codec::WitResult;
use zpf_sdk::contract::TypedSender;
use zpf_sdk::prelude::*;

struct MockProviderImpl;

impl MockProviderImpl {
    fn extract_text(msg: &Message) -> String {
        let mut out = String::new();
        for part in &msg.content {
            if let ContentPart::Text(t) = part {
                if !out.is_empty() {
                    out.push('\n');
                }
                out.push_str(t);
            }
        }
        out
    }

    fn plan_response(req: &ChatRequest) -> ChatResponse {
        let last = req.messages.last();
        if let Some(msg) = last {
            if msg.role == Role::Tool {
                let summary = format!("已完成工具调用，结果摘要：{}", Self::extract_text(msg));
                return ChatResponse {
                    message: Message {
                        role: Role::Assistant,
                        content: vec![ContentPart::Text(summary)],
                        tool_call_id: None,
                        tool_calls: None,
                    },
                    usage: Usage {
                        input_tokens: 48,
                        output_tokens: 24,
                    },
                };
            }
        }

        let user_prompt = req
            .messages
            .iter()
            .rev()
            .find(|m| m.role == Role::User)
            .map(Self::extract_text)
            .unwrap_or_default();
        let trimmed = user_prompt.trim();

        if let Some(call) = Self::parse_directive(trimmed) {
            return ChatResponse {
                message: Message {
                    role: Role::Assistant,
                    content: Vec::new(),
                    tool_call_id: None,
                    tool_calls: Some(vec![call]),
                },
                usage: Usage {
                    input_tokens: 32,
                    output_tokens: 16,
                },
            };
        }

        let model_tag = req.model.as_deref().unwrap_or("coder-v1");
        let reply_text = format!("[mock/{model_tag}] 收到请求：{trimmed}");
        ChatResponse {
            message: Message {
                role: Role::Assistant,
                content: vec![ContentPart::Text(reply_text)],
                tool_call_id: None,
                tool_calls: None,
            },
            usage: Usage {
                input_tokens: 20,
                output_tokens: 18,
            },
        }
    }

    fn parse_directive(prompt: &str) -> Option<ToolCall> {
        if let Some(rest) = prompt.strip_prefix("@read ") {
            let path = rest.trim();
            return Some(ToolCall {
                id: "call_read_1".into(),
                name: "fs.read".into(),
                arguments_json: serde_json::json!({ "path": path }).to_string(),
            });
        }
        if let Some(rest) = prompt.strip_prefix("@write ") {
            let (path, content) = rest.split_once(' ')?;
            return Some(ToolCall {
                id: "call_write_1".into(),
                name: "fs.write".into(),
                arguments_json: serde_json::json!({
                    "path": path.trim(),
                    "content": content,
                })
                .to_string(),
            });
        }
        if let Some(rest) = prompt.strip_prefix("@edit ") {
            let (path, spec) = rest.split_once(' ')?;
            let (old_text, new_text) = spec.split_once("=>")?;
            return Some(ToolCall {
                id: "call_edit_1".into(),
                name: "fs.edit".into(),
                arguments_json: serde_json::json!({
                    "path": path.trim(),
                    "old_text": old_text,
                    "new_text": new_text,
                })
                .to_string(),
            });
        }
        if let Some(rest) = prompt.strip_prefix("@grep ") {
            return Some(ToolCall {
                id: "call_grep_1".into(),
                name: "fs.grep".into(),
                arguments_json: serde_json::json!({ "pattern": rest.trim() }).to_string(),
            });
        }
        if let Some(rest) = prompt.strip_prefix("@shell ") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            let program = (*parts.first()?).to_string();
            let args: Vec<String> = parts[1..].iter().map(|s| (*s).to_string()).collect();
            return Some(ToolCall {
                id: "call_shell_1".into(),
                name: "shell.exec".into(),
                arguments_json: serde_json::json!({
                    "program": program,
                    "args": args,
                })
                .to_string(),
            });
        }
        if let Some(rest) = prompt.strip_prefix("@mcp ") {
            let (tool_name, args_json) = match rest.trim().split_once(' ') {
                Some((n, j)) => (n.trim(), j.trim()),
                None => (rest.trim(), "{}"),
            };
            return Some(ToolCall {
                id: "call_mcp_1".into(),
                name: tool_name.to_string(),
                arguments_json: args_json.to_string(),
            });
        }
        None
    }
}

#[zpf_sdk::async_trait]
impl Provider for MockProviderImpl {
    async fn models(&self) -> Result<Vec<ModelInfo>> {
        Ok(vec![ModelInfo {
            id: "mock/coder-v1".into(),
            context_window: 128_000,
        }])
    }

    async fn complete(&self, req: ChatRequest) -> Result<WitResult<ChatResponse, LlmError>> {
        Ok(WitResult::Ok(Self::plan_response(&req)))
    }

    async fn complete_stream(
        &self,
        req: ChatRequest,
        out: TypedSender<ChatChunk>,
    ) -> Result<std::result::Result<(), LlmError>> {
        let planned = Self::plan_response(&req);
        if let Some(calls) = planned.message.tool_calls {
            for call in calls {
                out.send(&ChatChunk::ToolCall(call)).await?;
            }
        }
        for part in planned.message.content {
            if let ContentPart::Text(text) = part {
                // 分两段流式推送，验证流式事件增量转发
                let mid = text
                    .char_indices()
                    .nth(6)
                    .map_or(text.len(), |(idx, _)| idx);
                let (first, second) = text.split_at(mid);
                if !first.is_empty() {
                    out.send(&ChatChunk::TextDelta(first.to_string())).await?;
                }
                if !second.is_empty() {
                    out.send(&ChatChunk::TextDelta(second.to_string())).await?;
                }
            }
        }
        out.send(&ChatChunk::Done(planned.usage)).await?;
        Ok(Ok(()))
    }
}

pub struct ZeroLlmMockPlugin {
    server: ProviderServer<MockProviderImpl>,
}

#[zpf_plugin]
#[zpf_sdk::async_trait]
impl Plugin for ZeroLlmMockPlugin {
    async fn init(ctx: &HostContext) -> Result<Self> {
        let base = provider::register_attributes();
        let attrs = [base[0], base[1], ("vendor", "mock")];
        ctx.register(provider::INTERFACE, &attrs)?;
        Ok(Self {
            server: provider::serve_provider(ctx, MockProviderImpl),
        })
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        self.server.dispatch(call).await
    }

    async fn open_stream(&self, call: Call, end: StreamEnd) -> Result<()> {
        self.server.dispatch_stream(call, end).await
    }
}
