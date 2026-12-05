//! `zero.llm.openai`：OpenAI 兼容 HTTP 协议大模型供应商插件（配置 `activation = "lazy"`）。
//!
//! - 启动期不加载（停留在 `Resolved`，静态 `vendor=openai` 预发布可见）；
//! - 首次路由到 `openai/*` 模型时才触发懒激活；
//! - 从环境变量（默认 `OPENAI_API_KEY`）读取密钥（遵循 07 章第 6 节不在配置写明文密钥）；
//!   支持对接本地 OpenAI 兼容 HTTP 端点（`http://127.0.0.1:...`），缺少密钥时返回 `LlmError::AuthFailed` 供 `zero.llm` 自动回退。

use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use zero_contracts::zero_llm::{
    provider::{self, Provider, ProviderServer},
    types::{
        ChatChunk, ChatRequest, ChatResponse, ContentPart, LlmError, Message, ModelInfo, Role,
        Usage,
    },
};
use zpf_codec::WitResult;
use zpf_sdk::contract::TypedSender;
use zpf_sdk::prelude::*;

#[derive(Debug, Clone, Deserialize)]
struct OpenAiConfig {
    #[serde(default = "default_key_env")]
    api_key_env: String,
    /// 可选的本地 HTTP OpenAI 兼容地址，例如 `"127.0.0.1:8080"`（纯标准库/tokio HTTP/1.1 演示）
    #[serde(default)]
    http_endpoint: Option<String>,
}

impl Default for OpenAiConfig {
    fn default() -> Self {
        Self {
            api_key_env: default_key_env(),
            http_endpoint: None,
        }
    }
}

fn default_key_env() -> String {
    "OPENAI_API_KEY".to_string()
}

struct OpenAiProviderImpl {
    cfg: OpenAiConfig,
}

impl OpenAiProviderImpl {
    fn read_api_key(&self) -> std::result::Result<String, LlmError> {
        std::env::var(&self.cfg.api_key_env)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .ok_or(LlmError::AuthFailed)
    }

    async fn call_http_compatible(
        &self,
        api_key: &str,
        req: &ChatRequest,
    ) -> std::result::Result<ChatResponse, LlmError> {
        let Some(endpoint) = &self.cfg.http_endpoint else {
            return Err(LlmError::Provider(
                "未配置本地 http_endpoint（示例环境未连接公网 TLS）".into(),
            ));
        };
        let mut stream = TcpStream::connect(endpoint)
            .await
            .map_err(|e| LlmError::Provider(format!("连接 {endpoint} 失败: {e}")))?;

        let messages_json: Vec<serde_json::Value> = req
            .messages
            .iter()
            .map(|m| {
                let role = match m.role {
                    Role::System => "system",
                    Role::User => "user",
                    Role::Assistant => "assistant",
                    Role::Tool => "tool",
                };
                let text: String = m
                    .content
                    .iter()
                    .filter_map(|p| match p {
                        ContentPart::Text(t) => Some(t.as_str()),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                serde_json::json!({ "role": role, "content": text })
            })
            .collect();

        let body = serde_json::json!({
            "model": req.model.as_deref().unwrap_or("gpt-4.1-mini"),
            "messages": messages_json,
        })
        .to_string();

        let http_req = format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: {endpoint}\r\nAuthorization: Bearer {api_key}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream
            .write_all(http_req.as_bytes())
            .await
            .map_err(|e| LlmError::Provider(format!("发送请求失败: {e}")))?;

        let mut raw = Vec::new();
        stream
            .read_to_end(&mut raw)
            .await
            .map_err(|e| LlmError::Provider(format!("读取响应失败: {e}")))?;
        let text = String::from_utf8_lossy(&raw);
        let (_, json_part) = text
            .split_once("\r\n\r\n")
            .ok_or_else(|| LlmError::Provider("HTTP 响应格式错误".into()))?;
        let parsed: serde_json::Value = serde_json::from_str(json_part.trim())
            .map_err(|e| LlmError::Provider(format!("解析响应 JSON 失败: {e}")))?;
        let content = parsed["choices"][0]["message"]["content"]
            .as_str()
            .unwrap_or("")
            .to_string();
        Ok(ChatResponse {
            message: Message {
                role: Role::Assistant,
                content: vec![ContentPart::Text(content)],
                tool_call_id: None,
                tool_calls: None,
            },
            usage: Usage {
                input_tokens: 32,
                output_tokens: 32,
            },
        })
    }
}

#[zpf_sdk::async_trait]
impl Provider for OpenAiProviderImpl {
    async fn models(&self) -> Result<Vec<ModelInfo>> {
        Ok(vec![ModelInfo {
            id: "openai/gpt-4.1-mini".into(),
            context_window: 128_000,
        }])
    }

    async fn complete(&self, req: ChatRequest) -> Result<WitResult<ChatResponse, LlmError>> {
        let key = match self.read_api_key() {
            Ok(k) => k,
            Err(e) => return Ok(WitResult::Err(e)),
        };
        match self.call_http_compatible(&key, &req).await {
            Ok(resp) => Ok(WitResult::Ok(resp)),
            Err(e) => Ok(WitResult::Err(e)),
        }
    }

    async fn complete_stream(
        &self,
        req: ChatRequest,
        out: TypedSender<ChatChunk>,
    ) -> Result<std::result::Result<(), LlmError>> {
        let key = match self.read_api_key() {
            Ok(k) => k,
            Err(e) => return Ok(Err(e)),
        };
        let resp = match self.call_http_compatible(&key, &req).await {
            Ok(r) => r,
            Err(e) => return Ok(Err(e)),
        };
        for part in resp.message.content {
            if let ContentPart::Text(t) = part {
                out.send(&ChatChunk::TextDelta(t)).await?;
            }
        }
        out.send(&ChatChunk::Done(resp.usage)).await?;
        Ok(Ok(()))
    }
}

pub struct ZeroLlmOpenAiPlugin {
    server: ProviderServer<OpenAiProviderImpl>,
}

#[zpf_plugin]
#[zpf_sdk::async_trait]
impl Plugin for ZeroLlmOpenAiPlugin {
    async fn init(ctx: &HostContext) -> Result<Self> {
        let config = ctx.config();
        let cfg: OpenAiConfig = if config.is_empty() {
            OpenAiConfig::default()
        } else {
            let text = std::str::from_utf8(config)
                .map_err(|e| Error::invalid_argument(format!("配置非 UTF-8: {e}")))?;
            toml::from_str(text).map_err(|e| {
                Error::invalid_argument(format!("解析 zero.llm.openai 配置失败: {e}"))
            })?
        };
        let base = provider::register_attributes();
        let attrs = [base[0], base[1], ("vendor", "openai")];
        ctx.register(provider::INTERFACE, &attrs)?;
        Ok(Self {
            server: provider::serve_provider(ctx, OpenAiProviderImpl { cfg }),
        })
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        self.server.dispatch(call).await
    }

    async fn open_stream(&self, call: Call, end: StreamEnd) -> Result<()> {
        self.server.dispatch_stream(call, end).await
    }
}
