//! `zero.sdk.agent`：面向应用开发者的简化 Agent API 插件（09 章第 3.4 节）。
//!
//! 封装底层 `zero.agent/session` 资源生命周期：
//! - `ask(prompt, preset)`：一次性问答，收集文本回复与轮数后自动释放会话句柄；
//! - `run(prompt, preset)`：流式执行任务；
//! - `chat(conversation, prompt)`：按会话名称在内存/本地目录复用会话，保持多轮上下文。

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use serde::Deserialize;
use zero_contracts::{
    zero_agent::{
        session::{AgentSession, SessionClient},
        types::{AgentEvent, SessionOptions},
    },
    zero_llm::types::{ContentPart, Message, Role},
    zero_sdk_agent::api::{self, Api, ApiServer, AskResult, Preset},
};
use zpf_codec::WitResult;
use zpf_sdk::contract::TypedSender;
use zpf_sdk::prelude::*;

#[derive(Debug, Clone, Default, Deserialize)]
struct SdkAgentConfig {
    #[serde(default)]
    default_model: Option<String>,
}

struct SdkAgentImpl {
    session_client: SessionClient,
    presets: Vec<Preset>,
    named_sessions: Mutex<HashMap<String, (String, Arc<AgentSession>)>>,
}

impl SdkAgentImpl {
    fn options_for(&self, preset_name: Option<&str>) -> SessionOptions {
        if let Some(name) = preset_name {
            if let Some(found) = self.presets.iter().find(|p| p.name == name) {
                return found.options.clone();
            }
        }
        self.presets
            .first()
            .map(|p| p.options.clone())
            .unwrap_or(SessionOptions {
                system_prompt: Some("你是 Zero Agent 编程助手。".into()),
                model: None,
                tools: None,
                max_turns: Some(12),
            })
    }

    fn user_message(prompt: String) -> Message {
        Message {
            role: Role::User,
            content: vec![ContentPart::Text(prompt)],
            tool_call_id: None,
            tool_calls: None,
        }
    }
}

#[zpf_sdk::async_trait]
impl Api for SdkAgentImpl {
    async fn ask(
        &self,
        prompt: String,
        preset: Option<String>,
    ) -> Result<WitResult<AskResult, String>> {
        let opts = self.options_for(preset.as_deref());
        let session = self
            .session_client
            .agent_session_new(opts, InvokeOpts::default())
            .await?;
        let mut rx = session
            .send(Self::user_message(prompt), InvokeOpts::default())
            .await?;

        let mut text = String::new();
        let mut turns = 0u32;
        while let Some(ev) = rx.recv().await {
            match ev? {
                AgentEvent::TextDelta(delta) => text.push_str(&delta),
                AgentEvent::TurnFinished(_) => turns += 1,
                AgentEvent::Failed(reason) => return Ok(WitResult::Err(reason)),
                AgentEvent::Completed => break,
                _ => {}
            }
        }
        Ok(WitResult::Ok(AskResult { text, turns }))
    }

    async fn run(
        &self,
        prompt: String,
        preset: Option<String>,
        out: TypedSender<AgentEvent>,
    ) -> Result<()> {
        let opts = self.options_for(preset.as_deref());
        let session = self
            .session_client
            .agent_session_new(opts, InvokeOpts::default())
            .await?;
        let mut rx = session
            .send(Self::user_message(prompt), InvokeOpts::default())
            .await?;
        while let Some(ev) = rx.recv().await {
            let item = ev?;
            out.send(&item).await?;
        }
        Ok(())
    }

    async fn chat(
        &self,
        conversation: String,
        prompt: String,
        out: TypedSender<AgentEvent>,
    ) -> Result<()> {
        let existing = {
            let guard = self.named_sessions.lock().unwrap();
            guard.get(&conversation).cloned()
        };
        let (sess_id, proxy) = match existing {
            Some(pair) => pair,
            None => {
                let raw = self
                    .session_client
                    .agent_session_new(self.options_for(None), InvokeOpts::default())
                    .await?;
                let id = raw.id(InvokeOpts::default()).await?;
                let created = Arc::new(raw);
                self.named_sessions
                    .lock()
                    .unwrap()
                    .insert(conversation.clone(), (id.clone(), Arc::clone(&created)));
                (id, created)
            }
        };

        let msg = Self::user_message(prompt);
        let mut rx = match proxy.send(msg.clone(), InvokeOpts::default()).await {
            Ok(rx) => rx,
            Err(err) if matches!(err.code, ErrorCode::Unavailable | ErrorCode::NotFound) => {
                // 09 章第 6.4 节：底层 zero.agent 完成有状态蓝绿升级后旧能力对象句柄失效，
                // 通过可重新绑定的 SessionClient 按保存的 session_id 恢复新句柄并无缝续接会话！
                let resumed = match self
                    .session_client
                    .resume_session(sess_id.clone(), InvokeOpts::default())
                    .await?
                {
                    WitResult::Ok(s) => Arc::new(s),
                    WitResult::Err(reason) => {
                        return Err(Error::new(
                            ErrorCode::NotFound,
                            format!("有状态升级后恢复会话 `{sess_id}` 失败: {reason}"),
                        ));
                    }
                };
                self.named_sessions
                    .lock()
                    .unwrap()
                    .insert(conversation, (sess_id, Arc::clone(&resumed)));
                resumed.send(msg, InvokeOpts::default()).await?
            }
            Err(err) => return Err(err),
        };

        while let Some(ev) = rx.recv().await {
            let item = ev?;
            out.send(&item).await?;
        }
        Ok(())
    }

    async fn presets(&self) -> Result<Vec<Preset>> {
        Ok(self.presets.clone())
    }
}

pub struct ZeroSdkAgentPlugin {
    server: ApiServer<SdkAgentImpl>,
}

#[zpf_plugin]
#[zpf_sdk::async_trait]
impl Plugin for ZeroSdkAgentPlugin {
    async fn init(ctx: &HostContext) -> Result<Self> {
        let config = ctx.config();
        let cfg: SdkAgentConfig = if config.is_empty() {
            SdkAgentConfig::default()
        } else {
            let text = std::str::from_utf8(config)
                .map_err(|e| Error::invalid_argument(format!("配置非 UTF-8: {e}")))?;
            toml::from_str(text).map_err(|e| {
                Error::invalid_argument(format!("解析 zero.sdk.agent 配置失败: {e}"))
            })?
        };
        let session_client = SessionClient::lookup(ctx, None)?;
        ctx.register(api::INTERFACE, &api::register_attributes())?;

        let presets = vec![
            Preset {
                name: "coder".into(),
                options: SessionOptions {
                    system_prompt: Some(
                        "你是全功能编码 Agent，可使用读写、搜索与受限命令。".into(),
                    ),
                    model: cfg.default_model.clone(),
                    tools: None,
                    max_turns: Some(16),
                },
            },
            Preset {
                name: "readonly-reviewer".into(),
                options: SessionOptions {
                    system_prompt: Some("你是只读代码审查专家，仅允许读取和搜索文件。".into()),
                    model: cfg.default_model,
                    tools: Some(vec!["fs.read".into(), "fs.grep".into()]),
                    max_turns: Some(8),
                },
            },
        ];

        let imp = SdkAgentImpl {
            session_client,
            presets,
            named_sessions: Mutex::new(HashMap::new()),
        };
        Ok(Self {
            server: api::serve_api(ctx, imp),
        })
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        self.server.dispatch(call).await
    }

    async fn open_stream(&self, call: Call, end: StreamEnd) -> Result<()> {
        self.server.dispatch_stream(call, end).await
    }
}
