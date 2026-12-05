//! `zero.agent`：核心 Agent 会话与多轮 ReAct 循环编排插件（09 章第 4 节）。
//!
//! - 暴露 `zero.agent/session@1.0.0`，每次 `session.new(options)` 返回一个匿名能力对象 `own<session>`；
//! - 在 `session.send(msg)` 流式循环中：
//!   1) 执行所有已注册 `zero.agent/hook` 的 `before-llm`；
//!   2) 调用 `zero.llm/chat.complete-stream` 并将开放变体 `ChatChunk::TextDelta` 实时转发为 `AgentEvent::TextDelta`（未知新分支自动安全忽略而不崩会话，ADR-015）；
//!   3) 若模型产出 `ToolCall`，依次询问各 Hook 的 `before-tool`（`Allow` / `Deny` / `Rewrite`），
//!      按 `name=<tool>` 查找当前存活的 `zero.tool/tool` 提供者并附带 `x-tool-name` 头执行，工具错误交还模型而不中断会话；
//!   4) 支持通过 `session.cancel()` 主动中止下一轮。

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use zero_contracts::{
    zero_agent::{
        hook::{self, HookClient},
        session::{self, AgentSession, AgentSessionResource, Session, SessionServer},
        types::{AgentEvent, HookContext, SessionOptions, ToolDecision},
    },
    zero_llm::{
        chat::ChatClient,
        types::{
            ChatChunk, ChatRequest, ChatResponse, ContentPart, Message, Role, ToolCall, Usage,
        },
    },
    zero_tool::{
        tool::ToolClient,
        types::{ToolError, ToolOutput},
    },
};
use zpf_codec::WitResult;
use zpf_sdk::contract::TypedSender;
use zpf_sdk::prelude::*;

#[derive(Debug, Clone, Deserialize)]
struct AgentCoreConfig {
    #[serde(default = "default_max_turns")]
    max_turns: u32,
}

impl Default for AgentCoreConfig {
    fn default() -> Self {
        Self {
            max_turns: default_max_turns(),
        }
    }
}

fn default_max_turns() -> u32 {
    16
}

struct AgentSessionObj {
    id: String,
    ctx: HostContext,
    chat: Arc<ChatClient>,
    options: SessionOptions,
    default_max_turns: u32,
    history: Mutex<Vec<Message>>,
    cancelled: AtomicBool,
}

impl AgentSessionObj {
    fn discover_hooks(&self) -> Vec<HookClient> {
        let Ok(handles) = self.ctx.lookup_all(hook::REQUIREMENT, "") else {
            return Vec::new();
        };
        handles
            .into_iter()
            .map(|svc| HookClient::with_service(&self.ctx, svc))
            .collect()
    }

    fn is_tool_allowed_by_session(&self, name: &str) -> bool {
        match &self.options.tools {
            None => true,
            Some(allowlist) => allowlist.iter().any(|t| t == name),
        }
    }

    async fn invoke_tool(&self, call: &ToolCall) -> ToolOutput {
        if !self.is_tool_allowed_by_session(&call.name) {
            return ToolOutput {
                content: format!("工具 `{}` 不在当前会话允许列表中", call.name),
                is_error: true,
            };
        }
        let selector = format!("name={}", call.name);
        let client = match ToolClient::lookup(&self.ctx, Some(&selector)) {
            Ok(c) => c,
            Err(e) => {
                return ToolOutput {
                    content: format!("找不到可用工具 `{}`: {e}", call.name),
                    is_error: true,
                };
            }
        };
        let mut headers = BTreeMap::new();
        headers.insert("x-tool-name".to_string(), call.name.clone());
        let opts = InvokeOpts {
            headers,
            ..InvokeOpts::default()
        };
        match client.call(call.arguments_json.clone(), opts).await {
            Ok(WitResult::Ok(out)) => out,
            Ok(WitResult::Err(err)) => {
                let text = match err {
                    ToolError::InvalidArguments(m) => format!("参数无效: {m}"),
                    ToolError::Denied(m) => format!("权限拒绝: {m}"),
                    ToolError::Failed(m) => format!("执行失败: {m}"),
                    ToolError::Unknown(u) => format!("未知工具错误({})", u.case),
                    _ => "未知工具错误".to_string(),
                };
                ToolOutput {
                    content: text,
                    is_error: true,
                }
            }
            Err(transport_err) => ToolOutput {
                content: format!("工具传输故障: {transport_err}"),
                is_error: true,
            },
        }
    }
}

#[zpf_sdk::async_trait]
impl AgentSessionResource for AgentSessionObj {
    async fn id(&self) -> Result<String> {
        Ok(self.id.clone())
    }

    async fn history(&self) -> Result<Vec<Message>> {
        Ok(self.history.lock().unwrap().clone())
    }

    async fn cancel(&self) -> Result<()> {
        self.cancelled.store(true, Ordering::SeqCst);
        Ok(())
    }

    async fn send(&self, msg: Message, out: TypedSender<AgentEvent>) -> Result<()> {
        self.cancelled.store(false, Ordering::SeqCst);
        {
            let mut hist = self.history.lock().unwrap();
            if hist.is_empty() {
                if let Some(sys) = &self.options.system_prompt {
                    hist.push(Message {
                        role: Role::System,
                        content: vec![ContentPart::Text(sys.clone())],
                        tool_call_id: None,
                        tool_calls: None,
                    });
                }
            }
            hist.push(msg);
        }

        let max_turns = self.options.max_turns.unwrap_or(self.default_max_turns);
        for turn in 0..max_turns {
            if self.cancelled.load(Ordering::SeqCst) {
                out.send(&AgentEvent::Failed("会话已被取消".into())).await?;
                return Ok(());
            }

            let hctx = HookContext {
                session_id: self.id.clone(),
                turn,
            };
            let hooks = self.discover_hooks();

            let mut req = ChatRequest {
                model: self.options.model.clone(),
                messages: self.history.lock().unwrap().clone(),
                tools: None,
                temperature: None,
                max_tokens: None,
            };
            for h in &hooks {
                if let Ok(updated) = h
                    .before_llm(hctx.clone(), req.clone(), InvokeOpts::default())
                    .await
                {
                    req = updated;
                }
            }

            let stream_res = self.chat.complete_stream(req, InvokeOpts::default()).await;
            let mut chunk_rx = match stream_res {
                Ok(Ok(rx)) => rx,
                Ok(Err(llm_err)) => {
                    let fail_ev = AgentEvent::Failed(format!("LLM 错误: {llm_err:?}"));
                    for h in &hooks {
                        let _ = h
                            .on_event(hctx.clone(), fail_ev.clone(), InvokeOpts::default())
                            .await;
                    }
                    out.send(&fail_ev).await?;
                    return Ok(());
                }
                Err(e) => {
                    let fail_ev = AgentEvent::Failed(format!("LLM 路由调用失败: {e}"));
                    out.send(&fail_ev).await?;
                    return Ok(());
                }
            };

            let mut full_text = String::new();
            let mut calls: Vec<ToolCall> = Vec::new();
            let mut turn_usage = Usage {
                input_tokens: 0,
                output_tokens: 0,
            };

            while let Some(item) = chunk_rx.recv().await {
                match item {
                    Ok(ChatChunk::TextDelta(delta)) => {
                        full_text.push_str(&delta);
                        out.send(&AgentEvent::TextDelta(delta)).await?;
                    }
                    Ok(ChatChunk::ToolCall(tc)) => {
                        calls.push(tc);
                    }
                    Ok(ChatChunk::Done(u)) => {
                        turn_usage = u;
                    }
                    // ADR-015 开放变体：未来新供应商发出的推理块/引用块等未知分支不中断流
                    Ok(_) => {}
                    Err(e) => {
                        out.send(&AgentEvent::Failed(format!("读取模型流中断: {e}")))
                            .await?;
                        return Ok(());
                    }
                }
            }

            let assistant_msg = Message {
                role: Role::Assistant,
                content: if full_text.is_empty() {
                    Vec::new()
                } else {
                    vec![ContentPart::Text(full_text)]
                },
                tool_call_id: None,
                tool_calls: if calls.is_empty() {
                    None
                } else {
                    Some(calls.clone())
                },
            };
            let resp = ChatResponse {
                message: assistant_msg.clone(),
                usage: turn_usage.clone(),
            };
            for h in &hooks {
                let _ = h
                    .after_llm(hctx.clone(), resp.clone(), InvokeOpts::default())
                    .await;
            }
            self.history.lock().unwrap().push(assistant_msg);
            out.send(&AgentEvent::TurnFinished(turn_usage)).await?;

            if calls.is_empty() {
                out.send(&AgentEvent::Completed).await?;
                return Ok(());
            }

            for mut call in calls {
                let mut denied_reason: Option<String> = None;
                for h in &hooks {
                    if let Ok(decision) = h
                        .before_tool(hctx.clone(), call.clone(), InvokeOpts::default())
                        .await
                    {
                        match decision {
                            ToolDecision::Allow => {}
                            ToolDecision::Rewrite(rewritten) => {
                                call = rewritten;
                            }
                            ToolDecision::Deny(reason) => {
                                denied_reason = Some(reason);
                                break;
                            }
                        }
                    }
                }

                out.send(&AgentEvent::ToolStarted(call.clone())).await?;
                let mut tool_out = if let Some(reason) = denied_reason {
                    ToolOutput {
                        content: format!("被 Hook 拒绝: {reason}"),
                        is_error: true,
                    }
                } else {
                    self.invoke_tool(&call).await
                };

                for h in &hooks {
                    if let Ok(modified) = h
                        .after_tool(
                            hctx.clone(),
                            call.clone(),
                            tool_out.clone(),
                            InvokeOpts::default(),
                        )
                        .await
                    {
                        tool_out = modified;
                    }
                }

                out.send(&AgentEvent::ToolFinished((
                    call.id.clone(),
                    tool_out.clone(),
                )))
                .await?;

                self.history.lock().unwrap().push(Message {
                    role: Role::Tool,
                    content: vec![ContentPart::Text(tool_out.content)],
                    tool_call_id: Some(call.id),
                    tool_calls: None,
                });
            }
        }

        out.send(&AgentEvent::Failed(format!(
            "超过最大对话轮数上限 ({max_turns})"
        )))
        .await?;
        Ok(())
    }
}

#[derive(Clone)]
struct SharedAgentSession(Arc<AgentSessionObj>);

#[zpf_sdk::async_trait]
impl AgentSessionResource for SharedAgentSession {
    async fn id(&self) -> Result<String> {
        self.0.id().await
    }

    async fn history(&self) -> Result<Vec<Message>> {
        self.0.history().await
    }

    async fn cancel(&self) -> Result<()> {
        self.0.cancel().await
    }

    async fn send(&self, msg: Message, out: TypedSender<AgentEvent>) -> Result<()> {
        self.0.send(msg, out).await
    }
}

#[derive(Serialize, Deserialize)]
struct PersistedSession {
    id: String,
    options: SessionOptions,
    history: Vec<Message>,
}

#[derive(Serialize, Deserialize)]
struct AgentStateSnapshot {
    next_seq: u64,
    sessions: Vec<PersistedSession>,
}

#[derive(Clone)]
struct SessionStore {
    ctx: HostContext,
    chat: Arc<ChatClient>,
    default_max_turns: u32,
    next_seq: Arc<AtomicU64>,
    sessions: Arc<Mutex<BTreeMap<String, Arc<AgentSessionObj>>>>,
}

impl SessionStore {
    fn export_snapshot(&self) -> Result<bytes::Bytes> {
        let guard = self.sessions.lock().unwrap();
        let sessions = guard
            .values()
            .map(|s| PersistedSession {
                id: s.id.clone(),
                options: s.options.clone(),
                history: s.history.lock().unwrap().clone(),
            })
            .collect();
        let snap = AgentStateSnapshot {
            next_seq: self.next_seq.load(Ordering::SeqCst),
            sessions,
        };
        let encoded = serde_json::to_vec(&snap)
            .map_err(|e| Error::internal(format!("序列化 zero.agent 会话状态失败: {e}")))?;
        Ok(bytes::Bytes::from(encoded))
    }

    fn import_snapshot(&self, raw: &[u8]) -> Result<()> {
        if raw.is_empty() {
            return Ok(());
        }
        let snap: AgentStateSnapshot = serde_json::from_slice(raw).map_err(|e| {
            Error::invalid_argument(format!("反序列化 zero.agent 会话状态失败: {e}"))
        })?;
        self.next_seq.store(snap.next_seq.max(1), Ordering::SeqCst);
        let mut guard = self.sessions.lock().unwrap();
        guard.clear();
        for ps in snap.sessions {
            let obj = Arc::new(AgentSessionObj {
                id: ps.id.clone(),
                ctx: self.ctx.clone(),
                chat: Arc::clone(&self.chat),
                options: ps.options,
                default_max_turns: self.default_max_turns,
                history: Mutex::new(ps.history),
                cancelled: AtomicBool::new(false),
            });
            guard.insert(ps.id, obj);
        }
        Ok(())
    }
}

struct SessionServiceImpl {
    store: SessionStore,
}

#[zpf_sdk::async_trait]
impl Session for SessionServiceImpl {
    async fn agent_session_new(&self, options: SessionOptions) -> Result<AgentSession> {
        let seq = self.store.next_seq.fetch_add(1, Ordering::Relaxed);
        let id = format!("sess-{seq}");
        let session_obj = Arc::new(AgentSessionObj {
            id: id.clone(),
            ctx: self.store.ctx.clone(),
            chat: Arc::clone(&self.store.chat),
            options,
            default_max_turns: self.store.default_max_turns,
            history: Mutex::new(Vec::new()),
            cancelled: AtomicBool::new(false),
        });
        self.store
            .sessions
            .lock()
            .unwrap()
            .insert(id, Arc::clone(&session_obj));
        Ok(AgentSession::local(SharedAgentSession(session_obj)))
    }

    async fn resume_session(&self, id: String) -> Result<WitResult<AgentSession, String>> {
        let found = self.store.sessions.lock().unwrap().get(&id).cloned();
        match found {
            Some(obj) => Ok(WitResult::Ok(AgentSession::local(SharedAgentSession(obj)))),
            None => Ok(WitResult::Err(format!("找不到会话 `{id}`"))),
        }
    }
}

pub struct ZeroAgentCorePlugin {
    store: SessionStore,
    server: Arc<SessionServer<SessionServiceImpl>>,
}

#[zpf_plugin]
#[zpf_sdk::async_trait]
impl Plugin for ZeroAgentCorePlugin {
    async fn init(ctx: &HostContext) -> Result<Self> {
        let config = ctx.config();
        let cfg: AgentCoreConfig = if config.is_empty() {
            AgentCoreConfig::default()
        } else {
            let text = std::str::from_utf8(config)
                .map_err(|e| Error::invalid_argument(format!("配置非 UTF-8: {e}")))?;
            toml::from_str(text)
                .map_err(|e| Error::invalid_argument(format!("解析 zero.agent 配置失败: {e}")))?
        };
        let chat = Arc::new(ChatClient::lookup(ctx, None)?);
        ctx.register(session::INTERFACE, &session::register_attributes())?;
        let store = SessionStore {
            ctx: ctx.clone(),
            chat,
            default_max_turns: cfg.max_turns,
            next_seq: Arc::new(AtomicU64::new(1)),
            sessions: Arc::new(Mutex::new(BTreeMap::new())),
        };
        let imp = SessionServiceImpl {
            store: store.clone(),
        };
        Ok(Self {
            store,
            server: Arc::new(session::serve_session(ctx, imp)),
        })
    }

    async fn export_state(&self) -> Result<bytes::Bytes> {
        self.store.export_snapshot()
    }

    async fn import_state(&self, state: bytes::Bytes) -> Result<()> {
        self.store.import_snapshot(&state)
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        self.server.dispatch(call).await
    }

    async fn open_stream(&self, call: Call, end: StreamEnd) -> Result<()> {
        self.server.dispatch_stream(call, end).await
    }
}
