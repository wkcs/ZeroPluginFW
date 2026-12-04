//! `zero.llm`：多供应商 LLM 路由器插件（09 章第 3.1 节）。
//!
//! 拥有 `zero:llm@1.2.0` 契约，对外提供 `zero.llm/chat@1.2.0`，
//! 按模型前缀（如 `mock/*`、`openai/*`）动态查找对应的 `zero.llm/provider@^1.2` 提供者，
//! 并在主供应商发生速率限制或传输不可用时自动回退（fallback）到备用模型。

use serde::Deserialize;
use zero_contracts::zero_llm::{
    chat::{self, Chat, ChatServer},
    provider::{self, ProviderClient},
    types::{ChatChunk, ChatRequest, ChatResponse, LlmError, ModelInfo},
};
use zpf_codec::WitResult;
use zpf_sdk::contract::TypedSender;
use zpf_sdk::prelude::*;

#[derive(Debug, Clone, Default, Deserialize)]
struct RouterConfig {
    #[serde(default = "default_model_name")]
    default_model: String,
    #[serde(default)]
    fallback_model: Option<String>,
}

fn default_model_name() -> String {
    "mock/coder-v1".to_string()
}

struct LlmRouterImpl {
    ctx: HostContext,
    cfg: RouterConfig,
}

impl LlmRouterImpl {
    fn resolve_vendor<'a>(&'a self, model: Option<&'a str>) -> (&'a str, String) {
        let full = model.unwrap_or(&self.cfg.default_model);
        match full.split_once('/') {
            Some((vendor, sub_model)) => (vendor, sub_model.to_string()),
            None => ("mock", full.to_string()),
        }
    }

    fn client_for(&self, vendor: &str) -> Result<ProviderClient> {
        let selector = format!("vendor={vendor}");
        ProviderClient::lookup(&self.ctx, Some(&selector))
    }
}

#[zpf_sdk::async_trait]
impl Chat for LlmRouterImpl {
    async fn models(&self) -> Result<Vec<ModelInfo>> {
        let handles = self.ctx.lookup_all(provider::REQUIREMENT, "")?;
        let mut all = Vec::new();
        for svc in handles {
            let client = ProviderClient::with_service(&self.ctx, svc);
            if let Ok(mut list) = client.models(InvokeOpts::default()).await {
                all.append(&mut list);
            }
        }
        Ok(all)
    }

    async fn complete(&self, mut req: ChatRequest) -> Result<WitResult<ChatResponse, LlmError>> {
        let requested = req.model.clone();
        let (vendor, sub_model) = self.resolve_vendor(requested.as_deref());
        req.model = Some(sub_model);

        let primary_attempt = match self.client_for(vendor) {
            Ok(client) => client.complete(req.clone(), InvokeOpts::default()).await,
            Err(e) => Err(e),
        };

        match primary_attempt {
            Ok(WitResult::Ok(resp)) => Ok(WitResult::Ok(resp)),
            Ok(WitResult::Err(err)) => {
                if let Some(fb) = &self.cfg.fallback_model {
                    let (fb_vendor, fb_sub) = self.resolve_vendor(Some(fb));
                    if fb_vendor != vendor {
                        if let Ok(fb_client) = self.client_for(fb_vendor) {
                            let mut fb_req = req;
                            fb_req.model = Some(fb_sub);
                            return fb_client.complete(fb_req, InvokeOpts::default()).await;
                        }
                    }
                }
                Ok(WitResult::Err(err))
            }
            Err(transport_err) => {
                if let Some(fb) = &self.cfg.fallback_model {
                    let (fb_vendor, fb_sub) = self.resolve_vendor(Some(fb));
                    if fb_vendor != vendor {
                        if let Ok(fb_client) = self.client_for(fb_vendor) {
                            let mut fb_req = req;
                            fb_req.model = Some(fb_sub);
                            return fb_client.complete(fb_req, InvokeOpts::default()).await;
                        }
                    }
                }
                Err(transport_err)
            }
        }
    }

    async fn complete_stream(
        &self,
        mut req: ChatRequest,
        out: TypedSender<ChatChunk>,
    ) -> Result<std::result::Result<(), LlmError>> {
        let requested = req.model.clone();
        let (vendor, sub_model) = self.resolve_vendor(requested.as_deref());
        req.model = Some(sub_model);

        let try_vendor = |v: &str, r: ChatRequest| {
            let ctx = self.ctx.clone();
            let selector = format!("vendor={v}");
            async move {
                let client = ProviderClient::lookup(&ctx, Some(&selector))?;
                client.complete_stream(r, InvokeOpts::default()).await
            }
        };

        let mut rx = match try_vendor(vendor, req.clone()).await {
            Ok(Ok(rx)) => rx,
            other => {
                let mut fb_stream = None;
                if let Some(fb) = &self.cfg.fallback_model {
                    let (fb_vendor, fb_sub) = self.resolve_vendor(Some(fb));
                    if fb_vendor != vendor {
                        let mut fb_req = req;
                        fb_req.model = Some(fb_sub);
                        if let Ok(Ok(fb_rx)) = try_vendor(fb_vendor, fb_req).await {
                            fb_stream = Some(fb_rx);
                        }
                    }
                }
                match fb_stream {
                    Some(fb_rx) => fb_rx,
                    None => match other {
                        Ok(Ok(rx)) => rx,
                        Ok(Err(llm_err)) => return Ok(Err(llm_err)),
                        Err(e) => return Err(e),
                    },
                }
            }
        };

        while let Some(chunk) = rx.recv().await {
            let item = chunk?;
            out.send(&item).await?;
        }
        Ok(Ok(()))
    }
}

pub struct ZeroLlmPlugin {
    server: ChatServer<LlmRouterImpl>,
}

#[zpf_plugin]
#[zpf_sdk::async_trait]
impl Plugin for ZeroLlmPlugin {
    async fn init(ctx: &HostContext) -> Result<Self> {
        let config = ctx.config();
        let cfg: RouterConfig = if config.is_empty() {
            RouterConfig::default()
        } else {
            let text = std::str::from_utf8(config)
                .map_err(|e| Error::invalid_argument(format!("配置非 UTF-8: {e}")))?;
            toml::from_str(text)
                .map_err(|e| Error::invalid_argument(format!("解析 zero.llm 配置失败: {e}")))?
        };
        let attrs = chat::register_attributes();
        ctx.register(chat::INTERFACE, &attrs)?;
        Ok(Self {
            server: chat::serve_chat(
                ctx,
                LlmRouterImpl {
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
