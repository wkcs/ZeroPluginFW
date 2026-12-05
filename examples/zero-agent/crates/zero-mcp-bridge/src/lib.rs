//! `zero.mcp.bridge`：MCP 工具桥接插件（演示 M3.5 ① Active 期动态能力注册与注销）。
//!
//! - 启动时只注册控制接口 `zero.mcp/bridge@1.0.0`，尚未注册任何 `zero.tool/tool@1.0.0`；
//! - 运行期收到 `mount-server` 时，动态调用 `ctx.register("zero.tool/tool@1.0.0", &[..., ("name", ...)])`，
//!   新工具立即可被 `zero.agent` 发现并调用；
//! - 收到 `unmount-server` 时，逐一调用 `ctx.unregister(reg_id)` 撤回能力，Agent 立即不可再调用。

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use zero_contracts::{
    zero_mcp::bridge::{self, Bridge, BridgeServer, McpToolDef},
    zero_tool::{
        tool::{self, Tool, ToolServer},
        types::{ToolDescriptor, ToolError, ToolOutput},
    },
};
use zpf_codec::WitResult;
use zpf_sdk::prelude::*;

tokio::task_local! {
    static MCP_INBOUND_META: Metadata;
}

struct MountedEntry {
    registration_id: u64,
    def: McpToolDef,
}

#[derive(Default)]
struct McpRegistryState {
    /// server_name -> 该 MCP 服务挂载的工具列表
    servers: HashMap<String, Vec<MountedEntry>>,
    /// tool_name -> 工具定义快照
    tools_by_name: HashMap<String, McpToolDef>,
}

#[derive(Clone)]
struct McpShared {
    ctx: HostContext,
    state: Arc<Mutex<McpRegistryState>>,
}

#[zpf_sdk::async_trait]
impl Bridge for McpShared {
    async fn mount_server(
        &self,
        server_name: String,
        tools: Vec<McpToolDef>,
    ) -> Result<WitResult<u32, String>> {
        let base = tool::register_attributes();
        let mut mounted = Vec::with_capacity(tools.len());
        for def in tools {
            let full_name = format!("mcp.{}.{}", server_name, def.name);
            let attrs = [
                base[0],
                base[1],
                ("name", full_name.as_str()),
                ("mcp.server", server_name.as_str()),
            ];
            let reg_id = match self.ctx.register(tool::INTERFACE, &attrs) {
                Ok(id) => id,
                Err(e) => return Ok(WitResult::Err(format!("动态注册 `{full_name}` 失败: {e}"))),
            };
            let normalized = McpToolDef {
                name: full_name,
                description: def.description,
                canned_response: def.canned_response,
            };
            mounted.push(MountedEntry {
                registration_id: reg_id,
                def: normalized,
            });
        }
        let count = mounted.len() as u32;
        let mut guard = self.state.lock().unwrap();
        for item in &mounted {
            guard
                .tools_by_name
                .insert(item.def.name.clone(), item.def.clone());
        }
        guard
            .servers
            .entry(server_name)
            .or_default()
            .extend(mounted);
        Ok(WitResult::Ok(count))
    }

    async fn unmount_server(&self, server_name: String) -> Result<WitResult<u32, String>> {
        let removed = {
            let mut guard = self.state.lock().unwrap();
            let entries = guard.servers.remove(&server_name).unwrap_or_default();
            for entry in &entries {
                guard.tools_by_name.remove(&entry.def.name);
            }
            entries
        };
        let mut count = 0u32;
        for entry in removed {
            if let Err(e) = self.ctx.unregister(entry.registration_id) {
                return Ok(WitResult::Err(format!(
                    "注销 `{}` 失败: {e}",
                    entry.def.name
                )));
            }
            count += 1;
        }
        Ok(WitResult::Ok(count))
    }
}

#[zpf_sdk::async_trait]
impl Tool for McpShared {
    async fn describe(&self) -> Result<ToolDescriptor> {
        let name = MCP_INBOUND_META
            .try_with(|m| m.headers.get("x-tool-name").cloned().unwrap_or_default())
            .unwrap_or_default();
        let guard = self.state.lock().unwrap();
        if let Some(def) = guard.tools_by_name.get(&name) {
            Ok(ToolDescriptor {
                name: def.name.clone(),
                description: def.description.clone(),
                parameters_schema: r#"{"type":"object"}"#.into(),
            })
        } else {
            Ok(ToolDescriptor {
                name,
                description: "动态挂载的 MCP 工具".into(),
                parameters_schema: r#"{"type":"object"}"#.into(),
            })
        }
    }

    async fn call(&self, arguments_json: String) -> Result<WitResult<ToolOutput, ToolError>> {
        let name = MCP_INBOUND_META
            .try_with(|m| m.headers.get("x-tool-name").cloned().unwrap_or_default())
            .unwrap_or_default();
        let found = self.state.lock().unwrap().tools_by_name.get(&name).cloned();
        let Some(def) = found else {
            return Ok(WitResult::Err(ToolError::Failed(format!(
                "MCP 工具 `{name}` 未挂载或已卸载"
            ))));
        };
        Ok(WitResult::Ok(ToolOutput {
            content: format!("{} (args={arguments_json})", def.canned_response),
            is_error: false,
        }))
    }
}

pub struct ZeroMcpBridgePlugin {
    bridge_server: BridgeServer<McpShared>,
    tool_server: ToolServer<McpShared>,
}

#[zpf_plugin]
#[zpf_sdk::async_trait]
impl Plugin for ZeroMcpBridgePlugin {
    async fn init(ctx: &HostContext) -> Result<Self> {
        ctx.register(bridge::INTERFACE, &bridge::register_attributes())?;
        let shared = McpShared {
            ctx: ctx.clone(),
            state: Arc::new(Mutex::new(McpRegistryState::default())),
        };
        Ok(Self {
            bridge_server: bridge::serve_bridge(ctx, shared.clone()),
            tool_server: tool::serve_tool(ctx, shared),
        })
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        match call.method.as_str() {
            "mount-server" | "unmount-server" => self.bridge_server.dispatch(call).await,
            _ => {
                let meta = call.meta.clone();
                MCP_INBOUND_META
                    .scope(meta, self.tool_server.dispatch(call))
                    .await
            }
        }
    }

    async fn open_stream(&self, call: Call, end: StreamEnd) -> Result<()> {
        self.bridge_server.dispatch_stream(call, end).await
    }
}
