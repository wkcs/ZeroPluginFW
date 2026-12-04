//! `zero.tool.shell`：基于 `zero.exec` 受限能力对象的命令执行工具（ADR-016 第 3 小节）。
//!
//! 本插件自身零 `process.spawn` 静态权限；每次执行时向 `zero.exec` 申请限定目录、命令白名单与超时的
//! `own<lease>` 能力句柄，调用完成后丢弃 `lease` 立即触发内核 `$release` 回收沙箱租约。

use serde::Deserialize;
use zero_contracts::{
    zero_exec::sandbox_api::{SandboxApiClient, SandboxPolicy},
    zero_tool::{
        tool::{self, Tool, ToolServer},
        types::{ToolDescriptor, ToolError, ToolOutput},
    },
};
use zpf_codec::WitResult;
use zpf_sdk::prelude::*;

#[derive(Debug, Clone, Deserialize)]
struct ShellToolConfig {
    #[serde(default = "default_cwd")]
    cwd: String,
    #[serde(default = "default_allowed_programs")]
    allowed_programs: Vec<String>,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u64,
}

impl Default for ShellToolConfig {
    fn default() -> Self {
        Self {
            cwd: default_cwd(),
            allowed_programs: default_allowed_programs(),
            timeout_ms: default_timeout_ms(),
        }
    }
}

fn default_cwd() -> String {
    ".".to_string()
}

fn default_allowed_programs() -> Vec<String> {
    vec![
        "echo".into(),
        "ls".into(),
        "pwd".into(),
        "cat".into(),
        "git".into(),
    ]
}

fn default_timeout_ms() -> u64 {
    10_000
}

struct ShellToolImpl {
    exec_client: SandboxApiClient,
    cfg: ShellToolConfig,
}

#[zpf_sdk::async_trait]
impl Tool for ShellToolImpl {
    async fn describe(&self) -> Result<ToolDescriptor> {
        Ok(ToolDescriptor {
            name: "shell.exec".into(),
            description: "通过 zero.exec 受限租约在工作区内执行白名单命令".into(),
            parameters_schema: r#"{"type":"object","required":["program"]}"#.into(),
        })
    }

    async fn call(&self, arguments_json: String) -> Result<WitResult<ToolOutput, ToolError>> {
        let parsed: serde_json::Value = match serde_json::from_str(&arguments_json) {
            Ok(v) => v,
            Err(e) => {
                return Ok(WitResult::Err(ToolError::InvalidArguments(format!(
                    "JSON 参数无效: {e}"
                ))))
            }
        };
        let Some(program) = parsed["program"].as_str() else {
            return Ok(WitResult::Err(ToolError::InvalidArguments(
                "缺少字符串参数 `program`".into(),
            )));
        };
        let args: Vec<String> = parsed["args"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(ToString::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let cwd = parsed["cwd"].as_str().unwrap_or(&self.cfg.cwd).to_string();

        // 1. 向 zero.exec 申请一次性受限能力对象（own<lease>）
        let policy = SandboxPolicy {
            cwd,
            allowed_programs: self.cfg.allowed_programs.clone(),
            timeout_ms: self.cfg.timeout_ms,
        };
        let lease = match self
            .exec_client
            .issue(policy, InvokeOpts::default())
            .await?
        {
            WitResult::Ok(lease) => lease,
            WitResult::Err(denied) => return Ok(WitResult::Err(ToolError::Denied(denied))),
        };

        // 2. 在受限 lease 句柄上调用 run；函数结束离开作用域时自动 Drop lease -> 触发 $release
        let run_res = lease
            .run(program.to_string(), args, InvokeOpts::default())
            .await?;
        drop(lease);

        match run_res {
            WitResult::Ok(exec_out) => {
                let mut combined = exec_out.stdout;
                if !exec_out.stderr.is_empty() {
                    if !combined.is_empty() && !combined.ends_with('\n') {
                        combined.push('\n');
                    }
                    combined.push_str(&exec_out.stderr);
                }
                Ok(WitResult::Ok(ToolOutput {
                    content: combined.trim_end().to_string(),
                    is_error: exec_out.exit_code != 0,
                }))
            }
            WitResult::Err(reason) => Ok(WitResult::Err(ToolError::Denied(reason))),
        }
    }
}

pub struct ZeroToolShellPlugin {
    server: ToolServer<ShellToolImpl>,
}

#[zpf_plugin]
#[zpf_sdk::async_trait]
impl Plugin for ZeroToolShellPlugin {
    async fn init(ctx: &HostContext) -> Result<Self> {
        let config = ctx.config();
        let cfg: ShellToolConfig = if config.is_empty() {
            ShellToolConfig::default()
        } else {
            let text = std::str::from_utf8(config)
                .map_err(|e| Error::invalid_argument(format!("配置非 UTF-8: {e}")))?;
            toml::from_str(text).map_err(|e| {
                Error::invalid_argument(format!("解析 zero.tool.shell 配置失败: {e}"))
            })?
        };
        let exec_client = SandboxApiClient::lookup(ctx, None)?;
        let base = tool::register_attributes();
        let attrs = [base[0], base[1], ("name", "shell.exec")];
        ctx.register(tool::INTERFACE, &attrs)?;
        Ok(Self {
            server: tool::serve_tool(ctx, ShellToolImpl { exec_client, cfg }),
        })
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        self.server.dispatch(call).await
    }

    async fn open_stream(&self, call: Call, end: StreamEnd) -> Result<()> {
        self.server.dispatch_stream(call, end).await
    }
}
