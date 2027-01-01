//! `zero-cli` 嵌入式应用组装与宿主桥接层。
//!
//! 仅使用 `zpf` 框架公开 API（`Boot`、`DirContractRegistry`、`PluginSpec`、`HostContext`）
//! 启动整套 Zero Agent 插件图，对外提供类型安全的 `AgentApp` 句柄。

pub mod zpk_dist;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use zero_contracts::{
    contracts_dir,
    kernel_meta::zpf_kernel::lifecycle::LifecycleClient,
    zero_agent::{session::SessionClient, types::AgentEvent},
    zero_exec::sandbox_api::SandboxApiClient,
    zero_mcp::bridge::{BridgeClient, McpToolDef},
    zero_sdk_agent::api::{ApiClient, AskResult, Preset},
};
use zpf_codec::WitResult;
use zpf_contract_kernel::DirContractRegistry;
use zpf_kernel::boot::Boot;
use zpf_kernel::grants::KernelPermissions;
use zpf_kernel::host::{HostCtx, PluginFactory};
use zpf_kernel::instance::Instance;
use zpf_kernel::kernel::{Kernel, PluginSpec, PluginStatus};
use zpf_kernel::manifest::Manifest;
use zpf_kernel::native::NativeFactory;
use zpf_sdk::prelude::*;

pub const ZERO_PUBLISHER: &str = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k";

fn render_host_driver_manifest(publisher: &str, with_manage: bool) -> String {
    let perms = if with_manage {
        "\n[permissions]\nkernel = [\"manage\"]\n"
    } else {
        ""
    };
    format!(
        r#"schema = 1

[plugin]
name = "zero.host.driver"
version = "0.1.0"
publisher = "{publisher}"

[runtime]
loader = "native"

[contracts]
"zero.sdk-agent" = "^1.0"
"zero.agent" = "^1.0"
"zero.mcp" = "^1.0"
"zero.exec" = "^1.0"
"zero.tool" = "^1.0"

[[requires]]
interface = "zero.sdk-agent/api@^1.0"

[[requires]]
interface = "zero.agent/session@^1.0"

[[requires]]
interface = "zero.mcp/bridge@^1.0"

[[requires]]
interface = "zero.exec/sandbox-api@^1.0"

[[requires]]
interface = "zero.tool/tool@^1.0"
cardinality = "many"
when = "lazy"
{perms}"#
    )
}

const HOST_DRIVER_STATIC_MANIFEST: &str = r#"
schema = 1

[plugin]
name = "zero.host.driver"
version = "0.1.0"
publisher = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k"

[runtime]
loader = "native"
"#;

pub(crate) static CAPTURED_CTX: Mutex<Option<HostContext>> = Mutex::new(None);
/// 多实例并发测试锁：静态桥接插件每次捕获当前活跃实例的 `HostContext`。
pub(crate) static BOOT_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct HostDriverPlugin;

#[zpf_sdk::async_trait]
impl Plugin for HostDriverPlugin {
    async fn init(ctx: &HostContext) -> zpf_sdk::Result<Self> {
        *CAPTURED_CTX.lock().unwrap() = Some(ctx.clone());
        Ok(Self)
    }

    async fn invoke(&self, call: Call) -> zpf_sdk::Result<Reply> {
        Err(Error::invalid_argument(format!(
            "zero.host.driver 不提供入站方法: {}",
            call.method
        )))
    }
}

static HOST_DRIVER_STATIC: StaticPlugin =
    static_plugin::<HostDriverPlugin>(HOST_DRIVER_STATIC_MANIFEST);

struct StaticFactoryAdapter(NativeFactory);

#[zpf_sdk::async_trait]
impl PluginFactory for StaticFactoryAdapter {
    async fn create(&self, host: HostCtx) -> zpf_kernel::error::Result<Arc<dyn Instance>> {
        self.0.create(host).await
    }
}

pub(crate) fn host_driver_spec_for_publisher(publisher: &str, with_manage: bool) -> PluginSpec {
    let raw = render_host_driver_manifest(publisher, with_manage);
    let manifest = Manifest::parse(&raw, "<zero.host.driver>").expect("内置宿主驱动清单合法");
    let entry = zpf_sdk::abi::ZPluginEntry {
        size: HOST_DRIVER_STATIC.entry.size,
        abi_major: HOST_DRIVER_STATIC.entry.abi_major,
        abi_minor: HOST_DRIVER_STATIC.entry.abi_minor,
        _pad: HOST_DRIVER_STATIC.entry._pad,
        create: HOST_DRIVER_STATIC.entry.create,
    };
    PluginSpec::new(
        manifest,
        Arc::new(StaticFactoryAdapter(NativeFactory::new(entry, None))),
    )
    .with_kernel_permissions(KernelPermissions {
        kernel_manage: with_manage,
        host_stdio: false,
        host_tty: false,
        ..Default::default()
    })
}

fn host_driver_spec() -> PluginSpec {
    host_driver_spec_for_publisher(ZERO_PUBLISHER, false)
}

/// 生成指向指定工作区目录的完整应用配置目录，方便终端演示与沙箱集成测试独立运行。
pub fn write_workspace_profile(
    app_dir: &Path,
    workspace_dir: &Path,
    default_model: &str,
) -> Result<PathBuf> {
    for (dir_name, pkg_name, wit_pkg) in [
        ("zero-tool", "zero.tool", "zero:tool"),
        ("zero-mcp", "zero.mcp", "zero:mcp"),
    ] {
        let plugins_dir = app_dir.join("plugins").join(dir_name);
        std::fs::create_dir_all(&plugins_dir)?;
        std::fs::write(
            plugins_dir.join("zpf.toml"),
            format!(
                "schema = 1\n\n[plugin]\nname = \"{pkg_name}\"\nversion = \"1.0.0\"\npublisher = \"{ZERO_PUBLISHER}\"\n\n[runtime]\nloader = \"none\"\n\n[contract]\nwit_package = \"{wit_pkg}\"\n"
            ),
        )?;
    }

    let ws_escaped = workspace_dir.display().to_string().replace('\\', "/");
    let profile_path = app_dir.join("zpf.app.toml");
    let profile_toml = format!(
        r#"schema = 1

[app]
name = "zero-agent-mvp"
data_dir = "./.zpf"
workspace = "{ws_escaped}"

[publishers]
zero = {{ key = "{ZERO_PUBLISHER}", trust = "full" }}

[sources]
catalogs = ["dir:./plugins"]

[plugins]
"zero.tool"        = {{ version = "^1.0", publisher = "zero" }}
"zero.mcp"         = {{ version = "^1.0", publisher = "zero" }}
"zero.llm"         = {{ version = "^1.2", publisher = "zero", config = {{ default_model = "{default_model}", fallback_model = "mock/coder-v1" }} }}
"zero.llm.mock"    = {{ version = "^0.1", publisher = "zero" }}
"zero.llm.openai"  = {{ version = "^0.2", publisher = "zero", config = {{ api_key_env = "ZERO_DEMO_OPENAI_KEY" }} }}
"zero.exec"        = {{ version = "^1.0", publisher = "zero", config = {{ workspace_root = "{ws_escaped}" }} }}
"zero.tool.fs"     = {{ version = "^1.0", publisher = "zero", config = {{ workspace_root = "{ws_escaped}" }} }}
"zero.tool.shell"  = {{ version = "^1.0", publisher = "zero", config = {{ cwd = "{ws_escaped}" }} }}
"zero.mcp.bridge"  = {{ version = "^1.0", publisher = "zero" }}
"zero.hook.audit"  = {{ version = "^1.0", publisher = "zero" }}
"zero.agent"       = {{ version = "^1.0", publisher = "zero", config = {{ max_turns = 16 }} }}
"zero.sdk-agent"   = {{ version = "^1.0", publisher = "zero", config = {{ default_model = "{default_model}" }} }}

[limits."zero.tool.shell"]
max_inflight = 8
default_deadline = "60s"
"#
    );
    std::fs::write(&profile_path, profile_toml)?;
    Ok(profile_path)
}

/// `zpf.kernel/lifecycle` 的 `audit` 审计流强类型订阅句柄（保持流发送端存活以持续接收服务端事件）。
pub struct AuditSubscription {
    _keep_tx: StreamSender,
    rx: zpf_sdk::contract::TypedReceiver<
        zero_contracts::kernel_meta::zpf_kernel::types::AuditEvent,
    >,
}

impl AuditSubscription {
    pub async fn recv(
        &mut self,
    ) -> Option<zpf_sdk::Result<zero_contracts::kernel_meta::zpf_kernel::types::AuditEvent>> {
        self.rx.recv().await
    }
}

pub struct AgentApp {
    pub(crate) kernel: Kernel,
    pub(crate) ctx: HostContext,
}

impl AgentApp {
    /// 访问底层微内核句柄（用于诊断状态检查）。
    pub fn kernel(&self) -> &Kernel {
        &self.kernel
    }

    /// 查找内置 `zpf.kernel/lifecycle@1.0.0` 强类型客户端（由 `zpf-bindgen` 从 `kernel.wit` 生成）。
    pub fn lifecycle_client(&self) -> Result<LifecycleClient> {
        LifecycleClient::lookup(&self.ctx, None)
            .map_err(|e| anyhow::anyhow!("查找 zpf.kernel/lifecycle 失败: {e}"))
    }

    /// 订阅内置 `zpf.kernel/lifecycle@1.0.0` 的 `AuditEvent` 安全与管理审计流。
    pub async fn subscribe_audit(&self) -> Result<AuditSubscription> {
        let lc = self.lifecycle_client()?;
        let StreamEnd { tx, rx } = self
            .ctx
            .open_stream(
                lc.service(),
                "audit",
                bytes::Bytes::from_static(&[0xa0]),
                Codec::Cbor,
                InvokeOpts {
                    no_deadline: true,
                    ..InvokeOpts::default()
                },
            )
            .await
            .map_err(|e| anyhow::anyhow!("打开 lifecycle.audit 流失败: {e}"))?;
        Ok(AuditSubscription {
            _keep_tx: tx,
            rx: zpf_sdk::contract::TypedReceiver::new(rx, "audit"),
        })
    }

    /// 从指定 `zpf.app.toml` 启动整套 Zero Agent 插件系统，并开启契约指纹校验。
    pub async fn boot(profile_path: &Path) -> Result<Self> {
        let _guard = BOOT_LOCK.lock().await;
        *CAPTURED_CTX.lock().unwrap() = None;

        let contracts = Arc::new(DirContractRegistry::open(&contracts_dir()).with_builtin_kernel());
        let builder = Boot::new()
            .contracts(contracts)
            .static_plugin(&zero_llm::PLUGIN)
            .static_plugin(&zero_llm_mock::PLUGIN)
            .static_plugin(&zero_llm_openai::PLUGIN)
            .static_plugin(&zero_exec::PLUGIN)
            .static_plugin(&zero_tool_fs::PLUGIN)
            .static_plugin(&zero_tool_shell::PLUGIN)
            .static_plugin(&zero_mcp_bridge::PLUGIN)
            .static_plugin(&zero_hook_audit::PLUGIN)
            .static_plugin(&zero_agent_core::PLUGIN)
            .static_plugin(&zero_sdk_agent::PLUGIN)
            .profile(profile_path)
            .into_builder()
            .with_context(|| format!("解析应用配置 {} 失败", profile_path.display()))?
            .plugin(host_driver_spec());

        let kernel = builder.build().context("构建内核依赖图失败")?;
        kernel.start().await.context("启动内核与插件集失败")?;

        let statuses = kernel.status();
        let ctx =
            CAPTURED_CTX.lock().unwrap().take().with_context(|| {
                format!("宿主桥接插件未能成功初始化，当前插件状态：{statuses:#?}")
            })?;
        Ok(Self { kernel, ctx })
    }

    pub fn host_context(&self) -> &HostContext {
        &self.ctx
    }

    pub fn statuses(&self) -> Vec<PluginStatus> {
        self.kernel.status()
    }

    pub fn sdk_client(&self) -> Result<ApiClient> {
        ApiClient::lookup(&self.ctx, None)
            .map_err(|e| anyhow::anyhow!("查找 zero.sdk.agent 失败: {e}"))
    }

    pub fn session_client(&self) -> Result<SessionClient> {
        SessionClient::lookup(&self.ctx, None)
            .map_err(|e| anyhow::anyhow!("查找 zero.agent 失败: {e}"))
    }

    pub fn mcp_client(&self) -> Result<BridgeClient> {
        BridgeClient::lookup(&self.ctx, None)
            .map_err(|e| anyhow::anyhow!("查找 zero.mcp.bridge 失败: {e}"))
    }

    pub fn exec_client(&self) -> Result<SandboxApiClient> {
        SandboxApiClient::lookup(&self.ctx, None)
            .map_err(|e| anyhow::anyhow!("查找 zero.exec 失败: {e}"))
    }

    pub async fn ask(&self, prompt: &str, preset: Option<&str>) -> Result<AskResult> {
        let api = self.sdk_client()?;
        match api
            .ask(
                prompt.to_string(),
                preset.map(ToString::to_string),
                InvokeOpts::default(),
            )
            .await
            .map_err(|e| anyhow::anyhow!("调用 ask 失败: {e}"))?
        {
            WitResult::Ok(ans) => Ok(ans),
            WitResult::Err(err) => anyhow::bail!("Agent 执行失败: {err}"),
        }
    }

    pub async fn stream_chat<F>(
        &self,
        conversation: &str,
        prompt: &str,
        mut on_event: F,
    ) -> Result<()>
    where
        F: FnMut(AgentEvent),
    {
        let api = self.sdk_client()?;
        let mut rx = api
            .chat(
                conversation.to_string(),
                prompt.to_string(),
                InvokeOpts::default(),
            )
            .await
            .map_err(|e| anyhow::anyhow!("打开 chat 流失败: {e}"))?;
        while let Some(item) = rx.recv().await {
            let ev = item.map_err(|e| anyhow::anyhow!("读取事件流失败: {e}"))?;
            on_event(ev);
        }
        Ok(())
    }

    pub async fn presets(&self) -> Result<Vec<Preset>> {
        let api = self.sdk_client()?;
        api.presets(InvokeOpts::default())
            .await
            .map_err(|e| anyhow::anyhow!("查询 presets 失败: {e}"))
    }

    pub async fn mount_mcp_tools(&self, server: &str, defs: Vec<McpToolDef>) -> Result<u32> {
        let bridge = self.mcp_client()?;
        match bridge
            .mount_server(server.to_string(), defs, InvokeOpts::default())
            .await
            .map_err(|e| anyhow::anyhow!("调用 mount-server 失败: {e}"))?
        {
            WitResult::Ok(n) => Ok(n),
            WitResult::Err(e) => anyhow::bail!("挂载 MCP 失败: {e}"),
        }
    }

    pub async fn unmount_mcp_tools(&self, server: &str) -> Result<u32> {
        let bridge = self.mcp_client()?;
        match bridge
            .unmount_server(server.to_string(), InvokeOpts::default())
            .await
            .map_err(|e| anyhow::anyhow!("调用 unmount-server 失败: {e}"))?
        {
            WitResult::Ok(n) => Ok(n),
            WitResult::Err(e) => anyhow::bail!("卸载 MCP 失败: {e}"),
        }
    }

    pub async fn shutdown(self) {
        self.kernel.shutdown().await;
    }
}
