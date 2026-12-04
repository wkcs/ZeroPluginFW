//! `zero.exec`：演示 ADR-016 第 3 小节“权限能力对象化”模式。
//!
//! 只有 `zero.exec` 声明底层进程执行权限，并按根工作区边界校验后向调用方签发受限的能力对象
//! `own<lease>`（限定 `cwd`、`allowed_programs` 与 `timeout_ms`）。
//! `zero.tool.shell` 本身零 `process.spawn` 权限，只能通过借用/持有的 `lease` 句柄执行，
//! 会话或调用结束丢弃句柄时，内核自动发送 `$release` 触发 [`LeaseResource::on_release`] 回收计数。

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use tokio::process::Command;
use zero_contracts::zero_exec::sandbox_api::{
    self, ExecResult, Lease, LeaseResource, SandboxApi, SandboxApiServer, SandboxPolicy,
};
use zpf_codec::WitResult;
use zpf_sdk::prelude::*;

#[derive(Debug, Clone, Default, Deserialize)]
struct ExecConfig {
    /// 允许签发租约的最高根目录；为空时取当前目录。
    #[serde(default)]
    workspace_root: Option<String>,
}

#[derive(Default)]
struct LeaseCounters {
    active: AtomicU32,
    released: AtomicU32,
}

struct ScopedLease {
    cwd: PathBuf,
    allowed_programs: Vec<String>,
    timeout: Duration,
    counters: Arc<LeaseCounters>,
}

#[zpf_sdk::async_trait]
impl LeaseResource for ScopedLease {
    async fn run(
        &self,
        program: String,
        args: Vec<String>,
    ) -> Result<WitResult<ExecResult, String>> {
        if program.contains('/') || program.contains('\\') {
            return Ok(WitResult::Err(format!(
                "禁止通过路径执行程序 `{program}`，仅允许白名单命令名"
            )));
        }
        if !self.allowed_programs.is_empty() && !self.allowed_programs.iter().any(|p| p == &program)
        {
            return Ok(WitResult::Err(format!(
                "程序 `{program}` 不在租约白名单 {:?} 内",
                self.allowed_programs
            )));
        }

        let mut cmd = Command::new(&program);
        cmd.args(&args)
            .current_dir(&self.cwd)
            .env_clear()
            .env("PATH", "/usr/local/bin:/usr/bin:/bin")
            .env("LANG", "C.UTF-8")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let output = match tokio::time::timeout(self.timeout, cmd.output()).await {
            Ok(Ok(out)) => out,
            Ok(Err(e)) => {
                return Ok(WitResult::Err(format!("启动 `{program}` 失败: {e}")));
            }
            Err(_) => {
                return Ok(WitResult::Err(format!(
                    "执行 `{program}` 超过租约超时 {:?}",
                    self.timeout
                )));
            }
        };

        Ok(WitResult::Ok(ExecResult {
            exit_code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }))
    }

    async fn cwd(&self) -> Result<String> {
        Ok(self.cwd.display().to_string())
    }

    async fn on_release(&self) {
        self.counters.active.fetch_sub(1, Ordering::SeqCst);
        self.counters.released.fetch_add(1, Ordering::SeqCst);
    }
}

struct ExecServiceImpl {
    workspace_root: PathBuf,
    counters: Arc<LeaseCounters>,
}

impl ExecServiceImpl {
    fn resolve_confined_cwd(&self, requested: &str) -> std::result::Result<PathBuf, String> {
        let candidate = if Path::new(requested).is_absolute() {
            PathBuf::from(requested)
        } else {
            self.workspace_root.join(requested)
        };
        let canonical = candidate
            .canonicalize()
            .map_err(|e| format!("无法解析受限目录 `{requested}`: {e}"))?;
        if !canonical.starts_with(&self.workspace_root) {
            return Err(format!(
                "目录 `{}` 越出了授权工作区 `{}`",
                canonical.display(),
                self.workspace_root.display()
            ));
        }
        Ok(canonical)
    }
}

#[zpf_sdk::async_trait]
impl SandboxApi for ExecServiceImpl {
    async fn issue(&self, policy: SandboxPolicy) -> Result<WitResult<Lease, String>> {
        let cwd = match self.resolve_confined_cwd(&policy.cwd) {
            Ok(p) => p,
            Err(reason) => return Ok(WitResult::Err(reason)),
        };
        let timeout_ms = policy.timeout_ms.clamp(50, 600_000);
        self.counters.active.fetch_add(1, Ordering::SeqCst);
        let lease = Lease::local(ScopedLease {
            cwd,
            allowed_programs: policy.allowed_programs,
            timeout: Duration::from_millis(timeout_ms),
            counters: Arc::clone(&self.counters),
        });
        Ok(WitResult::Ok(lease))
    }

    async fn stats(&self) -> Result<(u32, u32)> {
        Ok((
            self.counters.active.load(Ordering::SeqCst),
            self.counters.released.load(Ordering::SeqCst),
        ))
    }
}

pub struct ZeroExecPlugin {
    server: SandboxApiServer<ExecServiceImpl>,
}

#[zpf_plugin]
#[zpf_sdk::async_trait]
impl Plugin for ZeroExecPlugin {
    async fn init(ctx: &HostContext) -> Result<Self> {
        let config = ctx.config();
        let cfg: ExecConfig = if config.is_empty() {
            ExecConfig::default()
        } else {
            let text = std::str::from_utf8(config)
                .map_err(|e| Error::invalid_argument(format!("配置非 UTF-8: {e}")))?;
            toml::from_str(text)
                .map_err(|e| Error::invalid_argument(format!("解析 zero.exec 配置失败: {e}")))?
        };
        let raw_root = cfg
            .workspace_root
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
        let workspace_root = raw_root
            .canonicalize()
            .map_err(|e| Error::invalid_argument(format!("workspace_root 无效: {e}")))?;

        ctx.register(sandbox_api::INTERFACE, &sandbox_api::register_attributes())?;
        let imp = ExecServiceImpl {
            workspace_root,
            counters: Arc::new(LeaseCounters::default()),
        };
        Ok(Self {
            server: sandbox_api::serve_sandbox_api(ctx, imp),
        })
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        self.server.dispatch(call).await
    }

    async fn open_stream(&self, call: Call, end: StreamEnd) -> Result<()> {
        self.server.dispatch_stream(call, end).await
    }
}
