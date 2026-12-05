//! `zero-agent` 命令行入口：支持单次 `--prompt`、交互式终端 REPL 与 `--acp` JSON-RPC stdio 协议。

use std::io::{self, BufRead, Write};
use std::path::PathBuf;

use anyhow::Result;
use clap::Parser;
use zero_cli::{write_workspace_profile, AgentApp};
use zero_contracts::zero_agent::types::AgentEvent;

#[derive(Debug, Parser)]
#[command(
    name = "zero-agent",
    about = "基于 ZeroPluginFW 构建的全插件化 AI Coding Agent 示例"
)]
struct Cli {
    /// 指定应用配置文件 zpf.app.toml；缺省时在临时运行目录自动为当前工作区生成默认配置
    #[arg(long)]
    profile: Option<PathBuf>,

    /// 工作区目录（未指定 --profile 时生效）
    #[arg(long, default_value = ".")]
    workspace: PathBuf,

    /// 默认模型标识（如 mock/coder-v1 或 openai/gpt-4.1-mini）
    #[arg(long, default_value = "mock/coder-v1")]
    model: String,

    /// 单次非交互执行提示词后退出
    #[arg(short, long)]
    prompt: Option<String>,

    /// 所选预设名称（coder 或 readonly-reviewer）
    #[arg(long)]
    preset: Option<String>,

    /// 以精简 ACP（JSON-RPC over stdio）模式运行，不监听任何网络端口（ADR-010）
    #[arg(long)]
    acp: bool,

    /// 使用签名 `.zpk` 包仓库、`TrustStore` 与 `zpf.lock`（`--locked`）纯动态模式启动（M6）
    #[arg(long)]
    zpk: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_writer(io::stderr)
        .init();

    let cli = Cli::parse();
    let mut temp_guard: Option<PathBuf> = None;

    let app = if cli.zpk {
        let dir = std::env::temp_dir().join(format!("zero-agent-zpk-{}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        let ws = cli.workspace.canonicalize()?;
        let dist = zero_cli::zpk_dist::ZpkDistEnv::build(&dir, &ws, &cli.model)?;
        temp_guard = Some(dir);
        dist.boot_locked().await?
    } else {
        let profile_path = match &cli.profile {
            Some(p) => p.clone(),
            None => {
                let dir =
                    std::env::temp_dir().join(format!("zero-agent-run-{}", std::process::id()));
                std::fs::create_dir_all(&dir)?;
                let ws = cli.workspace.canonicalize()?;
                let path = write_workspace_profile(&dir, &ws, &cli.model)?;
                temp_guard = Some(dir);
                path
            }
        };
        AgentApp::boot(&profile_path).await?
    };

    if let Some(prompt) = &cli.prompt {
        let ans = app.ask(prompt, cli.preset.as_deref()).await?;
        println!("{}", ans.text);
        app.shutdown().await;
        if let Some(dir) = temp_guard {
            let _ = std::fs::remove_dir_all(dir);
        }
        return Ok(());
    }

    if cli.acp {
        run_acp_stdio(&app).await?;
    } else {
        run_repl(&app).await?;
    }

    app.shutdown().await;
    if let Some(dir) = temp_guard {
        let _ = std::fs::remove_dir_all(dir);
    }
    Ok(())
}

async fn run_repl(app: &AgentApp) -> Result<()> {
    println!(
        "Zero Agent MVP (powered by zpf) — 输入指令（如 `@read README.md`），输入 `/quit` 退出："
    );
    let stdin = io::stdin();
    for line in stdin.lock().lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if matches!(trimmed, "/quit" | "/exit") {
            break;
        }
        app.stream_chat("repl-default", trimmed, |ev| match ev {
            AgentEvent::TextDelta(delta) => {
                print!("{delta}");
                let _ = io::stdout().flush();
            }
            AgentEvent::ToolStarted(tc) => {
                eprintln!("\n[tool -> {}] {}", tc.name, tc.arguments_json);
            }
            AgentEvent::ToolFinished((_, out)) => {
                eprintln!("[tool <- error={}] {}", out.is_error, out.content);
            }
            AgentEvent::Completed => {
                println!();
            }
            AgentEvent::Failed(err) => {
                eprintln!("\n[failed] {err}");
            }
            _ => {}
        })
        .await?;
    }
    Ok(())
}

async fn run_acp_stdio(app: &AgentApp) -> Result<()> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let Ok(req) = serde_json::from_str::<serde_json::Value>(&line) else {
            continue;
        };
        let id = req.get("id").cloned().unwrap_or(serde_json::Value::Null);
        let method = req["method"].as_str().unwrap_or_default();
        let response = match method {
            "session/prompt" => {
                let prompt = req["params"]["prompt"].as_str().unwrap_or_default();
                match app.ask(prompt, None).await {
                    Ok(res) => serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "text": res.text, "turns": res.turns, "stopReason": "end_turn" }
                    }),
                    Err(e) => serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32000, "message": e.to_string() }
                    }),
                }
            }
            "agent/status" => {
                let items: Vec<_> = app
                    .statuses()
                    .into_iter()
                    .map(|s| serde_json::json!({ "name": s.name, "state": format!("{:?}", s.state) }))
                    .collect();
                serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": items })
            }
            _ => serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("未知方法: {method}") }
            }),
        };
        writeln!(stdout, "{response}")?;
        stdout.flush()?;
    }
    Ok(())
}
