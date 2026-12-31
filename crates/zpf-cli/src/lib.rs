//! `zpf` 命令行（库部分）：`zpf run`、`zpf dev`、`zpf bindgen` 与 `zpf call`。
//!
//! 流程：`Boot` 读取应用配置并构建内核 -> 订阅生命周期事件并逐行打印到 stdout -> `start`
//! -> 等待 Ctrl-C（SIGINT）或 SIGTERM -> `shutdown` -> 打印每个插件的最终状态。
//!
//! 日志（`tracing`）输出到 stderr，stdout 只有格式固定的事件行与状态行（见 [`format`]）。
//!
//! 退出码：0 正常；1 停止之后有插件处于 `Failed` 或动态调用失败；2 引导失败、`bindgen` 失败、参数校验失败或命令行用法错误。
//!
//! `main` 只是调用 [`run`]；事件格式化与退出码计算在 [`format`] 里，是不做 I/O 的纯函数。

use std::ffi::OsString;
use std::future::Future;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use clap::{Args, Parser, Subcommand};
use tokio::sync::{broadcast, oneshot};
use zpf_bindgen::{generate_for_lang, BindgenError, Lang, Options as BindgenOptions, Side};
use zpf_contract_kernel::DirContractRegistry;
use zpf_kernel::boot::{Boot, BootError};

pub mod call;
pub mod dev;
pub mod format;
pub mod pack_cmds;
pub mod plugin_cmds;

use format::{
    format_error_chain, format_event, format_status, outcome_of, Outcome, EXIT_BOOT_FAILED,
};

/// 命令行参数。
#[derive(Debug, Parser)]
#[command(name = "zpf", version, about = "zpf 插件框架命令行")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// 加载应用配置，启动全部插件，等待 Ctrl-C 或 SIGTERM，然后按启动的逆序停止
    Run(RunArgs),
    /// 开发模式：目录插件免签名，监听配置与插件文件变更后按“停止 -> 卸载 -> 重新装入”自动重载
    Dev(DevArgs),
    /// 由 WIT 契约生成绑定，写到 `<目录>/bindings.rs`（rust）或 `<目录>/bindings.ts`（ts）
    Bindgen(BindgenArgs),
    /// 运行期加载 WIT 契约，校验 JSON 入参并动态发起一元调用或流调用
    Call(call::CallArgs),
    /// 生成 Argon2id + XChaCha20-Poly1305 加密的 Ed25519 发布者密钥文件
    Keygen(pack_cmds::KeygenArgs),
    /// 静态校验并将插件目录确定性打包为 `.zpk`
    Pack(pack_cmds::PackArgs),
    /// 用本地密钥或 `--signer-cmd` 为 `.zpk` 追加 Ed25519 角色签名
    Sign(pack_cmds::SignArgs),
    /// 对 `.zpk` 执行完整校验与信任分级判定
    Verify(pack_cmds::VerifyArgs),
    /// 打印 `.zpk` 清单、契约、权限与签名元数据
    Inspect(pack_cmds::InspectArgs),
    /// 生成或签署 `catalog.toml` 目录清单
    Catalog(pack_cmds::CatalogArgs),
    /// 管理 `$ZPF_HOME/trust.toml` 用户信任库
    Trust(pack_cmds::TrustArgs),
    /// 执行 PubGrub 求解并生成/更新 `zpf.lock`
    Lock(pack_cmds::LockArgs),
    /// 将应用依赖的全部 `.zpk` 与自动生成的目录清单导出到离线目录
    Bundle(pack_cmds::BundleArgs),
    /// 回收 `$ZPF_HOME/store/` 中未被任何已登记锁文件引用的包
    Gc(pack_cmds::GcArgs),
    /// 管理开源生态插件（add / remove / list / verify-lock / mode）
    Plugin(plugin_cmds::PluginArgs),
}

#[derive(Debug, Args)]
pub struct RunArgs {
    /// 应用配置文件（zpf.app.toml）的路径
    #[arg(value_name = "app.toml")]
    pub app: PathBuf,
    /// 严格锁定模式：要求存在与当前配置一致的 `zpf.lock` 并强制核对包哈希
    #[arg(long)]
    pub locked: bool,
    /// 显式采信应用配置 `[publishers]` 中声明的信任级别（仅用于 CI/容器构建，打印安全警告）
    #[arg(long)]
    pub accept_profile_trust: bool,
}

#[derive(Debug, Args)]
pub struct DevArgs {
    /// 应用配置文件（zpf.app.toml）的路径
    #[arg(value_name = "app.toml")]
    pub app: PathBuf,
    /// 文件变更轮询间隔（毫秒）
    #[arg(long, default_value_t = 250, value_name = "毫秒")]
    pub poll_ms: u64,
}

/// `zpf bindgen` 的参数。
#[derive(Debug, Args)]
pub struct BindgenArgs {
    /// 契约路径：目录（依赖包在 `deps/`）或单个 `.wit` 文件
    #[arg(long, value_name = "路径")]
    pub contract: PathBuf,
    /// 只生成这个包（形如 `ns:name`，不含版本）。默认生成路径下的全部包，仍写进同一个 bindings.rs / bindings.ts
    #[arg(long, value_name = "ns:name")]
    pub package: Option<String>,
    /// 生成哪一侧：client、server 或 both
    #[arg(long, value_enum)]
    pub side: BindgenSide,
    /// 输出目录。绑定写到该目录下的单个文件 `bindings.rs`（rust）或 `bindings.ts`（ts）
    #[arg(long, value_name = "目录")]
    pub out: PathBuf,
    /// 绑定语言：rust（默认）或 ts（TypeScript）
    #[arg(long, value_enum, default_value = "rust")]
    pub lang: BindgenLang,
}

/// 生成哪一侧的代码。
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum BindgenSide {
    /// 客户端
    Client,
    /// 服务端
    Server,
    /// 两侧
    Both,
}

/// 绑定语言。
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum BindgenLang {
    /// Rust
    Rust,
    /// TypeScript
    Ts,
}

/// 命令行入口：解析参数、运行、返回退出码。
///
/// 参数解析失败或请求帮助/版本时，由 clap 打印信息；用法错误的退出码是 2，帮助与版本是 0。
pub fn run<I, T>(args: I) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(e) => {
            let code = e.exit_code();
            // 打印失败（例如 stderr 已关闭）时也没有更好的办法，忽略
            let _ = e.print();
            return ExitCode::from(u8::try_from(code).unwrap_or(EXIT_BOOT_FAILED));
        }
    };
    init_tracing();
    match cli.command {
        Command::Run(args) => run_app(args),
        Command::Dev(args) => dev_app(args),
        Command::Bindgen(args) => bindgen(args),
        Command::Call(args) => call_app(args),
        Command::Keygen(args) => pack_cmds::cmd_keygen(args),
        Command::Pack(args) => pack_cmds::cmd_pack(args),
        Command::Sign(args) => pack_cmds::cmd_sign(args),
        Command::Verify(args) => pack_cmds::cmd_verify(args),
        Command::Inspect(args) => pack_cmds::cmd_inspect(args),
        Command::Catalog(args) => pack_cmds::cmd_catalog(args),
        Command::Trust(args) => pack_cmds::cmd_trust(args),
        Command::Lock(args) => pack_cmds::cmd_lock(args),
        Command::Bundle(args) => pack_cmds::cmd_bundle(args),
        Command::Gc(args) => pack_cmds::cmd_gc(args),
        Command::Plugin(args) => plugin_cmds::cmd_plugin(args),
    }
}

/// 生成绑定并写到 `out/bindings.rs` 或 `out/bindings.ts`。失败时把原因打到 stderr，退出码 2。
fn bindgen(args: BindgenArgs) -> ExitCode {
    let side = match args.side {
        BindgenSide::Client => Side::Client,
        BindgenSide::Server => Side::Server,
        BindgenSide::Both => Side::Both,
    };
    let (lang, filename) = match args.lang {
        BindgenLang::Rust => (Lang::Rust, "bindings.rs"),
        BindgenLang::Ts => (Lang::Ts, "bindings.ts"),
    };
    let src = match generate_for_lang(
        lang,
        &BindgenOptions {
            contract: args.contract,
            package: args.package,
            side,
        },
    ) {
        Ok(src) => src,
        Err(e) => return bindgen_failed(&e),
    };
    if let Err(e) = std::fs::create_dir_all(&args.out) {
        eprintln!("错误: 无法创建输出目录 {}: {e}", args.out.display());
        return ExitCode::from(EXIT_BOOT_FAILED);
    }
    let dest = args.out.join(filename);
    if let Err(e) = std::fs::write(&dest, src) {
        eprintln!("错误: 无法写入 {}: {e}", dest.display());
        return ExitCode::from(EXIT_BOOT_FAILED);
    }
    ExitCode::SUCCESS
}

fn bindgen_failed(err: &BindgenError) -> ExitCode {
    eprintln!("{err}");
    ExitCode::from(EXIT_BOOT_FAILED)
}

/// 日志写到 stderr。级别由 `RUST_LOG` 控制，默认 `info`。重复初始化（测试里）不是错误。
fn init_tracing() {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(std::io::stderr().is_terminal())
        .try_init();
}

fn run_app(args: RunArgs) -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("错误: 无法创建 tokio 运行时: {e}");
            return ExitCode::from(format::EXIT_PLUGIN_FAILED);
        }
    };
    let code = runtime.block_on(async {
        // 信号处理必须在启动之前登记，否则启动期间收到的信号会按默认行为直接终止进程
        let mut signals = match Signals::install() {
            Ok(signals) => signals,
            Err(e) => {
                eprintln!("错误: 无法登记退出信号处理: {e}");
                return format::EXIT_PLUGIN_FAILED;
            }
        };
        let base_boot = app_boot(&args.app);
        let boot = if pack_cmds::needs_m4_planner(&args.app, args.locked, args.accept_profile_trust)
        {
            match pack_cmds::plan_and_prepare_boot(
                base_boot,
                &args.app,
                args.locked,
                args.accept_profile_trust,
            )
            .await
            {
                Ok(b) => b,
                Err(msg) => {
                    eprintln!("错误: {msg}");
                    return EXIT_BOOT_FAILED;
                }
            }
        } else {
            base_boot
        };
        let out: SharedWriter = Arc::new(Mutex::new(std::io::stdout()));
        let shutdown = async move {
            let name = signals.recv().await;
            tracing::info!("收到 {name}，开始停止");
        };
        match execute(boot, out, shutdown).await {
            Ok(outcome) => outcome.exit_code(),
            Err(e) => {
                eprintln!("{}", format_error_chain(&e));
                EXIT_BOOT_FAILED
            }
        }
    });
    ExitCode::from(code)
}

fn dev_app(args: DevArgs) -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("错误: 无法创建 tokio 运行时: {e}");
            return ExitCode::from(format::EXIT_PLUGIN_FAILED);
        }
    };
    let poll = Duration::from_millis(args.poll_ms.max(10));
    let code = runtime.block_on(async {
        let mut signals = match Signals::install() {
            Ok(signals) => signals,
            Err(e) => {
                eprintln!("错误: 无法登记退出信号处理: {e}");
                return format::EXIT_PLUGIN_FAILED;
            }
        };
        let out: SharedWriter = Arc::new(Mutex::new(std::io::stdout()));
        let shutdown = async move {
            let name = signals.recv().await;
            tracing::info!("收到 {name}，退出 zpf dev");
        };
        match dev::execute_dev(&args.app, poll, out, shutdown).await {
            Ok(outcome) => outcome.exit_code(),
            Err(e) => {
                eprintln!("{}", format_error_chain(&e));
                EXIT_BOOT_FAILED
            }
        }
    });
    ExitCode::from(code)
}

fn call_app(args: call::CallArgs) -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("错误: 无法创建 tokio 运行时: {e}");
            return ExitCode::from(format::EXIT_PLUGIN_FAILED);
        }
    };
    let out: SharedWriter = Arc::new(Mutex::new(std::io::stdout()));
    let err_out: SharedWriter = Arc::new(Mutex::new(std::io::stderr()));
    let code = runtime.block_on(call::execute_call(&args, out, err_out));
    ExitCode::from(code)
}

/// 应用目录（`zpf.app.toml` 所在目录）下存放契约（`*.wit`）的子目录名。
pub const CONTRACTS_DIR: &str = "contracts";

/// 由应用配置构造 [`Boot`]：预挂载官方加载器与官方来源插件（仅在配置 `[plugins]` 显式声明或被依赖时启用，遵循 ADR-013），
/// 并在应用目录下有 `contracts/` 目录时接入契约注册表。
pub(crate) fn app_boot(app: &Path) -> Boot {
    let boot = Boot::new()
        .profile(app)
        .static_plugin(&zpf_loader_wasm::PLUGIN)
        .static_plugin(&zpf_loader_proc::PLUGIN)
        .static_plugin(&zpf_loader_js::PLUGIN)
        .static_plugin(&zpf_loader_exec::PLUGIN)
        .static_plugin(&zpf_source_http::PLUGIN)
        .static_plugin(&zpf_source_git::PLUGIN)
        .static_plugin(&zpf_log::PLUGIN)
        .static_plugin(&zpf_config::PLUGIN)
        .static_plugin(&zpf_event::PLUGIN);
    match load_contracts(app) {
        Some(registry) => boot.contracts(registry),
        None => boot,
    }
}

/// 应用目录下存在 `contracts/` 目录时构造 [`DirContractRegistry`]，否则返回 `None`（不接入）。
///
/// 无效的契约文件用 `tracing::warn!` 报告，不阻止启动。
fn load_contracts(app: &Path) -> Option<Arc<DirContractRegistry>> {
    let app_dir = match app.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let dir = app_dir.join(CONTRACTS_DIR);
    if !dir.is_dir() {
        return None;
    }
    let registry = DirContractRegistry::open(&dir);
    for (path, reason) in registry.invalid() {
        tracing::warn!("契约文件无效，已忽略：{}：{reason}", path.display());
    }
    tracing::info!("已加载契约目录 {}", dir.display());
    Some(Arc::new(registry))
}

/// 事件行与状态行的输出目的地。真正运行时是 stdout，单元测试里是内存缓冲区。
pub type SharedWriter = Arc<Mutex<dyn Write + Send>>;

/// 写一行并立刻刷新（stdout 被管道读取时，调用方希望一有事件就能看到）。
/// 写失败（例如读端已关闭）不应该让内核停不下来，所以忽略错误。
pub(crate) fn write_line(out: &SharedWriter, line: &str) {
    let mut guard: MutexGuard<'_, dyn Write + Send> =
        out.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let _ = writeln!(guard, "{line}");
    let _ = guard.flush();
}

#[cfg(unix)]
fn query_terminal_winsize() -> Option<(u16, u16)> {
    for fd in [libc::STDIN_FILENO, libc::STDOUT_FILENO] {
        let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
        if unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &mut ws) } == 0
            && ws.ws_col > 0
            && ws.ws_row > 0
        {
            return Some((ws.ws_col, ws.ws_row));
        }
    }
    None
}

#[cfg(unix)]
fn spawn_sigwinch_forwarder(
    kernel: zpf_kernel::kernel::Kernel,
) -> Option<tokio::task::JoinHandle<()>> {
    use tokio::signal::unix::{signal, SignalKind};
    if let Some((cols, rows)) = query_terminal_winsize() {
        kernel.notify_tty_resize(cols, rows);
    }
    let mut sig = signal(SignalKind::window_change()).ok()?;
    Some(tokio::spawn(async move {
        while sig.recv().await.is_some() {
            if let Some((cols, rows)) = query_terminal_winsize() {
                kernel.notify_tty_resize(cols, rows);
            }
        }
    }))
}

#[cfg(not(unix))]
fn spawn_sigwinch_forwarder(
    _kernel: zpf_kernel::kernel::Kernel,
) -> Option<tokio::task::JoinHandle<()>> {
    None
}

/// 运行一个应用：构建、启动、等待 `shutdown` 完成、停止、打印最终状态。
///
/// - 引导失败返回 [`BootError`]，不打印任何事件；
/// - `shutdown` 在 `start` 进行期间完成时，等待启动编排结束后立刻停止
///   （`start` 的 Future 不会被丢弃：丢弃它并不会中断内核里的启动编排，
///   而停止与启动共用同一把锁，所以先等启动结束才能保证“启动 -> 停止”的顺序确定）；
/// - 事件在 `start` 之前订阅，所以启动期的全部事件（包括被拒绝插件的 `Failed`）都会输出，
///   并且全部在最终状态之前输出。
pub async fn execute(
    boot: Boot,
    out: SharedWriter,
    shutdown: impl Future<Output = ()>,
) -> Result<Outcome, BootError> {
    let kernel = boot.build()?;
    let winch_task = spawn_sigwinch_forwarder(kernel.clone());

    let (flush_tx, flush_rx) = oneshot::channel::<()>();
    let printer = tokio::spawn(print_events(kernel.subscribe(), out.clone(), flush_rx));

    tokio::pin!(shutdown);
    let mut signaled = false;
    let start_future = kernel.start();
    tokio::pin!(start_future);
    let start_result = tokio::select! {
        // 先轮询 start：保证它至少被轮询过一次，启动编排任务已经创建
        biased;
        result = &mut start_future => result,
        _ = &mut shutdown => {
            signaled = true;
            tracing::info!("启动期间收到退出信号，等待启动结束后停止");
            start_future.await
        }
    };
    let start_failed = match &start_result {
        Ok(()) => false,
        Err(e) => {
            tracing::error!("启动失败: {e}");
            true
        }
    };
    if !signaled && !start_failed {
        tracing::info!("应用已启动，按 Ctrl-C 或发送 SIGTERM 停止");
        shutdown.await;
    }

    if let Some(t) = winch_task {
        t.abort();
    }
    kernel.shutdown().await;

    // 通知打印任务：把已经发出的事件打印完再结束，保证事件行都排在状态行之前
    let _ = flush_tx.send(());
    if let Err(e) = printer.await {
        tracing::error!("事件打印任务异常: {e}");
    }

    let statuses = kernel.status();
    for status in &statuses {
        write_line(&out, &format_status(status));
    }
    Ok(outcome_of(&statuses, start_failed))
}

/// 打印事件，直到收到 `flush` 信号（再排空缓冲里剩下的）或者发送端关闭。
pub(crate) async fn print_events(
    mut events: broadcast::Receiver<zpf_kernel::state::LifecycleEvent>,
    out: SharedWriter,
    mut flush: oneshot::Receiver<()>,
) {
    use broadcast::error::{RecvError, TryRecvError};
    loop {
        tokio::select! {
            biased;
            _ = &mut flush => {
                loop {
                    match events.try_recv() {
                        Ok(event) => write_line(&out, &format_event(&event)),
                        Err(TryRecvError::Lagged(n)) => {
                            tracing::warn!("事件消费太慢，丢失了 {n} 条事件");
                        }
                        Err(TryRecvError::Empty | TryRecvError::Closed) => break,
                    }
                }
                return;
            }
            received = events.recv() => match received {
                Ok(event) => write_line(&out, &format_event(&event)),
                Err(RecvError::Lagged(n)) => {
                    tracing::warn!("事件消费太慢，丢失了 {n} 条事件");
                }
                Err(RecvError::Closed) => return,
            },
        }
    }
}

/// 退出信号：unix 下是 SIGINT 与 SIGTERM，其余平台只有 Ctrl-C。
///
/// 创建（登记）与等待分开，调用方可以在启动内核之前就登记好。
pub struct Signals {
    #[cfg(unix)]
    interrupt: tokio::signal::unix::Signal,
    #[cfg(unix)]
    terminate: tokio::signal::unix::Signal,
}

#[cfg(unix)]
impl Signals {
    /// 登记 SIGINT 与 SIGTERM。必须在 tokio 运行时内调用。
    pub fn install() -> std::io::Result<Self> {
        use tokio::signal::unix::{signal, SignalKind};
        Ok(Self {
            interrupt: signal(SignalKind::interrupt())?,
            terminate: signal(SignalKind::terminate())?,
        })
    }

    /// 等到收到其中一个信号，返回它的名字。
    pub async fn recv(&mut self) -> &'static str {
        tokio::select! {
            _ = self.interrupt.recv() => "SIGINT",
            _ = self.terminate.recv() => "SIGTERM",
        }
    }
}

#[cfg(not(unix))]
impl Signals {
    /// 非 unix 平台只支持 Ctrl-C，由 `tokio::signal::ctrl_c` 在等待时登记。
    pub fn install() -> std::io::Result<Self> {
        Ok(Self {})
    }

    /// 等到收到 Ctrl-C。
    pub async fn recv(&mut self) -> &'static str {
        match tokio::signal::ctrl_c().await {
            Ok(()) => "Ctrl-C",
            // 登记失败时无法等待信号；与其立刻退出，不如永远等下去由外部终止进程
            Err(e) => {
                tracing::error!("无法监听 Ctrl-C: {e}");
                std::future::pending().await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::future::ready;

    use super::*;

    /// 可以共享给 `SharedWriter` 的内存缓冲区。
    #[derive(Clone, Default)]
    struct Buffer(Arc<Mutex<Vec<u8>>>);

    impl Write for Buffer {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Buffer {
        fn lines(&self) -> Vec<String> {
            String::from_utf8(self.0.lock().unwrap().clone())
                .unwrap()
                .lines()
                .map(str::to_string)
                .collect()
        }
    }

    /// 任意格式合法的发布者指纹（只做格式校验）。
    const PUBLISHER: &str = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k";

    /// 写一个 `plugins/` 为空的应用目录；`plugins` 是 `[plugins]` 表的内容。
    fn write_app(plugins: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("plugins")).unwrap();
        let profile = dir.path().join("zpf.app.toml");
        fs::write(
            &profile,
            format!(
                "schema = 1\n\n[app]\nname = \"cli-test\"\n\n[publishers]\nzero = {{ key = \"{PUBLISHER}\" }}\n\n[sources]\ncatalogs = [\"dir:./plugins\"]\n\n[plugins]\n{plugins}"
            ),
        )
        .unwrap();
        (dir, profile)
    }

    #[tokio::test]
    async fn empty_app_exits_cleanly_with_no_output() {
        let (_dir, profile) = write_app("");
        let buffer = Buffer::default();
        let outcome = execute(
            Boot::new().profile(&profile),
            Arc::new(Mutex::new(buffer.clone())),
            ready(()),
        )
        .await
        .unwrap();
        assert_eq!(outcome, Outcome::Clean);
        assert!(buffer.lines().is_empty(), "{:?}", buffer.lines());
    }

    #[tokio::test]
    async fn missing_plugin_is_reported_as_failed_and_gives_exit_code_one() {
        let (_dir, profile) = write_app("\"test.missing\" = { version = \"^1\" }\n");
        let buffer = Buffer::default();
        // 信号在启动期间就已经到达：同样要走完 start -> shutdown -> 打印最终状态
        let outcome = execute(
            Boot::new().profile(&profile),
            Arc::new(Mutex::new(buffer.clone())),
            ready(()),
        )
        .await
        .unwrap();
        assert_eq!(outcome, Outcome::PluginFailed);
        assert_eq!(outcome.exit_code(), 1);

        let lines = buffer.lines();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(
            lines[0].starts_with("event plugin=test.missing from=Discovered to=Failed reason=\""),
            "{}",
            lines[0]
        );
        assert!(
            lines[1].starts_with("status plugin=test.missing state=Failed reason=\""),
            "{}",
            lines[1]
        );
    }

    #[tokio::test]
    async fn missing_profile_is_a_boot_error() {
        let dir = tempfile::tempdir().unwrap();
        let err = execute(
            Boot::new().profile(dir.path().join("不存在.toml")),
            Arc::new(Mutex::new(Buffer::default())),
            ready(()),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, BootError::ProfileRead { .. }), "{err}");
    }

    #[test]
    fn run_returns_2_for_a_missing_profile_and_for_bad_usage() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("不存在.toml");
        assert_eq!(
            run(["zpf".into(), "run".into(), missing.into_os_string()]),
            ExitCode::from(2)
        );
        assert_eq!(run(["zpf", "run"]), ExitCode::from(2));
        assert_eq!(run(["zpf", "bogus"]), ExitCode::from(2));
    }

    #[test]
    fn contracts_are_not_attached_without_a_contracts_directory() {
        let (_dir, profile) = write_app("");
        assert!(load_contracts(&profile).is_none());
        // `contracts` 是普通文件而不是目录，同样不接入
        fs::write(profile.parent().unwrap().join(CONTRACTS_DIR), "").unwrap();
        assert!(load_contracts(&profile).is_none());
    }

    #[test]
    fn contracts_directory_next_to_the_app_toml_is_attached() {
        let (dir, profile) = write_app("");
        let contracts = dir.path().join(CONTRACTS_DIR);
        fs::create_dir(&contracts).unwrap();
        fs::write(
            contracts.join("llm.wit"),
            "package zero:llm@1.0.0;\ninterface chat { say: func(m: string) -> string; }\n",
        )
        .unwrap();
        let registry = load_contracts(&profile).expect("存在 contracts/ 目录时应接入");
        assert!(registry.invalid().is_empty(), "{:?}", registry.invalid());

        // 注册表确实读到了契约：同版本、同指纹的提供者是 Identical
        use zpf_kernel::{ContractRegistry, ContractVerdict, ProviderContract};
        let contract = zpf_contract::parse_str(
            "llm.wit",
            &fs::read_to_string(contracts.join("llm.wit")).unwrap(),
        )
        .unwrap();
        let fingerprint = contract
            .expand_interface("zero:llm", "chat")
            .unwrap()
            .fingerprint();
        let id = zpf_kernel::ids::InterfaceId::parse("zero.llm/chat@1.0.0").unwrap();
        let provider = ProviderContract {
            fingerprint,
            tree_json: None,
        };
        assert_eq!(registry.check(&id, &provider), ContractVerdict::Identical);
    }

    #[tokio::test]
    async fn invalid_contract_files_do_not_block_startup() {
        let (dir, profile) = write_app("");
        let contracts = dir.path().join(CONTRACTS_DIR);
        fs::create_dir(&contracts).unwrap();
        fs::write(contracts.join("bad.wit"), "这不是 WIT").unwrap();
        let registry = load_contracts(&profile).expect("目录存在就接入");
        assert_eq!(registry.invalid().len(), 1, "{:?}", registry.invalid());

        let buffer = Buffer::default();
        let outcome = execute(
            app_boot(&profile),
            Arc::new(Mutex::new(buffer.clone())),
            ready(()),
        )
        .await
        .unwrap();
        assert_eq!(outcome, Outcome::Clean);
        assert!(buffer.lines().is_empty(), "{:?}", buffer.lines());
    }

    #[test]
    fn cli_parses_run_with_the_app_path() {
        let cli = Cli::try_parse_from(["zpf", "run", "a/b.toml"]).unwrap();
        let Command::Run(args) = cli.command else {
            panic!("应为 run");
        };
        assert_eq!(args.app, PathBuf::from("a/b.toml"));
    }

    #[test]
    fn cli_parses_dev_with_poll_ms() {
        let cli = Cli::try_parse_from(["zpf", "dev", "a/b.toml", "--poll-ms", "100"]).unwrap();
        let Command::Dev(args) = cli.command else {
            panic!("应为 dev");
        };
        assert_eq!(args.app, PathBuf::from("a/b.toml"));
        assert_eq!(args.poll_ms, 100);
    }
}
