//! 子进程启动、环境清理、stderr 采集与优雅/强制终止回收（由 `proc`、`js`、`exec` 加载器共享）。

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::Mutex as AsyncMutex;
use zpf_abi::status;
use zpf_sandbox::{LinuxApplyTiming, SandboxCommand, SandboxProfile, SandboxedChild, StdioMode};
use zpf_zpp::messages::{method, EmptyObject};
use zpf_zpp::{Connection, RpcHandler, ZppCodec, HANDSHAKE_MAX_FRAME_SIZE};

use crate::env_policy::EnvPolicy;
use crate::host_bridge::{lock, HostSlot};
use crate::options::{ProcLoadError, ProcOptions, ProcTransport};

/// 单行 stderr / stdout 日志最大保留字节数（16 KiB），防恶意无换行输出膨胀内存。
const MAX_LOG_LINE_BYTES: usize = 16 * 1024;

struct SharedSessionHooks {
    on_graceful: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    on_force: Box<dyn Fn() + Send + Sync>,
}

/// 通用子进程命令行描述（供 `proc`、`js`、`exec` 加载器统一启动独立子进程）。
#[derive(Debug, Clone)]
pub struct CustomCommandSpec {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    pub extra_env: Vec<(String, OsString)>,
    pub uds_flag: &'static str,
    pub log_prefix: &'static str,
    pub sandbox_profile: Option<Box<SandboxProfile>>,
    /// Linux 沙箱施加时机：`zpf-plugin-host` 使用 `ChildSelfApply`，`exec`/`js` 等通用子进程使用 `PreExec`。
    pub linux_timing: LinuxApplyTiming,
}

enum ChildHandle {
    Tokio(Box<Child>),
    Sandboxed(Box<SandboxedChild>),
}

impl ChildHandle {
    async fn wait(&mut self) -> std::io::Result<()> {
        match self {
            Self::Tokio(c) => c.wait().await.map(|_| ()),
            Self::Sandboxed(c) => c.wait().await.map(|_| ()),
        }
    }

    async fn kill(&mut self) -> std::io::Result<()> {
        match self {
            Self::Tokio(c) => c.kill().await,
            Self::Sandboxed(c) => c.kill().await,
        }
    }

    fn start_kill(&mut self) -> std::io::Result<()> {
        match self {
            Self::Tokio(c) => c.start_kill(),
            Self::Sandboxed(c) => c.start_kill(),
        }
    }

    fn try_wait(&mut self) -> std::io::Result<()> {
        match self {
            Self::Tokio(c) => c.try_wait().map(|_| ()),
            Self::Sandboxed(c) => c.try_wait().map(|_| ()),
        }
    }

    fn terminate(&mut self, pid: Option<u32>) -> bool {
        match self {
            Self::Sandboxed(c) => {
                let _ = c.terminate();
                true
            }
            Self::Tokio(_) => {
                #[cfg(unix)]
                if let Some(pid) = pid {
                    // SAFETY: 子进程尚未被 `wait` 回收，发送 SIGTERM 请求优雅退出。
                    unsafe {
                        libc::kill(pid as i32, libc::SIGTERM);
                    }
                    return true;
                }
                #[cfg(not(unix))]
                {
                    let _ = pid;
                }
                false
            }
        }
    }
}

/// 托管的子进程句柄（或共享进程会话守卫）与 UDS/命名管道清理守卫。
pub struct ManagedChild {
    pid: Option<u32>,
    child: AsyncMutex<Option<ChildHandle>>,
    shared_hooks: Option<SharedSessionHooks>,
    #[cfg(any(unix, windows))]
    uds_guard: Mutex<Option<zpf_zpp::transport::UdsCleanupGuard>>,
}

impl ManagedChild {
    /// 为共享宿主进程（如 JS `host_group`）中的单个插件会话构造受管句柄。
    #[cfg(unix)]
    pub fn shared_session(
        pid: Option<u32>,
        uds_guard: zpf_zpp::transport::UdsCleanupGuard,
        on_graceful: impl FnOnce() + Send + 'static,
        on_force: impl Fn() + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            pid,
            child: AsyncMutex::new(None),
            shared_hooks: Some(SharedSessionHooks {
                on_graceful: Mutex::new(Some(Box::new(on_graceful))),
                on_force: Box::new(on_force),
            }),
            uds_guard: Mutex::new(Some(uds_guard)),
        })
    }

    pub fn pid(&self) -> Option<u32> {
        self.pid
    }

    pub(crate) fn is_shared_session(&self) -> bool {
        self.shared_hooks.is_some()
    }

    #[cfg(any(unix, windows))]
    fn cleanup_uds(&self) {
        if let Some(mut g) = lock(&self.uds_guard).take() {
            g.cleanup();
        }
    }

    #[cfg(not(any(unix, windows)))]
    fn cleanup_uds(&self) {}

    /// 正常销毁路径：`zpp/shutdown` -> 等待 `grace` -> `SIGTERM` -> 等待 `grace` -> `SIGKILL` + `wait` 回收。
    pub async fn graceful_shutdown(&self, conn: &Connection, grace: Duration) {
        if let Some(hooks) = &self.shared_hooks {
            // 共享进程会话：通知该会话退出后给对端短暂排空窗口，随后清理本插件的 UDS 并递减组引用计数
            let _ = tokio::time::timeout(
                grace.min(Duration::from_millis(500)),
                conn.request::<_, EmptyObject>(method::ZPP_SHUTDOWN, &EmptyObject {}),
            )
            .await;
            self.cleanup_uds();
            if let Some(cb) = lock(&hooks.on_graceful).take() {
                cb();
            }
            return;
        }

        let _ = conn.notify(method::ZPP_SHUTDOWN, &EmptyObject {}).await;

        let mut guard = self.child.lock().await;
        let Some(mut child) = guard.take() else {
            self.cleanup_uds();
            return;
        };

        if tokio::time::timeout(grace, child.wait()).await.is_ok() {
            self.cleanup_uds();
            return;
        }

        if child.terminate(self.pid) && tokio::time::timeout(grace, child.wait()).await.is_ok() {
            self.cleanup_uds();
            return;
        }

        let _ = child.kill().await;
        let _ = child.wait().await;
        self.cleanup_uds();
    }

    /// 故障或握手失败路径：立即强杀并 `wait` 回收子进程，清理 UDS 套接字文件。
    pub async fn force_kill_and_reap(&self) {
        if let Some(hooks) = &self.shared_hooks {
            let _ = lock(&hooks.on_graceful).take();
            (hooks.on_force)();
            self.cleanup_uds();
            return;
        }
        let mut guard = self.child.lock().await;
        if let Some(mut child) = guard.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
        self.cleanup_uds();
    }
}

/// 在检查期间占用独立子进程的锁，确保回收任务无法提前完成。
#[cfg(test)]
pub(crate) async fn with_reap_blocked(check: impl FnOnce(Arc<ManagedChild>)) {
    let managed = Arc::new(ManagedChild {
        pid: None,
        child: AsyncMutex::new(None),
        shared_hooks: None,
        #[cfg(any(unix, windows))]
        uds_guard: Mutex::new(None),
    });
    let _guard = managed.child.lock().await;
    check(Arc::clone(&managed));
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        if let Some(hooks) = &self.shared_hooks {
            if let Some(cb) = lock(&hooks.on_graceful).take() {
                cb();
            }
            self.cleanup_uds();
            return;
        }
        // 兜底防孤儿进程：若因异常路径未异步回收，同步执行 kill + try_wait
        if let Ok(mut guard) = self.child.try_lock() {
            if let Some(mut child) = guard.take() {
                let _ = child.start_kill();
                let _ = child.try_wait();
            }
        }
        self.cleanup_uds();
    }
}

/// 构建 `zpf-plugin-host` 的命令行描述。
pub(crate) fn plugin_host_command_spec(
    host_bin: &Path,
    library_path: &Path,
    plugin_id: &str,
    worker_threads: u32,
    options: &ProcOptions,
    wire_codec: ZppCodec,
    sandbox_profile: Option<&SandboxProfile>,
) -> Result<CustomCommandSpec, ProcLoadError> {
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut args = vec![
        OsString::from("--library"),
        library_path.as_os_str().to_owned(),
        OsString::from("--transport"),
        OsString::from(options.transport.as_str()),
        OsString::from("--codec"),
        OsString::from(wire_codec.as_str()),
        OsString::from("--plugin-id"),
        OsString::from(plugin_id),
        OsString::from("--worker-threads"),
        OsString::from(worker_threads.to_string()),
        OsString::from("--max-frame-size"),
        OsString::from(
            options
                .max_frame_size
                .min(HANDSHAKE_MAX_FRAME_SIZE)
                .to_string(),
        ),
    ];
    #[cfg(target_os = "linux")]
    if let Some(sb) = sandbox_profile {
        args.push(OsString::from("--sandbox-profile"));
        args.push(OsString::from(sb.to_json()?));
    }
    Ok(CustomCommandSpec {
        program: host_bin.to_path_buf(),
        args,
        extra_env: Vec::new(),
        uds_flag: "--uds",
        log_prefix: "proc",
        sandbox_profile: sandbox_profile.cloned().map(Box::new),
        linux_timing: LinuxApplyTiming::ChildSelfApply,
    })
}

fn should_allow_uds_socket(is_macos: bool, is_linux: bool, linux_timing: LinuxApplyTiming) -> bool {
    is_macos || (is_linux && linux_timing == LinuxApplyTiming::PreExec)
}

/// 将 `env_policy` 的工作目录与环境变量白名单回填进沙箱策略，并按平台与施加时机放行单文件 UDS。
fn effective_sandbox_profile(
    sb_profile: &SandboxProfile,
    env_policy: &EnvPolicy,
    uds_sock_path: Option<&Path>,
    linux_timing: LinuxApplyTiming,
) -> SandboxProfile {
    let mut profile = sb_profile.clone();
    if profile.working_dir.is_none() {
        profile.working_dir = Some(env_policy.plugin_data().to_path_buf());
    }
    for key in env_policy.allowed_env_keys() {
        if !profile.env_whitelist.iter().any(|k| k == key) {
            profile.env_whitelist.push(key.clone());
        }
    }
    if let Some(sock_path) = uds_sock_path {
        if should_allow_uds_socket(
            cfg!(target_os = "macos"),
            cfg!(target_os = "linux"),
            linux_timing,
        ) && !profile.unix_socket_paths.iter().any(|p| p == sock_path)
        {
            profile.unix_socket_paths.push(sock_path.to_path_buf());
        }
    }
    profile
}

/// 按通用命令行描述启动独立子进程并建立底层 ZPP `Connection`（尚未完成 `zpp/hello` 协商）。
pub async fn spawn_custom_process<H: RpcHandler>(
    spec: &CustomCommandSpec,
    options: &ProcOptions,
    env_policy: &EnvPolicy,
    wire_codec: ZppCodec,
    host_slot: HostSlot,
    handler: Arc<H>,
) -> Result<(Connection, Arc<ManagedChild>), ProcLoadError> {
    let handshake_limit = options.max_frame_size.min(HANDSHAKE_MAX_FRAME_SIZE);

    match options.transport {
        ProcTransport::Stdio => {
            if let Some(sb_profile) = spec.sandbox_profile.as_deref() {
                let effective_profile =
                    effective_sandbox_profile(sb_profile, env_policy, None, spec.linux_timing);
                let sb_cmd = SandboxCommand::new(&spec.program)
                    .args(spec.args.iter().cloned())
                    .envs(spec.extra_env.iter().cloned())
                    .stdin(StdioMode::Piped)
                    .stdout(StdioMode::Piped)
                    .stderr(StdioMode::Piped)
                    // Linux 沙箱施加时机由调用方在 spec.linux_timing 中显式指定；macOS/Windows 在 spawn 期直接生效
                    .linux_timing(spec.linux_timing);
                let mut child = zpf_sandbox::spawn(&sb_cmd, &effective_profile).await?;
                let pid = child.pid();
                let stdin = child.take_stdin().expect("piped stdin");
                let stdout = child.take_stdout().expect("piped stdout");
                if let Some(stderr) = child.take_stderr() {
                    spawn_stream_logger(stderr, host_slot, spec.log_prefix, "stderr");
                }
                let conn = Connection::spawn(stdout, stdin, wire_codec, handshake_limit, handler);
                let managed = Arc::new(ManagedChild {
                    pid,
                    child: AsyncMutex::new(Some(ChildHandle::Sandboxed(Box::new(child)))),
                    shared_hooks: None,
                    #[cfg(any(unix, windows))]
                    uds_guard: Mutex::new(None),
                });
                return Ok((conn, managed));
            }

            let mut cmd = build_command_from_spec(spec, env_policy);
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut child = cmd.spawn().map_err(|e| {
                ProcLoadError::new(
                    status::INTERNAL,
                    format!("启动子进程 `{}` 失败: {e}", spec.program.display()),
                )
            })?;
            let pid = child.id();
            let stdin = child.stdin.take().expect("piped stdin");
            let stdout = child.stdout.take().expect("piped stdout");
            if let Some(stderr) = child.stderr.take() {
                spawn_stream_logger(stderr, host_slot, spec.log_prefix, "stderr");
            }
            let conn = Connection::spawn(stdout, stdin, wire_codec, handshake_limit, handler);
            let managed = Arc::new(ManagedChild {
                pid,
                child: AsyncMutex::new(Some(ChildHandle::Tokio(Box::new(child)))),
                shared_hooks: None,
                #[cfg(any(unix, windows))]
                uds_guard: Mutex::new(None),
            });
            Ok((conn, managed))
        }
        ProcTransport::Uds => {
            #[cfg(any(unix, windows))]
            {
                let run_dir = env_policy.uds_run_dir();
                let server = zpf_zpp::transport::UdsServer::bind(&run_dir, "zpp").map_err(|e| {
                    ProcLoadError::new(
                        status::INVALID_ARGUMENT,
                        format!("绑定 UDS/命名管道失败: {e}"),
                    )
                })?;
                let sock_path = server.path().to_path_buf();

                let mut effective = spec.clone();
                effective.args.push(OsString::from(effective.uds_flag));
                effective.args.push(sock_path.as_os_str().to_owned());

                let (mut child, pid) = if let Some(sb_profile) = effective.sandbox_profile.take() {
                    // macOS sandbox-exec 或 Linux PreExec 都在子进程连接前生效，需精确放行本次单文件 UDS；
                    // Linux ChildSelfApply 由 zpf-plugin-host 预连 UDS 后才自装沙箱，无需向插件暴露套接字目录。
                    let effective_profile = effective_sandbox_profile(
                        &sb_profile,
                        env_policy,
                        Some(&sock_path),
                        effective.linux_timing,
                    );

                    let sb_cmd = SandboxCommand::new(&effective.program)
                        .args(effective.args.iter().cloned())
                        .envs(effective.extra_env.iter().cloned())
                        .stdin(StdioMode::Null)
                        .stdout(StdioMode::Piped)
                        .stderr(StdioMode::Piped)
                        .linux_timing(effective.linux_timing);
                    #[cfg(windows)]
                    let sb_cmd = sb_cmd.windows_grant_kernel_handle(server.raw_handle());

                    let mut sbx_child = zpf_sandbox::spawn(&sb_cmd, &effective_profile).await?;
                    let pid = sbx_child.pid();
                    if let Some(stdout) = sbx_child.take_stdout() {
                        spawn_stream_logger(stdout, host_slot.clone(), spec.log_prefix, "stdout");
                    }
                    if let Some(stderr) = sbx_child.take_stderr() {
                        spawn_stream_logger(stderr, host_slot, spec.log_prefix, "stderr");
                    }
                    (ChildHandle::Sandboxed(Box::new(sbx_child)), pid)
                } else {
                    let mut cmd = build_command_from_spec(&effective, env_policy);
                    cmd.stdin(Stdio::null())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped());
                    let mut raw_child = cmd.spawn().map_err(|e| {
                        ProcLoadError::new(
                            status::INTERNAL,
                            format!(
                                "启动 UDS 子进程 `{}` 失败: {e}",
                                effective.program.display()
                            ),
                        )
                    })?;
                    let pid = raw_child.id();
                    if let Some(stdout) = raw_child.stdout.take() {
                        spawn_stream_logger(stdout, host_slot.clone(), spec.log_prefix, "stdout");
                    }
                    if let Some(stderr) = raw_child.stderr.take() {
                        spawn_stream_logger(stderr, host_slot, spec.log_prefix, "stderr");
                    }
                    (ChildHandle::Tokio(Box::new(raw_child)), pid)
                };

                let accept_res =
                    tokio::time::timeout(options.handshake_timeout, server.accept_once()).await;
                let (reader, writer, uds_guard) = match accept_res {
                    Ok(Ok(parts)) => parts,
                    Ok(Err(e)) => {
                        let _ = child.kill().await;
                        let _ = child.wait().await;
                        return Err(ProcLoadError::new(
                            status::PLUGIN_FAULT,
                            format!("等待子进程连接 UDS 失败: {e}"),
                        ));
                    }
                    Err(_) => {
                        let _ = child.kill().await;
                        let _ = child.wait().await;
                        return Err(ProcLoadError::new(
                            status::DEADLINE_EXCEEDED,
                            "等待子进程连接 UDS 超时",
                        ));
                    }
                };

                let conn = Connection::spawn(reader, writer, wire_codec, handshake_limit, handler);
                let managed = Arc::new(ManagedChild {
                    pid,
                    child: AsyncMutex::new(Some(child)),
                    shared_hooks: None,
                    uds_guard: Mutex::new(Some(uds_guard)),
                });
                Ok((conn, managed))
            }
            #[cfg(not(any(unix, windows)))]
            {
                let _ = (
                    spec,
                    env_policy,
                    wire_codec,
                    host_slot,
                    handler,
                    handshake_limit,
                );
                Err(ProcLoadError::new(
                    status::INVALID_ARGUMENT,
                    "当前平台不支持 UDS 传输通道",
                ))
            }
        }
    }
}

fn build_command_from_spec(spec: &CustomCommandSpec, env_policy: &EnvPolicy) -> Command {
    let mut cmd = Command::new(&spec.program);
    // 07 章 3.2 节强制项：清空全部继承环境变量，仅注入白名单与加载器受控协议变量
    cmd.env_clear()
        .envs(env_policy.filtered_env())
        .envs(spec.extra_env.iter().cloned())
        .current_dir(env_policy.plugin_data())
        .args(&spec.args);
    #[cfg(windows)]
    {
        // Release 版桌面端无控制台，禁止子进程弹出黑色命令行窗口
        cmd.creation_flags(0x0800_0000);
    }
    cmd
}

/// 逐行采集子进程输出流并转发至 `ZHostApi.log`（超长行截断至 16 KiB）。
pub fn spawn_stream_logger<R: AsyncRead + Unpin + Send + 'static>(
    reader: R,
    host: HostSlot,
    prefix: &'static str,
    stream_name: &'static str,
) {
    tokio::spawn(async move {
        let mut buf_reader = BufReader::new(reader);
        let mut raw_line = Vec::new();
        loop {
            raw_line.clear();
            match buf_reader.read_until(b'\n', &mut raw_line).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    while matches!(raw_line.last(), Some(b'\n' | b'\r')) {
                        raw_line.pop();
                    }
                    let truncated = if raw_line.len() > MAX_LOG_LINE_BYTES {
                        &raw_line[..MAX_LOG_LINE_BYTES]
                    } else {
                        &raw_line[..]
                    };
                    let text = String::from_utf8_lossy(truncated);
                    // level = 3 (WARN)
                    host.log(3, &format!("[{prefix}:{stream_name}] {text}"));
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plugin_host_command_spec_sets_child_self_apply() {
        let spec = plugin_host_command_spec(
            Path::new("/bin/zpf-plugin-host"),
            Path::new("/plugins/libdemo.so"),
            "demo.plugin",
            2,
            &ProcOptions::default(),
            ZppCodec::Msgpack,
            None,
        )
        .unwrap();
        assert_eq!(spec.linux_timing, LinuxApplyTiming::ChildSelfApply);
        assert_eq!(spec.uds_flag, "--uds");
        assert_eq!(spec.log_prefix, "proc");
    }

    #[test]
    fn should_allow_uds_socket_matches_platform_and_timing() {
        assert!(should_allow_uds_socket(
            true,
            false,
            LinuxApplyTiming::PreExec
        ));
        assert!(should_allow_uds_socket(
            true,
            false,
            LinuxApplyTiming::ChildSelfApply
        ));
        assert!(should_allow_uds_socket(
            false,
            true,
            LinuxApplyTiming::PreExec
        ));
        assert!(!should_allow_uds_socket(
            false,
            true,
            LinuxApplyTiming::ChildSelfApply
        ));
        assert!(!should_allow_uds_socket(
            false,
            false,
            LinuxApplyTiming::PreExec
        ));
    }

    #[test]
    fn effective_sandbox_profile_backfills_env_policy_and_preserves_explicit_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let plugin_data = tmp.path().join("plugins").join("demo.plug");
        let explicit_dir = tmp.path().join("explicit-cwd");
        let sock = tmp.path().join("run").join("zpp-1.sock");
        let perms = format!(
            "\"fs.write\" = [\"{}\"]\nenv = [\"KEEP_A\", \"ADD_B\", \"KEEP_A\"]\n",
            plugin_data.display()
        );
        let env_policy = EnvPolicy::from_permissions_with_base(
            perms.as_bytes(),
            Path::new("/plugins/libdemo.so"),
            tmp.path(),
        )
        .unwrap();

        let empty_sb = SandboxProfile::builder().env_whitelist(["KEEP_A"]).build();
        let filled = effective_sandbox_profile(
            &empty_sb,
            &env_policy,
            Some(&sock),
            LinuxApplyTiming::PreExec,
        );
        assert_eq!(filled.working_dir.as_deref(), Some(plugin_data.as_path()));
        assert_eq!(filled.env_whitelist, vec!["KEEP_A", "ADD_B"]);
        let expect_uds = should_allow_uds_socket(
            cfg!(target_os = "macos"),
            cfg!(target_os = "linux"),
            LinuxApplyTiming::PreExec,
        );
        assert_eq!(filled.unix_socket_paths.contains(&sock), expect_uds);

        let with_dir = SandboxProfile::builder()
            .working_dir(&explicit_dir)
            .env_whitelist(["ONLY_X"])
            .build();
        let preserved = effective_sandbox_profile(
            &with_dir,
            &env_policy,
            None,
            LinuxApplyTiming::ChildSelfApply,
        );
        assert_eq!(
            preserved.working_dir.as_deref(),
            Some(explicit_dir.as_path())
        );
        assert_eq!(preserved.env_whitelist, vec!["ONLY_X", "KEEP_A", "ADD_B"]);
        assert!(preserved.unix_socket_paths.is_empty());
    }
}
