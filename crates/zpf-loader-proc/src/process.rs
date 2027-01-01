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
use zpf_zpp::messages::{method, EmptyObject};
use zpf_zpp::{Connection, RpcHandler, ZppCodec, HANDSHAKE_MAX_FRAME_SIZE};

use crate::env_policy::EnvPolicy;
use crate::host_bridge::{lock, HostSlot};
use crate::options::{ProcLoadError, ProcOptions, ProcTransport};
use crate::sandbox::SandboxSpec;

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
    pub pre_exec_sandbox: Option<Box<SandboxSpec>>,
}

enum ChildHandle {
    Tokio(Box<Child>),
    #[cfg(target_os = "windows")]
    WindowsAppContainer(crate::sandbox::windows_impl::WindowsSpawnedProcess),
}

impl ChildHandle {
    async fn wait(&mut self) -> std::io::Result<()> {
        match self {
            Self::Tokio(c) => c.wait().await.map(|_| ()),
            #[cfg(target_os = "windows")]
            Self::WindowsAppContainer(p) => p.wait().await.map(|_| ()),
        }
    }

    async fn kill(&mut self) -> std::io::Result<()> {
        match self {
            Self::Tokio(c) => c.kill().await,
            #[cfg(target_os = "windows")]
            Self::WindowsAppContainer(p) => p.kill().await,
        }
    }

    fn start_kill(&mut self) -> std::io::Result<()> {
        match self {
            Self::Tokio(c) => c.start_kill(),
            #[cfg(target_os = "windows")]
            Self::WindowsAppContainer(p) => p.start_kill(),
        }
    }

    fn try_wait(&mut self) -> std::io::Result<()> {
        match self {
            Self::Tokio(c) => c.try_wait().map(|_| ()),
            #[cfg(target_os = "windows")]
            Self::WindowsAppContainer(p) => p.try_wait().map(|_| ()),
        }
    }
}

/// 托管的子进程句柄（或共享进程会话守卫）、UDS/命名管道清理守卫与 Windows Job Object 守卫。
pub struct ManagedChild {
    pid: Option<u32>,
    child: AsyncMutex<Option<ChildHandle>>,
    shared_hooks: Option<SharedSessionHooks>,
    #[cfg(any(unix, windows))]
    uds_guard: Mutex<Option<zpf_zpp::transport::UdsCleanupGuard>>,
    #[cfg(target_os = "windows")]
    win_job_guard: Mutex<Option<crate::sandbox::windows_impl::WindowsJobGuard>>,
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
        #[cfg(target_os = "windows")]
        {
            let _ = lock(&self.win_job_guard).take();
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

        #[cfg(unix)]
        if let Some(pid) = self.pid {
            // SAFETY: `child` 尚未被 `wait` 回收，进程号依然指向该子进程（或僵尸态），发送 SIGTERM 请求优雅退出。
            unsafe {
                libc::kill(pid as i32, libc::SIGTERM);
            }
            if tokio::time::timeout(grace, child.wait()).await.is_ok() {
                self.cleanup_uds();
                return;
            }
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
        #[cfg(target_os = "windows")]
        win_job_guard: Mutex::new(None),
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
    sandbox_spec: Option<&SandboxSpec>,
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
    if let Some(sb) = sandbox_spec {
        args.push(OsString::from("--sandbox-spec"));
        args.push(OsString::from(sb.to_json_arg()?));
    }
    Ok(CustomCommandSpec {
        program: host_bin.to_path_buf(),
        args,
        extra_env: Vec::new(),
        uds_flag: "--uds",
        log_prefix: "proc",
        pre_exec_sandbox: sandbox_spec.cloned().map(Box::new),
    })
}

fn prepare_effective_spec(
    spec: &CustomCommandSpec,
    uds_path: Option<&Path>,
) -> Result<CustomCommandSpec, ProcLoadError> {
    let mut effective = spec.clone();
    if let Some(sock) = uds_path {
        effective.args.push(OsString::from(effective.uds_flag));
        effective.args.push(sock.as_os_str().to_owned());
        if let Some(sb) = &mut effective.pre_exec_sandbox {
            sb.uds_path = Some(sock.to_path_buf());
        }
    }
    #[cfg(target_os = "macos")]
    if let Some(sb) = &effective.pre_exec_sandbox {
        use crate::sandbox::{DefaultMacOsSandboxDriver, MacOsSandboxDriver};
        effective = DefaultMacOsSandboxDriver.wrap_command(sb, &effective)?;
    }
    Ok(effective)
}

#[cfg(target_os = "windows")]
fn collect_effective_env(
    effective: &CustomCommandSpec,
    env_policy: &EnvPolicy,
) -> Vec<(String, OsString)> {
    let mut envs = env_policy.filtered_env();
    envs.extend(effective.extra_env.iter().cloned());
    envs
}

#[cfg(target_os = "windows")]
fn spawn_tokio_with_optional_windows_job(
    mut cmd: Command,
    effective: &CustomCommandSpec,
    err_label: &str,
) -> Result<(Child, Option<crate::sandbox::windows_impl::WindowsJobGuard>), ProcLoadError> {
    use crate::sandbox::{generate_windows_sandbox_plan, probe_host_sandbox, windows_impl};

    let mut child = cmd.spawn().map_err(|e| {
        ProcLoadError::new(
            status::INTERNAL,
            format!("{err_label} `{}` 失败: {e}", effective.program.display()),
        )
    })?;

    let caps = probe_host_sandbox();
    let job_guard = if let Some(sb) = &effective.pre_exec_sandbox {
        if caps.windows_job_available {
            let plan = generate_windows_sandbox_plan("win-job", sb)?;
            if let Some(raw_h) = child.raw_handle() {
                match windows_impl::attach_child_to_job_object(&plan, raw_h) {
                    Ok(g) => Some(g),
                    Err(e) => {
                        let _ = child.start_kill();
                        return Err(e);
                    }
                }
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    Ok((child, job_guard))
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
            let effective = prepare_effective_spec(spec, None)?;

            #[cfg(target_os = "windows")]
            if let Some(sb) = effective.pre_exec_sandbox.as_deref() {
                let caps = crate::sandbox::probe_host_sandbox();
                if caps.windows_appcontainer_available {
                    let plugin_hint = sb
                        .artifact_path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("plugin");
                    let mut ctx = crate::sandbox::windows_impl::prepare_appcontainer_context(
                        plugin_hint,
                        sb,
                    )?;
                    let envs = collect_effective_env(&effective, env_policy);
                    let req = crate::sandbox::windows_impl::WindowsSpawnRequest {
                        program: &effective.program,
                        args: &effective.args,
                        envs: &envs,
                        current_dir: env_policy.plugin_data(),
                        pipe_stdin: true,
                        attach_job: caps.windows_job_available,
                        err_label: "启动子进程",
                    };
                    let spawned = ctx.spawn_process(&req).await?;
                    drop(ctx);

                    let pid = Some(spawned.process.id());
                    let stdin = spawned.stdin.expect("piped stdin");
                    let stdout = spawned.stdout;
                    spawn_stream_logger(spawned.stderr, host_slot, effective.log_prefix, "stderr");

                    let conn =
                        Connection::spawn(stdout, stdin, wire_codec, handshake_limit, handler);
                    let managed = Arc::new(ManagedChild {
                        pid,
                        child: AsyncMutex::new(Some(ChildHandle::WindowsAppContainer(
                            spawned.process,
                        ))),
                        shared_hooks: None,
                        uds_guard: Mutex::new(None),
                        win_job_guard: Mutex::new(spawned.job_guard),
                    });
                    return Ok((conn, managed));
                }
            }

            let mut cmd = build_command_from_spec(&effective, env_policy);
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());

            #[cfg(target_os = "windows")]
            let (mut child, win_job) =
                spawn_tokio_with_optional_windows_job(cmd, &effective, "启动子进程")?;
            #[cfg(not(target_os = "windows"))]
            let mut child = cmd.spawn().map_err(|e| {
                ProcLoadError::new(
                    status::INTERNAL,
                    format!("启动子进程 `{}` 失败: {e}", effective.program.display()),
                )
            })?;

            let pid = child.id();
            let stdin = child.stdin.take().expect("piped stdin");
            let stdout = child.stdout.take().expect("piped stdout");
            if let Some(stderr) = child.stderr.take() {
                spawn_stream_logger(stderr, host_slot, effective.log_prefix, "stderr");
            }

            let conn = Connection::spawn(stdout, stdin, wire_codec, handshake_limit, handler);
            let managed = Arc::new(ManagedChild {
                pid,
                child: AsyncMutex::new(Some(ChildHandle::Tokio(Box::new(child)))),
                shared_hooks: None,
                #[cfg(any(unix, windows))]
                uds_guard: Mutex::new(None),
                #[cfg(target_os = "windows")]
                win_job_guard: Mutex::new(win_job),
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

                let effective = prepare_effective_spec(spec, Some(&sock_path))?;

                #[cfg(target_os = "windows")]
                let (mut child, pid, win_job) = {
                    let caps = crate::sandbox::probe_host_sandbox();
                    if let Some(sb) = effective
                        .pre_exec_sandbox
                        .as_deref()
                        .filter(|_| caps.windows_appcontainer_available)
                    {
                        let plugin_hint = sb
                            .artifact_path
                            .file_stem()
                            .and_then(|s| s.to_str())
                            .unwrap_or("plugin");
                        let mut ctx = crate::sandbox::windows_impl::prepare_appcontainer_context(
                            plugin_hint,
                            sb,
                        )?;
                        ctx.grant_named_pipe_handle(server.raw_handle())?;
                        let envs = collect_effective_env(&effective, env_policy);
                        let req = crate::sandbox::windows_impl::WindowsSpawnRequest {
                            program: &effective.program,
                            args: &effective.args,
                            envs: &envs,
                            current_dir: env_policy.plugin_data(),
                            pipe_stdin: false,
                            attach_job: caps.windows_job_available,
                            err_label: "启动 UDS 子进程",
                        };
                        let spawned = ctx.spawn_process(&req).await?;
                        drop(ctx);

                        let pid = Some(spawned.process.id());
                        spawn_stream_logger(
                            spawned.stdout,
                            host_slot.clone(),
                            spec.log_prefix,
                            "stdout",
                        );
                        spawn_stream_logger(spawned.stderr, host_slot, spec.log_prefix, "stderr");
                        (
                            ChildHandle::WindowsAppContainer(spawned.process),
                            pid,
                            spawned.job_guard,
                        )
                    } else {
                        let mut cmd = build_command_from_spec(&effective, env_policy);
                        cmd.stdin(Stdio::null())
                            .stdout(Stdio::piped())
                            .stderr(Stdio::piped());
                        let (mut child, win_job) = spawn_tokio_with_optional_windows_job(
                            cmd,
                            &effective,
                            "启动 UDS 子进程",
                        )?;
                        let pid = child.id();
                        if let Some(stdout) = child.stdout.take() {
                            spawn_stream_logger(
                                stdout,
                                host_slot.clone(),
                                spec.log_prefix,
                                "stdout",
                            );
                        }
                        if let Some(stderr) = child.stderr.take() {
                            spawn_stream_logger(stderr, host_slot, spec.log_prefix, "stderr");
                        }
                        (ChildHandle::Tokio(Box::new(child)), pid, win_job)
                    }
                };
                #[cfg(not(target_os = "windows"))]
                let (mut child, pid) = {
                    let mut cmd = build_command_from_spec(&effective, env_policy);
                    cmd.stdin(Stdio::null())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped());
                    let mut child = cmd.spawn().map_err(|e| {
                        ProcLoadError::new(
                            status::INTERNAL,
                            format!(
                                "启动 UDS 子进程 `{}` 失败: {e}",
                                effective.program.display()
                            ),
                        )
                    })?;
                    let pid = child.id();
                    if let Some(stdout) = child.stdout.take() {
                        spawn_stream_logger(stdout, host_slot.clone(), spec.log_prefix, "stdout");
                    }
                    if let Some(stderr) = child.stderr.take() {
                        spawn_stream_logger(stderr, host_slot, spec.log_prefix, "stderr");
                    }
                    (ChildHandle::Tokio(Box::new(child)), pid)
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
                    #[cfg(target_os = "windows")]
                    win_job_guard: Mutex::new(win_job),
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
