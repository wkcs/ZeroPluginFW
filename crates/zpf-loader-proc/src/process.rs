//! `zpf-plugin-host` 子进程启动、环境清理、stderr 采集与优雅/强制终止回收。

use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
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

/// 单行 stderr / stdout 日志最大保留字节数（16 KiB），防恶意无换行输出膨胀内存。
const MAX_LOG_LINE_BYTES: usize = 16 * 1024;

/// 托管的子进程句柄与 UDS 套接字清理守卫。
pub(crate) struct ManagedChild {
    pid: Option<u32>,
    child: AsyncMutex<Option<Child>>,
    #[cfg(unix)]
    uds_guard: std::sync::Mutex<Option<zpf_zpp::transport::UdsCleanupGuard>>,
}

impl ManagedChild {
    pub fn pid(&self) -> Option<u32> {
        self.pid
    }

    #[cfg(unix)]
    fn cleanup_uds(&self) {
        if let Some(mut g) = lock(&self.uds_guard).take() {
            g.cleanup();
        }
    }

    #[cfg(not(unix))]
    fn cleanup_uds(&self) {}

    /// 正常销毁路径：`zpp/shutdown` -> 等待 `grace` -> `SIGTERM` -> 等待 `grace` -> `SIGKILL` + `wait` 回收。
    pub async fn graceful_shutdown(&self, conn: &Connection, grace: Duration) {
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
        let mut guard = self.child.lock().await;
        if let Some(mut child) = guard.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
        self.cleanup_uds();
    }
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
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

/// 启动 `zpf-plugin-host` 子进程并建立底层 `Connection`（尚未完成 `zpp/hello` 协商）。
#[allow(clippy::too_many_arguments)]
pub(crate) async fn spawn_plugin_process<H: RpcHandler>(
    host_bin: &Path,
    library_path: &Path,
    plugin_id: &str,
    worker_threads: u32,
    options: &ProcOptions,
    env_policy: &EnvPolicy,
    wire_codec: ZppCodec,
    host_slot: HostSlot,
    handler: Arc<H>,
) -> Result<(Connection, Arc<ManagedChild>), ProcLoadError> {
    let handshake_limit = options.max_frame_size.min(HANDSHAKE_MAX_FRAME_SIZE);

    match options.transport {
        ProcTransport::Stdio => {
            let mut cmd = build_base_command(
                host_bin,
                library_path,
                plugin_id,
                worker_threads,
                options,
                env_policy,
                wire_codec,
            );
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());

            let mut child = cmd.spawn().map_err(|e| {
                ProcLoadError::new(
                    status::INTERNAL,
                    format!("启动子进程 `{}` 失败: {e}", host_bin.display()),
                )
            })?;
            let pid = child.id();
            let stdin = child.stdin.take().expect("piped stdin");
            let stdout = child.stdout.take().expect("piped stdout");
            if let Some(stderr) = child.stderr.take() {
                spawn_line_logger(stderr, host_slot, "stderr");
            }

            let conn = Connection::spawn(stdout, stdin, wire_codec, handshake_limit, handler);
            let managed = Arc::new(ManagedChild {
                pid,
                child: AsyncMutex::new(Some(child)),
                #[cfg(unix)]
                uds_guard: std::sync::Mutex::new(None),
            });
            Ok((conn, managed))
        }
        ProcTransport::Uds => {
            #[cfg(unix)]
            {
                let run_dir = env_policy.uds_run_dir();
                let server = zpf_zpp::transport::UdsServer::bind(&run_dir, "zpp").map_err(|e| {
                    ProcLoadError::new(
                        status::INVALID_ARGUMENT,
                        format!("绑定 UDS 套接字失败: {e}"),
                    )
                })?;
                let sock_path = server.path().to_path_buf();

                let mut cmd = build_base_command(
                    host_bin,
                    library_path,
                    plugin_id,
                    worker_threads,
                    options,
                    env_policy,
                    wire_codec,
                );
                cmd.arg("--uds")
                    .arg(&sock_path)
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());

                let mut child = cmd.spawn().map_err(|e| {
                    ProcLoadError::new(
                        status::INTERNAL,
                        format!("启动 UDS 子进程 `{}` 失败: {e}", host_bin.display()),
                    )
                })?;
                let pid = child.id();
                if let Some(stdout) = child.stdout.take() {
                    spawn_line_logger(stdout, host_slot, "stdout");
                }
                if let Some(stderr) = child.stderr.take() {
                    spawn_line_logger(stderr, host_slot, "stderr");
                }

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
                    uds_guard: std::sync::Mutex::new(Some(uds_guard)),
                });
                Ok((conn, managed))
            }
            #[cfg(not(unix))]
            {
                let _ = (
                    host_bin,
                    library_path,
                    plugin_id,
                    worker_threads,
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

fn build_base_command(
    host_bin: &Path,
    library_path: &Path,
    plugin_id: &str,
    worker_threads: u32,
    options: &ProcOptions,
    env_policy: &EnvPolicy,
    wire_codec: ZppCodec,
) -> Command {
    let mut cmd = Command::new(host_bin);
    // 07 章 3.2 节强制项：清空全部继承环境变量，仅注入白名单中存在的变量
    cmd.env_clear()
        .envs(env_policy.filtered_env())
        .current_dir(env_policy.plugin_data())
        .arg("--library")
        .arg(library_path)
        .arg("--transport")
        .arg(options.transport.as_str())
        .arg("--codec")
        .arg(wire_codec.as_str())
        .arg("--plugin-id")
        .arg(plugin_id)
        .arg("--worker-threads")
        .arg(worker_threads.to_string())
        .arg("--max-frame-size")
        .arg(
            options
                .max_frame_size
                .min(HANDSHAKE_MAX_FRAME_SIZE)
                .to_string(),
        );
    cmd
}

fn spawn_line_logger<R: AsyncRead + Unpin + Send + 'static>(
    reader: R,
    host: HostSlot,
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
                    host.log(3, &format!("[proc:{stream_name}] {text}"));
                }
            }
        }
    });
}
