//! ZPP 传输通道：`stdio` 与 Unix Domain Socket（`$DATA/run/` 目录 `0700`、套接字文件 `0600`）。
//!
//! 严禁监听任何 TCP 端口（ADR-010）。

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::ZppError;

/// 获取当前进程的异步 `(stdin, stdout)` 通道，供子进程侧 `stdio` 传输使用。
pub fn stdio() -> (tokio::io::Stdin, tokio::io::Stdout) {
    (tokio::io::stdin(), tokio::io::stdout())
}

#[cfg(unix)]
mod unix {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
    use tokio::net::{UnixListener, UnixStream};

    use super::*;

    /// Unix `sockaddr_un.sun_path` 最大可用字节数（扣除末尾 NUL）。
    #[cfg(target_os = "linux")]
    pub const SUN_PATH_LIMIT: usize = 107;
    #[cfg(not(target_os = "linux"))]
    pub const SUN_PATH_LIMIT: usize = 103;

    static NEXT_SOCK_SEQ: AtomicU64 = AtomicU64::new(1);

    fn check_sun_path(path: &Path) -> Result<(), ZppError> {
        let len = path.as_os_str().as_bytes().len();
        if len > SUN_PATH_LIMIT {
            return Err(ZppError::PathTooLong {
                path: path.display().to_string(),
                len,
                limit: SUN_PATH_LIMIT,
            });
        }
        Ok(())
    }

    /// 析构时自动删除 UDS 套接字文件的守卫，确保不残留孤儿 `.sock`。
    #[derive(Debug)]
    pub struct UdsCleanupGuard {
        path: Option<PathBuf>,
    }

    impl UdsCleanupGuard {
        fn new(path: PathBuf) -> Self {
            Self { path: Some(path) }
        }

        /// 套接字文件路径。
        pub fn path(&self) -> Option<&Path> {
            self.path.as_deref()
        }

        /// 立即删除套接字文件（幂等）。
        pub fn cleanup(&mut self) {
            if let Some(p) = self.path.take() {
                let _ = std::fs::remove_file(p);
            }
        }
    }

    impl Drop for UdsCleanupGuard {
        fn drop(&mut self) {
            self.cleanup();
        }
    }

    /// 宿主侧单次连接 Unix Domain Socket 服务端。
    ///
    /// 绑定时强制将父目录设为 `0700`、套接字文件设为 `0600`；`accept_once` 接受唯一一个子进程连接后
    /// 立即释放 `UnixListener`。
    pub struct UdsServer {
        listener: UnixListener,
        guard: UdsCleanupGuard,
    }

    impl UdsServer {
        /// 在 `run_dir` 下绑定唯一套接字 `<prefix>-<pid>-<seq>.sock`。
        pub fn bind(run_dir: &Path, prefix: &str) -> Result<Self, ZppError> {
            std::fs::create_dir_all(run_dir)?;
            std::fs::set_permissions(run_dir, std::fs::Permissions::from_mode(0o700))?;

            let seq = NEXT_SOCK_SEQ.fetch_add(1, Ordering::Relaxed);
            let sock_path = run_dir.join(format!("{prefix}-{}-{seq}.sock", std::process::id()));
            check_sun_path(&sock_path)?;

            if sock_path.exists() {
                let _ = std::fs::remove_file(&sock_path);
            }
            let listener = UnixListener::bind(&sock_path)?;
            let guard = UdsCleanupGuard::new(sock_path.clone());
            std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))?;

            Ok(Self { listener, guard })
        }

        /// 绑定的套接字路径（供传给子进程 `--uds <path>`）。
        pub fn path(&self) -> &Path {
            self.guard.path().expect("UdsServer 存活期间路径恒存在")
        }

        /// 接受唯一一个入站连接，随后立即关闭监听器并返回读写半部与文件清理守卫。
        pub async fn accept_once(
            self,
        ) -> Result<(OwnedReadHalf, OwnedWriteHalf, UdsCleanupGuard), ZppError> {
            let Self { listener, guard } = self;
            let (stream, _) = listener.accept().await?;
            drop(listener);
            let (read_half, write_half) = stream.into_split();
            Ok((read_half, write_half, guard))
        }
    }

    /// 子进程侧连接到宿主已绑定的 Unix Domain Socket。
    pub async fn connect_uds(path: &Path) -> Result<(OwnedReadHalf, OwnedWriteHalf), ZppError> {
        check_sun_path(path)?;
        let stream = UnixStream::connect(path).await?;
        Ok(stream.into_split())
    }
}

#[cfg(unix)]
pub use unix::{connect_uds, UdsCleanupGuard, UdsServer, SUN_PATH_LIMIT};

#[cfg(windows)]
mod windows_pipe {
    use tokio::io::{ReadHalf, WriteHalf};
    use tokio::net::windows::named_pipe::{
        ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
    };

    use super::*;

    static NEXT_PIPE_SEQ: AtomicU64 = AtomicU64::new(1);

    /// Windows 命名管道清理守卫（内核命名空间随最后一个句柄关闭自动回收，保持与 Unix API 对称）。
    #[derive(Debug)]
    pub struct UdsCleanupGuard {
        path: Option<PathBuf>,
    }

    impl UdsCleanupGuard {
        fn new(path: PathBuf) -> Self {
            Self { path: Some(path) }
        }

        /// 命名管道路径（形如 `\\.\pipe\zpf-...`）。
        pub fn path(&self) -> Option<&Path> {
            self.path.as_deref()
        }

        /// 幂等清理标记。
        pub fn cleanup(&mut self) {
            let _ = self.path.take();
        }
    }

    impl Drop for UdsCleanupGuard {
        fn drop(&mut self) {
            self.cleanup();
        }
    }

    /// Windows 宿主侧单实例本地命名管道服务端（拒绝远程 SMB 客户端，严守 ADR-010 不监听网络）。
    pub struct UdsServer {
        server: NamedPipeServer,
        guard: UdsCleanupGuard,
    }

    impl UdsServer {
        /// 创建唯一本地命名管道 `\\.\pipe\zpf-<prefix>-<pid>-<seq>`。
        pub fn bind(_run_dir: &Path, prefix: &str) -> Result<Self, ZppError> {
            let seq = NEXT_PIPE_SEQ.fetch_add(1, Ordering::Relaxed);
            let clean_prefix: String = prefix
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            let pipe_name = format!(r"\\.\pipe\zpf-{clean_prefix}-{}-{seq}", std::process::id());
            let server = ServerOptions::new()
                .first_pipe_instance(true)
                .max_instances(1)
                .reject_remote_clients(true)
                .write_dac(true)
                .create(&pipe_name)?;
            let guard = UdsCleanupGuard::new(PathBuf::from(pipe_name));
            Ok(Self { server, guard })
        }

        /// 绑定的命名管道路径（传给子进程 `--uds <path>`）。
        pub fn path(&self) -> &Path {
            self.guard.path().expect("UdsServer 存活期间路径恒存在")
        }

        /// 底层命名管道句柄（供 AppContainer 沙箱在 `accept_once` 前直接授予 DACL）。
        pub fn raw_handle(&self) -> std::os::windows::io::RawHandle {
            std::os::windows::io::AsRawHandle::as_raw_handle(&self.server)
        }

        /// 等待唯一一个子进程连接命名管道并返回异步读写半部。
        pub async fn accept_once(
            self,
        ) -> Result<
            (
                ReadHalf<NamedPipeServer>,
                WriteHalf<NamedPipeServer>,
                UdsCleanupGuard,
            ),
            ZppError,
        > {
            let Self { server, guard } = self;
            server.connect().await?;
            let (read_half, write_half) = tokio::io::split(server);
            Ok((read_half, write_half, guard))
        }
    }

    /// Windows 子进程侧连接到宿主已创建的本地命名管道。
    pub async fn connect_uds(
        path: &Path,
    ) -> Result<(ReadHalf<NamedPipeClient>, WriteHalf<NamedPipeClient>), ZppError> {
        let client = ClientOptions::new().open(path)?;
        Ok(tokio::io::split(client))
    }
}

#[cfg(windows)]
pub use windows_pipe::{connect_uds, UdsCleanupGuard, UdsServer};
