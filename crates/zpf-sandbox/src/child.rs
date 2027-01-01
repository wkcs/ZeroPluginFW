//! 跨平台受限子进程句柄（`SandboxedChild`）、统一异步 stdio 与进程树回收。

use std::fmt;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

/// 跨平台子进程退出状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExitStatus {
    code: Option<i32>,
    signal: Option<i32>,
}

impl ExitStatus {
    #[cfg(any(target_os = "windows", test))]
    pub(crate) fn from_code(code: i32) -> Self {
        Self {
            code: Some(code),
            signal: None,
        }
    }

    /// 进程是否正常以退出码 `0` 结束。
    pub fn success(&self) -> bool {
        self.code == Some(0) && self.signal.is_none()
    }

    /// 返回退出码（被信号终止时返回 `None`）。
    pub fn code(&self) -> Option<i32> {
        self.code
    }

    /// 返回终止该进程的 Unix 信号编号（非信号退出或 Windows 上返回 `None`）。
    pub fn signal(&self) -> Option<i32> {
        self.signal
    }
}

impl From<std::process::ExitStatus> for ExitStatus {
    fn from(status: std::process::ExitStatus) -> Self {
        #[cfg(unix)]
        let signal = std::os::unix::process::ExitStatusExt::signal(&status);
        #[cfg(not(unix))]
        let signal = None;
        Self {
            code: status.code(),
            signal,
        }
    }
}

/// 一次性等待子进程结束并采集标准输出/错误的结果。
#[derive(Debug, Clone)]
pub struct SandboxedOutput {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// 本次启动是否实际施加了 OS 沙箱约束。
    pub sandbox_applied: bool,
    /// 若发生能力降级，附带审计提示。
    pub audit_warning: Option<String>,
}

/// 跨平台受限子进程标准输入写端（统一封装 Tokio 管道与 Windows AppContainer 命名管道）。
pub struct ChildStdin {
    inner: ChildStdinInner,
}

enum ChildStdinInner {
    Tokio(tokio::process::ChildStdin),
    #[cfg(target_os = "windows")]
    WindowsPipe(tokio::net::windows::named_pipe::NamedPipeServer),
}

impl ChildStdin {
    pub(crate) fn from_tokio(s: tokio::process::ChildStdin) -> Self {
        Self {
            inner: ChildStdinInner::Tokio(s),
        }
    }

    #[cfg(target_os = "windows")]
    pub(crate) fn from_windows_pipe(p: tokio::net::windows::named_pipe::NamedPipeServer) -> Self {
        Self {
            inner: ChildStdinInner::WindowsPipe(p),
        }
    }
}

impl fmt::Debug for ChildStdin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChildStdin").finish_non_exhaustive()
    }
}

impl AsyncWrite for ChildStdin {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.inner {
            ChildStdinInner::Tokio(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(target_os = "windows")]
            ChildStdinInner::WindowsPipe(p) => Pin::new(p).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.inner {
            ChildStdinInner::Tokio(s) => Pin::new(s).poll_flush(cx),
            #[cfg(target_os = "windows")]
            ChildStdinInner::WindowsPipe(p) => Pin::new(p).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.inner {
            ChildStdinInner::Tokio(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(target_os = "windows")]
            ChildStdinInner::WindowsPipe(p) => Pin::new(p).poll_shutdown(cx),
        }
    }
}

/// 跨平台受限子进程标准输出读端。
pub struct ChildStdout {
    inner: ChildStdoutInner,
}

enum ChildStdoutInner {
    Tokio(tokio::process::ChildStdout),
    #[cfg(target_os = "windows")]
    WindowsPipe(tokio::net::windows::named_pipe::NamedPipeServer),
}

impl ChildStdout {
    pub(crate) fn from_tokio(s: tokio::process::ChildStdout) -> Self {
        Self {
            inner: ChildStdoutInner::Tokio(s),
        }
    }

    #[cfg(target_os = "windows")]
    pub(crate) fn from_windows_pipe(p: tokio::net::windows::named_pipe::NamedPipeServer) -> Self {
        Self {
            inner: ChildStdoutInner::WindowsPipe(p),
        }
    }
}

impl fmt::Debug for ChildStdout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChildStdout").finish_non_exhaustive()
    }
}

impl AsyncRead for ChildStdout {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.inner {
            ChildStdoutInner::Tokio(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(target_os = "windows")]
            ChildStdoutInner::WindowsPipe(p) => Pin::new(p).poll_read(cx, buf),
        }
    }
}

/// 跨平台受限子进程标准错误读端。
pub struct ChildStderr {
    inner: ChildStderrInner,
}

enum ChildStderrInner {
    Tokio(tokio::process::ChildStderr),
    #[cfg(target_os = "windows")]
    WindowsPipe(tokio::net::windows::named_pipe::NamedPipeServer),
}

impl ChildStderr {
    pub(crate) fn from_tokio(s: tokio::process::ChildStderr) -> Self {
        Self {
            inner: ChildStderrInner::Tokio(s),
        }
    }

    #[cfg(target_os = "windows")]
    pub(crate) fn from_windows_pipe(p: tokio::net::windows::named_pipe::NamedPipeServer) -> Self {
        Self {
            inner: ChildStderrInner::WindowsPipe(p),
        }
    }
}

impl fmt::Debug for ChildStderr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChildStderr").finish_non_exhaustive()
    }
}

impl AsyncRead for ChildStderr {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.inner {
            ChildStderrInner::Tokio(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(target_os = "windows")]
            ChildStderrInner::WindowsPipe(p) => Pin::new(p).poll_read(cx, buf),
        }
    }
}

pub(crate) enum ChildBackend {
    Tokio(Box<tokio::process::Child>),
    #[cfg(target_os = "windows")]
    WindowsAppContainer(crate::windows::WindowsSpawnedProcess),
}

/// 沙箱化子进程句柄（负责异步 I/O、退出状态回收、进程树优雅/强制终止与 `Drop` 兜底清理）。
pub struct SandboxedChild {
    pid: Option<u32>,
    backend: ChildBackend,
    stdin: Option<ChildStdin>,
    stdout: Option<ChildStdout>,
    stderr: Option<ChildStderr>,
    in_own_process_group: bool,
    kill_on_drop: bool,
    exit_status: Option<ExitStatus>,
    sandbox_applied: bool,
    audit_warning: Option<String>,
    #[cfg(target_os = "windows")]
    win_job_guard: Option<crate::windows::WindowsJobGuard>,
}

impl SandboxedChild {
    pub(crate) fn from_tokio(
        mut child: tokio::process::Child,
        in_own_process_group: bool,
        kill_on_drop: bool,
        sandbox_applied: bool,
        audit_warning: Option<String>,
        #[cfg(target_os = "windows")] win_job_guard: Option<crate::windows::WindowsJobGuard>,
    ) -> Self {
        let pid = child.id();
        let stdin = child.stdin.take().map(ChildStdin::from_tokio);
        let stdout = child.stdout.take().map(ChildStdout::from_tokio);
        let stderr = child.stderr.take().map(ChildStderr::from_tokio);
        Self {
            pid,
            backend: ChildBackend::Tokio(Box::new(child)),
            stdin,
            stdout,
            stderr,
            in_own_process_group,
            kill_on_drop,
            exit_status: None,
            sandbox_applied,
            audit_warning,
            #[cfg(target_os = "windows")]
            win_job_guard,
        }
    }

    #[cfg(target_os = "windows")]
    pub(crate) fn from_windows_appcontainer(
        spawned: crate::windows::WindowsSpawnedIo,
        kill_on_drop: bool,
        sandbox_applied: bool,
        audit_warning: Option<String>,
    ) -> Self {
        let pid = Some(spawned.process.id());
        Self {
            pid,
            backend: ChildBackend::WindowsAppContainer(spawned.process),
            stdin: spawned.stdin.map(ChildStdin::from_windows_pipe),
            stdout: spawned.stdout.map(ChildStdout::from_windows_pipe),
            stderr: spawned.stderr.map(ChildStderr::from_windows_pipe),
            in_own_process_group: false,
            kill_on_drop,
            exit_status: None,
            sandbox_applied,
            audit_warning,
            win_job_guard: spawned.job_guard,
        }
    }

    /// 返回子进程 PID（若已启动）。
    pub fn pid(&self) -> Option<u32> {
        self.pid
    }

    /// 本次启动是否实际施加了 OS 沙箱约束。
    pub fn sandbox_applied(&self) -> bool {
        self.sandbox_applied
    }

    /// 若发生能力降级，返回审计消息文本。
    pub fn audit_warning(&self) -> Option<&str> {
        self.audit_warning.as_deref()
    }

    /// 取出标准输入管道（仅可取出一次）。
    pub fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.stdin.take()
    }

    /// 取出标准输出管道（仅可取出一次）。
    pub fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.stdout.take()
    }

    /// 取出标准错误管道（仅可取出一次）。
    pub fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.stderr.take()
    }

    /// 异步等待子进程退出并返回退出状态。
    pub async fn wait(&mut self) -> io::Result<ExitStatus> {
        if let Some(status) = self.exit_status {
            return Ok(status);
        }
        let status = match &mut self.backend {
            ChildBackend::Tokio(c) => c.wait().await.map(ExitStatus::from)?,
            #[cfg(target_os = "windows")]
            ChildBackend::WindowsAppContainer(p) => {
                let code = p.wait().await?;
                ExitStatus::from_code(code as i32)
            }
        };
        self.exit_status = Some(status);
        Ok(status)
    }

    /// 非阻塞轮询子进程是否已退出。
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        if let Some(status) = self.exit_status {
            return Ok(Some(status));
        }
        let res = match &mut self.backend {
            ChildBackend::Tokio(c) => c.try_wait()?.map(ExitStatus::from),
            #[cfg(target_os = "windows")]
            ChildBackend::WindowsAppContainer(p) => {
                p.try_wait()?.map(|c| ExitStatus::from_code(c as i32))
            }
        };
        if let Some(status) = res {
            self.exit_status = Some(status);
        }
        Ok(res)
    }

    /// 关闭标准输入，并发读完 stdout/stderr 后等待子进程退出。
    pub async fn wait_with_output(mut self) -> io::Result<SandboxedOutput> {
        drop(self.stdin.take());
        let stdout_pipe = self.stdout.take();
        let stderr_pipe = self.stderr.take();

        let read_out = async move {
            let mut buf = Vec::new();
            if let Some(mut s) = stdout_pipe {
                s.read_to_end(&mut buf).await?;
            }
            Ok::<_, io::Error>(buf)
        };
        let read_err = async move {
            let mut buf = Vec::new();
            if let Some(mut s) = stderr_pipe {
                s.read_to_end(&mut buf).await?;
            }
            Ok::<_, io::Error>(buf)
        };

        let (stdout, stderr) = tokio::try_join!(read_out, read_err)?;
        let status = self.wait().await?;
        Ok(SandboxedOutput {
            status,
            stdout,
            stderr,
            sandbox_applied: self.sandbox_applied,
            audit_warning: self.audit_warning.clone(),
        })
    }

    /// 请求优雅终止（Unix 向进程组或子进程发送 `SIGTERM`；Windows 立即终止进程树）。
    ///
    /// 注意：在 Unix 上，仅当 `ResourceLimits::kill_on_drop == true`（默认）时子进程会创建独立进程组，
    /// 才会向整棵进程组发送 `SIGTERM`；若配置 `kill_on_drop == false`，则不建独立进程组，仅发送给直系子进程。
    pub fn terminate(&mut self) -> io::Result<()> {
        if self.exit_status.is_some() {
            return Ok(());
        }
        #[cfg(unix)]
        {
            if let Some(pid) = self
                .pid
                .and_then(|p| i32::try_from(p).ok())
                .filter(|&p| p > 1)
            {
                let target = if self.in_own_process_group { -pid } else { pid };
                // SAFETY: `self.exit_status.is_none()` 说明子进程尚未被 `wait` 回收，且 `pid > 1` 绝不会命中 `0` 或 `-1`。
                let rc = unsafe { libc::kill(target, libc::SIGTERM) };
                if rc != 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() != Some(libc::ESRCH) {
                        return Err(err);
                    }
                }
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            self.start_kill()
        }
    }

    /// 异步非阻塞发起强杀（Unix 向独立进程组发 `SIGKILL`，Windows 优先经 Job Object 终止整棵进程树）。
    ///
    /// 注意：当 `ResourceLimits::kill_on_drop == false` 时，Unix 不会为子进程建立独立进程组，仅强杀直系子进程；
    /// Windows 下只要已绑定 Job Object，仍会经 `TerminateJobObject` 终止整棵进程树。
    pub fn start_kill(&mut self) -> io::Result<()> {
        if self.exit_status.is_some() {
            return Ok(());
        }
        #[cfg(unix)]
        if self.in_own_process_group {
            if let Some(pid) = self
                .pid
                .and_then(|p| i32::try_from(p).ok())
                .filter(|&p| p > 1)
            {
                // SAFETY: `self.exit_status.is_none()` 且 `pid > 1`，向独立进程组广播 SIGKILL 清理整棵进程树。
                unsafe {
                    libc::kill(-pid, libc::SIGKILL);
                }
            }
        }
        #[cfg(target_os = "windows")]
        if let Some(job) = &self.win_job_guard {
            if job.terminate().is_ok() {
                let _ = match &mut self.backend {
                    ChildBackend::Tokio(c) => c.start_kill(),
                    ChildBackend::WindowsAppContainer(p) => p.start_kill(),
                };
                return Ok(());
            }
        }
        match &mut self.backend {
            ChildBackend::Tokio(c) => c.start_kill(),
            #[cfg(target_os = "windows")]
            ChildBackend::WindowsAppContainer(p) => p.start_kill(),
        }
    }

    /// 强杀整棵子进程树并 `wait` 回收僵尸进程。
    ///
    /// 注意：在 Unix 上，仅当 `ResourceLimits::kill_on_drop == true`（默认）时子进程位于独立进程组中；
    /// 若配置 `kill_on_drop == false`，Unix 不建独立进程组，仅终止直系子进程。
    pub async fn kill(&mut self) -> io::Result<()> {
        if self.exit_status.is_some() {
            return Ok(());
        }
        let _ = self.start_kill();
        self.wait().await.map(|_| ())
    }
}

impl fmt::Debug for SandboxedChild {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SandboxedChild")
            .field("pid", &self.pid)
            .field("in_own_process_group", &self.in_own_process_group)
            .field("kill_on_drop", &self.kill_on_drop)
            .field("exit_status", &self.exit_status)
            .field("sandbox_applied", &self.sandbox_applied)
            .field("audit_warning", &self.audit_warning)
            .finish_non_exhaustive()
    }
}

impl Drop for SandboxedChild {
    fn drop(&mut self) {
        if self.kill_on_drop && self.exit_status.is_none() {
            let _ = self.start_kill();
            let _ = self.try_wait();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_send<T: Send>() {}
    fn assert_async_write_unpin_send<T: AsyncWrite + Unpin + Send>() {}
    fn assert_async_read_unpin_send<T: AsyncRead + Unpin + Send>() {}

    #[test]
    fn child_types_satisfy_async_trait_bounds_and_exit_status_semantics() {
        assert_send::<SandboxedChild>();
        assert_async_write_unpin_send::<ChildStdin>();
        assert_async_read_unpin_send::<ChildStdout>();
        assert_async_read_unpin_send::<ChildStderr>();

        let ok = ExitStatus::from_code(0);
        assert!(ok.success());
        assert_eq!(ok.code(), Some(0));
        assert_eq!(ok.signal(), None);

        let denied = ExitStatus::from_code(13);
        assert!(!denied.success());
        assert_eq!(denied.code(), Some(13));
        assert_eq!(denied.signal(), None);
    }
}
