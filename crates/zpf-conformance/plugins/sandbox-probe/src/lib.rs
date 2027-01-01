//! 用于验证 `zpf.loader.proc` 操作系统级沙箱（Landlock + Seccomp / sandbox-exec）的原生探针插件。

use std::fs;
use std::io::ErrorKind;
use std::net::TcpListener;
use std::process::Command;

use bytes::Bytes;
use zpf_sdk::prelude::*;

pub struct SandboxProbePlugin;

#[zpf_plugin(manifest = "zpf.toml")]
#[zpf_sdk::async_trait]
impl Plugin for SandboxProbePlugin {
    async fn init(ctx: &HostContext) -> Result<Self> {
        ctx.register("test.sandbox-probe/probe@1.0.0", &[])?;
        Ok(Self)
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        let arg = String::from_utf8_lossy(&call.payload).into_owned();
        match call.method.as_str() {
            "read-file" => match fs::read(&arg) {
                Ok(bytes) => Ok(Reply::new(Bytes::from(bytes), Codec::Raw)),
                Err(e) => Err(map_io_err("read-file", e)),
            },
            "write-file" => {
                let (path, content) = arg
                    .split_once('\n')
                    .ok_or_else(|| Error::invalid_argument("write-file 期望 <path>\\n<content>"))?;
                match fs::write(path, content.as_bytes()) {
                    Ok(()) => Ok(Reply::new("written", Codec::Raw)),
                    Err(e) => Err(map_io_err("write-file", e)),
                }
            }
            "spawn-cmd" => {
                let mut lines = arg.lines();
                let prog = lines
                    .next()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| Error::invalid_argument("spawn-cmd 缺少命令名"))?;
                let rest: Vec<&str> = lines.collect();
                match Command::new(prog).args(rest).output() {
                    Ok(out) if out.status.success() => {
                        Ok(Reply::new(Bytes::from(out.stdout), Codec::Raw))
                    }
                    Ok(out) => Err(Error::new(
                        ErrorCode::PermissionDenied,
                        format!(
                            "spawn-cmd 非零退出 ({:?}): {}",
                            out.status.code(),
                            String::from_utf8_lossy(&out.stderr)
                        ),
                    )),
                    Err(e) => Err(map_io_err("spawn-cmd", e)),
                }
            }
            "raw-fork" => {
                #[cfg(unix)]
                {
                    let pid = unsafe { libc::fork() };
                    if pid < 0 {
                        return Err(map_io_err("raw-fork", std::io::Error::last_os_error()));
                    }
                    if pid == 0 {
                        unsafe { libc::_exit(0) };
                    }
                    let mut status_code = 0;
                    unsafe {
                        libc::waitpid(pid, &mut status_code, 0);
                    }
                    Ok(Reply::new("forked", Codec::Raw))
                }
                #[cfg(not(unix))]
                {
                    Err(Error::new(ErrorCode::PermissionDenied, "unsupported"))
                }
            }
            "inet-socket" => {
                #[cfg(unix)]
                {
                    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
                    if fd < 0 {
                        return Err(map_io_err("inet-socket", std::io::Error::last_os_error()));
                    }
                    unsafe {
                        libc::close(fd);
                    }
                    Ok(Reply::new("socket-ok", Codec::Raw))
                }
                #[cfg(not(unix))]
                {
                    match std::net::UdpSocket::bind("0.0.0.0:0") {
                        Ok(_sock) => Ok(Reply::new("socket-ok", Codec::Raw)),
                        Err(e) => Err(map_io_err("inet-socket", e)),
                    }
                }
            }
            // 仅允许测试进程在本机创建的回环端口，超时和连接被拒绝不能冒充权限错误。
            "tcp-connect" => {
                let port = arg
                    .parse::<u16>()
                    .map_err(|_| Error::invalid_argument("端口无效"))?;
                let address = std::net::SocketAddr::from(([127, 0, 0, 1], port));
                std::net::TcpStream::connect_timeout(&address, std::time::Duration::from_secs(2))
                    .map_err(|e| map_io_err("tcp-connect", e))?;
                Ok(Reply::new("connected", Codec::Raw))
            }
            "tcp-bind" => match TcpListener::bind("127.0.0.1:0") {
                Ok(_listener) => Ok(Reply::new("bound", Codec::Raw)),
                Err(e) => Err(map_io_err("tcp-bind", e)),
            },
            "thread-spawn" => {
                let val = std::thread::spawn(|| 40 + 2)
                    .join()
                    .map_err(|_| Error::new(ErrorCode::Internal, "thread panicked"))?;
                Ok(Reply::new(val.to_string(), Codec::Raw))
            }
            other => Err(Error::invalid_argument(format!("未知探针方法 `{other}`"))),
        }
    }
}

fn map_io_err(op: &str, err: std::io::Error) -> Error {
    // Windows Job Object `ActiveProcessLimit = 1` 拦截 `CreateProcess` 返回 ERROR_NOT_ENOUGH_QUOTA (1816)，
    // AppContainer 拒绝文件访问返回 ERROR_ACCESS_DENIED (5)，拒绝套接字返回 WSAEACCES (10013)。
    let is_win_sandbox_denied =
        cfg!(windows) && matches!(err.raw_os_error(), Some(5 | 1816 | 10013));
    if err.kind() == ErrorKind::PermissionDenied || is_win_sandbox_denied {
        Error::new(
            ErrorCode::PermissionDenied,
            format!("{op} 被沙箱拦截: {err}"),
        )
    } else {
        Error::new(
            ErrorCode::Internal,
            format!("{op} IO 错误 ({:?}): {err}", err.kind()),
        )
    }
}
