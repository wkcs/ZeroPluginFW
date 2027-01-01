//! `zpf-sandbox` 集成测试专用跨平台探针可执行程序（仅使用 Rust 标准库）。

use std::env;
use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Command, ExitCode};
use std::time::Duration;

fn is_permission_denied(err: &io::Error) -> bool {
    let win_denied = cfg!(windows) && matches!(err.raw_os_error(), Some(5 | 1816 | 10013));
    err.kind() == ErrorKind::PermissionDenied || win_denied
}

fn exit_io(op: &str, err: io::Error) -> ExitCode {
    eprintln!("{op}: {err}");
    if is_permission_denied(&err) {
        ExitCode::from(13) // 约定 13 表示被 OS 沙箱权限拒绝
    } else {
        ExitCode::from(1)
    }
}

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let Some(cmd) = args.next() else {
        eprintln!("缺少子命令");
        return ExitCode::from(2);
    };

    match cmd.as_str() {
        "read" => {
            let path = args.next().expect("缺少路径");
            match fs::read(&path) {
                Ok(bytes) => {
                    let _ = io::stdout().write_all(&bytes);
                    ExitCode::SUCCESS
                }
                Err(e) => exit_io("read", e),
            }
        }
        "write" => {
            let path = args.next().expect("缺少路径");
            let data = args.next().unwrap_or_default();
            match fs::write(&path, data.as_bytes()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => exit_io("write", e),
            }
        }
        "env" => {
            let key = args.next().expect("缺少环境变量名");
            match env::var(&key) {
                Ok(val) => {
                    print!("{val}");
                    ExitCode::SUCCESS
                }
                Err(_) => ExitCode::from(3),
            }
        }
        "cwd" => match env::current_dir() {
            Ok(dir) => {
                print!("{}", dir.display());
                ExitCode::SUCCESS
            }
            Err(e) => exit_io("cwd", e),
        },
        "echo-stdin" => {
            let mut buf = Vec::new();
            match io::stdin().read_to_end(&mut buf) {
                Ok(_) => {
                    let _ = io::stdout().write_all(&buf);
                    ExitCode::SUCCESS
                }
                Err(e) => exit_io("echo-stdin", e),
            }
        }
        "tcp-connect" => {
            let port: u16 = args.next().expect("缺少端口").parse().expect("端口非法");
            let addr = SocketAddr::from(([127, 0, 0, 1], port));
            match TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
                Ok(_) => {
                    print!("connected");
                    ExitCode::SUCCESS
                }
                Err(e) => exit_io("tcp-connect", e),
            }
        }
        "tcp-bind" => match TcpListener::bind("127.0.0.1:0") {
            Ok(_) => {
                print!("bound");
                ExitCode::SUCCESS
            }
            Err(e) => exit_io("tcp-bind", e),
        },
        "uds-connect" => {
            #[cfg(unix)]
            {
                let path = args.next().expect("缺少 UDS 路径");
                match std::os::unix::net::UnixStream::connect(&path) {
                    Ok(mut stream) => {
                        let _ = stream.write_all(b"ping");
                        let mut buf = [0u8; 4];
                        let _ = stream.read(&mut buf);
                        print!("uds-ok");
                        ExitCode::SUCCESS
                    }
                    Err(e) => exit_io("uds-connect", e),
                }
            }
            #[cfg(not(unix))]
            {
                ExitCode::from(4)
            }
        }
        "spawn" => {
            let prog = args.next().expect("缺少目标命令");
            let rest: Vec<String> = args.collect();
            match Command::new(&prog).args(&rest).output() {
                Ok(out) if out.status.success() => {
                    let _ = io::stdout().write_all(&out.stdout);
                    ExitCode::SUCCESS
                }
                Ok(out) => {
                    eprintln!(
                        "spawn 子命令退出 {:?}: {}",
                        out.status.code(),
                        String::from_utf8_lossy(&out.stderr)
                    );
                    ExitCode::from(13)
                }
                Err(e) => exit_io("spawn", e),
            }
        }
        "sleep" => {
            let ms: u64 = args
                .next()
                .unwrap_or_else(|| "5000".into())
                .parse()
                .unwrap_or(5000);
            std::thread::sleep(Duration::from_millis(ms));
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("未知探针子命令: {other}");
            ExitCode::from(2)
        }
    }
}
