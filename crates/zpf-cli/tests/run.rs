//! `zpf run` 的端到端测试（仅 unix：用信号停止进程）。
//!
//! 流程：调用 `examples/echo-app/build.sh` 构建示例应用的两个插件（整个测试进程只构建一次，
//! 独立的 `--target-dir` 放在工作区 `target/zpf-cli-example-plugins` 下，与正在运行的 `cargo test`
//! 不共用构建目录，不会互相等锁）；每个用例把构建好的应用目录拷到自己的临时目录，再启动 `zpf run` 子进程，
//! 所以仓库里的 `examples/echo-app/plugins/` 不会被污染。
//!
//! 子进程由 [`Zpf`] 守卫持有：无论正常结束、断言失败还是超时 panic，`Drop` 都会杀掉进程并回收，不留孤儿进程。

#![cfg(unix)]

use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::OnceLock;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// 等待某个条件（事件出现、进程退出）的上限。构建之外的步骤都应当在几秒内完成。
const WAIT: Duration = Duration::from_secs(30);

/// 任意格式合法的发布者指纹（与示例应用的配置一致）。
const PUBLISHER: &str = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k";

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .find(|dir| {
            fs::read_to_string(dir.join("Cargo.toml"))
                .is_ok_and(|text| text.contains("[workspace]"))
        })
        .expect("找不到工作区根目录")
        .to_path_buf()
}

fn example_dir() -> PathBuf {
    workspace_root().join("examples").join("echo-app")
}

/// 构建示例应用的插件，返回放着 `plugins/` 的暂存目录。整个进程只执行一次。
fn built_app() -> &'static Path {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT.get_or_init(|| {
        let root = workspace_root();
        let stage = root.join("target").join("zpf-cli-example-app");
        fs::create_dir_all(&stage).unwrap();
        let output = Command::new(example_dir().join("build.sh"))
            .env("ZPF_EXAMPLE_OUT", &stage)
            .env(
                "ZPF_EXAMPLE_TARGET_DIR",
                root.join("target").join("zpf-cli-example-plugins"),
            )
            // 与 zpf-conformance 的动态测试一样：依赖在 `cargo test` 之前已经下载好，测试期间不联网
            .env("CARGO_NET_OFFLINE", "true")
            .env("CARGO", env!("CARGO"))
            .output()
            .expect("无法运行 build.sh");
        assert!(
            output.status.success(),
            "build.sh 失败（{}）:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        stage
    })
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).unwrap();
        }
    }
}

/// 一个临时应用目录：示例的 `zpf.app.toml` 加构建好的 `plugins/`。
fn temp_app() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::copy(
        example_dir().join("zpf.app.toml"),
        dir.path().join("zpf.app.toml"),
    )
    .unwrap();
    copy_dir(&built_app().join("plugins"), &dir.path().join("plugins"));
    dir
}

/// 解析后的一行 stdout：`<种类> <键>=<值> ...`。
#[derive(Debug, Clone, PartialEq, Eq)]
struct Line {
    kind: String,
    fields: Vec<(String, String)>,
}

impl Line {
    fn parse(raw: &str) -> Line {
        let mut parts = raw.splitn(2, ' ');
        let kind = parts.next().unwrap().to_string();
        let mut rest = parts.next().unwrap_or("");
        let mut fields = Vec::new();
        while !rest.is_empty() {
            let (key, after) = rest
                .split_once('=')
                .unwrap_or_else(|| panic!("行格式不对: {raw}"));
            // `reason` 的值是调试写法的字符串，以引号开头并且是行的最后一个字段
            let (value, remaining) = if after.starts_with('"') {
                (after.to_string(), "")
            } else {
                match after.split_once(' ') {
                    Some((value, remaining)) => (value.to_string(), remaining),
                    None => (after.to_string(), ""),
                }
            };
            fields.push((key.to_string(), value));
            rest = remaining;
        }
        Line { kind, fields }
    }

    fn get(&self, key: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    fn is_transition(&self, plugin: &str, to: &str) -> bool {
        self.kind == "event" && self.get("plugin") == Some(plugin) && self.get("to") == Some(to)
    }
}

/// 子进程守卫：`Drop` 时杀掉并回收。
struct Zpf {
    child: Child,
    lines: Receiver<String>,
    seen: Vec<Line>,
    readers: Vec<JoinHandle<()>>,
    stderr: Receiver<String>,
}

impl Zpf {
    fn spawn(args: &[&std::ffi::OsStr]) -> Zpf {
        let mut child = Command::new(env!("CARGO_BIN_EXE_zpf"))
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("无法启动 zpf");
        let stdout = child.stdout.take().unwrap();
        let stderr = child.stderr.take().unwrap();
        let (line_tx, lines) = mpsc::channel();
        let (err_tx, err_rx) = mpsc::channel();
        let out_reader = thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if line_tx.send(line).is_err() {
                    break;
                }
            }
        });
        let err_reader = thread::spawn(move || {
            let mut text = String::new();
            let _ = BufReader::new(stderr).read_to_string(&mut text);
            let _ = err_tx.send(text);
        });
        Zpf {
            child,
            lines,
            seen: Vec::new(),
            readers: vec![out_reader, err_reader],
            stderr: err_rx,
        }
    }

    fn run(profile: &Path) -> Zpf {
        Zpf::spawn(&["run".as_ref(), profile.as_os_str()])
    }

    /// 读 stdout，直到 `done` 对已读到的全部行成立，或者超时 / 进程结束 stdout 关闭（panic）。
    fn wait_until(&mut self, what: &str, done: impl Fn(&[Line]) -> bool) {
        let deadline = Instant::now() + WAIT;
        while !done(&self.seen) {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(remaining) {
                Ok(raw) => self.seen.push(Line::parse(&raw)),
                Err(RecvTimeoutError::Timeout) => {
                    panic!("等待{what}超时，已读到: {:#?}", self.seen)
                }
                Err(RecvTimeoutError::Disconnected) => {
                    panic!("等待{what}时 stdout 已关闭，已读到: {:#?}", self.seen)
                }
            }
        }
    }

    fn signal(&self, signal: libc::c_int) {
        let pid = libc::pid_t::try_from(self.child.id()).unwrap();
        // SAFETY: 向自己启动、尚未回收的子进程发送信号
        let result = unsafe { libc::kill(pid, signal) };
        assert_eq!(result, 0, "kill 失败: {}", std::io::Error::last_os_error());
    }

    /// 等进程退出，返回退出码；超时 panic。随后把 stdout 剩余的行读完。
    fn wait_exit(&mut self) -> i32 {
        let deadline = Instant::now() + WAIT;
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "等待进程退出超时，已读到: {:#?}",
                self.seen
            );
            thread::sleep(Duration::from_millis(20));
        };
        // 进程已退出，管道里剩下的行很快就能读完
        while let Ok(raw) = self.lines.recv_timeout(Duration::from_secs(5)) {
            self.seen.push(Line::parse(&raw));
        }
        status
            .code()
            .unwrap_or_else(|| panic!("进程被信号终止: {status}；stderr:\n{}", self.stderr_text()))
    }

    fn stderr_text(&self) -> String {
        self.stderr
            .recv_timeout(Duration::from_secs(5))
            .unwrap_or_default()
    }

    /// 某条迁移事件在已读到的行里的位置。
    fn position(&self, plugin: &str, to: &str) -> usize {
        self.seen
            .iter()
            .position(|line| line.is_transition(plugin, to))
            .unwrap_or_else(|| panic!("没有 {plugin} -> {to} 事件: {:#?}", self.seen))
    }
}

impl Drop for Zpf {
    fn drop(&mut self) {
        // 已经退出时 kill 返回错误，忽略即可
        let _ = self.child.kill();
        let _ = self.child.wait();
        for reader in self.readers.drain(..) {
            let _ = reader.join();
        }
    }
}

fn both_active(lines: &[Line]) -> bool {
    ["test.echo", "test.consumer"]
        .iter()
        .all(|p| lines.iter().any(|l| l.is_transition(p, "Active")))
}

/// 启动示例应用，等到两个插件都 Active，发送 `signal`，断言正常退出、停止顺序与启动相反、最终状态正确。
fn graceful_stop_on(signal: libc::c_int) {
    let app = temp_app();
    let mut zpf = Zpf::run(&app.path().join("zpf.app.toml"));
    zpf.wait_until("两个插件都变成 Active", both_active);
    zpf.signal(signal);
    let code = zpf.wait_exit();
    let stderr = zpf.stderr_text();
    assert_eq!(code, 0, "stderr:\n{stderr}\nstdout: {:#?}", zpf.seen);

    // 启动顺序：consumer 依赖 echo，所以 echo 先 Active
    assert!(zpf.position("test.echo", "Active") < zpf.position("test.consumer", "Active"));
    // 停止顺序与启动相反：consumer 完全停下来之后 echo 才开始停止
    assert!(
        zpf.position("test.consumer", "Stopped") < zpf.position("test.echo", "Stopping"),
        "{:#?}",
        zpf.seen
    );
    // 信号之后才有 Stopping
    assert!(zpf.position("test.consumer", "Active") < zpf.position("test.consumer", "Stopping"));

    // 最终状态：两行 status，排在全部事件之后，且都不是 Failed
    let statuses: Vec<&Line> = zpf.seen.iter().filter(|l| l.kind == "status").collect();
    assert_eq!(statuses.len(), 2, "{:#?}", zpf.seen);
    for status in &statuses {
        assert_eq!(status.get("state"), Some("Unloaded"), "{status:?}");
        assert_eq!(status.get("reason"), None, "{status:?}");
    }
    let first_status = zpf.seen.iter().position(|l| l.kind == "status").unwrap();
    assert!(
        zpf.seen[first_status..].iter().all(|l| l.kind == "status"),
        "status 行之后不应再有 event: {:#?}",
        zpf.seen
    );
    // 没有任何 Failed 事件
    assert!(zpf.seen.iter().all(|l| l.get("to") != Some("Failed")));
}

#[test]
fn sigint_stops_the_app_in_reverse_start_order() {
    graceful_stop_on(libc::SIGINT);
}

#[test]
fn sigterm_stops_the_app_in_reverse_start_order() {
    graceful_stop_on(libc::SIGTERM);
}

/// 应用目录下有 `contracts/` 时接入契约目录：无效文件只在 stderr 报告，不阻止启动，应用照常运行并正常停止。
#[test]
fn contracts_directory_is_loaded_and_invalid_files_only_warn() {
    let app = temp_app();
    let contracts = app.path().join("contracts");
    fs::create_dir(&contracts).unwrap();
    fs::write(
        contracts.join("ok.wit"),
        "package zero:ok@1.0.0;\ninterface api { ping: func() -> u32; }\n",
    )
    .unwrap();
    fs::write(contracts.join("bad.wit"), "这不是 WIT").unwrap();

    let mut zpf = Zpf::run(&app.path().join("zpf.app.toml"));
    zpf.wait_until("两个插件都变成 Active", both_active);
    zpf.signal(libc::SIGINT);
    let code = zpf.wait_exit();
    let stderr = zpf.stderr_text();
    assert_eq!(code, 0, "stderr:\n{stderr}\nstdout: {:#?}", zpf.seen);
    assert!(stderr.contains("契约文件无效"), "{stderr}");
    assert!(stderr.contains("bad.wit"), "{stderr}");
    assert!(!stderr.contains("ok.wit"), "有效文件不应被报告：{stderr}");
    assert!(zpf.seen.iter().all(|l| l.get("to") != Some("Failed")));
}

/// 没有 `contracts/` 目录时不接入契约，也没有任何契约相关的告警。
#[test]
fn app_without_contracts_directory_has_no_contract_warnings() {
    let app = temp_app();
    let mut zpf = Zpf::run(&app.path().join("zpf.app.toml"));
    zpf.wait_until("两个插件都变成 Active", both_active);
    zpf.signal(libc::SIGINT);
    let code = zpf.wait_exit();
    let stderr = zpf.stderr_text();
    assert_eq!(code, 0, "stderr:\n{stderr}");
    assert!(!stderr.contains("契约"), "{stderr}");
}

#[test]
fn missing_profile_exits_with_code_2_and_error_on_stderr() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("不存在.app.toml");
    let mut zpf = Zpf::run(&missing);
    let code = zpf.wait_exit();
    assert_eq!(code, 2);
    assert!(
        zpf.seen.is_empty(),
        "引导失败时 stdout 应当为空: {:#?}",
        zpf.seen
    );
    let stderr = zpf.stderr_text();
    assert!(stderr.contains("读取应用配置"), "{stderr}");
    assert!(stderr.contains("不存在.app.toml"), "{stderr}");
}

#[test]
fn failed_plugin_makes_the_exit_code_1() {
    // 请求一个目录里没有的插件：它以 Failed 出现在事件里，应用其余部分照常运行，停止之后退出码为 1
    let app = tempfile::tempdir().unwrap();
    fs::create_dir(app.path().join("plugins")).unwrap();
    let profile = app.path().join("zpf.app.toml");
    fs::write(
        &profile,
        format!(
            "schema = 1\n\n[app]\nname = \"failing\"\n\n[publishers]\nzero = {{ key = \"{PUBLISHER}\" }}\n\n\
             [sources]\ncatalogs = [\"dir:./plugins\"]\n\n[plugins]\n\"test.missing\" = {{ version = \"^1\" }}\n"
        ),
    )
    .unwrap();

    let mut zpf = Zpf::run(&profile);
    zpf.wait_until("test.missing 失败", |lines| {
        lines
            .iter()
            .any(|l| l.is_transition("test.missing", "Failed"))
    });
    zpf.signal(libc::SIGINT);
    let code = zpf.wait_exit();
    assert_eq!(code, 1, "stdout: {:#?}", zpf.seen);
    let status = zpf
        .seen
        .iter()
        .find(|l| l.kind == "status")
        .unwrap_or_else(|| panic!("没有 status 行: {:#?}", zpf.seen));
    assert_eq!(status.get("plugin"), Some("test.missing"));
    assert_eq!(status.get("state"), Some("Failed"));
    assert!(status.get("reason").is_some());
}

#[test]
fn bad_usage_exits_with_code_2() {
    let mut zpf = Zpf::spawn(&["run".as_ref()]);
    assert_eq!(zpf.wait_exit(), 2);
    let stderr = zpf.stderr_text();
    assert!(stderr.contains("app.toml"), "{stderr}");
}
