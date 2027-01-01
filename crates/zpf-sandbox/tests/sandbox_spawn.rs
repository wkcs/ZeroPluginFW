//! `zpf-sandbox` 面向任意外部命令的端到端集成测试（文件隔离、网络与 UDS 代理、子进程限制、环境变量白名单、工作目录、进程树回收）。

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zpf_sandbox::{
    apply_to_current_process, spawn, supports, NetworkPolicy, ProcessPolicy, ProxyPolicy,
    ResourceLimits, SandboxCommand, SandboxError, SandboxMode, SandboxProfile, StdioMode,
};

fn workspace_root() -> PathBuf {
    let start = Path::new(env!("CARGO_MANIFEST_DIR"));
    start
        .ancestors()
        .find(|dir| {
            fs::read_to_string(dir.join("Cargo.toml"))
                .is_ok_and(|text| text.contains("[workspace]"))
        })
        .expect("找不到工作区根目录")
        .to_path_buf()
}

fn probe_bin() -> &'static Path {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let root = workspace_root();
        let target_dir = root.join("target").join("zpf-sandbox-tests");
        let out = Command::new(env!("CARGO"))
            .current_dir(&root)
            .env("CARGO_PROFILE_DEV_DEBUG", "0")
            .args([
                "build",
                "--manifest-path",
                root.join("Cargo.toml").to_str().unwrap(),
                "--target-dir",
                target_dir.to_str().unwrap(),
                "--offline",
                "-p",
                "zpf-sandbox",
                "--example",
                "sandbox_test_probe",
            ])
            .output()
            .expect("构建 sandbox_test_probe 失败");
        assert!(
            out.status.success(),
            "构建 sandbox_test_probe 失败:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let p = target_dir.join("debug").join("examples").join(format!(
            "sandbox_test_probe{}",
            std::env::consts::EXE_SUFFIX
        ));
        assert!(p.is_file(), "缺少探针可执行文件 {}", p.display());
        p
    })
    .as_path()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enforces_fs_env_cwd_spawn_and_net_isolation_for_arbitrary_binary() {
    let caps = supports();
    let probe = probe_bin();
    let tmp = tempfile::Builder::new()
        .prefix("zsbx-bin")
        .tempdir()
        .unwrap();
    let ro_dir = tmp.path().join("ro");
    let rw_dir = tmp.path().join("rw");
    let secret_dir = tmp.path().join("secret");
    fs::create_dir_all(&ro_dir).unwrap();
    fs::create_dir_all(&rw_dir).unwrap();
    fs::create_dir_all(&secret_dir).unwrap();

    let ro_file = ro_dir.join("ok.txt");
    let secret_file = secret_dir.join("secret.txt");
    fs::write(&ro_file, b"hello-ro").unwrap();
    fs::write(&secret_file, b"top-secret").unwrap();

    let base_profile = SandboxProfile::builder()
        .read_path(&ro_dir)
        .write_path(&rw_dir)
        .working_dir(&rw_dir)
        .network(NetworkPolicy::None)
        .process_policy(ProcessPolicy::Deny)
        .env_whitelist(["CARGO_PKG_NAME"])
        .env_var("ZPF_TEST_FIXED", "fixed-val")
        .build();

    // 1. 环境变量白名单：CARGO_PKG_NAME 可见、CARGO_MANIFEST_DIR 被清零、显式注入可见
    let out_allow = spawn(
        &SandboxCommand::new(probe).args(["env", "CARGO_PKG_NAME"]),
        &base_profile,
    )
    .await
    .unwrap()
    .wait_with_output()
    .await
    .unwrap();
    assert!(out_allow.status.success());
    assert_eq!(String::from_utf8_lossy(&out_allow.stdout), "zpf-sandbox");
    if caps.fs_enforced {
        assert!(out_allow.sandbox_applied);
    }

    let out_blocked = spawn(
        &SandboxCommand::new(probe).args(["env", "CARGO_MANIFEST_DIR"]),
        &base_profile,
    )
    .await
    .unwrap()
    .wait_with_output()
    .await
    .unwrap();
    assert_eq!(out_blocked.status.code(), Some(3), "未授权宿主变量不得泄露");

    let out_fixed = spawn(
        &SandboxCommand::new(probe).args(["env", "ZPF_TEST_FIXED"]),
        &base_profile,
    )
    .await
    .unwrap()
    .wait_with_output()
    .await
    .unwrap();
    assert!(out_fixed.status.success());
    assert_eq!(String::from_utf8_lossy(&out_fixed.stdout), "fixed-val");

    // 2. 工作目录生效
    let out_cwd = spawn(&SandboxCommand::new(probe).arg("cwd"), &base_profile)
        .await
        .unwrap()
        .wait_with_output()
        .await
        .unwrap();
    assert!(out_cwd.status.success());
    let actual_cwd = fs::canonicalize(String::from_utf8_lossy(&out_cwd.stdout).trim()).unwrap();
    let expected_cwd = fs::canonicalize(&rw_dir).unwrap();
    assert_eq!(actual_cwd, expected_cwd);

    // 3. 异步管道 stdin / stdout 双向通信
    let mut pipe_child = spawn(&SandboxCommand::new(probe).arg("echo-stdin"), &base_profile)
        .await
        .unwrap();
    assert!(pipe_child.pid().is_some());
    {
        let mut stdin = pipe_child.take_stdin().expect("应存在 stdin 管道");
        stdin.write_all(b"sandbox-pipe-data").await.unwrap();
        stdin.shutdown().await.unwrap();
    }
    let mut stdout = pipe_child.take_stdout().expect("应存在 stdout 管道");
    let mut echoed = Vec::new();
    stdout.read_to_end(&mut echoed).await.unwrap();
    let pipe_status = pipe_child.wait().await.unwrap();
    assert!(pipe_status.success());
    assert_eq!(echoed, b"sandbox-pipe-data");

    // 4. 文件读写：授权路径放行，未授权路径与只读目录写入被拒
    let out_ro = spawn(
        &SandboxCommand::new(probe).args(["read", ro_file.to_str().unwrap()]),
        &base_profile,
    )
    .await
    .unwrap()
    .wait_with_output()
    .await
    .unwrap();
    assert!(out_ro.status.success());
    assert_eq!(out_ro.stdout, b"hello-ro");

    let rw_file = rw_dir.join("out.txt");
    let out_rw = spawn(
        &SandboxCommand::new(probe).args(["write", rw_file.to_str().unwrap(), "written-ok"]),
        &base_profile,
    )
    .await
    .unwrap()
    .wait_with_output()
    .await
    .unwrap();
    assert!(out_rw.status.success());
    assert_eq!(fs::read(&rw_file).unwrap(), b"written-ok");

    if caps.fs_enforced {
        let deny_read = spawn(
            &SandboxCommand::new(probe).args(["read", secret_file.to_str().unwrap()]),
            &base_profile,
        )
        .await
        .unwrap()
        .wait_with_output()
        .await
        .unwrap();
        assert_eq!(deny_read.status.code(), Some(13), "未授权文件读取应被拒绝");

        let deny_write_ro = spawn(
            &SandboxCommand::new(probe).args([
                "write",
                ro_dir.join("evil.txt").to_str().unwrap(),
                "pwn",
            ]),
            &base_profile,
        )
        .await
        .unwrap()
        .wait_with_output()
        .await
        .unwrap();
        assert_eq!(
            deny_write_ro.status.code(),
            Some(13),
            "向只读目录写入应被拒绝"
        );
        assert!(!ro_dir.join("evil.txt").exists());
    }

    // 5. ProcessPolicy::Deny 阻止外部命令再派生子进程
    if caps.process_spawn_enforced {
        #[cfg(unix)]
        let spawn_args = ["spawn", "/bin/echo", "nope"];
        #[cfg(windows)]
        let spawn_args = ["spawn", "cmd.exe", "/C", "echo", "nope"];

        let deny_spawn = spawn(&SandboxCommand::new(probe).args(spawn_args), &base_profile)
            .await
            .unwrap()
            .wait_with_output()
            .await
            .unwrap();
        assert_eq!(
            deny_spawn.status.code(),
            Some(13),
            "ProcessPolicy::Deny 必须阻止派生子进程"
        );
    }

    // 6. NetworkPolicy::None 禁止连接与绑定端口
    if caps.net_none_enforced {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let deny_conn = spawn(
            &SandboxCommand::new(probe).args(["tcp-connect", &port.to_string()]),
            &base_profile,
        )
        .await
        .unwrap()
        .wait_with_output()
        .await
        .unwrap();
        assert_eq!(
            deny_conn.status.code(),
            Some(13),
            "禁网模式必须阻止 TCP 连接"
        );

        let deny_bind = spawn(&SandboxCommand::new(probe).arg("tcp-bind"), &base_profile)
            .await
            .unwrap()
            .wait_with_output()
            .await
            .unwrap();
        assert_eq!(
            deny_bind.status.code(),
            Some(13),
            "ADR-010 禁止绑定 TCP 监听端口"
        );
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unix_shell_command_uds_proxy_and_process_group_cleanup() {
    let caps = supports();
    let probe = probe_bin();
    let tmp = tempfile::Builder::new()
        .prefix("zsbx-sh")
        .tempdir()
        .unwrap();
    let work = tmp.path().join("workspace");
    fs::create_dir_all(&work).unwrap();

    // 1. 模拟上层应用 Shell 工具：/bin/sh -c 在沙箱中写工作区、读系统命令、不可直连网络
    let sh_profile = SandboxProfile::builder()
        .write_path(&work)
        .working_dir(&work)
        .network(NetworkPolicy::None)
        .process_policy(ProcessPolicy::AllowAll)
        .env_var("PATH", "/usr/bin:/bin")
        .limits(ResourceLimits {
            max_cpu_time: Some(Duration::from_secs(10)),
            max_open_files: Some(256),
            kill_on_drop: true,
            ..Default::default()
        })
        .build();

    let sh_out = spawn(
        &SandboxCommand::new("/bin/sh")
            .args(["-c", "echo shell-ok > out.txt && cat out.txt"])
            .stdin(StdioMode::Null),
        &sh_profile,
    )
    .await
    .unwrap()
    .wait_with_output()
    .await
    .unwrap();
    assert!(
        sh_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&sh_out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&sh_out.stdout).trim(), "shell-ok");

    // 2. UDS 域名代理接口：仅放行指定 UDS 套接字，同时注入 ZPF_SANDBOX_PROXY_SOCK 并阻断直连 TCP
    if caps.proxy_uds_enforced {
        let sock_path = tmp.path().join("proxy.sock");
        let uds_listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
        let accept_thread = std::thread::spawn(move || {
            let _ = uds_listener.accept();
        });
        let tcp_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp_port = tcp_listener.local_addr().unwrap().port();

        let proxy_profile = SandboxProfile::builder()
            .working_dir(&work)
            .network(NetworkPolicy::Proxy(ProxyPolicy::unix_socket(
                &sock_path,
                vec!["api.example.com".into()],
            )))
            .mode(SandboxMode::Strict)
            .build();

        let uds_ok = spawn(
            &SandboxCommand::new(probe).args(["uds-connect", sock_path.to_str().unwrap()]),
            &proxy_profile,
        )
        .await
        .unwrap()
        .wait_with_output()
        .await
        .unwrap();
        assert!(
            uds_ok.status.success(),
            "UDS 代理连接失败，stderr: {}",
            String::from_utf8_lossy(&uds_ok.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&uds_ok.stdout), "uds-ok");
        let _ = accept_thread.join();

        let env_sock = spawn(
            &SandboxCommand::new(probe).args(["env", "ZPF_SANDBOX_PROXY_SOCK"]),
            &proxy_profile,
        )
        .await
        .unwrap()
        .wait_with_output()
        .await
        .unwrap();
        assert!(env_sock.status.success());
        assert_eq!(
            String::from_utf8_lossy(&env_sock.stdout),
            sock_path.to_string_lossy()
        );

        let tcp_blocked = spawn(
            &SandboxCommand::new(probe).args(["tcp-connect", &tcp_port.to_string()]),
            &proxy_profile,
        )
        .await
        .unwrap()
        .wait_with_output()
        .await
        .unwrap();
        assert_eq!(
            tcp_blocked.status.code(),
            Some(13),
            "UDS 代理模式下直连 TCP 必须被阻断"
        );
    }

    // 3. 进程组强杀回收（含 kill() 幂等调用与 terminate()）
    let mut sleeper = spawn(
        &SandboxCommand::new(probe).args(["sleep", "60000"]),
        &SandboxProfile::builder().working_dir(&work).build(),
    )
    .await
    .unwrap();
    sleeper.kill().await.unwrap();
    assert!(sleeper.try_wait().unwrap().is_some());
    // 已退出后重复调用 kill() 应幂等返回 Ok(())
    sleeper.kill().await.unwrap();

    let mut term_child = spawn(
        &SandboxCommand::new(probe).args(["sleep", "60000"]),
        &SandboxProfile::builder().working_dir(&work).build(),
    )
    .await
    .unwrap();
    term_child.terminate().unwrap();
    let term_status = tokio::time::timeout(Duration::from_secs(5), term_child.wait())
        .await
        .expect("SIGTERM 后进程应在超时内退出")
        .unwrap();
    assert!(!term_status.success());

    // 4. Drop 兜底强杀整棵进程树（验证 kill_on_drop 清理后台孙子进程）
    let drop_child = spawn(
        &SandboxCommand::new("/bin/sh")
            .args(["-c", "sleep 60 & echo $! > child.pid; sleep 60"])
            .stdin(StdioMode::Null),
        &sh_profile,
    )
    .await
    .unwrap();
    let pid_file = work.join("child.pid");
    let mut grandchild_pid: Option<i32> = None;
    for _ in 0..50 {
        if let Ok(text) = fs::read_to_string(&pid_file) {
            if let Ok(p) = text.trim().parse::<i32>() {
                grandchild_pid = Some(p);
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let grandchild_pid = grandchild_pid.expect("应成功写入孙子进程 PID");
    let parent_pid = drop_child.pid().expect("应存在父进程 PID") as i32;
    drop(drop_child);

    // 等待内核完成进程组信号投递与退出
    let mut cleaned = false;
    for _ in 0..50 {
        let parent_alive = unsafe { libc::kill(parent_pid, 0) } == 0;
        let grand_alive = unsafe { libc::kill(grandchild_pid, 0) } == 0;
        if !parent_alive && !grand_alive {
            cleaned = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(cleaned, "Drop 必须通过独立进程组同步清理父进程与孙子进程");
}

#[cfg(target_os = "macos")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn macos_loopback_only_allows_target_port_and_denies_other_ports() {
    let probe = probe_bin();
    let allowed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let denied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let allow_port = allowed.local_addr().unwrap().port();
    let deny_port = denied.local_addr().unwrap().port();

    let profile = SandboxProfile::builder()
        .network(NetworkPolicy::LoopbackOnly {
            ports: vec![allow_port],
        })
        .mode(SandboxMode::Strict)
        .build();

    let ok_out = spawn(
        &SandboxCommand::new(probe).args(["tcp-connect", &allow_port.to_string()]),
        &profile,
    )
    .await
    .unwrap()
    .wait_with_output()
    .await
    .unwrap();
    assert!(ok_out.status.success());
    assert_eq!(String::from_utf8_lossy(&ok_out.stdout), "connected");

    let deny_out = spawn(
        &SandboxCommand::new(probe).args(["tcp-connect", &deny_port.to_string()]),
        &profile,
    )
    .await
    .unwrap()
    .wait_with_output()
    .await
    .unwrap();
    assert_eq!(deny_out.status.code(), Some(13));

    // LoopbackTcp 代理：注入 HTTP_PROXY，仅放行代理端口，拒绝其他回环端口
    let proxy_profile = SandboxProfile::builder()
        .network(NetworkPolicy::Proxy(ProxyPolicy::loopback_tcp(
            allow_port,
            vec!["api.example.com".into()],
        )))
        .mode(SandboxMode::Strict)
        .build();

    let proxy_env = spawn(
        &SandboxCommand::new(probe).args(["env", "HTTP_PROXY"]),
        &proxy_profile,
    )
    .await
    .unwrap()
    .wait_with_output()
    .await
    .unwrap();
    assert!(proxy_env.status.success());
    assert_eq!(
        String::from_utf8_lossy(&proxy_env.stdout),
        format!("http://127.0.0.1:{allow_port}")
    );

    let proxy_ok = spawn(
        &SandboxCommand::new(probe).args(["tcp-connect", &allow_port.to_string()]),
        &proxy_profile,
    )
    .await
    .unwrap()
    .wait_with_output()
    .await
    .unwrap();
    assert!(proxy_ok.status.success());

    let proxy_deny = spawn(
        &SandboxCommand::new(probe).args(["tcp-connect", &deny_port.to_string()]),
        &proxy_profile,
    )
    .await
    .unwrap()
    .wait_with_output()
    .await
    .unwrap();
    assert_eq!(proxy_deny.status.code(), Some(13));
}

#[tokio::test]
async fn strict_mode_rejects_unsupported_platform_capabilities() {
    let caps = supports();
    // 构造一条必然在当前平台上按能力校验的策略（若本机为非 macOS，LoopbackOnly 在 Strict 下必须拒绝）
    if !caps.net_loopback_enforced {
        let profile = SandboxProfile::builder()
            .network(NetworkPolicy::LoopbackOnly { ports: vec![8080] })
            .mode(SandboxMode::Strict)
            .build();
        let err = spawn(&SandboxCommand::new(probe_bin()), &profile)
            .await
            .expect_err("不支持精确回环隔离的平台在 Strict 模式下必须拒绝");
        assert!(matches!(err, SandboxError::PolicyRejected { .. }));
    }

    // 非 Windows 平台不支持 limits.max_processes，在 Strict 模式下必须拒绝
    if !caps.windows_job_available {
        let profile = SandboxProfile::builder()
            .limits(ResourceLimits {
                max_processes: Some(2),
                ..Default::default()
            })
            .mode(SandboxMode::Strict)
            .build();
        let err = spawn(&SandboxCommand::new(probe_bin()), &profile)
            .await
            .expect_err("不支持 max_processes 的平台在 Strict 模式下必须拒绝");
        assert!(matches!(err, SandboxError::PolicyRejected { .. }));
    }

    // 命令附加非法环境变量必须透传 SandboxError::InvalidProfile
    let bad_cmd = SandboxCommand::new(probe_bin()).env("BAD=KEY", "val");
    let env_err = spawn(&bad_cmd, &SandboxProfile::default())
        .await
        .expect_err("非法环境变量名应被拒绝");
    assert!(matches!(env_err, SandboxError::InvalidProfile(_)));

    // 全平台 apply_to_current_process 在实际施加前都必须拦截非法配置（不会污染当前测试进程）
    let bad_profile = SandboxProfile::builder()
        .read_path("/tmp/bad\npath")
        .build();
    assert!(matches!(
        apply_to_current_process(&bad_profile),
        Err(SandboxError::InvalidProfile(_))
    ));

    // Linux 上 apply_to_current_process 接入 evaluate_plan 门禁：不可满足的 Strict 策略在施加前直接拒绝
    #[cfg(target_os = "linux")]
    {
        let strict_unsupported = SandboxProfile::builder()
            .limits(ResourceLimits {
                max_processes: Some(2),
                ..Default::default()
            })
            .mode(SandboxMode::Strict)
            .build();
        let err = apply_to_current_process(&strict_unsupported).expect_err(
            "Linux apply_to_current_process 应在 Strict 能力不足时直接返回 PolicyRejected",
        );
        assert!(matches!(err, SandboxError::PolicyRejected { .. }));
    }

    // 非 Linux 上 apply_to_current_process 对合法配置返回 Ok(())
    #[cfg(not(target_os = "linux"))]
    {
        assert!(apply_to_current_process(&SandboxProfile::default()).is_ok());
    }
}
