//! `zpf.loader.proc` 操作系统级沙箱（ADR-007 第一阶段：Linux Landlock + Seccomp / macOS sandbox-exec）真实子进程逃逸回归测试。

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use bytes::Bytes;
use zpf_kernel::boot::Boot;
use zpf_kernel::error::ErrorCode;
use zpf_kernel::instance::Codec;
use zpf_kernel::kernel::AuditEvent;
use zpf_kernel::router::{BindMode, InvokeOpts};
use zpf_kernel::state::PluginState;

const PUB_KEY: &str = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k";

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

struct SandboxTestBinaries {
    probe_cdylib: PathBuf,
    host_bin: PathBuf,
}

fn binaries() -> &'static SandboxTestBinaries {
    static BUILT: OnceLock<SandboxTestBinaries> = OnceLock::new();
    BUILT.get_or_init(|| {
        let root = workspace_root();
        let target_dir = root.join("target").join("zpf-loader-proc-sandbox-tests");
        let out = Command::new(env!("CARGO"))
            .current_dir(&root)
            .env("CARGO_PROFILE_DEV_DEBUG", "0")
            .arg("build")
            .arg("--manifest-path")
            .arg(root.join("Cargo.toml"))
            .arg("--target-dir")
            .arg(&target_dir)
            .arg("--offline")
            .arg("-p")
            .arg("sandbox-probe")
            .arg("-p")
            .arg("zpf-plugin-host")
            .output()
            .expect("编译 sandbox-probe 与 zpf-plugin-host 失败");
        assert!(
            out.status.success(),
            "编译沙箱探针失败:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let debug_dir = target_dir.join("debug");
        let lib_name = format!(
            "{}sandbox_probe{}",
            std::env::consts::DLL_PREFIX,
            std::env::consts::DLL_SUFFIX
        );
        let probe_cdylib = debug_dir.join(lib_name);
        let host_bin = debug_dir.join(format!("zpf-plugin-host{}", std::env::consts::EXE_SUFFIX));
        assert!(probe_cdylib.is_file(), "缺少 {}", probe_cdylib.display());
        assert!(host_bin.is_file(), "缺少 {}", host_bin.display());
        SandboxTestBinaries {
            probe_cdylib,
            host_bin,
        }
    })
}

fn setup_proc_probe_app(
    tmp: &Path,
    transport: &str,
    sandbox_mode: &str,
    permissions_toml: &str,
    grants_toml: &str,
) -> PathBuf {
    let bins = binaries();
    let plugin_dir = tmp.join("plugins").join("test.sandbox-probe");
    let art_dir = plugin_dir.join("artifacts");
    fs::create_dir_all(&art_dir).unwrap();
    let lib_file = bins.probe_cdylib.file_name().unwrap();
    fs::copy(&bins.probe_cdylib, art_dir.join(lib_file)).unwrap();

    let host_target = zpf_kernel::boot::HOST_TARGET;
    let manifest = format!(
        r#"schema = 1

[plugin]
name = "test.sandbox-probe"
version = "1.0.0"
publisher = "{PUB_KEY}"

[runtime]
loader = "proc"

[runtime.proc]
transport = "{transport}"
sandbox = "{sandbox_mode}"
host_bin = '{host_bin}'

[runtime.native.targets]
"{host_target}" = "artifacts/{lib_name}"

[[provides]]
interface = "test.sandbox-probe/probe@1.0.0"

[permissions]
{permissions_toml}
"#,
        host_bin = bins.host_bin.display(),
        lib_name = lib_file.to_string_lossy(),
    );
    fs::write(plugin_dir.join("zpf.toml"), manifest).unwrap();

    let app_toml = format!(
        r#"schema = 1

[app]
name = "sandbox-e2e"
data_dir = ".zpf"

[host]
requires = ["test.sandbox-probe/probe@^1"]

[publishers]
test = {{ key = "{PUB_KEY}" }}

[sources]
catalogs = ["dir:./plugins"]

[plugins]
"zpf.loader.proc" = {{ version = "^1", publisher = "test" }}
"test.sandbox-probe" = {{ version = "^1", publisher = "test" }}

[grants."test.sandbox-probe"]
{grants_toml}
"#
    );
    let app_path = tmp.join("app.toml");
    fs::write(&app_path, app_toml).unwrap();
    app_path
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn os_sandbox_enforces_seccomp_and_landlock_or_audits_degraded_lsm() {
    let caps = zpf_loader_proc::sandbox::probe_host_sandbox();

    // 若当前容器内核未挂载 Landlock LSM（fs_enforced == false），验证 sandbox = "strict" 严格拒绝启动（绝不“看似强制、实际放行”）
    if !caps.fs_enforced {
        let strict_tmp = tempfile::Builder::new()
            .prefix("zsbx-strict")
            .tempdir()
            .unwrap();
        let strict_app = setup_proc_probe_app(strict_tmp.path(), "uds", "strict", "", "");
        let strict_kernel = Boot::new()
            .profile(&strict_app)
            .static_plugin(&zpf_loader_proc::PLUGIN)
            .build()
            .unwrap();
        let _ = strict_kernel.start().await;
        let st = strict_kernel.state("test.sandbox-probe");
        assert_eq!(
            st,
            Some(PluginState::Failed),
            "在缺少 Landlock LSM 的内核上，sandbox = \"strict\" 必须拒绝启动插件"
        );
        strict_kernel.shutdown().await;
    }

    // 在默认 sandbox = "auto" 下启动真实子进程：
    // - 若 Landlock 可用，完整验证 fs.read / fs.write / /etc/passwd EACCES；
    // - 若 Landlock 未挂载，验证发出了 AuditEvent::DangerousOption(proc-sandbox-fallback)，且 Seccomp 依然强制生效！
    let tmp = tempfile::Builder::new().prefix("zsbx").tempdir().unwrap();
    let allowed_ro = tmp.path().join("ro-allowed");
    let allowed_rw = tmp.path().join("rw-allowed");
    let forbidden_dir = tmp.path().join("secret-dir");
    fs::create_dir_all(&allowed_ro).unwrap();
    fs::create_dir_all(&allowed_rw).unwrap();
    fs::create_dir_all(&forbidden_dir).unwrap();

    let ro_file = allowed_ro.join("public.txt");
    let secret_file = forbidden_dir.join("secret.txt");
    fs::write(&ro_file, b"allowed-read-content").unwrap();
    fs::write(&secret_file, b"top-secret-token").unwrap();

    let perms = format!(
        "\"fs.read\" = ['{}']\n\"fs.write\" = ['{}']\n",
        allowed_ro.display(),
        allowed_rw.display()
    );
    let app_path = setup_proc_probe_app(tmp.path(), "uds", "auto", &perms, &perms);

    let kernel = Boot::new()
        .profile(&app_path)
        .static_plugin(&zpf_loader_proc::PLUGIN)
        .build()
        .unwrap();
    let mut audit_rx = kernel.subscribe_audit();
    kernel.start().await.unwrap();

    if !caps.fs_enforced {
        let mut saw_fallback_audit = false;
        while let Ok(ev) = audit_rx.try_recv() {
            if let AuditEvent::DangerousOption(msg) = ev {
                if msg.contains("proc-sandbox-fallback") && msg.contains("fs.*") {
                    saw_fallback_audit = true;
                }
            }
        }
        assert!(
            saw_fallback_audit,
            "平台缺少 Landlock LSM 时必须向审计流发出 DangerousOption(proc-sandbox-fallback)"
        );
    }

    assert_eq!(
        kernel.state("test.sandbox-probe"),
        Some(PluginState::Active),
        "探针未正常启动，插件状态为 {:?}",
        kernel.status()
    );
    let host = kernel.host_context();
    let probe = host
        .lookup_one("test.sandbox-probe/probe@^1", None, BindMode::Rebindable)
        .unwrap();

    // 1. 线程创建（CLONE_THREAD）在 seccomp 下完全正常
    let th = host
        .invoke(
            probe,
            "thread-spawn",
            Bytes::new(),
            Codec::Raw,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    assert_eq!(&th.payload[..], b"42");

    // 2. 已授权 fs.read 与 fs.write 正常读写
    let ok_read = host
        .invoke(
            probe,
            "read-file",
            Bytes::from(ro_file.to_string_lossy().into_owned()),
            Codec::Raw,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    assert_eq!(&ok_read.payload[..], b"allowed-read-content");

    let rw_target = allowed_rw.join("out.txt");
    let ok_write = host
        .invoke(
            probe,
            "write-file",
            Bytes::from(format!("{}\nok-data", rw_target.display())),
            Codec::Raw,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    assert_eq!(&ok_write.payload[..], b"written");
    assert_eq!(fs::read(&rw_target).unwrap(), b"ok-data");

    // 3. 若宿主内核开启了文件系统强制沙箱（Landlock / sandbox-exec），验证未授权读写被 EACCES 拦截
    if caps.fs_enforced {
        let ro_write_err = host
            .invoke(
                probe,
                "write-file",
                Bytes::from(format!("{}/evil.txt\nhacked", allowed_ro.display())),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await
            .expect_err("向只读目录写入应被 OS 沙箱拒绝");
        assert_eq!(ro_write_err.code, ErrorCode::PermissionDenied);

        for forbidden_read in [
            secret_file.to_string_lossy().into_owned(),
            "/etc/passwd".to_string(),
        ] {
            let err = host
                .invoke(
                    probe,
                    "read-file",
                    Bytes::from(forbidden_read.clone()),
                    Codec::Raw,
                    InvokeOpts::default(),
                )
                .await
                .expect_err(&format!("读取未授权路径 `{forbidden_read}` 应失败"));
            assert_eq!(err.code, ErrorCode::PermissionDenied, "{err}");
        }

        let forbidden_write = host
            .invoke(
                probe,
                "write-file",
                Bytes::from(format!("{}/pwned.txt\nhacked", forbidden_dir.display())),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await
            .expect_err("向未授权目录写入应被拒绝");
        assert_eq!(forbidden_write.code, ErrorCode::PermissionDenied);
        assert!(!forbidden_dir.join("pwned.txt").exists());
    }

    // 4. 未授予 process.spawn 时，派生外部命令与原始 fork() 均被 Seccomp/SBPL 真实拦截
    let spawn_err = host
        .invoke(
            probe,
            "spawn-cmd",
            Bytes::from_static(b"/bin/echo\nhello"),
            Codec::Raw,
            InvokeOpts::default(),
        )
        .await
        .expect_err("未授权 process.spawn 时执行命令应被拦截");
    assert_eq!(spawn_err.code, ErrorCode::PermissionDenied, "{spawn_err}");

    let fork_err = host
        .invoke(
            probe,
            "raw-fork",
            Bytes::new(),
            Codec::Raw,
            InvokeOpts::default(),
        )
        .await
        .expect_err("未授权 process.spawn 时原始 fork() 应被拦截");
    assert_eq!(fork_err.code, ErrorCode::PermissionDenied, "{fork_err}");

    // Linux 在创建套接字时拦截，macOS 在连接或监听时检查权限。
    #[cfg(target_os = "linux")]
    {
        let sock_err = host
            .invoke(
                probe,
                "inet-socket",
                Bytes::new(),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await
            .expect_err("未授权 net 时创建 AF_INET 套接字应被拦截");
        assert_eq!(sock_err.code, ErrorCode::PermissionDenied, "{sock_err}");
    }
    #[cfg(target_os = "macos")]
    {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        for (method, payload) in [
            ("tcp-connect", Bytes::from(format!("{port}"))),
            ("tcp-bind", Bytes::new()),
        ] {
            let err = host
                .invoke(probe, method, payload, Codec::Raw, InvokeOpts::default())
                .await
                .expect_err("未授权 net 时连接和监听均应被拒绝");
            assert_eq!(err.code, ErrorCode::PermissionDenied, "{method}: {err}");
        }
    }

    host.release(probe).unwrap();
    kernel.shutdown().await;
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn os_sandbox_allows_whitelisted_process_spawn_and_enforces_path_rules_when_supported() {
    let caps = zpf_loader_proc::sandbox::probe_host_sandbox();
    let tmp = tempfile::Builder::new().prefix("zsbx2").tempdir().unwrap();
    // macOS SBPL 的本机地址只接受 localhost，Linux 仍使用原数字地址。
    #[cfg(target_os = "macos")]
    let allowed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    #[cfg(target_os = "macos")]
    let perms = &format!(
        "\"process.spawn\" = [\"/bin/echo\"]\nnet = [\"localhost:{}\"]\n",
        allowed.local_addr().unwrap().port()
    );
    #[cfg(target_os = "linux")]
    let perms = "\"process.spawn\" = [\"/bin/echo\"]\nnet = [\"127.0.0.1:443\"]\n";
    let app_path = setup_proc_probe_app(tmp.path(), "stdio", "auto", perms, perms);

    let kernel = Boot::new()
        .profile(&app_path)
        .static_plugin(&zpf_loader_proc::PLUGIN)
        .build()
        .unwrap();
    kernel.start().await.unwrap();

    assert_eq!(
        kernel.state("test.sandbox-probe"),
        Some(PluginState::Active),
        "探针未正常启动，插件状态为 {:?}",
        kernel.status()
    );
    let host = kernel.host_context();
    let probe = host
        .lookup_one("test.sandbox-probe/probe@^1", None, BindMode::Rebindable)
        .unwrap();

    // 1. 授予 process.spawn 后，白名单内的 /bin/echo 正常执行（Seccomp 放行进程创建）
    let echo_out = host
        .invoke(
            probe,
            "spawn-cmd",
            Bytes::from_static(b"/bin/echo\nsandbox-whitelist-ok"),
            Codec::Raw,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    assert_eq!(&echo_out.payload[..], b"sandbox-whitelist-ok\n");

    // 2. 若宿主开启了 Landlock / SBPL 文件执行白名单，不在白名单内的 /usr/bin/env 仍被拦截
    if caps.fs_enforced {
        let unlisted_err = host
            .invoke(
                probe,
                "spawn-cmd",
                Bytes::from_static(b"/usr/bin/env"),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await
            .expect_err("不在 process.spawn 白名单内的可执行程序应被拦截");
        assert_eq!(
            unlisted_err.code,
            ErrorCode::PermissionDenied,
            "{unlisted_err}"
        );
    }

    #[cfg(target_os = "macos")]
    {
        let denied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        for listener in [&allowed, &denied] {
            let port = listener.local_addr().unwrap().port();
            let result = host
                .invoke(
                    probe,
                    "tcp-connect",
                    Bytes::from(format!("{port}")),
                    Codec::Raw,
                    InvokeOpts::default(),
                )
                .await;
            if port == allowed.local_addr().unwrap().port() {
                assert_eq!(&result.unwrap().payload[..], b"connected");
                allowed.set_nonblocking(true).unwrap();
                allowed.accept().expect("授权端口应收到真实连接");
            } else {
                let err = result.expect_err("未授权的本机端口应被拒绝");
                assert_eq!(err.code, ErrorCode::PermissionDenied, "{err}");
            }
        }
    }

    // 3. 若宿主开启了 Landlock v4+ / SBPL 网络强制，尝试监听绑定本地 TCP 端口仍被强制拦截（ADR-010）
    if caps.net_port_enforced {
        let bind_err = host
            .invoke(
                probe,
                "tcp-bind",
                Bytes::new(),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await
            .expect_err("ADR-010 禁止任何插件监听 TCP 端口");
        assert_eq!(bind_err.code, ErrorCode::PermissionDenied, "{bind_err}");
    }

    host.release(probe).unwrap();
    kernel.shutdown().await;
}

#[cfg(target_os = "windows")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn windows_os_sandbox_enforces_appcontainer_fs_net_and_job_object_spawn() {
    let caps = zpf_loader_proc::sandbox::probe_host_sandbox();

    // 1. 非空 net 在 sandbox = "strict" 下必须拒绝启动（ADR-007：Windows 不能按端口隔离）
    let strict_tmp = tempfile::Builder::new()
        .prefix("zsbx-win-strict")
        .tempdir()
        .unwrap();
    let net_perms = "net = ['example.com:443']\n";
    let strict_app =
        setup_proc_probe_app(strict_tmp.path(), "stdio", "strict", net_perms, net_perms);
    let strict_kernel = Boot::new()
        .profile(&strict_app)
        .static_plugin(&zpf_loader_proc::PLUGIN)
        .build()
        .unwrap();
    let _ = strict_kernel.start().await;
    assert_eq!(
        strict_kernel.state("test.sandbox-probe"),
        Some(PluginState::Failed),
        "Windows 下非空 net 配合 sandbox = \"strict\" 必须拒绝启动"
    );
    strict_kernel.shutdown().await;

    // 2. 空 net + 未授权 process.spawn：验证 AppContainer 文件/禁网隔离与 Job Object ActiveProcessLimit = 1
    let tmp = tempfile::Builder::new()
        .prefix("zsbx-win")
        .tempdir()
        .unwrap();
    let allowed_ro = tmp.path().join("ro-allowed");
    let allowed_rw = tmp.path().join("rw-allowed");
    let forbidden_dir = tmp.path().join("secret-dir");
    fs::create_dir_all(&allowed_ro).unwrap();
    fs::create_dir_all(&allowed_rw).unwrap();
    fs::create_dir_all(&forbidden_dir).unwrap();

    let ro_file = allowed_ro.join("public.txt");
    let secret_file = forbidden_dir.join("secret.txt");
    fs::write(&ro_file, b"win-allowed-read").unwrap();
    fs::write(&secret_file, b"win-secret-token").unwrap();

    let perms = format!(
        "\"fs.read\" = ['{}']\n\"fs.write\" = ['{}']\n",
        allowed_ro.display(),
        allowed_rw.display()
    );
    let app_path = setup_proc_probe_app(tmp.path(), "uds", "auto", &perms, &perms);
    let kernel = Boot::new()
        .profile(&app_path)
        .static_plugin(&zpf_loader_proc::PLUGIN)
        .build()
        .unwrap();
    kernel.start().await.unwrap();

    assert_eq!(
        kernel.state("test.sandbox-probe"),
        Some(PluginState::Active),
        "探针未正常启动，插件状态为 {:?}",
        kernel.status()
    );
    let host = kernel.host_context();
    let probe = host
        .lookup_one("test.sandbox-probe/probe@^1", None, BindMode::Rebindable)
        .unwrap();

    // 线程创建正常
    let th = host
        .invoke(
            probe,
            "thread-spawn",
            Bytes::new(),
            Codec::Raw,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    assert_eq!(&th.payload[..], b"42");

    // Job Object ActiveProcessLimit = 1 拦截派生子进程
    if caps.process_spawn_enforced {
        let spawn_err = host
            .invoke(
                probe,
                "spawn-cmd",
                Bytes::from_static(b"cmd.exe\n/C\necho\nhi"),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await
            .expect_err("未授权 process.spawn 时 Job Object 应阻止创建子进程");
        assert_eq!(spawn_err.code, ErrorCode::PermissionDenied, "{spawn_err}");
    }

    // AppContainer 文件与禁网隔离
    if caps.fs_enforced {
        let ok_read = host
            .invoke(
                probe,
                "read-file",
                Bytes::from(ro_file.to_string_lossy().into_owned()),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        assert_eq!(&ok_read.payload[..], b"win-allowed-read");

        let denied_read = host
            .invoke(
                probe,
                "read-file",
                Bytes::from(secret_file.to_string_lossy().into_owned()),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await
            .expect_err("AppContainer 必须阻止读取未授权目录");
        assert_eq!(
            denied_read.code,
            ErrorCode::PermissionDenied,
            "{denied_read}"
        );

        let rw_out = allowed_rw.join("written.txt");
        host.invoke(
            probe,
            "write-file",
            Bytes::from(format!("{}\nok-win", rw_out.display())),
            Codec::Raw,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
        assert_eq!(fs::read(&rw_out).unwrap(), b"ok-win");
    }

    host.release(probe).unwrap();
    kernel.shutdown().await;
}
