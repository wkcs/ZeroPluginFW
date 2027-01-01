//! macOS `sandbox-exec` 后端抽象与跨平台 SBPL 策略生成器（ADR-007 & ADR-023）。

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::error::SandboxError;
use crate::profile::{NetworkPolicy, ProcessPolicy, ProxyEndpoint, SandboxProfile};

/// macOS 进程沙箱后端抽象：将 `sandbox-exec` 隔离在此接口后，便于未来 Apple 移除该工具时平滑切换或降级（ADR-007）。
pub trait MacOsSandboxDriver: Send + Sync {
    /// 返回底层沙箱可执行文件路径（不可用时返回 `None`）。
    fn binary_path(&self) -> Option<PathBuf>;

    /// 将目标程序与参数包裹为沙箱受限命令（返回 `(包装二进制路径, 包装后参数列表)`）。
    fn build_wrapped_args(
        &self,
        profile: &SandboxProfile,
        program: &Path,
        program_paths: &[PathBuf],
        args: &[OsString],
    ) -> Result<(PathBuf, Vec<OsString>), SandboxError>;
}

/// 默认基于 `/usr/bin/sandbox-exec` 的 macOS 沙箱驱动实现。
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultMacOsSandboxDriver;

impl MacOsSandboxDriver for DefaultMacOsSandboxDriver {
    fn binary_path(&self) -> Option<PathBuf> {
        let p = PathBuf::from("/usr/bin/sandbox-exec");
        p.is_file().then_some(p)
    }

    fn build_wrapped_args(
        &self,
        profile: &SandboxProfile,
        program: &Path,
        program_paths: &[PathBuf],
        args: &[OsString],
    ) -> Result<(PathBuf, Vec<OsString>), SandboxError> {
        let sandbox_bin = self.binary_path().ok_or_else(|| {
            SandboxError::Unavailable("macOS `/usr/bin/sandbox-exec` 不可用".to_string())
        })?;
        let sbpl = generate_macos_sbpl_profile(profile, program_paths)?;
        let mut wrapped = Vec::with_capacity(args.len() + 3);
        wrapped.push(OsString::from("-p"));
        wrapped.push(OsString::from(sbpl));
        wrapped.push(program.as_os_str().to_owned());
        wrapped.extend(args.iter().cloned());
        Ok((sandbox_bin, wrapped))
    }
}

fn sbpl_escape_str(raw: &str) -> Result<String, SandboxError> {
    if raw.is_empty() || raw.chars().any(|c| c.is_control()) {
        return Err(SandboxError::InvalidProfile(
            "SBPL 策略路径或主机名不能为空或包含控制字符".to_string(),
        ));
    }
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        if ch == '\\' || ch == '"' {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
    Ok(out)
}

fn sbpl_escape_path(path: &Path) -> Result<String, SandboxError> {
    let s = path.to_str().ok_or_else(|| {
        SandboxError::InvalidProfile(format!("沙箱路径不是合法 UTF-8: {}", path.display()))
    })?;
    // SBPL 按真实路径匹配。仅展开 macOS 固定系统别名，避免跟随不可信软链。
    // 注：未展开 /etc，若策略需访问 /etc 下文件必须显式使用真实路径 /private/etc。
    if path.starts_with("/var") || path.starts_with("/tmp") {
        return sbpl_escape_str(&format!("/private{s}"));
    }
    sbpl_escape_str(s)
}

/// 根据 [`SandboxProfile`] 与目标可执行文件路径列表生成 macOS `sandbox-exec` SBPL 策略文本（跨平台纯函数）。
pub fn generate_macos_sbpl_profile(
    profile: &SandboxProfile,
    program_paths: &[PathBuf],
) -> Result<String, SandboxError> {
    profile.validate()?;

    let mut lines = vec![
        "(version 1)".to_string(),
        "(deny default)".to_string(),
        "(allow process-info* (target self))".to_string(),
        "(allow sysctl-read)".to_string(),
        "(allow mach-lookup)".to_string(),
        // macOS dyld 在加载进程前打开根目录。精确匹配目录本身，绝不授权任何子路径。
        r#"(allow file-read-data (literal "/"))"#.into(),
        // 路径解析需要读取系统别名本身的元数据，子路径仍按下方白名单匹配。
        r#"(allow file-read-metadata (literal "/var"))"#.into(),
        r#"(allow file-read-metadata (literal "/tmp"))"#.into(),
        r#"(allow file-read-metadata (literal "/private"))"#.into(),
    ];

    if let Some(wd) = &profile.working_dir {
        lines.push(format!(
            "(allow file-read-metadata (literal {}))",
            sbpl_escape_path(wd)?
        ));
    }

    lines.push("(allow file-read*".to_string());
    for sys_sub in [
        "/usr/lib",
        "/System/Library",
        "/Library/Preferences",
        "/private/var/db/timezone",
    ] {
        lines.push(format!("  (subpath {})", sbpl_escape_str(sys_sub)?));
    }
    for dev_lit in ["/dev/null", "/dev/zero", "/dev/urandom", "/dev/random"] {
        lines.push(format!("  (literal {})", sbpl_escape_str(dev_lit)?));
    }

    // 合并目标程序路径与额外可执行/动态库路径（去重）
    let mut exec_literals = BTreeSet::new();
    for p in program_paths.iter().chain(profile.exec_paths.iter()) {
        exec_literals.insert(p.clone());
    }
    for p in &exec_literals {
        lines.push(format!("  (literal {})", sbpl_escape_path(p)?));
    }
    lines.push(")".to_string());
    lines.push("(allow file-write* (literal \"/dev/null\"))".to_string());

    // 放行目标程序与显式 exec_paths 自身执行权限（供 sandbox-exec 拉起目标进程本体）
    for p in &exec_literals {
        lines.push(format!(
            "(allow process-exec (literal {}))",
            sbpl_escape_path(p)?
        ));
    }

    // 授权只读路径
    for ro in &profile.read_paths {
        let esc = sbpl_escape_path(ro)?;
        lines.push(format!("(allow file-read* (subpath {esc}))"));
    }

    // 授权读写路径
    for rw in &profile.write_paths {
        let esc = sbpl_escape_path(rw)?;
        lines.push(format!("(allow file-read* file-write* (subpath {esc}))"));
    }

    // 本地 Unix 域套接字连接权限（含 ZPP UDS 与 UDS 代理端点；绝不放行 network-inbound）
    for uds in profile.all_unix_sockets() {
        let esc = sbpl_escape_path(&uds)?;
        lines.push(format!("(allow file-read* file-write* (literal {esc}))"));
        lines.push(format!("(allow network-outbound (literal {esc}))"));
    }

    // 子进程派生策略
    match &profile.process_policy {
        ProcessPolicy::Deny => {}
        ProcessPolicy::AllowList(bins) => {
            if !bins.is_empty() {
                lines.push("(allow process-fork)".to_string());
                for bin in bins {
                    let esc = sbpl_escape_path(bin)?;
                    lines.push(format!("(allow file-read* (literal {esc}))"));
                    lines.push(format!("(allow process-exec (literal {esc}))"));
                }
            }
        }
        ProcessPolicy::AllowAll => {
            lines.push("(allow process-fork)".to_string());
            lines.push("(allow process-exec*)".to_string());
            // 允许读取标准系统可执行目录，确保 /bin/sh 等子命令可以执行外部系统工具（不放行用户主目录或 /etc）
            for bin_dir in [
                "/bin",
                "/usr/bin",
                "/sbin",
                "/usr/sbin",
                "/usr/local/bin",
                "/opt/homebrew/bin",
            ] {
                lines.push(format!(
                    "(allow file-read* (subpath {}))",
                    sbpl_escape_str(bin_dir)?
                ));
            }
        }
    }

    // 出站网络控制（ADR-010：严禁生成任何 network-inbound / bind 规则）
    match &profile.network {
        NetworkPolicy::None => {}
        NetworkPolicy::LoopbackOnly { ports } => {
            if ports.is_empty() {
                lines.push(r#"(allow network-outbound (remote tcp "localhost:*"))"#.to_string());
            } else {
                for port in ports {
                    let ep = sbpl_escape_str(&format!("localhost:{port}"))?;
                    lines.push(format!("(allow network-outbound (remote tcp {ep}))"));
                }
            }
        }
        NetworkPolicy::Proxy(proxy) => match &proxy.endpoint {
            ProxyEndpoint::UnixSocket { .. } => {
                // UDS 代理端点已由上方 all_unix_sockets() 放行，绝不放行任何 TCP/UDP/DNS
            }
            ProxyEndpoint::LoopbackTcp { port, .. } => {
                let ep = sbpl_escape_str(&format!("localhost:{port}"))?;
                lines.push(format!("(allow network-outbound (remote tcp {ep}))"));
            }
        },
        NetworkPolicy::AllowEndpoints(rules) => {
            if !rules.is_empty() {
                // 仅通配主机需要远端名称解析，本机授权不开放外部 DNS。
                if rules.iter().any(|rule| rule.host == "*") {
                    lines.push(
                        "(allow network-outbound (literal \"/private/var/run/mDNSResponder\"))"
                            .to_string(),
                    );
                    lines.push("(allow network-outbound (remote udp \"*:53\"))".to_string());
                }
                for rule in rules {
                    let port_part = match rule.port {
                        Some(p) => p.to_string(),
                        None => "*".to_string(),
                    };
                    let host_part = match rule.host.as_str() {
                        host @ ("*" | "localhost") => host,
                        other => {
                            return Err(SandboxError::UnsupportedNetworkTarget(format!(
                                "macOS SBPL 无法精确表示主机 `{other}`，仅支持 localhost 或显式通配主机 `*`"
                            )));
                        }
                    };
                    let endpoint = sbpl_escape_str(&format!("{host_part}:{port_part}"))?;
                    lines.push(format!("(allow network-outbound (remote tcp {endpoint}))"));
                }
            }
        }
    }

    Ok(lines.join("\n"))
}

#[cfg(target_os = "macos")]
pub(crate) async fn spawn_macos(
    command: &crate::command::SandboxCommand,
    primary_program: &Path,
    program_paths: &[PathBuf],
    profile: &SandboxProfile,
    apply_os_sandbox: bool,
    audit_warning: Option<String>,
) -> Result<crate::child::SandboxedChild, SandboxError> {
    use std::process::Stdio;
    use tokio::process::Command;

    use crate::child::SandboxedChild;
    use crate::command::unix_rlimit::PreparedRlimits;
    use crate::command::{resolve_effective_env, StdioMode};

    let to_stdio = |mode: StdioMode| match mode {
        StdioMode::Piped => Stdio::piped(),
        StdioMode::Null => Stdio::null(),
        StdioMode::Inherit => Stdio::inherit(),
    };

    let (exec_program, exec_args) = if apply_os_sandbox {
        DefaultMacOsSandboxDriver.build_wrapped_args(
            profile,
            primary_program,
            program_paths,
            &command.args,
        )?
    } else {
        (primary_program.to_path_buf(), command.args.clone())
    };

    let envs = resolve_effective_env(profile, command, |k| std::env::var_os(k))?;
    let rlimits = PreparedRlimits::from_limits(&profile.limits);
    let use_pgid = profile.limits.kill_on_drop;

    let mut cmd = Command::new(&exec_program);
    cmd.args(&exec_args)
        .env_clear()
        .envs(envs)
        .stdin(to_stdio(command.stdin))
        .stdout(to_stdio(command.stdout))
        .stderr(to_stdio(command.stderr))
        .kill_on_drop(profile.limits.kill_on_drop);
    if let Some(wd) = &profile.working_dir {
        cmd.current_dir(wd);
    }

    // SAFETY: 闭包内部仅调用预计算的零堆分配 `setpgid` 与 `setrlimit`。
    unsafe {
        cmd.pre_exec(move || {
            if use_pgid && libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            rlimits
                .apply_no_alloc()
                .map_err(std::io::Error::from_raw_os_error)?;
            Ok(())
        });
    }

    let child = cmd.spawn().map_err(|source| SandboxError::SpawnFailed {
        program: exec_program,
        source,
    })?;
    Ok(SandboxedChild::from_tokio(
        child,
        use_pgid,
        profile.limits.kill_on_drop,
        apply_os_sandbox,
        audit_warning,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{NetEndpointRule, ProxyPolicy};

    #[test]
    fn macos_sbpl_enforces_least_privilege_proxy_and_blocks_injection() {
        let profile = SandboxProfile::builder()
            .exec_path("/opt/plugins/libdemo.dylib")
            .read_path("/work/ro")
            .write_path("/var/zpf/plugins/demo")
            .working_dir("/tmp/work")
            .unix_socket_path("/var/zpf/run/zpp-1.sock")
            .process_policy(ProcessPolicy::AllowList(vec![PathBuf::from("/bin/echo")]))
            .network(NetworkPolicy::AllowEndpoints(vec![
                NetEndpointRule {
                    host: "localhost".into(),
                    port: Some(443),
                },
                NetEndpointRule {
                    host: "*".into(),
                    port: None,
                },
            ]))
            .build();
        let prog = [PathBuf::from("/opt/bin/zpf-plugin-host")];
        let sbpl = generate_macos_sbpl_profile(&profile, &prog).unwrap();

        assert!(sbpl.contains("(deny default)"));
        assert!(!sbpl.contains("network-inbound"), "严禁放行入站监听");
        assert!(sbpl.contains(r#"(allow file-read-metadata (literal "/private/tmp/work"))"#));
        assert!(sbpl.contains("(allow file-read* (subpath \"/work/ro\"))"));
        assert!(sbpl.contains(
            "(allow file-read* file-write* (subpath \"/private/var/zpf/plugins/demo\"))"
        ));
        assert!(sbpl.contains("(allow process-fork)"));
        assert!(sbpl.contains("(allow process-exec (literal \"/bin/echo\"))"));
        assert!(!sbpl.contains("(allow process-exec*)"));
        assert!(sbpl.contains("(allow network-outbound (remote tcp \"localhost:443\"))"));
        assert!(sbpl.contains("(allow network-outbound (remote tcp \"*:*\"))"));
        assert!(sbpl
            .contains(r#"(allow network-outbound (literal "/private/var/zpf/run/zpp-1.sock"))"#));

        for (input, expected) in [
            ("/tmp", "\"/private/tmp\""),
            ("/var", "\"/private/var\""),
            ("/tmp-other", "\"/tmp-other\""),
            ("/variant", "\"/variant\""),
            (r#"/tmp/a"b\c"#, r#""/private/tmp/a\"b\\c""#),
        ] {
            assert_eq!(sbpl_escape_path(Path::new(input)).unwrap(), expected);
        }

        // 含引号与反斜杠的路径应被安全转义，避免闭合 SBPL 字符串
        let quoted_profile = SandboxProfile::builder()
            .read_path(r#"/tmp/dir"with\chars"#)
            .build();
        let quoted_sbpl = generate_macos_sbpl_profile(&quoted_profile, &prog).unwrap();
        assert!(
            quoted_sbpl.contains(r#"(allow file-read* (subpath "/private/tmp/dir\"with\\chars"))"#)
        );

        // 重复的 program_paths 与 exec_paths 去重
        let dup_profile = SandboxProfile::builder()
            .exec_path("/opt/bin/zpf-plugin-host")
            .build();
        let dup_sbpl = generate_macos_sbpl_profile(&dup_profile, &prog).unwrap();
        assert_eq!(
            dup_sbpl
                .matches(r#"(allow process-exec (literal "/opt/bin/zpf-plugin-host"))"#)
                .count(),
            1
        );

        // 空 AllowList 与空 AllowEndpoints 不放行 fork / 网络
        let empty_lists = SandboxProfile::builder()
            .process_policy(ProcessPolicy::AllowList(vec![]))
            .network(NetworkPolicy::AllowEndpoints(vec![]))
            .build();
        let empty_sbpl = generate_macos_sbpl_profile(&empty_lists, &prog).unwrap();
        assert!(!empty_sbpl.contains("(allow process-fork)"));
        assert!(!empty_sbpl.contains("network-outbound"));

        // LoopbackOnly（含空端口与指定端口）不放行 DNS / mDNSResponder
        let lo_profile = SandboxProfile::builder()
            .network(NetworkPolicy::LoopbackOnly { ports: vec![8080] })
            .build();
        let lo_sbpl = generate_macos_sbpl_profile(&lo_profile, &prog).unwrap();
        assert!(lo_sbpl.contains(r#"(allow network-outbound (remote tcp "localhost:8080"))"#));
        assert!(!lo_sbpl.contains("remote udp"));
        assert!(!lo_sbpl.contains("mDNSResponder"));

        let lo_any_port = SandboxProfile::builder()
            .network(NetworkPolicy::LoopbackOnly { ports: vec![] })
            .build();
        let lo_any_sbpl = generate_macos_sbpl_profile(&lo_any_port, &prog).unwrap();
        assert!(lo_any_sbpl.contains(r#"(allow network-outbound (remote tcp "localhost:*"))"#));
        assert!(!lo_any_sbpl.contains("mDNSResponder"));

        // UDS 代理不放行任何 TCP/UDP/DNS
        let uds_proxy = SandboxProfile::builder()
            .network(NetworkPolicy::Proxy(ProxyPolicy::unix_socket(
                "/tmp/proxy.sock",
                vec!["api.example.com".into()],
            )))
            .build();
        let uds_sbpl = generate_macos_sbpl_profile(&uds_proxy, &prog).unwrap();
        assert!(
            uds_sbpl.contains(r#"(allow network-outbound (literal "/private/tmp/proxy.sock"))"#)
        );
        assert!(!uds_sbpl.contains("remote tcp"));
        assert!(!uds_sbpl.contains("remote udp"));
        assert!(!uds_sbpl.contains("mDNSResponder"));

        // LoopbackTcp 代理仅放行指定回环端口
        let tcp_proxy = SandboxProfile::builder()
            .network(NetworkPolicy::Proxy(ProxyPolicy::loopback_tcp(
                18080,
                vec!["api.example.com".into()],
            )))
            .build();
        let tcp_sbpl = generate_macos_sbpl_profile(&tcp_proxy, &prog).unwrap();
        assert!(tcp_sbpl.contains(r#"(allow network-outbound (remote tcp "localhost:18080"))"#));
        assert!(!tcp_sbpl.contains("mDNSResponder"));

        // AllowAll 放行标准系统二进制目录的 file-read*，不放行根目录递归读取
        let shell_profile = SandboxProfile::builder()
            .process_policy(ProcessPolicy::AllowAll)
            .build();
        let shell_sbpl =
            generate_macos_sbpl_profile(&shell_profile, &[PathBuf::from("/bin/sh")]).unwrap();
        assert!(shell_sbpl.contains("(allow process-exec*)"));
        assert!(shell_sbpl.contains(r#"(allow file-read* (subpath "/bin"))"#));
        assert!(shell_sbpl.contains(r#"(allow file-read* (subpath "/usr/bin"))"#));
        assert!(!shell_sbpl.contains(r#"(subpath "/")"#));

        // 拒绝具体域名与纯数字 IP，避免静默扩大授权
        for host in ["api.example.com", "127.0.0.1", "::1"] {
            let unsupported = SandboxProfile::builder()
                .network(NetworkPolicy::AllowEndpoints(vec![NetEndpointRule {
                    host: host.into(),
                    port: Some(443),
                }]))
                .build();
            assert!(matches!(
                generate_macos_sbpl_profile(&unsupported, &prog),
                Err(SandboxError::UnsupportedNetworkTarget(_))
            ));
        }

        // 控制字符注入被拒绝（覆盖 profile 路径与 program_paths）
        let bad = SandboxProfile::builder()
            .read_path("/tmp/evil\"\n(allow default)")
            .build();
        assert!(matches!(
            generate_macos_sbpl_profile(&bad, &prog),
            Err(SandboxError::InvalidProfile(_))
        ));
        let clean = SandboxProfile::default();
        assert!(matches!(
            generate_macos_sbpl_profile(&clean, &[PathBuf::from("/tmp/bad\npath")]),
            Err(SandboxError::InvalidProfile(_))
        ));

        // 空字符串与空程序路径应被拒绝，避免生成 `(literal "")` 无效规则
        assert!(matches!(
            sbpl_escape_str(""),
            Err(SandboxError::InvalidProfile(_))
        ));
        assert!(matches!(
            generate_macos_sbpl_profile(&clean, &[PathBuf::from("")]),
            Err(SandboxError::InvalidProfile(_))
        ));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn default_macos_driver_wraps_command_with_sbpl_profile() {
        let driver = DefaultMacOsSandboxDriver;
        if let Some(expected_bin) = driver.binary_path() {
            let profile = SandboxProfile::default();
            let program = Path::new("/bin/echo");
            let args = vec![OsString::from("hello")];
            let (bin, wrapped) = driver
                .build_wrapped_args(&profile, program, &[program.to_path_buf()], &args)
                .unwrap();
            assert_eq!(bin, expected_bin);
            assert_eq!(wrapped.len(), 4);
            assert_eq!(wrapped[0], OsString::from("-p"));
            assert!(wrapped[1].to_string_lossy().contains("(deny default)"));
            assert_eq!(wrapped[2], OsString::from("/bin/echo"));
            assert_eq!(wrapped[3], OsString::from("hello"));
        }
    }
}
