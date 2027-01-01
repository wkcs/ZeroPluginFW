//! Linux 原生 Landlock + Seccomp-BPF + `setrlimit` 沙箱实施（ADR-007 & ADR-023）。
//!
//! 同时支持两种模式：
//! - `PreExec`：在 `fork` 前预构建所有 `CString` 路径、BPF 字节码与 `rlimit`，在 `Command::pre_exec` 中零堆分配施加，
//!   不拦截首次 `execve`，依靠 `fork`/`clone` Seccomp 拦截 + Landlock `EXECUTE` 白名单防护任意外部命令；
//! - `CurrentProcess`：由合作子进程（如 `zpf-plugin-host`）在预连 UDS 后、创建线程池与 `dlopen` 前调用，完整拦截 `execve`/`execveat`。

#![cfg(target_os = "linux")]

use std::collections::BTreeSet;
use std::ffi::CString;
use std::mem::size_of;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use tokio::process::Command;

use crate::child::SandboxedChild;
use crate::command::unix_rlimit::PreparedRlimits;
use crate::command::{resolve_effective_env, LinuxApplyTiming, SandboxCommand, StdioMode};
use crate::error::SandboxError;
use crate::linux_bpf::{build_seccomp_bpf_program, SockFilter};
use crate::profile::{NetworkPolicy, ProcessPolicy, ProxyEndpoint, SandboxProfile};

const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
const LANDLOCK_RULE_NET_PORT: u32 = 2;

const ACCESS_FS_EXECUTE: u64 = 1 << 0;
const ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
const ACCESS_FS_READ_FILE: u64 = 1 << 2;
const ACCESS_FS_READ_DIR: u64 = 1 << 3;
const ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
const ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
const ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
const ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
const ACCESS_FS_MAKE_REG: u64 = 1 << 8;
const ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
const ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
const ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
const ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
const ACCESS_FS_TRUNCATE: u64 = 1 << 14;

const ACCESS_NET_BIND_TCP: u64 = 1 << 0;
const ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;

const FILE_COMPAT_MASK: u64 =
    ACCESS_FS_EXECUTE | ACCESS_FS_WRITE_FILE | ACCESS_FS_READ_FILE | ACCESS_FS_TRUNCATE;

const ACCESS_RO_DIR: u64 = ACCESS_FS_READ_FILE | ACCESS_FS_READ_DIR;
const ACCESS_RX_DIR: u64 = ACCESS_FS_READ_FILE | ACCESS_FS_READ_DIR | ACCESS_FS_EXECUTE;
const ACCESS_SOCK_FILE: u64 = ACCESS_FS_READ_FILE | ACCESS_FS_WRITE_FILE;
const ACCESS_RW_DIR: u64 = ACCESS_FS_READ_FILE
    | ACCESS_FS_WRITE_FILE
    | ACCESS_FS_TRUNCATE
    | ACCESS_FS_READ_DIR
    | ACCESS_FS_REMOVE_DIR
    | ACCESS_FS_REMOVE_FILE
    | ACCESS_FS_MAKE_DIR
    | ACCESS_FS_MAKE_REG
    | ACCESS_FS_MAKE_SOCK
    | ACCESS_FS_MAKE_FIFO
    | ACCESS_FS_MAKE_SYM;

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
}

#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[repr(C)]
struct LandlockNetPortAttr {
    allowed_access: u64,
    port: u64,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

const SECCOMP_SET_MODE_FILTER: libc::c_ulong = 1;
const SECCOMP_FILTER_FLAG_TSYNC: libc::c_ulong = 1 << 0;

#[cfg(target_arch = "x86_64")]
const EXPECTED_AUDIT_ARCH: Option<u32> = Some(0xc000_003e);
#[cfg(target_arch = "aarch64")]
const EXPECTED_AUDIT_ARCH: Option<u32> = Some(0xc000_00b7);
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const EXPECTED_AUDIT_ARCH: Option<u32> = None;

pub(crate) fn probe_landlock_abi() -> u32 {
    let ret = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<LandlockRulesetAttr>() as usize as libc::c_ulong,
            0 as libc::c_ulong,
            libc::c_ulong::from(LANDLOCK_CREATE_RULESET_VERSION),
        )
    };
    if ret < 0 {
        0
    } else {
        u32::try_from(ret).unwrap_or(0)
    }
}

pub(crate) fn probe_seccomp_available() -> bool {
    if EXPECTED_AUDIT_ARCH.is_none() {
        return false;
    }
    let ret = unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) };
    ret >= 0
}

struct PreparedLinuxSandbox {
    landlock_abi: u32,
    handled_fs: u64,
    handled_net: u64,
    path_rules: Vec<(CString, u64)>,
    allowed_tcp_ports: Vec<u16>,
    seccomp_prog: Vec<SockFilter>,
}

fn push_c_path(
    out: &mut Vec<(CString, u64)>,
    path: &Path,
    access: u64,
) -> Result<(), SandboxError> {
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        SandboxError::InvalidProfile(format!("路径包含内部 NUL 字节: {}", path.display()))
    })?;
    out.push((c_path, access));
    Ok(())
}

fn prepare_linux_sandbox(
    profile: &SandboxProfile,
    program_paths: &[PathBuf],
    block_execve_in_seccomp: bool,
) -> Result<PreparedLinuxSandbox, SandboxError> {
    let abi = probe_landlock_abi();
    let mut handled_fs: u64 = ACCESS_FS_EXECUTE
        | ACCESS_FS_WRITE_FILE
        | ACCESS_FS_READ_FILE
        | ACCESS_FS_READ_DIR
        | ACCESS_FS_REMOVE_DIR
        | ACCESS_FS_REMOVE_FILE
        | ACCESS_FS_MAKE_CHAR
        | ACCESS_FS_MAKE_DIR
        | ACCESS_FS_MAKE_REG
        | ACCESS_FS_MAKE_SOCK
        | ACCESS_FS_MAKE_FIFO
        | ACCESS_FS_MAKE_BLOCK
        | ACCESS_FS_MAKE_SYM;
    if abi >= 3 {
        handled_fs |= ACCESS_FS_TRUNCATE;
    }

    // 计算 Landlock ABI v4+ 网络规则与允许的 TCP 端口集合
    let mut allowed_ports_set = BTreeSet::new();
    let (handled_net, needs_net_etc) = match &profile.network {
        NetworkPolicy::None => (
            if abi >= 4 {
                ACCESS_NET_BIND_TCP | ACCESS_NET_CONNECT_TCP
            } else {
                0
            },
            false,
        ),
        NetworkPolicy::Proxy(p) => match &p.endpoint {
            ProxyEndpoint::UnixSocket { .. } => (
                if abi >= 4 {
                    ACCESS_NET_BIND_TCP | ACCESS_NET_CONNECT_TCP
                } else {
                    0
                },
                false,
            ),
            ProxyEndpoint::LoopbackTcp { port, .. } => {
                allowed_ports_set.insert(*port);
                (
                    if abi >= 4 {
                        ACCESS_NET_BIND_TCP | ACCESS_NET_CONNECT_TCP
                    } else {
                        0
                    },
                    true,
                )
            }
        },
        NetworkPolicy::LoopbackOnly { ports } => {
            if ports.is_empty() {
                (if abi >= 4 { ACCESS_NET_BIND_TCP } else { 0 }, true)
            } else {
                for &p in ports {
                    allowed_ports_set.insert(p);
                }
                (
                    if abi >= 4 {
                        ACCESS_NET_BIND_TCP | ACCESS_NET_CONNECT_TCP
                    } else {
                        0
                    },
                    true,
                )
            }
        }
        NetworkPolicy::AllowEndpoints(rules) => {
            if rules.is_empty() {
                (
                    if abi >= 4 {
                        ACCESS_NET_BIND_TCP | ACCESS_NET_CONNECT_TCP
                    } else {
                        0
                    },
                    false,
                )
            } else if rules.iter().any(|r| r.port.is_none()) {
                // 即使端口通配 `*`，仍拦截所有 TCP bind（ADR-010）
                (if abi >= 4 { ACCESS_NET_BIND_TCP } else { 0 }, true)
            } else {
                for r in rules {
                    if let Some(p) = r.port {
                        allowed_ports_set.insert(p);
                    }
                }
                (
                    if abi >= 4 {
                        ACCESS_NET_BIND_TCP | ACCESS_NET_CONNECT_TCP
                    } else {
                        0
                    },
                    true,
                )
            }
        }
    };

    let mut path_rules = Vec::new();
    if abi >= 1 {
        // 1. 目标程序、显式可执行/动态库路径与系统库目录（可读可执行，绝不可写）
        for p in program_paths.iter().chain(profile.exec_paths.iter()) {
            push_c_path(&mut path_rules, p, ACCESS_RX_DIR)?;
        }
        for sys_rx in [
            "/usr/lib",
            "/usr/lib64",
            "/usr/lib32",
            "/usr/libexec",
            "/lib",
            "/lib64",
            "/lib32",
            "/nix/store",
        ] {
            push_c_path(&mut path_rules, Path::new(sys_rx), ACCESS_RX_DIR)?;
        }

        // 2. 系统运行时必需只读元数据
        for sys_ro in [
            "/etc/ld.so.cache",
            "/etc/ld.so.conf",
            "/etc/ld.so.conf.d",
            "/etc/localtime",
            "/usr/share/zoneinfo",
            "/proc/self",
            "/sys/devices/system/cpu",
        ] {
            push_c_path(&mut path_rules, Path::new(sys_ro), ACCESS_RO_DIR)?;
        }
        if needs_net_etc {
            for net_ro in [
                "/etc/resolv.conf",
                "/etc/hosts",
                "/etc/nsswitch.conf",
                "/etc/ssl",
                "/etc/ca-certificates",
                "/usr/share/ca-certificates",
            ] {
                push_c_path(&mut path_rules, Path::new(net_ro), ACCESS_RO_DIR)?;
            }
        }

        // 3. 基础字符设备节点
        for dev_rw in ["/dev/null", "/dev/zero", "/dev/urandom", "/dev/random"] {
            push_c_path(&mut path_rules, Path::new(dev_rw), ACCESS_RW_DIR)?;
        }

        // 4. 子进程派生白名单路径
        match &profile.process_policy {
            ProcessPolicy::Deny => {}
            ProcessPolicy::AllowList(bins) => {
                for bin in bins {
                    push_c_path(&mut path_rules, bin, ACCESS_RX_DIR)?;
                }
            }
            ProcessPolicy::AllowAll => {
                for bin_dir in ["/bin", "/usr/bin", "/usr/local/bin", "/sbin", "/usr/sbin"] {
                    push_c_path(&mut path_rules, Path::new(bin_dir), ACCESS_RX_DIR)?;
                }
            }
        }

        // 5. 授权读写与只读路径、工作目录与本地 UDS 路径
        let allow_all = profile.process_policy.is_allow_all();
        let ro_access = if allow_all {
            ACCESS_RX_DIR
        } else {
            ACCESS_RO_DIR
        };
        let rw_access = if allow_all {
            ACCESS_RW_DIR | ACCESS_FS_EXECUTE
        } else {
            ACCESS_RW_DIR
        };
        for ro in &profile.read_paths {
            push_c_path(&mut path_rules, ro, ro_access)?;
        }
        for rw in &profile.write_paths {
            push_c_path(&mut path_rules, rw, rw_access)?;
        }
        if let Some(wd) = &profile.working_dir {
            push_c_path(&mut path_rules, wd, ACCESS_FS_READ_DIR)?;
        }
        for uds in profile.all_unix_sockets() {
            push_c_path(&mut path_rules, &uds, ACCESS_SOCK_FILE)?;
        }
    }

    // 6. 预构建 Seccomp cBPF 指令序列
    let seccomp_prog = if probe_seccomp_available() {
        let block_fork_clone = match &profile.process_policy {
            ProcessPolicy::Deny => true,
            ProcessPolicy::AllowList(bins) => bins.is_empty(),
            ProcessPolicy::AllowAll => false,
        };
        let block_execve = block_execve_in_seccomp && block_fork_clone;
        let block_inet_socket = !profile.network.allows_inet();
        if let Some(audit_arch) =
            EXPECTED_AUDIT_ARCH.filter(|_| block_execve || block_fork_clone || block_inet_socket)
        {
            #[cfg(target_arch = "x86_64")]
            let (check_x32, sys_fork, sys_vfork) = (
                true,
                Some(libc::SYS_fork as u32),
                Some(libc::SYS_vfork as u32),
            );
            #[cfg(not(target_arch = "x86_64"))]
            let (check_x32, sys_fork, sys_vfork) = (false, None, None);

            build_seccomp_bpf_program(
                audit_arch,
                check_x32,
                block_execve,
                block_fork_clone,
                block_inet_socket,
                libc::SYS_execve as u32,
                libc::SYS_execveat as u32,
                sys_fork,
                sys_vfork,
                libc::SYS_clone as u32,
                libc::SYS_clone3 as u32,
                libc::CLONE_THREAD as u32,
                libc::SYS_socket as u32,
                libc::AF_INET as u32,
                libc::AF_INET6 as u32,
                libc::EACCES as u16,
                libc::ENOSYS as u16,
            )
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    Ok(PreparedLinuxSandbox {
        landlock_abi: abi,
        handled_fs,
        handled_net,
        path_rules,
        allowed_tcp_ports: allowed_ports_set.into_iter().collect(),
        seccomp_prog,
    })
}

impl PreparedLinuxSandbox {
    /// 零堆分配、async-signal-safe 地向当前线程/进程施加 Landlock 与 Seccomp 约束。
    fn apply_no_alloc(&self) -> Result<(), i32> {
        let nnp = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
        if nnp != 0 {
            return Err(last_errno());
        }

        if self.landlock_abi >= 1 {
            self.apply_landlock_no_alloc()?;
        }
        if !self.seccomp_prog.is_empty() {
            self.apply_seccomp_no_alloc()?;
        }
        Ok(())
    }

    fn apply_landlock_no_alloc(&self) -> Result<(), i32> {
        let attr = LandlockRulesetAttr {
            handled_access_fs: self.handled_fs,
            handled_access_net: self.handled_net,
        };
        let attr_size = if self.landlock_abi >= 4 {
            size_of::<LandlockRulesetAttr>()
        } else {
            size_of::<u64>()
        };
        let ruleset_fd = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                std::ptr::from_ref(&attr) as usize as libc::c_ulong,
                attr_size as libc::c_ulong,
                0 as libc::c_ulong,
            )
        };
        if ruleset_fd < 0 {
            return Err(last_errno());
        }
        let ruleset_fd = ruleset_fd as i32;

        let res = (|| -> Result<(), i32> {
            for (c_path, desired) in &self.path_rules {
                let pfd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
                if pfd < 0 {
                    let err = last_errno();
                    if err == libc::ENOENT {
                        continue;
                    }
                    return Err(err);
                }
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                let fstat_rc = unsafe { libc::fstat(pfd, &mut st) };
                if fstat_rc != 0 {
                    let err = last_errno();
                    unsafe {
                        libc::close(pfd);
                    }
                    return Err(err);
                }
                let is_dir = (st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
                let allowed = if is_dir {
                    *desired & self.handled_fs
                } else {
                    *desired & FILE_COMPAT_MASK & self.handled_fs
                };
                if allowed != 0 {
                    let path_attr = LandlockPathBeneathAttr {
                        allowed_access: allowed,
                        parent_fd: pfd,
                    };
                    let rc = unsafe {
                        libc::syscall(
                            libc::SYS_landlock_add_rule,
                            libc::c_long::from(ruleset_fd),
                            libc::c_ulong::from(LANDLOCK_RULE_PATH_BENEATH),
                            std::ptr::from_ref(&path_attr) as usize as libc::c_ulong,
                            0 as libc::c_ulong,
                        )
                    };
                    if rc < 0 {
                        let err = last_errno();
                        unsafe {
                            libc::close(pfd);
                        }
                        return Err(err);
                    }
                }
                unsafe {
                    libc::close(pfd);
                }
            }

            if self.landlock_abi >= 4 && (self.handled_net & ACCESS_NET_CONNECT_TCP) != 0 {
                for &port in &self.allowed_tcp_ports {
                    let net_attr = LandlockNetPortAttr {
                        allowed_access: ACCESS_NET_CONNECT_TCP,
                        port: u64::from(port),
                    };
                    let rc = unsafe {
                        libc::syscall(
                            libc::SYS_landlock_add_rule,
                            libc::c_long::from(ruleset_fd),
                            libc::c_ulong::from(LANDLOCK_RULE_NET_PORT),
                            std::ptr::from_ref(&net_attr) as usize as libc::c_ulong,
                            0 as libc::c_ulong,
                        )
                    };
                    if rc < 0 {
                        return Err(last_errno());
                    }
                }
            }

            let restrict_rc = unsafe {
                libc::syscall(
                    libc::SYS_landlock_restrict_self,
                    libc::c_long::from(ruleset_fd),
                    0 as libc::c_ulong,
                )
            };
            if restrict_rc < 0 {
                return Err(last_errno());
            }
            Ok(())
        })();

        unsafe {
            libc::close(ruleset_fd);
        }
        res
    }

    fn apply_seccomp_no_alloc(&self) -> Result<(), i32> {
        let Ok(len) = u16::try_from(self.seccomp_prog.len()) else {
            return Err(libc::EINVAL);
        };
        let prog = SockFprog {
            len,
            filter: self.seccomp_prog.as_ptr(),
        };
        let rc = unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                SECCOMP_SET_MODE_FILTER,
                SECCOMP_FILTER_FLAG_TSYNC,
                std::ptr::from_ref(&prog) as usize as libc::c_ulong,
            )
        };
        let errno = if rc < 0 { last_errno() } else { 0 };
        match classify_seccomp_tsync_result(rc, errno) {
            SeccompSyscallOutcome::Installed => Ok(()),
            SeccompSyscallOutcome::FallbackPrctl => {
                let fallback_rc = unsafe {
                    libc::prctl(
                        libc::PR_SET_SECCOMP,
                        libc::SECCOMP_MODE_FILTER as libc::c_ulong,
                        std::ptr::from_ref(&prog) as usize as libc::c_ulong,
                        0 as libc::c_ulong,
                        0 as libc::c_ulong,
                    )
                };
                if fallback_rc != 0 {
                    return Err(last_errno());
                }
                Ok(())
            }
            SeccompSyscallOutcome::Failed(err) => Err(err),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SeccompSyscallOutcome {
    /// `seccomp(SECCOMP_SET_MODE_FILTER, TSYNC, ...)` 返回 0，过滤器已同步生效于全部线程。
    Installed,
    /// 内核不支持 `seccomp(2)`（`rc < 0` 且 `errno == ENOSYS`），允许回退到 `prctl(PR_SET_SECCOMP)`。
    FallbackPrctl,
    /// 安装失败（包含 `rc > 0` 的多线程 `TSYNC` 冲突返回冲突线程 TID，绝不可降级为单线程 `prctl`）。
    Failed(i32),
}

fn classify_seccomp_tsync_result(rc: libc::c_long, errno: i32) -> SeccompSyscallOutcome {
    if rc == 0 {
        SeccompSyscallOutcome::Installed
    } else if rc > 0 {
        // 多线程 TSYNC 冲突时内核返回首个冲突线程 TID（正数），此时任何线程均未安装过滤器。
        SeccompSyscallOutcome::Failed(libc::EBUSY)
    } else if errno == libc::ENOSYS {
        SeccompSyscallOutcome::FallbackPrctl
    } else {
        SeccompSyscallOutcome::Failed(errno)
    }
}

fn last_errno() -> i32 {
    std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EPERM)
}

fn to_stdio(mode: StdioMode) -> Stdio {
    match mode {
        StdioMode::Piped => Stdio::piped(),
        StdioMode::Null => Stdio::null(),
        StdioMode::Inherit => Stdio::inherit(),
    }
}

/// 在当前进程内直接施加 Linux Landlock + Seccomp + `rlimit`（自装模式，完整拦截 `execve`/`execveat`）。
pub(crate) fn apply_current_process(profile: &SandboxProfile) -> Result<(), SandboxError> {
    profile.validate()?;
    let subject = profile.sandbox_id.as_deref().unwrap_or("current-process");
    let decision =
        crate::capabilities::evaluate_plan(crate::capabilities::supports(), profile, subject)?;
    if let Some(audit) = &decision.fallback_audit {
        let msg = audit.format_message("sandbox", subject);
        tracing::warn!(target: "zpf_sandbox", "[audit:dangerous-option] {msg}");
    }

    let rlimits = PreparedRlimits::from_limits(&profile.limits);
    rlimits.apply_no_alloc().map_err(|errno| {
        SandboxError::Platform(format!(
            "应用进程资源限制失败: {}",
            std::io::Error::from_raw_os_error(errno)
        ))
    })?;
    if decision.apply_os_sandbox {
        let prepared = prepare_linux_sandbox(profile, &[], true)?;
        prepared.apply_no_alloc().map_err(|errno| {
            SandboxError::Platform(format!(
                "应用 Linux Landlock/Seccomp 沙箱失败: {}",
                std::io::Error::from_raw_os_error(errno)
            ))
        })?;
    }
    Ok(())
}

/// 在 Linux 上启动受限子进程（根据 `command.linux_timing` 选择 `PreExec` 或 `ChildSelfApply`）。
pub(crate) async fn spawn_linux(
    command: &SandboxCommand,
    primary_program: &Path,
    program_paths: &[PathBuf],
    profile: &SandboxProfile,
    apply_os_sandbox: bool,
    audit_warning: Option<String>,
) -> Result<SandboxedChild, SandboxError> {
    let envs = resolve_effective_env(profile, command, |k| std::env::var_os(k))?;
    let rlimits = PreparedRlimits::from_limits(&profile.limits);
    let prepared_sandbox = if apply_os_sandbox && command.linux_timing == LinuxApplyTiming::PreExec
    {
        Some(prepare_linux_sandbox(profile, program_paths, false)?)
    } else {
        None
    };
    let use_pgid = profile.limits.kill_on_drop;

    let mut cmd = Command::new(primary_program);
    cmd.args(&command.args)
        .env_clear()
        .envs(envs)
        .stdin(to_stdio(command.stdin))
        .stdout(to_stdio(command.stdout))
        .stderr(to_stdio(command.stderr))
        .kill_on_drop(profile.limits.kill_on_drop);
    if let Some(wd) = &profile.working_dir {
        cmd.current_dir(wd);
    }

    // SAFETY: 闭包内部仅执行预计算的零堆分配 `setpgid`、`setrlimit` 与 `PreparedLinuxSandbox::apply_no_alloc`。
    unsafe {
        cmd.pre_exec(move || {
            if use_pgid && libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            rlimits
                .apply_no_alloc()
                .map_err(std::io::Error::from_raw_os_error)?;
            if let Some(sb) = &prepared_sandbox {
                sb.apply_no_alloc()
                    .map_err(std::io::Error::from_raw_os_error)?;
            }
            Ok(())
        });
    }

    let child = cmd.spawn().map_err(|source| SandboxError::SpawnFailed {
        program: primary_program.to_path_buf(),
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

    #[test]
    fn classify_seccomp_tsync_handles_zero_positive_tid_enosys_and_errors() {
        assert_eq!(
            classify_seccomp_tsync_result(0, 0),
            SeccompSyscallOutcome::Installed
        );
        // 正数返回值表示 TSYNC 冲突线程 TID，绝不可回退单线程 prctl
        assert_eq!(
            classify_seccomp_tsync_result(4242, 0),
            SeccompSyscallOutcome::Failed(libc::EBUSY)
        );
        assert_eq!(
            classify_seccomp_tsync_result(-1, libc::ENOSYS),
            SeccompSyscallOutcome::FallbackPrctl
        );
        assert_eq!(
            classify_seccomp_tsync_result(-1, libc::EINVAL),
            SeccompSyscallOutcome::Failed(libc::EINVAL)
        );
        assert_eq!(
            classify_seccomp_tsync_result(-1, libc::EACCES),
            SeccompSyscallOutcome::Failed(libc::EACCES)
        );
    }
}
