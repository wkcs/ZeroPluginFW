//! 进程外加载器（`proc` / `exec`）操作系统级沙箱探测、策略生成与实施（ADR-007 第一阶段：Linux + macOS）。
//!
//! - **Linux**：`PR_SET_NO_NEW_PRIVS` + Landlock（`fs.read` / `fs.write` 路径白名单、`EXECUTE` 可执行程序白名单、
//!   ABI v4+ TCP 出站端口白名单与全禁入站绑定）+ Seccomp-BPF（禁派生子进程但放行 `CLONE_THREAD` 线程创建，
//!   并在未授权 `net` 时禁建 `AF_INET`/`AF_INET6` 套接字）。
//! - **macOS**：抽象 [`MacOsSandboxDriver`] 接口与 `sandbox-exec` 后端，按生效权限动态生成 SBPL 策略。
//! - **能力探测与回退审计**：启动/装入时探测当前平台沙箱能力；若能力不足，按宿主回退策略降级并发出
//!   `[audit:dangerous-option]` 审计事件，或当插件/宿主声明强制要求沙箱时直接拒绝启动。

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use zpf_abi::status;

use crate::env_policy::EnvPolicy;
use crate::options::ProcLoadError;
use crate::process::CustomCommandSpec;

/// 插件在 `[runtime.proc]`（或 `[runtime.exec]`）中声明的沙箱模式。
///
/// 注意：不允许插件清单自身声明关闭沙箱（防止不受信任插件自行逃逸），仅支持 `auto` 与 `strict`。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SandboxMode {
    /// 默认：当前平台支持时强制启用沙箱；平台能力不足时遵从宿主 `LoaderConfig.sandbox_fallback`。
    #[default]
    Auto,
    /// 严格：必须由操作系统完全强制执行本插件被授予的全部权限项，否则拒绝启动。
    Strict,
}

/// 宿主在 `zpf.loader.proc` 全局配置中设定的平台沙箱能力不足回退策略（ADR-007）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SandboxFallbackPolicy {
    /// ADR-007 默认：尽可能启用当前平台支持的子集，将未强制项回退为“仅声明”并发出危险选项审计事件。
    #[default]
    WarnAndFallback,
    /// 拒绝在沙箱能力不完整的平台上启动 `proc` 插件。
    Deny,
}

/// 当前宿主平台的操作系统沙箱能力探测结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformSandboxCaps {
    pub platform: &'static str,
    pub fs_enforced: bool,
    pub process_spawn_enforced: bool,
    /// 非空 `net` 列表（按端口或主机+端口）是否由 OS 强制执行。
    pub net_port_enforced: bool,
    /// 空 `net` 列表（完全禁止 TCP/IP 网络）是否由 OS 强制执行。
    pub net_empty_enforced: bool,
    pub landlock_abi: u32,
    pub seccomp_available: bool,
    pub macos_sandbox_exec: Option<PathBuf>,
}

impl PlatformSandboxCaps {
    /// 判断给定是否包含非空 `net` 授权时，当前平台是否已将全部权限升级为 OS 强制执行（07 章第 3.2 节）。
    pub fn all_grants_enforced(&self, has_non_empty_net: bool) -> bool {
        let net_ok = if has_non_empty_net {
            self.net_port_enforced
        } else {
            self.net_empty_enforced
        };
        self.fs_enforced && self.process_spawn_enforced && net_ok
    }
}

/// 探测并缓存当前宿主平台的 OS 沙箱能力。
pub fn probe_host_sandbox() -> &'static PlatformSandboxCaps {
    static CAPS: OnceLock<PlatformSandboxCaps> = OnceLock::new();
    CAPS.get_or_init(probe_host_sandbox_uncached)
}

fn probe_host_sandbox_uncached() -> PlatformSandboxCaps {
    #[cfg(target_os = "linux")]
    {
        let landlock_abi = linux_impl::probe_landlock_abi();
        let seccomp_available = linux_impl::probe_seccomp_available();
        PlatformSandboxCaps {
            platform: "linux",
            fs_enforced: landlock_abi >= 1,
            process_spawn_enforced: seccomp_available,
            net_port_enforced: landlock_abi >= 4,
            net_empty_enforced: seccomp_available || landlock_abi >= 4,
            landlock_abi,
            seccomp_available,
            macos_sandbox_exec: None,
        }
    }
    #[cfg(target_os = "macos")]
    {
        let driver = DefaultMacOsSandboxDriver;
        let bin = driver.binary_path();
        let ok = bin.is_some();
        PlatformSandboxCaps {
            platform: "macos",
            fs_enforced: ok,
            process_spawn_enforced: ok,
            net_port_enforced: ok,
            net_empty_enforced: ok,
            landlock_abi: 0,
            seccomp_available: false,
            macos_sandbox_exec: bin,
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        PlatformSandboxCaps {
            platform: std::env::consts::OS,
            fs_enforced: false,
            process_spawn_enforced: false,
            net_port_enforced: false,
            net_empty_enforced: false,
            landlock_abi: 0,
            seccomp_available: false,
            macos_sandbox_exec: None,
        }
    }
}

/// 解析后的出站网络规则。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetEndpointRule {
    pub host: String,
    /// `None` 表示端口通配 `*`。
    pub port: Option<u16>,
}

/// 传递给子进程沙箱执行器的自包含策略描述。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxSpec {
    /// 待加载的插件动态库或可执行入口路径。
    pub artifact_path: PathBuf,
    /// 宿主可执行文件路径（macOS SBPL 放行子进程本体读取/执行）。
    pub host_bin: Option<PathBuf>,
    /// 授权只读路径列表。
    pub fs_read: Vec<PathBuf>,
    /// 授权读写路径列表（含 `$PLUGIN_DATA`）。
    pub fs_write: Vec<PathBuf>,
    /// 授权出站网络规则列表。
    pub net: Vec<NetEndpointRule>,
    /// 是否授予了通配 `process.spawn = ["*"]`。
    pub allow_any_process_spawn: bool,
    /// 授权派生的具体可执行文件绝对路径集合（含符号链接目标）。
    pub process_spawn_bins: Vec<PathBuf>,
    /// 若使用 UDS 传输通道，套接字文件路径。
    pub uds_path: Option<PathBuf>,
}

impl SandboxSpec {
    /// 从生效 [`EnvPolicy`] 与运行路径构造校验完毕的沙箱策略。
    pub fn from_env_policy(
        env_policy: &EnvPolicy,
        artifact_path: &Path,
        host_bin: Option<&Path>,
        uds_path: Option<&Path>,
    ) -> Result<Self, ProcLoadError> {
        let abs_artifact = std::path::absolute(artifact_path).map_err(|e| {
            ProcLoadError::new(
                status::INVALID_ARGUMENT,
                format!("无法规范化插件产物路径 `{}`: {e}", artifact_path.display()),
            )
        })?;
        let mut fs_read = Vec::with_capacity(env_policy.fs_read().len());
        for raw in env_policy.fs_read() {
            validate_no_control_chars(raw, "fs.read")?;
            fs_read.push(PathBuf::from(raw));
        }
        let mut fs_write = Vec::with_capacity(env_policy.fs_write().len() + 1);
        for raw in env_policy.fs_write() {
            validate_no_control_chars(raw, "fs.write")?;
            fs_write.push(PathBuf::from(raw));
        }
        if !fs_write.iter().any(|p| p == env_policy.plugin_data()) {
            fs_write.push(env_policy.plugin_data().to_path_buf());
        }

        let mut net = Vec::with_capacity(env_policy.net().len());
        for raw in env_policy.net() {
            net.push(parse_net_endpoint(raw)?);
        }

        let mut allow_any_process_spawn = false;
        let mut spawn_set = BTreeSet::new();
        let path_env = std::env::var_os("PATH");
        for raw in env_policy.process_spawn() {
            validate_no_control_chars(raw, "process.spawn")?;
            if raw == "*" {
                allow_any_process_spawn = true;
                continue;
            }
            for resolved in resolve_spawn_executable(raw, path_env.as_deref()) {
                spawn_set.insert(resolved);
            }
        }

        Ok(Self {
            artifact_path: abs_artifact,
            host_bin: host_bin.and_then(|p| std::path::absolute(p).ok()),
            fs_read,
            fs_write,
            net,
            allow_any_process_spawn,
            process_spawn_bins: spawn_set.into_iter().collect(),
            uds_path: uds_path.map(Path::to_path_buf),
        })
    }

    pub fn to_json_arg(&self) -> Result<String, ProcLoadError> {
        serde_json::to_string(self).map_err(|e| {
            ProcLoadError::new(status::INTERNAL, format!("序列化沙箱策略 JSON 失败: {e}"))
        })
    }

    pub fn from_json_arg(raw: &str) -> Result<Self, String> {
        serde_json::from_str(raw).map_err(|e| format!("解析 --sandbox-spec JSON 失败: {e}"))
    }
}

/// 沙箱判定结论。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxDecision {
    /// 是否应在子进程中安装/包裹当前平台沙箱。
    pub apply_os_sandbox: bool,
    /// 若存在未完全强制的权限并发生回退，附带审计消息（不含 `[audit:dangerous-option] ` 前缀）。
    pub fallback_audit: Option<String>,
}

/// 根据平台能力、插件沙箱模式与宿主回退策略评估沙箱执行方案（纯函数，便于跨平台与降级路径单测）。
pub fn evaluate_sandbox_plan(
    caps: &PlatformSandboxCaps,
    spec: &SandboxSpec,
    plugin_mode: SandboxMode,
    fallback_policy: SandboxFallbackPolicy,
    plugin_id: &str,
) -> Result<SandboxDecision, ProcLoadError> {
    let has_non_empty_net = !spec.net.is_empty();
    if caps.all_grants_enforced(has_non_empty_net) {
        return Ok(SandboxDecision {
            apply_os_sandbox: true,
            fallback_audit: None,
        });
    }

    let mut missing = Vec::new();
    if !caps.fs_enforced {
        missing.push("fs.*");
    }
    if !caps.process_spawn_enforced {
        missing.push("process.spawn");
    }
    if has_non_empty_net && !caps.net_port_enforced {
        missing.push("net(按端口)");
    } else if !has_non_empty_net && !caps.net_empty_enforced {
        missing.push("net(禁网)");
    }
    let missing_desc = missing.join(", ");

    if plugin_mode == SandboxMode::Strict || fallback_policy == SandboxFallbackPolicy::Deny {
        return Err(ProcLoadError::new(
            status::PERMISSION_DENIED,
            format!(
                "平台 `{}` 的 OS 沙箱无法强制执行插件 `{plugin_id}` 的 [{missing_desc}] 权限（landlock_abi={}, seccomp={}），已按严格策略拒绝启动",
                caps.platform, caps.landlock_abi, caps.seccomp_available
            ),
        ));
    }

    let apply_partial =
        caps.fs_enforced || caps.process_spawn_enforced || caps.macos_sandbox_exec.is_some();
    let audit_msg = format!(
        "proc-sandbox-fallback plugin={plugin_id} platform={} degraded=[{missing_desc}] partial_enforced={apply_partial}",
        caps.platform
    );
    Ok(SandboxDecision {
        apply_os_sandbox: apply_partial,
        fallback_audit: Some(audit_msg),
    })
}

fn validate_no_control_chars(raw: &str, field: &str) -> Result<(), ProcLoadError> {
    if raw.is_empty() || raw.chars().any(|c| c.is_control()) {
        return Err(ProcLoadError::new(
            status::INVALID_ARGUMENT,
            format!("权限 `{field}` 包含空串或非法控制字符"),
        ));
    }
    Ok(())
}

pub fn parse_net_endpoint(raw: &str) -> Result<NetEndpointRule, ProcLoadError> {
    validate_no_control_chars(raw, "net")?;
    let (host, port_str) = raw.rsplit_once(':').ok_or_else(|| {
        ProcLoadError::new(
            status::INVALID_ARGUMENT,
            format!("权限 `net` 条目 `{raw}` 必须为 `host:port` 格式"),
        )
    })?;
    if host.is_empty() {
        return Err(ProcLoadError::new(
            status::INVALID_ARGUMENT,
            format!("权限 `net` 条目 `{raw}` 缺少主机名"),
        ));
    }
    let clean_host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
        .to_string();
    let port = if port_str == "*" {
        None
    } else {
        let p: u16 = port_str.parse().map_err(|_| {
            ProcLoadError::new(
                status::INVALID_ARGUMENT,
                format!("权限 `net` 条目 `{raw}` 的端口 `{port_str}` 非法"),
            )
        })?;
        if p == 0 {
            return Err(ProcLoadError::new(
                status::INVALID_ARGUMENT,
                format!("权限 `net` 条目 `{raw}` 不允许端口 0"),
            ));
        }
        Some(p)
    };
    Ok(NetEndpointRule {
        host: clean_host,
        port,
    })
}

fn resolve_spawn_executable(raw: &str, path_env: Option<&std::ffi::OsStr>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let candidate = Path::new(raw);
    if candidate.is_absolute() {
        out.push(candidate.to_path_buf());
        if let Ok(canon) = std::fs::canonicalize(candidate) {
            if canon != candidate {
                out.push(canon);
            }
        }
        return out;
    }
    if let Some(paths) = path_env {
        for dir in std::env::split_paths(paths) {
            let full = dir.join(raw);
            if full.is_file() {
                out.push(full.clone());
                if let Ok(canon) = std::fs::canonicalize(&full) {
                    if canon != full {
                        out.push(canon);
                    }
                }
                break;
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// macOS sandbox-exec 抽象层与跨平台 SBPL 配置生成器（ADR-007）
// ---------------------------------------------------------------------------

/// macOS 进程沙箱后端抽象：将 `sandbox-exec` 隔离在此接口后，便于未来 Apple 移除该工具时平滑切换或降级。
pub trait MacOsSandboxDriver: Send + Sync {
    /// 返回底层沙箱工具路径（不可用时返回 `None`）。
    fn binary_path(&self) -> Option<PathBuf>;

    /// 将待启动的子进程命令行包裹为沙箱受限命令。
    fn wrap_command(
        &self,
        spec: &SandboxSpec,
        inner: &CustomCommandSpec,
    ) -> Result<CustomCommandSpec, ProcLoadError>;
}

/// 默认基于 `/usr/bin/sandbox-exec` 的 macOS 沙箱驱动实现。
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultMacOsSandboxDriver;

impl MacOsSandboxDriver for DefaultMacOsSandboxDriver {
    fn binary_path(&self) -> Option<PathBuf> {
        let p = PathBuf::from("/usr/bin/sandbox-exec");
        p.is_file().then_some(p)
    }

    fn wrap_command(
        &self,
        spec: &SandboxSpec,
        inner: &CustomCommandSpec,
    ) -> Result<CustomCommandSpec, ProcLoadError> {
        let sandbox_bin = self.binary_path().ok_or_else(|| {
            ProcLoadError::new(status::UNAVAILABLE, "macOS `/usr/bin/sandbox-exec` 不可用")
        })?;
        let profile = generate_macos_sbpl_profile(spec)?;
        let mut args = Vec::with_capacity(inner.args.len() + 3);
        args.push(OsString::from("-p"));
        args.push(OsString::from(profile));
        args.push(inner.program.as_os_str().to_owned());
        args.extend(inner.args.iter().cloned());
        Ok(CustomCommandSpec {
            program: sandbox_bin,
            args,
            extra_env: inner.extra_env.clone(),
            uds_flag: inner.uds_flag,
            log_prefix: inner.log_prefix,
            pre_exec_sandbox: None,
        })
    }
}

fn sbpl_escape_str(raw: &str) -> Result<String, ProcLoadError> {
    if raw.chars().any(|c| c.is_control()) {
        return Err(ProcLoadError::new(
            status::INVALID_ARGUMENT,
            "SBPL 策略路径或主机名不能包含控制字符",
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

fn sbpl_escape_path(path: &Path) -> Result<String, ProcLoadError> {
    let s = path.to_str().ok_or_else(|| {
        ProcLoadError::new(
            status::INVALID_ARGUMENT,
            format!("沙箱路径不是合法 UTF-8: {}", path.display()),
        )
    })?;
    sbpl_escape_str(s)
}

/// 根据 [`SandboxSpec`] 生成 macOS `sandbox-exec` 的 SBPL 策略文本（跨平台纯函数）。
pub fn generate_macos_sbpl_profile(spec: &SandboxSpec) -> Result<String, ProcLoadError> {
    let mut lines = vec![
        "(version 1)".to_string(),
        "(deny default)".to_string(),
        "(allow process-info* (target self))".to_string(),
        "(allow sysctl-read)".to_string(),
        "(allow mach-lookup)".to_string(),
        "(allow file-read*".to_string(),
    ];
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
    lines.push(format!(
        "  (literal {})",
        sbpl_escape_path(&spec.artifact_path)?
    ));
    if let Some(hb) = &spec.host_bin {
        lines.push(format!("  (literal {})", sbpl_escape_path(hb)?));
    }
    lines.push(")".to_string());
    lines.push("(allow file-write* (literal \"/dev/null\"))".to_string());

    // 宿主二进制与动态库自身执行权限（供 sandbox-exec 启动宿主自身）
    if let Some(hb) = &spec.host_bin {
        lines.push(format!(
            "(allow process-exec (literal {}))",
            sbpl_escape_path(hb)?
        ));
    }

    // 授权只读路径 fs.read
    for ro in &spec.fs_read {
        let esc = sbpl_escape_path(ro)?;
        lines.push(format!("(allow file-read* (subpath {esc}))"));
    }

    // 授权读写路径 fs.write（含 $PLUGIN_DATA）
    for rw in &spec.fs_write {
        let esc = sbpl_escape_path(rw)?;
        lines.push(format!("(allow file-read* file-write* (subpath {esc}))"));
    }

    // ZPP UDS 套接字连接权限（绝不放行 network-inbound）
    if let Some(uds) = &spec.uds_path {
        let esc = sbpl_escape_path(uds)?;
        lines.push(format!("(allow file-read* file-write* (literal {esc}))"));
        lines.push(format!("(allow network-outbound (literal {esc}))"));
    }

    // process.spawn 控制
    if spec.allow_any_process_spawn {
        lines.push("(allow process-fork)".to_string());
        lines.push("(allow process-exec*)".to_string());
    } else if !spec.process_spawn_bins.is_empty() {
        lines.push("(allow process-fork)".to_string());
        for bin in &spec.process_spawn_bins {
            let esc = sbpl_escape_path(bin)?;
            lines.push(format!("(allow file-read* (literal {esc}))"));
            lines.push(format!("(allow process-exec (literal {esc}))"));
        }
    }

    // net 出站控制（ADR-010：严禁生成任何 network-inbound / bind 规则）
    if !spec.net.is_empty() {
        lines.push(
            "(allow network-outbound (literal \"/private/var/run/mDNSResponder\"))".to_string(),
        );
        lines.push("(allow network-outbound (remote udp \"*:53\"))".to_string());
        for rule in &spec.net {
            let port_part = match rule.port {
                Some(p) => p.to_string(),
                None => "*".to_string(),
            };
            let host_part = if rule.host == "*" {
                "*".to_string()
            } else {
                rule.host.clone()
            };
            let endpoint = sbpl_escape_str(&format!("{host_part}:{port_part}"))?;
            lines.push(format!("(allow network-outbound (remote tcp {endpoint}))"));
        }
    }

    Ok(lines.join("\n"))
}

// ---------------------------------------------------------------------------
// cBPF 构造器（跨平台可编译单测，Linux 下送入 seccomp 系统调用）
// ---------------------------------------------------------------------------

/// Linux Classic BPF 单条指令（对应 `struct sock_filter`）。
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_JGE: u16 = 0x30;
const BPF_JSET: u16 = 0x40;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
pub const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

/// 生成拦截子进程派生与未授权 IPv4/IPv6 套接字的 cBPF 指令序列。
#[allow(clippy::too_many_arguments)]
pub fn build_seccomp_bpf_program(
    expected_arch: u32,
    check_x32_bit: bool,
    block_process_spawn: bool,
    block_inet_socket: bool,
    sys_execve: u32,
    sys_execveat: u32,
    sys_fork: Option<u32>,
    sys_vfork: Option<u32>,
    sys_clone: u32,
    sys_clone3: u32,
    clone_thread_flag: u32,
    sys_socket: u32,
    af_inet: u32,
    af_inet6: u32,
    errno_eacces: u16,
    errno_enosys: u16,
) -> Vec<SockFilter> {
    let ret_eacces = SECCOMP_RET_ERRNO | u32::from(errno_eacces);
    let ret_enosys = SECCOMP_RET_ERRNO | u32::from(errno_enosys);

    let mut prog = Vec::with_capacity(32);

    // 1. 校验 seccomp_data.arch（offset = 4），防止 32 位兼容系统调用绕过编号表
    prog.push(SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: 4,
    });
    prog.push(SockFilter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: 1,
        jf: 0,
        k: expected_arch,
    });
    prog.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_KILL_PROCESS,
    });

    // 2. 加载 seccomp_data.nr（offset = 0）
    prog.push(SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: 0,
    });

    // x86_64 额外拦截 __X32_SYSCALL_BIT (0x4000_0000)
    if check_x32_bit {
        prog.push(SockFilter {
            code: BPF_JMP | BPF_JGE | BPF_K,
            jt: 0,
            jf: 1,
            k: 0x4000_0000,
        });
        prog.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: ret_eacces,
        });
    }

    let push_deny_syscall = |prog: &mut Vec<SockFilter>, nr: u32, ret: u32| {
        prog.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 1,
            k: nr,
        });
        prog.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: ret,
        });
    };

    if block_process_spawn {
        push_deny_syscall(&mut prog, sys_execve, ret_eacces);
        push_deny_syscall(&mut prog, sys_execveat, ret_eacces);
        if let Some(nr_fork) = sys_fork {
            push_deny_syscall(&mut prog, nr_fork, ret_eacces);
        }
        if let Some(nr_vfork) = sys_vfork {
            push_deny_syscall(&mut prog, nr_vfork, ret_eacces);
        }
        // clone3 返回 ENOSYS，使 glibc pthread_create 平滑回退到可检查 flags 的 clone
        push_deny_syscall(&mut prog, sys_clone3, ret_enosys);

        // clone：仅放行携带 CLONE_THREAD 的线程创建，拦截进程级 fork/clone
        prog.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 4,
            k: sys_clone,
        });
        prog.push(SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 16, // args[0] 低 32 位（小端序下 flags）
        });
        prog.push(SockFilter {
            code: BPF_JMP | BPF_JSET | BPF_K,
            jt: 1,
            jf: 0,
            k: clone_thread_flag,
        });
        prog.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: ret_eacces,
        });
        prog.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        });
    }

    if block_inet_socket {
        // socket(domain, ...)：拦截 AF_INET / AF_INET6，放行 AF_UNIX 等本地通信
        prog.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 5,
            k: sys_socket,
        });
        prog.push(SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 16, // args[0] 低 32 位（domain）
        });
        prog.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 2,
            jf: 0,
            k: af_inet,
        });
        prog.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 1,
            jf: 0,
            k: af_inet6,
        });
        prog.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        });
        prog.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: ret_eacces,
        });
    }

    prog.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });

    prog
}

/// 在当前进程（`zpf-plugin-host` 启动初期或 `exec` 的 `pre_exec`）内应用 OS 级沙箱。
pub fn apply_current_process_sandbox(spec: &SandboxSpec) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        linux_impl::apply_linux_sandbox(spec)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = spec;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Linux 原生 Landlock + Seccomp-BPF 实现
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::collections::BTreeSet;
    use std::ffi::CString;
    use std::mem::size_of;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    use super::{build_seccomp_bpf_program, SandboxSpec, SockFilter};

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

    /// 普通文件（非目录）合法的 Landlock 权限掩码。
    const FILE_COMPAT_MASK: u64 =
        ACCESS_FS_EXECUTE | ACCESS_FS_WRITE_FILE | ACCESS_FS_READ_FILE | ACCESS_FS_TRUNCATE;

    const ACCESS_RO_DIR: u64 = ACCESS_FS_READ_FILE | ACCESS_FS_READ_DIR;
    const ACCESS_RX_DIR: u64 = ACCESS_FS_READ_FILE | ACCESS_FS_READ_DIR | ACCESS_FS_EXECUTE;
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
    const EXPECTED_AUDIT_ARCH: u32 = 0xc000_003e;
    #[cfg(target_arch = "aarch64")]
    const EXPECTED_AUDIT_ARCH: u32 = 0xc000_00b7;

    pub(super) fn probe_landlock_abi() -> u32 {
        let ret = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                std::ptr::null::<LandlockRulesetAttr>(),
                0usize,
                LANDLOCK_CREATE_RULESET_VERSION,
            )
        };
        if ret < 0 {
            0
        } else {
            u32::try_from(ret).unwrap_or(0)
        }
    }

    pub(super) fn probe_seccomp_available() -> bool {
        let ret = unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) };
        ret >= 0
    }

    pub(super) fn apply_linux_sandbox(spec: &SandboxSpec) -> Result<(), String> {
        let nnp = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
        if nnp != 0 {
            return Err(format!(
                "设置 PR_SET_NO_NEW_PRIVS 失败: {}",
                std::io::Error::last_os_error()
            ));
        }

        let abi = probe_landlock_abi();
        if abi >= 1 {
            apply_landlock(spec, abi)?;
        }

        if probe_seccomp_available() {
            apply_seccomp(spec)?;
        }

        Ok(())
    }

    fn apply_landlock(spec: &SandboxSpec, abi: u32) -> Result<(), String> {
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

        let has_wildcard_port = spec.net.iter().any(|r| r.port.is_none());
        let handled_net = if abi >= 4 {
            if has_wildcard_port {
                // 即使授出端口 `*`，依然在内核层强制拦截所有 TCP bind（ADR-010）
                ACCESS_NET_BIND_TCP
            } else {
                ACCESS_NET_BIND_TCP | ACCESS_NET_CONNECT_TCP
            }
        } else {
            0
        };

        let attr = LandlockRulesetAttr {
            handled_access_fs: handled_fs,
            handled_access_net: handled_net,
        };
        let attr_size = if abi >= 4 {
            size_of::<LandlockRulesetAttr>()
        } else {
            size_of::<u64>()
        };

        let ruleset_fd = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                std::ptr::from_ref(&attr),
                attr_size,
                0u32,
            )
        };
        if ruleset_fd < 0 {
            return Err(format!(
                "landlock_create_ruleset 失败: {}",
                std::io::Error::last_os_error()
            ));
        }
        let ruleset_fd = ruleset_fd as i32;
        struct FdGuard(i32);
        impl Drop for FdGuard {
            fn drop(&mut self) {
                unsafe {
                    libc::close(self.0);
                }
            }
        }
        let _guard = FdGuard(ruleset_fd);

        // 1. 系统动态链接库与插件自身产物（可读 + 可执行，绝不可写）
        add_path_rule_if_exists(ruleset_fd, &spec.artifact_path, ACCESS_RX_DIR, handled_fs)?;
        if let Some(hb) = &spec.host_bin {
            add_path_rule_if_exists(ruleset_fd, hb, ACCESS_RX_DIR, handled_fs)?;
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
            add_path_rule_if_exists(ruleset_fd, Path::new(sys_rx), ACCESS_RX_DIR, handled_fs)?;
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
            add_path_rule_if_exists(ruleset_fd, Path::new(sys_ro), ACCESS_RO_DIR, handled_fs)?;
        }
        if !spec.net.is_empty() {
            for net_ro in [
                "/etc/resolv.conf",
                "/etc/hosts",
                "/etc/nsswitch.conf",
                "/etc/ssl",
                "/etc/ca-certificates",
                "/usr/share/ca-certificates",
            ] {
                add_path_rule_if_exists(ruleset_fd, Path::new(net_ro), ACCESS_RO_DIR, handled_fs)?;
            }
        }

        // 3. 基础字符设备节点
        for dev_rw in ["/dev/null", "/dev/zero", "/dev/urandom", "/dev/random"] {
            add_path_rule_if_exists(ruleset_fd, Path::new(dev_rw), ACCESS_RW_DIR, handled_fs)?;
        }

        // 4. process.spawn 白名单可执行路径
        if spec.allow_any_process_spawn {
            for bin_dir in ["/bin", "/usr/bin", "/usr/local/bin", "/sbin", "/usr/sbin"] {
                add_path_rule_if_exists(ruleset_fd, Path::new(bin_dir), ACCESS_RX_DIR, handled_fs)?;
            }
        } else {
            for bin in &spec.process_spawn_bins {
                add_path_rule_if_exists(ruleset_fd, bin, ACCESS_RX_DIR, handled_fs)?;
            }
        }

        // 5. 插件获授的 fs.read 与 fs.write（含 $PLUGIN_DATA）
        let mut rw_access = ACCESS_RW_DIR;
        if spec.allow_any_process_spawn {
            rw_access |= ACCESS_FS_EXECUTE;
        }
        for ro in &spec.fs_read {
            let acc = if spec.allow_any_process_spawn {
                ACCESS_RX_DIR
            } else {
                ACCESS_RO_DIR
            };
            add_path_rule_if_exists(ruleset_fd, ro, acc, handled_fs)?;
        }
        for rw in &spec.fs_write {
            add_path_rule_if_exists(ruleset_fd, rw, rw_access, handled_fs)?;
        }

        // 6. Landlock ABI v4+ TCP 出站端口白名单
        if abi >= 4 && !has_wildcard_port {
            let mut ports = BTreeSet::new();
            for rule in &spec.net {
                if let Some(p) = rule.port {
                    ports.insert(p);
                }
            }
            for port in ports {
                let net_attr = LandlockNetPortAttr {
                    allowed_access: ACCESS_NET_CONNECT_TCP,
                    port: u64::from(port),
                };
                let rc = unsafe {
                    libc::syscall(
                        libc::SYS_landlock_add_rule,
                        ruleset_fd,
                        LANDLOCK_RULE_NET_PORT,
                        std::ptr::from_ref(&net_attr),
                        0u32,
                    )
                };
                if rc < 0 {
                    return Err(format!(
                        "添加 Landlock TCP 端口规则 ({port}) 失败: {}",
                        std::io::Error::last_os_error()
                    ));
                }
            }
        }

        let restrict_rc =
            unsafe { libc::syscall(libc::SYS_landlock_restrict_self, ruleset_fd, 0u32) };
        if restrict_rc < 0 {
            return Err(format!(
                "landlock_restrict_self 失败: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    fn add_path_rule_if_exists(
        ruleset_fd: i32,
        path: &Path,
        desired_access: u64,
        handled_fs: u64,
    ) -> Result<(), String> {
        let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
            return Err(format!("路径包含内部 NUL 字节: {}", path.display()));
        };
        let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(());
            }
            return Err(format!(
                "打开 Landlock 规则路径 `{}` 失败: {err}",
                path.display()
            ));
        }
        struct PathFd(i32);
        impl Drop for PathFd {
            fn drop(&mut self) {
                unsafe {
                    libc::close(self.0);
                }
            }
        }
        let pfd = PathFd(fd);

        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(pfd.0, &mut st) } != 0 {
            return Err(format!(
                "fstat Landlock 规则路径 `{}` 失败: {}",
                path.display(),
                std::io::Error::last_os_error()
            ));
        }
        let is_dir = (st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
        let allowed = if is_dir {
            desired_access & handled_fs
        } else {
            desired_access & FILE_COMPAT_MASK & handled_fs
        };
        if allowed == 0 {
            return Ok(());
        }

        let attr = LandlockPathBeneathAttr {
            allowed_access: allowed,
            parent_fd: pfd.0,
        };
        let rc = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH,
                std::ptr::from_ref(&attr),
                0u32,
            )
        };
        if rc < 0 {
            return Err(format!(
                "添加 Landlock 路径规则 `{}` 失败: {}",
                path.display(),
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    fn apply_seccomp(spec: &SandboxSpec) -> Result<(), String> {
        let block_process_spawn =
            !spec.allow_any_process_spawn && spec.process_spawn_bins.is_empty();
        let block_inet_socket = spec.net.is_empty();
        if !block_process_spawn && !block_inet_socket {
            return Ok(());
        }

        #[cfg(target_arch = "x86_64")]
        let (check_x32, sys_fork, sys_vfork) = (
            true,
            Some(libc::SYS_fork as u32),
            Some(libc::SYS_vfork as u32),
        );
        #[cfg(not(target_arch = "x86_64"))]
        let (check_x32, sys_fork, sys_vfork) = (false, None, None);

        let filter = build_seccomp_bpf_program(
            EXPECTED_AUDIT_ARCH,
            check_x32,
            block_process_spawn,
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
        );

        let prog = SockFprog {
            len: u16::try_from(filter.len()).map_err(|_| "seccomp BPF 指令过长")?,
            filter: filter.as_ptr(),
        };

        let rc = unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                SECCOMP_SET_MODE_FILTER,
                SECCOMP_FILTER_FLAG_TSYNC,
                std::ptr::from_ref(&prog),
            )
        };
        if rc < 0 {
            let fallback_rc = unsafe {
                libc::prctl(
                    libc::PR_SET_SECCOMP,
                    libc::SECCOMP_MODE_FILTER,
                    std::ptr::from_ref(&prog),
                    0,
                    0,
                )
            };
            if fallback_rc != 0 {
                return Err(format!(
                    "安装 seccomp-bpf 过滤器失败: {}",
                    std::io::Error::last_os_error()
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 内存级 cBPF 解释器，用于在全平台上确定性验证 seccomp 字节码跳转逻辑。
    fn eval_bpf(prog: &[SockFilter], nr: u32, arch: u32, arg0_lo: u32) -> u32 {
        let mut pc = 0usize;
        let mut acc = 0u32;
        while pc < prog.len() {
            let insn = prog[pc];
            match insn.code {
                c if c == (BPF_LD | BPF_W | BPF_ABS) => {
                    acc = match insn.k {
                        0 => nr,
                        4 => arch,
                        16 => arg0_lo,
                        other => panic!("未知 seccomp_data 偏移 {other}"),
                    };
                    pc += 1;
                }
                c if c == (BPF_JMP | BPF_JEQ | BPF_K) => {
                    let step = if acc == insn.k { insn.jt } else { insn.jf };
                    pc += 1 + usize::from(step);
                }
                c if c == (BPF_JMP | BPF_JGE | BPF_K) => {
                    let step = if acc >= insn.k { insn.jt } else { insn.jf };
                    pc += 1 + usize::from(step);
                }
                c if c == (BPF_JMP | BPF_JSET | BPF_K) => {
                    let step = if (acc & insn.k) != 0 {
                        insn.jt
                    } else {
                        insn.jf
                    };
                    pc += 1 + usize::from(step);
                }
                c if c == (BPF_RET | BPF_K) => return insn.k,
                other => panic!("未知 BPF 指令码 {other:#x}"),
            }
        }
        panic!("BPF 程序未以 RET 结束");
    }

    #[test]
    fn seccomp_bpf_allows_threads_and_unix_sockets_while_blocking_fork_exec_and_inet() {
        let arch = 0xc000_003e;
        let prog = build_seccomp_bpf_program(
            arch,
            true,
            true,
            true,
            59,  // execve
            322, // execveat
            Some(57),
            Some(58),
            56,          // clone
            435,         // clone3
            0x0001_0000, // CLONE_THREAD
            41,          // socket
            2,           // AF_INET
            10,          // AF_INET6
            13,          // EACCES
            38,          // ENOSYS
        );
        let eacces = SECCOMP_RET_ERRNO | 13;
        let enosys = SECCOMP_RET_ERRNO | 38;

        // 异构架构绕过立即终止进程
        assert_eq!(
            eval_bpf(&prog, 59, 0x4000_0003, 0),
            SECCOMP_RET_KILL_PROCESS
        );
        // x32 ABI 位拦截
        assert_eq!(eval_bpf(&prog, 0x4000_0000 | 59, arch, 0), eacces);
        // execve / execveat / fork / vfork 全部 EACCES
        assert_eq!(eval_bpf(&prog, 59, arch, 0), eacces);
        assert_eq!(eval_bpf(&prog, 322, arch, 0), eacces);
        assert_eq!(eval_bpf(&prog, 57, arch, 0), eacces);
        assert_eq!(eval_bpf(&prog, 58, arch, 0), eacces);
        // clone3 返回 ENOSYS 使 pthread_create 回退到 clone
        assert_eq!(eval_bpf(&prog, 435, arch, 0), enosys);
        // 进程级 clone（无 CLONE_THREAD）返回 EACCES；线程级 clone（含 CLONE_THREAD）放行
        assert_eq!(eval_bpf(&prog, 56, arch, 17), eacces);
        assert_eq!(eval_bpf(&prog, 56, arch, 0x0001_0900), SECCOMP_RET_ALLOW);
        // socket：AF_INET / AF_INET6 返回 EACCES，AF_UNIX (1) 放行
        assert_eq!(eval_bpf(&prog, 41, arch, 2), eacces);
        assert_eq!(eval_bpf(&prog, 41, arch, 10), eacces);
        assert_eq!(eval_bpf(&prog, 41, arch, 1), SECCOMP_RET_ALLOW);
        // 普通读写调用放行
        assert_eq!(eval_bpf(&prog, 0, arch, 0), SECCOMP_RET_ALLOW);
    }

    #[test]
    fn macos_sbpl_generator_enforces_least_privilege_and_blocks_injection() {
        let spec = SandboxSpec {
            artifact_path: PathBuf::from("/opt/plugins/libdemo.dylib"),
            host_bin: Some(PathBuf::from("/opt/bin/zpf-plugin-host")),
            fs_read: vec![PathBuf::from("/work/ro")],
            fs_write: vec![PathBuf::from("/var/zpf/plugins/demo")],
            net: vec![
                NetEndpointRule {
                    host: "api.openai.com".into(),
                    port: Some(443),
                },
                NetEndpointRule {
                    host: "127.0.0.1".into(),
                    port: None,
                },
            ],
            allow_any_process_spawn: false,
            process_spawn_bins: vec![PathBuf::from("/bin/echo")],
            uds_path: Some(PathBuf::from("/var/zpf/run/zpp-1.sock")),
        };
        let sbpl = generate_macos_sbpl_profile(&spec).unwrap();
        assert!(sbpl.contains("(deny default)"));
        assert!(!sbpl.contains("network-inbound"), "严禁放行入站监听");
        assert!(sbpl.contains("(allow file-read* (subpath \"/work/ro\"))"));
        assert!(sbpl.contains("(allow file-read* file-write* (subpath \"/var/zpf/plugins/demo\"))"));
        assert!(sbpl.contains("(allow process-fork)"));
        assert!(sbpl.contains("(allow process-exec (literal \"/bin/echo\"))"));
        assert!(!sbpl.contains("(allow process-exec*)"));
        assert!(sbpl.contains("(allow network-outbound (remote tcp \"api.openai.com:443\"))"));
        assert!(sbpl.contains("(allow network-outbound (remote tcp \"127.0.0.1:*\"))"));
        assert!(sbpl.contains("(allow network-outbound (literal \"/var/zpf/run/zpp-1.sock\"))"));

        // 未授权 process.spawn 与 net 时，不出现 process-fork / remote tcp
        let empty_spec = SandboxSpec {
            artifact_path: PathBuf::from("/opt/plugins/libdemo.dylib"),
            ..Default::default()
        };
        let empty_sbpl = generate_macos_sbpl_profile(&empty_spec).unwrap();
        assert!(!empty_sbpl.contains("process-fork"));
        assert!(!empty_sbpl.contains("remote tcp"));

        // 控制字符注入被拒绝
        let bad_spec = SandboxSpec {
            artifact_path: PathBuf::from("/opt/plugins/libdemo.dylib"),
            fs_read: vec![PathBuf::from("/tmp/evil\"\n(allow default)")],
            ..Default::default()
        };
        assert!(generate_macos_sbpl_profile(&bad_spec).is_err());
    }

    #[test]
    fn sandbox_plan_fallback_audit_and_strict_rejection() {
        let degraded_caps = PlatformSandboxCaps {
            platform: "linux",
            fs_enforced: true,
            process_spawn_enforced: true,
            net_port_enforced: false, // 模拟 Linux < 6.7（Landlock ABI < 4）
            net_empty_enforced: true,
            landlock_abi: 3,
            seccomp_available: true,
            macos_sandbox_exec: None,
        };
        let no_net_spec = SandboxSpec::default();
        // 无 net 授予时，ABI 3 + seccomp 已 100% 强制执行所有权限
        let d1 = evaluate_sandbox_plan(
            &degraded_caps,
            &no_net_spec,
            SandboxMode::Strict,
            SandboxFallbackPolicy::Deny,
            "demo.plug@1.0.0#7q3kx2ab",
        )
        .unwrap();
        assert!(d1.apply_os_sandbox);
        assert!(d1.fallback_audit.is_none());

        // 含端口 net 授予时，ABI 3 无法按端口过滤：Auto + WarnAndFallback 回退并产生审计消息
        let net_spec = SandboxSpec {
            net: vec![NetEndpointRule {
                host: "example.com".into(),
                port: Some(443),
            }],
            ..Default::default()
        };
        let d2 = evaluate_sandbox_plan(
            &degraded_caps,
            &net_spec,
            SandboxMode::Auto,
            SandboxFallbackPolicy::WarnAndFallback,
            "demo.plug@1.0.0#7q3kx2ab",
        )
        .unwrap();
        assert!(d2.apply_os_sandbox);
        assert!(d2
            .fallback_audit
            .as_deref()
            .unwrap()
            .contains("net(按端口)"));

        // Strict 模式或宿主 Deny 策略下立即拒绝启动
        let err = evaluate_sandbox_plan(
            &degraded_caps,
            &net_spec,
            SandboxMode::Strict,
            SandboxFallbackPolicy::WarnAndFallback,
            "demo.plug@1.0.0#7q3kx2ab",
        )
        .unwrap_err();
        assert_eq!(err.status, status::PERMISSION_DENIED);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn host_linux_sandbox_probe_detects_seccomp_and_consistent_landlock_state() {
        let caps = probe_host_sandbox();
        assert_eq!(caps.platform, "linux");
        assert!(caps.seccomp_available, "当前 Linux 内核应支持 seccomp");
        assert!(caps.process_spawn_enforced);
        assert!(caps.net_empty_enforced);
        assert_eq!(caps.fs_enforced, caps.landlock_abi >= 1);
        assert_eq!(caps.net_port_enforced, caps.landlock_abi >= 4);
    }
}
