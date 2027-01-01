//! 进程外加载器（`proc` / `exec`）操作系统级沙箱探测、策略生成与实施（ADR-007 全三平台：Linux + macOS + Windows）。
//!
//! - **Linux（M5）**：`PR_SET_NO_NEW_PRIVS` + Landlock（`fs.read` / `fs.write` 路径白名单、`EXECUTE` 可执行程序白名单、
//!   ABI v4+ TCP 出站端口白名单与全禁入站绑定）+ Seccomp-BPF（禁派生子进程但放行 `CLONE_THREAD` 线程创建，
//!   并在未授权 `net` 时禁建 `AF_INET`/`AF_INET6` 套接字）。
//! - **macOS（M5）**：抽象 [`MacOsSandboxDriver`] 接口与 `sandbox-exec` 后端，按生效权限动态生成 SBPL 策略。
//! - **Windows（M6）**：AppContainer（按路径授予显式 DACL 强制隔离 `fs.*`，无网络 capability 时强制禁网；
//!   非空 `net` 时整体放行客户端出站网络并发出 `windows-proc-net-coarse-allow` 警告审计）+
//!   Job Object（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` 防孤儿进程、未授权 `process.spawn` 时设 `ActiveProcessLimit = 1` 强制禁建子进程、并施加 UI 桌面剪贴板隔离）。
//! - **能力探测与回退审计**：启动/装入时探测当前平台沙箱能力；若能力不足，按宿主回退策略降级并发出
//!   `[audit:dangerous-option]` 审计事件，或当插件/宿主声明强制要求沙箱时直接拒绝启动。

use std::collections::{BTreeMap, BTreeSet};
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
    pub windows_job_available: bool,
    pub windows_appcontainer_available: bool,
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
            windows_job_available: false,
            windows_appcontainer_available: false,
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
            windows_job_available: false,
            windows_appcontainer_available: false,
        }
    }
    #[cfg(target_os = "windows")]
    {
        let (job_ok, appcontainer_ok) = windows_impl::probe_windows_sandbox();
        PlatformSandboxCaps {
            platform: "windows",
            fs_enforced: appcontainer_ok,
            process_spawn_enforced: job_ok,
            // ADR-007：Windows 网络只能整体允许或禁止，不能按主机/端口细粒度限制
            net_port_enforced: false,
            net_empty_enforced: appcontainer_ok,
            landlock_abi: 0,
            seccomp_available: false,
            macos_sandbox_exec: None,
            windows_job_available: job_ok,
            windows_appcontainer_available: appcontainer_ok,
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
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
            windows_job_available: false,
            windows_appcontainer_available: false,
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

    let apply_partial = caps.fs_enforced
        || caps.process_spawn_enforced
        || caps.macos_sandbox_exec.is_some()
        || caps.windows_appcontainer_available
        || caps.windows_job_available;
    let audit_msg = if caps.platform == "windows"
        && caps.fs_enforced
        && caps.process_spawn_enforced
        && has_non_empty_net
    {
        format!(
            "windows-proc-net-coarse-allow plugin={plugin_id} platform=windows degraded=[{missing_desc}] partial_enforced={apply_partial}"
        )
    } else {
        format!(
            "proc-sandbox-fallback plugin={plugin_id} platform={} degraded=[{missing_desc}] partial_enforced={apply_partial}",
            caps.platform
        )
    };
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
    // SBPL 按真实路径匹配。仅展开 macOS 固定系统别名，避免跟随插件可控的软链。
    if path.starts_with("/var") || path.starts_with("/tmp") {
        return sbpl_escape_str(&format!("/private{s}"));
    }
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
        // macOS 27 的 dyld 在加载宿主前打开根目录。精确匹配目录本身，不授权任何子路径。
        r#"(allow file-read-data (literal "/"))"#.into(),
        // 路径解析需要读取系统别名本身的元数据，子路径仍按下方白名单匹配。
        r#"(allow file-read-metadata (literal "/var"))"#.into(),
        r#"(allow file-read-metadata (literal "/tmp"))"#.into(),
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
        // 仅通配主机需要远端名称解析，本机授权不开放外部 DNS。
        if spec.net.iter().any(|rule| rule.host == "*") {
            lines.push(
                "(allow network-outbound (literal \"/private/var/run/mDNSResponder\"))".to_string(),
            );
            lines.push("(allow network-outbound (remote udp \"*:53\"))".to_string());
        }
        for rule in &spec.net {
            let port_part = match rule.port {
                Some(p) => p.to_string(),
                None => "*".to_string(),
            };
            let host_part = match rule.host.as_str() {
                host @ ("*" | "localhost") => host,
                _ => {
                    return Err(ProcLoadError::new(
                        status::PERMISSION_DENIED,
                        "macOS 沙箱无法精确表示该网络主机，仅支持 localhost 或显式通配主机",
                    ));
                }
            };
            let endpoint = sbpl_escape_str(&format!("{host_part}:{port_part}"))?;
            lines.push(format!("(allow network-outbound (remote tcp {endpoint}))"));
        }
    }

    Ok(lines.join("\n"))
}

// ---------------------------------------------------------------------------
// Windows AppContainer + Job Object 策略模型与生成器（ADR-007 第二阶段，跨平台可单测）
// ---------------------------------------------------------------------------

/// Windows AppContainer 出站客户端网络 Well-Known Capability SID（`internetClient`）。
pub const WIN_CAP_INTERNET_CLIENT: &str = "S-1-15-3-1";
/// Windows AppContainer 局域网/内网访问 Well-Known Capability SID（`privateNetworkClientServer`）。
pub const WIN_CAP_PRIVATE_NETWORK: &str = "S-1-15-3-3";

/// Windows Job Object 默认 UI 隔离掩码（隔离剪贴板、桌面切换、全局原子表、显示与系统参数、关机权限）。
pub const WIN_JOB_UI_RESTRICTIONS_ALL: u32 = 0x0000_00FF;

/// Windows 文件/目录显式 DACL 授予级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum WindowsDaclAccess {
    /// 只读与可执行（`GENERIC_READ | GENERIC_EXECUTE`）。
    ReadExecute,
    /// 完全读写与修改（`GENERIC_ALL`）。
    ReadWriteModify,
}

/// 单条目标路径对 AppContainer SID 的显式 DACL 规则。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsDaclRule {
    pub path: PathBuf,
    pub access: WindowsDaclAccess,
}

/// 跨平台可检验的 Windows `proc` 沙箱执行计划（AppContainer + Job Object）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsSandboxPlan {
    /// AppContainer 容器唯一名称（满足 Win32 `<= 64` 字符及合法字符集约束）。
    pub container_name: String,
    /// AppContainer 显示名称。
    pub display_name: String,
    /// 按最小权限去重合并后的路径 DACL 授予表（同路径读写优先于只读）。
    pub dacl_rules: Vec<WindowsDaclRule>,
    /// 附加的 AppContainer Capability SID 列表：空 `net` 时为空（OS 级完全禁网），非空 `net` 时附加客户端出站能力。
    pub capability_sids: Vec<&'static str>,
    /// 当非空 `net` 触发粗粒度整体放行时，附带 ADR-007 规定的警告说明。
    pub net_coarse_allow_warning: Option<String>,
    /// Job Object 关闭时自动终止关联进程树（防孤儿进程）。
    pub job_kill_on_close: bool,
    /// Job Object 最大活跃进程数限制：未授予任何 `process.spawn` 时设为 `Some(1)` 阻止 `CreateProcess`。
    pub job_active_process_limit: Option<u32>,
    /// Job Object 基础 UI 隔离标志位。
    pub job_ui_restrictions: u32,
}

fn fnv1a_64_pair(a: &str, b: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in a.as_bytes().iter().chain([&0xff]).chain(b.as_bytes()) {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn validate_windows_path(path: &Path, field: &str) -> Result<(), ProcLoadError> {
    let s = path.to_str().ok_or_else(|| {
        ProcLoadError::new(
            status::INVALID_ARGUMENT,
            format!("Windows 沙箱路径 `{field}` 不是合法 UTF-8"),
        )
    })?;
    if s.is_empty() || s.chars().any(|c| c.is_control()) {
        return Err(ProcLoadError::new(
            status::INVALID_ARGUMENT,
            format!("Windows 沙箱路径 `{field}` 不能为空或包含控制字符"),
        ));
    }
    Ok(())
}

/// 根据生效 [`SandboxSpec`] 生成确定性的 Windows AppContainer + Job Object 执行计划（ADR-007 第二阶段）。
pub fn generate_windows_sandbox_plan(
    plugin_id: &str,
    spec: &SandboxSpec,
) -> Result<WindowsSandboxPlan, ProcLoadError> {
    validate_windows_path(&spec.artifact_path, "artifact_path")?;
    let digest = fnv1a_64_pair(plugin_id, &spec.artifact_path.to_string_lossy());
    let short_prefix: String = plugin_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
        .take(24)
        .collect();
    let container_name = if short_prefix.is_empty() {
        format!("zpf.proc.{digest:016x}")
    } else {
        format!(
            "zpf.proc.{}.{digest:016x}",
            short_prefix.to_ascii_lowercase()
        )
    };

    let mut rule_map: BTreeMap<PathBuf, WindowsDaclAccess> = BTreeMap::new();
    let mut upsert_rule = |p: &Path, access: WindowsDaclAccess| {
        let entry = rule_map
            .entry(p.to_path_buf())
            .or_insert(WindowsDaclAccess::ReadExecute);
        if access > *entry {
            *entry = access;
        }
    };

    upsert_rule(&spec.artifact_path, WindowsDaclAccess::ReadExecute);
    if let Some(hb) = &spec.host_bin {
        validate_windows_path(hb, "host_bin")?;
        upsert_rule(hb, WindowsDaclAccess::ReadExecute);
    }
    for ro in &spec.fs_read {
        validate_windows_path(ro, "fs.read")?;
        upsert_rule(ro, WindowsDaclAccess::ReadExecute);
    }
    for bin in &spec.process_spawn_bins {
        validate_windows_path(bin, "process.spawn")?;
        upsert_rule(bin, WindowsDaclAccess::ReadExecute);
    }
    for rw in &spec.fs_write {
        validate_windows_path(rw, "fs.write")?;
        upsert_rule(rw, WindowsDaclAccess::ReadWriteModify);
    }

    let dacl_rules = rule_map
        .into_iter()
        .map(|(path, access)| WindowsDaclRule { path, access })
        .collect();

    let (capability_sids, net_coarse_allow_warning) = if spec.net.is_empty() {
        (Vec::new(), None)
    } else {
        let endpoints: Vec<String> = spec
            .net
            .iter()
            .map(|r| match r.port {
                Some(p) => format!("{}:{p}", r.host),
                None => format!("{}:*", r.host),
            })
            .collect();
        let warn = format!(
            "windows-proc-net-coarse-allow plugin={plugin_id} requested=[{}] action=allow-all-outbound",
            endpoints.join(",")
        );
        (
            vec![WIN_CAP_INTERNET_CLIENT, WIN_CAP_PRIVATE_NETWORK],
            Some(warn),
        )
    };

    let job_active_process_limit =
        if !spec.allow_any_process_spawn && spec.process_spawn_bins.is_empty() {
            Some(1)
        } else {
            None
        };

    Ok(WindowsSandboxPlan {
        display_name: format!("ZPF Proc Sandbox ({container_name})"),
        container_name,
        dacl_rules,
        capability_sids,
        net_coarse_allow_warning,
        job_kill_on_close: true,
        job_active_process_limit,
        job_ui_restrictions: WIN_JOB_UI_RESTRICTIONS_ALL,
    })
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

// ---------------------------------------------------------------------------
// Windows 原生 AppContainer + DACL + Job Object 实施模块（ADR-007 第二阶段）
// ---------------------------------------------------------------------------

#[cfg(target_os = "windows")]
#[allow(non_camel_case_types)]
pub mod windows_impl {
    use std::ffi::{c_void, OsStr, OsString};
    use std::mem::{size_of, size_of_val};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::RawHandle;
    use std::path::Path;
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Mutex;

    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
    use zpf_abi::status;

    use super::{
        generate_windows_sandbox_plan, SandboxSpec, WindowsDaclAccess, WindowsSandboxPlan,
    };
    use crate::options::ProcLoadError;

    type HANDLE = *mut c_void;
    type BOOL = i32;
    type WORD = u16;
    type DWORD = u32;
    type HRESULT = i32;
    type PSID = *mut c_void;
    type PACL = *mut c_void;
    type PSECURITY_DESCRIPTOR = *mut c_void;
    type LPCWSTR = *const u16;
    type LPWSTR = *mut u16;
    type LPBYTE = *mut u8;
    type LPPROC_THREAD_ATTRIBUTE_LIST = *mut c_void;

    const ERROR_SUCCESS: DWORD = 0;
    const ERROR_INSUFFICIENT_BUFFER: DWORD = 122;
    const HRESULT_ALREADY_EXISTS: HRESULT = -2_147_024_713; // 0x800700B7 (ERROR_ALREADY_EXISTS)
    const INVALID_HANDLE_VALUE: HANDLE = -1isize as HANDLE;

    const JOB_OBJECT_BASIC_UI_RESTRICTIONS_CLASS: i32 = 4;
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: i32 = 9;
    const JOB_OBJECT_LIMIT_ACTIVE_PROCESS: DWORD = 0x0000_0008;
    const JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION: DWORD = 0x0000_0400;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: DWORD = 0x0000_2000;

    const SE_FILE_OBJECT: i32 = 1;
    const SE_KERNEL_OBJECT: i32 = 6;
    const DACL_SECURITY_INFORMATION: DWORD = 0x0000_0004;
    const GRANT_ACCESS: i32 = 1;
    const NO_INHERITANCE: DWORD = 0x0;
    const OBJECT_AND_CONTAINER_INHERIT: DWORD = 0x3; // OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
    const TRUSTEE_IS_SID: i32 = 0;
    const TRUSTEE_IS_UNKNOWN: i32 = 0;
    const GENERIC_ALL_MASK: DWORD = 0x1000_0000;
    const GENERIC_READ_MASK: DWORD = 0x8000_0000;
    const GENERIC_WRITE_MASK: DWORD = 0x4000_0000;
    const GENERIC_READ_EXECUTE_MASK: DWORD = 0xA000_0000; // GENERIC_READ | GENERIC_EXECUTE
    const GENERIC_READ_WRITE_MASK: DWORD = 0xC000_0000; // GENERIC_READ | GENERIC_WRITE
    const SE_GROUP_ENABLED: DWORD = 0x0000_0004;

    const FILE_SHARE_READ_WRITE: DWORD = 0x0000_0001 | 0x0000_0002;
    const OPEN_EXISTING: DWORD = 3;
    const FILE_ATTRIBUTE_NORMAL: DWORD = 0x0000_0080;

    const STARTF_USESTDHANDLES: DWORD = 0x0000_0100;
    const CREATE_SUSPENDED: DWORD = 0x0000_0004;
    const CREATE_UNICODE_ENVIRONMENT: DWORD = 0x0000_0400;
    const EXTENDED_STARTUPINFO_PRESENT: DWORD = 0x0008_0000;
    const CREATE_NO_WINDOW: DWORD = 0x0800_0000;

    const WAIT_OBJECT_0: DWORD = 0;
    const INFINITE: DWORD = 0xFFFF_FFFF;
    const STILL_ACTIVE: DWORD = 259;

    /// `ProcThreadAttributeValue(ProcThreadAttributeHandleList=2, FALSE, TRUE, FALSE)`
    const PROC_THREAD_ATTRIBUTE_HANDLE_LIST: usize = 0x0002_0002;
    /// `ProcThreadAttributeValue(ProcThreadAttributeSecurityCapabilities=9, FALSE, TRUE, FALSE)`
    const PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES: usize = 0x0002_0009;

    static NEXT_STDIO_PIPE_SEQ: AtomicU64 = AtomicU64::new(1);
    /// 串行化带继承句柄表的 `CreateProcessW` 临界区，避免并发子进程启动时意外继承其他线程的句柄。
    static CREATE_PROCESS_LOCK: Mutex<()> = Mutex::new(());

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct JOBOBJECT_BASIC_LIMIT_INFORMATION {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: DWORD,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: DWORD,
        affinity: usize,
        priority_class: DWORD,
        scheduling_class: DWORD,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct IO_COUNTERS {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
        basic_limit_information: JOBOBJECT_BASIC_LIMIT_INFORMATION,
        io_counters: IO_COUNTERS,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct JOBOBJECT_BASIC_UI_RESTRICTIONS {
        ui_restrictions_class: DWORD,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SID_AND_ATTRIBUTES {
        sid: PSID,
        attributes: DWORD,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct SECURITY_CAPABILITIES {
        app_container_sid: PSID,
        capabilities: *mut SID_AND_ATTRIBUTES,
        capability_count: DWORD,
        reserved: DWORD,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SECURITY_ATTRIBUTES {
        n_length: DWORD,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: BOOL,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct STARTUPINFOW {
        cb: DWORD,
        lp_reserved: LPWSTR,
        lp_desktop: LPWSTR,
        lp_title: LPWSTR,
        dw_x: DWORD,
        dw_y: DWORD,
        dw_x_size: DWORD,
        dw_y_size: DWORD,
        dw_x_count_chars: DWORD,
        dw_y_count_chars: DWORD,
        dw_fill_attribute: DWORD,
        dw_flags: DWORD,
        w_show_window: WORD,
        cb_reserved2: WORD,
        lp_reserved2: LPBYTE,
        h_std_input: HANDLE,
        h_std_output: HANDLE,
        h_std_error: HANDLE,
    }

    #[repr(C)]
    struct STARTUPINFOEXW {
        startup_info: STARTUPINFOW,
        lp_attribute_list: LPPROC_THREAD_ATTRIBUTE_LIST,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct PROCESS_INFORMATION {
        h_process: HANDLE,
        h_thread: HANDLE,
        dw_process_id: DWORD,
        dw_thread_id: DWORD,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct TRUSTEE_W {
        p_multiple_trustee: *mut TRUSTEE_W,
        multiple_trustee_operation: i32,
        trustee_form: i32,
        trustee_type: i32,
        ptstr_name: LPWSTR,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct EXPLICIT_ACCESS_W {
        grf_access_permissions: DWORD,
        grf_access_mode: i32,
        grf_inheritance: DWORD,
        trustee: TRUSTEE_W,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(lp_job_attributes: *mut c_void, lp_name: LPCWSTR) -> HANDLE;
        fn SetInformationJobObject(
            h_job: HANDLE,
            job_object_info_class: i32,
            lp_job_object_info: *const c_void,
            cb_job_object_info_length: DWORD,
        ) -> BOOL;
        fn AssignProcessToJobObject(h_job: HANDLE, h_process: HANDLE) -> BOOL;
        fn CloseHandle(h_object: HANDLE) -> BOOL;
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
        fn GetLastError() -> DWORD;
        fn InitializeProcThreadAttributeList(
            lp_attribute_list: LPPROC_THREAD_ATTRIBUTE_LIST,
            dw_attribute_count: DWORD,
            dw_flags: DWORD,
            lp_size: *mut usize,
        ) -> BOOL;
        fn UpdateProcThreadAttribute(
            lp_attribute_list: LPPROC_THREAD_ATTRIBUTE_LIST,
            dw_flags: DWORD,
            attribute: usize,
            lp_value: *const c_void,
            cb_size: usize,
            lp_previous_value: *mut c_void,
            lp_return_size: *mut usize,
        ) -> BOOL;
        fn DeleteProcThreadAttributeList(lp_attribute_list: LPPROC_THREAD_ATTRIBUTE_LIST);
        fn CreateFileW(
            lp_file_name: LPCWSTR,
            dw_desired_access: DWORD,
            dw_share_mode: DWORD,
            lp_security_attributes: *const SECURITY_ATTRIBUTES,
            dw_creation_disposition: DWORD,
            dw_flags_and_attributes: DWORD,
            h_template_file: HANDLE,
        ) -> HANDLE;
        fn CreateProcessW(
            lp_application_name: LPCWSTR,
            lp_command_line: LPWSTR,
            lp_process_attributes: *const SECURITY_ATTRIBUTES,
            lp_thread_attributes: *const SECURITY_ATTRIBUTES,
            b_inherit_handles: BOOL,
            dw_creation_flags: DWORD,
            lp_environment: *const c_void,
            lp_current_directory: LPCWSTR,
            lp_startup_info: *const STARTUPINFOW,
            lp_process_information: *mut PROCESS_INFORMATION,
        ) -> BOOL;
        fn ResumeThread(h_thread: HANDLE) -> DWORD;
        fn TerminateProcess(h_process: HANDLE, u_exit_code: u32) -> BOOL;
        fn WaitForSingleObject(h_handle: HANDLE, dw_milliseconds: DWORD) -> DWORD;
        fn GetExitCodeProcess(h_process: HANDLE, lp_exit_code: *mut DWORD) -> BOOL;
    }

    #[link(name = "userenv")]
    extern "system" {
        fn CreateAppContainerProfile(
            psz_app_container_name: LPCWSTR,
            psz_display_name: LPCWSTR,
            psz_description: LPCWSTR,
            p_capabilities: *mut SID_AND_ATTRIBUTES,
            dw_capability_count: DWORD,
            pp_sid_app_container_sid: *mut PSID,
        ) -> HRESULT;
        fn DeriveAppContainerSidFromAppContainerName(
            psz_app_container_name: LPCWSTR,
            ppsid_app_container_sid: *mut PSID,
        ) -> HRESULT;
        fn DeleteAppContainerProfile(psz_app_container_name: LPCWSTR) -> HRESULT;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn FreeSid(p_sid: PSID) -> *mut c_void;
        fn ConvertStringSidToSidW(string_sid: LPCWSTR, sid: *mut PSID) -> BOOL;
        fn GetNamedSecurityInfoW(
            p_object_name: LPCWSTR,
            object_type: i32,
            security_info: DWORD,
            ppsid_owner: *mut PSID,
            ppsid_group: *mut PSID,
            pp_dacl: *mut PACL,
            pp_sacl: *mut PACL,
            pp_security_descriptor: *mut PSECURITY_DESCRIPTOR,
        ) -> DWORD;
        fn SetEntriesInAclW(
            c_count_of_explicit_entries: DWORD,
            p_list_of_explicit_entries: *const EXPLICIT_ACCESS_W,
            old_acl: PACL,
            new_acl: *mut PACL,
        ) -> DWORD;
        fn SetNamedSecurityInfoW(
            p_object_name: LPWSTR,
            object_type: i32,
            security_info: DWORD,
            psid_owner: PSID,
            psid_group: PSID,
            p_dacl: PACL,
            p_sacl: PACL,
        ) -> DWORD;
        fn GetSecurityInfo(
            handle: HANDLE,
            object_type: i32,
            security_info: DWORD,
            ppsid_owner: *mut PSID,
            ppsid_group: *mut PSID,
            pp_dacl: *mut PACL,
            pp_sacl: *mut PACL,
            pp_security_descriptor: *mut PSECURITY_DESCRIPTOR,
        ) -> DWORD;
        fn SetSecurityInfo(
            handle: HANDLE,
            object_type: i32,
            security_info: DWORD,
            psid_owner: PSID,
            psid_group: PSID,
            p_dacl: PACL,
            p_sacl: PACL,
        ) -> DWORD;
    }

    fn to_wide_nul(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn path_to_wide_nul(p: &Path) -> Vec<u16> {
        p.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    /// 探测当前 Windows 环境的 Job Object 与 AppContainer 可用性。
    pub fn probe_windows_sandbox() -> (bool, bool) {
        let job_ok = unsafe {
            let h = CreateJobObjectW(null_mut(), null());
            if h.is_null() {
                false
            } else {
                let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
                info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                let ok = SetInformationJobObject(
                    h,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    std::ptr::from_ref(&info).cast(),
                    size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as DWORD,
                ) != 0;
                CloseHandle(h);
                ok
            }
        };

        if std::env::var_os("ZPF_WINDOWS_APPCONTAINER")
            .is_some_and(|v| v == "0" || v.eq_ignore_ascii_case("false"))
        {
            return (job_ok, false);
        }

        let probe_name = format!("zpf.proc.probe.{}", std::process::id());
        let w_name = to_wide_nul(&probe_name);
        let w_disp = to_wide_nul("ZPF Probe AppContainer");
        let appcontainer_ok = unsafe {
            let mut sid: PSID = null_mut();
            let hr = CreateAppContainerProfile(
                w_name.as_ptr(),
                w_disp.as_ptr(),
                w_disp.as_ptr(),
                null_mut(),
                0,
                &mut sid,
            );
            if hr == 0 {
                if !sid.is_null() {
                    FreeSid(sid);
                }
                let _ = DeleteAppContainerProfile(w_name.as_ptr());
                true
            } else if hr == HRESULT_ALREADY_EXISTS {
                let hr2 = DeriveAppContainerSidFromAppContainerName(w_name.as_ptr(), &mut sid);
                if !sid.is_null() {
                    FreeSid(sid);
                }
                hr2 == 0
            } else {
                false
            }
        };

        (job_ok, appcontainer_ok)
    }

    /// 受管 Win32 Job Object 句柄：随 `ManagedChild` 存活，确保进程数上限与孤儿进程强杀生效。
    #[derive(Debug)]
    pub struct WindowsJobGuard {
        handle: HANDLE,
    }
    unsafe impl Send for WindowsJobGuard {}
    unsafe impl Sync for WindowsJobGuard {}

    impl Drop for WindowsJobGuard {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                unsafe {
                    CloseHandle(self.handle);
                }
            }
        }
    }

    /// 创建配置完毕的 Job Object 并将子进程句柄加入其中。
    pub fn attach_child_to_job_object(
        plan: &WindowsSandboxPlan,
        child_handle: RawHandle,
    ) -> Result<WindowsJobGuard, ProcLoadError> {
        if child_handle.is_null() {
            return Err(ProcLoadError::new(
                status::INTERNAL,
                "子进程句柄为空，无法绑定 Windows Job Object",
            ));
        }
        let job = unsafe { CreateJobObjectW(null_mut(), null()) };
        if job.is_null() {
            return Err(ProcLoadError::new(
                status::INTERNAL,
                format!("CreateJobObjectW 失败 (err={})", unsafe {
                    GetLastError()
                }),
            ));
        }
        let guard = WindowsJobGuard { handle: job };

        let mut ext = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        let mut flags = JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
        if plan.job_kill_on_close {
            flags |= JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        }
        if let Some(limit) = plan.job_active_process_limit {
            flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
            ext.basic_limit_information.active_process_limit = limit;
        }
        ext.basic_limit_information.limit_flags = flags;

        let ok_ext = unsafe {
            SetInformationJobObject(
                guard.handle,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                std::ptr::from_ref(&ext).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as DWORD,
            )
        };
        if ok_ext == 0 {
            return Err(ProcLoadError::new(
                status::INTERNAL,
                format!(
                    "SetInformationJobObject(ExtendedLimit) 失败 (err={})",
                    unsafe { GetLastError() }
                ),
            ));
        }

        if plan.job_ui_restrictions != 0 {
            let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
                ui_restrictions_class: plan.job_ui_restrictions,
            };
            let _ = unsafe {
                SetInformationJobObject(
                    guard.handle,
                    JOB_OBJECT_BASIC_UI_RESTRICTIONS_CLASS,
                    std::ptr::from_ref(&ui).cast(),
                    size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as DWORD,
                )
            };
        }

        let assigned = unsafe { AssignProcessToJobObject(guard.handle, child_handle.cast()) };
        if assigned == 0 {
            return Err(ProcLoadError::new(
                status::INTERNAL,
                format!("AssignProcessToJobObject 失败 (err={})", unsafe {
                    GetLastError()
                }),
            ));
        }

        Ok(guard)
    }

    /// 维持 AppContainer SID 与 Capability SIDs 内存存活直到 `Command::spawn()` 完成的上下文守卫。
    pub struct WindowsAppContainerContext {
        pub plan: WindowsSandboxPlan,
        app_sid: PSID,
        cap_sids: Vec<PSID>,
        cap_attrs: Vec<SID_AND_ATTRIBUTES>,
    }
    unsafe impl Send for WindowsAppContainerContext {}
    unsafe impl Sync for WindowsAppContainerContext {}

    impl Drop for WindowsAppContainerContext {
        fn drop(&mut self) {
            unsafe {
                if !self.app_sid.is_null() {
                    FreeSid(self.app_sid);
                }
                for sid in self.cap_sids.drain(..) {
                    if !sid.is_null() {
                        LocalFree(sid);
                    }
                }
            }
        }
    }

    /// 通过 Win32 `CreateProcessW` + `STARTUPINFOEXW` 启动 AppContainer 子进程的请求描述。
    pub struct WindowsSpawnRequest<'a> {
        pub program: &'a Path,
        pub args: &'a [OsString],
        pub envs: &'a [(String, OsString)],
        pub current_dir: &'a Path,
        pub pipe_stdin: bool,
        pub attach_job: bool,
        pub err_label: &'a str,
    }

    /// 通过 Win32 `CreateProcessW` + `STARTUPINFOEXW` 在 AppContainer 中启动的子进程句柄。
    pub struct WindowsSpawnedProcess {
        pid: u32,
        handle: HANDLE,
    }
    unsafe impl Send for WindowsSpawnedProcess {}
    unsafe impl Sync for WindowsSpawnedProcess {}

    impl Drop for WindowsSpawnedProcess {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                unsafe {
                    CloseHandle(self.handle);
                }
                self.handle = null_mut();
            }
        }
    }

    impl WindowsSpawnedProcess {
        pub fn id(&self) -> u32 {
            self.pid
        }

        pub async fn wait(&mut self) -> std::io::Result<u32> {
            let raw = self.handle as usize;
            tokio::task::spawn_blocking(move || {
                let h = raw as HANDLE;
                let wait_rc = unsafe { WaitForSingleObject(h, INFINITE) };
                if wait_rc != WAIT_OBJECT_0 {
                    return Err(std::io::Error::last_os_error());
                }
                let mut code: DWORD = 0;
                if unsafe { GetExitCodeProcess(h, &mut code) } == 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(code)
            })
            .await
            .map_err(std::io::Error::other)?
        }

        pub fn start_kill(&mut self) -> std::io::Result<()> {
            if self.handle.is_null() {
                return Ok(());
            }
            let ok = unsafe { TerminateProcess(self.handle, 1) };
            if ok == 0 {
                // 若进程已退出，`TerminateProcess` 可能返回 ERROR_ACCESS_DENIED，先确认是否已退出。
                let mut code: DWORD = STILL_ACTIVE;
                if unsafe { GetExitCodeProcess(self.handle, &mut code) } != 0
                    && code != STILL_ACTIVE
                {
                    return Ok(());
                }
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        }

        pub async fn kill(&mut self) -> std::io::Result<()> {
            self.start_kill()?;
            let _ = self.wait().await?;
            Ok(())
        }

        pub fn try_wait(&mut self) -> std::io::Result<Option<u32>> {
            if self.handle.is_null() {
                return Ok(Some(0));
            }
            let mut code: DWORD = STILL_ACTIVE;
            if unsafe { GetExitCodeProcess(self.handle, &mut code) } == 0 {
                return Err(std::io::Error::last_os_error());
            }
            if code == STILL_ACTIVE {
                Ok(None)
            } else {
                Ok(Some(code))
            }
        }
    }

    /// AppContainer 子进程启动结果：受管进程句柄、异步 stdio 命名管道与可选 Job Object 守卫。
    pub struct WindowsSpawnedIo {
        pub process: WindowsSpawnedProcess,
        pub stdin: Option<NamedPipeServer>,
        pub stdout: NamedPipeServer,
        pub stderr: NamedPipeServer,
        pub job_guard: Option<WindowsJobGuard>,
    }

    struct OwnedWinHandle(HANDLE);

    impl OwnedWinHandle {
        fn raw(&self) -> HANDLE {
            self.0
        }
    }

    impl Drop for OwnedWinHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    CloseHandle(self.0);
                }
                self.0 = null_mut();
            }
        }
    }

    struct ProcThreadAttrList {
        buf: Vec<u64>,
        initialized: bool,
    }

    impl ProcThreadAttrList {
        fn new(attr_count: DWORD) -> Result<Self, ProcLoadError> {
            let mut size: usize = 0;
            unsafe {
                InitializeProcThreadAttributeList(null_mut(), attr_count, 0, &mut size);
            }
            let err = unsafe { GetLastError() };
            if size == 0 || err != ERROR_INSUFFICIENT_BUFFER {
                return Err(ProcLoadError::new(
                    status::INTERNAL,
                    format!("InitializeProcThreadAttributeList 查询尺寸失败 (err={err})"),
                ));
            }
            let words = size.div_ceil(size_of::<u64>());
            let mut buf = vec![0u64; words];
            let ok = unsafe {
                InitializeProcThreadAttributeList(
                    buf.as_mut_ptr().cast(),
                    attr_count,
                    0,
                    &mut size,
                )
            };
            if ok == 0 {
                return Err(ProcLoadError::new(
                    status::INTERNAL,
                    format!(
                        "InitializeProcThreadAttributeList 初始化失败 (err={})",
                        unsafe { GetLastError() }
                    ),
                ));
            }
            Ok(Self {
                buf,
                initialized: true,
            })
        }

        fn as_mut_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
            self.buf.as_mut_ptr().cast()
        }

        unsafe fn update(
            &mut self,
            attribute: usize,
            value: *const c_void,
            size: usize,
        ) -> Result<(), ProcLoadError> {
            let ok = UpdateProcThreadAttribute(
                self.as_mut_ptr(),
                0,
                attribute,
                value,
                size,
                null_mut(),
                null_mut(),
            );
            if ok == 0 {
                return Err(ProcLoadError::new(
                    status::INTERNAL,
                    format!("UpdateProcThreadAttribute({attribute:#x}) 失败 (err={})", GetLastError()),
                ));
            }
            Ok(())
        }
    }

    impl Drop for ProcThreadAttrList {
        fn drop(&mut self) {
            if self.initialized {
                unsafe {
                    DeleteProcThreadAttributeList(self.as_mut_ptr());
                }
                self.initialized = false;
            }
        }
    }

    fn create_stdio_pipe(for_stdin: bool) -> Result<(NamedPipeServer, OwnedWinHandle), ProcLoadError> {
        let seq = NEXT_STDIO_PIPE_SEQ.fetch_add(1, Ordering::Relaxed);
        let pipe_name = format!(r"\\.\pipe\zpf-stdio-{}-{seq}", std::process::id());
        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(true)
            .max_instances(1)
            .reject_remote_clients(true);
        if for_stdin {
            opts.access_inbound(false).access_outbound(true);
        } else {
            opts.access_inbound(true).access_outbound(false);
        }
        let server = opts.create(&pipe_name).map_err(|e| {
            ProcLoadError::new(status::INTERNAL, format!("创建 stdio 命名管道失败: {e}"))
        })?;

        let w_name = to_wide_nul(&pipe_name);
        let sa = SECURITY_ATTRIBUTES {
            n_length: size_of::<SECURITY_ATTRIBUTES>() as DWORD,
            lp_security_descriptor: null_mut(),
            b_inherit_handle: 1,
        };
        let access = if for_stdin {
            GENERIC_READ_MASK
        } else {
            GENERIC_WRITE_MASK
        };
        let client = unsafe {
            CreateFileW(
                w_name.as_ptr(),
                access,
                0,
                &sa,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        if client == INVALID_HANDLE_VALUE || client.is_null() {
            return Err(ProcLoadError::new(
                status::INTERNAL,
                format!(
                    "打开 stdio 管道客户端句柄失败 (err={})",
                    unsafe { GetLastError() }
                ),
            ));
        }
        Ok((server, OwnedWinHandle(client)))
    }

    fn open_nul_inheritable(access: DWORD) -> Result<OwnedWinHandle, ProcLoadError> {
        let w_nul = to_wide_nul("NUL");
        let sa = SECURITY_ATTRIBUTES {
            n_length: size_of::<SECURITY_ATTRIBUTES>() as DWORD,
            lp_security_descriptor: null_mut(),
            b_inherit_handle: 1,
        };
        let h = unsafe {
            CreateFileW(
                w_nul.as_ptr(),
                access,
                FILE_SHARE_READ_WRITE,
                &sa,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE || h.is_null() {
            return Err(ProcLoadError::new(
                status::INTERNAL,
                format!("打开 NUL 句柄失败 (err={})", unsafe { GetLastError() }),
            ));
        }
        Ok(OwnedWinHandle(h))
    }

    fn append_windows_arg(cmdline: &mut Vec<u16>, arg: &OsStr) {
        let units: Vec<u16> = arg.encode_wide().collect();
        let needs_quote = units.is_empty()
            || units
                .iter()
                .any(|&u| u == b' ' as u16 || u == b'\t' as u16 || u == b'"' as u16);
        if !needs_quote {
            cmdline.extend_from_slice(&units);
            return;
        }
        cmdline.push(b'"' as u16);
        let mut backslashes: usize = 0;
        for &u in &units {
            if u == b'\\' as u16 {
                backslashes += 1;
            } else if u == b'"' as u16 {
                for _ in 0..(backslashes * 2 + 1) {
                    cmdline.push(b'\\' as u16);
                }
                cmdline.push(b'"' as u16);
                backslashes = 0;
            } else {
                for _ in 0..backslashes {
                    cmdline.push(b'\\' as u16);
                }
                backslashes = 0;
                cmdline.push(u);
            }
        }
        for _ in 0..(backslashes * 2) {
            cmdline.push(b'\\' as u16);
        }
        cmdline.push(b'"' as u16);
    }

    fn build_windows_cmdline(program: &Path, args: &[OsString]) -> Vec<u16> {
        let mut cmdline = Vec::new();
        append_windows_arg(&mut cmdline, program.as_os_str());
        for arg in args {
            cmdline.push(b' ' as u16);
            append_windows_arg(&mut cmdline, arg.as_os_str());
        }
        cmdline.push(0);
        cmdline
    }

    fn build_windows_env_block(envs: &[(String, OsString)]) -> Vec<u16> {
        let mut sorted: Vec<(&str, &OsStr)> = envs
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_os_str()))
            .collect();
        sorted.sort_by(|a, b| a.0.to_ascii_uppercase().cmp(&b.0.to_ascii_uppercase()));
        let mut block = Vec::new();
        for (k, v) in sorted {
            block.extend(k.encode_utf16());
            block.push(b'=' as u16);
            block.extend(v.encode_wide());
            block.push(0);
        }
        if block.is_empty() {
            block.push(0);
        }
        block.push(0);
        block
    }

    fn strip_verbatim_drive_prefix(path: &Path) -> Vec<u16> {
        let units: Vec<u16> = path.as_os_str().encode_wide().collect();
        // `CreateProcessW` 的 `lpCurrentDirectory` 对 `\\?\C:\...` 逐字前缀兼容性较差，常规盘符路径剥离前缀。
        let slice = if units.len() >= 6
            && units[0] == b'\\' as u16
            && units[1] == b'\\' as u16
            && units[2] == b'?' as u16
            && units[3] == b'\\' as u16
            && units[5] == b':' as u16
        {
            &units[4..]
        } else {
            &units[..]
        };
        let mut out = Vec::with_capacity(slice.len() + 1);
        out.extend_from_slice(slice);
        out.push(0);
        out
    }

    impl WindowsAppContainerContext {
        /// 直接通过 Win32 `CreateProcessW` + `STARTUPINFOEXW` 在 AppContainer 中启动受限子进程，
        /// 规避 stable Rust 缺少 `CommandExt::raw_attribute` 的限制。
        pub async fn spawn_process(
            &mut self,
            req: &WindowsSpawnRequest<'_>,
        ) -> Result<WindowsSpawnedIo, ProcLoadError> {
            // 将所有含裸指针的 Win32 临时结构限制在同步块内，避免跨 `.await` 破坏 Future 的 `Send` 约束。
            let (mut process, stdin_server, stdout_server, stderr_server, job_guard) = {
                let w_app = path_to_wide_nul(req.program);
                let mut w_cmdline = build_windows_cmdline(req.program, req.args);
                let w_env = build_windows_env_block(req.envs);
                let w_cwd = strip_verbatim_drive_prefix(req.current_dir);

                let sec_caps = SECURITY_CAPABILITIES {
                    app_container_sid: self.app_sid,
                    capabilities: if self.cap_attrs.is_empty() {
                        null_mut()
                    } else {
                        self.cap_attrs.as_mut_ptr()
                    },
                    capability_count: self.cap_attrs.len() as DWORD,
                    reserved: 0,
                };

                let (stdin_server, stdout_server, stderr_server, pi) = {
                    let _lock = CREATE_PROCESS_LOCK
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());

                    let (stdin_server, child_stdin) = if req.pipe_stdin {
                        let (srv, h) = create_stdio_pipe(true)?;
                        (Some(srv), h)
                    } else {
                        (None, open_nul_inheritable(GENERIC_READ_MASK)?)
                    };
                    let (stdout_server, child_stdout) = create_stdio_pipe(false)?;
                    let (stderr_server, child_stderr) = create_stdio_pipe(false)?;

                    let inherit_handles: [HANDLE; 3] =
                        [child_stdin.raw(), child_stdout.raw(), child_stderr.raw()];

                    let mut attr_list = ProcThreadAttrList::new(2)?;
                    // SAFETY: `sec_caps`、`self.app_sid`、`self.cap_attrs` 与 `inherit_handles` 均存活至 `CreateProcessW` 返回及 `attr_list` 析构之后。
                    unsafe {
                        attr_list.update(
                            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                            std::ptr::from_ref(&sec_caps).cast(),
                            size_of::<SECURITY_CAPABILITIES>(),
                        )?;
                        attr_list.update(
                            PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                            inherit_handles.as_ptr().cast(),
                            size_of_val(&inherit_handles),
                        )?;
                    }

                    let si = STARTUPINFOW {
                        cb: size_of::<STARTUPINFOEXW>() as DWORD,
                        lp_reserved: null_mut(),
                        lp_desktop: null_mut(),
                        lp_title: null_mut(),
                        dw_x: 0,
                        dw_y: 0,
                        dw_x_size: 0,
                        dw_y_size: 0,
                        dw_x_count_chars: 0,
                        dw_y_count_chars: 0,
                        dw_fill_attribute: 0,
                        dw_flags: STARTF_USESTDHANDLES,
                        w_show_window: 0,
                        cb_reserved2: 0,
                        lp_reserved2: null_mut(),
                        h_std_input: child_stdin.raw(),
                        h_std_output: child_stdout.raw(),
                        h_std_error: child_stderr.raw(),
                    };
                    let si_ex = STARTUPINFOEXW {
                        startup_info: si,
                        lp_attribute_list: attr_list.as_mut_ptr(),
                    };
                    let mut pi = PROCESS_INFORMATION {
                        h_process: null_mut(),
                        h_thread: null_mut(),
                        dw_process_id: 0,
                        dw_thread_id: 0,
                    };

                    // 包含 `CREATE_NO_WINDOW`，避免 release 桌面端拉起子进程时弹出黑色命令行窗口。
                    let flags = EXTENDED_STARTUPINFO_PRESENT
                        | CREATE_UNICODE_ENVIRONMENT
                        | CREATE_NO_WINDOW
                        | CREATE_SUSPENDED;
                    let ok = unsafe {
                        CreateProcessW(
                            w_app.as_ptr(),
                            w_cmdline.as_mut_ptr(),
                            null(),
                            null(),
                            1,
                            flags,
                            w_env.as_ptr().cast(),
                            w_cwd.as_ptr(),
                            std::ptr::from_ref(&si_ex).cast(),
                            &mut pi,
                        )
                    };
                    if ok == 0 {
                        return Err(ProcLoadError::new(
                            status::INTERNAL,
                            format!(
                                "{} `{}` (AppContainer) 失败 (err={})",
                                req.err_label,
                                req.program.display(),
                                unsafe { GetLastError() }
                            ),
                        ));
                    }

                    (stdin_server, stdout_server, stderr_server, pi)
                };

                let thread_guard = OwnedWinHandle(pi.h_thread);
                let mut process = WindowsSpawnedProcess {
                    pid: pi.dw_process_id,
                    handle: pi.h_process,
                };

                let job_guard = if req.attach_job {
                    match attach_child_to_job_object(&self.plan, pi.h_process.cast()) {
                        Ok(g) => Some(g),
                        Err(e) => {
                            let _ = process.start_kill();
                            return Err(e);
                        }
                    }
                } else {
                    None
                };

                let resumed = unsafe { ResumeThread(thread_guard.raw()) };
                drop(thread_guard);
                if resumed == u32::MAX {
                    let err = unsafe { GetLastError() };
                    let _ = process.start_kill();
                    return Err(ProcLoadError::new(
                        status::INTERNAL,
                        format!("ResumeThread 失败 (err={err})"),
                    ));
                }

                (process, stdin_server, stdout_server, stderr_server, job_guard)
            };

            // 客户端句柄在 `CreateProcessW` 前已由宿主打开，此处 `connect().await` 立即完成并激活 IOCP 读写状态。
            if let Some(ref srv) = stdin_server {
                srv.connect().await.map_err(|e| {
                    let _ = process.start_kill();
                    ProcLoadError::new(status::INTERNAL, format!("连接 stdin 命名管道失败: {e}"))
                })?;
            }
            stdout_server.connect().await.map_err(|e| {
                let _ = process.start_kill();
                ProcLoadError::new(status::INTERNAL, format!("连接 stdout 命名管道失败: {e}"))
            })?;
            stderr_server.connect().await.map_err(|e| {
                let _ = process.start_kill();
                ProcLoadError::new(status::INTERNAL, format!("连接 stderr 命名管道失败: {e}"))
            })?;

            Ok(WindowsSpawnedIo {
                process,
                stdin: stdin_server,
                stdout: stdout_server,
                stderr: stderr_server,
                job_guard,
            })
        }

        /// 向宿主创建的本地命名管道句柄授予当前 AppContainer SID 读写权限。
        pub fn grant_named_pipe_handle(&self, pipe_handle: RawHandle) -> Result<(), ProcLoadError> {
            grant_sid_on_kernel_handle(pipe_handle.cast(), self.app_sid, GENERIC_READ_WRITE_MASK)
        }
    }

    /// 创建/派生 AppContainer Profile，按 `plan.dacl_rules` 为授权路径写入显式 DACL，并返回启动属性上下文。
    pub fn prepare_appcontainer_context(
        plugin_id: &str,
        spec: &SandboxSpec,
    ) -> Result<WindowsAppContainerContext, ProcLoadError> {
        let plan = generate_windows_sandbox_plan(plugin_id, spec)?;
        let w_name = to_wide_nul(&plan.container_name);
        let w_disp = to_wide_nul(&plan.display_name);

        let mut app_sid: PSID = null_mut();
        let hr = unsafe {
            CreateAppContainerProfile(
                w_name.as_ptr(),
                w_disp.as_ptr(),
                w_disp.as_ptr(),
                null_mut(),
                0,
                &mut app_sid,
            )
        };
        if hr != 0 {
            if hr == HRESULT_ALREADY_EXISTS {
                let hr2 = unsafe {
                    DeriveAppContainerSidFromAppContainerName(w_name.as_ptr(), &mut app_sid)
                };
                if hr2 != 0 || app_sid.is_null() {
                    return Err(ProcLoadError::new(
                        status::INTERNAL,
                        format!("DeriveAppContainerSidFromAppContainerName 失败 (hr={hr2:#x})"),
                    ));
                }
            } else {
                return Err(ProcLoadError::new(
                    status::INTERNAL,
                    format!("CreateAppContainerProfile 失败 (hr={hr:#x})"),
                ));
            }
        }

        let mut ctx = WindowsAppContainerContext {
            plan,
            app_sid,
            cap_sids: Vec::new(),
            cap_attrs: Vec::new(),
        };

        for sid_str in &ctx.plan.capability_sids {
            let w_sid = to_wide_nul(sid_str);
            let mut cap_psid: PSID = null_mut();
            let ok = unsafe { ConvertStringSidToSidW(w_sid.as_ptr(), &mut cap_psid) };
            if ok == 0 || cap_psid.is_null() {
                return Err(ProcLoadError::new(
                    status::INTERNAL,
                    format!("ConvertStringSidToSidW({sid_str}) 失败 (err={})", unsafe {
                        GetLastError()
                    }),
                ));
            }
            ctx.cap_sids.push(cap_psid);
            ctx.cap_attrs.push(SID_AND_ATTRIBUTES {
                sid: cap_psid,
                attributes: SE_GROUP_ENABLED,
            });
        }

        for rule in &ctx.plan.dacl_rules {
            if !rule.path.exists() {
                continue;
            }
            let is_dir = rule.path.is_dir();
            let (mask, inherit) = match rule.access {
                WindowsDaclAccess::ReadExecute => (
                    GENERIC_READ_EXECUTE_MASK,
                    if is_dir {
                        OBJECT_AND_CONTAINER_INHERIT
                    } else {
                        NO_INHERITANCE
                    },
                ),
                WindowsDaclAccess::ReadWriteModify => (
                    GENERIC_ALL_MASK,
                    if is_dir {
                        OBJECT_AND_CONTAINER_INHERIT
                    } else {
                        NO_INHERITANCE
                    },
                ),
            };
            // 对系统只读目录（如 System32，本身已向 ALL APPLICATION PACKAGES 开放 RX）忽略拒绝修改 DACL 的错误；
            // 对读写目录（如 $PLUGIN_DATA）严格检查成功。
            if let Err(e) = grant_sid_on_file_path(&rule.path, ctx.app_sid, mask, inherit) {
                if rule.access == WindowsDaclAccess::ReadWriteModify {
                    return Err(e);
                }
            }
        }

        Ok(ctx)
    }

    fn grant_sid_on_file_path(
        path: &Path,
        sid: PSID,
        access_mask: DWORD,
        inheritance: DWORD,
    ) -> Result<(), ProcLoadError> {
        let mut w_path = path_to_wide_nul(path);
        let mut old_dacl: PACL = null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();

        let get_rc = unsafe {
            GetNamedSecurityInfoW(
                w_path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                &mut old_dacl,
                null_mut(),
                &mut sd,
            )
        };
        if get_rc != ERROR_SUCCESS {
            return Err(ProcLoadError::new(
                status::INTERNAL,
                format!("GetNamedSecurityInfoW(`{}`) 失败: {get_rc}", path.display()),
            ));
        }

        let ea = EXPLICIT_ACCESS_W {
            grf_access_permissions: access_mask,
            grf_access_mode: GRANT_ACCESS,
            grf_inheritance: inheritance,
            trustee: TRUSTEE_W {
                p_multiple_trustee: null_mut(),
                multiple_trustee_operation: 0,
                trustee_form: TRUSTEE_IS_SID,
                trustee_type: TRUSTEE_IS_UNKNOWN,
                ptstr_name: sid.cast(),
            },
        };

        let mut new_dacl: PACL = null_mut();
        let acl_rc = unsafe { SetEntriesInAclW(1, &ea, old_dacl, &mut new_dacl) };
        if acl_rc != ERROR_SUCCESS {
            unsafe {
                if !sd.is_null() {
                    LocalFree(sd);
                }
            }
            return Err(ProcLoadError::new(
                status::INTERNAL,
                format!("SetEntriesInAclW(`{}`) 失败: {acl_rc}", path.display()),
            ));
        }

        let set_rc = unsafe {
            SetNamedSecurityInfoW(
                w_path.as_mut_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                new_dacl,
                null_mut(),
            )
        };
        unsafe {
            if !new_dacl.is_null() {
                LocalFree(new_dacl);
            }
            if !sd.is_null() {
                LocalFree(sd);
            }
        }
        if set_rc != ERROR_SUCCESS {
            return Err(ProcLoadError::new(
                status::INTERNAL,
                format!("SetNamedSecurityInfoW(`{}`) 失败: {set_rc}", path.display()),
            ));
        }
        Ok(())
    }

    fn grant_sid_on_kernel_handle(
        handle: HANDLE,
        sid: PSID,
        access_mask: DWORD,
    ) -> Result<(), ProcLoadError> {
        let mut old_dacl: PACL = null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        let get_rc = unsafe {
            GetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                &mut old_dacl,
                null_mut(),
                &mut sd,
            )
        };
        if get_rc != ERROR_SUCCESS {
            return Err(ProcLoadError::new(
                status::INTERNAL,
                format!("GetSecurityInfo(pipe) 失败: {get_rc}"),
            ));
        }
        let ea = EXPLICIT_ACCESS_W {
            grf_access_permissions: access_mask,
            grf_access_mode: GRANT_ACCESS,
            grf_inheritance: NO_INHERITANCE,
            trustee: TRUSTEE_W {
                p_multiple_trustee: null_mut(),
                multiple_trustee_operation: 0,
                trustee_form: TRUSTEE_IS_SID,
                trustee_type: TRUSTEE_IS_UNKNOWN,
                ptstr_name: sid.cast(),
            },
        };
        let mut new_dacl: PACL = null_mut();
        let acl_rc = unsafe { SetEntriesInAclW(1, &ea, old_dacl, &mut new_dacl) };
        if acl_rc != ERROR_SUCCESS {
            unsafe {
                if !sd.is_null() {
                    LocalFree(sd);
                }
            }
            return Err(ProcLoadError::new(
                status::INTERNAL,
                format!("SetEntriesInAclW(pipe) 失败: {acl_rc}"),
            ));
        }
        let set_rc = unsafe {
            SetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                new_dacl,
                null_mut(),
            )
        };
        unsafe {
            if !new_dacl.is_null() {
                LocalFree(new_dacl);
            }
            if !sd.is_null() {
                LocalFree(sd);
            }
        }
        if set_rc != ERROR_SUCCESS {
            return Err(ProcLoadError::new(
                status::INTERNAL,
                format!("SetSecurityInfo(pipe) 失败: {set_rc}"),
            ));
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
                    host: "localhost".into(),
                    port: Some(443),
                },
                NetEndpointRule {
                    host: "*".into(),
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
        assert!(sbpl.contains(
            "(allow file-read* file-write* (subpath \"/private/var/zpf/plugins/demo\"))"
        ));
        assert!(sbpl.contains("(allow process-fork)"));
        assert!(sbpl.contains("(allow process-exec (literal \"/bin/echo\"))"));
        assert!(!sbpl.contains("(allow process-exec*)"));
        assert!(sbpl.contains("(allow network-outbound (remote tcp \"localhost:443\"))"));
        assert!(sbpl.contains("(allow network-outbound (remote tcp \"*:*\"))"));

        for (input, expected) in [
            ("/tmp", "\"/private/tmp\""),
            ("/var", "\"/private/var\""),
            ("/tmp-other", "\"/tmp-other\""),
            ("/variant", "\"/variant\""),
        ] {
            assert_eq!(sbpl_escape_path(Path::new(input)).unwrap(), expected);
        }

        // 只授权回环网络时，不应顺带允许外部 DNS 流量。
        let mut local_only = spec.clone();
        local_only.net.truncate(1);
        let local_profile = generate_macos_sbpl_profile(&local_only).unwrap();
        assert!(!local_profile.contains("remote udp"));
        assert!(!local_profile.contains("mDNSResponder"));

        // SBPL 只接受 localhost 或通配主机，禁止把其他地址扩大为通配授权。
        for host in ["api.openai.com", "127.0.0.1", "::1"] {
            let mut unsupported = spec.clone();
            unsupported.net[0].host = host.into();
            assert!(generate_macos_sbpl_profile(&unsupported).is_err());
        }
        assert!(sbpl.contains(r#"(allow file-read-metadata (literal "/var"))"#));
        assert!(sbpl
            .contains(r#"(allow network-outbound (literal "/private/var/zpf/run/zpp-1.sock"))"#));

        // 未授权 process.spawn 与 net 时，不出现 process-fork / remote tcp
        let empty_spec = SandboxSpec {
            artifact_path: PathBuf::from("/opt/plugins/libdemo.dylib"),
            ..Default::default()
        };
        let empty_sbpl = generate_macos_sbpl_profile(&empty_spec).unwrap();
        // dyld 启动时需要打开根目录本身，绝不能递归授权其下的文件。
        assert!(empty_sbpl.contains(r#"(allow file-read-data (literal "/"))"#));
        assert!(!empty_sbpl.contains(r#"(subpath "/")"#));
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
            windows_job_available: false,
            windows_appcontainer_available: false,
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

    #[test]
    fn windows_sandbox_plan_enforces_least_privilege_and_coarse_net_audit() {
        let win_caps = PlatformSandboxCaps {
            platform: "windows",
            fs_enforced: true,
            process_spawn_enforced: true,
            net_port_enforced: false,
            net_empty_enforced: true,
            landlock_abi: 0,
            seccomp_available: false,
            macos_sandbox_exec: None,
            windows_job_available: true,
            windows_appcontainer_available: true,
        };

        // 1. 空 net 且未授予 process.spawn：禁网 + Job ActiveProcessLimit = 1 + Strict 全通过
        let strict_spec = SandboxSpec {
            artifact_path: PathBuf::from(r"C:\zpf\plugins\echo_provider.dll"),
            host_bin: Some(PathBuf::from(r"C:\zpf\bin\zpf-plugin-host.exe")),
            fs_read: vec![
                PathBuf::from(r"C:\zpf\workspace"),
                PathBuf::from(r"C:\zpf\data"),
            ],
            fs_write: vec![PathBuf::from(r"C:\zpf\data")],
            net: vec![],
            allow_any_process_spawn: false,
            process_spawn_bins: vec![],
            uds_path: None,
        };
        let plan1 =
            generate_windows_sandbox_plan("demo.win-plug@1.0.0#7q3kx2ab", &strict_spec).unwrap();
        assert!(plan1.container_name.starts_with("zpf.proc.demo.win-plug"));
        assert!(
            plan1.container_name.len() <= 64,
            "Win32 AppContainer 名称不得超过 64 字符: {}",
            plan1.container_name
        );
        assert!(
            plan1.capability_sids.is_empty(),
            "空 net 必须不授予任何网络 Capability SID"
        );
        assert!(plan1.net_coarse_allow_warning.is_none());
        assert_eq!(plan1.job_active_process_limit, Some(1));
        assert!(plan1.job_kill_on_close);
        // C:\zpf\data 同时出现在 fs_read 与 fs_write 时必须去重并升级为 ReadWriteModify
        let data_rule = plan1
            .dacl_rules
            .iter()
            .find(|r| r.path == Path::new(r"C:\zpf\data"))
            .unwrap();
        assert_eq!(data_rule.access, WindowsDaclAccess::ReadWriteModify);

        let dec_empty_net = evaluate_sandbox_plan(
            &win_caps,
            &strict_spec,
            SandboxMode::Strict,
            SandboxFallbackPolicy::Deny,
            "demo.win-plug@1.0.0#7q3kx2ab",
        )
        .unwrap();
        assert!(dec_empty_net.apply_os_sandbox);
        assert!(dec_empty_net.fallback_audit.is_none());

        // 2. 非空 net 且授予白名单 process.spawn：放开 ActiveProcessLimit，附加客户端网络 SID 并产生粗粒度告警
        let net_spec = SandboxSpec {
            artifact_path: PathBuf::from(r"C:\zpf\plugins\net_plug.dll"),
            host_bin: None,
            fs_read: vec![],
            fs_write: vec![PathBuf::from(r"C:\zpf\data")],
            net: vec![NetEndpointRule {
                host: "api.openai.com".into(),
                port: Some(443),
            }],
            allow_any_process_spawn: false,
            process_spawn_bins: vec![PathBuf::from(r"C:\Program Files\Git\cmd\git.exe")],
            uds_path: None,
        };
        let plan2 =
            generate_windows_sandbox_plan("demo.net-plug@1.0.0#7q3kx2ab", &net_spec).unwrap();
        assert_eq!(
            plan2.capability_sids,
            vec![WIN_CAP_INTERNET_CLIENT, WIN_CAP_PRIVATE_NETWORK]
        );
        assert!(plan2
            .net_coarse_allow_warning
            .as_deref()
            .unwrap()
            .contains("windows-proc-net-coarse-allow"));
        assert_eq!(plan2.job_active_process_limit, None);

        // Windows 下非空 net 在 Auto + WarnAndFallback 发出 windows-proc-net-coarse-allow 审计事件并继续启用沙箱
        let dec_net_auto = evaluate_sandbox_plan(
            &win_caps,
            &net_spec,
            SandboxMode::Auto,
            SandboxFallbackPolicy::WarnAndFallback,
            "demo.net-plug@1.0.0#7q3kx2ab",
        )
        .unwrap();
        assert!(dec_net_auto.apply_os_sandbox);
        assert!(dec_net_auto
            .fallback_audit
            .as_deref()
            .unwrap()
            .contains("windows-proc-net-coarse-allow"));

        // Windows 下非空 net 在 Strict 模式被拒绝（防止误以为按端口隔离）
        assert!(evaluate_sandbox_plan(
            &win_caps,
            &net_spec,
            SandboxMode::Strict,
            SandboxFallbackPolicy::WarnAndFallback,
            "demo.net-plug@1.0.0#7q3kx2ab",
        )
        .is_err());

        // 控制字符路径拒绝
        let bad_spec = SandboxSpec {
            artifact_path: PathBuf::from("C:\\zpf\\bad\0path.dll"),
            ..Default::default()
        };
        assert!(generate_windows_sandbox_plan("demo.bad", &bad_spec).is_err());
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

    #[cfg(target_os = "windows")]
    #[test]
    fn host_windows_sandbox_probe_detects_job_and_appcontainer() {
        let caps = probe_host_sandbox();
        assert_eq!(caps.platform, "windows");
        assert!(
            caps.windows_job_available,
            "Windows 宿主应支持 Win32 Job Object"
        );
        assert!(caps.process_spawn_enforced);
        assert!(!caps.net_port_enforced);
        assert_eq!(caps.fs_enforced, caps.windows_appcontainer_available);
        assert_eq!(caps.net_empty_enforced, caps.windows_appcontainer_available);
    }
}
