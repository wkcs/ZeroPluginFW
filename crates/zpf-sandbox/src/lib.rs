//! zpf 三平台操作系统级进程沙箱库（Linux Landlock+Seccomp / macOS `sandbox-exec` / Windows AppContainer+Job Object）。
//!
//! 既供框架进程外加载器（`zpf-loader-proc` / `zpf-plugin-host`）使用，也可被上层应用直接用于沙箱化任意外部命令。

pub mod capabilities;
pub mod command;
pub mod error;
pub mod linux_bpf;
pub mod macos;
pub mod profile;
pub mod windows_plan;

pub use capabilities::{
    evaluate_plan, probe_uncached, supports, FallbackAudit, FallbackAuditKind,
    ProfileSupportReport, SandboxCapabilities, SandboxDecision,
};
pub use command::{
    resolve_effective_env, resolve_program_paths, LinuxApplyTiming, SandboxCommand, StdioMode,
};
pub use error::SandboxError;
pub use linux_bpf::{
    build_seccomp_bpf_program, SockFilter, SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO,
    SECCOMP_RET_KILL_PROCESS,
};
pub use macos::{generate_macos_sbpl_profile, DefaultMacOsSandboxDriver, MacOsSandboxDriver};
pub use profile::{
    parse_net_endpoint, resolve_spawn_executable, validate_no_control_chars, NetEndpointRule,
    NetworkPolicy, ProcessPolicy, ProxyEndpoint, ProxyPolicy, ResourceLimits,
    SandboxFallbackPolicy, SandboxMode, SandboxProfile, SandboxProfileBuilder,
};
pub use windows_plan::{
    generate_windows_sandbox_plan, WindowsDaclAccess, WindowsDaclRule, WindowsSandboxPlan,
    WIN_CAP_INTERNET_CLIENT, WIN_CAP_PRIVATE_NETWORK, WIN_JOB_UI_RESTRICTIONS_ALL,
};
