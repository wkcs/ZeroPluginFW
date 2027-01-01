//! 宿主平台 OS 沙箱能力探测（`supports()`）与降级/严格拒绝评估引擎（`evaluate_plan()`）。

use std::path::PathBuf;
use std::sync::OnceLock;

use crate::error::SandboxError;
use crate::profile::{
    NetworkPolicy, ProcessPolicy, ProxyEndpoint, SandboxFallbackPolicy, SandboxMode, SandboxProfile,
};

/// 当前宿主平台的操作系统沙箱能力探测结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxCapabilities {
    /// 平台标识（`"linux"` / `"macos"` / `"windows"` / 其他 OS 名称）。
    pub platform: &'static str,
    /// 文件系统路径白名单隔离是否由 OS 强制执行。
    pub fs_enforced: bool,
    /// 禁止派生子进程是否由 OS 强制执行。
    pub process_spawn_enforced: bool,
    /// `NetworkPolicy::None`（完全禁网）是否由 OS 强制执行。
    pub net_none_enforced: bool,
    /// `NetworkPolicy::LoopbackOnly`（仅允许本机回环出站）是否由 OS 精确强制执行。
    pub net_loopback_enforced: bool,
    /// 非空端口白名单（`AllowEndpoints` 按端口或 `ProxyEndpoint::LoopbackTcp` 按端口）是否由 OS 强制执行。
    pub net_port_enforced: bool,
    /// `ProxyEndpoint::UnixSocket`（禁 IP + 仅放行 UDS 代理连接）是否由 OS 强制执行。
    pub proxy_uds_enforced: bool,
    /// 资源限制（Unix `rlimit` 或 Windows Job Object）是否可用。
    pub resource_limits_enforced: bool,
    /// Linux Landlock ABI 版本号（非 Linux 或不支持时为 0）。
    pub landlock_abi: u32,
    /// Linux Seccomp-BPF 是否可用。
    pub seccomp_available: bool,
    /// macOS `sandbox-exec` 路径（若可用）。
    pub macos_sandbox_exec: Option<PathBuf>,
    /// Windows Job Object 是否可用。
    pub windows_job_available: bool,
    /// Windows AppContainer 是否可用。
    pub windows_appcontainer_available: bool,
}

/// 针对特定 [`SandboxProfile`] 的能力满足度报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileSupportReport {
    /// 缺失或降级的强制项说明列表；为空表示 100% OS 强制。
    pub missing: Vec<String>,
    /// 当前平台是否能启用部分 OS 沙箱能力（即便未达到 100% 强制）。
    pub can_apply_partial: bool,
    /// 是否命中 Windows 非空网络粗粒度整体放行特例（ADR-007）。
    pub is_windows_net_coarse_allow: bool,
}

impl ProfileSupportReport {
    /// 是否满足全部隔离要求（零降级）。
    pub fn is_fully_enforced(&self) -> bool {
        self.missing.is_empty()
    }
}

impl SandboxCapabilities {
    /// 判断给定是否包含非空出站 `net` 授权时，当前平台是否已将全部基础权限升级为 OS 强制执行（ADR-007）。
    pub fn all_grants_enforced(&self, has_non_empty_net: bool) -> bool {
        let net_ok = if has_non_empty_net {
            self.net_port_enforced
        } else {
            self.net_none_enforced
        };
        self.fs_enforced && self.process_spawn_enforced && net_ok
    }

    /// 评估当前平台对具体 [`SandboxProfile`] 的强制覆盖情况。
    pub fn supports_profile(&self, profile: &SandboxProfile) -> ProfileSupportReport {
        let mut missing = Vec::new();
        if !self.fs_enforced {
            missing.push("fs.*".to_string());
        }
        if !self.process_spawn_enforced {
            missing.push("process.spawn".to_string());
        }
        // Windows Job Object 仅能通过 ActiveProcessLimit=1 实现禁止派生，无法按可执行文件白名单过滤。
        if self.platform == "windows"
            && matches!(&profile.process_policy, ProcessPolicy::AllowList(bins) if !bins.is_empty())
        {
            missing.push("process.spawn(白名单)".to_string());
        }

        let mut is_windows_net_coarse_allow = false;
        match &profile.network {
            NetworkPolicy::None => {
                if !self.net_none_enforced {
                    missing.push("net(禁网)".to_string());
                }
            }
            NetworkPolicy::LoopbackOnly { .. } => {
                if !self.net_loopback_enforced {
                    missing.push("net(仅回环)".to_string());
                    if self.platform == "windows" {
                        is_windows_net_coarse_allow = true;
                    }
                }
            }
            NetworkPolicy::Proxy(proxy) => match &proxy.endpoint {
                ProxyEndpoint::UnixSocket { .. } => {
                    if !self.proxy_uds_enforced {
                        missing.push("net(UDS代理)".to_string());
                    }
                }
                ProxyEndpoint::LoopbackTcp { .. } => {
                    if !self.net_loopback_enforced {
                        missing.push("net(回环代理)".to_string());
                        if self.platform == "windows" {
                            is_windows_net_coarse_allow = true;
                        }
                    }
                }
            },
            NetworkPolicy::AllowEndpoints(rules) => {
                if rules.is_empty() {
                    if !self.net_none_enforced {
                        missing.push("net(禁网)".to_string());
                    }
                } else if !self.net_port_enforced {
                    missing.push("net(按端口)".to_string());
                    if self.platform == "windows" {
                        is_windows_net_coarse_allow = true;
                    }
                }
            }
        }

        let wants_general_limits = profile.limits.max_memory_bytes.is_some()
            || profile.limits.max_cpu_time.is_some()
            || profile.limits.max_open_files.is_some()
            || profile.limits.max_file_size_bytes.is_some();
        if wants_general_limits && !self.resource_limits_enforced {
            missing.push("limits".to_string());
        }
        if profile.limits.max_processes.is_some() && !self.windows_job_available {
            missing.push("limits.max_processes".to_string());
        }

        let can_apply_partial = self.fs_enforced
            || self.process_spawn_enforced
            || self.macos_sandbox_exec.is_some()
            || self.windows_appcontainer_available
            || self.windows_job_available;

        ProfileSupportReport {
            missing,
            can_apply_partial,
            is_windows_net_coarse_allow: is_windows_net_coarse_allow
                && self.fs_enforced
                && self.process_spawn_enforced,
        }
    }
}

/// 沙箱降级审计事件类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FallbackAuditKind {
    /// Windows 非空网络触发 AppContainer 客户端网络整体放行（ADR-007）。
    WindowsNetCoarseAllow,
    /// 平台缺少部分或全部 OS 沙箱能力，回退为部分强制或仅声明。
    CapabilityDegraded,
}

/// 沙箱能力不足发生降级时的结构化审计信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FallbackAudit {
    pub kind: FallbackAuditKind,
    pub platform: &'static str,
    pub degraded: Vec<String>,
    pub partial_enforced: bool,
}

impl FallbackAudit {
    /// 格式化为标准审计消息（不含 `[audit:dangerous-option] ` 前缀）。
    ///
    /// - `prefix`：调用方前缀（默认 `"sandbox"`；`zpf-loader-proc` 传入 `"proc"`）。
    /// - `subject`：被沙箱化的主体标识（如插件 ID 或程序名）。
    pub fn format_message(&self, prefix: &str, subject: &str) -> String {
        let missing_desc = self.degraded.join(", ");
        if prefix.is_empty() || prefix == "sandbox" {
            return match self.kind {
                FallbackAuditKind::WindowsNetCoarseAllow => format!(
                    "windows-sandbox-net-coarse-allow subject={subject} platform=windows degraded=[{missing_desc}] partial_enforced={}",
                    self.partial_enforced
                ),
                FallbackAuditKind::CapabilityDegraded => format!(
                    "sandbox-fallback subject={subject} platform={} degraded=[{missing_desc}] partial_enforced={}",
                    self.platform, self.partial_enforced
                ),
            };
        }
        match self.kind {
            FallbackAuditKind::WindowsNetCoarseAllow => format!(
                "windows-{prefix}-net-coarse-allow plugin={subject} platform=windows degraded=[{missing_desc}] partial_enforced={}",
                self.partial_enforced
            ),
            FallbackAuditKind::CapabilityDegraded => format!(
                "{prefix}-sandbox-fallback plugin={subject} platform={} degraded=[{missing_desc}] partial_enforced={}",
                self.platform, self.partial_enforced
            ),
        }
    }
}

/// 沙箱策略评估结论。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxDecision {
    /// 是否应在子进程中安装/包裹当前平台 OS 沙箱。
    pub apply_os_sandbox: bool,
    /// 若存在降级，附带结构化审计信息。
    pub fallback_audit: Option<FallbackAudit>,
}

/// 探测并缓存当前宿主平台的 OS 沙箱能力（一次探测，全局复用）。
pub fn supports() -> &'static SandboxCapabilities {
    static CAPS: OnceLock<SandboxCapabilities> = OnceLock::new();
    CAPS.get_or_init(probe_uncached)
}

/// 无缓存地探测当前宿主平台的 OS 沙箱能力。
pub fn probe_uncached() -> SandboxCapabilities {
    #[cfg(target_os = "linux")]
    {
        let landlock_abi = crate::linux::probe_landlock_abi();
        let seccomp_available = crate::linux::probe_seccomp_available();
        SandboxCapabilities {
            platform: "linux",
            fs_enforced: landlock_abi >= 1,
            process_spawn_enforced: seccomp_available,
            net_none_enforced: seccomp_available || landlock_abi >= 4,
            // Landlock ABI v4+ 仅按 TCP 端口过滤，不能按目标 IP 区分回环与公网
            net_loopback_enforced: false,
            net_port_enforced: landlock_abi >= 4,
            // UDS 代理模式：Seccomp 禁 AF_INET/AF_INET6 + 放行 AF_UNIX + Landlock 限定 UDS 路径
            proxy_uds_enforced: seccomp_available && landlock_abi >= 1,
            resource_limits_enforced: true,
            landlock_abi,
            seccomp_available,
            macos_sandbox_exec: None,
            windows_job_available: false,
            windows_appcontainer_available: false,
        }
    }
    #[cfg(target_os = "macos")]
    {
        use crate::macos::{DefaultMacOsSandboxDriver, MacOsSandboxDriver};
        let bin = DefaultMacOsSandboxDriver.binary_path();
        let ok = bin.is_some();
        SandboxCapabilities {
            platform: "macos",
            fs_enforced: ok,
            process_spawn_enforced: ok,
            net_none_enforced: ok,
            net_loopback_enforced: ok,
            net_port_enforced: ok,
            proxy_uds_enforced: ok,
            resource_limits_enforced: true,
            landlock_abi: 0,
            seccomp_available: false,
            macos_sandbox_exec: bin,
            windows_job_available: false,
            windows_appcontainer_available: false,
        }
    }
    #[cfg(target_os = "windows")]
    {
        let (job_ok, appcontainer_ok) = crate::windows::probe_windows_sandbox();
        SandboxCapabilities {
            platform: "windows",
            fs_enforced: appcontainer_ok,
            process_spawn_enforced: job_ok,
            net_none_enforced: appcontainer_ok,
            net_loopback_enforced: false,
            // ADR-007：Windows 网络只能整体允许或禁止，不能按主机/端口细粒度限制
            net_port_enforced: false,
            proxy_uds_enforced: false,
            resource_limits_enforced: job_ok,
            landlock_abi: 0,
            seccomp_available: false,
            macos_sandbox_exec: None,
            windows_job_available: job_ok,
            windows_appcontainer_available: appcontainer_ok,
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        SandboxCapabilities {
            platform: std::env::consts::OS,
            fs_enforced: false,
            process_spawn_enforced: false,
            net_none_enforced: false,
            net_loopback_enforced: false,
            net_port_enforced: false,
            proxy_uds_enforced: false,
            resource_limits_enforced: false,
            landlock_abi: 0,
            seccomp_available: false,
            macos_sandbox_exec: None,
            windows_job_available: false,
            windows_appcontainer_available: false,
        }
    }
}

/// 根据平台能力与策略模式/回退配置评估沙箱执行方案（纯函数，全平台可单测）。
pub fn evaluate_plan(
    caps: &SandboxCapabilities,
    profile: &SandboxProfile,
    subject: &str,
) -> Result<SandboxDecision, SandboxError> {
    profile.validate()?;
    let report = caps.supports_profile(profile);
    if report.is_fully_enforced() {
        return Ok(SandboxDecision {
            apply_os_sandbox: true,
            fallback_audit: None,
        });
    }

    if profile.mode == SandboxMode::Strict || profile.fallback == SandboxFallbackPolicy::Deny {
        let backend_summary = match caps.platform {
            "linux" => format!(
                "landlock_abi={}, seccomp={}",
                caps.landlock_abi, caps.seccomp_available
            ),
            "macos" => format!(
                "sandbox_exec={}",
                caps.macos_sandbox_exec
                    .as_deref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "缺失".to_string())
            ),
            "windows" => format!(
                "appcontainer={}, job={}",
                caps.windows_appcontainer_available, caps.windows_job_available
            ),
            other => format!("platform={other}"),
        };
        return Err(SandboxError::PolicyRejected {
            platform: caps.platform,
            missing: report.missing,
            detail: format!(
                "主体 `{subject}` 在当前策略下要求严格强制（{backend_summary}），已拒绝启动"
            ),
        });
    }

    let kind = if report.is_windows_net_coarse_allow {
        FallbackAuditKind::WindowsNetCoarseAllow
    } else {
        FallbackAuditKind::CapabilityDegraded
    };

    Ok(SandboxDecision {
        apply_os_sandbox: report.can_apply_partial,
        fallback_audit: Some(FallbackAudit {
            kind,
            platform: caps.platform,
            degraded: report.missing,
            partial_enforced: report.can_apply_partial,
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{NetEndpointRule, ProxyPolicy, ResourceLimits};

    fn linux_abi3_caps() -> SandboxCapabilities {
        SandboxCapabilities {
            platform: "linux",
            fs_enforced: true,
            process_spawn_enforced: true,
            net_none_enforced: true,
            net_loopback_enforced: false,
            net_port_enforced: false,
            proxy_uds_enforced: true,
            resource_limits_enforced: true,
            landlock_abi: 3,
            seccomp_available: true,
            macos_sandbox_exec: None,
            windows_job_available: false,
            windows_appcontainer_available: false,
        }
    }

    fn windows_full_caps() -> SandboxCapabilities {
        SandboxCapabilities {
            platform: "windows",
            fs_enforced: true,
            process_spawn_enforced: true,
            net_none_enforced: true,
            net_loopback_enforced: false,
            net_port_enforced: false,
            proxy_uds_enforced: false,
            resource_limits_enforced: true,
            landlock_abi: 0,
            seccomp_available: false,
            macos_sandbox_exec: None,
            windows_job_available: true,
            windows_appcontainer_available: true,
        }
    }

    #[test]
    fn evaluate_plan_handles_full_degraded_and_strict_cases() {
        let caps = linux_abi3_caps();
        // 1. 禁网在 ABI 3 + Seccomp 下 100% 强制，Strict + Deny 也通过
        let strict_no_net = SandboxProfile::builder()
            .mode(SandboxMode::Strict)
            .fallback(SandboxFallbackPolicy::Deny)
            .build();
        let d1 = evaluate_plan(&caps, &strict_no_net, "demo.plug").unwrap();
        assert!(d1.apply_os_sandbox);
        assert!(d1.fallback_audit.is_none());

        // 2. UDS 代理在 ABI 3 + Seccomp 下同样 100% 强制
        let uds_proxy = SandboxProfile::builder()
            .network(NetworkPolicy::Proxy(ProxyPolicy::unix_socket(
                "/tmp/proxy.sock",
                vec!["api.example.com".into()],
            )))
            .mode(SandboxMode::Strict)
            .build();
        let d_uds = evaluate_plan(&caps, &uds_proxy, "demo.plug").unwrap();
        assert!(d_uds.apply_os_sandbox);
        assert!(d_uds.fallback_audit.is_none());

        // 3. 按端口网络在 ABI 3 下回退并产出审计消息
        let net_profile = SandboxProfile::builder()
            .network(NetworkPolicy::AllowEndpoints(vec![NetEndpointRule {
                host: "example.com".into(),
                port: Some(443),
            }]))
            .build();
        let d2 = evaluate_plan(&caps, &net_profile, "demo.plug").unwrap();
        assert!(d2.apply_os_sandbox);
        let audit = d2.fallback_audit.unwrap();
        assert_eq!(audit.kind, FallbackAuditKind::CapabilityDegraded);
        assert!(audit
            .format_message("proc", "demo.plug")
            .contains("proc-sandbox-fallback"));
        assert!(audit
            .format_message("proc", "demo.plug")
            .contains("net(按端口)"));
        let default_msg = audit.format_message("sandbox", "demo.plug");
        assert!(default_msg.starts_with("sandbox-fallback subject=demo.plug "));
        assert!(!default_msg.contains("sandbox-sandbox-fallback"));
        let empty_prefix_msg = audit.format_message("", "demo.plug");
        assert!(empty_prefix_msg.starts_with("sandbox-fallback subject=demo.plug "));

        // 4. Strict 模式与 FallbackPolicy::Deny 均拒绝
        let mut strict_net = net_profile.clone();
        strict_net.mode = SandboxMode::Strict;
        assert!(matches!(
            evaluate_plan(&caps, &strict_net, "demo.plug"),
            Err(SandboxError::PolicyRejected { .. })
        ));

        let mut deny_net = net_profile;
        deny_net.fallback = SandboxFallbackPolicy::Deny;
        assert!(matches!(
            evaluate_plan(&caps, &deny_net, "demo.plug"),
            Err(SandboxError::PolicyRejected { .. })
        ));
    }

    #[test]
    fn windows_coarse_net_produces_dedicated_audit_kind() {
        let caps = windows_full_caps();
        let net_profile = SandboxProfile::builder()
            .network(NetworkPolicy::AllowEndpoints(vec![NetEndpointRule {
                host: "api.example.com".into(),
                port: Some(443),
            }]))
            .build();
        let dec = evaluate_plan(&caps, &net_profile, "demo.win").unwrap();
        assert!(dec.apply_os_sandbox);
        let audit = dec.fallback_audit.unwrap();
        assert_eq!(audit.kind, FallbackAuditKind::WindowsNetCoarseAllow);
        assert!(audit
            .format_message("proc", "demo.win")
            .contains("windows-proc-net-coarse-allow"));
        let default_msg = audit.format_message("sandbox", "demo.win");
        assert!(default_msg.starts_with("windows-sandbox-net-coarse-allow subject=demo.win "));
        assert!(!default_msg.contains("windows-sandbox-net-coarse-allow plugin="));
        let empty_prefix_msg = audit.format_message("", "demo.win");
        assert!(empty_prefix_msg.starts_with("windows-sandbox-net-coarse-allow subject=demo.win "));

        let mut strict_net = net_profile;
        strict_net.mode = SandboxMode::Strict;
        assert!(evaluate_plan(&caps, &strict_net, "demo.win").is_err());
    }

    #[test]
    fn windows_non_empty_allowlist_is_rejected_in_strict_and_degraded_in_auto() {
        let caps = windows_full_caps();
        let allowlist_profile = SandboxProfile::builder()
            .process_policy(ProcessPolicy::AllowList(vec![PathBuf::from(
                r"C:\Windows\System32\cmd.exe",
            )]))
            .build();

        // Auto + WarnAndFallback：保留部分强制并产出 CapabilityDegraded 审计
        let dec = evaluate_plan(&caps, &allowlist_profile, "demo.win").unwrap();
        assert!(dec.apply_os_sandbox);
        let audit = dec.fallback_audit.unwrap();
        assert_eq!(audit.kind, FallbackAuditKind::CapabilityDegraded);
        assert_eq!(audit.degraded, vec!["process.spawn(白名单)".to_string()]);
        assert!(audit.partial_enforced);

        // Strict 模式与 FallbackPolicy::Deny 均明确拒绝
        let mut strict = allowlist_profile.clone();
        strict.mode = SandboxMode::Strict;
        match evaluate_plan(&caps, &strict, "demo.win").unwrap_err() {
            SandboxError::PolicyRejected {
                platform, missing, ..
            } => {
                assert_eq!(platform, "windows");
                assert_eq!(missing, vec!["process.spawn(白名单)".to_string()]);
            }
            other => panic!("预期 PolicyRejected，实际: {other:?}"),
        }

        let mut deny = allowlist_profile;
        deny.fallback = SandboxFallbackPolicy::Deny;
        assert!(matches!(
            evaluate_plan(&caps, &deny, "demo.win"),
            Err(SandboxError::PolicyRejected { .. })
        ));

        // 空 AllowList 等价 Deny（ActiveProcessLimit=1），仍保持 100% 强制
        let empty_allowlist = SandboxProfile::builder()
            .process_policy(ProcessPolicy::AllowList(vec![]))
            .mode(SandboxMode::Strict)
            .build();
        let empty_dec = evaluate_plan(&caps, &empty_allowlist, "demo.win").unwrap();
        assert!(empty_dec.apply_os_sandbox);
        assert!(empty_dec.fallback_audit.is_none());
    }

    #[test]
    fn supports_profile_reports_missing_limits_and_grants() {
        let mut caps = linux_abi3_caps();
        caps.resource_limits_enforced = false;
        assert!(caps.all_grants_enforced(false));
        assert!(!caps.all_grants_enforced(true));

        let profile = SandboxProfile::builder()
            .limits(ResourceLimits {
                max_open_files: Some(64),
                ..ResourceLimits::default()
            })
            .build();
        let report = caps.supports_profile(&profile);
        assert!(!report.is_fully_enforced());
        assert_eq!(report.missing, vec!["limits".to_string()]);
    }

    #[test]
    fn max_processes_requires_windows_job_and_detail_matches_platform() {
        let linux = linux_abi3_caps();
        let strict_procs = SandboxProfile::builder()
            .limits(ResourceLimits {
                max_processes: Some(2),
                ..ResourceLimits::default()
            })
            .mode(SandboxMode::Strict)
            .build();
        let err = evaluate_plan(&linux, &strict_procs, "demo.linux").unwrap_err();
        match err {
            SandboxError::PolicyRejected {
                platform,
                missing,
                detail,
            } => {
                assert_eq!(platform, "linux");
                assert_eq!(missing, vec!["limits.max_processes".to_string()]);
                assert!(detail.contains("landlock_abi=3, seccomp=true"));
            }
            other => panic!("预期 PolicyRejected，实际: {other:?}"),
        }

        let win = windows_full_caps();
        let win_dec = evaluate_plan(&win, &strict_procs, "demo.win").unwrap();
        assert!(win_dec.apply_os_sandbox);
        assert!(win_dec.fallback_audit.is_none());

        let macos = SandboxCapabilities {
            platform: "macos",
            fs_enforced: false,
            process_spawn_enforced: false,
            net_none_enforced: false,
            net_loopback_enforced: false,
            net_port_enforced: false,
            proxy_uds_enforced: false,
            resource_limits_enforced: true,
            landlock_abi: 0,
            seccomp_available: false,
            macos_sandbox_exec: None,
            windows_job_available: false,
            windows_appcontainer_available: false,
        };
        let mac_err = evaluate_plan(&macos, &strict_procs, "demo.mac").unwrap_err();
        match mac_err {
            SandboxError::PolicyRejected { detail, .. } => {
                assert!(detail.contains("sandbox_exec=缺失"));
            }
            other => panic!("预期 PolicyRejected，实际: {other:?}"),
        }

        let win_no_net = SandboxCapabilities {
            windows_appcontainer_available: false,
            windows_job_available: false,
            fs_enforced: false,
            process_spawn_enforced: false,
            net_none_enforced: false,
            ..win
        };
        let win_err = evaluate_plan(&win_no_net, &strict_procs, "demo.win").unwrap_err();
        match win_err {
            SandboxError::PolicyRejected { detail, .. } => {
                assert!(detail.contains("appcontainer=false, job=false"));
            }
            other => panic!("预期 PolicyRejected，实际: {other:?}"),
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn host_linux_sandbox_probe_is_consistent() {
        let caps = supports();
        assert_eq!(caps.platform, "linux");
        assert!(caps.seccomp_available, "Linux 内核应支持 seccomp");
        assert!(caps.process_spawn_enforced);
        assert!(caps.net_none_enforced);
        assert!(!caps.net_loopback_enforced);
        assert_eq!(caps.fs_enforced, caps.landlock_abi >= 1);
        assert_eq!(caps.net_port_enforced, caps.landlock_abi >= 4);
        assert_eq!(
            caps.proxy_uds_enforced,
            caps.seccomp_available && caps.landlock_abi >= 1
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn host_macos_sandbox_probe_is_consistent() {
        let caps = supports();
        assert_eq!(caps.platform, "macos");
        let ok = caps.macos_sandbox_exec.is_some();
        assert_eq!(caps.fs_enforced, ok);
        assert_eq!(caps.process_spawn_enforced, ok);
        assert_eq!(caps.net_none_enforced, ok);
        assert_eq!(caps.net_loopback_enforced, ok);
        assert_eq!(caps.net_port_enforced, ok);
        assert_eq!(caps.proxy_uds_enforced, ok);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn host_windows_sandbox_probe_is_consistent() {
        let caps = supports();
        assert_eq!(caps.platform, "windows");
        assert!(caps.windows_job_available, "Windows 宿主应支持 Job Object");
        assert!(caps.process_spawn_enforced);
        assert!(!caps.net_port_enforced);
        assert!(!caps.net_loopback_enforced);
        assert_eq!(caps.fs_enforced, caps.windows_appcontainer_available);
        assert_eq!(caps.net_none_enforced, caps.windows_appcontainer_available);
    }
}
