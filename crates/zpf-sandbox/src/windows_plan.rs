//! Windows AppContainer + Job Object 执行计划模型与确定性生成器（跨平台可单测，ADR-007 & ADR-023）。

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::error::SandboxError;
use crate::profile::{
    validate_no_control_chars, NetworkPolicy, ProcessPolicy, ProxyEndpoint, SandboxProfile,
};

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

/// 跨平台可检验的 Windows 沙箱执行计划（AppContainer + Job Object）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsSandboxPlan {
    /// AppContainer 容器唯一名称（满足 Win32 `<= 64` 字符及合法字符集约束）。
    pub container_name: String,
    /// AppContainer 显示名称。
    pub display_name: String,
    /// 按最小权限去重合并后的路径 DACL 授予表（同路径读写优先于只读）。
    pub dacl_rules: Vec<WindowsDaclRule>,
    /// 附加的 AppContainer Capability SID 列表：禁网时为空，允许 IP 出站时附加客户端出站能力。
    pub capability_sids: Vec<&'static str>,
    /// 当非空网络触发粗粒度整体放行时，附带 ADR-007 规定的警告说明。
    pub net_coarse_allow_warning: Option<String>,
    /// Job Object 关闭时自动终止关联进程树（防孤儿进程）。
    pub job_kill_on_close: bool,
    /// Job Object 最大活跃进程数限制：`ProcessPolicy::Deny` 时强制设为 `Some(1)` 阻止 `CreateProcess`。
    pub job_active_process_limit: Option<u32>,
    /// Job Object 整棵进程树内存上限（字节）。
    pub job_memory_limit: Option<usize>,
    /// Job Object 整棵进程树 CPU 用户态时间上限（单位：100 纳秒）。
    pub job_cpu_time_limit_100ns: Option<i64>,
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

fn validate_windows_path(path: &Path, field: &str) -> Result<(), SandboxError> {
    let s = path.to_str().ok_or_else(|| {
        SandboxError::InvalidProfile(format!("Windows 沙箱路径 `{field}` 不是合法 UTF-8"))
    })?;
    if s.is_empty() || s.chars().any(|c| c.is_control()) {
        return Err(SandboxError::InvalidProfile(format!(
            "Windows 沙箱路径 `{field}` 不能为空或包含控制字符"
        )));
    }
    Ok(())
}

/// 根据 [`SandboxProfile`] 与目标程序路径生成确定性的 Windows AppContainer + Job Object 执行计划。
pub fn generate_windows_sandbox_plan(
    subject: &str,
    program_paths: &[PathBuf],
    profile: &SandboxProfile,
) -> Result<WindowsSandboxPlan, SandboxError> {
    profile.validate()?;
    let label = profile.sandbox_id.as_deref().unwrap_or(subject);
    validate_no_control_chars(label, "subject")?;
    let anchor = program_paths
        .first()
        .or_else(|| profile.exec_paths.first())
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let digest = fnv1a_64_pair(label, &anchor);
    let short_prefix: String = label
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
        .take(24)
        .collect();
    let container_name = if short_prefix.is_empty() {
        format!("zpf.sbx.{digest:016x}")
    } else {
        format!(
            "zpf.sbx.{}.{digest:016x}",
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

    for p in program_paths {
        validate_windows_path(p, "program")?;
        upsert_rule(p, WindowsDaclAccess::ReadExecute);
    }
    for p in &profile.exec_paths {
        validate_windows_path(p, "exec_paths")?;
        upsert_rule(p, WindowsDaclAccess::ReadExecute);
    }
    for ro in &profile.read_paths {
        validate_windows_path(ro, "read_paths")?;
        upsert_rule(ro, WindowsDaclAccess::ReadExecute);
    }
    if let ProcessPolicy::AllowList(bins) = &profile.process_policy {
        for bin in bins {
            validate_windows_path(bin, "process_policy")?;
            upsert_rule(bin, WindowsDaclAccess::ReadExecute);
        }
    }
    if let Some(wd) = &profile.working_dir {
        validate_windows_path(wd, "working_dir")?;
        upsert_rule(wd, WindowsDaclAccess::ReadExecute);
    }
    for rw in &profile.write_paths {
        validate_windows_path(rw, "write_paths")?;
        upsert_rule(rw, WindowsDaclAccess::ReadWriteModify);
    }

    let dacl_rules = rule_map
        .into_iter()
        .map(|(path, access)| WindowsDaclRule { path, access })
        .collect();

    let (capability_sids, net_coarse_allow_warning) = match &profile.network {
        NetworkPolicy::None => (Vec::new(), None),
        NetworkPolicy::Proxy(p) if matches!(p.endpoint, ProxyEndpoint::UnixSocket { .. }) => {
            (Vec::new(), None)
        }
        NetworkPolicy::AllowEndpoints(rules) if rules.is_empty() => (Vec::new(), None),
        other => {
            let desc = match other {
                NetworkPolicy::LoopbackOnly { ports } => format!("loopback:{ports:?}"),
                NetworkPolicy::Proxy(p) => match &p.endpoint {
                    ProxyEndpoint::LoopbackTcp { host, port } => format!("proxy:{host}:{port}"),
                    ProxyEndpoint::UnixSocket { path } => format!("proxy:uds:{}", path.display()),
                },
                NetworkPolicy::AllowEndpoints(rules) => rules
                    .iter()
                    .map(|r| match r.port {
                        Some(p) => format!("{}:{p}", r.host),
                        None => format!("{}:*", r.host),
                    })
                    .collect::<Vec<_>>()
                    .join(","),
                NetworkPolicy::None => String::new(),
            };
            let warn = format!(
                "windows-sandbox-net-coarse-allow subject={label} requested=[{desc}] action=allow-all-outbound"
            );
            (
                vec![WIN_CAP_INTERNET_CLIENT, WIN_CAP_PRIVATE_NETWORK],
                Some(warn),
            )
        }
    };

    let job_active_process_limit = match &profile.process_policy {
        ProcessPolicy::Deny => Some(1),
        ProcessPolicy::AllowList(bins) if bins.is_empty() => Some(1),
        ProcessPolicy::AllowList(_) | ProcessPolicy::AllowAll => profile.limits.max_processes,
    };
    let job_memory_limit = profile
        .limits
        .max_memory_bytes
        .map(|b| usize::try_from(b).unwrap_or(usize::MAX));
    let job_cpu_time_limit_100ns = profile
        .limits
        .max_cpu_time
        .map(|d| i64::try_from(d.as_nanos() / 100).unwrap_or(i64::MAX).max(1));

    Ok(WindowsSandboxPlan {
        display_name: format!("ZPF Sandbox ({container_name})"),
        container_name,
        dacl_rules,
        capability_sids,
        net_coarse_allow_warning,
        job_kill_on_close: profile.limits.kill_on_drop,
        job_active_process_limit,
        job_memory_limit,
        job_cpu_time_limit_100ns,
        job_ui_restrictions: WIN_JOB_UI_RESTRICTIONS_ALL,
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::profile::{NetEndpointRule, ProxyPolicy, ResourceLimits};

    #[test]
    fn windows_plan_dedups_dacl_maps_resource_limits_and_audits_coarse_net() {
        let strict_profile = SandboxProfile::builder()
            .exec_path(r"C:\zpf\plugins\echo_provider.dll")
            .read_paths([r"C:\zpf\workspace", r"C:\zpf\data"])
            .write_path(r"C:\zpf\data")
            .working_dir(r"C:\zpf\data")
            .limits(ResourceLimits {
                max_memory_bytes: Some(128 * 1024 * 1024),
                max_cpu_time: Some(Duration::from_secs(10)),
                max_processes: Some(8), // Deny 模式下必须被强制收紧为 1
                ..Default::default()
            })
            .sandbox_id("demo.win-plug@1.0.0#7q3kx2ab")
            .build();

        let prog = [PathBuf::from(r"C:\zpf\bin\zpf-plugin-host.exe")];
        let plan1 = generate_windows_sandbox_plan("demo.win", &prog, &strict_profile).unwrap();
        let plan1_dup = generate_windows_sandbox_plan("demo.win", &prog, &strict_profile).unwrap();
        assert_eq!(plan1.container_name, plan1_dup.container_name);
        assert!(plan1.container_name.starts_with("zpf.sbx.demo.win-plug"));
        assert!(plan1.container_name.len() <= 64);
        assert!(plan1.capability_sids.is_empty());
        assert!(plan1.net_coarse_allow_warning.is_none());
        assert_eq!(plan1.job_active_process_limit, Some(1));
        assert_eq!(plan1.job_memory_limit, Some(128 * 1024 * 1024));
        assert_eq!(plan1.job_cpu_time_limit_100ns, Some(100_000_000));
        assert!(plan1.job_kill_on_close);
        assert_eq!(plan1.job_ui_restrictions, WIN_JOB_UI_RESTRICTIONS_ALL);
        let data_rule = plan1
            .dacl_rules
            .iter()
            .find(|r| r.path == Path::new(r"C:\zpf\data"))
            .unwrap();
        assert_eq!(data_rule.access, WindowsDaclAccess::ReadWriteModify);
        let ws_rule = plan1
            .dacl_rules
            .iter()
            .find(|r| r.path == Path::new(r"C:\zpf\workspace"))
            .unwrap();
        assert_eq!(ws_rule.access, WindowsDaclAccess::ReadExecute);

        // UDS 代理与空 AllowEndpoints 保持 capability_sids 为空且不触发粗粒度告警
        let uds_profile = SandboxProfile::builder()
            .network(NetworkPolicy::Proxy(ProxyPolicy::unix_socket(
                r"C:\zpf\run\proxy.sock",
                vec!["api.example.com".into()],
            )))
            .build();
        let uds_plan = generate_windows_sandbox_plan("demo.uds", &prog, &uds_profile).unwrap();
        assert!(uds_plan.capability_sids.is_empty());
        assert!(uds_plan.net_coarse_allow_warning.is_none());

        let empty_net = SandboxProfile::builder()
            .network(NetworkPolicy::AllowEndpoints(vec![]))
            .build();
        let empty_plan = generate_windows_sandbox_plan("demo.empty", &prog, &empty_net).unwrap();
        assert!(empty_plan.capability_sids.is_empty());
        assert!(empty_plan.net_coarse_allow_warning.is_none());

        // LoopbackOnly 与 LoopbackTcp 代理在 Windows 下需附带粗粒度告警
        let lo_profile = SandboxProfile::builder()
            .network(NetworkPolicy::LoopbackOnly { ports: vec![8080] })
            .limits(ResourceLimits {
                max_cpu_time: Some(Duration::from_nanos(1)),
                kill_on_drop: false,
                ..Default::default()
            })
            .build();
        let lo_plan = generate_windows_sandbox_plan("demo.lo", &prog, &lo_profile).unwrap();
        assert_eq!(
            lo_plan.capability_sids,
            vec![WIN_CAP_INTERNET_CLIENT, WIN_CAP_PRIVATE_NETWORK]
        );
        assert!(lo_plan
            .net_coarse_allow_warning
            .as_deref()
            .unwrap()
            .contains("loopback:[8080]"));
        assert_eq!(lo_plan.job_cpu_time_limit_100ns, Some(1));
        assert!(!lo_plan.job_kill_on_close);

        let tcp_proxy_profile = SandboxProfile::builder()
            .process_policy(ProcessPolicy::AllowList(vec![PathBuf::from(
                r"C:\Windows\System32\cmd.exe",
            )]))
            .network(NetworkPolicy::Proxy(ProxyPolicy::loopback_tcp(
                18080,
                vec!["api.example.com".into()],
            )))
            .limits(ResourceLimits {
                max_processes: Some(3),
                ..Default::default()
            })
            .build();
        let tcp_plan = generate_windows_sandbox_plan("!!!", &prog, &tcp_proxy_profile).unwrap();
        assert!(tcp_plan.container_name.starts_with("zpf.sbx."));
        assert_eq!(tcp_plan.container_name.len(), 24);
        assert_eq!(tcp_plan.job_active_process_limit, Some(3));
        assert!(tcp_plan
            .net_coarse_allow_warning
            .as_deref()
            .unwrap()
            .contains("proxy:127.0.0.1:18080"));
        assert!(tcp_plan.dacl_rules.iter().any(|r| {
            r.path == Path::new(r"C:\Windows\System32\cmd.exe")
                && r.access == WindowsDaclAccess::ReadExecute
        }));

        // 允许子进程且配置非空网络时：按 limits.max_processes 限流，并附带粗粒度告警
        let net_profile = SandboxProfile::builder()
            .write_path(r"C:\zpf\data")
            .process_policy(ProcessPolicy::AllowAll)
            .network(NetworkPolicy::AllowEndpoints(vec![NetEndpointRule {
                host: "api.example.com".into(),
                port: Some(443),
            }]))
            .limits(ResourceLimits {
                max_processes: Some(4),
                ..Default::default()
            })
            .build();
        let plan2 = generate_windows_sandbox_plan("demo.net", &prog, &net_profile).unwrap();
        assert_eq!(
            plan2.capability_sids,
            vec![WIN_CAP_INTERNET_CLIENT, WIN_CAP_PRIVATE_NETWORK]
        );
        assert!(plan2
            .net_coarse_allow_warning
            .as_deref()
            .unwrap()
            .contains("windows-sandbox-net-coarse-allow"));
        assert_eq!(plan2.job_active_process_limit, Some(4));

        // 空 AllowList 同步收紧为 Some(1)，且超大内存上限绝不静默丢弃为 None
        let empty_allowlist_and_max_mem = SandboxProfile::builder()
            .process_policy(ProcessPolicy::AllowList(vec![]))
            .limits(ResourceLimits {
                max_processes: Some(8),
                max_memory_bytes: Some(u64::MAX),
                ..Default::default()
            })
            .build();
        let clamped_plan =
            generate_windows_sandbox_plan("demo.clamped", &prog, &empty_allowlist_and_max_mem)
                .unwrap();
        assert_eq!(clamped_plan.job_active_process_limit, Some(1));
        assert_eq!(clamped_plan.job_memory_limit, Some(usize::MAX));

        // 含 NUL 控制字符的 profile 路径与 program_paths 均被拒绝
        let bad = SandboxProfile::builder()
            .exec_path("C:\\zpf\\bad\0path.dll")
            .build();
        assert!(matches!(
            generate_windows_sandbox_plan("demo.bad", &prog, &bad),
            Err(SandboxError::InvalidProfile(_))
        ));
        let clean = SandboxProfile::default();
        assert!(matches!(
            generate_windows_sandbox_plan(
                "demo.badprog",
                &[PathBuf::from("C:\\zpf\\bad\n.exe")],
                &clean
            ),
            Err(SandboxError::InvalidProfile(_))
        ));

        // 含控制字符的 subject 回退值也必须被拒绝，防止审计换行注入
        for bad_subject in ["demo\ninjected", "demo\rinjected", "demo\0injected", ""] {
            assert!(matches!(
                generate_windows_sandbox_plan(bad_subject, &prog, &clean),
                Err(SandboxError::InvalidProfile(_))
            ));
        }
    }
}
