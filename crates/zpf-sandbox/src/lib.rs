//! zpf 三平台操作系统级进程沙箱库（Linux Landlock+Seccomp / macOS `sandbox-exec` / Windows AppContainer+Job Object）。
//!
//! 既供框架进程外加载器（`zpf-loader-proc` / `zpf-plugin-host`）使用，也可被上层应用直接用于沙箱化任意外部命令。

pub mod capabilities;
pub mod child;
pub mod command;
pub mod error;
#[cfg(target_os = "linux")]
mod linux;
pub mod linux_bpf;
pub mod macos;
pub mod profile;
#[cfg(target_os = "windows")]
mod windows;
pub mod windows_plan;

pub use capabilities::{
    evaluate_plan, probe_uncached, supports, FallbackAudit, FallbackAuditKind,
    ProfileSupportReport, SandboxCapabilities, SandboxDecision,
};
pub use child::{
    ChildStderr, ChildStdin, ChildStdout, ExitStatus, SandboxedChild, SandboxedOutput,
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

/// 在当前进程内施加 OS 级沙箱（供合作子进程如 `zpf-plugin-host` 在预连 UDS 后、创建线程池前调用）。
///
/// - Linux：施加 `rlimit` + `PR_SET_NO_NEW_PRIVS` + Landlock + Seccomp（完整拦截 `execve`/`execveat`）。
/// - macOS / Windows：子进程已在 `spawn` 阶段由 `sandbox-exec` 或 AppContainer 隔离，此处仅校验策略并返回 `Ok(())`。
pub fn apply_to_current_process(profile: &SandboxProfile) -> Result<(), SandboxError> {
    profile.validate()?;
    #[cfg(target_os = "linux")]
    {
        linux::apply_current_process(profile)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(())
    }
}

fn sanitize_subject(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { '_' } else { c })
        .collect();
    if cleaned.trim().is_empty() {
        "command".to_string()
    } else {
        cleaned
    }
}

/// 在当前平台的 OS 沙箱中异步启动任意外部命令，返回受管子进程句柄 [`SandboxedChild`]。
pub async fn spawn(
    command: &SandboxCommand,
    profile: &SandboxProfile,
) -> Result<SandboxedChild, SandboxError> {
    profile.validate()?;
    let path_env = std::env::var_os("PATH");
    let (primary_program, program_paths) =
        resolve_program_paths(&command.program, path_env.as_deref())?;

    let raw_subject = profile
        .sandbox_id
        .as_deref()
        .or_else(|| primary_program.file_name().and_then(|s| s.to_str()))
        .unwrap_or("command");
    let subject = sanitize_subject(raw_subject);

    let decision = evaluate_plan(supports(), profile, &subject)?;
    let audit_warning = decision
        .fallback_audit
        .as_ref()
        .map(|a| a.format_message("sandbox", &subject));
    if let Some(msg) = &audit_warning {
        tracing::warn!(target: "zpf_sandbox", "[audit:dangerous-option] {msg}");
    }

    #[cfg(target_os = "linux")]
    {
        linux::spawn_linux(
            command,
            &primary_program,
            &program_paths,
            profile,
            decision.apply_os_sandbox,
            audit_warning,
        )
        .await
    }
    #[cfg(target_os = "macos")]
    {
        macos::spawn_macos(
            command,
            &primary_program,
            &program_paths,
            profile,
            decision.apply_os_sandbox,
            audit_warning,
        )
        .await
    }
    #[cfg(target_os = "windows")]
    {
        windows::spawn_windows(
            command,
            &primary_program,
            &program_paths,
            profile,
            &subject,
            decision.apply_os_sandbox,
            audit_warning,
        )
        .await
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        use std::process::Stdio;
        let to_stdio = |m: StdioMode| match m {
            StdioMode::Piped => Stdio::piped(),
            StdioMode::Null => Stdio::null(),
            StdioMode::Inherit => Stdio::inherit(),
        };
        let envs = resolve_effective_env(profile, command, |k| std::env::var_os(k))?;
        let mut cmd = tokio::process::Command::new(&primary_program);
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
        let child = cmd.spawn().map_err(|source| SandboxError::SpawnFailed {
            program: primary_program,
            source,
        })?;
        Ok(SandboxedChild::from_tokio(
            child,
            false,
            profile.limits.kill_on_drop,
            false,
            audit_warning,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::sanitize_subject;

    #[test]
    fn sanitize_subject_replaces_control_chars_and_falls_back_when_blank() {
        assert_eq!(sanitize_subject("demo.tool"), "demo.tool");
        assert_eq!(sanitize_subject("bad\r\nname\0!\t"), "bad__name_!_");
        assert_eq!(sanitize_subject(""), "command");
        assert_eq!(sanitize_subject("   "), "command");
    }
}
