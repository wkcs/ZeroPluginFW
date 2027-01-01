//! 待沙箱化执行的外部命令描述（`SandboxCommand`）与环境变量/程序路径解析。

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use crate::error::SandboxError;
use crate::profile::{validate_env_key, NetworkPolicy, ProxyEndpoint, SandboxProfile};

/// 子进程标准流配置。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StdioMode {
    /// 管道捕获（由 `SandboxedChild::take_std*` 接管）。
    #[default]
    Piped,
    /// 重定向到空设备（`/dev/null` 或 `NUL`）。
    Null,
    /// 继承当前进程标准流（注意：Windows AppContainer 下仅当需要非隔离标准流时使用；受限子进程优先 `Piped`/`Null`）。
    Inherit,
}

/// Linux OS 沙箱施加时机。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LinuxApplyTiming {
    /// 默认：在 `fork()` 后、`execve()` 前的 `pre_exec` 钩子中零堆分配安装 Landlock + Seccomp（适用于任意外部命令）。
    #[default]
    PreExec,
    /// 由合作子进程（如 `zpf-plugin-host`）在预连接 UDS 后自行调用 `apply_to_current_process()` 安装（可拦截 `execve`）。
    ChildSelfApply,
}

/// 待在沙箱中执行的命令描述。
#[derive(Debug, Clone)]
pub struct SandboxCommand {
    /// 可执行程序路径或命令名。
    pub program: PathBuf,
    /// 命令行参数列表。
    pub args: Vec<OsString>,
    /// 本次命令附加的环境变量覆盖（优先级高于 `SandboxProfile.env_vars` 与白名单）。
    pub extra_env: Vec<(String, OsString)>,
    /// 标准输入模式（默认 `Piped`）。
    pub stdin: StdioMode,
    /// 标准输出模式（默认 `Piped`）。
    pub stdout: StdioMode,
    /// 标准错误模式（默认 `Piped`）。
    pub stderr: StdioMode,
    /// Linux 沙箱施加时机（默认 `PreExec`）。
    pub linux_timing: LinuxApplyTiming,
    /// Windows 特有：在启动 AppContainer 子进程前授予当前容器 SID 读写权限的本地内核句柄（如命名管道服务端句柄）。
    #[cfg(windows)]
    pub windows_grant_handles: Vec<usize>,
}

impl SandboxCommand {
    /// 基于程序路径构造默认命令（`stdin`/`stdout`/`stderr` 均为 `Piped`）。
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            extra_env: Vec::new(),
            stdin: StdioMode::Piped,
            stdout: StdioMode::Piped,
            stderr: StdioMode::Piped,
            linux_timing: LinuxApplyTiming::PreExec,
            #[cfg(windows)]
            windows_grant_handles: Vec::new(),
        }
    }

    pub fn arg(mut self, arg: impl Into<OsString>) -> Self {
        self.args.push(arg.into());
        self
    }

    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<OsString>,
    {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    pub fn env(mut self, key: impl Into<String>, value: impl Into<OsString>) -> Self {
        self.extra_env.push((key.into(), value.into()));
        self
    }

    pub fn envs<I, K, V>(mut self, vars: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<OsString>,
    {
        self.extra_env
            .extend(vars.into_iter().map(|(k, v)| (k.into(), v.into())));
        self
    }

    pub fn stdin(mut self, mode: StdioMode) -> Self {
        self.stdin = mode;
        self
    }

    pub fn stdout(mut self, mode: StdioMode) -> Self {
        self.stdout = mode;
        self
    }

    pub fn stderr(mut self, mode: StdioMode) -> Self {
        self.stderr = mode;
        self
    }

    pub fn linux_timing(mut self, timing: LinuxApplyTiming) -> Self {
        self.linux_timing = timing;
        self
    }

    /// Windows 专用：注册一个内核句柄（如本地命名管道），在启动 AppContainer 子进程前授予容器 SID 读写权限。
    #[cfg(windows)]
    pub fn windows_grant_kernel_handle(mut self, handle: std::os::windows::io::RawHandle) -> Self {
        self.windows_grant_handles.push(handle as usize);
        self
    }
}

/// 校验平台原生环境变量值不包含 NUL 字符/字节（兼容非 UTF-8 路径或字节串）。
fn validate_os_env_value(key: &str, val: &OsStr, field: &str) -> Result<(), SandboxError> {
    #[cfg(unix)]
    let has_nul = {
        use std::os::unix::ffi::OsStrExt;
        val.as_bytes().contains(&0)
    };
    #[cfg(windows)]
    let has_nul = {
        use std::os::windows::ffi::OsStrExt;
        val.encode_wide().any(|unit| unit == 0)
    };
    #[cfg(not(any(unix, windows)))]
    let has_nul = val.to_string_lossy().contains('\0');

    if has_nul {
        return Err(SandboxError::InvalidProfile(format!(
            "字段 `{field}` 中环境变量 `{key}` 的值不能包含 NUL 字符"
        )));
    }
    Ok(())
}

/// 解析最终应注入子进程的完整环境变量表（默认强制清空继承环境，绝不泄露未授权宿主变量）。
///
/// 在进入 OS 启动前对全部来源（`env_whitelist`、`host_lookup` 返回值、代理自动注入变量、
/// `proxy.extra_env`、`profile.env_vars`、`command.extra_env`）统一执行键名（非空、不含 `=`、
/// 不含控制字符/NUL）与值（不含 NUL）校验。Windows 下按 ASCII 大小写不敏感合并，高优先级来源
/// 会覆盖同键不同大小写的低优先级项。
///
/// 合并优先级（由低到高，后者覆盖前者）：
/// 1. `profile.env_whitelist` 从 `host_lookup` 提取的宿主变量；
/// 2. `NetworkPolicy::Proxy` 在 `inject_env == true` 时生成的标准代理环境变量与 `extra_env`；
/// 3. `profile.env_vars` 显式注入变量；
/// 4. `command.extra_env` 单次命令覆盖变量。
pub fn resolve_effective_env(
    profile: &SandboxProfile,
    command: &SandboxCommand,
    host_lookup: impl FnMut(&str) -> Option<OsString>,
) -> Result<Vec<(String, OsString)>, SandboxError> {
    resolve_effective_env_inner(profile, command, host_lookup, cfg!(windows))
}

/// 可指定键名大小写敏感性的内部实现（供跨平台单元测试直接验证 Windows 覆盖语义）。
pub(crate) fn resolve_effective_env_inner(
    profile: &SandboxProfile,
    command: &SandboxCommand,
    mut host_lookup: impl FnMut(&str) -> Option<OsString>,
    case_insensitive_keys: bool,
) -> Result<Vec<(String, OsString)>, SandboxError> {
    let mut map: BTreeMap<String, (String, OsString)> = BTreeMap::new();
    let mut insert = |key: &str, val: OsString, field: &str| -> Result<(), SandboxError> {
        validate_env_key(key, field)?;
        validate_os_env_value(key, &val, field)?;
        let map_key = if case_insensitive_keys {
            key.to_ascii_lowercase()
        } else {
            key.to_string()
        };
        map.insert(map_key, (key.to_string(), val));
        Ok(())
    };

    for key in &profile.env_whitelist {
        validate_env_key(key, "env_whitelist")?;
        if let Some(val) = host_lookup(key) {
            insert(key, val, "env_whitelist")?;
        }
    }

    if let NetworkPolicy::Proxy(proxy) = &profile.network {
        if proxy.inject_env {
            match &proxy.endpoint {
                ProxyEndpoint::LoopbackTcp { host, port } => {
                    let url = if host.contains(':') {
                        format!("http://[{host}]:{port}")
                    } else {
                        format!("http://{host}:{port}")
                    };
                    for k in [
                        "HTTP_PROXY",
                        "HTTPS_PROXY",
                        "ALL_PROXY",
                        "http_proxy",
                        "https_proxy",
                        "all_proxy",
                    ] {
                        insert(k, OsString::from(&url), "network.proxy.endpoint")?;
                    }
                    if !proxy.no_proxy.is_empty() {
                        let joined = proxy.no_proxy.join(",");
                        insert(
                            "NO_PROXY",
                            OsString::from(&joined),
                            "network.proxy.no_proxy",
                        )?;
                        insert(
                            "no_proxy",
                            OsString::from(&joined),
                            "network.proxy.no_proxy",
                        )?;
                    }
                }
                ProxyEndpoint::UnixSocket { path } => {
                    insert(
                        "ZPF_SANDBOX_PROXY_SOCK",
                        path.as_os_str().to_owned(),
                        "network.proxy.endpoint",
                    )?;
                }
            }
            for (k, v) in &proxy.extra_env {
                insert(k, OsString::from(v), "network.proxy.extra_env")?;
            }
        }
    }

    for (k, v) in &profile.env_vars {
        insert(k, OsString::from(v), "env_vars")?;
    }

    for (k, v) in &command.extra_env {
        insert(k, v.clone(), "command.extra_env")?;
    }

    Ok(map.into_values().collect())
}

/// 将待启动程序解析为绝对路径（含符号链接 `canonicalize` 目标），供 OS 沙箱放行其自身执行。
pub fn resolve_program_paths(
    program: &Path,
    path_env: Option<&OsStr>,
) -> Result<(PathBuf, Vec<PathBuf>), SandboxError> {
    if program.as_os_str().is_empty() {
        return Err(SandboxError::InvalidProfile(
            "待执行程序路径不能为空".to_string(),
        ));
    }

    let primary = if program.is_absolute() {
        program.to_path_buf()
    } else if program.components().count() > 1 {
        std::path::absolute(program).map_err(|e| {
            SandboxError::InvalidProfile(format!("无法规范化程序路径 `{}`: {e}", program.display()))
        })?
    } else {
        // 裸命令名：在 PATH 中查找
        let mut found = None;
        if let Some(paths) = path_env {
            for dir in std::env::split_paths(paths) {
                let cand = dir.join(program);
                if cand.is_file() {
                    found = Some(cand);
                    break;
                }
            }
        }
        match found {
            Some(p) => p,
            None => {
                return Err(SandboxError::InvalidProfile(format!(
                    "在 PATH 中找不到可执行程序 `{}`",
                    program.display()
                )));
            }
        }
    };

    let mut all = vec![primary.clone()];
    if let Ok(canon) = std::fs::canonicalize(&primary) {
        if canon != primary {
            all.push(canon);
        }
    }
    Ok((primary, all))
}

#[cfg(unix)]
pub(crate) mod unix_rlimit {
    use crate::profile::ResourceLimits;

    #[cfg(target_env = "gnu")]
    type RlimitResource = libc::__rlimit_resource_t;
    #[cfg(not(target_env = "gnu"))]
    type RlimitResource = libc::c_int;

    /// 在 `fork()` 之前预先计算好的 `rlimit` 列表（`pre_exec` 中零堆分配应用）。
    #[derive(Debug, Default, Clone)]
    pub(crate) struct PreparedRlimits {
        entries: Vec<(RlimitResource, libc::rlimit)>,
    }

    fn clamp_rlimit(res: RlimitResource, requested: u64) -> Option<(RlimitResource, libc::rlimit)> {
        let mut cur = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `cur` 为有效的对齐内存结构体指针，按 POSIX `getrlimit` 约定填充。
        if unsafe { libc::getrlimit(res, &mut cur) } != 0 {
            return None;
        }
        let req = libc::rlim_t::try_from(requested).unwrap_or(libc::RLIM_INFINITY);
        let clamped_max = cur.rlim_max.min(req);
        let clamped_cur = cur.rlim_cur.min(clamped_max);
        Some((
            res,
            libc::rlimit {
                rlim_cur: clamped_cur,
                rlim_max: clamped_max,
            },
        ))
    }

    impl PreparedRlimits {
        pub(crate) fn from_limits(limits: &ResourceLimits) -> Self {
            let mut entries = Vec::new();
            if let Some(cpu) = limits.max_cpu_time {
                let secs = cpu.as_secs().max(1);
                if let Some(e) = clamp_rlimit(libc::RLIMIT_CPU, secs) {
                    entries.push(e);
                }
            }
            if let Some(nofile) = limits.max_open_files {
                if let Some(e) = clamp_rlimit(libc::RLIMIT_NOFILE, nofile.max(16)) {
                    entries.push(e);
                }
            }
            if let Some(fsize) = limits.max_file_size_bytes {
                if let Some(e) = clamp_rlimit(libc::RLIMIT_FSIZE, fsize) {
                    entries.push(e);
                }
            }
            if let Some(mem) = limits.max_memory_bytes {
                // Linux 使用 RLIMIT_AS；macOS 因 dyld shared cache 虚拟地址映射使用 RLIMIT_DATA
                #[cfg(target_os = "macos")]
                let mem_res = libc::RLIMIT_DATA;
                #[cfg(not(target_os = "macos"))]
                let mem_res = libc::RLIMIT_AS;
                if let Some(e) = clamp_rlimit(mem_res, mem) {
                    entries.push(e);
                }
            }
            Self { entries }
        }

        /// 在 `pre_exec` 或当前进程中零堆分配施加所有预计算资源限制。
        pub(crate) fn apply_no_alloc(&self) -> Result<(), i32> {
            for &(res, lim) in &self.entries {
                // SAFETY: `lim` 已经过 `clamp_rlimit` 钳位且指向栈上有效 `libc::rlimit`。
                if unsafe { libc::setrlimit(res, &lim) } != 0 {
                    return Err(std::io::Error::last_os_error()
                        .raw_os_error()
                        .unwrap_or(libc::EPERM));
                }
            }
            Ok(())
        }
    }

    #[cfg(test)]
    mod tests {
        use std::time::Duration;

        use super::*;

        #[test]
        fn prepared_rlimits_clamps_to_current_limits_without_raising_hard_cap() {
            let empty = PreparedRlimits::from_limits(&ResourceLimits::default());
            assert!(empty.entries.is_empty());

            let limits = ResourceLimits {
                max_cpu_time: Some(Duration::from_millis(50)), // 不足 1 秒时向上钳位到 1 秒
                max_open_files: Some(4),                       // 小于 16 时保护性钳位到 16
                max_file_size_bytes: Some(1024 * 1024),
                max_memory_bytes: Some(64 * 1024 * 1024),
                ..Default::default()
            };
            let prepared = PreparedRlimits::from_limits(&limits);
            assert_eq!(prepared.entries.len(), 4);
            for &(res, lim) in &prepared.entries {
                assert!(lim.rlim_cur <= lim.rlim_max);
                let mut cur = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                assert_eq!(unsafe { libc::getrlimit(res, &mut cur) }, 0);
                assert!(lim.rlim_max <= cur.rlim_max);
                assert!(lim.rlim_cur <= cur.rlim_cur);
            }
            let cpu_entry = prepared
                .entries
                .iter()
                .find(|(res, _)| *res == libc::RLIMIT_CPU)
                .unwrap();
            assert!(cpu_entry.1.rlim_max <= 1);
            let nofile_entry = prepared
                .entries
                .iter()
                .find(|(res, _)| *res == libc::RLIMIT_NOFILE)
                .unwrap();
            assert!(nofile_entry.1.rlim_max <= 16);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::ProxyPolicy;

    #[test]
    fn env_resolution_enforces_whitelist_proxy_and_override_precedence() {
        let mut proxy = ProxyPolicy::loopback_tcp(18080, vec!["example.com".into()]);
        proxy.no_proxy = vec!["localhost".into(), "127.0.0.1".into()];
        proxy.extra_env.push(("PROXY_TOKEN".into(), "tok-1".into()));

        let profile = SandboxProfile::builder()
            .env_whitelist(["SAFE_A", "OVERRIDE_ME"])
            .env_var("OVERRIDE_ME", "from-profile")
            .env_var("CMD_OVERRIDE", "from-profile")
            .network(NetworkPolicy::Proxy(proxy))
            .build();
        let cmd = SandboxCommand::new("/bin/echo").env("CMD_OVERRIDE", "from-cmd");

        let resolved: BTreeMap<String, OsString> =
            resolve_effective_env(&profile, &cmd, |k| match k {
                "SAFE_A" => Some(OsString::from("v1")),
                "OVERRIDE_ME" => Some(OsString::from("from-host")),
                "SECRET_API_KEY" => Some(OsString::from("must-not-leak")),
                _ => None,
            })
            .unwrap()
            .into_iter()
            .collect();

        assert_eq!(resolved.get("SAFE_A"), Some(&OsString::from("v1")));
        assert!(
            !resolved.contains_key("SECRET_API_KEY"),
            "非白名单宿主变量绝不能泄露"
        );
        assert_eq!(
            resolved.get("OVERRIDE_ME"),
            Some(&OsString::from("from-profile"))
        );
        assert_eq!(
            resolved.get("CMD_OVERRIDE"),
            Some(&OsString::from("from-cmd"))
        );
        assert_eq!(
            resolved.get("HTTP_PROXY"),
            Some(&OsString::from("http://127.0.0.1:18080"))
        );
        assert_eq!(
            resolved.get("HTTPS_PROXY"),
            Some(&OsString::from("http://127.0.0.1:18080"))
        );
        assert_eq!(
            resolved.get("NO_PROXY"),
            Some(&OsString::from("localhost,127.0.0.1"))
        );
        assert_eq!(resolved.get("PROXY_TOKEN"), Some(&OsString::from("tok-1")));
    }

    #[test]
    fn uds_proxy_injects_socket_env_var() {
        let profile = SandboxProfile::builder()
            .network(NetworkPolicy::Proxy(ProxyPolicy::unix_socket(
                "/tmp/zpf-proxy.sock",
                vec![],
            )))
            .build();
        let cmd = SandboxCommand::new("/bin/echo");
        let resolved: BTreeMap<String, OsString> = resolve_effective_env(&profile, &cmd, |_| None)
            .unwrap()
            .into_iter()
            .collect();
        assert_eq!(
            resolved.get("ZPF_SANDBOX_PROXY_SOCK"),
            Some(&OsString::from("/tmp/zpf-proxy.sock"))
        );
        assert!(!resolved.contains_key("HTTP_PROXY"));
    }

    #[test]
    fn ipv6_loopback_proxy_wraps_host_in_brackets() {
        let profile = SandboxProfile::builder()
            .network(NetworkPolicy::Proxy(ProxyPolicy {
                endpoint: ProxyEndpoint::LoopbackTcp {
                    host: "::1".into(),
                    port: 9090,
                },
                allowed_domains: vec![],
                inject_env: true,
                no_proxy: vec![],
                extra_env: vec![],
            }))
            .build();
        let cmd = SandboxCommand::new("/bin/echo");
        let resolved: BTreeMap<String, OsString> = resolve_effective_env(&profile, &cmd, |_| None)
            .unwrap()
            .into_iter()
            .collect();
        assert_eq!(
            resolved.get("HTTP_PROXY"),
            Some(&OsString::from("http://[::1]:9090"))
        );
    }

    #[test]
    fn rejects_invalid_command_extra_env() {
        let profile = SandboxProfile::default();
        for bad_key in ["", "A=B", "A\0B", "A\nB"] {
            let cmd = SandboxCommand::new("/bin/echo").env(bad_key, "ok");
            assert!(
                matches!(
                    resolve_effective_env(&profile, &cmd, |_| None),
                    Err(SandboxError::InvalidProfile(_))
                ),
                "命令非法键名 `{bad_key:?}` 应被拒绝"
            );
        }

        let bad_val_cmd = SandboxCommand::new("/bin/echo").env("VALID", "abc\0def");
        assert!(matches!(
            resolve_effective_env(&profile, &bad_val_cmd, |_| None),
            Err(SandboxError::InvalidProfile(_))
        ));

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let raw_nul = OsString::from_vec(vec![0xff, b'a', 0, b'b']);
            let cmd = SandboxCommand::new("/bin/echo").env("RAW", raw_nul);
            assert!(matches!(
                resolve_effective_env(&profile, &cmd, |_| None),
                Err(SandboxError::InvalidProfile(_))
            ));
        }
    }

    #[test]
    fn resolve_program_paths_handles_empty_absolute_relative_and_path_lookup() {
        assert!(matches!(
            resolve_program_paths(Path::new(""), None),
            Err(SandboxError::InvalidProfile(_))
        ));

        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("demo-bin");
        std::fs::write(&bin, b"#!/bin/sh\n").unwrap();

        let (primary, all) = resolve_program_paths(&bin, None).unwrap();
        assert_eq!(primary, bin);
        assert!(all.contains(&bin));

        let (found, found_all) =
            resolve_program_paths(Path::new("demo-bin"), Some(dir.path().as_os_str())).unwrap();
        assert_eq!(found, bin);
        assert!(found_all.contains(&bin));

        let (rel, _) = resolve_program_paths(Path::new("sub/tool"), None).unwrap();
        assert!(rel.is_absolute());

        assert!(matches!(
            resolve_program_paths(Path::new("nonexistent-bin"), Some(dir.path().as_os_str())),
            Err(SandboxError::InvalidProfile(_))
        ));
    }

    #[test]
    fn case_insensitive_keys_override_precedence() {
        let profile = SandboxProfile::builder()
            .env_whitelist(["Path"])
            .env_var("PATH", "/from/profile")
            .network(NetworkPolicy::Proxy(ProxyPolicy::loopback_tcp(
                18080,
                vec![],
            )))
            .build();
        let cmd = SandboxCommand::new("/bin/echo").env("HtTp_PrOxY", "http://127.0.0.1:19999");

        // 模拟 Windows：按 ASCII 小写去重，高优先级来源覆盖低优先级不同大小写键
        let win_env = resolve_effective_env_inner(
            &profile,
            &cmd,
            |k| (k == "Path").then(|| OsString::from("C:\\Windows")),
            true,
        )
        .unwrap();
        let path_entries: Vec<_> = win_env
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("path"))
            .collect();
        assert_eq!(path_entries.len(), 1);
        assert_eq!(path_entries[0].0, "PATH");
        assert_eq!(path_entries[0].1, OsString::from("/from/profile"));

        let proxy_entries: Vec<_> = win_env
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("http_proxy"))
            .collect();
        assert_eq!(proxy_entries.len(), 1);
        assert_eq!(proxy_entries[0].0, "HtTp_PrOxY");
        assert_eq!(proxy_entries[0].1, OsString::from("http://127.0.0.1:19999"));

        // 大小写敏感模式（Unix）：`Path` 与 `PATH` 并存
        let unix_env: BTreeMap<String, OsString> = resolve_effective_env_inner(
            &profile,
            &cmd,
            |k| (k == "Path").then(|| OsString::from("/from/host")),
            false,
        )
        .unwrap()
        .into_iter()
        .collect();
        assert_eq!(unix_env.get("Path"), Some(&OsString::from("/from/host")));
        assert_eq!(unix_env.get("PATH"), Some(&OsString::from("/from/profile")));
    }

    #[test]
    fn rejects_invalid_env_from_all_sources() {
        let cmd = SandboxCommand::new("/bin/echo");

        // 1. env_whitelist 非法键名（即便 host_lookup 返回 None）
        let bad_wl = SandboxProfile::builder().env_whitelist(["BAD=KEY"]).build();
        assert!(matches!(
            resolve_effective_env(&bad_wl, &cmd, |_| None),
            Err(SandboxError::InvalidProfile(_))
        ));

        // 2. host_lookup 返回含 NUL 字节的值
        let ok_wl = SandboxProfile::builder().env_whitelist(["SAFE"]).build();
        assert!(matches!(
            resolve_effective_env(&ok_wl, &cmd, |_| Some(OsString::from("bad\0val"))),
            Err(SandboxError::InvalidProfile(_))
        ));

        // 3. proxy.extra_env 非法键名与含 NUL 值
        let mut bad_proxy_k = ProxyPolicy::loopback_tcp(8080, vec![]);
        bad_proxy_k.extra_env.push(("BAD\0K".into(), "ok".into()));
        let p_bad_pk = SandboxProfile::builder()
            .network(NetworkPolicy::Proxy(bad_proxy_k))
            .build();
        assert!(matches!(
            resolve_effective_env(&p_bad_pk, &cmd, |_| None),
            Err(SandboxError::InvalidProfile(_))
        ));

        let mut bad_proxy_v = ProxyPolicy::loopback_tcp(8080, vec![]);
        bad_proxy_v.extra_env.push(("TOK".into(), "a\0b".into()));
        let p_bad_pv = SandboxProfile::builder()
            .network(NetworkPolicy::Proxy(bad_proxy_v))
            .build();
        assert!(matches!(
            resolve_effective_env(&p_bad_pv, &cmd, |_| None),
            Err(SandboxError::InvalidProfile(_))
        ));

        // 4. proxy no_proxy / unix socket 含 NUL
        let mut bad_no_proxy = ProxyPolicy::loopback_tcp(8080, vec![]);
        bad_no_proxy.no_proxy.push("bad\0host".into());
        let p_bad_np = SandboxProfile::builder()
            .network(NetworkPolicy::Proxy(bad_no_proxy))
            .build();
        assert!(matches!(
            resolve_effective_env(&p_bad_np, &cmd, |_| None),
            Err(SandboxError::InvalidProfile(_))
        ));

        let p_bad_uds = SandboxProfile::builder()
            .network(NetworkPolicy::Proxy(ProxyPolicy::unix_socket(
                "/tmp/a\0b.sock",
                vec![],
            )))
            .build();
        assert!(matches!(
            resolve_effective_env(&p_bad_uds, &cmd, |_| None),
            Err(SandboxError::InvalidProfile(_))
        ));

        // 5. 未先调用 profile.validate() 时，profile.env_vars 仍被拦截
        let p_bad_var_k = SandboxProfile::builder().env_var("A=B", "ok").build();
        assert!(matches!(
            resolve_effective_env(&p_bad_var_k, &cmd, |_| None),
            Err(SandboxError::InvalidProfile(_))
        ));
        let p_bad_var_v = SandboxProfile::builder().env_var("OK", "x\0y").build();
        assert!(matches!(
            resolve_effective_env(&p_bad_var_v, &cmd, |_| None),
            Err(SandboxError::InvalidProfile(_))
        ));
    }
}
