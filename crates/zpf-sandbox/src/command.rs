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
/// 在进入 OS 启动前对 `command.extra_env` 执行与 `profile.env_vars` 一致的键名（非空、不含 `=`、
/// 不含控制字符/NUL）与值（不含 NUL）校验。
///
/// 合并优先级（由低到高，后者覆盖前者）：
/// 1. `profile.env_whitelist` 从 `host_lookup` 提取的宿主变量；
/// 2. `NetworkPolicy::Proxy` 在 `inject_env == true` 时生成的标准代理环境变量与 `extra_env`；
/// 3. `profile.env_vars` 显式注入变量；
/// 4. `command.extra_env` 单次命令覆盖变量。
pub fn resolve_effective_env(
    profile: &SandboxProfile,
    command: &SandboxCommand,
    mut host_lookup: impl FnMut(&str) -> Option<OsString>,
) -> Result<Vec<(String, OsString)>, SandboxError> {
    for (k, v) in &command.extra_env {
        validate_env_key(k, "command.extra_env")?;
        validate_os_env_value(k, v, "command.extra_env")?;
    }

    let mut map: BTreeMap<String, OsString> = BTreeMap::new();

    for key in &profile.env_whitelist {
        if let Some(val) = host_lookup(key) {
            map.insert(key.clone(), val);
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
                        map.insert(k.to_string(), OsString::from(&url));
                    }
                    if !proxy.no_proxy.is_empty() {
                        let joined = proxy.no_proxy.join(",");
                        map.insert("NO_PROXY".to_string(), OsString::from(&joined));
                        map.insert("no_proxy".to_string(), OsString::from(&joined));
                    }
                }
                ProxyEndpoint::UnixSocket { path } => {
                    map.insert(
                        "ZPF_SANDBOX_PROXY_SOCK".to_string(),
                        path.as_os_str().to_owned(),
                    );
                }
            }
            for (k, v) in &proxy.extra_env {
                map.insert(k.clone(), OsString::from(v));
            }
        }
    }

    for (k, v) in &profile.env_vars {
        map.insert(k.clone(), OsString::from(v));
    }

    for (k, v) in &command.extra_env {
        map.insert(k.clone(), v.clone());
    }

    Ok(map.into_iter().collect())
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
}
