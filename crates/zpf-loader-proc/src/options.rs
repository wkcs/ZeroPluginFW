//! `[runtime.proc]` 加载器选项解析与 `zpf-plugin-host` 宿主程序路径发现。

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::de::{self, Deserializer, Visitor};
use serde::Deserialize;
use zpf_abi::status;
use zpf_sandbox::{SandboxError, SandboxFallbackPolicy, SandboxMode};
use zpf_zpp::{DEFAULT_MAX_FRAME_SIZE, MAX_ALLOWED_FRAME_SIZE, MIN_MAX_FRAME_SIZE};

/// 加载期错误（状态码 + 中文诊断消息）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcLoadError {
    pub status: u32,
    pub message: String,
}

impl ProcLoadError {
    pub fn new(status: u32, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
}

impl fmt::Display for ProcLoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl From<SandboxError> for ProcLoadError {
    fn from(err: SandboxError) -> Self {
        let code = match &err {
            SandboxError::InvalidProfile(_) => status::INVALID_ARGUMENT,
            SandboxError::PolicyRejected { .. } | SandboxError::UnsupportedNetworkTarget(_) => {
                status::PERMISSION_DENIED
            }
            SandboxError::Unavailable(_) => status::UNAVAILABLE,
            SandboxError::Serialization(_)
            | SandboxError::Platform(_)
            | SandboxError::SpawnFailed { .. } => status::INTERNAL,
        };
        Self::new(code, err.to_string())
    }
}

/// ZPP 传输通道类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProcTransport {
    /// 默认：通过子进程 `stdin` / `stdout` 通信。
    #[default]
    Stdio,
    /// 备选：通过 `$DATA/run/` 下的 Unix Domain Socket 通信。
    Uds,
}

impl ProcTransport {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Stdio => "stdio",
            Self::Uds => "uds",
        }
    }
}

/// `zpf.loader.proc` 加载器插件自身的全局配置（来自 `init` 的 `config`）。
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoaderConfig {
    #[serde(default)]
    pub host_bin: Option<PathBuf>,
    #[serde(default)]
    pub sandbox_fallback: SandboxFallbackPolicy,
}

impl LoaderConfig {
    pub fn parse(raw: &[u8]) -> Result<Self, String> {
        if raw.is_empty() || raw.iter().all(u8::is_ascii_whitespace) {
            return Ok(Self::default());
        }
        let text = std::str::from_utf8(raw)
            .map_err(|_| "zpf.loader.proc 配置不是合法 UTF-8".to_string())?;
        toml::from_str(text).map_err(|e| format!("解析 zpf.loader.proc 配置失败: {e}"))
    }
}

fn default_five_secs() -> Duration {
    Duration::from_secs(5)
}

fn default_ten_secs() -> Duration {
    Duration::from_secs(10)
}

fn default_max_misses() -> u32 {
    3
}

fn default_max_frame_size() -> u32 {
    DEFAULT_MAX_FRAME_SIZE
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProcOptions {
    #[serde(default)]
    transport: ProcTransport,
    #[serde(default)]
    sandbox: SandboxMode,
    #[serde(default)]
    host_bin: Option<PathBuf>,
    #[serde(default = "default_five_secs", with = "humantime_serde")]
    ping_interval: Duration,
    #[serde(default = "default_five_secs", with = "humantime_serde")]
    ping_timeout: Duration,
    #[serde(default = "default_max_misses")]
    ping_max_misses: u32,
    #[serde(default = "default_five_secs", with = "humantime_serde")]
    shutdown_grace: Duration,
    #[serde(default = "default_ten_secs", with = "humantime_serde")]
    handshake_timeout: Duration,
    #[serde(
        default = "default_max_frame_size",
        deserialize_with = "deserialize_byte_size"
    )]
    max_frame_size: u32,
}

/// 校验通过后的 `[runtime.proc]` 运行选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcOptions {
    pub transport: ProcTransport,
    pub sandbox: SandboxMode,
    pub host_bin: Option<PathBuf>,
    pub ping_interval: Duration,
    pub ping_timeout: Duration,
    pub ping_max_misses: u32,
    pub shutdown_grace: Duration,
    pub handshake_timeout: Duration,
    pub max_frame_size: u32,
}

impl Default for ProcOptions {
    fn default() -> Self {
        Self {
            transport: ProcTransport::Stdio,
            sandbox: SandboxMode::Auto,
            host_bin: None,
            ping_interval: default_five_secs(),
            ping_timeout: default_five_secs(),
            ping_max_misses: default_max_misses(),
            shutdown_grace: default_five_secs(),
            handshake_timeout: default_ten_secs(),
            max_frame_size: default_max_frame_size(),
        }
    }
}

impl ProcOptions {
    /// 从 `ZLoadRequest.options` 的 TOML 字节解析并校验。
    pub fn parse(raw: &[u8]) -> Result<Self, ProcLoadError> {
        if raw.is_empty() || raw.iter().all(u8::is_ascii_whitespace) {
            return Ok(Self::default());
        }
        let text = std::str::from_utf8(raw).map_err(|_| {
            ProcLoadError::new(
                status::INVALID_ARGUMENT,
                "[runtime.proc] 选项不是合法 UTF-8",
            )
        })?;
        let parsed: RawProcOptions = toml::from_str(text).map_err(|e| {
            ProcLoadError::new(
                status::INVALID_ARGUMENT,
                format!("解析 [runtime.proc] 选项失败: {e}"),
            )
        })?;

        #[cfg(not(any(unix, windows)))]
        if parsed.transport == ProcTransport::Uds {
            return Err(ProcLoadError::new(
                status::INVALID_ARGUMENT,
                "当前平台不支持 [runtime.proc] transport = \"uds\"",
            ));
        }

        if parsed.ping_max_misses == 0 {
            return Err(ProcLoadError::new(
                status::INVALID_ARGUMENT,
                "[runtime.proc] ping_max_misses 必须 >= 1",
            ));
        }
        if parsed.ping_timeout.is_zero() {
            return Err(ProcLoadError::new(
                status::INVALID_ARGUMENT,
                "[runtime.proc] ping_timeout 必须 > 0",
            ));
        }
        if parsed.shutdown_grace.is_zero() {
            return Err(ProcLoadError::new(
                status::INVALID_ARGUMENT,
                "[runtime.proc] shutdown_grace 必须 > 0",
            ));
        }
        if parsed.handshake_timeout.is_zero() {
            return Err(ProcLoadError::new(
                status::INVALID_ARGUMENT,
                "[runtime.proc] handshake_timeout 必须 > 0",
            ));
        }
        if parsed.max_frame_size < MIN_MAX_FRAME_SIZE
            || parsed.max_frame_size > MAX_ALLOWED_FRAME_SIZE
        {
            return Err(ProcLoadError::new(
                status::INVALID_ARGUMENT,
                format!(
                    "[runtime.proc] max_frame_size ({}) 超出允许范围 [{MIN_MAX_FRAME_SIZE}, {MAX_ALLOWED_FRAME_SIZE}]",
                    parsed.max_frame_size
                ),
            ));
        }

        Ok(Self {
            transport: parsed.transport,
            sandbox: parsed.sandbox,
            host_bin: parsed.host_bin,
            ping_interval: parsed.ping_interval,
            ping_timeout: parsed.ping_timeout,
            ping_max_misses: parsed.ping_max_misses,
            shutdown_grace: parsed.shutdown_grace,
            handshake_timeout: parsed.handshake_timeout,
            max_frame_size: parsed.max_frame_size,
        })
    }
}

fn parse_byte_size_str(raw: &str) -> Result<u32, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("字节大小不能为空".to_string());
    }
    let split_idx = trimmed
        .find(|c: char| !c.is_ascii_digit() && c != '_')
        .unwrap_or(trimmed.len());
    let num_part = trimmed[..split_idx].replace('_', "");
    let unit_part = trimmed[split_idx..].trim().to_ascii_lowercase();
    let base: u64 = num_part
        .parse()
        .map_err(|_| format!("非法的字节数值 `{trimmed}`"))?;
    let mult: u64 = match unit_part.as_str() {
        "" | "b" => 1,
        "kib" => 1024,
        "mib" => 1024 * 1024,
        "gib" => 1024 * 1024 * 1024,
        "kb" => 1000,
        "mb" => 1_000_000,
        "gb" => 1_000_000_000,
        other => return Err(format!("不支持的字节单位 `{other}`")),
    };
    let bytes = base
        .checked_mul(mult)
        .ok_or_else(|| format!("字节大小 `{trimmed}` 溢出"))?;
    u32::try_from(bytes).map_err(|_| format!("字节大小 `{trimmed}` 超过 u32 上限"))
}

fn deserialize_byte_size<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u32, D::Error> {
    struct SizeVisitor;

    impl Visitor<'_> for SizeVisitor {
        type Value = u32;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("正整数或带单位字节字符串（如 \"16MiB\"、\"64KiB\"）")
        }

        fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
            u32::try_from(v).map_err(|_| E::custom(format!("max_frame_size 数值 {v} 非法")))
        }

        fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
            u32::try_from(v).map_err(|_| E::custom(format!("max_frame_size 数值 {v} 超出 u32")))
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
            parse_byte_size_str(v).map_err(E::custom)
        }
    }

    deserializer.deserialize_any(SizeVisitor)
}

fn host_exe_name() -> &'static str {
    if cfg!(windows) {
        "zpf-plugin-host.exe"
    } else {
        "zpf-plugin-host"
    }
}

/// 按 5 级优先级发现 `zpf-plugin-host` 可执行文件路径（生产入口）。
pub fn resolve_host_bin(
    options: &ProcOptions,
    loader_cfg: &LoaderConfig,
) -> Result<PathBuf, ProcLoadError> {
    let env_host = std::env::var_os("ZPF_PLUGIN_HOST").map(PathBuf::from);
    let current_exe = std::env::current_exe().ok();
    let path_var = std::env::var_os("PATH");
    resolve_host_bin_with(
        options.host_bin.as_deref(),
        loader_cfg.host_bin.as_deref(),
        env_host.as_deref(),
        current_exe.as_deref(),
        path_var.as_deref(),
    )
}

pub(crate) fn resolve_host_bin_with(
    opt_bin: Option<&Path>,
    cfg_bin: Option<&Path>,
    env_bin: Option<&Path>,
    current_exe: Option<&Path>,
    path_env: Option<&std::ffi::OsStr>,
) -> Result<PathBuf, ProcLoadError> {
    // 1. 插件 [runtime.proc] host_bin
    if let Some(p) = opt_bin.filter(|p| !p.as_os_str().is_empty()) {
        return validate_explicit_bin(p, "[runtime.proc].host_bin");
    }
    // 2. 加载器自身 config.host_bin
    if let Some(p) = cfg_bin.filter(|p| !p.as_os_str().is_empty()) {
        return validate_explicit_bin(p, "zpf.loader.proc config.host_bin");
    }
    // 3. 宿主进程环境变量 ZPF_PLUGIN_HOST
    if let Some(p) = env_bin.filter(|p| !p.as_os_str().is_empty()) {
        return validate_explicit_bin(p, "ZPF_PLUGIN_HOST");
    }
    // 4. 当前可执行文件同目录下的 zpf-plugin-host
    let bin_name = host_exe_name();
    if let Some(sibling) = current_exe
        .and_then(Path::parent)
        .map(|dir| dir.join(bin_name))
    {
        if sibling.is_file() {
            return Ok(sibling);
        }
    }
    // 5. 宿主 PATH 搜索
    if let Some(paths) = path_env {
        for dir in std::env::split_paths(paths) {
            let candidate = dir.join(bin_name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }

    Err(ProcLoadError::new(
        status::NOT_FOUND,
        format!("找不到子进程宿主可执行文件 `{bin_name}`（已检查 [runtime.proc].host_bin、加载器配置、ZPF_PLUGIN_HOST、同目录及 PATH）"),
    ))
}

fn validate_explicit_bin(path: &Path, source: &str) -> Result<PathBuf, ProcLoadError> {
    match std::fs::metadata(path) {
        Ok(meta) if meta.is_file() => std::path::absolute(path).map_err(|e| {
            ProcLoadError::new(
                status::INVALID_ARGUMENT,
                format!("无法解析 {source} 路径 `{}`: {e}", path.display()),
            )
        }),
        Ok(_) => Err(ProcLoadError::new(
            status::INVALID_ARGUMENT,
            format!("{source} 指定的路径 `{}` 不是普通文件", path.display()),
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(ProcLoadError::new(
            status::NOT_FOUND,
            format!("{source} 指定的宿主程序 `{}` 不存在", path.display()),
        )),
        Err(e) => Err(ProcLoadError::new(
            status::INVALID_ARGUMENT,
            format!("无法访问 {source} 路径 `{}`: {e}", path.display()),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_options_use_defaults() {
        let opts = ProcOptions::parse(b"").unwrap();
        assert_eq!(opts, ProcOptions::default());
        assert_eq!(opts.transport, ProcTransport::Stdio);
        assert_eq!(opts.ping_interval, Duration::from_secs(5));
        assert_eq!(opts.ping_timeout, Duration::from_secs(5));
        assert_eq!(opts.ping_max_misses, 3);
        assert_eq!(opts.shutdown_grace, Duration::from_secs(5));
        assert_eq!(opts.handshake_timeout, Duration::from_secs(10));
        assert_eq!(opts.max_frame_size, 16 * 1024 * 1024);
    }

    #[test]
    fn full_valid_options_parse_cleanly() {
        let toml = br#"
            transport = "uds"
            host_bin = "/opt/zpf/zpf-plugin-host"
            ping_interval = "200ms"
            ping_timeout = "1s"
            ping_max_misses = 5
            shutdown_grace = "2s"
            handshake_timeout = "3s"
            max_frame_size = "64KiB"
        "#;
        let opts = ProcOptions::parse(toml).unwrap();
        assert_eq!(opts.transport, ProcTransport::Uds);
        assert_eq!(
            opts.host_bin.as_deref(),
            Some(Path::new("/opt/zpf/zpf-plugin-host"))
        );
        assert_eq!(opts.ping_interval, Duration::from_millis(200));
        assert_eq!(opts.ping_timeout, Duration::from_secs(1));
        assert_eq!(opts.ping_max_misses, 5);
        assert_eq!(opts.shutdown_grace, Duration::from_secs(2));
        assert_eq!(opts.handshake_timeout, Duration::from_secs(3));
        assert_eq!(opts.max_frame_size, 64 * 1024);
    }

    #[test]
    fn invalid_fields_and_bounds_are_rejected() {
        for bad in [
            b"unknown_key = 1".as_slice(),
            b"transport = \"tcp\"".as_slice(),
            b"ping_max_misses = 0".as_slice(),
            b"ping_timeout = \"0s\"".as_slice(),
            b"max_frame_size = \"32KiB\"".as_slice(),
            b"max_frame_size = \"512MiB\"".as_slice(),
            b"ping_interval = \"not-a-duration\"".as_slice(),
        ] {
            let err = ProcOptions::parse(bad).unwrap_err();
            assert_eq!(err.status, status::INVALID_ARGUMENT, "{err}");
        }
    }

    #[test]
    fn host_bin_discovery_follows_strict_priority() {
        let tmp = tempfile::tempdir().unwrap();
        let make_bin = |sub: &str, name: &str| {
            let dir = tmp.path().join(sub);
            std::fs::create_dir_all(&dir).unwrap();
            let p = dir.join(name);
            std::fs::write(&p, b"#!/bin/sh\n").unwrap();
            p
        };
        let exe_name = host_exe_name();
        let b_opt = make_bin("opt", "custom1");
        let b_cfg = make_bin("cfg", "custom2");
        let b_env = make_bin("env", "custom3");
        let sibling_host = make_bin("sib", exe_name);
        let fake_current_exe = tmp.path().join("sib").join("my-app");
        let path_host = make_bin("pathdir", exe_name);
        let path_os = tmp.path().join("pathdir").into_os_string();

        // 1 > 2 > 3 > 4 > 5
        assert_eq!(
            resolve_host_bin_with(
                Some(&b_opt),
                Some(&b_cfg),
                Some(&b_env),
                Some(&fake_current_exe),
                Some(&path_os)
            )
            .unwrap(),
            b_opt
        );
        assert_eq!(
            resolve_host_bin_with(
                None,
                Some(&b_cfg),
                Some(&b_env),
                Some(&fake_current_exe),
                Some(&path_os)
            )
            .unwrap(),
            b_cfg
        );
        assert_eq!(
            resolve_host_bin_with(
                None,
                None,
                Some(&b_env),
                Some(&fake_current_exe),
                Some(&path_os)
            )
            .unwrap(),
            b_env
        );
        assert_eq!(
            resolve_host_bin_with(None, None, None, Some(&fake_current_exe), Some(&path_os))
                .unwrap(),
            sibling_host
        );
        assert_eq!(
            resolve_host_bin_with(None, None, None, None, Some(&path_os)).unwrap(),
            path_host
        );

        // 不存在或指向目录返回明确错误
        let missing = tmp.path().join("missing-host");
        let err = resolve_host_bin_with(Some(&missing), None, None, None, None).unwrap_err();
        assert_eq!(err.status, status::NOT_FOUND);

        let dir_err = resolve_host_bin_with(Some(tmp.path()), None, None, None, None).unwrap_err();
        assert_eq!(dir_err.status, status::INVALID_ARGUMENT);
    }
}
