//! `[runtime.exec]` 插件选项解析校验。

use std::time::Duration;

use serde::Deserialize;
use zpf_abi::status;
use zpf_loader_proc::options::{ProcLoadError, ProcOptions, ProcTransport};

const DEFAULT_MAX_FRAME_SIZE: u32 = 16 * 1024 * 1024;
const MIN_MAX_FRAME_SIZE: u64 = 64 * 1024;
const MAX_MAX_FRAME_SIZE: u64 = 256 * 1024 * 1024;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawExecOptions {
    #[serde(default)]
    args: Vec<String>,
    pass_standard_args: Option<bool>,
    transport: Option<ProcTransport>,
    #[serde(default, with = "humantime_serde")]
    ping_interval: Option<Duration>,
    #[serde(default, with = "humantime_serde")]
    ping_timeout: Option<Duration>,
    ping_max_misses: Option<u32>,
    #[serde(default, with = "humantime_serde")]
    shutdown_grace: Option<Duration>,
    #[serde(default, with = "humantime_serde")]
    handshake_timeout: Option<Duration>,
    max_frame_size: Option<SizeVal>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum SizeVal {
    Int(u64),
    Text(String),
}

impl SizeVal {
    fn into_bytes(self) -> Result<u64, ProcLoadError> {
        match self {
            Self::Int(v) => Ok(v),
            Self::Text(s) => {
                let s = s.trim();
                let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
                let (num_part, unit_part) = s.split_at(split);
                let n: u64 = num_part.parse().map_err(|_| {
                    ProcLoadError::new(status::INVALID_ARGUMENT, format!("无效的大小 `{s}`"))
                })?;
                let mult: u64 = match unit_part.trim() {
                    "" | "B" => 1,
                    "KiB" => 1 << 10,
                    "MiB" => 1 << 20,
                    "GiB" => 1 << 30,
                    other => {
                        return Err(ProcLoadError::new(
                            status::INVALID_ARGUMENT,
                            format!("不支持的大小单位 `{other}`"),
                        ))
                    }
                };
                n.checked_mul(mult).ok_or_else(|| {
                    ProcLoadError::new(status::INVALID_ARGUMENT, format!("大小 `{s}` 溢出"))
                })
            }
        }
    }
}

/// 解析通过后的单插件 `[runtime.exec]` 选项。
#[derive(Debug, Clone)]
pub struct ExecRuntimeOptions {
    /// 附加传给可执行程序的命令行参数。
    pub args: Vec<String>,
    /// 是否自动追加 `--plugin-id <id> --codec <msgpack|json>`（默认 `true`）。
    pub pass_standard_args: bool,
    pub transport: ProcTransport,
    pub ping_interval: Duration,
    pub ping_timeout: Duration,
    pub ping_max_misses: u32,
    pub shutdown_grace: Duration,
    pub handshake_timeout: Duration,
    pub max_frame_size: u32,
}

impl Default for ExecRuntimeOptions {
    fn default() -> Self {
        Self {
            args: Vec::new(),
            pass_standard_args: true,
            transport: ProcTransport::Stdio,
            ping_interval: Duration::from_secs(5),
            ping_timeout: Duration::from_secs(5),
            ping_max_misses: 3,
            shutdown_grace: Duration::from_secs(5),
            handshake_timeout: Duration::from_secs(10),
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
        }
    }
}

impl ExecRuntimeOptions {
    pub fn parse(raw: &[u8]) -> Result<Self, ProcLoadError> {
        let mut out = Self::default();
        if raw.is_empty() || raw.iter().all(u8::is_ascii_whitespace) {
            return Ok(out);
        }
        let text = std::str::from_utf8(raw).map_err(|_| {
            ProcLoadError::new(
                status::INVALID_ARGUMENT,
                "[runtime.exec] 选项不是合法 UTF-8",
            )
        })?;
        let parsed: RawExecOptions = toml::from_str(text).map_err(|e| {
            ProcLoadError::new(
                status::INVALID_ARGUMENT,
                format!("解析 [runtime.exec] 失败: {e}"),
            )
        })?;

        out.args = parsed.args;
        if let Some(flag) = parsed.pass_standard_args {
            out.pass_standard_args = flag;
        }
        if let Some(t) = parsed.transport {
            out.transport = t;
        }
        if let Some(d) = parsed.ping_interval {
            out.ping_interval = d;
        }
        if let Some(d) = parsed.ping_timeout {
            if d.is_zero() {
                return Err(ProcLoadError::new(
                    status::INVALID_ARGUMENT,
                    "[runtime.exec] ping_timeout 必须大于 0",
                ));
            }
            out.ping_timeout = d;
        }
        if let Some(m) = parsed.ping_max_misses {
            if m == 0 {
                return Err(ProcLoadError::new(
                    status::INVALID_ARGUMENT,
                    "[runtime.exec] ping_max_misses 必须大于 0",
                ));
            }
            out.ping_max_misses = m;
        }
        if let Some(d) = parsed.shutdown_grace {
            out.shutdown_grace = d;
        }
        if let Some(d) = parsed.handshake_timeout {
            if d.is_zero() {
                return Err(ProcLoadError::new(
                    status::INVALID_ARGUMENT,
                    "[runtime.exec] handshake_timeout 必须大于 0",
                ));
            }
            out.handshake_timeout = d;
        }
        if let Some(sz) = parsed.max_frame_size {
            let bytes = sz.into_bytes()?;
            if !(MIN_MAX_FRAME_SIZE..=MAX_MAX_FRAME_SIZE).contains(&bytes) {
                return Err(ProcLoadError::new(
                    status::INVALID_ARGUMENT,
                    format!(
                        "[runtime.exec] max_frame_size ({bytes}) 必须在 {MIN_MAX_FRAME_SIZE}..={MAX_MAX_FRAME_SIZE} 范围内"
                    ),
                ));
            }
            out.max_frame_size = bytes as u32;
        }
        Ok(out)
    }

    pub fn to_proc_options(&self) -> ProcOptions {
        ProcOptions {
            transport: self.transport,
            sandbox: zpf_loader_proc::sandbox::SandboxMode::Auto,
            host_bin: None,
            ping_interval: self.ping_interval,
            ping_timeout: self.ping_timeout,
            ping_max_misses: self.ping_max_misses,
            shutdown_grace: self.shutdown_grace,
            handshake_timeout: self.handshake_timeout,
            max_frame_size: self.max_frame_size,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_exec_runtime_options() {
        let raw =
            b"args = [\"--mode\", \"worker\"]\ntransport = \"uds\"\nmax_frame_size = \"1MiB\"\n";
        let opts = ExecRuntimeOptions::parse(raw).unwrap();
        assert_eq!(opts.args, vec!["--mode", "worker"]);
        assert_eq!(opts.transport, ProcTransport::Uds);
        assert_eq!(opts.max_frame_size, 1024 * 1024);
    }
}
