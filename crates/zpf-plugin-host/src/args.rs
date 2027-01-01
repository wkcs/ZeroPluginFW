//! `zpf-plugin-host` 命令行参数解析与校验。
//!
//! 严禁支持任何网络端口监听参数（ADR-010），仅支持 `stdio` 与 `uds` 传输通道。

use std::path::PathBuf;

use clap::{Parser, ValueEnum};
use zpf_zpp::{ZppCodec, HANDSHAKE_MAX_FRAME_SIZE};

/// 传输通道类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TransportKind {
    /// 标准输入/输出流。
    Stdio,
    /// Unix Domain Socket。
    Uds,
}

/// 命令行原始参数。
#[derive(Debug, Parser)]
#[command(name = "zpf-plugin-host", about = "zpf 原生插件进程外宿主")]
struct RawArgs {
    /// 待加载的原生插件动态库路径。
    #[arg(long)]
    library: PathBuf,

    /// ZPP 传输通道（stdio 或 uds）。
    #[arg(long, value_enum, default_value_t = TransportKind::Stdio)]
    transport: TransportKind,

    /// 当 `--transport uds` 时连接的 Unix Domain Socket 路径。
    #[arg(long)]
    uds: Option<PathBuf>,

    /// ZPP 线上编码（msgpack 或 json）。
    #[arg(long, default_value = "msgpack")]
    codec: String,

    /// 插件完整标识（如 `test.echo@1.0.0#7q3kx2ab`）。
    #[arg(long)]
    plugin_id: String,

    /// 建议插件运行时使用的工作线程数（0 表示使用 SDK 默认值）。
    #[arg(long, default_value_t = 0)]
    worker_threads: u32,

    /// 握手前的初始最大单帧字节数。
    #[arg(long, default_value_t = HANDSHAKE_MAX_FRAME_SIZE)]
    max_frame_size: u32,

    /// 可选的 OS 级沙箱策略 JSON（由 `zpf.loader.proc` 生成并传入）。
    #[arg(long)]
    sandbox_profile: Option<String>,
}

/// 校验通过后的宿主启动参数。
#[derive(Debug, Clone)]
pub struct HostArgs {
    pub library: PathBuf,
    pub transport: TransportKind,
    pub uds_path: Option<PathBuf>,
    pub codec: ZppCodec,
    pub plugin_id: String,
    pub worker_threads: u32,
    pub max_frame_size: u32,
    pub sandbox_profile: Option<zpf_sandbox::SandboxProfile>,
}

impl HostArgs {
    /// 从当前进程命令行解析并校验参数。
    pub fn parse_env() -> Result<Self, String> {
        let raw = RawArgs::try_parse().map_err(|e| e.to_string())?;
        Self::from_raw(raw)
    }

    fn from_raw(raw: RawArgs) -> Result<Self, String> {
        let codec = ZppCodec::parse_str(&raw.codec).map_err(|e| e.to_string())?;
        if raw.plugin_id.trim().is_empty() {
            return Err("--plugin-id 不能为空".to_string());
        }
        if raw.max_frame_size == 0 {
            return Err("--max-frame-size 必须大于 0".to_string());
        }
        match raw.transport {
            TransportKind::Stdio => {
                if raw.uds.is_some() {
                    return Err("--transport stdio 时不应指定 --uds".to_string());
                }
            }
            TransportKind::Uds => {
                #[cfg(not(any(unix, windows)))]
                {
                    return Err("当前平台不支持 --transport uds".to_string());
                }
                #[cfg(any(unix, windows))]
                if raw.uds.is_none() {
                    return Err("--transport uds 必须同时提供 --uds <路径>".to_string());
                }
            }
        }
        let sandbox_profile = match raw.sandbox_profile {
            Some(s) => Some(
                zpf_sandbox::SandboxProfile::from_json(&s)
                    .map_err(|e| format!("解析 --sandbox-profile 失败: {e}"))?,
            ),
            None => None,
        };

        Ok(Self {
            library: raw.library,
            transport: raw.transport,
            uds_path: raw.uds,
            codec,
            plugin_id: raw.plugin_id,
            worker_threads: raw.worker_threads,
            max_frame_size: raw.max_frame_size,
            sandbox_profile,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uds_requires_socket_path() {
        let raw = RawArgs::try_parse_from([
            "zpf-plugin-host",
            "--library",
            "/tmp/liba.so",
            "--transport",
            "uds",
            "--plugin-id",
            "test.a@1.0.0#7q3kx2ab",
        ])
        .unwrap();
        let err = HostArgs::from_raw(raw).unwrap_err();
        assert!(err.contains("--uds"), "{err}");
    }

    #[test]
    fn valid_stdio_and_json_codec() {
        let raw = RawArgs::try_parse_from([
            "zpf-plugin-host",
            "--library",
            "/tmp/liba.so",
            "--transport",
            "stdio",
            "--codec",
            "json",
            "--plugin-id",
            "test.a@1.0.0#7q3kx2ab",
            "--worker-threads",
            "2",
        ])
        .unwrap();
        let args = HostArgs::from_raw(raw).unwrap();
        assert_eq!(args.transport, TransportKind::Stdio);
        assert_eq!(args.codec, ZppCodec::Json);
        assert_eq!(args.worker_threads, 2);
    }

    #[test]
    fn parses_sandbox_profile_json_and_rejects_invalid_json() {
        let profile = zpf_sandbox::SandboxProfile::builder()
            .read_path("/workspace/ro")
            .write_path("/workspace/rw")
            .build();
        let json = profile.to_json().unwrap();
        let raw = RawArgs::try_parse_from([
            "zpf-plugin-host",
            "--library",
            "/tmp/liba.so",
            "--transport",
            "stdio",
            "--plugin-id",
            "test.a@1.0.0#7q3kx2ab",
            "--sandbox-profile",
            &json,
        ])
        .unwrap();
        let args = HostArgs::from_raw(raw).unwrap();
        assert_eq!(args.sandbox_profile, Some(profile));

        let bad_raw = RawArgs::try_parse_from([
            "zpf-plugin-host",
            "--library",
            "/tmp/liba.so",
            "--transport",
            "stdio",
            "--plugin-id",
            "test.a@1.0.0#7q3kx2ab",
            "--sandbox-profile",
            "{not-valid-json",
        ])
        .unwrap();
        assert!(HostArgs::from_raw(bad_raw).is_err());
    }
}
