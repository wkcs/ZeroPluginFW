//! `zpf-sandbox` 结构化错误定义。

use std::path::PathBuf;

use thiserror::Error;

/// 沙箱配置校验、能力判定、策略生成与受限进程启动期间可能返回的错误。
#[derive(Debug, Error)]
pub enum SandboxError {
    /// 沙箱策略或命令行配置非法（如路径含控制字符、端口为 0、非 UTF-8 路径）。
    #[error("沙箱配置无效: {0}")]
    InvalidProfile(String),

    /// 严格模式或拒绝降级策略下，当前平台无法强制执行全部所需隔离项。
    #[error("平台 `{platform}` 的 OS 沙箱无法强制执行 [{missing_desc}] 权限: {detail}", missing_desc = missing.join(", "))]
    PolicyRejected {
        platform: &'static str,
        missing: Vec<String>,
        detail: String,
    },

    /// 当前平台沙箱后端无法精确表达目标网络规则（如 macOS SBPL 不支持具体域名或数字 IP）。
    #[error("当前平台沙箱不支持该网络目标: {0}")]
    UnsupportedNetworkTarget(String),

    /// 依赖的平台沙箱工具不可用（如 macOS `/usr/bin/sandbox-exec` 缺失）。
    #[error("平台沙箱后端不可用: {0}")]
    Unavailable(String),

    /// `SandboxProfile` JSON 序列化或反序列化失败。
    #[error("沙箱策略序列化/反序列化失败: {0}")]
    Serialization(String),

    /// 操作系统沙箱系统调用或 Win32 API 失败。
    #[error("OS 沙箱实施失败: {0}")]
    Platform(String),

    /// 拉起受限子进程失败。
    #[error("启动受限子进程 `{}` 失败: {source}", program.display())]
    SpawnFailed {
        program: PathBuf,
        #[source]
        source: std::io::Error,
    },
}
