//! `zpf-installer` 统一错误类型。

use std::path::PathBuf;

use thiserror::Error;

/// 安装、校验与锁文件操作错误。
#[derive(Debug, Error)]
pub enum InstallError {
    #[error("无效的安装来源 Spec: {0}")]
    InvalidSpec(String),

    #[error("安全策略拒绝: {0}")]
    SecurityDenied(String),

    #[error("完整性校验失败: {0}")]
    IntegrityMismatch(String),

    #[error("不安全的归档或目录: {0}")]
    UnsafeArchive(String),

    #[error("网络请求失败: {0}")]
    Network(String),

    #[error("插件清单解析或校验失败: {0}")]
    Manifest(String),

    #[error("插件 `{plugin_name}` ({origin}) 请求权限，需用户显式审批后方可安装")]
    PermissionApprovalRequired {
        plugin_name: String,
        origin: String,
        permissions: toml::Table,
    },

    #[error("Cargo 插件 `{crate_name}` 含编译期代码执行风险（{reasons:?}），需显式确认后方可源码构建")]
    CargoBuildConfirmationRequired {
        crate_name: String,
        reasons: Vec<String>,
    },

    #[error("锁文件校验漂移 `{key}`: 期望 {expected}，实际 {actual}")]
    LockDrift {
        key: String,
        expected: String,
        actual: String,
    },

    #[error("未找到目标: {0}")]
    NotFound(String),

    #[error("外部命令执行失败: {0}")]
    ProcessFailed(String),

    #[error("IO 错误 ({path}): {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

impl InstallError {
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}

pub type Result<T> = std::result::Result<T, InstallError>;
