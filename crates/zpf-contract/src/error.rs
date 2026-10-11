//! 契约工具链的错误类型。

/// 契约解析、展开或读回时的错误。
///
/// `path` 是出错位置的逻辑路径（例如 `session.ping.m` 表示接口 `session` 中
/// 函数 `ping` 的参数 `m`），`file` 是出错的文件名（如果已知）。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{}{}: {message}", .file.as_deref().map(|f| format!("{f}: ")).unwrap_or_default(), .path)]
pub struct ContractError {
    /// 出错的文件名。
    pub file: Option<String>,
    /// 出错位置的逻辑路径。
    pub path: String,
    /// 错误说明。
    pub message: String,
}

impl ContractError {
    /// 构造一个不带文件名的错误。
    pub fn new(path: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            file: None,
            path: path.into(),
            message: message.into(),
        }
    }

    /// 补上出错的文件名。
    pub fn in_file(mut self, file: impl Into<String>) -> Self {
        self.file = Some(file.into());
        self
    }
}

/// 契约工具链统一的结果类型。
pub type Result<T> = std::result::Result<T, ContractError>;
