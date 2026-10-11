//! 编解码错误。

/// 编码或解码失败。
///
/// `path` 指向出错的位置：根为空字符串，进入列表元素加 `[i]`，进入 record 字段加
/// `.字段名`，进入 variant 载荷加 `.分支名`，进入 tuple 元素加 `.i`，进入 `result`
/// 加 `.ok` 或 `.err`。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{path}: {message}")]
pub struct CodecError {
    /// 出错位置的路径。
    pub path: String,
    /// 错误说明。
    pub message: String,
}

impl CodecError {
    /// 构造一个错误。
    pub fn new(path: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            message: message.into(),
        }
    }
}

/// 编解码结果。
pub type Result<T> = std::result::Result<T, CodecError>;
