//! `zpf-pack` 统一错误类型。

use std::path::PathBuf;

/// 打包、解包、签名与信任判定错误。
#[derive(Debug, thiserror::Error)]
pub enum PackError {
    /// 文件系统 I/O 失败。
    #[error("I/O 错误 ({path}): {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    /// 归档结构违规（符号链接、路径穿越、设备文件、压缩炸弹等）。
    #[error("非法的 .zpk 归档条目: {0}")]
    InvalidArchive(String),
    /// `CHECKSUMS.blake3` 校验失败。
    #[error("内容哈希校验失败: {0}")]
    ChecksumMismatch(String),
    /// 密钥或签名校验失败。
    #[error("签名或密钥错误: {0}")]
    Signature(String),
    /// 信任策略拒绝。
    #[error("信任判定被拒绝: {0}")]
    TrustDenied(String),
    /// 打包前置校验失败（清单、契约演进、`panic = \"unwind\"`、`.node` 等）。
    #[error("打包校验失败: {0}")]
    Validation(String),
}

pub type Result<T> = std::result::Result<T, PackError>;
