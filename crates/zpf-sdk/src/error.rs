//! SDK 的错误模型。
//!
//! 插件侧不依赖内核，所以自己定义一份 `ErrorCode`：数值与 [`zpf_abi::status`] 一致，
//! 也就与内核的 `ErrorCode` 一致，错误码可以原样跨 ABI 往返。

use std::fmt;

use bytes::Bytes;
use zpf_abi::status;

/// 传输层错误码。业务错误由契约自己的 `result<T, E>` 表达，不走这里。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum ErrorCode {
    /// 找不到匹配的能力
    NotFound = status::NOT_FOUND,
    /// 提供者正在停止或已离开
    Unavailable = status::UNAVAILABLE,
    /// ACL 拒绝
    PermissionDenied = status::PERMISSION_DENIED,
    /// 解码失败，或方法不存在
    InvalidArgument = status::INVALID_ARGUMENT,
    /// 接口版本或契约指纹不兼容
    Incompatible = status::INCOMPATIBLE,
    /// 超过 deadline
    DeadlineExceeded = status::DEADLINE_EXCEEDED,
    /// 调用被取消
    Cancelled = status::CANCELLED,
    /// 超过配额或流额度
    ResourceExhausted = status::RESOURCE_EXHAUSTED,
    /// 插件故障（panic、漏调完成回调等）
    PluginFault = status::PLUGIN_FAULT,
    /// 内部错误
    Internal = status::INTERNAL,
}

impl ErrorCode {
    /// ABI 上的数值。
    pub fn as_u32(self) -> u32 {
        self as u32
    }

    /// 从 ABI 数值还原；`0`（成功）与未知值返回 `None`。
    pub fn from_u32(value: u32) -> Option<Self> {
        Some(match value {
            status::NOT_FOUND => Self::NotFound,
            status::UNAVAILABLE => Self::Unavailable,
            status::PERMISSION_DENIED => Self::PermissionDenied,
            status::INVALID_ARGUMENT => Self::InvalidArgument,
            status::INCOMPATIBLE => Self::Incompatible,
            status::DEADLINE_EXCEEDED => Self::DeadlineExceeded,
            status::CANCELLED => Self::Cancelled,
            status::RESOURCE_EXHAUSTED => Self::ResourceExhausted,
            status::PLUGIN_FAULT => Self::PluginFault,
            status::INTERNAL => Self::Internal,
            _ => return None,
        })
    }

    /// `Unavailable` 与 `PluginFault` 默认可重试，其余默认不可重试（与内核一致）。
    pub fn default_retryable(self) -> bool {
        matches!(self, Self::Unavailable | Self::PluginFault)
    }
}

/// 插件代码看到和返回的错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    /// 错误码。
    pub code: ErrorCode,
    /// 面向人的消息（UTF-8）。
    pub message: String,
    /// 是否可以重试。
    pub retryable: bool,
    /// 可选的附加信息（M2 之前内核总是不填）。
    pub details: Option<Bytes>,
}

impl Error {
    /// 构造错误，`retryable` 取错误码的默认值。
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            retryable: code.default_retryable(),
            details: None,
        }
    }

    /// 覆盖是否可重试。
    pub fn with_retryable(mut self, retryable: bool) -> Self {
        self.retryable = retryable;
        self
    }

    /// 附加信息。
    pub fn with_details(mut self, details: Bytes) -> Self {
        self.details = Some(details);
        self
    }

    /// `NotFound`。
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::NotFound, message)
    }

    /// `Unavailable`。
    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Unavailable, message)
    }

    /// `PermissionDenied`。
    pub fn permission_denied(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::PermissionDenied, message)
    }

    /// `InvalidArgument`。
    pub fn invalid_argument(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidArgument, message)
    }

    /// `Cancelled`。
    pub fn cancelled(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Cancelled, message)
    }

    /// `Internal`。
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Internal, message)
    }

    /// 把 ABI 上的失败结果还原成错误。未知状态码不冒充任何已知错误，按 `Internal` 处理。
    pub(crate) fn from_wire(
        code: u32,
        retryable: bool,
        message: String,
        details: Option<Bytes>,
    ) -> Self {
        match ErrorCode::from_u32(code) {
            Some(code) => Self {
                code,
                message,
                retryable,
                details,
            },
            None => Self::internal(format!("内核返回了未知的状态码 {code}: {message}")),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.code, self.message)
    }
}

impl std::error::Error for Error {}

/// SDK 的结果类型。
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn 错误码数值与_abi_一致() {
        for n in 1..=10u32 {
            let code = ErrorCode::from_u32(n).expect("1..=10 都是合法错误码");
            assert_eq!(code.as_u32(), n);
        }
        assert_eq!(ErrorCode::from_u32(status::OK), None);
        assert_eq!(ErrorCode::from_u32(11), None);
        assert_eq!(ErrorCode::PluginFault.as_u32(), 9);
    }

    #[test]
    fn 默认可重试与内核一致() {
        assert!(Error::new(ErrorCode::Unavailable, "x").retryable);
        assert!(Error::new(ErrorCode::PluginFault, "x").retryable);
        assert!(!Error::new(ErrorCode::NotFound, "x").retryable);
        assert!(!Error::new(ErrorCode::Internal, "x").retryable);
        assert!(Error::internal("x").with_retryable(true).retryable);
    }

    #[test]
    fn 未知状态码按_internal_处理() {
        let e = Error::from_wire(99, true, "boom".into(), None);
        assert_eq!(e.code, ErrorCode::Internal);
        assert!(e.message.contains("99") && e.message.contains("boom"));
        let e = Error::from_wire(4, false, "bad".into(), None);
        assert_eq!(e.code, ErrorCode::InvalidArgument);
        assert!(!e.retryable);
    }

    #[test]
    fn 显示包含码与消息() {
        let s = Error::new(ErrorCode::DeadlineExceeded, "超时").to_string();
        assert!(s.contains("DeadlineExceeded") && s.contains("超时"));
    }
}
