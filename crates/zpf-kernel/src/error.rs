//! 错误模型：传输层错误 `ZpfError` 与配置解析错误 `ConfigError`。

use std::fmt;

use bytes::Bytes;

/// 传输层错误码，数值固定，跨 ABI 和进程边界传递。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum ErrorCode {
    /// 找不到匹配的能力
    NotFound = 1,
    /// 提供者正在停止或已离开，没有可以重新绑定的对象
    Unavailable = 2,
    /// ACL 拒绝
    PermissionDenied = 3,
    /// 解码失败，或方法不存在
    InvalidArgument = 4,
    /// 接口版本或契约指纹不兼容
    Incompatible = 5,
    DeadlineExceeded = 6,
    Cancelled = 7,
    /// 超过配额或流额度
    ResourceExhausted = 8,
    /// 提供者 panic、进程崩溃或 wasm trap
    PluginFault = 9,
    /// 内核内部错误
    Internal = 10,
}

impl ErrorCode {
    pub fn as_u32(self) -> u32 {
        self as u32
    }

    pub fn from_u32(value: u32) -> Option<Self> {
        Some(match value {
            1 => Self::NotFound,
            2 => Self::Unavailable,
            3 => Self::PermissionDenied,
            4 => Self::InvalidArgument,
            5 => Self::Incompatible,
            6 => Self::DeadlineExceeded,
            7 => Self::Cancelled,
            8 => Self::ResourceExhausted,
            9 => Self::PluginFault,
            10 => Self::Internal,
            _ => return None,
        })
    }

    /// `Unavailable` 和 `PluginFault` 默认可重试，其余默认不可重试。
    pub fn default_retryable(self) -> bool {
        matches!(self, Self::Unavailable | Self::PluginFault)
    }
}

/// 传输层错误。业务错误由契约自己通过 `result<T, E>` 表达，内核看不到。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZpfError {
    pub code: ErrorCode,
    pub message: String,
    /// CBOR 编码的附加信息（M2 之后才会使用）
    pub details: Option<Bytes>,
    pub retryable: bool,
    /// 为 true 时，路由把返回 `PluginFault` 的提供者标为 `Failed`。
    /// `new` 对 `PluginFault` 默认 true，其余默认 false。
    pub fatal: bool,
}

impl ZpfError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            details: None,
            retryable: code.default_retryable(),
            fatal: code == ErrorCode::PluginFault,
        }
    }

    /// 把这次错误标成非致命。路由不会因此把插件标为 `Failed`。
    pub fn non_fatal(mut self) -> Self {
        self.fatal = false;
        self
    }

    pub fn with_details(mut self, details: Bytes) -> Self {
        self.details = Some(details);
        self
    }

    pub fn with_retryable(mut self, retryable: bool) -> Self {
        self.retryable = retryable;
        self
    }
}

impl fmt::Display for ZpfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.code, self.message)
    }
}

impl std::error::Error for ZpfError {}

pub type Result<T> = std::result::Result<T, ZpfError>;

/// 清单或应用配置的解析、校验错误：包含文件名、字段路径和原因。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    pub file: String,
    /// 字段路径，例如 `plugin.name`、`requires[0].interface`；语法错误时为空
    pub field: String,
    pub message: String,
}

impl ConfigError {
    pub fn new(
        file: impl Into<String>,
        field: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            file: file.into(),
            field: field.into(),
            message: message.into(),
        }
    }
}

/// 解析 TOML 文本，失败时把 `serde_path_to_error` 给出的字段路径填进 [`ConfigError::field`]。
///
/// `message` 是底层的真实原因（toml 自带的行列号和源码片段原样保留）。
/// TOML 语法错误发生在进入任何字段之前，所以 `field` 为空。
pub(crate) fn parse_toml<T: serde::de::DeserializeOwned>(
    text: &str,
    file: &str,
) -> std::result::Result<T, ConfigError> {
    serde_path_to_error::deserialize(toml::de::Deserializer::new(text)).map_err(|e| {
        let field = if e.path().iter().next().is_none() {
            String::new()
        } else {
            e.path().to_string()
        };
        ConfigError::new(file, field, e.inner().to_string())
    })
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.field.is_empty() {
            write!(f, "{}: {}", self.file, self.message)
        } else {
            write!(f, "{}: 字段 `{}`: {}", self.file, self.field, self.message)
        }
    }
}

impl std::error::Error for ConfigError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_code_numbers_round_trip() {
        for n in 1..=10u32 {
            let code = ErrorCode::from_u32(n).expect("1..=10 都是合法错误码");
            assert_eq!(code.as_u32(), n);
        }
        assert_eq!(ErrorCode::from_u32(0), None);
        assert_eq!(ErrorCode::from_u32(11), None);
    }

    /// 数值是跨 ABI 的固定约定（01 章第 9 节）：逐个钉住“名字 -> 数值”，并与 `zpf_abi::status` 对照。
    #[test]
    fn error_code_values_match_the_abi_status_constants() {
        use zpf_abi::status;
        let table = [
            (ErrorCode::NotFound, 1, status::NOT_FOUND),
            (ErrorCode::Unavailable, 2, status::UNAVAILABLE),
            (ErrorCode::PermissionDenied, 3, status::PERMISSION_DENIED),
            (ErrorCode::InvalidArgument, 4, status::INVALID_ARGUMENT),
            (ErrorCode::Incompatible, 5, status::INCOMPATIBLE),
            (ErrorCode::DeadlineExceeded, 6, status::DEADLINE_EXCEEDED),
            (ErrorCode::Cancelled, 7, status::CANCELLED),
            (ErrorCode::ResourceExhausted, 8, status::RESOURCE_EXHAUSTED),
            (ErrorCode::PluginFault, 9, status::PLUGIN_FAULT),
            (ErrorCode::Internal, 10, status::INTERNAL),
        ];
        for (code, documented, abi) in table {
            assert_eq!(code.as_u32(), documented, "{code:?}");
            assert_eq!(abi, documented, "{code:?} 与 zpf_abi::status 不一致");
        }
        assert_eq!(status::OK, 0);
    }

    #[test]
    fn plugin_fault_is_numbered_nine() {
        assert_eq!(ErrorCode::PluginFault.as_u32(), 9);
    }

    #[test]
    fn retryable_defaults_follow_the_error_model() {
        assert!(ZpfError::new(ErrorCode::Unavailable, "x").retryable);
        assert!(ZpfError::new(ErrorCode::PluginFault, "x").retryable);
        assert!(!ZpfError::new(ErrorCode::NotFound, "x").retryable);
        assert!(!ZpfError::new(ErrorCode::PermissionDenied, "x").retryable);
    }

    #[test]
    fn zpf_error_display_contains_code_and_message() {
        let e = ZpfError::new(ErrorCode::DeadlineExceeded, "超时");
        let s = e.to_string();
        assert!(s.contains("DeadlineExceeded"));
        assert!(s.contains("超时"));
    }

    #[test]
    fn config_error_display_with_and_without_field() {
        let a = ConfigError::new("zpf.toml", "plugin.name", "非法");
        assert_eq!(a.to_string(), "zpf.toml: 字段 `plugin.name`: 非法");
        let b = ConfigError::new("zpf.toml", "", "语法错误");
        assert_eq!(b.to_string(), "zpf.toml: 语法错误");
    }
}
