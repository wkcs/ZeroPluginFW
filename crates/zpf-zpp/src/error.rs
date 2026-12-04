//! ZPP 协议、传输与连接错误定义。

use crate::codec::RpcError;

/// 与 `zpf-abi::status` 数值一致的状态码常量（独立定义，不依赖 `zpf-abi`）。
pub mod status {
    /// 成功。
    pub const OK: u32 = 0;
    /// 目标不存在。
    pub const NOT_FOUND: u32 = 1;
    /// 目标暂时不可用。
    pub const UNAVAILABLE: u32 = 2;
    /// 权限被拒绝。
    pub const PERMISSION_DENIED: u32 = 3;
    /// 参数无效。
    pub const INVALID_ARGUMENT: u32 = 4;
    /// 版本或协议不兼容。
    pub const INCOMPATIBLE: u32 = 5;
    /// 超过 deadline。
    pub const DEADLINE_EXCEEDED: u32 = 6;
    /// 调用被取消。
    pub const CANCELLED: u32 = 7;
    /// 资源耗尽。
    pub const RESOURCE_EXHAUSTED: u32 = 8;
    /// 插件故障。
    pub const PLUGIN_FAULT: u32 = 9;
    /// 内部错误。
    pub const INTERNAL: u32 = 10;

    /// 将未知非零状态码收敛为 [`INTERNAL`]。
    pub fn normalize(code: u32) -> u32 {
        match code {
            1..=10 => code,
            _ => INTERNAL,
        }
    }
}

/// 分帧与编解码层的协议错误。
#[derive(Debug, thiserror::Error)]
pub enum ProtocolError {
    /// 收到或尝试写出长度为 0 的帧。
    #[error("ZPP 帧长度为 0")]
    EmptyFrame,

    /// 帧长度超过允许上限。
    #[error("ZPP 帧长度 {size} 字节超过上限 {max} 字节")]
    FrameTooLarge {
        /// 实际或声明的帧字节数。
        size: u32,
        /// 当前允许上限。
        max: u32,
    },

    /// 在一帧读完之前遇到 EOF。
    #[error("ZPP 帧读取中途遇到意外 EOF")]
    UnexpectedEof,

    /// 消息体解码或 JSON-RPC 2.0 封包校验失败。
    #[error("ZPP 消息解码失败：{0}")]
    Decode(String),

    /// 消息体编码失败。
    #[error("ZPP 消息编码失败：{0}")]
    Encode(String),

    /// 底层读写错误。
    #[error("ZPP 传输 IO 错误：{0}")]
    Io(#[from] std::io::Error),
}

/// 配置、传输初始化与编码选择错误。
#[derive(Debug, thiserror::Error)]
pub enum ZppError {
    /// 不支持的编码名称。
    #[error("不支持的 ZPP 编码 `{0}`（仅支持 msgpack 或 json）")]
    InvalidCodec(String),

    /// Unix Domain Socket 路径超过操作系统上限。
    #[error("UDS 套接字路径 `{path}` 长度 {len} 字节超过系统上限 {limit} 字节")]
    PathTooLong {
        /// 完整路径。
        path: String,
        /// UTF-8 / 原始字节长度。
        len: usize,
        /// 当前操作系统上限。
        limit: usize,
    },

    /// 协议层错误。
    #[error(transparent)]
    Protocol(#[from] ProtocolError),

    /// 系统 IO 错误。
    #[error("ZPP 通道建立失败：{0}")]
    Io(#[from] std::io::Error),
}

/// 多路复用连接上的请求/通知错误。
#[derive(Debug, thiserror::Error)]
pub enum ConnectionError {
    /// 对端返回了 JSON-RPC 业务错误应答。
    #[error("远端 RPC 错误（code={code}）：{message}", code = .0.code, message = .0.message)]
    Rpc(RpcError),

    /// 本地编码或协议校验失败。
    #[error(transparent)]
    Protocol(#[from] ProtocolError),

    /// 连接已关闭或因协议故障断开。
    #[error("ZPP 连接已断开：{0}")]
    Closed(String),
}
