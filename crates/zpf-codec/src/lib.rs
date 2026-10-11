//! zpf 契约载荷的编解码。
//!
//! 目前提供动态路径：[`Value`] 值模型与由 [`zpf_contract::XType`] 驱动的确定性
//! CBOR 编解码（[`cbor::encode`]、[`cbor::decode`]，RFC 8949 第 4.2 节）。

pub mod cbor;
pub mod error;
pub mod value;

pub use error::{CodecError, Result};
pub use value::Value;

/// 载荷的编码格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// CBOR
    Cbor,
    /// JSON
    Json,
}
