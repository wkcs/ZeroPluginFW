//! zpf 契约载荷的编解码。
//!
//! 提供动态路径：[`Value`] 值模型与由 [`zpf_contract::XType`] 驱动的编解码——
//! 确定性 CBOR（[`cbor`]，RFC 8949 第 4.2 节）与 JSON（[`json`]），
//! 并由顶层的 [`encode`]、[`decode`] 按 [`Format`] 分发。
//!
//! 另有 serde 路径的辅助类型（[`serde_support`]）：bindgen 生成的类型经 `ciborium` 编解码，
//! 输出与动态路径逐字节一致。

pub mod cbor;
pub mod error;
pub mod json;
pub mod serde_support;
pub mod value;

pub use error::{CodecError, Result};
pub use serde_support::{HandleIndex, WitResult};
pub use value::Value;

use zpf_contract::XType;

/// 载荷的编码格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// CBOR
    Cbor,
    /// JSON
    Json,
}

/// 按 `format` 与 `ty` 编码 `value`。JSON 输出为 UTF-8 文本的字节。
pub fn encode(format: Format, ty: &XType, value: &Value) -> Result<Vec<u8>> {
    match format {
        Format::Cbor => cbor::encode(ty, value),
        Format::Json => json::encode(ty, value).map(String::into_bytes),
    }
}

/// 按 `format` 与 `ty` 解码 `bytes`。JSON 输入必须是合法的 UTF-8。
pub fn decode(format: Format, ty: &XType, bytes: &[u8]) -> Result<Value> {
    match format {
        Format::Cbor => cbor::decode(ty, bytes),
        Format::Json => {
            let text = std::str::from_utf8(bytes)
                .map_err(|e| CodecError::new("", format!("JSON 不是合法的 UTF-8：{e}")))?;
            json::decode(ty, text)
        }
    }
}
