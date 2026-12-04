//! zpf 契约载荷的编解码。
//!
//! 两条路径，对同一个值产生逐字节相同的 CBOR：
//!
//! - **serde 路径**（[`serde_support`]，总是可用）：bindgen 生成的类型经 `ciborium` 编解码，
//!   配套 [`HandleIndex`]、[`WitResult`]、`F32`/`F64` 等辅助类型与 `to_vec`/`from_slice` 入口；
//!   句柄出现在嵌套位置时经由 [`handle_scope`] 收集与还原；
//! - **动态路径**（`dynamic` 特性，默认开启）：`Value` 值模型与由 `zpf_contract::XType` 驱动的
//!   编解码——确定性 CBOR（`cbor`，RFC 8949 第 4.2 节）与 JSON（`json`），
//!   并由顶层的 `encode`、`decode` 按 `Format` 分发。
//!
//! 生成代码以 `default-features = false` 依赖本 crate：依赖闭包里没有 `zpf-contract` 与
//! `wit-parser`。生成代码通过 [`serde`]（本 crate 的重新导出）引用 serde，使用者不必自己依赖它。

#[cfg(feature = "dynamic")]
pub mod cbor;
pub mod error;
pub mod handle_scope;
#[cfg(feature = "dynamic")]
pub mod json;
pub mod serde_support;
/// 按 `XType` 生成合法 [`Value`] 的策略，供字节一致性等属性测试复用。
#[cfg(feature = "testing")]
pub mod testing;
#[cfg(feature = "dynamic")]
pub mod value;

pub use error::{CodecError, Result};
/// 重新导出，生成代码用 `::zpf_codec::serde` 与 `#[serde(crate = "::zpf_codec::serde")]`。
pub use serde;
pub use serde_support::{HandleIndex, RawValue, UnknownCase, WitResult};
#[cfg(feature = "dynamic")]
pub use value::Value;

#[cfg(feature = "dynamic")]
use zpf_contract::XType;

/// 载荷的编码格式。
#[cfg(feature = "dynamic")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// CBOR
    Cbor,
    /// JSON
    Json,
}

/// 按 `format` 与 `ty` 编码 `value`。JSON 输出为 UTF-8 文本的字节。
#[cfg(feature = "dynamic")]
pub fn encode(format: Format, ty: &XType, value: &Value) -> Result<Vec<u8>> {
    match format {
        Format::Cbor => cbor::encode(ty, value),
        Format::Json => json::encode(ty, value).map(String::into_bytes),
    }
}

/// 按 `format` 与 `ty` 解码 `bytes`。JSON 输入必须是合法的 UTF-8。
#[cfg(feature = "dynamic")]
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
