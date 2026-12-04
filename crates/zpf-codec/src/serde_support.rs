//! serde 路径的辅助类型，与动态路径（`crate::cbor`，`dynamic` 特性）逐字节一致。
//!
//! bindgen 生成的类型实现 `Serialize` / `Deserialize`，经 [`to_vec`]、[`from_slice`]
//! 走 `ciborium`；内核与动态工具走 `crate::cbor::encode`。两条路径对同一个值必须
//! 产生完全相同的字节，这由 `tests/serde_equiv.rs` 里的等价测试保证。
//!
//! 本模块不依赖 `zpf-contract`，关闭默认特性时同样可用。
//!
//! # `ciborium 0.2.2` 默认行为的实测结论（`ciborium_defaults_probe`）
//!
//! 已经满足确定性编码、无需修正的：
//!
//! - 整数与长度总是最短形式；不使用不定长（`serialize_seq(None)` 除外，derive 不会产生）；
//! - 浮点用 f16、f32、f64 中能无损表示的最短形式（`±0`、`±∞`、次正规数均与动态路径一致），
//!   `f32` 字段与 `f64` 字段输出相同；
//! - `Option`：`None` 为 `f6`，`Some(x)` 为 `x` 本身；`()` 为 `f6`；
//! - 枚举：无载荷分支为文本，有载荷分支为单键 map；`char` 为文本；元组为定长数组；
//! - `#[serde(with = "serde_bytes")]` 的 `Vec<u8>` 为字节串，而不带它的 `Vec<u8>` 是整数数组；
//! - 空 `struct {}` 为空 map（`a0`）。
//!
//! 与动态路径**不一致**、必须处理的：
//!
//! 1. **非规范的 NaN**：动态路径把所有 NaN 固定编码为 `f9 7e 00`，`ciborium` 却保留符号位与载荷
//!    （`-NaN` 为 `f9 fe 00`，带载荷的 NaN 为 `fa…` / `fb…`）。[`to_vec`] 在 `ciborium`
//!    输出之后做一遍线性扫描，把所有非规范 NaN 改写为 `f9 7e 00`，因此浮点出现在任何位置
//!    （`list<f64>`、`option<f32>`、元组、`result` 的载荷……）都满足要求；
//!    [`f32_shortest`]、[`f64_shortest`] 与 [`F32`]、[`F64`] 在序列化时同样先规范化 NaN。
//! 2. **map 键序**：`ciborium` 按 `struct` 的声明顺序输出字段，derive 无法控制。
//!    所以 bindgen 必须把 record 的字段按“编码后键的字节序”（先按长度、再按字节）声明。
//!
//! 解码侧与动态路径的差异（`from_slice` 的行为）：
//!
//! - `ciborium` 的 `f32`/`f64` 不接受整数，且 `f32` 会静默丢精度；动态路径接受整数，并拒绝
//!   不能无损表示为 `f32` 的值。用 [`f32_shortest`]、[`f64_shortest`]（字段）或 [`F32`]、
//!   [`F64`]（嵌套位置）修正，修正后两侧一致。
//! - 更宽松（接受了动态路径会拒绝的畸形输入）：任意标签被忽略；`option` 接受 `undefined`；
//!   元组的数组比声明的更长时不报错——多出的元素留在流里，通常让后续解析失败，但精心构造的
//!   输入可以被当作后面的键值而“合法”地解出（见 `tests/serde_equiv.rs` 的
//!   `known_divergence_over_long_tuple_nested_in_a_record`）。合法值的编码不受影响。
//! - 无载荷分支写成 `{"分支": null}` 时 `ciborium` 不消耗那个 null，留在流里被尾随字节检查
//!   或下一个键的解析拒绝，结果与动态路径一致（都是拒绝）。
//! - 一致的：整数范围检查、未知键忽略、重复键报错、缺失的 `option` 字段为 none（需要
//!   `#[serde(default)]` 或普通 `Option` 字段）、非最短整数与不定长输入都能解、
//!   `list<u8>` 既可以是字节串也可以是整数数组、`char` 必须恰好一个标量、
//!   未知分支报错。
//!
//! # 生成代码必须遵守的约束
//!
//! 见 `tests/serde_equiv.rs` 开头的清单；这些约束是 M2-B（bindgen）的输入。

use std::marker::PhantomData;

use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde::ser::{SerializeMap, Serializer};
use serde::{Deserialize, Serialize};

use crate::error::{CodecError, Result};

/// 重新导出，生成代码用 `#[serde(with = "zpf_codec::serde_support::serde_bytes")]`
/// 与 `zpf_codec::serde_support::serde_bytes::ByteBuf`，不需要自己依赖 `serde_bytes`。
pub use serde_bytes;

// ---------------------------------------------------------------------------
// HandleIndex
// ---------------------------------------------------------------------------

/// 句柄的 CBOR 标签号（ADR-006）。
pub const HANDLE_TAG: u64 = 40101;

/// 句柄下标：编码为标签 40101 包裹的整数（ADR-006）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HandleIndex(pub u32);

impl Serialize for HandleIndex {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        ciborium::tag::Required::<u32, HANDLE_TAG>(self.0).serialize(s)
    }
}

impl<'de> Deserialize<'de> for HandleIndex {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        ciborium::tag::Required::<u32, HANDLE_TAG>::deserialize(d)
            .map(|t| HandleIndex(t.0))
            .map_err(|e| de::Error::custom(format!("句柄必须是标签 {HANDLE_TAG} 包裹的 u32：{e}")))
    }
}

// ---------------------------------------------------------------------------
// WitResult
// ---------------------------------------------------------------------------

/// WIT 的 `result<T, E>`：编码为 `{"ok": T}` 或 `{"err": E}`。
///
/// `T` 或 `E` 为空时用 `()`，值为 null。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WitResult<T, E> {
    /// 成功。
    Ok(T),
    /// 失败。
    Err(E),
}

impl<T, E> From<std::result::Result<T, E>> for WitResult<T, E> {
    fn from(r: std::result::Result<T, E>) -> Self {
        match r {
            Ok(v) => WitResult::Ok(v),
            Err(e) => WitResult::Err(e),
        }
    }
}

impl<T, E> From<WitResult<T, E>> for std::result::Result<T, E> {
    fn from(r: WitResult<T, E>) -> Self {
        match r {
            WitResult::Ok(v) => Ok(v),
            WitResult::Err(e) => Err(e),
        }
    }
}

impl<T: Serialize, E: Serialize> Serialize for WitResult<T, E> {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        let mut m = s.serialize_map(Some(1))?;
        match self {
            WitResult::Ok(v) => m.serialize_entry("ok", v)?,
            WitResult::Err(e) => m.serialize_entry("err", e)?,
        }
        m.end()
    }
}

enum ResultKey {
    Ok,
    Err,
}

impl<'de> Deserialize<'de> for ResultKey {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct KeyVisitor;
        impl Visitor<'_> for KeyVisitor {
            type Value = ResultKey;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("result 的键 `ok` 或 `err`")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<ResultKey, E> {
                match v {
                    "ok" => Ok(ResultKey::Ok),
                    "err" => Ok(ResultKey::Err),
                    other => Err(E::custom(format!(
                        "result 的键必须是 ok 或 err，实际是 `{other}`"
                    ))),
                }
            }
        }
        d.deserialize_str(KeyVisitor)
    }
}

impl<'de, T: Deserialize<'de>, E: Deserialize<'de>> Deserialize<'de> for WitResult<T, E> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct ResultVisitor<T, E>(PhantomData<fn() -> (T, E)>);
        impl<'de, T: Deserialize<'de>, E: Deserialize<'de>> Visitor<'de> for ResultVisitor<T, E> {
            type Value = WitResult<T, E>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("恰好含一个键（ok 或 err）的 map")
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let Some(key) = map.next_key::<ResultKey>()? else {
                    return Err(de::Error::custom(
                        "result 的 map 必须恰好含一个键，实际为空",
                    ));
                };
                let out = match key {
                    ResultKey::Ok => WitResult::Ok(map.next_value::<T>()?),
                    ResultKey::Err => WitResult::Err(map.next_value::<E>()?),
                };
                if map.next_key::<de::IgnoredAny>()?.is_some() {
                    return Err(de::Error::custom(
                        "result 的 map 必须恰好含一个键，实际不止一个",
                    ));
                }
                Ok(out)
            }
        }
        d.deserialize_map(ResultVisitor(PhantomData))
    }
}

// ---------------------------------------------------------------------------
// 浮点
// ---------------------------------------------------------------------------

/// 浮点解码：接受浮点与整数（与动态路径一致）。
struct FloatVisitor;

impl Visitor<'_> for FloatVisitor {
    type Value = f64;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("浮点数或整数")
    }
    fn visit_f32<E: de::Error>(self, v: f32) -> std::result::Result<f64, E> {
        Ok(f64::from(v))
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> std::result::Result<f64, E> {
        Ok(v)
    }
    fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<f64, E> {
        Ok(v as f64)
    }
    fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<f64, E> {
        Ok(v as f64)
    }
    fn visit_u128<E: de::Error>(self, v: u128) -> std::result::Result<f64, E> {
        Ok(v as f64)
    }
    fn visit_i128<E: de::Error>(self, v: i128) -> std::result::Result<f64, E> {
        Ok(v as f64)
    }
}

fn deserialize_f64_lenient<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<f64, D::Error> {
    d.deserialize_any(FloatVisitor)
}

fn deserialize_f32_exact<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<f32, D::Error> {
    let x = deserialize_f64_lenient(d)?;
    if !x.is_nan() && f64::from(x as f32) != x {
        return Err(de::Error::custom(format!(
            "浮点数 {x} 不能无损地表示为 f32"
        )));
    }
    Ok(x as f32)
}

/// 给 `f32` 字段用：`#[serde(with = "zpf_codec::serde_support::f32_shortest")]`。
///
/// 序列化时 NaN 固定为 `f9 7e 00`；反序列化接受整数，并拒绝不能无损表示为 `f32` 的值。
pub mod f32_shortest {
    use super::*;

    /// 序列化。
    pub fn serialize<S: Serializer>(v: &f32, s: S) -> std::result::Result<S::Ok, S::Error> {
        if v.is_nan() {
            s.serialize_f64(f64::NAN)
        } else {
            s.serialize_f32(*v)
        }
    }

    /// 反序列化。
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<f32, D::Error> {
        deserialize_f32_exact(d)
    }
}

/// 给 `f64` 字段用：`#[serde(with = "zpf_codec::serde_support::f64_shortest")]`。
///
/// 序列化时 NaN 固定为 `f9 7e 00`；反序列化接受整数。
pub mod f64_shortest {
    use super::*;

    /// 序列化。
    pub fn serialize<S: Serializer>(v: &f64, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_f64(if v.is_nan() { f64::NAN } else { *v })
    }

    /// 反序列化。
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<f64, D::Error> {
        deserialize_f64_lenient(d)
    }
}

/// `f32` 的包装类型，用在 `list<f32>`、`option<f32>`、`result` 的载荷等无法使用
/// `#[serde(with)]` 的嵌套位置；规则与 [`f32_shortest`] 相同。
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd, Default)]
pub struct F32(pub f32);

/// `f64` 的包装类型，用途同 [`F32`]。
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd, Default)]
pub struct F64(pub f64);

impl From<f32> for F32 {
    fn from(v: f32) -> Self {
        F32(v)
    }
}
impl From<F32> for f32 {
    fn from(v: F32) -> Self {
        v.0
    }
}
impl From<f64> for F64 {
    fn from(v: f64) -> Self {
        F64(v)
    }
}
impl From<F64> for f64 {
    fn from(v: F64) -> Self {
        v.0
    }
}

impl Serialize for F32 {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        f32_shortest::serialize(&self.0, s)
    }
}
impl<'de> Deserialize<'de> for F32 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        f32_shortest::deserialize(d).map(F32)
    }
}
impl Serialize for F64 {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        f64_shortest::serialize(&self.0, s)
    }
}
impl<'de> Deserialize<'de> for F64 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        f64_shortest::deserialize(d).map(F64)
    }
}

// ---------------------------------------------------------------------------
// 开放类型（ADR-015）
// ---------------------------------------------------------------------------

/// 未知分支的原始载荷：CBOR 通用数据模型的值，原样保留以便透传。
///
/// 重新编码时 map 保持收到时的条目顺序，整数与浮点用最短形式；因此只要发送方的输出是
/// 确定性编码（zpf 的两条编码路径都是），透传就逐字节一致。
pub type RawValue = ciborium::value::Value;

/// JSON 编码里句柄的写法 `{"$handle": 下标}` 用到的键。
pub const JSON_HANDLE_KEY: &str = "$handle";

/// 检查未知载荷能否被接收与透传。失败时 [`CodecError::path`] 是相对载荷根的路径。
///
/// - 不得含 CBOR 标签：zpf 的载荷只用句柄标签（40101），而句柄不能作为未知载荷传递——
///   接收方不知道它的资源类型，也就无法接管或归还（所以开放 variant 新增含句柄的分支是 major，
///   见 ADR-015 与 `zpf_contract::classify`）；
/// - map 的键必须是文本（record 与 variant 的键都是文本），且不能是 `$handle`（JSON 中句柄的写法）。
pub fn check_raw(v: &RawValue) -> Result<()> {
    fn walk(v: &RawValue, path: &mut String) -> Result<()> {
        match v {
            RawValue::Tag(tag, _) if *tag == HANDLE_TAG => Err(CodecError::new(
                path.clone(),
                format!("未知分支的载荷不能含句柄（标签 {HANDLE_TAG}）"),
            )),
            RawValue::Tag(tag, _) => Err(CodecError::new(
                path.clone(),
                format!("未知分支的载荷不能含 CBOR 标签（{tag}）"),
            )),
            RawValue::Array(items) => {
                for (i, x) in items.iter().enumerate() {
                    let len = path.len();
                    path.push_str(&format!("[{i}]"));
                    walk(x, path)?;
                    path.truncate(len);
                }
                Ok(())
            }
            RawValue::Map(entries) => {
                for (k, x) in entries {
                    let RawValue::Text(key) = k else {
                        return Err(CodecError::new(
                            path.clone(),
                            "未知分支载荷中 map 的键必须是文本",
                        ));
                    };
                    if key == JSON_HANDLE_KEY {
                        return Err(CodecError::new(
                            path.clone(),
                            format!("未知分支的载荷不能含句柄（`{JSON_HANDLE_KEY}` 键）"),
                        ));
                    }
                    let len = path.len();
                    path.push('.');
                    path.push_str(key);
                    walk(x, path)?;
                    path.truncate(len);
                }
                Ok(())
            }
            RawValue::Integer(_)
            | RawValue::Bytes(_)
            | RawValue::Float(_)
            | RawValue::Text(_)
            | RawValue::Bool(_)
            | RawValue::Null => Ok(()),
            _ => Err(CodecError::new(
                path.clone(),
                "未知分支的载荷含无法识别的 CBOR 值",
            )),
        }
    }
    walk(v, &mut String::new())
}

/// 把 [`check_raw`] 的错误转成 serde 错误：路径为空时只有说明。
fn raw_error(e: CodecError) -> String {
    if e.path.is_empty() {
        e.message
    } else {
        e.to_string()
    }
}

/// 开放 variant 中、本端契约不认识的分支。只用于接收与透传，业务代码不应主动构造。
#[derive(Debug, Clone, PartialEq)]
pub struct UnknownCase {
    /// 分支名。
    pub case: String,
    /// 原始载荷；`None` 表示收到的是无载荷分支（编码为文本）。
    pub payload: Option<RawValue>,
}

impl Serialize for UnknownCase {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        match &self.payload {
            None => ser_unit(s, &self.case),
            Some(raw) => {
                check_raw(raw).map_err(|e| serde::ser::Error::custom(raw_error(e)))?;
                ser_payload(s, &self.case, raw)
            }
        }
    }
}

/// 无载荷分支的编码：分支名文本。与 derive 生成的单元分支逐字节相同。
pub fn ser_unit<S: Serializer>(s: S, case: &str) -> std::result::Result<S::Ok, S::Error> {
    s.serialize_str(case)
}

/// 有载荷分支的编码：`{分支名: 载荷}`。与 derive 生成的 newtype 分支逐字节相同。
pub fn ser_payload<S: Serializer, T: Serialize + ?Sized>(
    s: S,
    case: &str,
    payload: &T,
) -> std::result::Result<S::Ok, S::Error> {
    let mut m = s.serialize_map(Some(1))?;
    m.serialize_entry(case, payload)?;
    m.end()
}

/// bindgen 为开放 variant 生成的实现，供 [`deserialize_open_variant`] 分派已知分支。
pub trait OpenVariant: Sized {
    /// WIT 中的类型名，用于错误信息。
    const NAME: &'static str;

    /// 已知的无载荷分支；不认识或该分支有载荷时返回 `None`。
    fn unit(case: &str) -> Option<Self>;

    /// `case` 是否是已知的、有载荷的分支。
    fn has_payload(case: &str) -> bool;

    /// 从 `map` 读出已知有载荷分支 `case` 的载荷（调用方保证 `has_payload(case)`）。
    fn payload<'de, A: MapAccess<'de>>(
        case: &str,
        map: &mut A,
    ) -> std::result::Result<Self, A::Error>;

    /// 包装未知分支。
    fn unknown(u: UnknownCase) -> Self;
}

/// 开放 variant 的反序列化：已知分支照常解码，未知分支保留为 [`UnknownCase`]。
///
/// 规则与动态路径一致：已知的有载荷分支写成文本、已知的无载荷分支写成 map 都报错；
/// map 必须恰好一个键；未知载荷须通过 [`check_raw`]。
pub fn deserialize_open_variant<'de, D: Deserializer<'de>, T: OpenVariant>(
    d: D,
) -> std::result::Result<T, D::Error> {
    struct OpenVisitor<T>(PhantomData<fn() -> T>);

    impl<'de, T: OpenVariant> Visitor<'de> for OpenVisitor<T> {
        type Value = T;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "variant `{}`：分支名文本或恰好含一个键的 map", T::NAME)
        }

        fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<T, E> {
            if let Some(x) = T::unit(v) {
                return Ok(x);
            }
            if T::has_payload(v) {
                return Err(E::custom(format!(
                    "variant `{}` 的分支 `{v}` 有载荷，必须编码为单键 map",
                    T::NAME
                )));
            }
            Ok(T::unknown(UnknownCase {
                case: v.to_string(),
                payload: None,
            }))
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<T, A::Error> {
            let Some(case) = map.next_key::<String>()? else {
                return Err(de::Error::custom(format!(
                    "variant `{}` 的 map 必须恰好含一个键，实际为空",
                    T::NAME
                )));
            };
            let out = if T::has_payload(&case) {
                T::payload(&case, &mut map)?
            } else if T::unit(&case).is_some() {
                return Err(de::Error::custom(format!(
                    "variant `{}` 的分支 `{case}` 没有载荷，必须编码为文本",
                    T::NAME
                )));
            } else {
                struct CheckedRaw(RawValue);
                impl<'de> Deserialize<'de> for CheckedRaw {
                    fn deserialize<D: Deserializer<'de>>(
                        d: D,
                    ) -> std::result::Result<Self, D::Error> {
                        let raw = RawValue::deserialize(d)?;
                        check_raw(&raw).map_err(|e| de::Error::custom(raw_error(e)))?;
                        Ok(CheckedRaw(raw))
                    }
                }
                let CheckedRaw(raw) = map.next_value::<CheckedRaw>()?;
                T::unknown(UnknownCase {
                    case,
                    payload: Some(raw),
                })
            };
            if map.next_key::<de::IgnoredAny>()?.is_some() {
                return Err(de::Error::custom(format!(
                    "variant `{}` 的 map 必须恰好含一个键，实际不止一个",
                    T::NAME
                )));
            }
            Ok(out)
        }
    }

    d.deserialize_any(OpenVisitor(PhantomData))
}

// ---------------------------------------------------------------------------
// to_vec / from_slice
// ---------------------------------------------------------------------------

/// 把 `value` 经 `ciborium` 编码为 CBOR，并保证输出与动态路径逐字节相同。
pub fn to_vec<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(value, &mut out).map_err(|e| CodecError::new("", e.to_string()))?;
    canonicalize_nan(out)
}

/// 从 CBOR 解码；输入必须恰好是一个完整的数据项。
///
/// 失败时 [`CodecError::path`] 指向出错的位置：根为空字符串，列表与元组元素为 `[i]`，
/// record 字段为 `.字段名`，variant 载荷为 `.分支名`，`result` 为 `.ok` / `.err`；
/// [`CodecError::message`] 是 `ciborium` 给出的说明。
pub fn from_slice<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    let mut rest = bytes;
    LAST_ERROR_PATH.with(|p| p.borrow_mut().clear());
    let v = ciborium::de::from_reader::<Traced<T>, _>(&mut rest).map_err(|e| {
        let path = LAST_ERROR_PATH.with(|p| std::mem::take(&mut *p.borrow_mut()));
        CodecError::new(path, e.to_string())
    })?;
    if !rest.is_empty() {
        return Err(CodecError::new(
            "",
            format!("数据项之后还有 {} 个多余字节", rest.len()),
        ));
    }
    Ok(v.0)
}

thread_local! {
    /// 最近一次 [`Traced`] 解码失败时的路径。`ciborium` 只接受 `DeserializeOwned`、不提供带种子的入口，
    /// 路径只能经由线程局部变量交回 [`from_slice`]；解码是同步的，不会跨线程。
    static LAST_ERROR_PATH: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
}

/// 用 `serde_path_to_error` 包住 `T` 的反序列化，失败时把路径记进 [`LAST_ERROR_PATH`]，
/// 错误本身原样返回（成功与失败的判定、错误说明都与直接解码 `T` 相同）。
struct Traced<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Traced<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let mut track = serde_path_to_error::Track::new();
        match T::deserialize(serde_path_to_error::Deserializer::new(d, &mut track)) {
            Ok(v) => Ok(Traced(v)),
            Err(e) => {
                let path = format_path(&track.path());
                LAST_ERROR_PATH.with(|p| *p.borrow_mut() = path);
                Err(e)
            }
        }
    }
}

/// 按 [`CodecError::path`] 的约定格式化路径。`ciborium` 把标签实现成名字以 `@@` 开头的
/// 伪枚举分支、载荷是 `(标签号, 值)` 二元组；这个分支与紧随其后的元组下标都不属于值的结构，
/// 不出现在路径里。
fn format_path(path: &serde_path_to_error::Path) -> String {
    use serde_path_to_error::Segment;
    let mut out = String::new();
    let mut in_tag = false;
    for segment in path.iter() {
        if std::mem::take(&mut in_tag) && matches!(segment, Segment::Seq { .. }) {
            continue;
        }
        match segment {
            Segment::Seq { index } => out.push_str(&format!("[{index}]")),
            Segment::Enum { variant } if variant.starts_with("@@") => in_tag = true,
            Segment::Map { key } => {
                out.push('.');
                out.push_str(key);
            }
            Segment::Enum { variant } => {
                out.push('.');
                out.push_str(variant);
            }
            Segment::Unknown => out.push_str(".?"),
        }
    }
    out
}

/// 非规范 NaN 改写为 `f9 7e 00`。
///
/// 对 `ciborium` 的输出做线性扫描：除了字节串与文本串的内容需要按长度跳过之外，
/// 数组、map、标签的头后面直接跟着子项，所以不需要维护嵌套栈。
fn canonicalize_nan(bytes: Vec<u8>) -> Result<Vec<u8>> {
    let truncated = || CodecError::new("", "ciborium 的输出被截断，无法规范化");
    // (偏移, 原长度)：需要改写的浮点数据项
    let mut fixes: Vec<(usize, usize)> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        let (major, info) = (b >> 5, b & 0x1f);
        let head_len = match info {
            0..=23 | 31 => 1,
            24 => 2,
            25 => 3,
            26 => 5,
            27 => 9,
            _ => return Err(CodecError::new("", "ciborium 的输出含保留的附加信息")),
        };
        let head = bytes.get(i..i + head_len).ok_or_else(truncated)?;
        let arg = || -> u64 {
            match head_len {
                1 => u64::from(info),
                _ => head[1..].iter().fold(0u64, |a, x| (a << 8) | u64::from(*x)),
            }
        };
        match major {
            2 | 3 if info != 31 => {
                let len = usize::try_from(arg()).map_err(|_| truncated())?;
                i = (i + head_len).checked_add(len).ok_or_else(truncated)?;
                if i > bytes.len() {
                    return Err(truncated());
                }
            }
            7 => {
                let nan = match info {
                    25 => head[1] & 0x7c == 0x7c && (head[1] & 0x03 != 0 || head[2] != 0),
                    26 => {
                        let bits = arg() as u32;
                        bits & 0x7f80_0000 == 0x7f80_0000 && bits & 0x007f_ffff != 0
                    }
                    27 => {
                        let bits = arg();
                        bits & 0x7ff0_0000_0000_0000 == 0x7ff0_0000_0000_0000
                            && bits & 0x000f_ffff_ffff_ffff != 0
                    }
                    _ => false,
                };
                if nan && head != [0xf9, 0x7e, 0x00] {
                    fixes.push((i, head_len));
                }
                i += head_len;
            }
            _ => i += head_len,
        }
    }
    if fixes.is_empty() {
        return Ok(bytes);
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut from = 0;
    for (at, len) in fixes {
        out.extend_from_slice(&bytes[from..at]);
        out.extend_from_slice(&[0xf9, 0x7e, 0x00]);
        from = at + len;
    }
    out.extend_from_slice(&bytes[from..]);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nan_scan_skips_string_payloads_that_look_like_floats() {
        // 文本 "\xfb\x7f\xf8..." 不是合法 UTF-8，改用字节串：内容恰好是 NaN 的头也不能被改写。
        let bytes = vec![0x44, 0xfa, 0x7f, 0xc0, 0x00];
        assert_eq!(canonicalize_nan(bytes.clone()).unwrap(), bytes);
    }

    #[test]
    fn nan_scan_rewrites_every_width() {
        let input = vec![
            0x84, 0xf9, 0xfe, 0x00, 0xfa, 0x7f, 0xc0, 0x00, 0x01, 0xfb, 0x7f, 0xf8, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x01, 0xf9, 0x7e, 0x00,
        ];
        let want = vec![
            0x84, 0xf9, 0x7e, 0x00, 0xf9, 0x7e, 0x00, 0xf9, 0x7e, 0x00, 0xf9, 0x7e, 0x00,
        ];
        assert_eq!(canonicalize_nan(input).unwrap(), want);
    }

    #[test]
    fn nan_scan_leaves_infinities_alone() {
        let bytes = vec![
            0x83, 0xf9, 0x7c, 0x00, 0xf9, 0xfc, 0x00, 0xfa, 0x7f, 0x80, 0x00, 0x00,
        ];
        assert_eq!(canonicalize_nan(bytes.clone()).unwrap(), bytes);
    }

    #[derive(Debug, Serialize, Deserialize)]
    struct Inner {
        #[serde(rename = "n")]
        n: u8,
    }

    #[derive(Debug, Serialize, Deserialize)]
    #[serde(rename_all = "kebab-case")]
    enum Choice {
        Some(Inner),
        Handle(HandleIndex),
    }

    #[derive(Debug, Serialize, Deserialize)]
    struct Outer {
        #[serde(rename = "items")]
        items: Vec<Inner>,
        #[serde(rename = "choice")]
        choice: Choice,
        #[serde(rename = "result")]
        result: WitResult<Inner, ()>,
    }

    fn outer_bytes(n: u64, handle: u64, ok_n: u64) -> Vec<u8> {
        #[derive(Serialize)]
        struct Raw {
            n: u64,
        }
        #[derive(Serialize)]
        #[serde(rename_all = "kebab-case")]
        enum RawChoice {
            Handle(ciborium::tag::Required<u64, HANDLE_TAG>),
        }
        #[derive(Serialize)]
        struct RawOuter {
            items: Vec<Raw>,
            choice: RawChoice,
            result: WitResult<Raw, ()>,
        }
        to_vec(&RawOuter {
            items: vec![Raw { n: 1 }, Raw { n }],
            choice: RawChoice::Handle(ciborium::tag::Required(handle)),
            result: WitResult::Ok(Raw { n: ok_n }),
        })
        .unwrap()
    }

    #[test]
    fn from_slice_的错误带出错位置的路径() {
        assert!(from_slice::<Outer>(&outer_bytes(1, 0, 1)).is_ok());

        let e = from_slice::<Outer>(&outer_bytes(300, 0, 1)).unwrap_err();
        assert_eq!(e.path, ".items[1].n", "{e}");

        let e = from_slice::<Outer>(&outer_bytes(1, u64::MAX, 1)).unwrap_err();
        assert_eq!(
            e.path, ".choice.handle",
            "标签的内部分支不出现在路径里：{e}"
        );

        let e = from_slice::<Outer>(&outer_bytes(1, 0, 256)).unwrap_err();
        assert_eq!(e.path, ".result.ok.n", "{e}");

        // 根上的错误（类型不符、尾随字节）路径为空
        assert_eq!(from_slice::<Outer>(&[0x01]).unwrap_err().path, "");
        assert_eq!(from_slice::<u8>(&[0x01, 0x02]).unwrap_err().path, "");
    }

    #[test]
    fn from_slice_的错误信息与路径无关() {
        // 路径单独放在 `path` 里，`message` 仍是 ciborium 的原始说明
        let e = from_slice::<Outer>(&outer_bytes(300, 0, 1)).unwrap_err();
        assert!(!e.message.contains("items"), "{e}");
        assert!(e.to_string().starts_with(".items[1].n: "), "{e}");
    }

    #[test]
    fn nan_scan_handles_indefinite_containers_and_tags() {
        // 不定长数组 [ tag(40101)(2), NaN ]
        let input = vec![
            0x9f, 0xd9, 0x9c, 0xa5, 0x02, 0xfb, 0xff, 0xf8, 0, 0, 0, 0, 0, 0, 0xff,
        ];
        let want = vec![0x9f, 0xd9, 0x9c, 0xa5, 0x02, 0xf9, 0x7e, 0x00, 0xff];
        assert_eq!(canonicalize_nan(input).unwrap(), want);
    }
}
