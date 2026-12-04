//! ZPP 编码（MessagePack / JSON）、二进制包装 [`ZppBytes`] 与 JSON-RPC 2.0 封包。

use std::fmt;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use bytes::Bytes;
use serde::de::{
    self, DeserializeOwned, Deserializer, IntoDeserializer, MapAccess, SeqAccess, Visitor,
};
use serde::ser::{
    self, SerializeMap, SerializeSeq, SerializeStruct, SerializeTuple, SerializeTupleStruct,
    Serializer,
};
use serde::{Deserialize, Serialize};

use crate::error::{status, ProtocolError, ZppError};

/// 当前 ZPP 协议主版本号。
pub const PROTOCOL_VERSION: u32 = 1;
/// 握手完成前的默认最大单帧大小（1 MiB）。
pub const HANDSHAKE_MAX_FRAME_SIZE: u32 = 1024 * 1024;
/// 握手完成后的缺省最大单帧大小（16 MiB）。
pub const DEFAULT_MAX_FRAME_SIZE: u32 = 16 * 1024 * 1024;
/// 允许配置的最小 `max_frame_size`（64 KiB）。
pub const MIN_MAX_FRAME_SIZE: u32 = 64 * 1024;
/// 允许配置的最大 `max_frame_size`（256 MiB）。
pub const MAX_ALLOWED_FRAME_SIZE: u32 = 256 * 1024 * 1024;

const JSONRPC_VERSION: &str = "2.0";

/// ZPP 线上编码种类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ZppCodec {
    /// 默认 MessagePack 编码（保留字段名，二进制走原生 `bin`）。
    #[default]
    Msgpack,
    /// 调试用 JSON 编码（二进制走标准 base64）。
    Json,
}

impl ZppCodec {
    /// 读取宿主进程环境变量 `ZPF_ZPP_CODEC`；未设置或空白时返回 [`ZppCodec::Msgpack`]。
    pub fn from_env() -> Result<Self, ZppError> {
        match std::env::var("ZPF_ZPP_CODEC") {
            Ok(val) if !val.trim().is_empty() => Self::parse_str(&val),
            _ => Ok(Self::Msgpack),
        }
    }

    /// 命令行与握手使用的稳定小写字符串。
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Msgpack => "msgpack",
            Self::Json => "json",
        }
    }

    /// 解析编码名称（忽略首尾空白与大小写）。
    pub fn parse_str(s: &str) -> Result<Self, ZppError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "msgpack" => Ok(Self::Msgpack),
            "json" => Ok(Self::Json),
            other => Err(ZppError::InvalidCodec(other.to_string())),
        }
    }

    /// 将 [`Envelope`] 编码为单帧字节体（不含 4 字节长度头）。
    pub fn encode_envelope(&self, env: &Envelope) -> Result<Vec<u8>, ProtocolError> {
        match self {
            Self::Msgpack => {
                rmp_serde::to_vec_named(env).map_err(|e| ProtocolError::Encode(e.to_string()))
            }
            Self::Json => serde_json::to_vec(env).map_err(|e| ProtocolError::Encode(e.to_string())),
        }
    }

    /// 从单帧字节体解码并校验 [`Envelope`]。
    pub fn decode_envelope(&self, bytes: &[u8]) -> Result<Envelope, ProtocolError> {
        match self {
            Self::Msgpack => {
                rmp_serde::from_slice(bytes).map_err(|e| ProtocolError::Decode(e.to_string()))
            }
            Self::Json => {
                serde_json::from_slice(bytes).map_err(|e| ProtocolError::Decode(e.to_string()))
            }
        }
    }
}

/// 二进制载荷包装：在 MessagePack 下走原生 `bin`，在 JSON 下走无换行标准 base64 字符串。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ZppBytes(pub Bytes);

impl ZppBytes {
    /// 空字节缓冲。
    pub const fn empty() -> Self {
        Self(Bytes::new())
    }

    /// 字节切片。
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// 字节长度。
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// 是否为空。
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<Bytes> for ZppBytes {
    fn from(b: Bytes) -> Self {
        Self(b)
    }
}

impl From<Vec<u8>> for ZppBytes {
    fn from(v: Vec<u8>) -> Self {
        Self(Bytes::from(v))
    }
}

impl From<&[u8]> for ZppBytes {
    fn from(s: &[u8]) -> Self {
        Self(Bytes::copy_from_slice(s))
    }
}

impl Serialize for ZppBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&STANDARD.encode(&self.0))
        } else {
            serializer.serialize_bytes(&self.0)
        }
    }
}

impl<'de> Deserialize<'de> for ZppBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ZppBytesVisitor;

        impl Visitor<'_> for ZppBytesVisitor {
            type Value = ZppBytes;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("MessagePack bin 二进制或标准 base64 字符串")
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                Ok(ZppBytes(Bytes::copy_from_slice(v)))
            }

            fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                Ok(ZppBytes(Bytes::from(v)))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                let decoded = STANDARD
                    .decode(v)
                    .map_err(|e| E::custom(format!("非法 base64 字符串：{e}")))?;
                Ok(ZppBytes(Bytes::from(decoded)))
            }
        }

        if deserializer.is_human_readable() {
            deserializer.deserialize_str(ZppBytesVisitor)
        } else {
            deserializer.deserialize_bytes(ZppBytesVisitor)
        }
    }
}

/// JSON-RPC `error.data` 扩展字段。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcErrorData {
    /// 是否可重试。
    pub retryable: bool,
    /// 可选附加二进制详情。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<ZppBytes>,
    /// 插件故障是否致命（仅 `PLUGIN_FAULT` 使用）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fatal: Option<bool>,
}

/// JSON-RPC 2.0 `error` 对象。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcError {
    /// 状态码（1..=10）。
    pub code: u32,
    /// 错误消息。
    pub message: String,
    /// 结构化附加数据。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<RpcErrorData>,
}

impl RpcError {
    /// 构造带 `retryable = false` 的基础错误。
    pub fn new(code: u32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: Some(RpcErrorData {
                retryable: false,
                details: None,
                fatal: None,
            }),
        }
    }

    /// 附加 `retryable`、`details` 与 `fatal` 元数据。
    pub fn with_data(
        mut self,
        retryable: bool,
        details: Option<ZppBytes>,
        fatal: Option<bool>,
    ) -> Self {
        self.data = Some(RpcErrorData {
            retryable,
            details,
            fatal,
        });
        self
    }

    /// 收敛后的合法状态码（未知值归为 `status::INTERNAL`）。
    pub fn normalized_code(&self) -> u32 {
        status::normalize(self.code)
    }

    /// 是否标记为可重试。
    pub fn is_retryable(&self) -> bool {
        self.data.as_ref().is_some_and(|d| d.retryable)
    }

    /// 故障是否致命（未提供时默认为 `true`）。
    pub fn is_fatal(&self) -> bool {
        self.data.as_ref().and_then(|d| d.fatal).unwrap_or(true)
    }
}

// ───────────────────────────── WireValue ─────────────────────────────

/// 保留二进制语义的无损中间值（避免 `serde_json::Value` 把 MessagePack `bin` 退化为整数数组）。
#[derive(Debug, Clone)]
pub enum WireValue {
    /// `null` / unit
    Null,
    /// 布尔值
    Bool(bool),
    /// 负整数（`< 0`；非负整数统一表示为 [`WireValue::Uint`]）
    Int(i64),
    /// 非负整数
    Uint(u64),
    /// 浮点数
    Float(f64),
    /// UTF-8 字符串
    Str(String),
    /// 原生二进制字节（MessagePack 为 `bin`，JSON 输出为 base64）
    Bytes(Vec<u8>),
    /// 数组
    Array(Vec<WireValue>),
    /// 键值映射（保持条目顺序）
    Map(Vec<(String, WireValue)>),
}

impl PartialEq for WireValue {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Null, Self::Null) => true,
            (Self::Bool(a), Self::Bool(b)) => a == b,
            (Self::Int(a), Self::Int(b)) => a == b,
            (Self::Uint(a), Self::Uint(b)) => a == b,
            (Self::Int(a), Self::Uint(b)) if *a >= 0 => (*a as u64) == *b,
            (Self::Uint(a), Self::Int(b)) if *b >= 0 => *a == (*b as u64),
            (Self::Float(a), Self::Float(b)) => {
                (a.is_nan() && b.is_nan()) || a.to_bits() == b.to_bits()
            }
            (Self::Str(a), Self::Str(b)) => a == b,
            (Self::Bytes(a), Self::Bytes(b)) => a == b,
            (Self::Array(a), Self::Array(b)) => a == b,
            (Self::Map(a), Self::Map(b)) => a == b,
            _ => false,
        }
    }
}

impl WireValue {
    /// 空对象 `{}`。
    pub fn empty_map() -> Self {
        Self::Map(Vec::new())
    }

    /// 将强类型结构体转换为 [`WireValue`]，其中 [`ZppBytes`] 保留为 [`WireValue::Bytes`]。
    pub fn from_typed<T: Serialize + ?Sized>(value: &T) -> Result<Self, ProtocolError> {
        value
            .serialize(WireSerializer)
            .map_err(|e| ProtocolError::Encode(e.to_string()))
    }

    /// 将 [`WireValue`] 还原为强类型结构体（同时兼容 MessagePack `Bytes` 与 JSON base64 `Str`）。
    pub fn into_typed<T: DeserializeOwned>(self) -> Result<T, ProtocolError> {
        T::deserialize(WireDeserializer(self)).map_err(|e| ProtocolError::Decode(e.to_string()))
    }
}

impl Serialize for WireValue {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Null => s.serialize_none(),
            Self::Bool(b) => s.serialize_bool(*b),
            Self::Int(n) if *n >= 0 => s.serialize_u64(*n as u64),
            Self::Int(n) => s.serialize_i64(*n),
            Self::Uint(n) => s.serialize_u64(*n),
            Self::Float(f) => s.serialize_f64(*f),
            Self::Str(text) => s.serialize_str(text),
            Self::Bytes(bytes) => {
                if s.is_human_readable() {
                    s.serialize_str(&STANDARD.encode(bytes))
                } else {
                    s.serialize_bytes(bytes)
                }
            }
            Self::Array(items) => {
                let mut seq = s.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(item)?;
                }
                seq.end()
            }
            Self::Map(entries) => {
                let mut map = s.serialize_map(Some(entries.len()))?;
                for (k, v) in entries {
                    map.serialize_entry(k, v)?;
                }
                map.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for WireValue {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct WireVisitor;

        impl<'de> Visitor<'de> for WireVisitor {
            type Value = WireValue;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("任意 ZPP 值")
            }

            fn visit_unit<E>(self) -> Result<WireValue, E> {
                Ok(WireValue::Null)
            }

            fn visit_none<E>(self) -> Result<WireValue, E> {
                Ok(WireValue::Null)
            }

            fn visit_some<D2: Deserializer<'de>>(self, d: D2) -> Result<WireValue, D2::Error> {
                WireValue::deserialize(d)
            }

            fn visit_bool<E>(self, v: bool) -> Result<WireValue, E> {
                Ok(WireValue::Bool(v))
            }

            fn visit_i64<E>(self, v: i64) -> Result<WireValue, E> {
                if v >= 0 {
                    Ok(WireValue::Uint(v as u64))
                } else {
                    Ok(WireValue::Int(v))
                }
            }

            fn visit_u64<E>(self, v: u64) -> Result<WireValue, E> {
                Ok(WireValue::Uint(v))
            }

            fn visit_f64<E>(self, v: f64) -> Result<WireValue, E> {
                Ok(WireValue::Float(v))
            }

            fn visit_str<E>(self, v: &str) -> Result<WireValue, E> {
                Ok(WireValue::Str(v.to_owned()))
            }

            fn visit_string<E>(self, v: String) -> Result<WireValue, E> {
                Ok(WireValue::Str(v))
            }

            fn visit_bytes<E>(self, v: &[u8]) -> Result<WireValue, E> {
                Ok(WireValue::Bytes(v.to_vec()))
            }

            fn visit_byte_buf<E>(self, v: Vec<u8>) -> Result<WireValue, E> {
                Ok(WireValue::Bytes(v))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<WireValue, A::Error> {
                let mut items = Vec::new();
                while let Some(elem) = seq.next_element()? {
                    items.push(elem);
                }
                Ok(WireValue::Array(items))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<WireValue, A::Error> {
                let mut entries = Vec::new();
                while let Some((k, v)) = map.next_entry::<String, WireValue>()? {
                    entries.push((k, v));
                }
                Ok(WireValue::Map(entries))
            }
        }

        d.deserialize_any(WireVisitor)
    }
}

// ─── WireValue Serializer（用于 from_typed）───

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct WireSerdeError(String);

impl ser::Error for WireSerdeError {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self(msg.to_string())
    }
}

impl de::Error for WireSerdeError {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self(msg.to_string())
    }
}

struct WireSerializer;

impl Serializer for WireSerializer {
    type Ok = WireValue;
    type Error = WireSerdeError;
    type SerializeSeq = WireSeq;
    type SerializeTuple = WireSeq;
    type SerializeTupleStruct = WireSeq;
    type SerializeTupleVariant = ser::Impossible<WireValue, WireSerdeError>;
    type SerializeMap = WireMap;
    type SerializeStruct = WireMap;
    type SerializeStructVariant = ser::Impossible<WireValue, WireSerdeError>;

    fn is_human_readable(&self) -> bool {
        false
    }

    fn serialize_bool(self, v: bool) -> Result<WireValue, Self::Error> {
        Ok(WireValue::Bool(v))
    }

    fn serialize_i8(self, v: i8) -> Result<WireValue, Self::Error> {
        self.serialize_i64(i64::from(v))
    }

    fn serialize_i16(self, v: i16) -> Result<WireValue, Self::Error> {
        self.serialize_i64(i64::from(v))
    }

    fn serialize_i32(self, v: i32) -> Result<WireValue, Self::Error> {
        self.serialize_i64(i64::from(v))
    }

    fn serialize_i64(self, v: i64) -> Result<WireValue, Self::Error> {
        if v >= 0 {
            Ok(WireValue::Uint(v as u64))
        } else {
            Ok(WireValue::Int(v))
        }
    }

    fn serialize_u8(self, v: u8) -> Result<WireValue, Self::Error> {
        Ok(WireValue::Uint(u64::from(v)))
    }

    fn serialize_u16(self, v: u16) -> Result<WireValue, Self::Error> {
        Ok(WireValue::Uint(u64::from(v)))
    }

    fn serialize_u32(self, v: u32) -> Result<WireValue, Self::Error> {
        Ok(WireValue::Uint(u64::from(v)))
    }

    fn serialize_u64(self, v: u64) -> Result<WireValue, Self::Error> {
        Ok(WireValue::Uint(v))
    }

    fn serialize_f32(self, v: f32) -> Result<WireValue, Self::Error> {
        Ok(WireValue::Float(f64::from(v)))
    }

    fn serialize_f64(self, v: f64) -> Result<WireValue, Self::Error> {
        Ok(WireValue::Float(v))
    }

    fn serialize_char(self, v: char) -> Result<WireValue, Self::Error> {
        Ok(WireValue::Str(v.to_string()))
    }

    fn serialize_str(self, v: &str) -> Result<WireValue, Self::Error> {
        Ok(WireValue::Str(v.to_owned()))
    }

    fn serialize_bytes(self, v: &[u8]) -> Result<WireValue, Self::Error> {
        Ok(WireValue::Bytes(v.to_vec()))
    }

    fn serialize_none(self) -> Result<WireValue, Self::Error> {
        Ok(WireValue::Null)
    }

    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<WireValue, Self::Error> {
        value.serialize(self)
    }

    fn serialize_unit(self) -> Result<WireValue, Self::Error> {
        Ok(WireValue::Null)
    }

    fn serialize_unit_struct(self, _name: &'static str) -> Result<WireValue, Self::Error> {
        Ok(WireValue::Map(Vec::new()))
    }

    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
    ) -> Result<WireValue, Self::Error> {
        Ok(WireValue::Str(variant.to_owned()))
    }

    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<WireValue, Self::Error> {
        value.serialize(self)
    }

    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<WireValue, Self::Error> {
        Ok(WireValue::Map(vec![(
            variant.to_owned(),
            value.serialize(self)?,
        )]))
    }

    fn serialize_seq(self, len: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
        Ok(WireSeq(Vec::with_capacity(len.unwrap_or(0))))
    }

    fn serialize_tuple(self, len: usize) -> Result<Self::SerializeTuple, Self::Error> {
        Ok(WireSeq(Vec::with_capacity(len)))
    }

    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleStruct, Self::Error> {
        Ok(WireSeq(Vec::with_capacity(len)))
    }

    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleVariant, Self::Error> {
        Err(ser::Error::custom("不支持 tuple variant"))
    }

    fn serialize_map(self, len: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
        Ok(WireMap {
            entries: Vec::with_capacity(len.unwrap_or(0)),
            next_key: None,
        })
    }

    fn serialize_struct(
        self,
        _name: &'static str,
        len: usize,
    ) -> Result<Self::SerializeStruct, Self::Error> {
        Ok(WireMap {
            entries: Vec::with_capacity(len),
            next_key: None,
        })
    }

    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStructVariant, Self::Error> {
        Err(ser::Error::custom("不支持 struct variant"))
    }
}

struct WireSeq(Vec<WireValue>);

impl SerializeSeq for WireSeq {
    type Ok = WireValue;
    type Error = WireSerdeError;

    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        self.0.push(value.serialize(WireSerializer)?);
        Ok(())
    }

    fn end(self) -> Result<WireValue, Self::Error> {
        Ok(WireValue::Array(self.0))
    }
}

impl SerializeTuple for WireSeq {
    type Ok = WireValue;
    type Error = WireSerdeError;

    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        SerializeSeq::serialize_element(self, value)
    }

    fn end(self) -> Result<WireValue, Self::Error> {
        Ok(WireValue::Array(self.0))
    }
}

impl SerializeTupleStruct for WireSeq {
    type Ok = WireValue;
    type Error = WireSerdeError;

    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        SerializeSeq::serialize_element(self, value)
    }

    fn end(self) -> Result<WireValue, Self::Error> {
        Ok(WireValue::Array(self.0))
    }
}

struct WireMap {
    entries: Vec<(String, WireValue)>,
    next_key: Option<String>,
}

impl SerializeMap for WireMap {
    type Ok = WireValue;
    type Error = WireSerdeError;

    fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> Result<(), Self::Error> {
        match key.serialize(WireSerializer)? {
            WireValue::Str(s) => {
                self.next_key = Some(s);
                Ok(())
            }
            _ => Err(ser::Error::custom("ZPP map 的键必须是字符串")),
        }
    }

    fn serialize_value<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        let k = self
            .next_key
            .take()
            .ok_or_else(|| ser::Error::custom("缺少 map 键"))?;
        self.entries.push((k, value.serialize(WireSerializer)?));
        Ok(())
    }

    fn end(self) -> Result<WireValue, Self::Error> {
        Ok(WireValue::Map(self.entries))
    }
}

impl SerializeStruct for WireMap {
    type Ok = WireValue;
    type Error = WireSerdeError;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        self.entries
            .push((key.to_owned(), value.serialize(WireSerializer)?));
        Ok(())
    }

    fn end(self) -> Result<WireValue, Self::Error> {
        Ok(WireValue::Map(self.entries))
    }
}

// ─── WireValue Deserializer（用于 into_typed）───

struct WireDeserializer(WireValue);

impl<'de> Deserializer<'de> for WireDeserializer {
    type Error = WireSerdeError;

    fn is_human_readable(&self) -> bool {
        false
    }

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self.0 {
            WireValue::Null => visitor.visit_unit(),
            WireValue::Bool(b) => visitor.visit_bool(b),
            WireValue::Int(n) => visitor.visit_i64(n),
            WireValue::Uint(n) => visitor.visit_u64(n),
            WireValue::Float(f) => visitor.visit_f64(f),
            WireValue::Str(s) => visitor.visit_string(s),
            WireValue::Bytes(b) => visitor.visit_byte_buf(b),
            WireValue::Array(items) => visitor.visit_seq(WireSeqDe(items.into_iter())),
            WireValue::Map(entries) => visitor.visit_map(WireMapDe {
                iter: entries.into_iter(),
                pending: None,
            }),
        }
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self.0 {
            WireValue::Null => visitor.visit_none(),
            other => visitor.visit_some(WireDeserializer(other)),
        }
    }

    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self.0 {
            WireValue::Bytes(b) => visitor.visit_byte_buf(b),
            WireValue::Str(s) => visitor.visit_string(s),
            other => WireDeserializer(other).deserialize_any(visitor),
        }
    }

    fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_bytes(visitor)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        match self.0 {
            WireValue::Str(s) => visitor.visit_enum(s.into_deserializer()),
            other => Err(de::Error::custom(format!(
                "期望字符串枚举，实际收到 {other:?}"
            ))),
        }
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        unit unit_struct newtype_struct seq tuple tuple_struct map struct
        identifier ignored_any
    }
}

struct WireSeqDe(std::vec::IntoIter<WireValue>);

impl<'de> SeqAccess<'de> for WireSeqDe {
    type Error = WireSerdeError;

    fn next_element_seed<T: de::DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Self::Error> {
        self.0
            .next()
            .map(|v| seed.deserialize(WireDeserializer(v)))
            .transpose()
    }
}

struct WireMapDe {
    iter: std::vec::IntoIter<(String, WireValue)>,
    pending: Option<WireValue>,
}

impl<'de> MapAccess<'de> for WireMapDe {
    type Error = WireSerdeError;

    fn next_key_seed<K: de::DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Self::Error> {
        match self.iter.next() {
            Some((k, v)) => {
                self.pending = Some(v);
                seed.deserialize(WireDeserializer(WireValue::Str(k)))
                    .map(Some)
            }
            None => Ok(None),
        }
    }

    fn next_value_seed<V: de::DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, Self::Error> {
        let v = self
            .pending
            .take()
            .ok_or_else(|| de::Error::custom("缺少 map 值"))?;
        seed.deserialize(WireDeserializer(v))
    }
}

// ───────────────────────────── Envelope ─────────────────────────────

/// JSON-RPC 2.0 对称封包。
#[derive(Debug, Clone, PartialEq)]
pub enum Envelope {
    /// 带 `id` 的请求。
    Request {
        /// 发送方分配的单调递增请求号。
        id: u64,
        /// 方法名。
        method: String,
        /// 请求参数。
        params: WireValue,
    },
    /// 成功应答。
    Response {
        /// 对应的请求号。
        id: u64,
        /// 返回结果。
        result: WireValue,
    },
    /// 错误应答。
    Error {
        /// 对应的请求号。
        id: u64,
        /// 结构化错误。
        error: RpcError,
    },
    /// 不需要应答的单向通知。
    Notification {
        /// 方法名。
        method: String,
        /// 通知参数。
        params: WireValue,
    },
}

impl Serialize for Envelope {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Request { id, method, params } => {
                let mut m = s.serialize_map(Some(4))?;
                m.serialize_entry("jsonrpc", JSONRPC_VERSION)?;
                m.serialize_entry("id", id)?;
                m.serialize_entry("method", method)?;
                m.serialize_entry("params", params)?;
                m.end()
            }
            Self::Response { id, result } => {
                let mut m = s.serialize_map(Some(3))?;
                m.serialize_entry("jsonrpc", JSONRPC_VERSION)?;
                m.serialize_entry("id", id)?;
                m.serialize_entry("result", result)?;
                m.end()
            }
            Self::Error { id, error } => {
                let mut m = s.serialize_map(Some(3))?;
                m.serialize_entry("jsonrpc", JSONRPC_VERSION)?;
                m.serialize_entry("id", id)?;
                m.serialize_entry("error", error)?;
                m.end()
            }
            Self::Notification { method, params } => {
                let mut m = s.serialize_map(Some(3))?;
                m.serialize_entry("jsonrpc", JSONRPC_VERSION)?;
                m.serialize_entry("method", method)?;
                m.serialize_entry("params", params)?;
                m.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for Envelope {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct EnvVisitor;

        impl<'de> Visitor<'de> for EnvVisitor {
            type Value = Envelope;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("JSON-RPC 2.0 封包对象")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Envelope, A::Error> {
                let mut jsonrpc: Option<String> = None;
                let mut id: Option<u64> = None;
                let mut method: Option<String> = None;
                let mut params: Option<WireValue> = None;
                let mut result: Option<WireValue> = None;
                let mut error: Option<RpcError> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "jsonrpc" => {
                            if jsonrpc.is_some() {
                                return Err(de::Error::custom("重复字段 `jsonrpc`"));
                            }
                            jsonrpc = Some(map.next_value()?);
                        }
                        "id" => {
                            if id.is_some() {
                                return Err(de::Error::custom("重复字段 `id`"));
                            }
                            id = Some(map.next_value()?);
                        }
                        "method" => {
                            if method.is_some() {
                                return Err(de::Error::custom("重复字段 `method`"));
                            }
                            method = Some(map.next_value()?);
                        }
                        "params" => {
                            if params.is_some() {
                                return Err(de::Error::custom("重复字段 `params`"));
                            }
                            params = Some(map.next_value()?);
                        }
                        "result" => {
                            if result.is_some() {
                                return Err(de::Error::custom("重复字段 `result`"));
                            }
                            result = Some(map.next_value()?);
                        }
                        "error" => {
                            if error.is_some() {
                                return Err(de::Error::custom("重复字段 `error`"));
                            }
                            error = Some(map.next_value()?);
                        }
                        other => {
                            return Err(de::Error::custom(format!(
                                "JSON-RPC 2.0 封包含未知字段 `{other}`"
                            )));
                        }
                    }
                }

                match jsonrpc.as_deref() {
                    Some(JSONRPC_VERSION) => {}
                    Some(other) => {
                        return Err(de::Error::custom(format!(
                            "jsonrpc 版本必须为 \"2.0\"，实际为 `{other}`"
                        )));
                    }
                    None => return Err(de::Error::custom("缺少必需字段 `jsonrpc`")),
                }

                if let Some(method) = method {
                    if method.is_empty() {
                        return Err(de::Error::custom("`method` 不能为空字符串"));
                    }
                    if result.is_some() || error.is_some() {
                        return Err(de::Error::custom(
                            "请求或通知不能同时携带 `result` 或 `error`",
                        ));
                    }
                    let params = params.unwrap_or_else(WireValue::empty_map);
                    return match id {
                        Some(id) => Ok(Envelope::Request { id, method, params }),
                        None => Ok(Envelope::Notification { method, params }),
                    };
                }

                if params.is_some() {
                    return Err(de::Error::custom("缺少 `method` 字段"));
                }
                let Some(id) = id else {
                    return Err(de::Error::custom("消息缺少 `method` 或应答 `id`"));
                };
                match (result, error) {
                    (Some(_), Some(_)) => Err(de::Error::custom(
                        "JSON-RPC 应答不能同时包含 `result` 与 `error`",
                    )),
                    (Some(result), None) => Ok(Envelope::Response { id, result }),
                    (None, Some(error)) => Ok(Envelope::Error { id, error }),
                    (None, None) => Err(de::Error::custom("JSON-RPC 应答缺少 `result` 或 `error`")),
                }
            }
        }

        d.deserialize_map(EnvVisitor)
    }
}
