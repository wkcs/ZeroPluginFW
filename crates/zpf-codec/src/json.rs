//! 动态 JSON 编解码。
//!
//! 结构与 CBOR 相同（08 章第 4 节），只有以下几处写法不同：
//!
//! - 绝对值超过 2^53 的整数写成十进制字符串；
//! - `NaN`、`Infinity`、`-Infinity` 写成字符串；
//! - `list<u8>` 写成标准 base64（带填充）；
//! - 句柄写成 `{"$handle": 下标}`。
//!
//! 编码输出无空白，record 的键按字段声明顺序（便于人读与对比，不要求确定性）。
//! 解码规则与 CBOR 一致：record 忽略未知键、缺失 `option` 字段为 none、缺失其他字段、
//! 重复字段与未知分支报错；`list<u8>` 一律解码为 [`Value::Bytes`]。

use std::fmt;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};

use crate::cbor::{
    enc_mismatch, int_range, is_option, is_u8, join_raw_error, order_flags, stream_error,
    type_label, unknown_payload,
};
use crate::error::{CodecError, Result};
use crate::serde_support::{check_raw, RawValue};
use crate::value::Value;
use zpf_contract::{XDef, XType};

/// JSON 数字能精确表示的最大整数绝对值（2^53）。
const SAFE_INT: i128 = 1 << 53;

/// 按 `ty` 把 `value` 编码为 JSON 文本。
pub fn encode(ty: &XType, value: &Value) -> Result<String> {
    let mut out = String::new();
    enc(ty, value, "", &mut out)?;
    Ok(out)
}

/// 按 `ty` 解码 JSON 文本；输入必须恰好是一个完整的 JSON 值。
pub fn decode(ty: &XType, text: &str) -> Result<Value> {
    let jv: JVal = serde_json::from_str(text)
        .map_err(|e| CodecError::new("", format!("JSON 格式错误：{e}")))?;
    dec(ty, &jv, "")
}

// ---------------------------------------------------------------------------
// 解码用的 JSON 值：保留对象键的顺序与重复键，整数不经过 f64
// ---------------------------------------------------------------------------

#[derive(Debug)]
enum JVal {
    Null,
    Bool(bool),
    Int(i128),
    Float(f64),
    Str(String),
    Arr(Vec<JVal>),
    Obj(Vec<(String, JVal)>),
}

impl<'de> Deserialize<'de> for JVal {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        d.deserialize_any(JVisitor)
    }
}

struct JVisitor;

impl<'de> Visitor<'de> for JVisitor {
    type Value = JVal;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("任意 JSON 值")
    }

    fn visit_unit<E>(self) -> std::result::Result<JVal, E> {
        Ok(JVal::Null)
    }

    fn visit_bool<E>(self, v: bool) -> std::result::Result<JVal, E> {
        Ok(JVal::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> std::result::Result<JVal, E> {
        Ok(JVal::Int(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> std::result::Result<JVal, E> {
        Ok(JVal::Int(v.into()))
    }

    fn visit_f64<E>(self, v: f64) -> std::result::Result<JVal, E> {
        Ok(JVal::Float(v))
    }

    fn visit_str<E>(self, v: &str) -> std::result::Result<JVal, E> {
        Ok(JVal::Str(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> std::result::Result<JVal, E> {
        Ok(JVal::Str(v))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<JVal, A::Error> {
        let mut items = Vec::new();
        while let Some(x) = seq.next_element::<JVal>()? {
            items.push(x);
        }
        Ok(JVal::Arr(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<JVal, A::Error> {
        let mut entries = Vec::new();
        while let Some((k, v)) = map.next_entry::<String, JVal>()? {
            entries.push((k, v));
        }
        Ok(JVal::Obj(entries))
    }
}

fn jlabel(v: &JVal) -> &'static str {
    match v {
        JVal::Null => "null",
        JVal::Bool(_) => "布尔值",
        JVal::Int(_) => "整数",
        JVal::Float(_) => "小数",
        JVal::Str(_) => "字符串",
        JVal::Arr(_) => "数组",
        JVal::Obj(_) => "对象",
    }
}

// ---------------------------------------------------------------------------
// 编码
// ---------------------------------------------------------------------------

fn write_str(out: &mut String, s: &str) {
    out.push_str(&serde_json::to_string(s).expect("字符串序列化不会失败"));
}

fn write_float(out: &mut String, x: f64) {
    if x.is_nan() {
        out.push_str("\"NaN\"");
    } else if x == f64::INFINITY {
        out.push_str("\"Infinity\"");
    } else if x == f64::NEG_INFINITY {
        out.push_str("\"-Infinity\"");
    } else {
        let n = serde_json::Number::from_f64(x).expect("有限浮点数一定能转成 JSON 数字");
        out.push_str(&n.to_string());
    }
}

/// 写出 `{"键":值}`，值由 `body` 填入。
fn write_single(out: &mut String, key: &str, body: &str) {
    out.push('{');
    write_str(out, key);
    out.push(':');
    out.push_str(body);
    out.push('}');
}

fn enc(ty: &XType, v: &Value, path: &str, out: &mut String) -> Result<()> {
    match ty {
        XType::Stream(_) => Err(stream_error(path)),
        XType::Bool => match v {
            Value::Bool(b) => {
                out.push_str(if *b { "true" } else { "false" });
                Ok(())
            }
            _ => Err(enc_mismatch(ty, v, path)),
        },
        XType::U8
        | XType::U16
        | XType::U32
        | XType::U64
        | XType::S8
        | XType::S16
        | XType::S32
        | XType::S64 => match v {
            Value::Int(i) => {
                let (lo, hi) = int_range(ty).expect("整数类型一定有取值范围");
                if *i < lo || *i > hi {
                    return Err(CodecError::new(
                        path,
                        format!("整数 {i} 超出 {} 的取值范围", type_label(ty)),
                    ));
                }
                if i.abs() <= SAFE_INT {
                    out.push_str(&i.to_string());
                } else {
                    out.push_str(&format!("\"{i}\""));
                }
                Ok(())
            }
            _ => Err(enc_mismatch(ty, v, path)),
        },
        XType::F32 | XType::F64 => match v {
            Value::Float(x) => {
                if matches!(ty, XType::F32) && !x.is_nan() && f64::from(*x as f32) != *x {
                    return Err(CodecError::new(
                        path,
                        format!("浮点数 {x} 不能无损地表示为 f32"),
                    ));
                }
                write_float(out, *x);
                Ok(())
            }
            _ => Err(enc_mismatch(ty, v, path)),
        },
        XType::Char => match v {
            Value::Char(c) => {
                let mut buf = [0u8; 4];
                write_str(out, c.encode_utf8(&mut buf));
                Ok(())
            }
            _ => Err(enc_mismatch(ty, v, path)),
        },
        XType::String => match v {
            Value::String(s) => {
                write_str(out, s);
                Ok(())
            }
            _ => Err(enc_mismatch(ty, v, path)),
        },
        XType::List(inner) => enc_list(ty, inner, v, path, out),
        XType::Tuple(items) => match v {
            Value::Tuple(vals) => {
                if vals.len() != items.len() {
                    return Err(CodecError::new(
                        path,
                        format!("tuple 需要 {} 个元素，实际 {} 个", items.len(), vals.len()),
                    ));
                }
                out.push('[');
                for (i, (t, x)) in items.iter().zip(vals).enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    enc(t, x, &format!("{path}.{i}"), out)?;
                }
                out.push(']');
                Ok(())
            }
            _ => Err(enc_mismatch(ty, v, path)),
        },
        XType::Option(inner) => match v {
            Value::Option(None) => {
                out.push_str("null");
                Ok(())
            }
            Value::Option(Some(x)) => enc(inner, x, path, out),
            _ => Err(enc_mismatch(ty, v, path)),
        },
        XType::Result { ok, err } => match v {
            Value::Result(r) => {
                let (label, decl, payload) = match r {
                    Ok(p) => ("ok", ok, p),
                    Err(p) => ("err", err, p),
                };
                let child = format!("{path}.{label}");
                let mut body = String::new();
                match (decl, payload) {
                    (None, None) => body.push_str("null"),
                    (Some(t), Some(x)) => enc(t, x, &child, &mut body)?,
                    (None, Some(_)) => {
                        return Err(CodecError::new(child, "该分支没有载荷类型，不能带值"))
                    }
                    (Some(_), None) => return Err(CodecError::new(child, "该分支缺少载荷")),
                }
                write_single(out, label, &body);
                Ok(())
            }
            _ => Err(enc_mismatch(ty, v, path)),
        },
        XType::Own(_) | XType::Borrow(_) => match v {
            Value::Handle(i) => {
                write_single(out, "$handle", &i.to_string());
                Ok(())
            }
            _ => Err(enc_mismatch(ty, v, path)),
        },
        XType::Named { def, .. } => enc_named(ty, def, v, path, out),
    }
}

fn enc_list(ty: &XType, inner: &XType, v: &Value, path: &str, out: &mut String) -> Result<()> {
    match v {
        Value::Bytes(b) if is_u8(inner) => {
            write_str(out, &STANDARD.encode(b));
            Ok(())
        }
        // list<u8> 也接受由 Int 组成的 List，输出同样是 base64 字符串。
        Value::List(items) if is_u8(inner) => {
            let mut bytes = Vec::with_capacity(items.len());
            for (i, x) in items.iter().enumerate() {
                match x {
                    Value::Int(n) if (0..=255).contains(n) => bytes.push(*n as u8),
                    Value::Int(n) => {
                        return Err(CodecError::new(
                            format!("{path}[{i}]"),
                            format!("整数 {n} 超出 u8 的取值范围"),
                        ))
                    }
                    other => return Err(enc_mismatch(inner, other, &format!("{path}[{i}]"))),
                }
            }
            write_str(out, &STANDARD.encode(&bytes));
            Ok(())
        }
        Value::List(items) => {
            out.push('[');
            for (i, x) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                enc(inner, x, &format!("{path}[{i}]"), out)?;
            }
            out.push(']');
            Ok(())
        }
        _ => Err(enc_mismatch(ty, v, path)),
    }
}

fn enc_named(ty: &XType, def: &XDef, v: &Value, path: &str, out: &mut String) -> Result<()> {
    match def {
        XDef::Alias(inner) => enc(inner, v, path, out),
        XDef::Record(fields) => {
            let Value::Record(items) = v else {
                return Err(enc_mismatch(ty, v, path));
            };
            for (i, (k, _)) in items.iter().enumerate() {
                let child = format!("{path}.{k}");
                if !fields.iter().any(|(n, _)| n == k) {
                    return Err(CodecError::new(child, "类型中没有这个字段"));
                }
                if items[..i].iter().any(|(n, _)| n == k) {
                    return Err(CodecError::new(child, "字段重复"));
                }
            }
            out.push('{');
            for (i, (name, fty)) in fields.iter().enumerate() {
                let child = format!("{path}.{name}");
                let Some((_, x)) = items.iter().find(|(n, _)| n == name) else {
                    return Err(CodecError::new(child, "缺少字段"));
                };
                if i > 0 {
                    out.push(',');
                }
                write_str(out, name);
                out.push(':');
                enc(fty, x, &child, out)?;
            }
            out.push('}');
            Ok(())
        }
        XDef::Variant(_) | XDef::Enum(_) | XDef::Flags(_) => {
            enc_choice(ty, def, v, path, out, false)
        }
        XDef::Open(inner) => enc_choice(ty, inner, v, path, out, true),
    }
}

/// variant、enum、flags 的编码；`open` 为真时允许未知分支（ADR-015）。
fn enc_choice(
    ty: &XType,
    def: &XDef,
    v: &Value,
    path: &str,
    out: &mut String,
    open: bool,
) -> Result<()> {
    match def {
        XDef::Variant(cases) => {
            let Value::Variant { case, payload } = v else {
                return Err(enc_mismatch(ty, v, path));
            };
            let child = format!("{path}.{case}");
            let Some((_, decl)) = cases.iter().find(|(n, _)| n == case) else {
                if !open {
                    return Err(CodecError::new(child, "类型中没有这个分支"));
                }
                match unknown_payload(payload.as_deref(), &child)? {
                    None => write_str(out, case),
                    Some(raw) => {
                        let mut body = String::new();
                        write_raw(&mut body, raw, &child)?;
                        write_single(out, case, &body);
                    }
                }
                return Ok(());
            };
            match (decl, payload) {
                (None, None) => write_str(out, case),
                (Some(t), Some(x)) => {
                    let mut body = String::new();
                    enc(t, x, &child, &mut body)?;
                    write_single(out, case, &body);
                }
                (None, Some(_)) => {
                    return Err(CodecError::new(child, "该分支没有载荷类型，不能带值"))
                }
                (Some(_), None) => return Err(CodecError::new(child, "该分支缺少载荷")),
            }
            Ok(())
        }
        XDef::Enum(names) => {
            let Value::Enum(name) = v else {
                return Err(enc_mismatch(ty, v, path));
            };
            if !open && !names.contains(name) {
                return Err(CodecError::new(path, format!("类型中没有分支 `{name}`")));
            }
            write_str(out, name);
            Ok(())
        }
        XDef::Flags(names) => {
            let Value::Flags(set) = v else {
                return Err(enc_mismatch(ty, v, path));
            };
            let ordered = order_flags(names, set.iter().map(String::as_str), open, |_| {
                path.to_string()
            })?;
            out.push('[');
            for (i, name) in ordered.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_str(out, name);
            }
            out.push(']');
            Ok(())
        }
        _ => unreachable!("enc_choice 只处理 variant、enum、flags"),
    }
}

/// 按 CBOR 通用数据模型把未知载荷写成 JSON：字节串写成标准 base64，超 2^53 整数与
/// NaN/±Infinity 写成字符串，map 按原有条目顺序写出。调用方已用 [`check_raw`] 校验过。
fn write_raw(out: &mut String, v: &RawValue, path: &str) -> Result<()> {
    match v {
        RawValue::Null => out.push_str("null"),
        RawValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        RawValue::Integer(i) => {
            let n = i128::from(*i);
            if n.abs() <= SAFE_INT {
                out.push_str(&n.to_string());
            } else {
                out.push_str(&format!("\"{n}\""));
            }
        }
        RawValue::Float(x) => write_float(out, *x),
        RawValue::Text(s) => write_str(out, s),
        RawValue::Bytes(b) => write_str(out, &STANDARD.encode(b)),
        RawValue::Array(items) => {
            out.push('[');
            for (i, x) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_raw(out, x, path)?;
            }
            out.push(']');
        }
        RawValue::Map(entries) => {
            out.push('{');
            for (i, (k, x)) in entries.iter().enumerate() {
                let RawValue::Text(key) = k else {
                    return Err(CodecError::new(path, "未知分支载荷中 map 的键必须是文本"));
                };
                if i > 0 {
                    out.push(',');
                }
                write_str(out, key);
                out.push(':');
                write_raw(out, x, path)?;
            }
            out.push('}');
        }
        _ => {
            return Err(CodecError::new(
                path,
                "未知分支的载荷含无法编码为 JSON 的 CBOR 值",
            ))
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 解码
// ---------------------------------------------------------------------------

fn dec_mismatch(ty: &XType, v: &JVal, path: &str) -> CodecError {
    CodecError::new(
        path,
        format!("期望类型 {}，实际是{}", type_label(ty), jlabel(v)),
    )
}

/// 解码“可能为空”的载荷（`result` 的 `ok`/`err`）。
fn dec_payload(decl: &Option<Box<XType>>, jv: &JVal, path: &str) -> Result<Option<Box<Value>>> {
    match decl {
        None => match jv {
            JVal::Null => Ok(None),
            other => Err(CodecError::new(
                path,
                format!("该分支没有载荷类型，期望 null，实际是{}", jlabel(other)),
            )),
        },
        Some(t) => Ok(Some(Box::new(dec(t, jv, path)?))),
    }
}

/// 取出只含一个键的对象的 (键, 值)；不是对象时返回 `None`。
fn single_entry<'a>(ty: &XType, jv: &'a JVal, path: &str) -> Result<Option<(&'a str, &'a JVal)>> {
    match jv {
        JVal::Obj(entries) => match entries.as_slice() {
            [(k, v)] => Ok(Some((k.as_str(), v))),
            _ => Err(CodecError::new(
                path,
                format!("{} 的对象必须恰好含一个键", type_label(ty)),
            )),
        },
        _ => Ok(None),
    }
}

fn dec(ty: &XType, jv: &JVal, path: &str) -> Result<Value> {
    match ty {
        XType::Stream(_) => Err(stream_error(path)),
        XType::Bool => match jv {
            JVal::Bool(b) => Ok(Value::Bool(*b)),
            _ => Err(dec_mismatch(ty, jv, path)),
        },
        XType::U8
        | XType::U16
        | XType::U32
        | XType::U64
        | XType::S8
        | XType::S16
        | XType::S32
        | XType::S64 => {
            let i = match jv {
                JVal::Int(i) => *i,
                // 超出 2^53 的整数以十进制字符串出现（小值写成字符串也接受）。
                JVal::Str(s) => s
                    .parse::<i128>()
                    .map_err(|_| CodecError::new(path, format!("字符串 `{s}` 不是十进制整数")))?,
                _ => return Err(dec_mismatch(ty, jv, path)),
            };
            let (lo, hi) = int_range(ty).expect("整数类型一定有取值范围");
            if i < lo || i > hi {
                return Err(CodecError::new(
                    path,
                    format!("整数 {i} 超出 {} 的取值范围", type_label(ty)),
                ));
            }
            Ok(Value::Int(i))
        }
        XType::F32 | XType::F64 => {
            let x = match jv {
                JVal::Float(x) => *x,
                JVal::Int(i) => *i as f64,
                JVal::Str(s) => match s.as_str() {
                    "NaN" => f64::NAN,
                    "Infinity" => f64::INFINITY,
                    "-Infinity" => f64::NEG_INFINITY,
                    other => {
                        return Err(CodecError::new(
                            path,
                            format!("字符串 `{other}` 不是 NaN、Infinity 或 -Infinity"),
                        ))
                    }
                },
                _ => return Err(dec_mismatch(ty, jv, path)),
            };
            if matches!(ty, XType::F32) && !x.is_nan() && f64::from(x as f32) != x {
                return Err(CodecError::new(
                    path,
                    format!("浮点数 {x} 不能无损地表示为 f32"),
                ));
            }
            Ok(Value::Float(x))
        }
        XType::Char => match jv {
            JVal::Str(s) => {
                let mut it = s.chars();
                match (it.next(), it.next()) {
                    (Some(c), None) => Ok(Value::Char(c)),
                    _ => Err(CodecError::new(path, "char 必须恰好是一个 Unicode 标量")),
                }
            }
            _ => Err(dec_mismatch(ty, jv, path)),
        },
        XType::String => match jv {
            JVal::Str(s) => Ok(Value::String(s.clone())),
            _ => Err(dec_mismatch(ty, jv, path)),
        },
        XType::List(inner) => dec_list(ty, inner, jv, path),
        XType::Tuple(items) => match jv {
            JVal::Arr(vals) => {
                if vals.len() != items.len() {
                    return Err(CodecError::new(
                        path,
                        format!("tuple 需要 {} 个元素，实际 {} 个", items.len(), vals.len()),
                    ));
                }
                items
                    .iter()
                    .zip(vals)
                    .enumerate()
                    .map(|(i, (t, x))| dec(t, x, &format!("{path}.{i}")))
                    .collect::<Result<Vec<_>>>()
                    .map(Value::Tuple)
            }
            _ => Err(dec_mismatch(ty, jv, path)),
        },
        XType::Option(inner) => match jv {
            JVal::Null => Ok(Value::Option(None)),
            other => Ok(Value::Option(Some(Box::new(dec(inner, other, path)?)))),
        },
        XType::Result { ok, err } => {
            let Some((key, payload)) = single_entry(ty, jv, path)? else {
                return Err(dec_mismatch(ty, jv, path));
            };
            match key {
                "ok" => Ok(Value::Result(Ok(dec_payload(
                    ok,
                    payload,
                    &format!("{path}.ok"),
                )?))),
                "err" => Ok(Value::Result(Err(dec_payload(
                    err,
                    payload,
                    &format!("{path}.err"),
                )?))),
                other => Err(CodecError::new(
                    path,
                    format!("result 的键必须是 ok 或 err，实际是 `{other}`"),
                )),
            }
        }
        XType::Own(_) | XType::Borrow(_) => match single_entry(ty, jv, path)? {
            Some(("$handle", JVal::Int(i))) => u32::try_from(*i)
                .map(Value::Handle)
                .map_err(|_| CodecError::new(path, format!("句柄下标 {i} 超出 u32 的范围"))),
            Some(("$handle", other)) => Err(CodecError::new(
                path,
                format!("$handle 的值必须是整数，实际是{}", jlabel(other)),
            )),
            Some((other, _)) => Err(CodecError::new(
                path,
                format!("句柄对象的键必须是 $handle，实际是 `{other}`"),
            )),
            None => Err(CodecError::new(
                path,
                format!("句柄必须写成 {{\"$handle\": 下标}}，实际是{}", jlabel(jv)),
            )),
        },
        XType::Named { def, .. } => dec_named(ty, def, jv, path),
    }
}

fn dec_list(ty: &XType, inner: &XType, jv: &JVal, path: &str) -> Result<Value> {
    match jv {
        JVal::Str(s) if is_u8(inner) => STANDARD
            .decode(s)
            .map(Value::Bytes)
            .map_err(|e| CodecError::new(path, format!("base64 无效：{e}"))),
        // list<u8> 也接受整数数组，一律得到 Bytes。
        JVal::Arr(items) if is_u8(inner) => items
            .iter()
            .enumerate()
            .map(|(i, x)| match dec(inner, x, &format!("{path}[{i}]"))? {
                Value::Int(n) => Ok(n as u8),
                _ => unreachable!("u8 解码只会得到 Int"),
            })
            .collect::<Result<Vec<_>>>()
            .map(Value::Bytes),
        JVal::Arr(items) => items
            .iter()
            .enumerate()
            .map(|(i, x)| dec(inner, x, &format!("{path}[{i}]")))
            .collect::<Result<Vec<_>>>()
            .map(Value::List),
        _ => Err(dec_mismatch(ty, jv, path)),
    }
}

fn dec_named(ty: &XType, def: &XDef, jv: &JVal, path: &str) -> Result<Value> {
    match def {
        XDef::Alias(inner) => dec(inner, jv, path),
        XDef::Record(fields) => {
            let JVal::Obj(entries) = jv else {
                return Err(dec_mismatch(ty, jv, path));
            };
            let mut found: Vec<Option<Value>> = vec![None; fields.len()];
            for (key, v) in entries {
                // 未知键直接忽略（minor 版本兼容）。
                let Some(idx) = fields.iter().position(|(n, _)| n == key) else {
                    continue;
                };
                let child = format!("{path}.{key}");
                if found[idx].is_some() {
                    return Err(CodecError::new(child, "字段重复"));
                }
                found[idx] = Some(dec(&fields[idx].1, v, &child)?);
            }
            let mut out = Vec::with_capacity(fields.len());
            for ((name, fty), val) in fields.iter().zip(found) {
                match val {
                    Some(x) => out.push((name.clone(), x)),
                    None if is_option(fty) => out.push((name.clone(), Value::Option(None))),
                    None => return Err(CodecError::new(format!("{path}.{name}"), "缺少必需字段")),
                }
            }
            Ok(Value::Record(out))
        }
        XDef::Variant(_) | XDef::Enum(_) | XDef::Flags(_) => dec_choice(ty, def, jv, path, false),
        XDef::Open(inner) => dec_choice(ty, inner, jv, path, true),
    }
}

/// variant、enum、flags 的解码；`open` 为真时未知分支保留下来（ADR-015）。
fn dec_choice(ty: &XType, def: &XDef, jv: &JVal, path: &str, open: bool) -> Result<Value> {
    match def {
        XDef::Variant(cases) => {
            if let JVal::Str(name) = jv {
                return match cases.iter().find(|(n, _)| n == name) {
                    Some((_, None)) => Ok(Value::Variant {
                        case: name.clone(),
                        payload: None,
                    }),
                    Some((_, Some(_))) => Err(CodecError::new(
                        format!("{path}.{name}"),
                        "该分支有载荷，必须编码为单键对象",
                    )),
                    None if open => Ok(Value::Variant {
                        case: name.clone(),
                        payload: None,
                    }),
                    None => Err(CodecError::new(
                        path,
                        format!("未知的 variant 分支 `{name}`"),
                    )),
                };
            }
            let Some((key, payload)) = single_entry(ty, jv, path)? else {
                return Err(dec_mismatch(ty, jv, path));
            };
            let child = format!("{path}.{key}");
            match cases.iter().find(|(n, _)| n == key) {
                Some((_, Some(t))) => Ok(Value::Variant {
                    case: key.to_string(),
                    payload: Some(Box::new(dec(t, payload, &child)?)),
                }),
                Some((_, None)) => Err(CodecError::new(child, "该分支没有载荷，必须编码为字符串")),
                None if open => {
                    let raw = jval_to_raw(payload, &child)?;
                    check_raw(&raw).map_err(|e| join_raw_error(&child, e))?;
                    Ok(Value::Variant {
                        case: key.to_string(),
                        payload: Some(Box::new(Value::Raw(raw))),
                    })
                }
                None => Err(CodecError::new(
                    path,
                    format!("未知的 variant 分支 `{key}`"),
                )),
            }
        }
        XDef::Enum(names) => match jv {
            JVal::Str(name) if open || names.contains(name) => Ok(Value::Enum(name.clone())),
            JVal::Str(name) => Err(CodecError::new(path, format!("未知的 enum 分支 `{name}`"))),
            _ => Err(dec_mismatch(ty, jv, path)),
        },
        XDef::Flags(names) => {
            let JVal::Arr(items) = jv else {
                return Err(dec_mismatch(ty, jv, path));
            };
            let mut given = Vec::with_capacity(items.len());
            for (i, item) in items.iter().enumerate() {
                let JVal::Str(f) = item else {
                    return Err(dec_mismatch(&XType::String, item, &format!("{path}[{i}]")));
                };
                given.push(f.as_str());
            }
            let ordered = order_flags(names, given.into_iter(), open, |i| format!("{path}[{i}]"))
                .map_err(|e| {
                CodecError::new(e.path, e.message.replace("类型中没有标志", "未知的标志"))
            })?;
            Ok(Value::Flags(
                ordered.into_iter().map(str::to_string).collect(),
            ))
        }
        _ => unreachable!("dec_choice 只处理 variant、enum、flags"),
    }
}

fn jval_to_raw(jv: &JVal, path: &str) -> Result<RawValue> {
    Ok(match jv {
        JVal::Null => RawValue::Null,
        JVal::Bool(b) => RawValue::Bool(*b),
        JVal::Int(i) => ciborium::value::Integer::try_from(*i)
            .map(RawValue::Integer)
            .map_err(|_| CodecError::new(path, format!("整数 {i} 超出 CBOR 整数的取值范围")))?,
        JVal::Float(x) => RawValue::Float(*x),
        JVal::Str(s) => RawValue::Text(s.clone()),
        JVal::Arr(items) => RawValue::Array(
            items
                .iter()
                .enumerate()
                .map(|(i, x)| jval_to_raw(x, &format!("{path}[{i}]")))
                .collect::<Result<Vec<_>>>()?,
        ),
        JVal::Obj(entries) => RawValue::Map(
            entries
                .iter()
                .map(|(k, x)| {
                    Ok((
                        RawValue::Text(k.clone()),
                        jval_to_raw(x, &format!("{path}.{k}"))?,
                    ))
                })
                .collect::<Result<Vec<_>>>()?,
        ),
    })
}
