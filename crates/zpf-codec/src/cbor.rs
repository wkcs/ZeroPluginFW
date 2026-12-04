//! 动态 CBOR 编解码。
//!
//! 编码遵循确定性规则（RFC 8949 第 4.2 节）：整数与长度使用最短形式、不使用不定长、
//! map 的键按编码后字节的字典序排列、浮点使用能无损表示的最短形式（f16、f32、f64）。
//! 解码是宽松的：接受非最短形式与不定长，浮点类型接受整数，record 忽略未知键。

use ciborium::value::Value as CValue;

use crate::error::{CodecError, Result};
use crate::serde_support::{check_raw, RawValue};
use crate::value::Value;
use zpf_contract::{XDef, XType};

pub use crate::serde_support::HANDLE_TAG;

/// 按 `ty` 把 `value` 编码为确定性 CBOR。
pub fn encode(ty: &XType, value: &Value) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    enc(ty, value, "", &mut out)?;
    Ok(out)
}

/// 按 `ty` 解码 CBOR；输入必须恰好是一个完整的数据项。
pub fn decode(ty: &XType, bytes: &[u8]) -> Result<Value> {
    let mut rest = bytes;
    let cv: CValue = ciborium::de::from_reader(&mut rest)
        .map_err(|e| CodecError::new("", format!("CBOR 格式错误：{e}")))?;
    if !rest.is_empty() {
        return Err(CodecError::new(
            "",
            format!("数据项之后还有 {} 个多余字节", rest.len()),
        ));
    }
    dec(ty, &cv, "")
}

// ---------------------------------------------------------------------------
// 公共辅助
// ---------------------------------------------------------------------------

/// 沿着类型别名走到底层类型。
pub(crate) fn resolve(ty: &XType) -> &XType {
    let mut cur = ty;
    while let XType::Named { def, .. } = cur {
        match &**def {
            XDef::Alias(inner) => cur = inner,
            _ => break,
        }
    }
    cur
}

pub(crate) fn is_option(ty: &XType) -> bool {
    matches!(resolve(ty), XType::Option(_))
}

pub(crate) fn is_u8(ty: &XType) -> bool {
    matches!(resolve(ty), XType::U8)
}

/// 整数类型的取值范围。
pub(crate) fn int_range(ty: &XType) -> Option<(i128, i128)> {
    Some(match ty {
        XType::U8 => (0, u8::MAX.into()),
        XType::U16 => (0, u16::MAX.into()),
        XType::U32 => (0, u32::MAX.into()),
        XType::U64 => (0, u64::MAX.into()),
        XType::S8 => (i8::MIN.into(), i8::MAX.into()),
        XType::S16 => (i16::MIN.into(), i16::MAX.into()),
        XType::S32 => (i32::MIN.into(), i32::MAX.into()),
        XType::S64 => (i64::MIN.into(), i64::MAX.into()),
        _ => return None,
    })
}

pub(crate) fn type_label(ty: &XType) -> String {
    match ty {
        XType::Bool => "bool".into(),
        XType::U8 => "u8".into(),
        XType::U16 => "u16".into(),
        XType::U32 => "u32".into(),
        XType::U64 => "u64".into(),
        XType::S8 => "s8".into(),
        XType::S16 => "s16".into(),
        XType::S32 => "s32".into(),
        XType::S64 => "s64".into(),
        XType::F32 => "f32".into(),
        XType::F64 => "f64".into(),
        XType::Char => "char".into(),
        XType::String => "string".into(),
        XType::List(_) => "list".into(),
        XType::Tuple(_) => "tuple".into(),
        XType::Option(_) => "option".into(),
        XType::Result { .. } => "result".into(),
        XType::Own(r) => format!("own<{r}>"),
        XType::Borrow(r) => format!("borrow<{r}>"),
        XType::Stream(_) => "stream".into(),
        XType::Named { name, .. } => name.clone(),
    }
}

fn value_label(v: &Value) -> &'static str {
    match v {
        Value::Bool(_) => "Bool",
        Value::Int(_) => "Int",
        Value::Float(_) => "Float",
        Value::Char(_) => "Char",
        Value::String(_) => "String",
        Value::Bytes(_) => "Bytes",
        Value::List(_) => "List",
        Value::Tuple(_) => "Tuple",
        Value::Option(_) => "Option",
        Value::Record(_) => "Record",
        Value::Variant { .. } => "Variant",
        Value::Enum(_) => "Enum",
        Value::Flags(_) => "Flags",
        Value::Result(_) => "Result",
        Value::Handle(_) => "Handle",
        Value::Raw(_) => "Raw",
    }
}

fn cbor_label(v: &CValue) -> &'static str {
    match v {
        CValue::Integer(_) => "整数",
        CValue::Bytes(_) => "字节串",
        CValue::Float(_) => "浮点数",
        CValue::Text(_) => "文本",
        CValue::Bool(_) => "布尔值",
        CValue::Null => "null",
        CValue::Tag(..) => "带标签的值",
        CValue::Array(_) => "数组",
        CValue::Map(_) => "map",
        _ => "未知类型的值",
    }
}

pub(crate) fn enc_mismatch(ty: &XType, v: &Value, path: &str) -> CodecError {
    CodecError::new(
        path,
        format!("值的种类 {} 与类型 {} 不符", value_label(v), type_label(ty)),
    )
}

fn dec_mismatch(ty: &XType, v: &CValue, path: &str) -> CodecError {
    CodecError::new(
        path,
        format!("期望类型 {}，实际是{}", type_label(ty), cbor_label(v)),
    )
}

pub(crate) fn stream_error(path: &str) -> CodecError {
    CodecError::new(path, "stream<T> 不是值，不能编码或解码")
}

// ---------------------------------------------------------------------------
// 编码
// ---------------------------------------------------------------------------

/// 写出数据项头：主类型加最短形式的参数。
fn write_head(out: &mut Vec<u8>, major: u8, arg: u64) {
    let m = major << 5;
    if arg < 24 {
        out.push(m | arg as u8);
    } else if arg <= u64::from(u8::MAX) {
        out.push(m | 24);
        out.push(arg as u8);
    } else if arg <= u64::from(u16::MAX) {
        out.push(m | 25);
        out.extend_from_slice(&(arg as u16).to_be_bytes());
    } else if arg <= u64::from(u32::MAX) {
        out.push(m | 26);
        out.extend_from_slice(&(arg as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&arg.to_be_bytes());
    }
}

/// 写出整数；调用方保证取值落在 CBOR 整数的范围内。
fn write_int(out: &mut Vec<u8>, v: i128) {
    if v >= 0 {
        write_head(out, 0, v as u64);
    } else {
        write_head(out, 1, (-1 - v) as u64);
    }
}

fn write_text(out: &mut Vec<u8>, s: &str) {
    write_head(out, 3, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
}

/// 写出能无损表示该值的最短浮点形式；NaN 固定编码为 `f9 7e 00`。
fn write_float(out: &mut Vec<u8>, x: f64) {
    if x.is_nan() {
        out.extend_from_slice(&[0xf9, 0x7e, 0x00]);
        return;
    }
    let h = half::f16::from_f64(x);
    if h.to_f64() == x {
        out.push(0xf9);
        out.extend_from_slice(&h.to_bits().to_be_bytes());
    } else if f64::from(x as f32) == x {
        out.push(0xfa);
        out.extend_from_slice(&(x as f32).to_bits().to_be_bytes());
    } else {
        out.push(0xfb);
        out.extend_from_slice(&x.to_bits().to_be_bytes());
    }
}

/// 把若干 (键, 值) 的已编码字节按键的字节序排序后写成 map。
fn write_sorted_map(out: &mut Vec<u8>, mut entries: Vec<(Vec<u8>, Vec<u8>)>) {
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    write_head(out, 5, entries.len() as u64);
    for (k, v) in entries {
        out.extend_from_slice(&k);
        out.extend_from_slice(&v);
    }
}

fn text_bytes(s: &str) -> Vec<u8> {
    let mut b = Vec::with_capacity(s.len() + 1);
    write_text(&mut b, s);
    b
}

fn enc(ty: &XType, v: &Value, path: &str, out: &mut Vec<u8>) -> Result<()> {
    match ty {
        XType::Stream(_) => Err(stream_error(path)),
        XType::Bool => match v {
            Value::Bool(b) => {
                out.push(if *b { 0xf5 } else { 0xf4 });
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
                write_int(out, *i);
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
                write_text(out, c.encode_utf8(&mut buf));
                Ok(())
            }
            _ => Err(enc_mismatch(ty, v, path)),
        },
        XType::String => match v {
            Value::String(s) => {
                write_text(out, s);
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
                write_head(out, 4, vals.len() as u64);
                for (i, (t, x)) in items.iter().zip(vals).enumerate() {
                    enc(t, x, &format!("{path}.{i}"), out)?;
                }
                Ok(())
            }
            _ => Err(enc_mismatch(ty, v, path)),
        },
        XType::Option(inner) => match v {
            Value::Option(None) => {
                out.push(0xf6);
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
                let mut body = Vec::new();
                match (decl, payload) {
                    (None, None) => body.push(0xf6),
                    (Some(t), Some(x)) => enc(t, x, &child, &mut body)?,
                    (None, Some(_)) => {
                        return Err(CodecError::new(child, "该分支没有载荷类型，不能带值"))
                    }
                    (Some(_), None) => return Err(CodecError::new(child, "该分支缺少载荷")),
                }
                write_sorted_map(out, vec![(text_bytes(label), body)]);
                Ok(())
            }
            _ => Err(enc_mismatch(ty, v, path)),
        },
        XType::Own(_) | XType::Borrow(_) => match v {
            Value::Handle(i) => {
                write_head(out, 6, HANDLE_TAG);
                write_head(out, 0, u64::from(*i));
                Ok(())
            }
            _ => Err(enc_mismatch(ty, v, path)),
        },
        XType::Named { def, .. } => enc_named(ty, def, v, path, out),
    }
}

fn enc_list(ty: &XType, inner: &XType, v: &Value, path: &str, out: &mut Vec<u8>) -> Result<()> {
    match v {
        Value::Bytes(b) if is_u8(inner) => {
            write_head(out, 2, b.len() as u64);
            out.extend_from_slice(b);
            Ok(())
        }
        // list<u8> 也接受由 Int 组成的 List，输出同样是 byte string。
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
            write_head(out, 2, bytes.len() as u64);
            out.extend_from_slice(&bytes);
            Ok(())
        }
        Value::List(items) => {
            write_head(out, 4, items.len() as u64);
            for (i, x) in items.iter().enumerate() {
                enc(inner, x, &format!("{path}[{i}]"), out)?;
            }
            Ok(())
        }
        _ => Err(enc_mismatch(ty, v, path)),
    }
}

fn enc_named(ty: &XType, def: &XDef, v: &Value, path: &str, out: &mut Vec<u8>) -> Result<()> {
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
            let mut entries = Vec::with_capacity(fields.len());
            for (name, fty) in fields {
                let child = format!("{path}.{name}");
                let Some((_, x)) = items.iter().find(|(n, _)| n == name) else {
                    return Err(CodecError::new(child, "缺少字段"));
                };
                let mut body = Vec::new();
                enc(fty, x, &child, &mut body)?;
                entries.push((text_bytes(name), body));
            }
            write_sorted_map(out, entries);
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
    out: &mut Vec<u8>,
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
                    None => write_text(out, case),
                    Some(raw) => {
                        write_head(out, 5, 1);
                        write_text(out, case);
                        write_raw(out, raw, &child)?;
                    }
                }
                return Ok(());
            };
            match (decl, payload) {
                (None, None) => write_text(out, case),
                (Some(t), Some(x)) => {
                    let mut body = Vec::new();
                    enc(t, x, &child, &mut body)?;
                    write_sorted_map(out, vec![(text_bytes(case), body)]);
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
            write_text(out, name);
            Ok(())
        }
        XDef::Flags(names) => {
            let Value::Flags(set) = v else {
                return Err(enc_mismatch(ty, v, path));
            };
            let ordered = order_flags(names, set.iter().map(String::as_str), open, |_| {
                path.to_string()
            })?;
            write_head(out, 4, ordered.len() as u64);
            for name in ordered {
                write_text(out, name);
            }
            Ok(())
        }
        _ => unreachable!("enc_choice 只处理 variant、enum、flags"),
    }
}

/// 未知分支的载荷：只能没有，或者是通过 [`check_raw`] 的 [`Value::Raw`]。
pub(crate) fn unknown_payload<'a>(
    payload: Option<&'a Value>,
    path: &str,
) -> Result<Option<&'a RawValue>> {
    match payload {
        None => Ok(None),
        Some(Value::Raw(raw)) => {
            check_raw(raw).map_err(|e| join_raw_error(path, e))?;
            Ok(Some(raw))
        }
        Some(other) => Err(CodecError::new(
            path,
            format!(
                "类型中没有这个分支；未知分支的载荷必须是 Raw，实际是 {}",
                value_label(other)
            ),
        )),
    }
}

/// 把 [`check_raw`] 给出的相对路径接到 `base` 后面。
pub(crate) fn join_raw_error(base: &str, e: CodecError) -> CodecError {
    CodecError::new(format!("{base}{}", e.path), e.message)
}

/// 校验 flags 的名字并排好顺序：已知标志按声明顺序，开放 flags 的未知标志排在后面、
/// 保持给出的顺序。名字重复、或封闭 flags 出现未知名字时报错；`at(i)` 给出第 i 个名字的路径。
pub(crate) fn order_flags<'a>(
    names: &'a [String],
    given: impl Iterator<Item = &'a str>,
    open: bool,
    at: impl Fn(usize) -> String,
) -> Result<Vec<&'a str>> {
    let mut picked = vec![false; names.len()];
    let mut unknown: Vec<&str> = Vec::new();
    for (i, f) in given.enumerate() {
        match names.iter().position(|n| n == f) {
            Some(idx) if picked[idx] => {
                return Err(CodecError::new(at(i), format!("标志 `{f}` 重复")));
            }
            Some(idx) => picked[idx] = true,
            None if !open => {
                return Err(CodecError::new(at(i), format!("类型中没有标志 `{f}`")));
            }
            None if unknown.contains(&f) => {
                return Err(CodecError::new(at(i), format!("标志 `{f}` 重复")));
            }
            None => unknown.push(f),
        }
    }
    let mut out: Vec<&str> = names
        .iter()
        .zip(&picked)
        .filter(|(_, on)| **on)
        .map(|(n, _)| n.as_str())
        .collect();
    out.extend(unknown);
    Ok(out)
}

/// 写出未知载荷：map 保持原有的条目顺序，整数、长度与浮点用最短形式（与 `ciborium` 序列化
/// [`RawValue`] 的输出一致，见 `serde_support::to_vec`）。调用方已用 [`check_raw`] 校验过。
fn write_raw(out: &mut Vec<u8>, v: &RawValue, path: &str) -> Result<()> {
    match v {
        RawValue::Integer(i) => write_int(out, i128::from(*i)),
        RawValue::Bytes(b) => {
            write_head(out, 2, b.len() as u64);
            out.extend_from_slice(b);
        }
        RawValue::Float(x) => write_float(out, *x),
        RawValue::Text(s) => write_text(out, s),
        RawValue::Bool(b) => out.push(if *b { 0xf5 } else { 0xf4 }),
        RawValue::Null => out.push(0xf6),
        RawValue::Array(items) => {
            write_head(out, 4, items.len() as u64);
            for x in items {
                write_raw(out, x, path)?;
            }
        }
        RawValue::Map(entries) => {
            write_head(out, 5, entries.len() as u64);
            for (k, x) in entries {
                write_raw(out, k, path)?;
                write_raw(out, x, path)?;
            }
        }
        _ => return Err(CodecError::new(path, "未知分支的载荷含无法编码的 CBOR 值")),
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 解码
// ---------------------------------------------------------------------------

/// 把 CBOR 值当作整数取出（接受任意长度形式）。
fn as_int(cv: &CValue) -> Option<i128> {
    match cv {
        CValue::Integer(i) => Some((*i).into()),
        _ => None,
    }
}

/// 解码“可能为空”的载荷（`result` 的 `ok`/`err`）。
fn dec_payload(decl: &Option<Box<XType>>, cv: &CValue, path: &str) -> Result<Option<Box<Value>>> {
    match decl {
        None => match cv {
            CValue::Null => Ok(None),
            other => Err(CodecError::new(
                path,
                format!("该分支没有载荷类型，期望 null，实际是{}", cbor_label(other)),
            )),
        },
        Some(t) => Ok(Some(Box::new(dec(t, cv, path)?))),
    }
}

/// 取出只含一个文本键的 map 的 (键, 值)。
fn single_entry<'a>(
    ty: &XType,
    cv: &'a CValue,
    path: &str,
) -> Result<Option<(&'a str, &'a CValue)>> {
    match cv {
        CValue::Map(entries) => match entries.as_slice() {
            [(CValue::Text(k), v)] => Ok(Some((k.as_str(), v))),
            _ => Err(CodecError::new(
                path,
                format!("{} 的 map 必须恰好含一个文本键", type_label(ty)),
            )),
        },
        _ => Ok(None),
    }
}

fn dec(ty: &XType, cv: &CValue, path: &str) -> Result<Value> {
    match ty {
        XType::Stream(_) => Err(stream_error(path)),
        XType::Bool => match cv {
            CValue::Bool(b) => Ok(Value::Bool(*b)),
            _ => Err(dec_mismatch(ty, cv, path)),
        },
        XType::U8
        | XType::U16
        | XType::U32
        | XType::U64
        | XType::S8
        | XType::S16
        | XType::S32
        | XType::S64 => {
            let Some(i) = as_int(cv) else {
                return Err(dec_mismatch(ty, cv, path));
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
            let x = match cv {
                CValue::Float(x) => *x,
                CValue::Integer(i) => i128::from(*i) as f64,
                _ => return Err(dec_mismatch(ty, cv, path)),
            };
            if matches!(ty, XType::F32) && !x.is_nan() && f64::from(x as f32) != x {
                return Err(CodecError::new(
                    path,
                    format!("浮点数 {x} 不能无损地表示为 f32"),
                ));
            }
            Ok(Value::Float(x))
        }
        XType::Char => match cv {
            CValue::Text(s) => {
                let mut it = s.chars();
                match (it.next(), it.next()) {
                    (Some(c), None) => Ok(Value::Char(c)),
                    _ => Err(CodecError::new(path, "char 必须恰好是一个 Unicode 标量")),
                }
            }
            _ => Err(dec_mismatch(ty, cv, path)),
        },
        XType::String => match cv {
            CValue::Text(s) => Ok(Value::String(s.clone())),
            _ => Err(dec_mismatch(ty, cv, path)),
        },
        XType::List(inner) => dec_list(ty, inner, cv, path),
        XType::Tuple(items) => match cv {
            CValue::Array(vals) => {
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
            _ => Err(dec_mismatch(ty, cv, path)),
        },
        XType::Option(inner) => match cv {
            CValue::Null => Ok(Value::Option(None)),
            other => Ok(Value::Option(Some(Box::new(dec(inner, other, path)?)))),
        },
        XType::Result { ok, err } => {
            let Some((key, payload)) = single_entry(ty, cv, path)? else {
                return Err(dec_mismatch(ty, cv, path));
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
        XType::Own(_) | XType::Borrow(_) => match cv {
            CValue::Tag(tag, inner) if *tag == HANDLE_TAG => {
                let Some(i) = as_int(inner) else {
                    return Err(CodecError::new(path, "句柄标签内必须是整数"));
                };
                u32::try_from(i)
                    .map(Value::Handle)
                    .map_err(|_| CodecError::new(path, format!("句柄下标 {i} 超出 u32 的范围")))
            }
            CValue::Tag(tag, _) => Err(CodecError::new(
                path,
                format!("句柄的标签号必须是 {HANDLE_TAG}，实际是 {tag}"),
            )),
            _ => Err(CodecError::new(
                path,
                format!("句柄必须带标签 {HANDLE_TAG}，实际是{}", cbor_label(cv)),
            )),
        },
        XType::Named { def, .. } => dec_named(ty, def, cv, path),
    }
}

fn dec_list(ty: &XType, inner: &XType, cv: &CValue, path: &str) -> Result<Value> {
    match cv {
        CValue::Bytes(b) if is_u8(inner) => Ok(Value::Bytes(b.clone())),
        // list<u8> 也接受整数数组（例如 JS 端用普通数组表示字节），一律得到 Bytes。
        CValue::Array(items) if is_u8(inner) => items
            .iter()
            .enumerate()
            .map(|(i, x)| match dec(inner, x, &format!("{path}[{i}]"))? {
                Value::Int(n) => Ok(n as u8),
                _ => unreachable!("u8 解码只会得到 Int"),
            })
            .collect::<Result<Vec<_>>>()
            .map(Value::Bytes),
        CValue::Array(items) => items
            .iter()
            .enumerate()
            .map(|(i, x)| dec(inner, x, &format!("{path}[{i}]")))
            .collect::<Result<Vec<_>>>()
            .map(Value::List),
        _ => Err(dec_mismatch(ty, cv, path)),
    }
}

fn dec_named(ty: &XType, def: &XDef, cv: &CValue, path: &str) -> Result<Value> {
    match def {
        XDef::Alias(inner) => dec(inner, cv, path),
        XDef::Record(fields) => {
            let CValue::Map(entries) = cv else {
                return Err(dec_mismatch(ty, cv, path));
            };
            let mut found: Vec<Option<Value>> = vec![None; fields.len()];
            for (k, v) in entries {
                let CValue::Text(key) = k else {
                    return Err(CodecError::new(
                        path,
                        format!("record 的键必须是文本，实际是{}", cbor_label(k)),
                    ));
                };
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
        XDef::Variant(_) | XDef::Enum(_) | XDef::Flags(_) => dec_choice(ty, def, cv, path, false),
        XDef::Open(inner) => dec_choice(ty, inner, cv, path, true),
    }
}

/// variant、enum、flags 的解码；`open` 为真时未知分支保留下来（ADR-015）。
fn dec_choice(ty: &XType, def: &XDef, cv: &CValue, path: &str, open: bool) -> Result<Value> {
    match def {
        XDef::Variant(cases) => {
            if let CValue::Text(name) = cv {
                return match cases.iter().find(|(n, _)| n == name) {
                    Some((_, None)) => Ok(Value::Variant {
                        case: name.clone(),
                        payload: None,
                    }),
                    Some((_, Some(_))) => Err(CodecError::new(
                        format!("{path}.{name}"),
                        "该分支有载荷，必须编码为单键 map",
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
            let Some((key, payload)) = single_entry(ty, cv, path)? else {
                return Err(dec_mismatch(ty, cv, path));
            };
            let child = format!("{path}.{key}");
            match cases.iter().find(|(n, _)| n == key) {
                Some((_, Some(t))) => Ok(Value::Variant {
                    case: key.to_string(),
                    payload: Some(Box::new(dec(t, payload, &child)?)),
                }),
                Some((_, None)) => Err(CodecError::new(child, "该分支没有载荷，必须编码为文本")),
                None if open => {
                    check_raw(payload).map_err(|e| join_raw_error(&child, e))?;
                    Ok(Value::Variant {
                        case: key.to_string(),
                        payload: Some(Box::new(Value::Raw(payload.clone()))),
                    })
                }
                None => Err(CodecError::new(
                    path,
                    format!("未知的 variant 分支 `{key}`"),
                )),
            }
        }
        XDef::Enum(names) => match cv {
            CValue::Text(name) if open || names.contains(name) => Ok(Value::Enum(name.clone())),
            CValue::Text(name) => Err(CodecError::new(path, format!("未知的 enum 分支 `{name}`"))),
            _ => Err(dec_mismatch(ty, cv, path)),
        },
        XDef::Flags(names) => {
            let CValue::Array(items) = cv else {
                return Err(dec_mismatch(ty, cv, path));
            };
            let mut given = Vec::with_capacity(items.len());
            for (i, item) in items.iter().enumerate() {
                let CValue::Text(f) = item else {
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
