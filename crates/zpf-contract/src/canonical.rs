//! 规范化 JSON 的写出与读回，以及基于它的结构指纹。
//!
//! 格式一旦发布就不能再变（指纹以它为输入）：无空白、对象键按字典序、数组保持声明顺序，
//! 不含文档注释、包名与版本。写出器是手写的，不依赖 `serde_json::Map` 的键顺序。

use serde_json::{Map, Value};

use crate::error::{ContractError, Result};
use crate::expand::{ExpandedFunction, ExpandedInterface, ExpandedTypeDef, XDef, XType};
use crate::model::FuncKind;

impl ExpandedInterface {
    /// 写出规范化 JSON。
    pub fn to_canonical_json(&self) -> String {
        let mut out = String::new();
        // 键按字典序：functions、name、resources、types。
        out.push_str("{\"functions\":");
        write_array(&mut out, &self.functions, write_function);
        out.push_str(",\"name\":");
        write_str(&mut out, &self.name);
        out.push_str(",\"resources\":");
        write_array(&mut out, &self.resources, |o, r| write_str(o, r));
        out.push_str(",\"types\":");
        write_array(&mut out, &self.types, |o, t| {
            // 键按字典序：def、name。
            o.push_str("{\"def\":");
            write_def(o, &t.def);
            o.push_str(",\"name\":");
            write_str(o, &t.name);
            o.push('}');
        });
        out.push('}');
        out
    }

    /// 从规范化 JSON 读回；错误带 JSON 路径（如 `functions[0].name`）。
    pub fn from_canonical_json(text: &str) -> Result<ExpandedInterface> {
        let root: Value = serde_json::from_str(text)
            .map_err(|e| ContractError::new("", format!("不是合法的 JSON：{e}")))?;
        let obj = as_object(&root, "")?;
        check_keys(obj, &["functions", "name", "resources", "types"], "")?;
        let name = get_string(obj, "name", "")?;
        let resources = get_array(obj, "resources", "")?
            .iter()
            .enumerate()
            .map(|(i, v)| as_string(v, &format!("resources[{i}]")))
            .collect::<Result<Vec<_>>>()?;
        let types = get_array(obj, "types", "")?
            .iter()
            .enumerate()
            .map(|(i, v)| read_type_def(v, &format!("types[{i}]")))
            .collect::<Result<Vec<_>>>()?;
        let functions = get_array(obj, "functions", "")?
            .iter()
            .enumerate()
            .map(|(i, v)| read_function(v, &format!("functions[{i}]")))
            .collect::<Result<Vec<_>>>()?;
        Ok(ExpandedInterface {
            name,
            types,
            resources,
            functions,
        })
    }

    /// 结构指纹：规范化 JSON 的 BLAKE3，64 位小写十六进制。
    pub fn fingerprint(&self) -> String {
        blake3::hash(self.to_canonical_json().as_bytes())
            .to_hex()
            .to_string()
    }
}

// ───────────────────────────── 写出 ─────────────────────────────

fn write_str(out: &mut String, s: &str) {
    out.push_str(&serde_json::to_string(s).expect("字符串序列化不会失败"));
}

fn write_array<T>(out: &mut String, items: &[T], mut f: impl FnMut(&mut String, &T)) {
    out.push('[');
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        f(out, item);
    }
    out.push(']');
}

fn write_opt_type(out: &mut String, t: Option<&XType>) {
    match t {
        Some(t) => write_type(out, t),
        None => out.push_str("null"),
    }
}

fn write_named_type(out: &mut String, name: &str, ty: Option<&XType>) {
    // 键按字典序：name、type。
    out.push_str("{\"name\":");
    write_str(out, name);
    out.push_str(",\"type\":");
    write_opt_type(out, ty);
    out.push('}');
}

fn write_function(out: &mut String, f: &ExpandedFunction) {
    // 键按字典序：idempotent、kind、name、params、result，以及可选的 timeout。
    out.push_str("{\"idempotent\":");
    out.push_str(if f.idempotent { "true" } else { "false" });
    out.push_str(",\"kind\":");
    match &f.kind {
        FuncKind::Free => out.push_str("\"free\""),
        FuncKind::Constructor(r) => write_kind(out, "constructor", r),
        FuncKind::Method(r) => write_kind(out, "method", r),
        FuncKind::Static(r) => write_kind(out, "static", r),
    }
    out.push_str(",\"name\":");
    write_str(out, &f.name);
    out.push_str(",\"params\":");
    write_array(out, &f.params, |o, (n, t)| write_named_type(o, n, Some(t)));
    out.push_str(",\"result\":");
    write_opt_type(out, f.result.as_ref());
    if let Some(timeout) = f.timeout {
        out.push_str(",\"timeout\":");
        match timeout {
            crate::model::MethodTimeout::None => out.push_str("\"none\""),
            crate::model::MethodTimeout::DurationMs(ms) => out.push_str(&ms.to_string()),
        }
    }
    out.push('}');
}

fn write_kind(out: &mut String, key: &str, resource: &str) {
    out.push_str("{\"");
    out.push_str(key);
    out.push_str("\":");
    write_str(out, resource);
    out.push('}');
}

fn write_def(out: &mut String, d: &XDef) {
    match d {
        XDef::Record(fields) => {
            out.push_str("{\"record\":");
            write_array(out, fields, |o, (n, t)| write_named_type(o, n, Some(t)));
            out.push('}');
        }
        XDef::Alias(t) => {
            out.push_str("{\"alias\":");
            write_type(out, t);
            out.push('}');
        }
        XDef::Variant(_) | XDef::Enum(_) | XDef::Flags(_) => write_choice(out, d, false),
        XDef::Open(inner) => write_choice(out, inner, true),
    }
}

/// 写出 variant、enum、flags；开放类型多一个 `"open":true` 键（封闭类型不写，旧指纹不变）。
/// 键按字典序：enum、flags、open、variant。
fn write_choice(out: &mut String, d: &XDef, open: bool) {
    match d {
        XDef::Variant(cases) => {
            out.push_str(if open {
                "{\"open\":true,\"variant\":"
            } else {
                "{\"variant\":"
            });
            write_array(out, cases, |o, (n, t)| write_named_type(o, n, t.as_ref()));
        }
        XDef::Enum(names) | XDef::Flags(names) => {
            out.push_str(if matches!(d, XDef::Enum(_)) {
                "{\"enum\":"
            } else {
                "{\"flags\":"
            });
            write_array(out, names, |o, n| write_str(o, n));
            if open {
                out.push_str(",\"open\":true");
            }
        }
        // 展开器保证 Open 只包 variant、enum、flags，且不会嵌套。
        _ => unreachable!("write_choice 只处理 variant、enum、flags"),
    }
    out.push('}');
}

fn write_wrapped(out: &mut String, key: &str, t: &XType) {
    out.push_str("{\"");
    out.push_str(key);
    out.push_str("\":");
    write_type(out, t);
    out.push('}');
}

fn write_type(out: &mut String, t: &XType) {
    let prim = match t {
        XType::Bool => "bool",
        XType::U8 => "u8",
        XType::U16 => "u16",
        XType::U32 => "u32",
        XType::U64 => "u64",
        XType::S8 => "s8",
        XType::S16 => "s16",
        XType::S32 => "s32",
        XType::S64 => "s64",
        XType::F32 => "f32",
        XType::F64 => "f64",
        XType::Char => "char",
        XType::String => "string",
        XType::List(i) => return write_wrapped(out, "list", i),
        XType::Option(i) => return write_wrapped(out, "option", i),
        XType::Stream(i) => return write_wrapped(out, "stream", i),
        XType::Tuple(items) => {
            out.push_str("{\"tuple\":");
            write_array(out, items, write_type);
            out.push('}');
            return;
        }
        XType::Own(r) => return write_kind(out, "own", r),
        XType::Borrow(r) => return write_kind(out, "borrow", r),
        XType::Result { ok, err } => {
            // 键按字典序：err、ok。
            out.push_str("{\"result\":{\"err\":");
            write_opt_type(out, err.as_deref());
            out.push_str(",\"ok\":");
            write_opt_type(out, ok.as_deref());
            out.push_str("}}");
            return;
        }
        XType::Named { name, def } => {
            // 键按字典序：def、named。
            out.push_str("{\"def\":");
            write_def(out, def);
            out.push_str(",\"named\":");
            write_str(out, name);
            out.push('}');
            return;
        }
    };
    write_str(out, prim);
}

// ───────────────────────────── 读回 ─────────────────────────────

/// 拼接对象字段的路径。
fn join(path: &str, key: &str) -> String {
    if path.is_empty() {
        key.to_string()
    } else {
        format!("{path}.{key}")
    }
}

fn as_object<'a>(v: &'a Value, path: &str) -> Result<&'a Map<String, Value>> {
    v.as_object()
        .ok_or_else(|| ContractError::new(path, "应为 JSON 对象"))
}

fn as_string(v: &Value, path: &str) -> Result<String> {
    v.as_str()
        .map(str::to_string)
        .ok_or_else(|| ContractError::new(path, "应为字符串"))
}

fn as_array<'a>(v: &'a Value, path: &str) -> Result<&'a Vec<Value>> {
    v.as_array()
        .ok_or_else(|| ContractError::new(path, "应为数组"))
}

fn get<'a>(obj: &'a Map<String, Value>, key: &str, path: &str) -> Result<&'a Value> {
    obj.get(key)
        .ok_or_else(|| ContractError::new(join(path, key), "缺少必需的字段"))
}

fn get_string(obj: &Map<String, Value>, key: &str, path: &str) -> Result<String> {
    as_string(get(obj, key, path)?, &join(path, key))
}

fn get_array<'a>(obj: &'a Map<String, Value>, key: &str, path: &str) -> Result<&'a Vec<Value>> {
    as_array(get(obj, key, path)?, &join(path, key))
}

/// 对象只能包含 `allowed` 中的键（缺失由各自的读取函数报告）。
fn check_keys(obj: &Map<String, Value>, allowed: &[&str], path: &str) -> Result<()> {
    match obj.keys().find(|k| !allowed.contains(&k.as_str())) {
        Some(k) => Err(ContractError::new(join(path, k), "出现未知字段")),
        None => Ok(()),
    }
}

fn read_type_def(v: &Value, path: &str) -> Result<ExpandedTypeDef> {
    let obj = as_object(v, path)?;
    check_keys(obj, &["def", "name"], path)?;
    let name = get_string(obj, "name", path)?;
    let def = read_def(get(obj, "def", path)?, &join(path, "def"))?;
    Ok(ExpandedTypeDef { name, def })
}

fn read_function(v: &Value, path: &str) -> Result<ExpandedFunction> {
    let obj = as_object(v, path)?;
    if obj.contains_key("timeout") {
        check_keys(
            obj,
            &["idempotent", "kind", "name", "params", "result", "timeout"],
            path,
        )?;
    } else {
        check_keys(
            obj,
            &["idempotent", "kind", "name", "params", "result"],
            path,
        )?;
    }
    let name = get_string(obj, "name", path)?;
    let idempotent = get(obj, "idempotent", path)?
        .as_bool()
        .ok_or_else(|| ContractError::new(join(path, "idempotent"), "应为布尔值"))?;
    let kind = read_kind(get(obj, "kind", path)?, &join(path, "kind"))?;
    let params = get_array(obj, "params", path)?
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let ppath = format!("{}[{i}]", join(path, "params"));
            let (n, t) = read_named_type(p, &ppath)?;
            let t =
                t.ok_or_else(|| ContractError::new(join(&ppath, "type"), "参数类型不能为 null"))?;
            Ok((n, t))
        })
        .collect::<Result<Vec<_>>>()?;
    let result = read_opt_type(get(obj, "result", path)?, &join(path, "result"))?;
    let timeout = match obj.get("timeout") {
        None => None,
        Some(val) => {
            let tpath = join(path, "timeout");
            if val.as_str() == Some("none") {
                Some(crate::model::MethodTimeout::None)
            } else if let Some(ms) = val.as_u64().filter(|&ms| ms > 0) {
                Some(crate::model::MethodTimeout::DurationMs(ms))
            } else {
                return Err(ContractError::new(
                    tpath,
                    "应为 \"none\" 或大于 0 的整数毫秒数",
                ));
            }
        }
    };
    Ok(ExpandedFunction {
        name,
        kind,
        params,
        result,
        idempotent,
        timeout,
    })
}

fn read_kind(v: &Value, path: &str) -> Result<FuncKind> {
    if v.as_str() == Some("free") {
        return Ok(FuncKind::Free);
    }
    let obj = v
        .as_object()
        .ok_or_else(|| ContractError::new(path, "应为 \"free\" 或单键对象"))?;
    let (key, val) = single_entry(obj, path)?;
    let resource = as_string(val, &join(path, key))?;
    match key {
        "constructor" => Ok(FuncKind::Constructor(resource)),
        "method" => Ok(FuncKind::Method(resource)),
        "static" => Ok(FuncKind::Static(resource)),
        other => Err(ContractError::new(join(path, other), "未知的函数种类")),
    }
}

/// 取出只有一个键的对象的唯一条目。
fn single_entry<'a>(obj: &'a Map<String, Value>, path: &str) -> Result<(&'a str, &'a Value)> {
    let mut it = obj.iter();
    match (it.next(), it.next()) {
        (Some((k, v)), None) => Ok((k.as_str(), v)),
        _ => Err(ContractError::new(path, "应为恰好一个键的对象")),
    }
}

/// 读取 `{"name":..,"type":T|null}`。
fn read_named_type(v: &Value, path: &str) -> Result<(String, Option<XType>)> {
    let obj = as_object(v, path)?;
    check_keys(obj, &["name", "type"], path)?;
    let name = get_string(obj, "name", path)?;
    let ty = read_opt_type(get(obj, "type", path)?, &join(path, "type"))?;
    Ok((name, ty))
}

fn read_opt_type(v: &Value, path: &str) -> Result<Option<XType>> {
    if v.is_null() {
        Ok(None)
    } else {
        read_type(v, path).map(Some)
    }
}

fn read_boxed(v: &Value, path: &str) -> Result<Box<XType>> {
    Ok(Box::new(read_type(v, path)?))
}

fn read_def(v: &Value, path: &str) -> Result<XDef> {
    let obj = as_object(v, path)?;
    if let Some(flag) = obj.get("open") {
        // 开放类型：`open` 只能是 true，其余恰好一个 variant、enum 或 flags 键。
        if flag != &Value::Bool(true) {
            return Err(ContractError::new(join(path, "open"), "只能为 true"));
        }
        let rest: Map<String, Value> = obj
            .iter()
            .filter(|(k, _)| k.as_str() != "open")
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let inner = read_def(&Value::Object(rest), path)?;
        return match inner {
            XDef::Variant(_) | XDef::Enum(_) | XDef::Flags(_) => Ok(XDef::Open(Box::new(inner))),
            _ => Err(ContractError::new(
                path,
                "`open` 只能与 variant、enum、flags 一起出现",
            )),
        };
    }
    let (key, val) = single_entry(obj, path)?;
    let p = join(path, key);
    let strings = |val: &Value| {
        as_array(val, &p)?
            .iter()
            .enumerate()
            .map(|(i, s)| as_string(s, &format!("{p}[{i}]")))
            .collect::<Result<Vec<_>>>()
    };
    match key {
        "record" => {
            let fields = as_array(val, &p)?
                .iter()
                .enumerate()
                .map(|(i, f)| {
                    let fpath = format!("{p}[{i}]");
                    let (n, t) = read_named_type(f, &fpath)?;
                    let t = t.ok_or_else(|| {
                        ContractError::new(join(&fpath, "type"), "字段类型不能为 null")
                    })?;
                    Ok((n, t))
                })
                .collect::<Result<Vec<_>>>()?;
            Ok(XDef::Record(fields))
        }
        "variant" => {
            let cases = as_array(val, &p)?
                .iter()
                .enumerate()
                .map(|(i, c)| read_named_type(c, &format!("{p}[{i}]")))
                .collect::<Result<Vec<_>>>()?;
            Ok(XDef::Variant(cases))
        }
        "enum" => Ok(XDef::Enum(strings(val)?)),
        "flags" => Ok(XDef::Flags(strings(val)?)),
        "alias" => Ok(XDef::Alias(read_type(val, &p)?)),
        _ => Err(ContractError::new(p, "未知的类型定义种类")),
    }
}

fn read_type(v: &Value, path: &str) -> Result<XType> {
    if let Some(s) = v.as_str() {
        return Ok(match s {
            "bool" => XType::Bool,
            "u8" => XType::U8,
            "u16" => XType::U16,
            "u32" => XType::U32,
            "u64" => XType::U64,
            "s8" => XType::S8,
            "s16" => XType::S16,
            "s32" => XType::S32,
            "s64" => XType::S64,
            "f32" => XType::F32,
            "f64" => XType::F64,
            "char" => XType::Char,
            "string" => XType::String,
            other => {
                return Err(ContractError::new(
                    path,
                    format!("未知的基本类型 `{other}`"),
                ))
            }
        });
    }
    let obj = v
        .as_object()
        .ok_or_else(|| ContractError::new(path, "类型应为字符串或对象"))?;
    // 命名类型是两个键（def、named），其余都是单键。
    if obj.contains_key("named") {
        check_keys(obj, &["def", "named"], path)?;
        let name = get_string(obj, "named", path)?;
        let def = read_def(get(obj, "def", path)?, &join(path, "def"))?;
        return Ok(XType::Named {
            name,
            def: Box::new(def),
        });
    }
    let (key, val) = single_entry(obj, path)?;
    let p = join(path, key);
    match key {
        "list" => Ok(XType::List(read_boxed(val, &p)?)),
        "option" => Ok(XType::Option(read_boxed(val, &p)?)),
        "stream" => Ok(XType::Stream(read_boxed(val, &p)?)),
        "own" => Ok(XType::Own(as_string(val, &p)?)),
        "borrow" => Ok(XType::Borrow(as_string(val, &p)?)),
        "tuple" => {
            let items = as_array(val, &p)?
                .iter()
                .enumerate()
                .map(|(i, t)| read_type(t, &format!("{p}[{i}]")))
                .collect::<Result<Vec<_>>>()?;
            Ok(XType::Tuple(items))
        }
        "result" => {
            let ro = as_object(val, &p)?;
            check_keys(ro, &["err", "ok"], &p)?;
            let ok = read_opt_type(get(ro, "ok", &p)?, &join(&p, "ok"))?;
            let err = read_opt_type(get(ro, "err", &p)?, &join(&p, "err"))?;
            Ok(XType::Result {
                ok: ok.map(Box::new),
                err: err.map(Box::new),
            })
        }
        _ => Err(ContractError::new(p, "未知的类型构造")),
    }
}
