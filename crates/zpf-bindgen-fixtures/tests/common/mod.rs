//! 测试共用：读 types-only 契约、按命名类型取 `XType`、构造边界值。
//!
//! 两个集成测试各自只调用其中一部分。

#![allow(dead_code)]

use std::path::PathBuf;
use std::sync::OnceLock;

use zpf_codec::Value;
use zpf_contract::{Contract, ExpandedFunction, XDef, XType};

pub fn manifest() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

pub fn contract() -> &'static Contract {
    static CACHED: OnceLock<Contract> = OnceLock::new();
    CACHED.get_or_init(|| {
        zpf_contract::parse_dir(&manifest().join("contracts/types-only"))
            .expect("解析 types-only 契约")
    })
}

pub fn named(package: &str, iface: &str, name: &str) -> XType {
    let expanded = contract()
        .expand_interface(package, iface)
        .unwrap_or_else(|e| panic!("展开 {package}/{iface} 失败：{e}"));
    let def = expanded
        .types
        .into_iter()
        .find(|t| t.name == name)
        .unwrap_or_else(|| panic!("找不到类型 {package}/{iface}.{name}"))
        .def;
    XType::Named {
        name: name.to_string(),
        def: Box::new(def),
    }
}

/// 函数参数的命名 map，类型是去掉 `stream` 之后的 record。
pub fn args_type(func: &ExpandedFunction) -> XType {
    let fields = func
        .params
        .iter()
        .filter(|(_, ty)| !matches!(ty, XType::Stream(_)))
        .map(|(name, ty)| (name.clone(), ty.clone()))
        .collect();
    XType::Named {
        name: format!("{}-args", func.name),
        def: Box::new(XDef::Record(fields)),
    }
}

pub fn func_args(package: &str, iface: &str, name: &str) -> XType {
    let expanded = contract()
        .expand_interface(package, iface)
        .unwrap_or_else(|e| panic!("展开 {package}/{iface} 失败：{e}"));
    let func = expanded
        .functions
        .into_iter()
        .find(|f| f.name == name)
        .unwrap_or_else(|| panic!("找不到函数 {package}/{iface}.{name}"));
    args_type(&func)
}

pub fn f32v(x: f32) -> Value {
    Value::Float(f64::from(x))
}

pub fn f64v(x: f64) -> Value {
    Value::Float(x)
}

fn field(name: &str, value: Value) -> (String, Value) {
    (name.to_string(), value)
}

/// 一份盖住整数、浮点、字节串、嵌套 option/result、variant 载荷与 flags 的 sample。
pub fn sample_value() -> Value {
    Value::Record(vec![
        field("id", Value::Int(i128::from(u64::MAX))),
        field("small", Value::Int(i128::from(i8::MIN))),
        field("name", Value::String("名字".into())),
        field("letter", Value::Char('字')),
        field("flag", Value::Bool(true)),
        field("ratio", f32v(f32::from_bits(1))),
        field("weight", f64v(-0.0)),
        field("data", Value::Bytes(vec![0; 23])),
        field("tags", Value::List(vec![Value::String("a".into())])),
        field(
            "scores",
            Value::List(vec![
                f32v(f32::NAN),
                f32v(f32::INFINITY),
                f32v(-0.0),
                f32v(f32::MIN_POSITIVE / 2.0),
            ]),
        ),
        field(
            "weights",
            Value::List(vec![
                f64v(f64::NEG_INFINITY),
                f64v(f64::from_bits(1)),
                f64v(0.0),
            ]),
        ),
        field(
            "chunks",
            Value::List(vec![Value::Bytes(vec![]), Value::Bytes(vec![1, 2])]),
        ),
        field(
            "maybe-data",
            Value::Option(Some(Box::new(Value::Bytes(vec![0; 24])))),
        ),
        field("maybe-ratio", Value::Option(Some(Box::new(f64v(f64::NAN))))),
        field(
            "nick",
            Value::Option(Some(Box::new(Value::String("n".into())))),
        ),
        field("blob", Value::Bytes(vec![9, 8])),
        field("scale", f32v(f32::NEG_INFINITY)),
        field("pair", Value::Tuple(vec![Value::Int(255), f32v(-0.0)])),
        field(
            "origin",
            Value::Record(vec![field("x", f64v(f64::INFINITY)), field("y", f64v(0.0))]),
        ),
        field("level", Value::Enum("mid".into())),
        field("perms", Value::Flags(vec!["exec".into(), "read".into()])),
        field("color", Value::Enum("blue-ish".into())),
        field(
            "outcome",
            Value::Result(Ok(Some(Box::new(Value::Int(i128::from(u32::MAX)))))),
        ),
        field(
            "status",
            Value::Result(Err(Some(Box::new(Value::Enum("red".into()))))),
        ),
        field(
            "measured",
            Value::Result(Ok(Some(Box::new(f32v(f32::MIN_POSITIVE / 2.0))))),
        ),
        field("done", Value::Result(Ok(None))),
        field("type", Value::Int(i128::from(i32::MIN))),
        field("a-2b", Value::Int(i128::from(u16::MAX))),
        field("an-exactly-23-chars-key", Value::Int(23)),
        field("a-key-of-exactly-24-char", Value::Int(24)),
    ])
}

/// 把 record 里已有字段换成另一个值。
pub fn replace_field(value: &Value, name: &str, next: Value) -> Value {
    let Value::Record(fields) = value else {
        panic!("不是 record");
    };
    Value::Record(
        fields
            .iter()
            .map(|(key, current)| {
                if key == name {
                    (key.clone(), next.clone())
                } else {
                    (key.clone(), current.clone())
                }
            })
            .collect(),
    )
}

pub fn record_field_names(ty: &XType) -> Vec<String> {
    let XType::Named { def, .. } = ty else {
        panic!("不是命名类型");
    };
    let XDef::Record(fields) = &**def else {
        panic!("不是 record");
    };
    fields.iter().map(|(name, _)| name.clone()).collect()
}
