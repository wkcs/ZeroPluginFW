//! 按 [`XType`] 生成合法 [`Value`] 的 proptest 策略。
//!
//! 与 `tests/roundtrip.rs` 里的值生成器同一套约定：`list<u8>` 生成 [`Value::Bytes`]；
//! record 按声明顺序给全字段；不生成 `stream`。浮点策略额外把 NaN、±0、±∞ 与次正规数
//! 放进候选，供字节一致性测试覆盖这些边界。

use proptest::prelude::*;
use zpf_contract::{XDef, XType};

use crate::serde_support::{RawValue, JSON_HANDLE_KEY};
use crate::Value;

/// 沿着类型别名走到底层类型。
fn resolve(ty: &XType) -> &XType {
    let mut cur = ty;
    while let XType::Named { def, .. } = cur {
        match &**def {
            XDef::Alias(inner) => cur = inner,
            _ => break,
        }
    }
    cur
}

fn int_range(ty: &XType) -> (i128, i128) {
    match ty {
        XType::U8 => (0, u8::MAX.into()),
        XType::U16 => (0, u16::MAX.into()),
        XType::U32 => (0, u32::MAX.into()),
        XType::U64 => (0, u64::MAX.into()),
        XType::S8 => (i8::MIN.into(), i8::MAX.into()),
        XType::S16 => (i16::MIN.into(), i16::MAX.into()),
        XType::S32 => (i32::MIN.into(), i32::MAX.into()),
        XType::S64 => (i64::MIN.into(), i64::MAX.into()),
        _ => unreachable!("不是整数类型"),
    }
}

/// 整数策略：全范围随机，外加边界与 2^53 附近的值。
fn int_strategy(lo: i128, hi: i128) -> BoxedStrategy<Value> {
    let two53: i128 = 1 << 53;
    let mut edges: Vec<i128> = vec![
        lo,
        hi,
        0,
        1,
        -1,
        23,
        24,
        255,
        256,
        65535,
        65536,
        two53 - 1,
        two53,
        two53 + 1,
        -two53 + 1,
        -two53,
        -two53 - 1,
    ];
    edges.retain(|x| (lo..=hi).contains(x));
    prop_oneof![
        (lo..=hi).prop_map(Value::Int),
        prop::sample::select(edges).prop_map(Value::Int),
    ]
    .boxed()
}

fn f32_edges() -> Vec<f32> {
    vec![
        0.0,
        -0.0,
        0.5,
        1.5,
        65504.0,
        0.1,
        f32::MAX,
        f32::MIN_POSITIVE,
        f32::MIN_POSITIVE / 2.0,
        f32::from_bits(1),
        f32::INFINITY,
        f32::NEG_INFINITY,
        f32::NAN,
        f32::from_bits(0x7fc0_0001),
        f32::from_bits(0xffc0_0000),
    ]
}

fn f64_edges() -> Vec<f64> {
    vec![
        0.0,
        -0.0,
        0.5,
        1.5,
        65504.0,
        0.1,
        1e300,
        9007199254740993.0,
        f64::MAX,
        f64::MIN_POSITIVE,
        f64::MIN_POSITIVE / 2.0,
        f64::from_bits(1),
        f64::INFINITY,
        f64::NEG_INFINITY,
        f64::NAN,
        f64::from_bits(0x7ff8_0000_0000_0001),
        f64::from_bits(0xfff8_0000_0000_0000),
    ]
}

fn float_strategy(is_f32: bool) -> BoxedStrategy<Value> {
    if is_f32 {
        prop_oneof![
            any::<f32>().prop_map(|x| Value::Float(f64::from(x))),
            prop::sample::select(f32_edges()).prop_map(|x| Value::Float(f64::from(x))),
        ]
        .boxed()
    } else {
        prop_oneof![
            any::<f64>().prop_map(Value::Float),
            prop::sample::select(f64_edges()).prop_map(Value::Float),
        ]
        .boxed()
    }
}

fn some_boxed(s: BoxedStrategy<Value>) -> BoxedStrategy<Option<Box<Value>>> {
    s.prop_map(|v| Some(Box::new(v))).boxed()
}

fn payload_strategy(ty: &Option<Box<XType>>) -> BoxedStrategy<Option<Box<Value>>> {
    match ty {
        None => Just(None).boxed(),
        Some(t) => some_boxed(value_strategy(t)),
    }
}

/// 生成与 `ty` 匹配的合法值。`stream` 没有值模型，调用会 panic。
pub fn value_strategy(ty: &XType) -> BoxedStrategy<Value> {
    match ty {
        XType::Stream(_) => unreachable!("不生成 stream"),
        XType::Bool => any::<bool>().prop_map(Value::Bool).boxed(),
        XType::U8
        | XType::U16
        | XType::U32
        | XType::U64
        | XType::S8
        | XType::S16
        | XType::S32
        | XType::S64 => {
            let (lo, hi) = int_range(ty);
            int_strategy(lo, hi)
        }
        XType::F32 => float_strategy(true),
        XType::F64 => float_strategy(false),
        XType::Char => any::<char>().prop_map(Value::Char).boxed(),
        XType::String => any::<String>().prop_map(Value::String).boxed(),
        XType::List(inner) => {
            if matches!(resolve(inner), XType::U8) {
                prop::collection::vec(any::<u8>(), 0..24)
                    .prop_map(Value::Bytes)
                    .boxed()
            } else {
                prop::collection::vec(value_strategy(inner), 0..4)
                    .prop_map(Value::List)
                    .boxed()
            }
        }
        XType::Tuple(items) => items
            .iter()
            .map(value_strategy)
            .collect::<Vec<_>>()
            .prop_map(Value::Tuple)
            .boxed(),
        XType::Option(inner) => prop_oneof![
            Just(Value::Option(None)),
            value_strategy(inner).prop_map(|v| Value::Option(Some(Box::new(v)))),
        ]
        .boxed(),
        XType::Result { ok, err } => prop_oneof![
            payload_strategy(ok).prop_map(|p| Value::Result(Ok(p))),
            payload_strategy(err).prop_map(|p| Value::Result(Err(p))),
        ]
        .boxed(),
        XType::Own(_) | XType::Borrow(_) => prop_oneof![
            (0..8u32).prop_map(Value::Handle),
            any::<u32>().prop_map(Value::Handle),
        ]
        .boxed(),
        XType::Named { def, .. } => def_strategy(def, false),
    }
}

fn def_strategy(def: &XDef, open: bool) -> BoxedStrategy<Value> {
    match def {
        XDef::Alias(inner) => value_strategy(inner),
        XDef::Open(inner) => def_strategy(inner, true),
        XDef::Record(fields) => fields
            .iter()
            .map(|(name, fty)| {
                let name = name.clone();
                value_strategy(fty).prop_map(move |v| (name.clone(), v))
            })
            .collect::<Vec<_>>()
            .prop_map(Value::Record)
            .boxed(),
        XDef::Variant(cases) => {
            let mut strategies: Vec<BoxedStrategy<Value>> = cases
                .iter()
                .map(|(name, payload)| {
                    let name = name.clone();
                    match payload {
                        None => Just(Value::Variant {
                            case: name,
                            payload: None,
                        })
                        .boxed(),
                        Some(t) => value_strategy(t)
                            .prop_map(move |v| Value::Variant {
                                case: name.clone(),
                                payload: Some(Box::new(v)),
                            })
                            .boxed(),
                    }
                })
                .collect();
            if open {
                let known: Vec<String> = cases.iter().map(|(n, _)| n.clone()).collect();
                strategies.push(
                    (
                        unknown_name_strategy(known),
                        prop_oneof![
                            Just(None),
                            raw_strategy(2).prop_map(|r| Some(Box::new(Value::Raw(r)))),
                        ],
                    )
                        .prop_map(|(case, payload)| Value::Variant { case, payload })
                        .boxed(),
                );
            }
            prop::strategy::Union::new(strategies).boxed()
        }
        XDef::Enum(names) => {
            let known = prop::sample::select(names.clone())
                .prop_map(Value::Enum)
                .boxed();
            if open {
                prop_oneof![
                    known,
                    unknown_name_strategy(names.clone()).prop_map(Value::Enum),
                ]
                .boxed()
            } else {
                known
            }
        }
        XDef::Flags(names) => {
            let known_names = names.clone();
            let base =
                prop::collection::vec(any::<bool>(), known_names.len()).prop_map(move |mask| {
                    known_names
                        .iter()
                        .zip(mask)
                        .filter(|(_, on)| *on)
                        .map(|(n, _)| n.clone())
                        .collect::<Vec<_>>()
                });
            if open {
                let avoid = names.clone();
                (
                    base,
                    prop::collection::btree_set(unknown_name_strategy(avoid), 0..3),
                )
                    .prop_map(|(mut set, extra)| {
                        set.extend(extra);
                        Value::Flags(set)
                    })
                    .boxed()
            } else {
                base.prop_map(Value::Flags).boxed()
            }
        }
    }
}

fn unknown_name_strategy(avoid: Vec<String>) -> BoxedStrategy<String> {
    "[a-z][a-z0-9-]{0,10}"
        .prop_map(move |mut s| {
            while avoid.contains(&s) {
                s.push_str("-x");
            }
            s
        })
        .boxed()
}

/// 生成通过 `check_raw` 的原始 CBOR 值（不含标签、不含 `$handle` 键、map 键为文本）。
fn raw_strategy(depth: usize) -> BoxedStrategy<RawValue> {
    let leaf = prop_oneof![
        Just(RawValue::Null),
        any::<bool>().prop_map(RawValue::Bool),
        any::<i64>().prop_map(|n| RawValue::Integer(n.into())),
        any::<u64>().prop_map(|n| RawValue::Integer(n.into())),
        prop::collection::vec(any::<u8>(), 0..16).prop_map(RawValue::Bytes),
        prop::sample::select(f64_edges()).prop_map(RawValue::Float),
        any::<String>().prop_map(RawValue::Text),
    ]
    .boxed();
    if depth == 0 {
        return leaf;
    }
    let key = any::<String>().prop_map(|s| {
        if s == JSON_HANDLE_KEY {
            RawValue::Text("handle".into())
        } else {
            RawValue::Text(s)
        }
    });
    prop_oneof![
        leaf,
        prop::collection::vec(raw_strategy(depth - 1), 0..3).prop_map(RawValue::Array),
        prop::collection::vec((key, raw_strategy(depth - 1)), 0..3).prop_map(RawValue::Map),
    ]
    .boxed()
}
