//! 动态编解码的属性测试。
//!
//! 先随机生成 `XType`（覆盖除 `stream` 外的所有形态，含嵌套 option、result、variant、
//! flags、tuple、字节串、句柄与别名），再按该类型生成合法的 `Value`，断言：
//!
//! 1. CBOR 往返；2. JSON 往返；3. 两条路径解出同一个值；4. 规范 CBOR 重编码为不动点。
//!
//! 生成器与 A4 的行为约定一致：`list<u8>` 一律生成 `Value::Bytes`（解码也一律得到
//! `Bytes`）；record 的字段按声明顺序给全（缺字段、重复字段、未知字段属于错误输入，
//! 由单元测试覆盖，不在合法值的生成范围内）；record 的键只会是文本。

#![cfg(feature = "dynamic")]

use proptest::prelude::*;
use zpf_codec::{cbor, json, Value};
use zpf_contract::{XDef, XType};

const CASES: u32 = 256;

// ---------------------------------------------------------------------------
// 类型生成
// ---------------------------------------------------------------------------

fn named(name: String, def: XDef) -> XType {
    XType::Named {
        name,
        def: Box::new(def),
    }
}

/// 沿别名走到底层类型（与被测代码无关，测试里独立实现）。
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

fn leaf_type() -> impl Strategy<Value = XType> {
    prop_oneof![
        Just(XType::Bool),
        Just(XType::U8),
        Just(XType::U16),
        Just(XType::U32),
        Just(XType::U64),
        Just(XType::S8),
        Just(XType::S16),
        Just(XType::S32),
        Just(XType::S64),
        Just(XType::F32),
        Just(XType::F64),
        Just(XType::Char),
        Just(XType::String),
        (0..3u8).prop_map(|i| XType::Own(format!("r{i}"))),
        (0..3u8).prop_map(|i| XType::Borrow(format!("r{i}"))),
    ]
}

fn xtype() -> impl Strategy<Value = XType> {
    leaf_type().prop_recursive(3, 32, 4, |inner| {
        let payload = || prop::option::of(inner.clone().prop_map(Box::new));
        prop_oneof![
            // list<T>（T 为 u8 时即字节串，leaf 里有 u8，别名里也可能出现）
            inner.clone().prop_map(|t| XType::List(Box::new(t))),
            Just(XType::List(Box::new(XType::U8))),
            prop::collection::vec(inner.clone(), 1..4).prop_map(XType::Tuple),
            // 不生成 option<option<T>>（别名后的嵌套也排除）
            inner
                .clone()
                .prop_filter("不支持 option<option<T>>", |t| {
                    !matches!(resolve(t), XType::Option(_))
                })
                .prop_map(|t| XType::Option(Box::new(t))),
            (payload(), payload()).prop_map(|(ok, err)| XType::Result { ok, err }),
            (0..4u8, prop::collection::vec(inner.clone(), 1..4)).prop_map(|(n, fields)| {
                let fields = fields
                    .into_iter()
                    .enumerate()
                    .map(|(i, t)| (format!("f{i}"), t))
                    .collect();
                named(format!("t{n}"), XDef::Record(fields))
            }),
            (
                0..4u8,
                any::<bool>(),
                prop::collection::vec(prop::option::of(inner.clone()), 1..4)
            )
                .prop_map(|(n, open, cases)| {
                    let cases = cases
                        .into_iter()
                        .enumerate()
                        .map(|(i, t)| (format!("c{i}"), t))
                        .collect();
                    let def = XDef::Variant(cases);
                    named(
                        format!("t{n}"),
                        if open { XDef::Open(Box::new(def)) } else { def },
                    )
                }),
            (0..4u8, any::<bool>(), 1..5usize).prop_map(|(n, open, count)| {
                let def = XDef::Enum((0..count).map(|i| format!("e{i}")).collect());
                named(
                    format!("t{n}"),
                    if open { XDef::Open(Box::new(def)) } else { def },
                )
            }),
            (0..4u8, any::<bool>(), 1..5usize).prop_map(|(n, open, count)| {
                let def = XDef::Flags((0..count).map(|i| format!("b{i}")).collect());
                named(
                    format!("t{n}"),
                    if open { XDef::Open(Box::new(def)) } else { def },
                )
            }),
            (0..4u8, inner).prop_map(|(n, t)| named(format!("t{n}"), XDef::Alias(t))),
        ]
    })
}

// ---------------------------------------------------------------------------
// 值生成
// ---------------------------------------------------------------------------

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

/// 整数策略：全范围随机，外加边界与 2^53 附近的值（JSON 以字符串表示的分界）。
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

fn float_strategy(is_f32: bool) -> BoxedStrategy<Value> {
    if is_f32 {
        prop_oneof![
            any::<f32>().prop_map(|x| Value::Float(f64::from(x))),
            prop::num::f32::ANY.prop_map(|x| Value::Float(f64::from(x))),
            // 0.5、1.5 这类能落在 f16 的值，以及 f32 专属的值
            prop::sample::select(vec![
                0.0f32,
                -0.0,
                0.5,
                1.5,
                65504.0,
                0.1,
                f32::MAX,
                f32::MIN_POSITIVE
            ])
            .prop_map(|x| Value::Float(f64::from(x))),
        ]
        .boxed()
    } else {
        prop_oneof![
            any::<f64>().prop_map(Value::Float),
            prop::num::f64::ANY.prop_map(Value::Float),
            prop::sample::select(vec![
                0.0f64,
                -0.0,
                0.5,
                1.5,
                65504.0,
                0.1,
                1e300,
                9007199254740993.0
            ])
            .prop_map(Value::Float),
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

/// 生成与 `ty` 匹配的合法值。
fn value_strategy(ty: &XType) -> BoxedStrategy<Value> {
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

/// JSON 与 CBOR 共用的原始值（不含字节串、超 2^53 整数与非有限浮点，以保证无 schema 时跨格式等价）。
fn shared_raw_strategy(depth: usize) -> BoxedStrategy<zpf_codec::RawValue> {
    use zpf_codec::RawValue;
    let safe = 1i64 << 53;
    let leaf = prop_oneof![
        Just(RawValue::Null),
        any::<bool>().prop_map(RawValue::Bool),
        (-safe..=safe).prop_map(|n| RawValue::Integer(n.into())),
        prop::sample::select(vec![0.5f64, -1.25, 3.125, 1e20]).prop_map(RawValue::Float),
        any::<String>().prop_map(RawValue::Text),
    ]
    .boxed();
    if depth == 0 {
        return leaf;
    }
    let key = "[a-z][a-z0-9]{0,5}".prop_map(RawValue::Text);
    prop_oneof![
        leaf,
        prop::collection::vec(shared_raw_strategy(depth - 1), 0..3).prop_map(RawValue::Array),
        prop::collection::vec((key, shared_raw_strategy(depth - 1)), 0..3).prop_map(RawValue::Map),
    ]
    .boxed()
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
                strategies.push(
                    (
                        (0..4u8).prop_map(|i| format!("u{i}")),
                        prop_oneof![
                            Just(None),
                            shared_raw_strategy(1).prop_map(|r| Some(Box::new(Value::Raw(r)))),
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
                prop_oneof![known, (0..4u8).prop_map(|i| Value::Enum(format!("u{i}")))].boxed()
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
                (base, prop::collection::btree_set(0..3u8, 0..3))
                    .prop_map(|(mut set, extra)| {
                        set.extend(extra.into_iter().map(|i| format!("u{i}")));
                        Value::Flags(set)
                    })
                    .boxed()
            } else {
                base.prop_map(Value::Flags).boxed()
            }
        }
    }
}

fn typed_value() -> impl Strategy<Value = (XType, Value)> {
    xtype().prop_flat_map(|ty| {
        let t = ty.clone();
        value_strategy(&ty).prop_map(move |v| (t.clone(), v))
    })
}

// ---------------------------------------------------------------------------
// 比较
// ---------------------------------------------------------------------------

/// 值相等：浮点按位模式比较，所有 NaN 视为相等。
fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Float(x), Value::Float(y)) => {
            (x.is_nan() && y.is_nan()) || x.to_bits() == y.to_bits()
        }
        (Value::List(x), Value::List(y)) | (Value::Tuple(x), Value::Tuple(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(p, q)| same(p, q))
        }
        (Value::Option(x), Value::Option(y)) => same_opt(x, y),
        (Value::Record(x), Value::Record(y)) => {
            x.len() == y.len()
                && x.iter()
                    .zip(y)
                    .all(|((kp, vp), (kq, vq))| kp == kq && same(vp, vq))
        }
        (
            Value::Variant {
                case: c1,
                payload: p1,
            },
            Value::Variant {
                case: c2,
                payload: p2,
            },
        ) => c1 == c2 && same_opt(p1, p2),
        (Value::Result(Ok(x)), Value::Result(Ok(y))) => same_opt(x, y),
        (Value::Result(Err(x)), Value::Result(Err(y))) => same_opt(x, y),
        (Value::Result(_), Value::Result(_)) => false,
        _ => std::mem::discriminant(a) == std::mem::discriminant(b) && a == b,
    }
}

fn same_opt(a: &Option<Box<Value>>, b: &Option<Box<Value>>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => same(x, y),
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// 属性
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(CASES))]

    /// 1. CBOR：编码再解码得到原值。
    #[test]
    fn cbor_round_trip((ty, v) in typed_value()) {
        let bytes = cbor::encode(&ty, &v).unwrap();
        let back = cbor::decode(&ty, &bytes).unwrap();
        prop_assert!(same(&v, &back), "原值 {:?}\n解码 {:?}\n类型 {:?}", v, back, ty);
    }

    /// 2. JSON：编码再解码得到原值。
    #[test]
    fn json_round_trip((ty, v) in typed_value()) {
        let text = json::encode(&ty, &v).unwrap();
        let back = json::decode(&ty, &text).unwrap();
        prop_assert!(same(&v, &back), "原值 {:?}\nJSON {}\n解码 {:?}\n类型 {:?}", v, text, back, ty);
    }

    /// 3. 跨格式：JSON 路径与 CBOR 路径解出同一个值。
    #[test]
    fn formats_agree((ty, v) in typed_value()) {
        let from_json = json::decode(&ty, &json::encode(&ty, &v).unwrap()).unwrap();
        let from_cbor = cbor::decode(&ty, &cbor::encode(&ty, &v).unwrap()).unwrap();
        prop_assert!(same(&from_json, &from_cbor), "JSON {:?}\nCBOR {:?}\n类型 {:?}", from_json, from_cbor, ty);
    }

    /// 4. 确定性：同一输入编码两次字节相同；规范形式重编码是不动点。
    #[test]
    fn cbor_is_canonical_fixed_point((ty, v) in typed_value()) {
        let first = cbor::encode(&ty, &v).unwrap();
        let second = cbor::encode(&ty, &v).unwrap();
        prop_assert_eq!(&first, &second);
        let decoded = cbor::decode(&ty, &first).unwrap();
        let again = cbor::encode(&ty, &decoded).unwrap();
        prop_assert_eq!(&first, &again);
    }

    /// JSON 输出同样稳定：解码后再编码得到相同文本。
    #[test]
    fn json_is_stable((ty, v) in typed_value()) {
        let first = json::encode(&ty, &v).unwrap();
        prop_assert_eq!(&first, &json::encode(&ty, &v).unwrap());
        let decoded = json::decode(&ty, &first).unwrap();
        prop_assert_eq!(&first, &json::encode(&ty, &decoded).unwrap());
    }
}

// ---------------------------------------------------------------------------
// 生成器自检：确认策略确实覆盖了各种形态，避免测试名存实亡
// ---------------------------------------------------------------------------

fn collect_shapes(ty: &XType, out: &mut std::collections::BTreeSet<&'static str>) {
    match ty {
        XType::List(inner) => {
            out.insert(if matches!(resolve(inner), XType::U8) {
                "bytes"
            } else {
                "list"
            });
            collect_shapes(inner, out);
        }
        XType::Tuple(items) => {
            out.insert("tuple");
            items.iter().for_each(|t| collect_shapes(t, out));
        }
        XType::Option(inner) => {
            out.insert("option");
            collect_shapes(inner, out);
        }
        XType::Result { ok, err } => {
            out.insert("result");
            ok.iter()
                .chain(err.iter())
                .for_each(|t| collect_shapes(t, out));
        }
        XType::Own(_) => {
            out.insert("own");
        }
        XType::Borrow(_) => {
            out.insert("borrow");
        }
        XType::Named { def, .. } => match &**def {
            XDef::Alias(inner) => {
                out.insert("alias");
                collect_shapes(inner, out);
            }
            XDef::Record(fields) => {
                out.insert("record");
                fields.iter().for_each(|(_, t)| collect_shapes(t, out));
            }
            XDef::Variant(cases) => {
                out.insert("variant");
                cases
                    .iter()
                    .filter_map(|(_, t)| t.as_ref())
                    .for_each(|t| collect_shapes(t, out));
            }
            XDef::Enum(_) => {
                out.insert("enum");
            }
            XDef::Flags(_) => {
                out.insert("flags");
            }
            XDef::Open(inner) => {
                out.insert("open");
                collect_shapes(
                    &XType::Named {
                        name: "open".into(),
                        def: inner.clone(),
                    },
                    out,
                );
            }
        },
        XType::F32 => {
            out.insert("f32");
        }
        XType::F64 => {
            out.insert("f64");
        }
        XType::Char => {
            out.insert("char");
        }
        XType::String => {
            out.insert("string");
        }
        XType::Bool => {
            out.insert("bool");
        }
        XType::Stream(_) => unreachable!("不生成 stream"),
        _ => {
            out.insert("int");
        }
    }
}

#[test]
fn generator_covers_all_shapes() {
    use proptest::strategy::ValueTree;
    use proptest::test_runner::TestRunner;

    let mut runner = TestRunner::deterministic();
    let strategy = xtype();
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..2000 {
        let ty = strategy.new_tree(&mut runner).unwrap().current();
        collect_shapes(&ty, &mut seen);
    }
    for shape in [
        "bool", "int", "f32", "f64", "char", "string", "bytes", "list", "tuple", "option",
        "result", "record", "variant", "enum", "flags", "own", "borrow", "alias",
    ] {
        assert!(seen.contains(shape), "生成器没有产生 {shape}：{seen:?}");
    }
}

#[test]
fn generator_produces_nested_option_result_and_payloads() {
    use proptest::strategy::ValueTree;
    use proptest::test_runner::TestRunner;

    // 统计值层面的形态：option 里嵌套 result / variant / tuple 等，且 some 与 none 都出现。
    fn walk(v: &Value, seen: &mut std::collections::BTreeSet<String>) {
        match v {
            Value::Option(None) => {
                seen.insert("option-none".into());
            }
            Value::Option(Some(x)) => {
                seen.insert(format!("option-some-{}", kind(x)));
                walk(x, seen);
            }
            Value::Result(Ok(p)) => {
                seen.insert("result-ok".into());
                p.iter().for_each(|x| walk(x, seen));
            }
            Value::Result(Err(p)) => {
                seen.insert("result-err".into());
                p.iter().for_each(|x| walk(x, seen));
            }
            Value::Variant { payload, .. } => {
                seen.insert(if payload.is_some() {
                    "variant-payload".into()
                } else {
                    "variant-unit".into()
                });
                payload.iter().for_each(|x| walk(x, seen));
            }
            Value::List(xs) | Value::Tuple(xs) => xs.iter().for_each(|x| walk(x, seen)),
            Value::Record(fs) => fs.iter().for_each(|(_, x)| walk(x, seen)),
            Value::Flags(xs) => {
                seen.insert(if xs.is_empty() {
                    "flags-empty".into()
                } else {
                    "flags-some".into()
                });
            }
            Value::Handle(_) => {
                seen.insert("handle".into());
            }
            Value::Bytes(b) => {
                seen.insert(if b.is_empty() {
                    "bytes-empty".into()
                } else {
                    "bytes-some".into()
                });
            }
            _ => {}
        }
    }
    fn kind(v: &Value) -> &'static str {
        match v {
            Value::Result(_) => "result",
            Value::Variant { .. } => "variant",
            Value::Tuple(_) => "tuple",
            Value::Record(_) => "record",
            Value::List(_) => "list",
            _ => "scalar",
        }
    }

    let mut runner = TestRunner::deterministic();
    let strategy = typed_value();
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..3000 {
        let (_, v) = strategy.new_tree(&mut runner).unwrap().current();
        walk(&v, &mut seen);
    }
    for key in [
        "option-none",
        "option-some-result",
        "option-some-variant",
        "option-some-tuple",
        "result-ok",
        "result-err",
        "variant-payload",
        "variant-unit",
        "flags-empty",
        "flags-some",
        "handle",
        "bytes-empty",
        "bytes-some",
    ] {
        assert!(seen.contains(key), "生成的值里没有出现 {key}：{seen:?}");
    }
}
