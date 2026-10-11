//! 动态 JSON 编解码的单元测试。

#![cfg(feature = "dynamic")]

use zpf_codec::{json, Format, Value};
use zpf_contract::{XDef, XType};

fn named(name: &str, def: XDef) -> XType {
    XType::Named {
        name: name.into(),
        def: Box::new(def),
    }
}

fn msg_type() -> XType {
    named(
        "msg",
        XDef::Record(vec![
            ("id".into(), XType::U32),
            ("body".into(), XType::Option(Box::new(XType::String))),
        ]),
    )
}

#[test]
fn big_integers_and_special_floats_are_strings() {
    assert_eq!(
        json::encode(&XType::U64, &Value::Int(1 << 53)).unwrap(),
        "9007199254740992"
    );
    assert_eq!(
        json::encode(&XType::U64, &Value::Int((1 << 53) + 1)).unwrap(),
        "\"9007199254740993\""
    );
    assert_eq!(
        json::encode(&XType::S64, &Value::Int(-(1 << 53) - 1)).unwrap(),
        "\"-9007199254740993\""
    );
    assert_eq!(
        json::decode(&XType::U64, "\"9007199254740993\"").unwrap(),
        Value::Int((1 << 53) + 1)
    );
    assert_eq!(
        json::encode(&XType::F64, &Value::Float(f64::NAN)).unwrap(),
        "\"NaN\""
    );
    assert_eq!(
        json::encode(&XType::F64, &Value::Float(f64::INFINITY)).unwrap(),
        "\"Infinity\""
    );
    assert_eq!(
        json::encode(&XType::F64, &Value::Float(f64::NEG_INFINITY)).unwrap(),
        "\"-Infinity\""
    );
    assert!(matches!(
        json::decode(&XType::F64, "\"NaN\"").unwrap(),
        Value::Float(f) if f.is_nan()
    ));
    assert_eq!(
        json::decode(&XType::F64, "\"-Infinity\"").unwrap(),
        Value::Float(f64::NEG_INFINITY)
    );
}

#[test]
fn bytes_are_base64() {
    let ty = XType::List(Box::new(XType::U8));
    assert_eq!(
        json::encode(&ty, &Value::Bytes(vec![1, 2, 3])).unwrap(),
        "\"AQID\""
    );
    assert_eq!(
        json::decode(&ty, "\"AQID\"").unwrap(),
        Value::Bytes(vec![1, 2, 3])
    );
    // 带填充的标准 base64
    assert_eq!(
        json::encode(&ty, &Value::Bytes(vec![1])).unwrap(),
        "\"AQ==\""
    );
    assert_eq!(
        json::decode(&ty, "\"AQ==\"").unwrap(),
        Value::Bytes(vec![1])
    );
    assert_eq!(json::decode(&ty, "\"\"").unwrap(), Value::Bytes(vec![]));
    // 缺少填充或字符集不对都应报错
    assert!(json::decode(&ty, "\"AQ\"").is_err());
    assert!(json::decode(&ty, "\"AQ-_\"").is_err());
}

#[test]
fn list_of_u8_always_decodes_to_bytes() {
    let ty = XType::List(Box::new(XType::U8));
    // 整数数组也能解码，且一律得到 Bytes；编码时 List 与 Bytes 等价。
    assert_eq!(
        json::decode(&ty, "[1,2,3]").unwrap(),
        Value::Bytes(vec![1, 2, 3])
    );
    assert_eq!(
        json::encode(&ty, &Value::List(vec![Value::Int(1), Value::Int(2)])).unwrap(),
        "\"AQI=\""
    );
    assert!(json::decode(&ty, "[256]").is_err());
}

#[test]
fn handles_are_objects() {
    assert_eq!(
        json::encode(&XType::Own("r".into()), &Value::Handle(3)).unwrap(),
        "{\"$handle\":3}"
    );
    assert_eq!(
        json::decode(&XType::Borrow("r".into()), "{\"$handle\":3}").unwrap(),
        Value::Handle(3)
    );
    let own = XType::Own("r".into());
    assert!(json::decode(&own, "3").is_err(), "裸整数不是句柄");
    assert!(
        json::decode(&own, "{\"handle\":3}").is_err(),
        "键名必须是 $handle"
    );
    assert!(json::decode(&own, "{\"$handle\":-1}").is_err());
    assert!(json::decode(&own, "{\"$handle\":4294967296}").is_err());
    assert!(json::decode(&own, "{\"$handle\":1,\"x\":2}").is_err());
}

#[test]
fn structures_match_the_cbor_shapes() {
    let msg = msg_type();
    let v = Value::Record(vec![
        ("id".into(), Value::Int(1)),
        ("body".into(), Value::Option(None)),
    ]);
    assert_eq!(json::encode(&msg, &v).unwrap(), "{\"id\":1,\"body\":null}");
    let ev = named(
        "ev",
        XDef::Variant(vec![
            ("text".into(), Some(XType::String)),
            ("done".into(), None),
        ]),
    );
    assert_eq!(
        json::encode(
            &ev,
            &Value::Variant {
                case: "done".into(),
                payload: None
            }
        )
        .unwrap(),
        "\"done\""
    );
    assert_eq!(
        json::encode(
            &ev,
            &Value::Variant {
                case: "text".into(),
                payload: Some(Box::new(Value::String("x".into())))
            }
        )
        .unwrap(),
        "{\"text\":\"x\"}"
    );
    let res = XType::Result {
        ok: Some(Box::new(XType::U8)),
        err: None,
    };
    assert_eq!(
        json::encode(&res, &Value::Result(Err(None))).unwrap(),
        "{\"err\":null}"
    );
    assert_eq!(
        json::encode(&res, &Value::Result(Ok(Some(Box::new(Value::Int(5)))))).unwrap(),
        "{\"ok\":5}"
    );
}

#[test]
fn enum_flags_tuple_char_option() {
    let color = named("color", XDef::Enum(vec!["red".into(), "green".into()]));
    assert_eq!(
        json::encode(&color, &Value::Enum("red".into())).unwrap(),
        "\"red\""
    );
    let perm = named("perm", XDef::Flags(vec!["read".into(), "write".into()]));
    // 输入顺序无关，输出按声明顺序。
    assert_eq!(
        json::encode(&perm, &Value::Flags(vec!["write".into(), "read".into()])).unwrap(),
        "[\"read\",\"write\"]"
    );
    assert_eq!(
        json::decode(&perm, "[\"write\",\"read\"]").unwrap(),
        Value::Flags(vec!["read".into(), "write".into()])
    );
    assert!(json::decode(&perm, "[\"read\",\"read\"]").is_err());
    assert!(json::decode(&perm, "[\"exec\"]").is_err());

    let tup = XType::Tuple(vec![XType::U8, XType::String]);
    assert_eq!(
        json::encode(
            &tup,
            &Value::Tuple(vec![Value::Int(1), Value::String("a\"\n".into())])
        )
        .unwrap(),
        "[1,\"a\\\"\\n\"]"
    );
    assert_eq!(
        json::encode(&XType::Char, &Value::Char('界')).unwrap(),
        "\"界\""
    );
    assert!(json::decode(&XType::Char, "\"ab\"").is_err());
    assert!(json::decode(&XType::Char, "\"\"").is_err());

    let opt = XType::Option(Box::new(XType::U8));
    assert_eq!(json::decode(&opt, "null").unwrap(), Value::Option(None));
    assert_eq!(
        json::decode(&opt, "7").unwrap(),
        Value::Option(Some(Box::new(Value::Int(7))))
    );
}

#[test]
fn integer_range_and_kind_are_checked() {
    assert!(json::encode(&XType::U8, &Value::Int(256)).is_err());
    assert!(json::decode(&XType::U8, "256").is_err());
    assert!(json::decode(&XType::U8, "-1").is_err());
    assert!(json::decode(&XType::U8, "1.5").is_err(), "小数不是整数");
    assert!(
        json::decode(&XType::U8, "1.0").is_err(),
        "带小数点的写法不是整数"
    );
    assert!(json::decode(&XType::U64, "\"abc\"").is_err());
    assert!(json::decode(&XType::U64, "\"18446744073709551616\"").is_err());
    assert_eq!(
        json::decode(&XType::U64, "18446744073709551615").unwrap(),
        Value::Int(u64::MAX as i128)
    );
}

#[test]
fn floats_accept_integers_and_check_f32() {
    assert_eq!(json::decode(&XType::F64, "1").unwrap(), Value::Float(1.0));
    assert_eq!(json::decode(&XType::F64, "0.1").unwrap(), Value::Float(0.1));
    assert_eq!(
        json::encode(&XType::F64, &Value::Float(1.5)).unwrap(),
        "1.5"
    );
    assert!(json::encode(&XType::F32, &Value::Float(0.1)).is_err());
    assert!(json::decode(&XType::F32, "0.1").is_err());
    assert!(json::decode(&XType::F64, "\"nan\"").is_err());
    assert!(json::decode(&XType::F64, "\"1.5\"").is_err());
}

#[test]
fn compatibility_rules_hold_for_json_too() {
    let msg = msg_type();
    assert_eq!(
        json::decode(&msg, "{\"id\":1,\"extra\":true}").unwrap(),
        Value::Record(vec![
            ("id".into(), Value::Int(1)),
            ("body".into(), Value::Option(None))
        ])
    );
    assert!(json::decode(&msg, "{}").is_err());
    let e = json::decode(&msg, "{}").unwrap_err();
    assert!(e.path.contains("id") || e.message.contains("id"), "{e}");
    let ev = named("ev", XDef::Variant(vec![("done".into(), None)]));
    assert!(json::decode(&ev, "\"other\"").is_err());
}

#[test]
fn record_duplicate_keys_are_rejected() {
    let msg = msg_type();
    assert!(json::decode(&msg, "{\"id\":1,\"id\":2}").is_err());
    // 未知键即使重复也被忽略（与 CBOR 一致）。
    assert!(json::decode(&msg, "{\"id\":1,\"x\":1,\"x\":2}").is_ok());
}

#[test]
fn malformed_input_is_rejected() {
    assert!(json::decode(&XType::U8, "").is_err());
    assert!(json::decode(&XType::U8, "1 2").is_err(), "多余内容");
    assert!(json::decode(&XType::U8, "{").is_err());
    let ev = named("ev", XDef::Variant(vec![("a".into(), Some(XType::U8))]));
    assert!(
        json::decode(&ev, "{\"a\":1,\"b\":2}").is_err(),
        "variant 的 map 必须单键"
    );
    assert!(
        json::decode(&ev, "\"a\"").is_err(),
        "有载荷的分支不能写成文本"
    );
}

#[test]
fn streams_are_not_values() {
    assert!(json::encode(&XType::Stream(Box::new(XType::U8)), &Value::Int(1)).is_err());
    assert!(json::decode(&XType::Stream(Box::new(XType::U8)), "1").is_err());
}

#[test]
fn error_paths_point_into_the_value() {
    let ty = XType::List(Box::new(msg_type()));
    let v = Value::List(vec![
        Value::Record(vec![
            ("id".into(), Value::Int(1)),
            ("body".into(), Value::Option(None)),
        ]),
        Value::Record(vec![
            ("id".into(), Value::Int(-1)),
            ("body".into(), Value::Option(None)),
        ]),
    ]);
    let e = json::encode(&ty, &v).unwrap_err();
    assert!(e.path.contains("[1]") && e.path.contains("id"), "{e}");
    let e = json::decode(&ty, "[{\"id\":1},{\"id\":-1}]").unwrap_err();
    assert!(e.path.contains("[1]") && e.path.contains("id"), "{e}");
}

#[test]
fn top_level_dispatch_uses_the_requested_format() {
    let ty = msg_type();
    let v = Value::Record(vec![
        ("id".into(), Value::Int(1)),
        ("body".into(), Value::Option(None)),
    ]);
    let j = zpf_codec::encode(Format::Json, &ty, &v).unwrap();
    assert_eq!(j, b"{\"id\":1,\"body\":null}");
    assert_eq!(zpf_codec::decode(Format::Json, &ty, &j).unwrap(), v);
    let c = zpf_codec::encode(Format::Cbor, &ty, &v).unwrap();
    assert_eq!(c, zpf_codec::cbor::encode(&ty, &v).unwrap());
    assert_eq!(zpf_codec::decode(Format::Cbor, &ty, &c).unwrap(), v);
    // 非 UTF-8 的 JSON 输入报错而不是 panic
    assert!(zpf_codec::decode(Format::Json, &ty, &[0xff, 0xfe]).is_err());
}

#[test]
fn floats_round_trip_exactly() {
    for x in [
        0.1 + 0.2,
        5e-324,
        f64::MAX,
        f64::MIN_POSITIVE,
        -0.0,
        1e21,
        123_456_789.123_456_79,
        f64::from(f32::MAX),
    ] {
        let text = json::encode(&XType::F64, &Value::Float(x)).unwrap();
        match json::decode(&XType::F64, &text).unwrap() {
            Value::Float(y) => assert_eq!(x.to_bits(), y.to_bits(), "{text}"),
            other => panic!("{other:?}"),
        }
    }
}
