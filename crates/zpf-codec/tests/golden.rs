//! 黄金字节测试：十六进制字节串按 RFC 8949 第 4.2 节手算得到。

#![cfg(feature = "dynamic")]

use zpf_codec::{cbor, Value};
use zpf_contract::{XDef, XType};

fn enc(ty: &XType, v: &Value) -> String {
    cbor::encode(ty, v)
        .unwrap()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn rt(ty: &XType, v: Value) {
    let bytes = cbor::encode(ty, &v).unwrap();
    assert_eq!(cbor::decode(ty, &bytes).unwrap(), v);
}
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
fn integers_use_the_shortest_form() {
    assert_eq!(enc(&XType::U32, &Value::Int(300)), "19012c");
    assert_eq!(enc(&XType::U8, &Value::Int(0)), "00");
    assert_eq!(enc(&XType::U8, &Value::Int(23)), "17");
    assert_eq!(enc(&XType::U8, &Value::Int(24)), "1818");
    assert_eq!(enc(&XType::S32, &Value::Int(-1)), "20");
    assert_eq!(enc(&XType::S32, &Value::Int(-100)), "3863");
    assert_eq!(
        enc(&XType::U64, &Value::Int(u64::MAX as i128)),
        "1bffffffffffffffff"
    );
    assert_eq!(
        enc(&XType::S64, &Value::Int(i64::MIN as i128)),
        "3b7fffffffffffffff"
    );
}

#[test]
fn integer_range_is_checked_on_both_sides() {
    assert!(cbor::encode(&XType::U8, &Value::Int(256)).is_err());
    assert!(cbor::encode(&XType::S8, &Value::Int(-129)).is_err());
    assert!(cbor::decode(&XType::U8, &[0x19, 0x01, 0x00]).is_err()); // 256
    assert!(cbor::decode(&XType::U8, &[0x20]).is_err()); // -1
}

#[test]
fn text_bytes_and_chars() {
    assert_eq!(enc(&XType::String, &Value::String("hi".into())), "626869");
    assert_eq!(enc(&XType::Char, &Value::Char('A')), "6141");
    let bytes = XType::List(Box::new(XType::U8));
    assert_eq!(enc(&bytes, &Value::Bytes(vec![1, 2, 3])), "43010203");
    // 解码 list<u8> 得到 Bytes
    assert_eq!(
        cbor::decode(&bytes, &[0x43, 1, 2, 3]).unwrap(),
        Value::Bytes(vec![1, 2, 3])
    );
}

#[test]
fn record_keys_are_sorted_by_encoded_bytes() {
    // "id"（62 69 64）比 "body"（64 62 6f 64 79）短，排在前面，与声明顺序无关。
    let v = Value::Record(vec![
        ("id".into(), Value::Int(1)),
        ("body".into(), Value::Option(None)),
    ]);
    assert_eq!(enc(&msg_type(), &v), "a26269640164626f6479f6");
}

#[test]
fn option_variant_enum_flags_result_tuple() {
    let opt = XType::Option(Box::new(XType::U8));
    assert_eq!(
        enc(&opt, &Value::Option(Some(Box::new(Value::Int(7))))),
        "07"
    );
    assert_eq!(enc(&opt, &Value::Option(None)), "f6");

    let ev = named(
        "ev",
        XDef::Variant(vec![
            ("text".into(), Some(XType::String)),
            ("done".into(), None),
        ]),
    );
    let text = Value::Variant {
        case: "text".into(),
        payload: Some(Box::new(Value::String("x".into()))),
    };
    assert_eq!(enc(&ev, &text), "a164746578746178");
    assert_eq!(
        enc(
            &ev,
            &Value::Variant {
                case: "done".into(),
                payload: None
            }
        ),
        "6464 6f6e65".replace(' ', "")
    );

    let color = named("color", XDef::Enum(vec!["red".into(), "green".into()]));
    assert_eq!(enc(&color, &Value::Enum("red".into())), "63726564");

    let perm = named("perm", XDef::Flags(vec!["read".into(), "write".into()]));
    assert_eq!(
        enc(&perm, &Value::Flags(vec!["read".into(), "write".into()])),
        "826472656164657772697465"
    );

    let res = XType::Result {
        ok: Some(Box::new(XType::U8)),
        err: None,
    };
    assert_eq!(
        enc(&res, &Value::Result(Ok(Some(Box::new(Value::Int(5)))))),
        "a1626f6b05"
    );
    assert_eq!(enc(&res, &Value::Result(Err(None))), "a163657272f6");

    let tup = XType::Tuple(vec![XType::U8, XType::String]);
    assert_eq!(
        enc(
            &tup,
            &Value::Tuple(vec![Value::Int(1), Value::String("a".into())])
        ),
        "82016161"
    );
}

#[test]
fn handles_use_tag_40101() {
    assert_eq!(enc(&XType::Own("r".into()), &Value::Handle(2)), "d99ca502");
    assert_eq!(
        enc(&XType::Borrow("r".into()), &Value::Handle(0)),
        "d99ca500"
    );
    assert!(
        cbor::decode(&XType::Own("r".into()), &[0x02]).is_err(),
        "没有标签的整数不是句柄"
    );
    assert!(
        cbor::decode(&XType::Own("r".into()), &[0xd8, 0x20, 0x02]).is_err(),
        "错误的标签号"
    );
}

#[test]
fn floats_use_the_shortest_lossless_form() {
    assert_eq!(enc(&XType::F32, &Value::Float(1.5)), "f93e00");
    assert_eq!(enc(&XType::F64, &Value::Float(1.5)), "f93e00");
    assert_eq!(enc(&XType::F64, &Value::Float(0.1)), "fb3fb999999999999a");
    assert_eq!(
        enc(&XType::F32, &Value::Float(f64::from(0.1f32))),
        "fa3dcccccd"
    );
    assert_eq!(enc(&XType::F64, &Value::Float(0.0)), "f90000");
    assert_eq!(enc(&XType::F64, &Value::Float(-0.0)), "f98000");
    assert_eq!(enc(&XType::F64, &Value::Float(f64::INFINITY)), "f97c00");
    assert_eq!(enc(&XType::F64, &Value::Float(f64::NAN)), "f97e00");
}

#[test]
fn f32_type_rejects_values_that_do_not_fit() {
    assert!(
        cbor::encode(&XType::F32, &Value::Float(0.1)).is_err(),
        "0.1 不是 f32 能精确表示的 f64"
    );
}

#[test]
fn decoding_is_lenient_about_integers_for_floats_and_non_canonical_input() {
    assert_eq!(
        cbor::decode(&XType::F64, &[0x01]).unwrap(),
        Value::Float(1.0)
    );
    // 非最短形式的整数（0x18 0x01）也能解码
    assert_eq!(
        cbor::decode(&XType::U8, &[0x18, 0x01]).unwrap(),
        Value::Int(1)
    );
    // 不定长数组也能解码
    assert_eq!(
        cbor::decode(&XType::List(Box::new(XType::U8)), &[0x9f, 0x01, 0x02, 0xff]).unwrap(),
        Value::Bytes(vec![1, 2])
    );
}

#[test]
fn compatibility_decoding_rules() {
    // 未知键被忽略；缺失的 option 字段是 none。
    // {"id": 1, "extra": 9}  ->  msg { id: 1, body: none }
    let bytes = [
        0xa2, 0x62, 0x69, 0x64, 0x01, 0x65, b'e', b'x', b't', b'r', b'a', 0x09,
    ];
    assert_eq!(
        cbor::decode(&msg_type(), &bytes).unwrap(),
        Value::Record(vec![
            ("id".into(), Value::Int(1)),
            ("body".into(), Value::Option(None))
        ])
    );
    // 缺失非 option 字段 -> 错误，路径里带字段名
    let e = cbor::decode(&msg_type(), &[0xa0]).unwrap_err();
    assert!(e.path.contains("id") || e.message.contains("id"), "{e}");
    // 未知的 variant 分支 -> 错误
    let ev = named("ev", XDef::Variant(vec![("done".into(), None)]));
    assert!(cbor::decode(&ev, &[0x65, b'o', b't', b'h', b'e', b'r']).is_err());
}

#[test]
fn round_trips() {
    rt(
        &msg_type(),
        Value::Record(vec![
            ("id".into(), Value::Int(9)),
            (
                "body".into(),
                Value::Option(Some(Box::new(Value::String("hello".into())))),
            ),
        ]),
    );
    rt(
        &XType::List(Box::new(XType::S16)),
        Value::List(vec![Value::Int(-3), Value::Int(4000)]),
    );
    rt(&XType::Char, Value::Char('界'));
}

#[test]
fn streams_are_not_values() {
    assert!(cbor::encode(&XType::Stream(Box::new(XType::U8)), &Value::Int(1)).is_err());
}

#[test]
fn error_paths_point_into_the_value() {
    let ty = XType::List(Box::new(msg_type()));
    // 第 1 个元素的 id 越界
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
    let e = cbor::encode(&ty, &v).unwrap_err();
    assert!(e.path.contains("[1]") && e.path.contains("id"), "{e}");
}
