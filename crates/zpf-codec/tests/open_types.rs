//! ADR-015 开放变体（`@open`）在动态路径与 serde 路径上的编解码测试。

use ciborium::value::Value as CValue;
use serde::de::MapAccess;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zpf_codec::serde_support::{
    deserialize_open_variant, from_slice, ser_payload, ser_unit, to_vec, HandleIndex, OpenVariant,
    RawValue, UnknownCase, HANDLE_TAG,
};
use zpf_codec::{cbor, json, Format, Value};
use zpf_contract::{XDef, XType};

fn open_named(name: &str, inner: XDef) -> XType {
    XType::Named {
        name: name.into(),
        def: Box::new(XDef::Open(Box::new(inner))),
    }
}

fn closed_named(name: &str, inner: XDef) -> XType {
    XType::Named {
        name: name.into(),
        def: Box::new(inner),
    }
}

fn event_v1_type(open: bool) -> XType {
    let def = XDef::Variant(vec![
        ("text".into(), Some(XType::String)),
        ("done".into(), None),
    ]);
    if open {
        open_named("event", def)
    } else {
        closed_named("event", def)
    }
}

fn event_v2_type() -> XType {
    let meta = XType::Named {
        name: "meta".into(),
        def: Box::new(XDef::Record(vec![
            ("tokens".into(), XType::U32),
            ("raw".into(), XType::List(Box::new(XType::U8))),
        ])),
    };
    open_named(
        "event",
        XDef::Variant(vec![
            ("text".into(), Some(XType::String)),
            ("reasoning".into(), Some(meta)),
            ("ping".into(), None),
            ("done".into(), None),
        ]),
    )
}

#[test]
fn dynamic_open_variant_passthrough_is_byte_exact() {
    let v1 = event_v1_type(true);
    let v2 = event_v2_type();

    // 1. 新增的无载荷分支：v2 编码 → v1 解出未知单元分支 → v1 重编码逐字节一致。
    let ping = Value::Variant {
        case: "ping".into(),
        payload: None,
    };
    let wire_ping = cbor::encode(&v2, &ping).unwrap();
    let seen_by_v1 = cbor::decode(&v1, &wire_ping).unwrap();
    assert_eq!(
        seen_by_v1,
        Value::Variant {
            case: "ping".into(),
            payload: None,
        }
    );
    assert_eq!(cbor::encode(&v1, &seen_by_v1).unwrap(), wire_ping);

    // 2. 新增的有载荷分支：v2 编码 → v1 解出 Value::Raw → v1 重编码逐字节一致 → v2 完整还原。
    let reasoning = Value::Variant {
        case: "reasoning".into(),
        payload: Some(Box::new(Value::Record(vec![
            ("tokens".into(), Value::Int(42)),
            ("raw".into(), Value::Bytes(vec![1, 2, 3])),
        ]))),
    };
    let wire_reasoning = cbor::encode(&v2, &reasoning).unwrap();
    let v1_val = cbor::decode(&v1, &wire_reasoning).unwrap();
    assert!(matches!(
        &v1_val,
        Value::Variant { case, payload: Some(p) }
            if case == "reasoning" && matches!(**p, Value::Raw(_))
    ));
    let forwarded = cbor::encode(&v1, &v1_val).unwrap();
    assert_eq!(
        forwarded, wire_reasoning,
        "未知有载荷分支透传必须逐字节一致"
    );
    assert_eq!(cbor::decode(&v2, &forwarded).unwrap(), reasoning);

    // 3. 封闭 variant 遇到相同字节仍然报错。
    let closed = event_v1_type(false);
    assert!(cbor::decode(&closed, &wire_ping).is_err());
    assert!(cbor::decode(&closed, &wire_reasoning).is_err());
}

#[test]
fn dynamic_open_variant_preserves_map_entry_order_and_rejects_misuse() {
    let v1 = event_v1_type(true);

    // 非字典序的 map 条目顺序在透传时原样保持（不重排未知载荷内部的键）。
    let raw = RawValue::Map(vec![
        (RawValue::Text("zz".into()), RawValue::Integer(1.into())),
        (RawValue::Text("a".into()), RawValue::Bool(true)),
    ]);
    let val = Value::Variant {
        case: "custom".into(),
        payload: Some(Box::new(Value::Raw(raw))),
    };
    let bytes = cbor::encode(&v1, &val).unwrap();
    let decoded = cbor::decode(&v1, &bytes).unwrap();
    assert_eq!(cbor::encode(&v1, &decoded).unwrap(), bytes);

    // 已知分支的形状错误仍报错。
    let text_as_unit = cbor::encode(&XType::String, &Value::String("text".into())).unwrap();
    assert!(cbor::decode(&v1, &text_as_unit).is_err());
    let done_as_map = to_vec(&std::collections::BTreeMap::from([("done", 1u8)])).unwrap();
    assert!(cbor::decode(&v1, &done_as_map).is_err());

    // 已知分支不能塞 Value::Raw；未知分支不能塞非 Raw 载荷。
    let bad_known = Value::Variant {
        case: "text".into(),
        payload: Some(Box::new(Value::Raw(RawValue::Text("hi".into())))),
    };
    assert!(cbor::encode(&v1, &bad_known).is_err());
    let bad_unknown = Value::Variant {
        case: "custom".into(),
        payload: Some(Box::new(Value::Int(7))),
    };
    assert!(cbor::encode(&v1, &bad_unknown).is_err());
}

#[test]
fn dynamic_open_enum_and_flags_round_trip() {
    let open_enum = open_named("color", XDef::Enum(vec!["red".into(), "green".into()]));
    let closed_enum = closed_named("color", XDef::Enum(vec!["red".into(), "green".into()]));

    let unknown_enum = Value::Enum("ultraviolet".into());
    for fmt in [Format::Cbor, Format::Json] {
        let bytes = zpf_codec::encode(fmt, &open_enum, &unknown_enum).unwrap();
        assert_eq!(
            zpf_codec::decode(fmt, &open_enum, &bytes).unwrap(),
            unknown_enum
        );
        assert!(zpf_codec::encode(fmt, &closed_enum, &unknown_enum).is_err());
        assert!(zpf_codec::decode(fmt, &closed_enum, &bytes).is_err());
    }

    let open_flags = open_named("perm", XDef::Flags(vec!["read".into(), "write".into()]));
    let closed_flags = closed_named("perm", XDef::Flags(vec!["read".into(), "write".into()]));

    // 输入里已知与未知混排：编码后已知按声明顺序在前，未知按出现顺序在后。
    let mixed = Value::Flags(vec![
        "audit".into(),
        "write".into(),
        "trace".into(),
        "read".into(),
    ]);
    let expected = Value::Flags(vec![
        "read".into(),
        "write".into(),
        "audit".into(),
        "trace".into(),
    ]);
    for fmt in [Format::Cbor, Format::Json] {
        let bytes = zpf_codec::encode(fmt, &open_flags, &mixed).unwrap();
        let back = zpf_codec::decode(fmt, &open_flags, &bytes).unwrap();
        assert_eq!(back, expected);
        assert!(zpf_codec::decode(fmt, &closed_flags, &bytes).is_err());
    }

    // 未知标志重复同样报错。
    let dup = Value::Flags(vec!["audit".into(), "audit".into()]);
    assert!(cbor::encode(&open_flags, &dup).is_err());
    assert!(json::encode(&open_flags, &dup).is_err());
    assert!(json::decode(&open_flags, r#"["read","extra","extra"]"#).is_err());
}

#[test]
fn json_open_variant_handles_cbor_data_model_and_rejects_handles() {
    let v1 = event_v1_type(true);

    // CBOR 解出的未知载荷含字节串、超 2^53 整数与特殊浮点时，转写为 JSON 遵守 08 章第 4 节约定。
    let raw = RawValue::Map(vec![
        (
            RawValue::Text("bytes".into()),
            RawValue::Bytes(vec![1, 2, 3]),
        ),
        (
            RawValue::Text("big".into()),
            RawValue::Integer((1i64 << 54).into()),
        ),
        (RawValue::Text("nan".into()), RawValue::Float(f64::NAN)),
    ]);
    let v = Value::Variant {
        case: "extra".into(),
        payload: Some(Box::new(Value::Raw(raw))),
    };
    let text = json::encode(&v1, &v).unwrap();
    assert_eq!(
        text,
        r#"{"extra":{"bytes":"AQID","big":"18014398509481984","nan":"NaN"}}"#
    );

    // JSON 未知载荷往返。
    let json_in = r#"{"extra":{"count":3,"ok":true,"items":["a",null]}}"#;
    let decoded = json::decode(&v1, json_in).unwrap();
    assert_eq!(json::encode(&v1, &decoded).unwrap(), json_in);

    // JSON 中出现 "$handle" 键（无论顶层还是嵌套）都被拒绝，路径指向所在对象。
    let err = json::decode(&v1, r#"{"extra":{"nested":[{"$handle":0}]}}"#).unwrap_err();
    assert_eq!(err.path, ".extra.nested[0]", "{err}");
    assert!(err.message.contains("$handle"), "{err}");
}

// ─────────────────────── serde 路径与动态路径等价 ───────────────────────

#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
enum EventV1 {
    Text(String),
    Done,
    Unknown(UnknownCase),
}

impl Serialize for EventV1 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Text(v) => ser_payload(s, "text", v),
            Self::Done => ser_unit(s, "done"),
            Self::Unknown(u) => u.serialize(s),
        }
    }
}

impl OpenVariant for EventV1 {
    const NAME: &'static str = "event";

    fn unit(case: &str) -> Option<Self> {
        match case {
            "done" => Some(Self::Done),
            _ => None,
        }
    }

    fn has_payload(case: &str) -> bool {
        matches!(case, "text")
    }

    fn payload<'de, A: MapAccess<'de>>(case: &str, map: &mut A) -> Result<Self, A::Error> {
        match case {
            "text" => map.next_value().map(Self::Text),
            _ => unreachable!(),
        }
    }

    fn unknown(u: UnknownCase) -> Self {
        Self::Unknown(u)
    }
}

impl<'de> Deserialize<'de> for EventV1 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        deserialize_open_variant(d)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Meta {
    #[serde(with = "zpf_codec::serde_support::serde_bytes")]
    raw: Vec<u8>,
    tokens: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum EventV2 {
    Text(String),
    Reasoning(Meta),
    Ping,
    Done,
}

#[test]
fn serde_open_variant_matches_dynamic_and_round_trips_v2_through_v1() {
    let v1_ty = event_v1_type(true);

    // 已知分支：serde 与动态路径字节完全相同。
    for (typed, dyn_val) in [
        (
            EventV1::Text("hello".into()),
            Value::Variant {
                case: "text".into(),
                payload: Some(Box::new(Value::String("hello".into()))),
            },
        ),
        (
            EventV1::Done,
            Value::Variant {
                case: "done".into(),
                payload: None,
            },
        ),
    ] {
        let b1 = to_vec(&typed).unwrap();
        let b2 = cbor::encode(&v1_ty, &dyn_val).unwrap();
        assert_eq!(b1, b2);
        assert_eq!(from_slice::<EventV1>(&b2).unwrap(), typed);
    }

    // v2 新分支经 v1 转发回 v2：逐字节不变。
    for msg in [
        EventV2::Ping,
        EventV2::Reasoning(Meta {
            raw: vec![0xde, 0xad, 0xbe, 0xef],
            tokens: 128,
        }),
    ] {
        let v2_bytes = to_vec(&msg).unwrap();
        let as_v1: EventV1 = from_slice(&v2_bytes).unwrap();
        assert!(matches!(as_v1, EventV1::Unknown(_)));
        let forwarded = to_vec(&as_v1).unwrap();
        assert_eq!(forwarded, v2_bytes, "serde 路径透传必须逐字节一致");
        assert_eq!(from_slice::<EventV2>(&forwarded).unwrap(), msg);

        // 动态路径解同一份字节再编码也得到完全相同的字节。
        let dyn_v1 = cbor::decode(&v1_ty, &v2_bytes).unwrap();
        assert_eq!(cbor::encode(&v1_ty, &dyn_v1).unwrap(), v2_bytes);
    }
}

#[test]
fn both_paths_reject_handles_inside_unknown_variant_payloads() {
    let v1_ty = event_v1_type(true);

    // 构造 {"with-handle": {"nested": [Tag(40101, 0)]}}
    let raw_with_handle = CValue::Map(vec![(
        CValue::Text("with-handle".into()),
        CValue::Map(vec![(
            CValue::Text("nested".into()),
            CValue::Array(vec![CValue::Tag(
                HANDLE_TAG,
                Box::new(CValue::Integer(0.into())),
            )]),
        )]),
    )]);
    let mut wire = Vec::new();
    ciborium::ser::into_writer(&raw_with_handle, &mut wire).unwrap();

    let dyn_err = cbor::decode(&v1_ty, &wire).unwrap_err();
    assert_eq!(dyn_err.path, ".with-handle.nested[0]", "{dyn_err}");
    assert!(dyn_err.message.contains("句柄"), "{dyn_err}");

    let serde_err = from_slice::<EventV1>(&wire).unwrap_err();
    assert_eq!(serde_err.path, ".with-handle", "{serde_err}");
    assert!(serde_err.message.contains("句柄"), "{serde_err}");

    // 直接把顶层载荷写成 HandleIndex 也同样被拒绝。
    #[derive(Serialize)]
    enum WithHandle {
        #[serde(rename = "leaked")]
        Leaked(HandleIndex),
    }
    let direct = to_vec(&WithHandle::Leaked(HandleIndex(2))).unwrap();
    assert!(cbor::decode(&v1_ty, &direct).is_err());
    assert!(from_slice::<EventV1>(&direct).is_err());
}
