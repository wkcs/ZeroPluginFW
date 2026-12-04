//! 生成类型的兼容性解码：08 章第 4 节的三条规则。
//!
//! 1. record 的未知键被忽略。
//! 2. 缺失的 `option` 字段是 none。
//! 3. 缺失非 option 字段，或 variant / enum 的未知分支，解码失败。

mod common;

use zpf_bindgen_fixtures::zpf_demo::types::{Color, Sample, Shape};
use zpf_bindgen_fixtures::zpf_shared::types::{Level, Point};
use zpf_codec::serde_support::from_slice;
use zpf_codec::{cbor, Value};
use zpf_contract::{XDef, XType};

use common::{f64v, named, record_field_names, sample_value};

fn encode(ty: &XType, value: &Value) -> Vec<u8> {
    cbor::encode(ty, value).unwrap_or_else(|e| panic!("动态编码失败：{e}\n{value:?}"))
}

fn without_fields(ty: &XType, drop: &[&str]) -> XType {
    let XType::Named { name, def } = ty.clone() else {
        panic!("不是命名类型");
    };
    let XDef::Record(mut fields) = *def else {
        panic!("{name} 不是 record");
    };
    fields.retain(|(n, _)| !drop.contains(&n.as_str()));
    XType::Named {
        name,
        def: Box::new(XDef::Record(fields)),
    }
}

fn record_without(value: &Value, drop: &[&str]) -> Value {
    let Value::Record(fields) = value else {
        panic!("不是 record");
    };
    Value::Record(
        fields
            .iter()
            .filter(|(name, _)| !drop.contains(&name.as_str()))
            .cloned()
            .collect(),
    )
}

#[test]
fn 未知键被忽略() {
    let point_ty = named("zpf:shared", "types", "point");
    let XType::Named { name, def } = point_ty.clone() else {
        unreachable!("point 是命名类型");
    };
    let XDef::Record(mut fields) = *def else {
        unreachable!("point 是 record");
    };
    fields.push(("not-a-field".into(), XType::U8));
    fields.push(("a-key-of-exactly-24-char".into(), XType::String));
    let extra_ty = XType::Named {
        name,
        def: Box::new(XDef::Record(fields)),
    };
    let value = Value::Record(vec![
        ("x".into(), f64v(1.5)),
        ("y".into(), f64v(-0.0)),
        ("not-a-field".into(), Value::Int(7)),
        (
            "a-key-of-exactly-24-char".into(),
            Value::String("忽略".into()),
        ),
    ]);
    let point: Point = from_slice(&encode(&extra_ty, &value)).expect("未知键应被忽略");
    assert_eq!(point.x.to_bits(), 1.5f64.to_bits());
    assert_eq!(point.y.to_bits(), (-0.0f64).to_bits());
}

#[test]
fn 缺失的_option_字段是_none() {
    let sample_ty = named("zpf:demo", "types", "sample");
    let missing = ["nick", "maybe-data", "maybe-ratio"];
    let partial_ty = without_fields(&sample_ty, &missing);
    let partial = record_without(&sample_value(), &missing);
    let decoded: Sample = from_slice(&encode(&partial_ty, &partial)).expect("缺 option 字段应成功");
    assert_eq!(decoded.nick, None);
    assert!(decoded.maybe_data.is_none());
    assert!(decoded.maybe_ratio.is_none());
    assert_eq!(decoded.id, u64::MAX);
    assert!(record_field_names(&sample_ty).iter().any(|n| n == "id"));
}

#[test]
fn 缺失非_option_字段或未知分支则失败() {
    let sample_ty = named("zpf:demo", "types", "sample");
    let partial_ty = without_fields(&sample_ty, &["id"]);
    let partial = record_without(&sample_value(), &["id"]);
    let err = from_slice::<Sample>(&encode(&partial_ty, &partial)).unwrap_err();
    assert!(!err.to_string().is_empty(), "{err}");

    let text = encode(&XType::String, &Value::String("nope".into()));
    assert!(from_slice::<Color>(&text).is_err(), "未知 enum 分支");
    assert!(from_slice::<Level>(&text).is_err(), "未知 enum 分支");
    assert!(from_slice::<Shape>(&text).is_err(), "未知 variant 分支");

    let unknown = XType::Named {
        name: "shape".into(),
        def: Box::new(XDef::Variant(vec![("nope".into(), Some(XType::U8))])),
    };
    let payload = Value::Variant {
        case: "nope".into(),
        payload: Some(Box::new(Value::Int(1))),
    };
    assert!(
        from_slice::<Shape>(&encode(&unknown, &payload)).is_err(),
        "未知的有载荷分支"
    );
}

// ───────────────────────────── ADR-015 开放变体 ─────────────────────────────

#[test]
fn 开放类型_v1_与_v2_互通且未知分支透传逐字节一致() {
    use zpf_bindgen_fixtures::open_v1::zpf_events::feed as v1;
    use zpf_bindgen_fixtures::open_v2::zpf_events::feed as v2;
    use zpf_codec::serde_support::to_vec;
    use zpf_contract::{classify, is_minor_compatible_subset, Change, ExpandedInterface};

    let tree_v1 = ExpandedInterface::from_canonical_json(v1::CONTRACT_TREE).unwrap();
    let tree_v2 = ExpandedInterface::from_canonical_json(v2::CONTRACT_TREE).unwrap();
    assert_eq!(classify(&tree_v1, &tree_v2), Change::Minor);
    assert!(is_minor_compatible_subset(&tree_v1, &tree_v2));
    assert!(!is_minor_compatible_subset(&tree_v2, &tree_v1));

    // 1. 开放 variant：新增的无载荷分支与嵌套载荷分支经 v1 转发后逐字节不变。
    for msg in [
        v2::Event::Text("hello".into()),
        v2::Event::Heartbeat,
        v2::Event::Metric(v2::MetricData {
            count: u64::MAX,
            ratio: -0.25,
            raw: vec![0xca, 0xfe, 0x00, 0x01],
        }),
        v2::Event::Done,
    ] {
        let wire = to_vec(&msg).unwrap();
        let seen: v1::Event = from_slice(&wire).expect("v1 消费者应能解码 v2 的全部开放分支");
        match (&msg, &seen) {
            (v2::Event::Heartbeat, v1::Event::Unknown(u)) => {
                assert_eq!(u.case, "heartbeat");
                assert!(u.payload.is_none());
            }
            (v2::Event::Metric(_), v1::Event::Unknown(u)) => {
                assert_eq!(u.case, "metric");
                assert!(u.payload.is_some());
            }
            (v2::Event::Text(a), v1::Event::Text(b)) => assert_eq!(a, b),
            (v2::Event::Done, v1::Event::Done) => {}
            other => panic!("意外的解码配对：{other:?}"),
        }
        let forwarded = to_vec(&seen).unwrap();
        assert_eq!(forwarded, wire, "v1 透传未知分支必须逐字节一致");
        assert_eq!(from_slice::<v2::Event>(&forwarded).unwrap(), msg);
    }

    // 2. 开放 enum：新增分支解码为 Unknown(String) 并原样写回。
    let wire_stage = to_vec(&v2::Stage::Archived).unwrap();
    let stage_v1: v1::Stage = from_slice(&wire_stage).unwrap();
    assert_eq!(stage_v1, v1::Stage::Unknown("archived".into()));
    assert_eq!(to_vec(&stage_v1).unwrap(), wire_stage);
    assert_eq!(
        from_slice::<v2::Stage>(&to_vec(&stage_v1).unwrap()).unwrap(),
        v2::Stage::Archived
    );

    // 3. 开放 flags：已知位照常工作，未知标志保留在 unknown() 中并透传回 v2。
    let caps_v2 = v2::Caps::READ | v2::Caps::COMPRESS;
    let wire_caps = to_vec(&caps_v2).unwrap();
    let mut caps_v1: v1::Caps = from_slice(&wire_caps).unwrap();
    assert!(caps_v1.contains(v1::Caps::READ));
    assert!(!caps_v1.contains(v1::Caps::WRITE));
    assert_eq!(caps_v1.unknown(), &["compress".to_string()]);
    assert!(!caps_v1.is_empty());
    assert_eq!(to_vec(&caps_v1).unwrap(), wire_caps);
    assert_eq!(
        from_slice::<v2::Caps>(&to_vec(&caps_v1).unwrap()).unwrap(),
        caps_v2
    );

    // 开放 flags 的位运算与去重。
    let other_v1 = caps_v1.clone();
    assert!(caps_v1.contains(&other_v1));
    caps_v1 |= v1::Caps::WRITE;
    assert!(caps_v1.contains(v1::Caps::all()));
    caps_v1.remove(&other_v1);
    assert_eq!(caps_v1, v1::Caps::WRITE);
    assert!(caps_v1.unknown().is_empty());
}
