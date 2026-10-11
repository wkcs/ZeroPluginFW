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
