//! 生成的类型真的能编译，serde 往返正确，并且与动态路径逐字节一致。
//!
//! 直接 `include!` 快照 `snapshots/types.rs.txt`（`tests/snapshot.rs` 保证它与生成输出逐字节相同），
//! 对代表类型做 `to_vec` / `from_slice` 往返，并把字节交给 `zpf_codec::cbor`（动态路径）按同一契约的
//! `XType` 解码、再编码，断言字节不变。

use std::fmt::Debug;
use std::path::Path;

use zpf_codec::serde::de::DeserializeOwned;
use zpf_codec::serde::Serialize;
use zpf_codec::serde_support::serde_bytes::ByteBuf;
use zpf_codec::serde_support::{from_slice, to_vec, F32, F64};
use zpf_codec::{cbor, Value, WitResult};
use zpf_contract::{XDef, XType};

mod bindings {
    include!("snapshots/types.rs.txt");
}

use bindings::zpf_demo::catalog::{Entries, Entry, INTERFACE, REQUIREMENT};
use bindings::zpf_demo::types::{Color, Perms, Sample, Shape};
use bindings::zpf_shared::types::{Level, Point};

/// 契约里命名类型 `package/iface.name` 的 `XType`。
fn xtype(package: &str, iface: &str, name: &str) -> XType {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/contracts/types-only");
    let contract = zpf_contract::parse_dir(&dir).unwrap();
    let x = contract.expand_interface(package, iface).unwrap();
    let def = x
        .types
        .into_iter()
        .find(|t| t.name == name)
        .unwrap_or_else(|| panic!("找不到类型 {name}"))
        .def;
    XType::Named {
        name: name.into(),
        def: Box::new(def),
    }
}

/// serde 编码 → 动态解码 → 动态编码，字节必须不变；serde 解回原值。
fn check<T: Serialize + DeserializeOwned + PartialEq + Debug>(ty: &XType, value: &T) -> Vec<u8> {
    let bytes = to_vec(value).unwrap();
    let dynamic =
        cbor::decode(ty, &bytes).unwrap_or_else(|e| panic!("动态路径拒绝了 {value:?}：{e}"));
    let again = cbor::encode(ty, &dynamic).unwrap();
    assert_eq!(bytes, again, "serde 路径与动态路径的字节不同：{value:?}");
    let back: T = from_slice(&again).unwrap();
    assert_eq!(&back, value);
    bytes
}

fn sample() -> Sample {
    Sample {
        id: u64::MAX,
        a_2b: 513,
        blob: ByteBuf::from(vec![0, 1, 255]),
        data: vec![9, 8, 7],
        done: WitResult::Ok(()),
        flag: true,
        name: "名字".into(),
        nick: Some("nick".into()),
        pair: (7, F32(1.5)),
        tags: vec!["a".into(), "bc".into()],
        r#type: -40_000,
        color: Color::BlueIsh,
        level: Level::Mid,
        perms: Perms::READ | Perms::EXEC,
        ratio: 0.1,
        scale: F32(-0.0),
        small: i8::MIN,
        chunks: vec![ByteBuf::from(vec![]), ByteBuf::from(vec![1])],
        letter: '字',
        origin: Point { x: 1e300, y: -2.5 },
        scores: vec![F32(f32::INFINITY), F32(f32::MIN_POSITIVE / 2.0)],
        status: WitResult::Err(Color::Red),
        weight: 5e-324,
        outcome: WitResult::Ok(42),
        weights: vec![F64(0.0), F64(-0.0), F64(f64::NEG_INFINITY)],
        measured: WitResult::Ok(F32(3.25)),
        maybe_data: Some(ByteBuf::from(vec![4, 2])),
        maybe_ratio: None,
        an_exactly_23_chars_key: 23,
        a_key_of_exactly_24_char: 24,
    }
}

#[test]
fn record_往返并与动态路径逐字节一致() {
    let ty = xtype("zpf:demo", "types", "sample");
    check(&ty, &sample());
    check(
        &ty,
        &Sample {
            nick: None,
            maybe_data: None,
            maybe_ratio: Some(F64(1.0)),
            perms: Perms::empty(),
            ..sample()
        },
    );
}

#[test]
fn variant_的每个分支往返() {
    let ty = xtype("zpf:demo", "types", "shape");
    for v in [
        Shape::Circle(F32(2.0)),
        Shape::Rect((F64(1.0), F64(0.5))),
        Shape::Path(vec![Point { x: 0.0, y: 1.0 }]),
        Shape::Raw(ByteBuf::from(vec![1, 2, 3])),
        Shape::Labeled(None),
        Shape::Labeled(Some("x".into())),
        Shape::Tinted(Color::Green),
        Shape::Nothing,
    ] {
        check(&ty, &v);
    }
}

#[test]
fn flags_按声明顺序输出置位的名字() {
    let ty = xtype("zpf:demo", "types", "perms");
    let bytes = check(&ty, &(Perms::EXEC | Perms::READ));
    assert_eq!(bytes, to_vec(&["read", "exec"]).unwrap());
    check(&ty, &Perms::empty());
    check(&ty, &Perms::all());
    assert!(Perms::all().contains(Perms::WRITE));
    let mut p = Perms::all();
    p.remove(Perms::WRITE);
    assert!(!p.contains(Perms::WRITE));
    p.insert(Perms::WRITE);
    assert_eq!(p, Perms::all());
}

#[test]
fn flags_拒绝未知与重复的名字() {
    assert!(from_slice::<Perms>(&to_vec(&["read", "other"]).unwrap()).is_err());
    assert!(from_slice::<Perms>(&to_vec(&["read", "read"]).unwrap()).is_err());
}

#[test]
fn 跨接口与跨包类型往返() {
    let entry = Entry {
        at: Some(Point { x: 3.0, y: 4.0 }),
        extra: Some((ByteBuf::from(vec![1]), F64(0.25))),
        sample: sample(),
        shapes: vec![Shape::Nothing, Shape::Circle(F32(1.0))],
    };
    check(&xtype("zpf:demo", "catalog", "entry"), &entry);
    let entries: Entries = vec![entry];
    check(&xtype("zpf:demo", "catalog", "entries"), &entries);
    check(&xtype("zpf:shared", "types", "level"), &Level::High);
}

#[test]
fn 缺失的_option_字段解码为_none() {
    // 经由别名的 option 字段（`nick: maybe-name`）同样带 `default`
    // 用动态路径按“去掉这几个字段的 record 类型”编码，得到缺字段的输入
    let missing = |name: &str| matches!(name, "nick" | "maybe-data" | "maybe-ratio");
    let XType::Named { name, def } = xtype("zpf:demo", "types", "sample") else {
        unreachable!("xtype 总是返回命名类型")
    };
    let XDef::Record(mut field_types) = *def else {
        unreachable!("sample 是 record")
    };
    field_types.retain(|(n, _)| !missing(n));
    let partial_ty = XType::Named {
        name,
        def: Box::new(XDef::Record(field_types)),
    };
    let full = cbor::decode(
        &xtype("zpf:demo", "types", "sample"),
        &to_vec(&sample()).unwrap(),
    )
    .unwrap();
    let Value::Record(mut fields) = full else {
        unreachable!("sample 是 record")
    };
    fields.retain(|(n, _)| !missing(n));
    let partial = cbor::encode(&partial_ty, &Value::Record(fields)).unwrap();

    let decoded: Sample = from_slice(&partial).unwrap();
    assert_eq!(decoded.nick, None);
    assert_eq!(decoded.maybe_data, None);
    assert_eq!(decoded.maybe_ratio, None);
    assert_eq!(decoded.id, u64::MAX);
}

#[test]
fn 常量可用() {
    assert_eq!(INTERFACE, "zpf.demo/catalog@1.2.0");
    assert_eq!(REQUIREMENT, "zpf.demo/catalog@^1.2");
    let attrs = bindings::zpf_demo::catalog::register_attributes();
    assert_eq!(attrs[0].0, "zpf.fingerprint");
    assert_eq!(attrs[1].0, "zpf.contract-tree");
}
