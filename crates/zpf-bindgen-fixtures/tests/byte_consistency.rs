//! types-only 契约的字节一致性。
//!
//! 对每一个命名类型和每一个函数的参数结构体：动态路径编码，再用生成类型
//! `from_slice` / `to_vec` 走 serde 路径，两边的 CBOR 必须逐字节相同，
//! 并且 serde 解码后再编码是不动点。

mod common;

use proptest::prelude::*;
use proptest::test_runner::{TestError, TestRunner};
use zpf_bindgen_fixtures::zpf_demo::catalog::{
    Entries, Entry, __CatalogFindArgs, __CatalogPutArgs,
};
use zpf_bindgen_fixtures::zpf_demo::types::{Blob, Color, MaybeName, Perms, Ratio, Sample, Shape};
use zpf_bindgen_fixtures::zpf_shared::types::{Level, Point};
use zpf_codec::serde::de::DeserializeOwned;
use zpf_codec::serde::Serialize;
use zpf_codec::serde_support::{from_slice, to_vec};
use zpf_codec::testing::value_strategy;
use zpf_codec::{cbor, Value};
use zpf_contract::XType;

use common::{
    args_type, contract, f32v, f64v, func_args, named, record_field_names, replace_field,
    sample_value,
};

const CASES: u32 = 24;

struct Target {
    label: String,
    ty: XType,
    go: fn(&str, &XType, &Value),
}

fn check<T: Serialize + DeserializeOwned>(label: &str, ty: &XType, value: &Value) {
    let dynamic = cbor::encode(ty, value).unwrap_or_else(|e| {
        panic!("{label} 动态编码失败：{e}\n值 {value:?}");
    });
    let decoded: T = from_slice(&dynamic).unwrap_or_else(|e| {
        panic!(
            "{label} serde 解码失败：{e}\n动态字节 {}\n值 {value:?}",
            hex(&dynamic)
        );
    });
    let serde_bytes = to_vec(&decoded).unwrap_or_else(|e| panic!("{label} serde 编码失败：{e}"));
    assert_eq!(
        dynamic,
        serde_bytes,
        "{label} 字节不一致\n动态 {}\nserde {}\n值 {value:?}",
        hex(&dynamic),
        hex(&serde_bytes)
    );
    let again: T = from_slice(&serde_bytes)
        .unwrap_or_else(|e| panic!("{label} serde 再解码失败：{e}\n{}", hex(&serde_bytes)));
    let fixed = to_vec(&again).unwrap_or_else(|e| panic!("{label} serde 再编码失败：{e}"));
    assert_eq!(
        serde_bytes,
        fixed,
        "{label} serde 再编码不是不动点\n第一次 {}\n第二次 {}",
        hex(&serde_bytes),
        hex(&fixed)
    );
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn type_go(package: &str, iface: &str, name: &str) -> fn(&str, &XType, &Value) {
    match (package, iface, name) {
        ("zpf:shared", "types", "point") => check::<Point>,
        ("zpf:shared", "types", "level") => check::<Level>,
        ("zpf:demo", "types", "perms") => check::<Perms>,
        ("zpf:demo", "types", "color") => check::<Color>,
        ("zpf:demo", "types", "blob") => check::<Blob>,
        ("zpf:demo", "types", "ratio") => check::<Ratio>,
        ("zpf:demo", "types", "maybe-name") => check::<MaybeName>,
        ("zpf:demo", "types", "sample") => check::<Sample>,
        ("zpf:demo", "types", "shape") => check::<Shape>,
        ("zpf:demo", "catalog", "entry") => check::<Entry>,
        ("zpf:demo", "catalog", "entries") => check::<Entries>,
        _ => panic!("命名类型 {package}/{iface}.{name} 没有对应的生成类型"),
    }
}

fn fn_go(package: &str, iface: &str, name: &str) -> fn(&str, &XType, &Value) {
    match (package, iface, name) {
        ("zpf:demo", "catalog", "find") => check::<__CatalogFindArgs>,
        ("zpf:demo", "catalog", "put") => check::<__CatalogPutArgs>,
        _ => panic!("函数 {package}/{iface}.{name} 的参数结构体没有对应的生成类型"),
    }
}

fn targets() -> Vec<Target> {
    let mut out = Vec::new();
    for pkg in &contract().packages {
        for iface in &pkg.interfaces {
            let expanded = contract()
                .expand_interface(&pkg.name, &iface.name)
                .unwrap_or_else(|e| panic!("展开 {}/{} 失败：{e}", pkg.name, iface.name));
            for t in &expanded.types {
                out.push(Target {
                    label: format!("{}/{}.{}", pkg.name, iface.name, t.name),
                    ty: XType::Named {
                        name: t.name.clone(),
                        def: Box::new(t.def.clone()),
                    },
                    go: type_go(&pkg.name, &iface.name, &t.name),
                });
            }
            for f in &expanded.functions {
                out.push(Target {
                    label: format!("{}/{}.{} 参数", pkg.name, iface.name, f.name),
                    ty: args_type(f),
                    go: fn_go(&pkg.name, &iface.name, &f.name),
                });
            }
        }
    }
    out
}

fn variant(case: &str, payload: Option<Value>) -> Value {
    Value::Variant {
        case: case.to_string(),
        payload: payload.map(Box::new),
    }
}

fn point(x: f64, y: f64) -> Value {
    Value::Record(vec![("x".into(), f64v(x)), ("y".into(), f64v(y))])
}

#[test]
fn 契约含有键长跨_23_与_24_的字段以及全部类型映射() {
    let names = record_field_names(&named("zpf:demo", "types", "sample"));
    let key23 = "an-exactly-23-chars-key";
    let key24 = "a-key-of-exactly-24-char";
    assert_eq!(key23.len(), 23, "{key23}");
    assert_eq!(key24.len(), 24, "{key24}");
    assert!(names.iter().any(|n| n == key23), "{names:?}");
    assert!(names.iter().any(|n| n == key24), "{names:?}");

    let labels: Vec<_> = targets().into_iter().map(|t| t.label).collect();
    for needle in [
        "zpf:shared/types.point",
        "zpf:shared/types.level",
        "zpf:demo/types.perms",
        "zpf:demo/types.color",
        "zpf:demo/types.blob",
        "zpf:demo/types.ratio",
        "zpf:demo/types.maybe-name",
        "zpf:demo/types.sample",
        "zpf:demo/types.shape",
        "zpf:demo/catalog.entry",
        "zpf:demo/catalog.entries",
        "zpf:demo/catalog.find 参数",
        "zpf:demo/catalog.put 参数",
    ] {
        assert!(
            labels.iter().any(|l| l == needle),
            "缺少 {needle}，实际 {labels:?}"
        );
    }
}

#[test]
fn 边界值与动态路径逐字节相同() {
    let sample_ty = named("zpf:demo", "types", "sample");
    check::<Sample>("sample 边界", &sample_ty, &sample_value());
    let alt = replace_field(&sample_value(), "nick", Value::Option(None));
    let alt = replace_field(&alt, "maybe-data", Value::Option(None));
    let alt = replace_field(&alt, "maybe-ratio", Value::Option(None));
    let alt = replace_field(&alt, "done", Value::Result(Err(None)));
    let alt = replace_field(&alt, "status", Value::Result(Ok(None)));
    let alt = replace_field(
        &alt,
        "outcome",
        Value::Result(Err(Some(Box::new(Value::String("失败".into()))))),
    );
    let alt = replace_field(&alt, "measured", Value::Result(Err(None)));
    let alt = replace_field(&alt, "perms", Value::Flags(vec![]));
    check::<Sample>("sample 另一组边界", &sample_ty, &alt);

    let shape_ty = named("zpf:demo", "types", "shape");
    let shapes = [
        variant("circle", Some(f32v(f32::NAN))),
        variant(
            "rect",
            Some(Value::Tuple(vec![f64v(-0.0), f64v(f64::INFINITY)])),
        ),
        variant(
            "path",
            Some(Value::List(vec![point(f64::from_bits(1), 0.0)])),
        ),
        variant("raw", Some(Value::Bytes((0..24).collect()))),
        variant("labeled", Some(Value::Option(None))),
        variant(
            "labeled",
            Some(Value::Option(Some(Box::new(Value::String("标".into()))))),
        ),
        variant("tinted", Some(Value::Enum("green".into()))),
        variant("nothing", None),
    ];
    for (i, v) in shapes.into_iter().enumerate() {
        check::<Shape>(&format!("shape[{i}]"), &shape_ty, &v);
    }

    let perms_ty = named("zpf:demo", "types", "perms");
    for (label, flags) in [
        ("空", vec![]),
        ("全部", vec!["read".into(), "write".into(), "exec".into()]),
        ("逆序", vec!["exec".into(), "write".into()]),
    ] {
        check::<Perms>(label, &perms_ty, &Value::Flags(flags));
    }

    let blob_ty = named("zpf:demo", "types", "blob");
    for n in [0usize, 23, 24, 25] {
        check::<Blob>(
            &format!("blob[{n}]"),
            &blob_ty,
            &Value::Bytes(vec![0xab; n]),
        );
    }

    let point_ty = named("zpf:shared", "types", "point");
    for (x, y) in [
        (0.0, -0.0),
        (f64::NAN, f64::INFINITY),
        (f64::NEG_INFINITY, f64::from_bits(1)),
        (f64::MIN_POSITIVE / 2.0, f64::MAX),
    ] {
        check::<Point>("point", &point_ty, &point(x, y));
    }

    let ratio_ty = named("zpf:demo", "types", "ratio");
    for x in [
        0.0f32,
        -0.0,
        f32::NAN,
        f32::INFINITY,
        f32::NEG_INFINITY,
        f32::from_bits(1),
        f32::MIN_POSITIVE / 2.0,
    ] {
        check::<Ratio>("ratio", &ratio_ty, &f32v(x));
    }

    let maybe_ty = named("zpf:demo", "types", "maybe-name");
    check::<MaybeName>("maybe-name none", &maybe_ty, &Value::Option(None));
    check::<MaybeName>(
        "maybe-name some",
        &maybe_ty,
        &Value::Option(Some(Box::new(Value::String("a".into())))),
    );

    for name in ["low", "mid", "high"] {
        check::<Level>(
            name,
            &named("zpf:shared", "types", "level"),
            &Value::Enum(name.into()),
        );
    }
    for name in ["red", "green", "blue-ish"] {
        check::<Color>(
            name,
            &named("zpf:demo", "types", "color"),
            &Value::Enum(name.into()),
        );
    }

    let find_ty = func_args("zpf:demo", "catalog", "find");
    for n in [
        0i128,
        1,
        23,
        24,
        255,
        256,
        (1i128 << 53) - 1,
        1i128 << 53,
        (1i128 << 53) + 1,
        i128::from(u64::MAX),
    ] {
        check::<__CatalogFindArgs>(
            "find",
            &find_ty,
            &Value::Record(vec![("id".into(), Value::Int(n))]),
        );
    }

    let entry = Value::Record(vec![
        ("sample".into(), sample_value()),
        (
            "shapes".into(),
            Value::List(vec![
                variant("nothing", None),
                variant("circle", Some(f32v(1.5))),
            ]),
        ),
        ("at".into(), Value::Option(Some(Box::new(point(-0.0, 1.0))))),
        (
            "extra".into(),
            Value::Option(Some(Box::new(Value::Tuple(vec![
                Value::Bytes(vec![1, 2, 3]),
                f64v(0.25),
            ])))),
        ),
    ]);
    check::<Entry>("entry", &named("zpf:demo", "catalog", "entry"), &entry);
    check::<Entries>(
        "entries",
        &named("zpf:demo", "catalog", "entries"),
        &Value::List(vec![entry.clone()]),
    );
    check::<__CatalogPutArgs>(
        "put",
        &func_args("zpf:demo", "catalog", "put"),
        &Value::Record(vec![
            ("entry".into(), entry),
            ("perms".into(), Value::Flags(vec!["read".into()])),
        ]),
    );
}

#[test]
fn 每个命名类型与参数结构体的随机值都逐字节相同() {
    let mut config = ProptestConfig::with_cases(CASES);
    config.failure_persistence = None;
    let mut runner = TestRunner::new(config);
    for target in targets() {
        let ty = target.ty.clone();
        let go = target.go;
        let label = target.label.clone();
        let strategy = value_strategy(&ty);
        let result = runner.run(&strategy, move |v| {
            go(&label, &ty, &v);
            Ok(())
        });
        if let Err(e) = result {
            panic!("{}", describe(&target.label, e));
        }
    }
}

fn describe(label: &str, err: TestError<Value>) -> String {
    match err {
        TestError::Abort(reason) => format!("{label} 属性测试中止：{reason}"),
        TestError::Fail(reason, value) => format!("{label} 属性测试失败：{reason}\n值 {value:?}"),
    }
}

/// session 契约能编进本 crate：资源、五种流、跨接口与跨包类型都在。
#[test]
fn session_绑定已生成() {
    use zpf_bindgen_fixtures::zpf_notes::item::Note;
    use zpf_bindgen_fixtures::zpf_session::chat::{
        ChatClient, Preface, Session, SessionOptions, INTERFACE,
    };
    use zpf_bindgen_fixtures::zpf_session::types::Preface as SharedPreface;

    assert!(INTERFACE.contains("zpf.session/chat"));
    let _ = std::any::type_name::<Session>();
    let _ = std::any::type_name::<SessionOptions>();
    let _ = std::any::type_name::<ChatClient>();
    let _ = std::any::type_name::<Note>();
    let _ = std::any::type_name::<Preface>();
    let _ = std::any::type_name::<SharedPreface>();
    let _ = ChatClient::watch;
    let _ = ChatClient::watch_result;
    let _ = ChatClient::upload;
    let _ = ChatClient::upload_result;
    let _ = ChatClient::duplex;
    let _ = ChatClient::duplex_result;
}

#[test]
fn 开放类型的已知与未知随机值都与动态路径逐字节相同() {
    use zpf_bindgen_fixtures::open_v1::zpf_events::feed::{Caps, Event, Stage, __FeedNextArgs};

    let open_contract = zpf_contract::parse_dir(&common::manifest().join("contracts/open-v1"))
        .expect("解析 open-v1 契约");
    let expanded = open_contract
        .expand_interface("zpf:events", "feed")
        .expect("展开 zpf:events/feed");

    let mut items: Vec<Target> = Vec::new();
    for t in &expanded.types {
        let go: fn(&str, &XType, &Value) = match t.name.as_str() {
            "event" => check::<Event>,
            "stage" => check::<Stage>,
            "caps" => check::<Caps>,
            // cursor-op 含资源句柄，由句柄测试覆盖。
            "cursor-op" => continue,
            other => panic!("未覆盖的开放类型 {other}"),
        };
        items.push(Target {
            label: format!("zpf:events/feed.{}", t.name),
            ty: XType::Named {
                name: t.name.clone(),
                def: Box::new(t.def.clone()),
            },
            go,
        });
    }
    let next = expanded
        .functions
        .iter()
        .find(|f| f.name == "next")
        .unwrap();
    items.push(Target {
        label: "zpf:events/feed.next 参数".into(),
        ty: args_type(next),
        go: check::<__FeedNextArgs>,
    });

    let mut config = ProptestConfig::with_cases(48);
    config.failure_persistence = None;
    let mut runner = TestRunner::new(config);
    for target in items {
        let ty = target.ty.clone();
        let go = target.go;
        let label = target.label.clone();
        let strategy = value_strategy(&ty);
        if let Err(e) = runner.run(&strategy, move |v| {
            go(&label, &ty, &v);
            Ok(())
        }) {
            panic!("{}", describe(&target.label, e));
        }
    }
}
