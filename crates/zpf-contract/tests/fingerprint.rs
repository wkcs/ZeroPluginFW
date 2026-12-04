use zpf_contract::*;

fn expanded(text: &str, iface: &str) -> ExpandedInterface {
    parse_str("t.wit", text)
        .unwrap()
        .expand_interface("test:probe", iface)
        .unwrap()
}

const BASE: &str = r#"
package test:probe@1.0.0;
interface types { record msg { id: u32, body: option<string> } }
interface api {
  use types.{msg};
  add: func(n: u32) -> u32;
  send: func(m: msg) -> result<_, string>;
}
"#;

#[test]
fn canonical_json_matches_the_documented_format() {
    let e = expanded(BASE, "api");
    assert_eq!(
        e.to_canonical_json(),
        concat!(
            r#"{"functions":["#,
            r#"{"idempotent":false,"kind":"free","name":"add","params":[{"name":"n","type":"u32"}],"result":"u32"},"#,
            r#"{"idempotent":false,"kind":"free","name":"send","params":[{"name":"m","type":{"def":{"record":[{"name":"id","type":"u32"},{"name":"body","type":{"option":"string"}}]},"named":"msg"}}],"result":{"result":{"err":"string","ok":null}}}"#,
            r#"],"name":"api","resources":[],"types":[]}"#
        )
    );
}

#[test]
fn canonical_json_round_trips() {
    let e = expanded(BASE, "api");
    let back = ExpandedInterface::from_canonical_json(&e.to_canonical_json()).unwrap();
    assert_eq!(back, e);
}

#[test]
fn fingerprint_is_stable_64_hex_chars() {
    let e = expanded(BASE, "api");
    let fp = e.fingerprint();
    assert_eq!(fp.len(), 64);
    assert!(fp
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    assert_eq!(fp, expanded(BASE, "api").fingerprint());
}

#[test]
fn fingerprint_ignores_docs_and_package_version() {
    let with_docs = BASE
        .replace("add: func", "/// 加法\n  add: func")
        .replace("@1.0.0", "@1.4.2");
    assert_eq!(
        expanded(BASE, "api").fingerprint(),
        expanded(&with_docs, "api").fingerprint()
    );
}

#[test]
fn fingerprint_changes_with_structure() {
    let base = expanded(BASE, "api").fingerprint();
    for (what, text) in [
        ("字段改名", BASE.replace("body:", "text:")),
        (
            "字段顺序",
            BASE.replace(
                "id: u32, body: option<string>",
                "body: option<string>, id: u32",
            ),
        ),
        ("函数改名", BASE.replace("add:", "plus:")),
        ("参数类型", BASE.replace("n: u32", "n: u64")),
        ("类型改名", BASE.replace("msg", "message")),
    ] {
        assert_ne!(
            base,
            expanded(&text, "api").fingerprint(),
            "{what} 应该改变指纹"
        );
    }
}

#[test]
fn idempotent_annotation_is_part_of_the_fingerprint() {
    let with = BASE.replace("add: func", "/// @idempotent\n  add: func");
    assert_ne!(
        expanded(BASE, "api").fingerprint(),
        expanded(&with, "api").fingerprint()
    );
}

#[test]
fn expansion_inlines_types_from_other_interfaces() {
    // 被展开的类型在 api 里要能看到完整定义；这一点由 canonical_json_matches... 已覆盖，
    // 这里再确认 types 接口的指纹与 api 的指纹互不相同。
    assert_ne!(
        expanded(BASE, "types").fingerprint(),
        expanded(BASE, "api").fingerprint()
    );
}

#[test]
fn unknown_interface_is_an_error() {
    let c = parse_str("t.wit", BASE).unwrap();
    assert!(c.expand_interface("test:probe", "nope").is_err());
    assert!(c.expand_interface("other:pkg", "api").is_err());
}

#[test]
fn from_canonical_json_rejects_garbage_with_a_path() {
    let e = ExpandedInterface::from_canonical_json(
        r#"{"name":"x","functions":[{"name":1}],"resources":[],"types":[]}"#,
    )
    .unwrap_err();
    assert!(e.path.contains("functions"), "{e}");
}

#[test]
fn fingerprint_is_blake3_of_our_own_canonical_string() {
    // 指纹必须基于我们自己手写的字符串，而不是经 serde_json::Value 重新序列化的结果。
    let e = expanded(BASE, "api");
    assert_eq!(
        e.fingerprint(),
        blake3::hash(e.to_canonical_json().as_bytes())
            .to_hex()
            .to_string()
    );
}

// ───────────────────────────── 补充用例 ─────────────────────────────

const SESSION: &str = include_str!("fixtures/types_pkg.wit");

#[test]
fn session_fixture_round_trips_and_has_resource_kinds() {
    let e = expanded(SESSION, "session");
    assert_eq!(e.resources, ["counter"]);
    let kinds: Vec<_> = e
        .functions
        .iter()
        .map(|f| (f.name.as_str(), f.kind.clone()))
        .collect();
    assert!(kinds.contains(&("add", FuncKind::Method("counter".into()))));
    assert!(kinds.contains(&("make", FuncKind::Static("counter".into()))));
    assert!(kinds
        .iter()
        .any(|(_, k)| *k == FuncKind::Constructor("counter".into())));
    let json = e.to_canonical_json();
    assert!(
        json.contains(r#""kind":{"constructor":"counter"}"#),
        "{json}"
    );
    assert!(json.contains(r#""kind":{"method":"counter"}"#), "{json}");
    assert!(json.contains(r#""kind":{"static":"counter"}"#), "{json}");
    assert!(json.contains(r#"{"borrow":"counter"}"#), "{json}");
    assert!(json.contains(r#"{"own":"counter"}"#), "{json}");
    assert!(json.contains(r#"{"stream":"u8"}"#), "{json}");
    assert!(
        json.contains(r#"{"def":{"alias":"u32"},"name":"alias-u32"}"#),
        "{json}"
    );
    assert!(json.contains(r#""idempotent":true"#), "{json}");
    assert_eq!(ExpandedInterface::from_canonical_json(&json).unwrap(), e);
}

#[test]
fn types_interface_covers_record_variant_enum_flags() {
    let e = expanded(SESSION, "types");
    assert_eq!(
        e.to_canonical_json(),
        concat!(
            r#"{"functions":[],"name":"types","resources":[],"types":["#,
            r#"{"def":{"record":[{"name":"id","type":"u32"},{"name":"body","type":{"option":"string"}}]},"name":"msg"},"#,
            r#"{"def":{"variant":[{"name":"text","type":"string"},{"name":"done","type":null}]},"name":"ev"},"#,
            r#"{"def":{"enum":["red","green"]},"name":"color"},"#,
            r#"{"def":{"flags":["read","write"]},"name":"perm"}"#,
            r#"]}"#
        )
    );
    assert_eq!(
        ExpandedInterface::from_canonical_json(&e.to_canonical_json()).unwrap(),
        e
    );
}

#[test]
fn tuple_list_and_nested_named_types_round_trip() {
    let text = r#"
package test:probe@1.0.0;
interface api {
  record inner { a: bool }
  record outer { i: inner, t: tuple<u8, s64, char>, l: list<inner>, f: f32, g: f64 }
  type outer-alias = outer;
  run: func(o: outer-alias) -> tuple<inner, string>;
}
"#;
    let e = expanded(text, "api");
    let json = e.to_canonical_json();
    assert!(json.contains(r#"{"tuple":["u8","s64","char"]}"#), "{json}");
    assert!(
        json.contains(
            r#"{"list":{"def":{"record":[{"name":"a","type":"bool"}]},"named":"inner"}}"#
        ),
        "{json}"
    );
    assert_eq!(ExpandedInterface::from_canonical_json(&json).unwrap(), e);
}

#[test]
fn expansion_inlines_types_across_packages() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("deps")).unwrap();
    std::fs::write(
        dir.path().join("deps/shared.wit"),
        "package other:shared@1.0.0;\ninterface types { record item { n: u32 } }\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("app.wit"),
        "package test:app@2.1.0;\ninterface session {\n  use other:shared/types@1.0.0.{item};\n  open: func(first: item) -> list<item>;\n}\n",
    )
    .unwrap();
    let c = parse_dir(dir.path()).unwrap();
    let e = c.expand_interface("test:app", "session").unwrap();
    assert!(e
        .to_canonical_json()
        .contains(r#"{"def":{"record":[{"name":"n","type":"u32"}]},"named":"item"}"#));
}

#[test]
fn expansion_detects_cycles() {
    // 正常 WIT 不会出现环，这里手工构造一个。
    let mut c = parse_str("t.wit", BASE).unwrap();
    let r = TypeRef {
        package: "test:probe@1.0.0".into(),
        interface: "types".into(),
        name: "msg".into(),
    };
    let pkg = c
        .packages
        .iter_mut()
        .find(|p| p.name == "test:probe")
        .unwrap();
    let types = pkg
        .interfaces
        .iter_mut()
        .find(|i| i.name == "types")
        .unwrap();
    types.types[0].kind = TypeDefKind::Record(vec![Field {
        name: "me".into(),
        ty: Type::Option(Box::new(Type::Named(r))),
    }]);
    let err = c.expand_interface("test:probe", "types").unwrap_err();
    assert!(err.message.contains("循环"), "{err}");
    let err = c.expand_interface("test:probe", "api").unwrap_err();
    assert!(err.message.contains("循环"), "{err}");
}

#[test]
fn from_canonical_json_rejects_malformed_inputs() {
    for bad in [
        "not json",
        r#"[]"#,
        r#"{"functions":[],"name":"x","resources":[]}"#,
        r#"{"functions":[],"name":"x","resources":[],"types":[],"extra":1}"#,
        r#"{"functions":[{"idempotent":false,"kind":"bogus","name":"f","params":[],"result":null}],"name":"x","resources":[],"types":[]}"#,
        r#"{"functions":[{"idempotent":false,"kind":"free","name":"f","params":[],"result":"u128"}],"name":"x","resources":[],"types":[]}"#,
        r#"{"functions":[{"idempotent":false,"kind":"free","name":"f","params":[{"name":"a","type":null}],"result":null}],"name":"x","resources":[],"types":[]}"#,
    ] {
        assert!(
            ExpandedInterface::from_canonical_json(bad).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn fingerprint_golden_value_is_pinned() {
    // 规范化 JSON 的格式与指纹绑定，这个值一旦改变就意味着格式或展开规则被改动，
    // 会让已发布契约的指纹全部失效，必须有意识地处理。
    assert_eq!(
        expanded(BASE, "api").fingerprint(),
        "b54495e6379e60b14c6c9fc11595c7e5cba6d1e047d73b457a063e8a9d597f49"
    );
}

// ───────────────────────────── ADR-015 开放变体 ─────────────────────────────

#[test]
fn open_types_canonical_json_sorts_keys_and_omits_open_when_closed() {
    // 未标注契约不含 "open" 字段（ADR-015 判定标准 2）。
    assert!(!expanded(SESSION, "types")
        .to_canonical_json()
        .contains("\"open\""));

    let wit = r#"
package test:probe@1.0.0;
interface types {
  /// @open
  variant ev { text(string), done }
  /// @open
  enum color { red, green }
  /// @open
  flags perm { read, write }
  variant closed { a }
}
interface api {
  use types.{ev};
  next: func() -> ev;
}
"#;
    let types = expanded(wit, "types");
    assert_eq!(
        types.to_canonical_json(),
        concat!(
            r#"{"functions":[],"name":"types","resources":[],"types":["#,
            r#"{"def":{"open":true,"variant":[{"name":"text","type":"string"},{"name":"done","type":null}]},"name":"ev"},"#,
            r#"{"def":{"enum":["red","green"],"open":true},"name":"color"},"#,
            r#"{"def":{"flags":["read","write"],"open":true},"name":"perm"},"#,
            r#"{"def":{"variant":[{"name":"a","type":null}]},"name":"closed"}"#,
            r#"]}"#
        )
    );
    assert_eq!(
        ExpandedInterface::from_canonical_json(&types.to_canonical_json()).unwrap(),
        types
    );
    assert!(types.types[0].def.is_open());
    assert!(!types.types[3].def.is_open());

    // 跨接口内联后，被引用的开放类型同样保留 open 标记并改变指纹。
    let api = expanded(wit, "api");
    let api_closed = expanded(&wit.replace("/// @open", ""), "api");
    assert_ne!(api.fingerprint(), api_closed.fingerprint());
    assert_eq!(
        ExpandedInterface::from_canonical_json(&api.to_canonical_json()).unwrap(),
        api
    );
}

#[test]
fn from_canonical_json_validates_open_field() {
    for bad in [
        r#"{"functions":[],"name":"x","resources":[],"types":[{"def":{"open":false,"variant":[]},"name":"v"}]}"#,
        r#"{"functions":[],"name":"x","resources":[],"types":[{"def":{"open":1,"variant":[]},"name":"v"}]}"#,
        r#"{"functions":[],"name":"x","resources":[],"types":[{"def":{"open":true,"record":[]},"name":"r"}]}"#,
        r#"{"functions":[],"name":"x","resources":[],"types":[{"def":{"alias":"u8","open":true},"name":"a"}]}"#,
    ] {
        assert!(
            ExpandedInterface::from_canonical_json(bad).is_err(),
            "{bad} 应被拒绝"
        );
    }
}
