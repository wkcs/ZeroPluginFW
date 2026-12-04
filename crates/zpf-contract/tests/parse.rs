use zpf_contract::*;

const TEXT: &str = include_str!("fixtures/types_pkg.wit");
const SESSION: &str = include_str!("fixtures/session.wit");

#[test]
fn parses_package_and_interfaces_in_declaration_order() {
    let c = parse_str("types_pkg.wit", TEXT).unwrap();
    let pkg = c.package("test:probe").unwrap();
    assert_eq!(pkg.version.to_string(), "1.0.0");
    let names: Vec<_> = pkg.interfaces.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(names, ["types", "session"]);
}

#[test]
fn use_imported_types_are_flattened_to_their_origin() {
    let c = parse_str("types_pkg.wit", TEXT).unwrap();
    let session = c
        .package("test:probe")
        .unwrap()
        .interface("session")
        .unwrap();
    // use 进来的 msg、ev 不在 session.types 里；显式别名保留。
    let names: Vec<_> = session.types.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(names, ["alias-u32"]);
    let ping = session.functions.iter().find(|f| f.name == "ping").unwrap();
    assert!(ping.idempotent);
    match &ping.params[0].ty {
        Type::Named(r) => {
            assert_eq!(r.interface, "types");
            assert_eq!(r.name, "msg");
            assert_eq!(r.package, "test:probe@1.0.0");
            assert!(c.resolve_ref(r).is_some());
        }
        other => panic!("期望 Named，实际 {other:?}"),
    }
}

#[test]
fn resource_functions_are_normalized() {
    let c = parse_str("types_pkg.wit", TEXT).unwrap();
    let session = c
        .package("test:probe")
        .unwrap()
        .interface("session")
        .unwrap();
    assert_eq!(session.resources, ["counter"]);
    let get = |n: &str| session.functions.iter().find(|f| f.name == n).unwrap();
    assert_eq!(get("add").kind, FuncKind::Method("counter".into()));
    assert_eq!(get("add").params.len(), 1, "self 参数被去掉");
    assert_eq!(get("add").params[0].name, "n");
    assert_eq!(get("make").kind, FuncKind::Static("counter".into()));
    let ctor = session
        .functions
        .iter()
        .find(|f| matches!(f.kind, FuncKind::Constructor(_)))
        .unwrap();
    assert_eq!(ctor.name, "constructor");
    assert!(ctor.result.is_none(), "构造函数的返回值由 FuncKind 表达");
    assert_eq!(get("merge").params[0].ty, Type::Borrow("counter".into()));
    assert_eq!(get("merge").result, Some(Type::Own("counter".into())));
    assert!(matches!(get("watch").result, Some(Type::Stream(_))));
}

#[test]
fn types_interface_definitions_and_docs_are_kept() {
    let c = parse_str("types_pkg.wit", TEXT).unwrap();
    let types = c.package("test:probe").unwrap().interface("types").unwrap();
    let names: Vec<_> = types.types.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(names, ["msg", "ev", "color", "perm"]);
    assert!(types.types[0].docs.contains("一条消息"));
}

fn reject(text: &str) -> ContractError {
    parse_str("bad.wit", text).unwrap_err()
}

#[test]
fn rejects_nested_option() {
    let e = reject("package t:p@1.0.0;\ninterface i { f: func(a: option<option<u8>>); }");
    assert!(e.message.contains("option<option"), "{e}");
    assert!(
        e.path.contains('f') && e.path.contains('a'),
        "路径应包含函数名与参数名：{e}"
    );
}

#[test]
fn rejects_nested_option_hidden_behind_an_alias() {
    let e =
        reject("package t:p@1.0.0;\ninterface i { type a = option<u8>; f: func() -> option<a>; }");
    assert!(e.message.contains("option<option"), "{e}");
}

#[test]
fn rejects_handles_inside_streams() {
    let e = reject(
        "package t:p@1.0.0;\ninterface i { resource r { constructor(); } f: func() -> stream<own<r>>; }",
    );
    assert!(e.message.contains("stream<T>"), "应由本 crate 报错：{e}");
    assert!(e.path.contains('f'), "{e}");
}

#[test]
fn rejects_handles_nested_in_stream_payload_types() {
    let e = reject(
        "package t:p@1.0.0;\ninterface i { resource r { constructor(); } record w { h: own<r> } f: func() -> stream<list<w>>; }",
    );
    assert!(e.message.contains("stream<T>"), "应由本 crate 报错：{e}");
}

#[test]
fn rejects_future() {
    let e = reject("package t:p@1.0.0;\ninterface i { f: func() -> future<u8>; }");
    assert!(e.message.contains("future"), "{e}");
}

#[test]
fn rejects_dollar_prefixed_function_names_if_the_parser_allows_them() {
    // WIT 标识符本身不允许 `$`；如果解析器已经在前一层拒绝，这里返回的是解析错误，也算通过。
    assert!(parse_str("bad.wit", "package t:p@1.0.0;\ninterface i { $f: func(); }").is_err());
}

#[test]
fn reports_wit_syntax_errors_with_file_name() {
    let e = reject("package t:p@1.0.0;\ninterface i { f: func( }");
    assert_eq!(e.file.as_deref(), Some("bad.wit"));
}

#[test]
fn requires_a_package_version() {
    let e = reject("package t:p;\ninterface i { f: func(); }");
    assert!(e.message.contains("版本"), "{e}");
}

#[test]
fn converts_every_supported_type() {
    let wit = r#"
package t:p@1.0.0;
interface i {
  record r { a: bool, b: u8, c: u16, d: u32, e: u64, f: s8, g: s16, h: s32, i: s64, j: f32, k: f64, l: char, m: string }
  variant v { none, one(u8), pair(tuple<u8, string>) }
  enum e { x, y }
  flags fl { p, q }
  type al = list<u8>;
  type opt = option<string>;
  g: func(a: list<string>, b: tuple<u8, s16>, c: option<u32>) -> result<u8, string>;
  h: func() -> result;
  k: func() -> result<_, e>;
  l: func() -> result<u8>;
}
"#;
    let c = parse_str("t.wit", wit).unwrap();
    let i = c.package("t:p").unwrap().interface("i").unwrap();
    let ty = |n: &str| &i.types.iter().find(|t| t.name == n).unwrap().kind;

    let TypeDefKind::Record(fields) = ty("r") else {
        panic!("r 应是 record")
    };
    let got: Vec<_> = fields.iter().map(|f| (f.name.as_str(), &f.ty)).collect();
    assert_eq!(
        got,
        vec![
            ("a", &Type::Bool),
            ("b", &Type::U8),
            ("c", &Type::U16),
            ("d", &Type::U32),
            ("e", &Type::U64),
            ("f", &Type::S8),
            ("g", &Type::S16),
            ("h", &Type::S32),
            ("i", &Type::S64),
            ("j", &Type::F32),
            ("k", &Type::F64),
            ("l", &Type::Char),
            ("m", &Type::String),
        ]
    );

    let TypeDefKind::Variant(cases) = ty("v") else {
        panic!("v 应是 variant")
    };
    assert_eq!(cases.len(), 3);
    assert_eq!((cases[0].name.as_str(), &cases[0].ty), ("none", &None));
    assert_eq!(cases[1].ty, Some(Type::U8));
    assert_eq!(cases[2].ty, Some(Type::Tuple(vec![Type::U8, Type::String])));

    assert_eq!(ty("e"), &TypeDefKind::Enum(vec!["x".into(), "y".into()]));
    assert_eq!(ty("fl"), &TypeDefKind::Flags(vec!["p".into(), "q".into()]));
    assert_eq!(
        ty("al"),
        &TypeDefKind::Alias(Type::List(Box::new(Type::U8)))
    );
    assert_eq!(
        ty("opt"),
        &TypeDefKind::Alias(Type::Option(Box::new(Type::String)))
    );

    let f = |n: &str| i.functions.iter().find(|f| f.name == n).unwrap();
    let g = f("g");
    assert_eq!(g.params[0].ty, Type::List(Box::new(Type::String)));
    assert_eq!(g.params[1].ty, Type::Tuple(vec![Type::U8, Type::S16]));
    assert_eq!(g.params[2].ty, Type::Option(Box::new(Type::U32)));
    assert_eq!(
        g.result,
        Some(Type::Result {
            ok: Some(Box::new(Type::U8)),
            err: Some(Box::new(Type::String))
        })
    );
    assert_eq!(
        f("h").result,
        Some(Type::Result {
            ok: None,
            err: None
        })
    );
    match &f("k").result {
        Some(Type::Result {
            ok: None,
            err: Some(e),
        }) => assert!(matches!(**e, Type::Named(_))),
        other => panic!("意外的结果类型 {other:?}"),
    }
    assert_eq!(
        f("l").result,
        Some(Type::Result {
            ok: Some(Box::new(Type::U8)),
            err: None
        })
    );
}

#[test]
fn parse_dir_resolves_dependencies_from_the_deps_directory() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::write(root.join("session.wit"), SESSION).unwrap();
    let dep = root.join("deps").join("other");
    std::fs::create_dir_all(&dep).unwrap();
    std::fs::write(
        dep.join("types.wit"),
        "package other:shared@1.0.0;\ninterface types { record item { id: u32 } }\n",
    )
    .unwrap();

    let c = parse_dir(root).unwrap();
    let names: Vec<_> = c.packages.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["other:shared", "test:app"], "依赖在前，主包在后");

    let open = c
        .package("test:app")
        .unwrap()
        .interface("session")
        .unwrap()
        .functions
        .iter()
        .find(|f| f.name == "open")
        .unwrap();
    match &open.params[0].ty {
        Type::Named(r) => {
            assert_eq!(r.package, "other:shared@1.0.0");
            assert_eq!(r.interface, "types");
            assert_eq!(r.name, "item");
            assert!(c.resolve_ref(r).is_some());
        }
        other => panic!("期望 Named，实际 {other:?}"),
    }
}

#[test]
fn parse_dir_reports_errors_with_the_directory() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("a.wit"),
        "package t:p@1.0.0;\ninterface i { f: func( }",
    )
    .unwrap();
    let e = parse_dir(dir.path()).unwrap_err();
    assert!(e.file.is_some());
}

#[test]
fn bare_resource_names_and_used_resources_become_own_handles() {
    let wit = r#"
package t:p@1.0.0;
interface res { resource r { constructor(); } }
interface i {
  use res.{r};
  f: func(x: r, y: borrow<r>) -> own<r>;
}
"#;
    let c = parse_str("t.wit", wit).unwrap();
    let i = c.package("t:p").unwrap().interface("i").unwrap();
    assert!(i.resources.is_empty(), "use 进来的 resource 不属于 i");
    let f = &i.functions[0];
    assert_eq!(f.params[0].ty, Type::Own("r".into()));
    assert_eq!(f.params[1].ty, Type::Borrow("r".into()));
    assert_eq!(f.result, Some(Type::Own("r".into())));
}

#[test]
fn idempotent_marker_must_be_an_exact_token_on_its_own_line() {
    let wit = "package t:p@1.0.0;\ninterface i {\n  /// 说明\n  /// @idempotent 可以重试\n  a: func();\n  /// @idempotently\n  b: func();\n  c: func();\n}";
    let c = parse_str("t.wit", wit).unwrap();
    let i = c.package("t:p").unwrap().interface("i").unwrap();
    let flags: Vec<_> = i.functions.iter().map(|f| f.idempotent).collect();
    assert_eq!(flags, [true, false, false]);
}

// ───────────────────────────── ADR-015 开放变体 ─────────────────────────────

#[test]
fn open_annotation_marks_variant_enum_and_flags_only_at_line_start() {
    let wit = r#"
package t:p@1.0.0;
interface i {
  /// 事件集合
  /// @open 后续 minor 会追加分支
  variant ev { text(string), done }

  /// @open
  enum level { low, high }

  /// @open
  flags perm { read, write }

  /// 句子中间的 @open 不算注解
  variant closed-mid { a, b }

  /// @openly 词前缀也不算
  enum closed-prefix { x, y }
}
"#;
    let c = parse_str("t.wit", wit).unwrap();
    let i = c.package("t:p").unwrap().interface("i").unwrap();
    let open: Vec<(&str, bool)> = i.types.iter().map(|t| (t.name.as_str(), t.open)).collect();
    assert_eq!(
        open,
        vec![
            ("ev", true),
            ("level", true),
            ("perm", true),
            ("closed-mid", false),
            ("closed-prefix", false),
        ]
    );
}

#[test]
fn rejects_open_annotation_on_non_choice_items() {
    for (what, body) in [
        ("record", "/// @open\n  record r { a: u8 }"),
        ("alias", "/// @open\n  type a = u8;"),
        ("resource", "/// @open\n  resource res { constructor(); }"),
        ("function", "/// @open\n  f: func();"),
        ("method", "resource res { /// @open\n    m: func(); }"),
    ] {
        let e = reject(&format!("package t:p@1.0.0;\ninterface i {{\n  {body}\n}}"));
        assert!(e.message.contains("@open"), "{what} 应拒绝 @open：{e}");
    }
    let e = reject("package t:p@1.0.0;\n/// @open\ninterface i { f: func(); }");
    assert!(e.message.contains("@open"), "接口应拒绝 @open：{e}");
    assert_eq!(e.path, "i");
}
