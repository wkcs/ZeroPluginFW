//! 方法级 `@timeout(...)` 注解的解析、规范化类型树、指纹稳定性与演进分类测试。

use zpf_contract::{classify, parse_str, Change, ExpandedInterface, MethodTimeout};

#[test]
fn parses_timeout_durations_none_and_key_value_syntax() {
    let wit = r#"
package demo:svc@1.0.0;

interface runner {
  /// 普通函数，不带注解
  plain: func();

  /// @timeout(500ms) 快速探针
  fast: func() -> string;

  /// @timeout(duration = "2m")
  medium: func();

  /// @timeout(none) 等待人工确认
  await-approval: func() -> bool;
}
"#;
    let contract = parse_str("t.wit", wit).unwrap();
    let iface = contract
        .package("demo:svc")
        .unwrap()
        .interface("runner")
        .unwrap();
    let timeouts: Vec<_> = iface
        .functions
        .iter()
        .map(|f| (&f.name[..], f.timeout))
        .collect();
    assert_eq!(
        timeouts,
        vec![
            ("plain", None),
            ("fast", Some(MethodTimeout::DurationMs(500))),
            ("medium", Some(MethodTimeout::DurationMs(120_000))),
            ("await-approval", Some(MethodTimeout::None)),
        ]
    );

    let expanded = contract.expand_interface("demo:svc", "runner").unwrap();
    let json = expanded.to_canonical_json();
    assert!(
        !json.contains(r#""name":"plain","params":[],"result":null,"timeout""#),
        "未标注 @timeout 的函数不应输出 timeout 字段: {json}"
    );
    assert!(json.contains(r#""timeout":500"#), "{json}");
    assert!(json.contains(r#""timeout":120000"#), "{json}");
    assert!(json.contains(r#""timeout":"none""#), "{json}");

    let roundtrip = ExpandedInterface::from_canonical_json(&json).unwrap();
    assert_eq!(roundtrip, expanded);
}

#[test]
fn rejects_invalid_or_misplaced_timeout_annotations() {
    let cases = [
        // 标注在接口上
        "package d:p@1.0.0;\n/// @timeout(10s)\ninterface i { f: func(); }",
        // 标注在类型上
        "package d:p@1.0.0;\ninterface i { /// @timeout(10s)\n record r { a: u32 } }",
        // 缺少括号
        "package d:p@1.0.0;\ninterface i { /// @timeout 10s\n f: func(); }",
        // 零值
        "package d:p@1.0.0;\ninterface i { /// @timeout(0s)\n f: func(); }",
        // 未知单位
        "package d:p@1.0.0;\ninterface i { /// @timeout(10d)\n f: func(); }",
        // 重复标注
        "package d:p@1.0.0;\ninterface i { /// @timeout(5s)\n /// @timeout(10s)\n f: func(); }",
    ];
    for bad in cases {
        assert!(parse_str("bad.wit", bad).is_err(), "应当拒绝: {bad}");
    }
}

#[test]
fn changing_timeout_annotation_is_classified_as_minor() {
    let base = "package d:p@1.0.0;\ninterface i { f: func(x: u32) -> string; }";
    let with_30s =
        "package d:p@1.1.0;\ninterface i { /// @timeout(30s)\n f: func(x: u32) -> string; }";
    let with_none =
        "package d:p@1.2.0;\ninterface i { /// @timeout(none)\n f: func(x: u32) -> string; }";

    let e_base = parse_str("a.wit", base)
        .unwrap()
        .expand_interface("d:p", "i")
        .unwrap();
    let e_30s = parse_str("b.wit", with_30s)
        .unwrap()
        .expand_interface("d:p", "i")
        .unwrap();
    let e_none = parse_str("c.wit", with_none)
        .unwrap()
        .expand_interface("d:p", "i")
        .unwrap();

    assert_eq!(classify(&e_base, &e_30s), Change::Minor);
    assert_eq!(classify(&e_30s, &e_none), Change::Minor);
    assert_eq!(classify(&e_none, &e_base), Change::Minor);
    assert_ne!(e_base.fingerprint(), e_30s.fingerprint());
}
