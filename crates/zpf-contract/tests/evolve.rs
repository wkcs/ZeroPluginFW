use zpf_contract::*;

fn iface(text: &str) -> ExpandedInterface {
    parse_str("t.wit", text)
        .unwrap()
        .expand_interface("t:p", "api")
        .unwrap()
}
fn wrap(body: &str) -> String {
    format!("package t:p@1.0.0;\ninterface api {{\n{body}\n}}")
}

#[test]
fn rules_table() {
    let rec = |fields: &str| format!("record msg {{ {fields} }}\nf: func(m: msg);");
    let cases: Vec<(&str, String, String, Change)> = vec![
        (
            "相同",
            wrap("f: func(a: u32) -> u32;"),
            wrap("f: func(a: u32) -> u32;"),
            Change::Identical,
        ),
        (
            "新增函数",
            wrap("f: func();"),
            wrap("f: func();\ng: func();"),
            Change::Minor,
        ),
        (
            "新增类型",
            wrap("f: func();"),
            wrap("f: func();\nrecord extra { a: u8 }"),
            Change::Minor,
        ),
        (
            "末尾追加 option 参数",
            wrap("f: func(a: u32);"),
            wrap("f: func(a: u32, b: option<string>);"),
            Change::Minor,
        ),
        (
            "record 新增 option 字段",
            wrap(&rec("id: u32")),
            wrap(&rec("id: u32, note: option<string>")),
            Change::Minor,
        ),
        (
            "record 在中间新增 option 字段",
            wrap(&rec("id: u32, tag: u8")),
            wrap(&rec("id: u32, note: option<string>, tag: u8")),
            Change::Minor,
        ),
        (
            "新增 resource 方法",
            wrap("resource r { constructor(); a: func(); }"),
            wrap("resource r { constructor(); a: func(); b: func(); }"),
            Change::Minor,
        ),
        (
            "variant 新增分支",
            wrap("variant v { a, b }\nf: func(x: v);"),
            wrap("variant v { a, b, c }\nf: func(x: v);"),
            Change::Major,
        ),
        (
            "enum 新增分支",
            wrap("enum e { a }\nf: func(x: e);"),
            wrap("enum e { a, b }\nf: func(x: e);"),
            Change::Major,
        ),
        (
            "flags 新增分支",
            wrap("flags p { r }\nf: func(x: p);"),
            wrap("flags p { r, w }\nf: func(x: p);"),
            Change::Major,
        ),
        (
            "删除函数",
            wrap("f: func();\ng: func();"),
            wrap("f: func();"),
            Change::Major,
        ),
        (
            "重命名函数",
            wrap("f: func();"),
            wrap("h: func();"),
            Change::Major,
        ),
        (
            "删除字段",
            wrap(&rec("id: u32, x: u8")),
            wrap(&rec("id: u32")),
            Change::Major,
        ),
        (
            "重命名字段",
            wrap(&rec("id: u32")),
            wrap(&rec("key: u32")),
            Change::Major,
        ),
        (
            "重命名类型",
            wrap(&rec("id: u32")),
            wrap(&rec("id: u32").replace("msg", "message")),
            Change::Major,
        ),
        (
            "改参数类型",
            wrap("f: func(a: u32);"),
            wrap("f: func(a: u64);"),
            Change::Major,
        ),
        (
            "改返回类型",
            wrap("f: func() -> u32;"),
            wrap("f: func() -> string;"),
            Change::Major,
        ),
        (
            "option 变 T",
            wrap("f: func(a: option<u32>);"),
            wrap("f: func(a: u32);"),
            Change::Major,
        ),
        (
            "T 变 option",
            wrap("f: func(a: u32);"),
            wrap("f: func(a: option<u32>);"),
            Change::Major,
        ),
        (
            "record 新增非 option 字段",
            wrap(&rec("id: u32")),
            wrap(&rec("id: u32, extra: u8")),
            Change::Major,
        ),
        (
            "末尾追加非 option 参数",
            wrap("f: func(a: u32);"),
            wrap("f: func(a: u32, b: u8);"),
            Change::Major,
        ),
        (
            "删除 resource 方法",
            wrap("resource r { constructor(); a: func(); b: func(); }"),
            wrap("resource r { constructor(); a: func(); }"),
            Change::Major,
        ),
        (
            "改 idempotent",
            wrap("f: func();"),
            wrap("/// @idempotent\nf: func();"),
            Change::Major,
        ),
        (
            "参数顺序",
            wrap("f: func(a: u32, b: string);"),
            wrap("f: func(b: string, a: u32);"),
            Change::Major,
        ),
    ];
    assert_eq!(cases.len(), 24, "规则表必须保持 24 行");
    for (what, old, new, want) in cases {
        assert_eq!(classify(&iface(&old), &iface(&new)), want, "{what}");
    }
}

#[test]
fn nested_named_type_evolves_by_the_same_rules() {
    let old = wrap("record inner { a: u8 }\nrecord outer { i: inner }\nf: func(o: outer);");
    let new = wrap(
        "record inner { a: u8, b: option<u8> }\nrecord outer { i: inner }\nf: func(o: outer);",
    );
    assert_eq!(classify(&iface(&old), &iface(&new)), Change::Minor);
}

#[test]
fn only_the_maximum_over_all_changes_counts() {
    let old = wrap("f: func();");
    let new = wrap("f: func();\ng: func();\nh: func(a: u8);"); // 两个新增 = Minor
    assert_eq!(classify(&iface(&old), &iface(&new)), Change::Minor);
    let worse = wrap("g: func();"); // 删了 f，新增 g
    assert_eq!(classify(&iface(&old), &iface(&worse)), Change::Major);
}

#[test]
fn minor_compatible_subset_is_directional() {
    let provider = iface(&wrap("f: func();"));
    let current = iface(&wrap("f: func();\ng: func();"));
    assert!(
        is_minor_compatible_subset(&provider, &current),
        "提供者是当前契约的子集"
    );
    assert!(
        !is_minor_compatible_subset(&current, &provider),
        "提供者比当前契约多出的函数不兼容"
    );
    assert!(is_minor_compatible_subset(&provider, &provider));
}

// ---- 以下是计划表之外的补充用例，用来固定实现里做出的判断 ----

#[test]
fn doc_only_change_is_identical() {
    let old = wrap("f: func();");
    let new = wrap("/// 只改了文档\nf: func();");
    assert_eq!(classify(&iface(&old), &iface(&new)), Change::Identical);
}

#[test]
fn change_ordering_allows_max_merge() {
    assert!(Change::Identical < Change::Minor && Change::Minor < Change::Major);
}

#[test]
fn record_field_reorder_is_not_a_change() {
    let rec = |fields: &str| format!("record msg {{ {fields} }}\nf: func(m: msg);");
    let old = wrap(&rec("a: u8, b: u16"));
    let new = wrap(&rec("b: u16, a: u8"));
    assert_eq!(classify(&iface(&old), &iface(&new)), Change::Identical);
}

#[test]
fn adding_a_resource_with_its_constructor_is_minor() {
    let old = wrap("f: func();");
    let new = wrap("f: func();\nresource r { constructor(); a: func(); }");
    assert_eq!(classify(&iface(&old), &iface(&new)), Change::Minor);
}

#[test]
fn adding_static_function_to_resource_is_minor() {
    let old = wrap("resource r { constructor(); }");
    let new = wrap("resource r { constructor(); make: static func() -> r; }");
    assert_eq!(classify(&iface(&old), &iface(&new)), Change::Minor);
}

#[test]
fn removing_a_resource_is_major() {
    let old = wrap("resource r { constructor(); }\nresource s { constructor(); }");
    let new = wrap("resource r { constructor(); }");
    assert_eq!(classify(&iface(&old), &iface(&new)), Change::Major);
}

#[test]
fn method_changing_to_static_is_major() {
    let old = wrap("resource r { constructor(); a: func(); }");
    let new = wrap("resource r { constructor(); a: static func(); }");
    assert_eq!(classify(&iface(&old), &iface(&new)), Change::Major);
}

#[test]
fn same_method_name_in_different_resources_is_paired_correctly() {
    let old = wrap(
        "resource r { constructor(); add: func(); }\nresource s { constructor(); add: func(); }",
    );
    let new = wrap("resource r { constructor(); add: func(); }\nresource s { constructor(); add: func(a: option<u8>); }");
    assert_eq!(classify(&iface(&old), &iface(&new)), Change::Minor);
}

#[test]
fn adding_a_constructor_to_an_existing_resource_is_major() {
    let old = wrap("resource r { a: func(); }");
    let new = wrap("resource r { constructor(); a: func(); }");
    assert_eq!(classify(&iface(&old), &iface(&new)), Change::Major);
}

#[test]
fn removing_a_variant_case_is_major() {
    let old = wrap("variant v { a, b }\nf: func(x: v);");
    let new = wrap("variant v { a }\nf: func(x: v);");
    assert_eq!(classify(&iface(&old), &iface(&new)), Change::Major);
}

#[test]
fn variant_payload_type_change_is_major() {
    let old = wrap("variant v { a(u8) }\nf: func(x: v);");
    let new = wrap("variant v { a(u16) }\nf: func(x: v);");
    assert_eq!(classify(&iface(&old), &iface(&new)), Change::Major);
}

#[test]
fn named_type_evolution_inside_containers_follows_inner_result() {
    let old = wrap("record m { a: u8 }\nf: func(x: list<m>) -> option<m>;");
    let new = wrap("record m { a: u8, b: option<u8> }\nf: func(x: list<m>) -> option<m>;");
    assert_eq!(classify(&iface(&old), &iface(&new)), Change::Minor);
}

#[test]
fn named_type_evolving_badly_inside_a_param_is_major() {
    let old = wrap("record m { a: u8 }\nf: func(x: m);");
    let new = wrap("record m { a: u8, b: u8 }\nf: func(x: m);");
    assert_eq!(classify(&iface(&old), &iface(&new)), Change::Major);
}

#[test]
fn result_ok_err_presence_change_is_major() {
    let old = wrap("f: func() -> result<_, string>;");
    let new = wrap("f: func() -> result<u8, string>;");
    assert_eq!(classify(&iface(&old), &iface(&new)), Change::Major);
}

#[test]
fn adding_a_return_value_is_major() {
    let old = wrap("f: func();");
    let new = wrap("f: func() -> u8;");
    assert_eq!(classify(&iface(&old), &iface(&new)), Change::Major);
}

#[test]
fn different_interface_names_are_major() {
    let a = iface(&wrap("f: func();"));
    let mut b = a.clone();
    b.name = "other".into();
    assert_eq!(classify(&a, &b), Change::Major);
}

// ───────────────────────────── ADR-015 开放变体 ─────────────────────────────

#[test]
fn adr_015_open_evolution_rules_table() {
    let cases: Vec<(&str, String, String, Change)> = vec![
        (
            "开放 variant 相同（顺序不同）",
            wrap("/// @open\nvariant v { a(u8), b }\nf: func(x: v);"),
            wrap("/// @open\nvariant v { b, a(u8) }\nf: func(x: v);"),
            Change::Identical,
        ),
        (
            "开放 variant 新增无载荷分支",
            wrap("/// @open\nvariant v { a, b }\nf: func(x: v);"),
            wrap("/// @open\nvariant v { a, b, c }\nf: func(x: v);"),
            Change::Minor,
        ),
        (
            "开放 variant 新增有载荷分支",
            wrap("/// @open\nvariant v { a(string) }\nf: func() -> v;"),
            wrap("record meta { tokens: u32 }\n/// @open\nvariant v { a(string), done(meta) }\nf: func() -> v;"),
            Change::Minor,
        ),
        (
            "开放 enum 新增分支",
            wrap("/// @open\nenum e { a }\nf: func(x: e);"),
            wrap("/// @open\nenum e { a, b }\nf: func(x: e);"),
            Change::Minor,
        ),
        (
            "开放 flags 新增标志",
            wrap("/// @open\nflags p { r }\nf: func(x: p);"),
            wrap("/// @open\nflags p { r, w }\nf: func(x: p);"),
            Change::Minor,
        ),
        (
            "开放 variant 删除分支",
            wrap("/// @open\nvariant v { a, b }\nf: func(x: v);"),
            wrap("/// @open\nvariant v { a }\nf: func(x: v);"),
            Change::Major,
        ),
        (
            "开放 variant 重命名分支",
            wrap("/// @open\nvariant v { a(u8) }\nf: func(x: v);"),
            wrap("/// @open\nvariant v { b(u8) }\nf: func(x: v);"),
            Change::Major,
        ),
        (
            "开放 enum 删除分支",
            wrap("/// @open\nenum e { a, b }\nf: func(x: e);"),
            wrap("/// @open\nenum e { a }\nf: func(x: e);"),
            Change::Major,
        ),
        (
            "开放 flags 删除标志",
            wrap("/// @open\nflags p { r, w }\nf: func(x: p);"),
            wrap("/// @open\nflags p { r }\nf: func(x: p);"),
            Change::Major,
        ),
        (
            "封闭 variant 改为开放（不新增分支）",
            wrap("variant v { a, b(u8) }\nf: func(x: v);"),
            wrap("/// @open\nvariant v { a, b(u8) }\nf: func(x: v);"),
            Change::Minor,
        ),
        (
            "封闭 enum 改为开放（不新增分支）",
            wrap("enum e { a, b }\nf: func(x: e);"),
            wrap("/// @open\nenum e { a, b }\nf: func(x: e);"),
            Change::Minor,
        ),
        (
            "封闭 flags 改为开放（不新增标志）",
            wrap("flags p { r, w }\nf: func(x: p);"),
            wrap("/// @open\nflags p { r, w }\nf: func(x: p);"),
            Change::Minor,
        ),
        (
            "封闭改为开放同时新增分支",
            wrap("variant v { a }\nf: func(x: v);"),
            wrap("/// @open\nvariant v { a, b }\nf: func(x: v);"),
            Change::Major,
        ),
        (
            "开放 variant 改为封闭",
            wrap("/// @open\nvariant v { a, b }\nf: func(x: v);"),
            wrap("variant v { a, b }\nf: func(x: v);"),
            Change::Major,
        ),
        (
            "开放 enum 改为封闭",
            wrap("/// @open\nenum e { a, b }\nf: func(x: e);"),
            wrap("enum e { a, b }\nf: func(x: e);"),
            Change::Major,
        ),
        (
            "开放 flags 改为封闭",
            wrap("/// @open\nflags p { r, w }\nf: func(x: p);"),
            wrap("flags p { r, w }\nf: func(x: p);"),
            Change::Major,
        ),
        (
            "开放 variant 新增含 own 句柄的分支",
            wrap("resource r { constructor(); }\n/// @open\nvariant v { text(string) }\nf: func() -> v;"),
            wrap("resource r { constructor(); }\n/// @open\nvariant v { text(string), h(own<r>) }\nf: func() -> v;"),
            Change::Major,
        ),
        (
            "开放 variant 新增嵌套含 borrow 句柄的分支",
            wrap("resource r { constructor(); }\n/// @open\nvariant v { text(string) }\nf: func(x: v);"),
            wrap("resource r { constructor(); }\nrecord wrap-r { inner: borrow<r> }\n/// @open\nvariant v { text(string), h(list<wrap-r>) }\nf: func(x: v);"),
            Change::Major,
        ),
    ];
    for (what, old, new, want) in cases {
        assert_eq!(classify(&iface(&old), &iface(&new)), want, "{what}");
    }
}

#[test]
fn open_variant_inside_stream_is_minor_compatible_subset() {
    let v1 = iface(&wrap(
        "/// @open\nvariant chunk { text(string), done }\nrun: func() -> stream<chunk>;",
    ));
    let v2 = iface(&wrap(
        "/// @open\nvariant chunk { text(string), reasoning(string), done }\nrun: func() -> stream<chunk>;",
    ));
    assert!(is_minor_compatible_subset(&v1, &v2));
    assert!(!is_minor_compatible_subset(&v2, &v1));
}
