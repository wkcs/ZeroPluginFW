//! `generate` 的行为：输入形式、常量、模块结构、句柄字段的形状与全部校验错误。

use std::path::{Path, PathBuf};

use zpf_bindgen::{generate, BindgenError, Options, Side};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/contracts")
        .join(name)
}

fn opts(contract: PathBuf) -> Options {
    Options {
        contract,
        package: None,
        side: Side::Both,
    }
}

/// 把 `text` 写成临时目录下的单个 `.wit` 文件并生成。
fn gen_wit(text: &str) -> Result<String, BindgenError> {
    let dir = tempdir();
    let file = dir.join("contract.wit");
    std::fs::write(&file, text).unwrap();
    generate(&opts(file))
}

fn gen_ok(text: &str) -> String {
    match gen_wit(text) {
        Ok(s) => s,
        Err(e) => panic!("生成失败：{e}"),
    }
}

fn gen_err(text: &str) -> BindgenError {
    match gen_wit(text) {
        Ok(s) => panic!("期望失败，实际生成了：\n{s}"),
        Err(e) => e,
    }
}

/// 不引入 tempfile：在 `CARGO_TARGET_TMPDIR` 下按调用方建目录。
fn tempdir() -> PathBuf {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("zpf-bindgen-generate")
        .join(format!("{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// 断言错误带文件、路径与原因。
fn assert_err(e: &BindgenError, path: &str, message_part: &str) {
    assert!(e.file.is_some(), "错误应带文件：{e}");
    assert_eq!(e.path, path, "{e}");
    assert!(
        e.message.contains(message_part),
        "错误信息应含 `{message_part}`：{e}"
    );
}

// ---------------------------------------------------------------------------
// 输入与公开 API
// ---------------------------------------------------------------------------

#[test]
fn 目录输入解析_deps_里的依赖包() {
    let out = generate(&opts(fixture("types-only"))).unwrap();
    let shared = out.find("pub mod zpf_shared {").expect("依赖包的模块");
    let demo = out.find("pub mod zpf_demo {").expect("主包的模块");
    assert!(shared < demo, "依赖包在前");
}

#[test]
fn 单个_wit_文件输入() {
    let out = gen_ok("package t:one@1.0.0;\ninterface svc { ping: func(); }\n");
    assert!(out.contains("pub mod t_one {"));
    assert!(out.contains("pub mod svc {"));
}

#[test]
fn 输出稳定_同样输入逐字节相同() {
    let a = generate(&opts(fixture("types-only"))).unwrap();
    let b = generate(&opts(fixture("types-only"))).unwrap();
    assert_eq!(a, b);
}

#[test]
fn 输出不含内部属性() {
    let out = generate(&opts(fixture("types-only"))).unwrap();
    assert!(
        !out.contains("#!["),
        "生成代码会被 include!，不得含内部属性"
    );
    assert!(!out.contains("//!"), "内部文档注释同样是内部属性");
}

#[test]
fn 包模块带模块级_allow() {
    let out = gen_ok("package t:one@1.0.0;\ninterface svc { ping: func(); }\n");
    let allow = out
        .lines()
        .position(|l| l.starts_with("#[allow("))
        .expect("模块级 allow");
    assert_eq!(out.lines().nth(allow + 1), Some("pub mod t_one {"));
}

#[test]
fn side_不影响类型与常量的生成() {
    let base = generate(&opts(fixture("types-only"))).unwrap();
    for side in [Side::Client, Side::Server] {
        let out = generate(&Options {
            side,
            ..opts(fixture("types-only"))
        })
        .unwrap();
        assert_eq!(out, base, "{side:?}");
    }
}

#[test]
fn 按包名筛选只生成该包() {
    let out = generate(&Options {
        package: Some("zpf:shared".into()),
        ..opts(fixture("types-only"))
    })
    .unwrap();
    assert!(out.contains("pub mod zpf_shared {"));
    assert!(!out.contains("pub mod zpf_demo {"));
}

#[test]
fn 筛选的包不存在时报错() {
    let e = generate(&Options {
        package: Some("zpf:nope".into()),
        ..opts(fixture("types-only"))
    })
    .unwrap_err();
    assert!(e.message.contains("zpf:nope"), "{e}");
    assert!(e.file.is_some());
}

#[test]
fn 契约文件不存在时报错() {
    let missing = tempdir().join("missing.wit");
    let e = generate(&opts(missing.clone())).unwrap_err();
    assert_eq!(e.file.as_deref(), Some(missing.as_path()));
    assert!(e.message.contains("无法读取"), "{e}");
}

#[test]
fn 错误的_display_为_文件_路径_消息() {
    let e = BindgenError {
        file: Some("a/b.wit".into()),
        path: "svc.f".into(),
        message: "坏了".into(),
    };
    assert_eq!(e.to_string(), "a/b.wit: svc.f: 坏了");
    let e = BindgenError {
        file: None,
        path: "svc.f".into(),
        message: "坏了".into(),
    };
    assert_eq!(e.to_string(), "svc.f: 坏了");
    let e = BindgenError {
        file: Some("a.wit".into()),
        path: String::new(),
        message: "坏了".into(),
    };
    assert_eq!(e.to_string(), "a.wit: 坏了");
}

// ---------------------------------------------------------------------------
// 常量
// ---------------------------------------------------------------------------

#[test]
fn 接口常量_主版本不小于_1() {
    let out = gen_ok("package zero:llm@1.2.3;\ninterface chat { ping: func(); }\n");
    assert!(out.contains(r#"pub const INTERFACE: &str = "zero.llm/chat@1.2.3";"#));
    assert!(out.contains(r#"pub const REQUIREMENT: &str = "zero.llm/chat@^1.2";"#));
}

#[test]
fn 接口常量_0_x_版本() {
    let out = gen_ok("package my-org:tools@0.4.9;\ninterface run { ping: func(); }\n");
    assert!(out.contains(r#"pub const INTERFACE: &str = "my-org.tools/run@0.4.9";"#));
    assert!(out.contains(r#"pub const REQUIREMENT: &str = "my-org.tools/run@^0.4";"#));
}

#[test]
fn 指纹与契约树来自_zpf_contract() {
    let text = "package zero:llm@1.2.0;\ninterface chat {\n  record req { n: u32 }\n  ping: func(r: req) -> string;\n}\n";
    let out = gen_ok(text);
    let c = zpf_contract::parse_str("x.wit", text).unwrap();
    let x = c.expand_interface("zero:llm", "chat").unwrap();
    assert!(out.contains(&format!(
        "pub const FINGERPRINT: &str = \"{}\";",
        x.fingerprint()
    )));
    assert!(out.contains(&format!(
        "pub const CONTRACT_TREE: &str = r#\"{}\"#;",
        x.to_canonical_json()
    )));
    assert!(out.contains("pub fn register_attributes() -> [(&'static str, &'static str); 2] {"));
    assert!(
        out.contains(r#"[("zpf.fingerprint", FINGERPRINT), ("zpf.contract-tree", CONTRACT_TREE)]"#)
    );
}

#[test]
fn types_接口不生成常量() {
    let out = gen_ok(
        "package t:p@1.0.0;\ninterface types { record r { n: u32 } }\ninterface svc { use types.{r}; f: func(x: r); }\n",
    );
    let types = &out[out.find("pub mod types {").unwrap()..out.find("pub mod svc {").unwrap()];
    assert!(types.contains("pub struct R {"));
    assert!(!types.contains("INTERFACE"), "{types}");
    assert!(!types.contains("FINGERPRINT"), "{types}");
    assert_eq!(out.matches("pub const INTERFACE").count(), 1);
}

// ---------------------------------------------------------------------------
// 模块结构与 use
// ---------------------------------------------------------------------------

#[test]
fn 同包_use_生成_super_路径() {
    let out = generate(&opts(fixture("types-only"))).unwrap();
    assert!(out.contains("pub use super::types::Sample;"), "{out}");
    assert!(out.contains("pub use super::types::Blob;"));
}

#[test]
fn 跨包_use_生成_super_super_路径() {
    let out = generate(&opts(fixture("types-only"))).unwrap();
    assert!(out.contains("pub use super::super::zpf_shared::types::Point;"));
}

#[test]
fn 跨包引用缺失时报错() {
    let e = generate(&Options {
        package: Some("zpf:demo".into()),
        ..opts(fixture("types-only"))
    })
    .unwrap_err();
    assert!(
        e.message.contains("契约引用了未声明的外部包") && e.message.contains("zpf:shared"),
        "{e}"
    );
    assert!(e.file.is_some());
    assert!(e.path.starts_with("types."), "{e}");
}

// ---------------------------------------------------------------------------
// 句柄字段的形状（资源类型由 B3 生成，这里只检查文本）
// ---------------------------------------------------------------------------

const RESOURCES: &str = r#"package t:res@1.0.0;

interface store {
  resource blob-ref {
    constructor();
    size: func() -> u64;
  }

  record holder {
    main: own<blob-ref>,
    many: list<blob-ref>,
    maybe: option<blob-ref>,
    res: result<blob-ref, string>,
    pair: tuple<blob-ref, u32>,
  }

  variant slot { filled(blob-ref), empty }

  record plain { n: u32 }

  open: func(h: borrow<blob-ref>) -> holder;
}

interface user {
  use store.{blob-ref, holder};

  record wrap { inner: holder, direct: blob-ref }
}
"#;

#[test]
fn 句柄字段写成资源类型() {
    let out = gen_ok(RESOURCES);
    for line in [
        "pub main: BlobRef,",
        "pub many: ::std::vec::Vec<BlobRef>,",
        "pub maybe: ::std::option::Option<BlobRef>,",
        "pub res: ::zpf_codec::WitResult<BlobRef, ::std::string::String>,",
        "pub pair: (BlobRef, u32),",
        "Filled(BlobRef),",
    ] {
        assert!(out.contains(line), "缺少 `{line}`：\n{out}");
    }
}

#[test]
fn 含句柄的类型不派生_clone_与_partial_eq() {
    let out = gen_ok(RESOURCES);
    let handle_derive = "#[derive(Debug, __serde::Serialize, __serde::Deserialize)]";
    let plain_derive =
        "#[derive(Debug, Clone, PartialEq, __serde::Serialize, __serde::Deserialize)]";
    let before = |name: &str| {
        let at = out.find(name).unwrap_or_else(|| panic!("缺少 {name}"));
        let head = &out[..at];
        head[head.rfind("#[derive(").unwrap()..].to_string()
    };
    assert!(before("pub struct Holder {").starts_with(handle_derive));
    assert!(before("pub enum Slot {").starts_with(handle_derive));
    assert!(
        before("pub struct Wrap {").starts_with(handle_derive),
        "经由别的接口的命名类型间接含句柄"
    );
    assert!(before("pub struct Plain {").starts_with(plain_derive));
}

#[test]
fn 其他接口引用资源时_pub_use_资源类型() {
    let out = gen_ok(RESOURCES);
    let user = &out[out.find("pub mod user {").unwrap()..];
    assert!(user.contains("pub use super::store::BlobRef;"), "{user}");
    assert!(user.contains("pub use super::store::Holder;"), "{user}");
    assert!(user.contains("pub direct: BlobRef,"), "{user}");
}

#[test]
fn 跨包引用资源时_pub_use_走_super_super() {
    let dir = tempdir();
    std::fs::create_dir_all(dir.join("deps")).unwrap();
    std::fs::write(
        dir.join("deps/dep.wit"),
        "package dep:x@1.0.0;\ninterface res { resource thing; }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("main.wit"),
        "package t:main@1.0.0;\ninterface svc {\n  use dep:x/res@1.0.0.{thing};\n  record holder { t: own<thing> }\n}\n",
    )
    .unwrap();
    let out = generate(&opts(dir)).unwrap();
    assert!(
        out.contains("pub use super::super::dep_x::res::Thing;"),
        "{out}"
    );
    assert!(out.contains("pub t: Thing,"), "{out}");
}

/// 契约模型里 `own<R>` 只保存资源名：同名资源在多个接口里声明、又在第三个接口里引用时无法确定来源，
/// 明确报错而不是猜。
#[test]
fn 同名资源在多个接口声明时引用报错() {
    let e = gen_err(
        "package t:p@1.0.0;\ninterface a { resource r; }\ninterface b { resource r; }\ninterface c {\n  use a.{r};\n  record x { f: own<r> }\n}\n",
    );
    assert_err(&e, "c.x.f", "多个接口");
}

// ---------------------------------------------------------------------------
// 校验与报错（每条一个测试）
// ---------------------------------------------------------------------------

#[test]
fn 参数里多个_stream_报错() {
    let e = gen_err(
        "package t:p@1.0.0;\ninterface svc { f: func(a: stream<u8>, b: stream<u8>) -> u32; }\n",
    );
    assert_err(&e, "svc.f", "至多一个 stream");
}

#[test]
fn 单个_stream_参数与_result_stream_返回值不报错() {
    gen_ok(
        "package t:p@1.0.0;\ninterface svc {\n  f: func(a: u32, input: stream<u8>) -> result<stream<string>, string>;\n  g: func() -> stream<u8>;\n  h: func(input: stream<u8>) -> result<u32, string>;\n}\n",
    );
}

#[test]
fn 嵌套在容器里的_stream_报错() {
    let e = gen_err("package t:p@1.0.0;\ninterface svc { f: func(a: list<stream<u8>>); }\n");
    assert_err(&e, "svc.f.a", "stream");
    let e = gen_err("package t:p@1.0.0;\ninterface svc { record r { s: stream<u8> } }\n");
    assert_err(&e, "svc.r.s", "stream");
}

#[test]
fn stream_帧里含句柄时透传_zpf_contract_的错误() {
    let e = gen_err(
        "package t:p@1.0.0;\ninterface svc {\n  resource r;\n  f: func() -> stream<r>;\n}\n",
    );
    assert!(e.message.contains("含句柄"), "{e}");
    assert!(e.file.is_some());
}

#[test]
fn zpf_contract_拒绝的类型直接透传() {
    let e = gen_err("package t:p@1.0.0;\ninterface svc { f: func() -> future<u8>; }\n");
    assert!(e.message.contains("future"), "{e}");
    let e = gen_err("package t:p@1.0.0;\ninterface svc { f: func(a: option<option<u8>>); }\n");
    assert!(e.message.contains("option<option<T>>"), "{e}");
}

#[test]
fn resource_方法名为_new_报错() {
    let e =
        gen_err("package t:p@1.0.0;\ninterface svc {\n  resource r {\n    new: func();\n  }\n}\n");
    assert_err(&e, "svc.r.new", "new");
}

#[test]
fn resource_静态函数名为_new_报错() {
    let e = gen_err(
        "package t:p@1.0.0;\ninterface svc {\n  resource r {\n    new: static func() -> r;\n  }\n}\n",
    );
    assert_err(&e, "svc.r.new", "new");
}

/// WIT 的标识符不区分大小写：只差大小写的类型、字段、分支、标志、参数、接口在解析阶段就被拒绝，
/// 错误原样透传。规范化之后仍可能撞名的是下面几条（生成的函数名、引入名、包模块名）。
#[test]
fn 只差大小写的标识符由解析器拒绝并透传() {
    for text in [
        "package t:p@1.0.0;\ninterface svc {\n  record foo-HTTP { n: u32 }\n  record foo-http { n: u32 }\n}\n",
        "package t:p@1.0.0;\ninterface svc { record r { a-HTTP: u32, a-http: u32 } }\n",
        "package t:p@1.0.0;\ninterface svc { enum e { x-Y, x-y } }\n",
        "package t:p@1.0.0;\ninterface svc { variant v { a-B(u8), a-b } }\n",
        "package t:p@1.0.0;\ninterface svc { flags f { r-W, r-w } }\n",
        "package t:p@1.0.0;\ninterface svc { f: func(a-B: u8, a-b: u8); }\n",
    ] {
        let e = gen_err(text);
        assert!(e.file.is_some(), "{e}");
        assert!(
            e.message.contains("conflicts with previous") || e.message.contains("more than once"),
            "{e}"
        );
    }
}

#[test]
fn 接口模块名冲突报错() {
    // 解析器不检查接口名的大小写
    let e = gen_err(
        "package t:p@1.0.0;\ninterface svc-HTTP { f: func(); }\ninterface svc-http { f: func(); }\n",
    );
    assert_err(&e, "svc-http", "svc_http");
    assert!(e.message.contains("svc-HTTP"), "{e}");
}

#[test]
fn 包模块名冲突报错() {
    let dir = tempdir();
    std::fs::create_dir_all(dir.join("deps")).unwrap();
    std::fs::write(
        dir.join("deps/dep.wit"),
        "package a-b:c@1.0.0;\ninterface types { record r { n: u32 } }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("main.wit"),
        "package a:b-c@1.0.0;\ninterface svc {\n  use a-b:c/types@1.0.0.{r};\n  f: func(x: r);\n}\n",
    )
    .unwrap();
    let e = generate(&opts(dir)).unwrap_err();
    assert_err(&e, "a:b-c", "a_b_c");
    assert!(e.message.contains("a-b:c@1.0.0"), "{e}");
}

#[test]
fn 引入的类型与本地类型冲突报错() {
    let e = gen_err(
        "package t:p@1.0.0;\ninterface types { record msg { n: u32 } }\ninterface svc {\n  use types.{msg as message};\n  record msg { m: message }\n}\n",
    );
    assert!(e.message.contains("msg"), "{e}");
    assert!(e.path.starts_with("svc"), "{e}");
}

#[test]
fn 函数名规范化后冲突报错() {
    let e = gen_err(
        "package t:p@1.0.0;\ninterface svc {\n  resource counter { constructor(); }\n  counter-new: func();\n}\n",
    );
    assert!(e.message.contains("counter-new"), "{e}");
    assert!(e.path.starts_with("svc"), "{e}");
}

#[test]
fn 静态函数与自由函数生成的名字冲突报错() {
    let e = gen_err(
        "package t:p@1.0.0;\ninterface svc {\n  resource r { make: static func() -> r; }\n  r-make: func();\n}\n",
    );
    assert!(e.message.contains("r_make"), "{e}");
    assert_eq!(e.path, "svc.r-make", "{e}");
}

fn flags_wit(n: usize) -> String {
    let names: Vec<String> = (0..n).map(|i| format!("x{i}")).collect();
    format!(
        "package t:p@1.0.0;\ninterface svc {{ flags big {{ {} }} }}\n",
        names.join(", ")
    )
}

#[test]
fn flags_超过_32_个由解析器拒绝并透传() {
    let e = gen_err(&flags_wit(33));
    assert!(e.message.contains("32"), "{e}");
    assert!(e.file.is_some());
}

#[test]
fn flags_32_个时位集为全部低_32_位() {
    let out = gen_ok(&flags_wit(32));
    assert!(out.contains("pub const X31: Self = Self { bits: 1 << 31 };"));
    assert!(out.contains("Self { bits: 0xffffffff }"));
}
