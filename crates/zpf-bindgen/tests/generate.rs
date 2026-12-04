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
fn side_决定客户端与服务端_类型与常量始终在() {
    let server = generate(&Options {
        side: Side::Server,
        ..opts(fixture("types-only"))
    })
    .unwrap();
    let client = generate(&Options {
        side: Side::Client,
        ..opts(fixture("types-only"))
    })
    .unwrap();
    let both = generate(&opts(fixture("types-only"))).unwrap();
    for out in [&server, &client, &both] {
        assert!(out.contains("pub struct Sample {"), "{out}");
        assert!(out.contains("pub const INTERFACE: &str"), "{out}");
        assert!(out.contains("pub const REQUIREMENT: &str"), "{out}");
        assert!(out.contains("pub const FINGERPRINT: &str"), "{out}");
        assert!(out.contains("fn register_attributes()"), "{out}");
    }
    assert!(
        server.contains("pub trait Catalog:"),
        "可调用接口应生成服务端 trait：\n{server}"
    );
    assert!(server.contains("fn serve_catalog"));
    assert!(server.contains("fn dispatch"));
    assert!(
        !server.contains("CatalogClient"),
        "服务端不应生成客户端：\n{server}"
    );
    assert!(client.contains("struct CatalogClient"));
    assert!(
        !client.contains("fn serve_catalog"),
        "客户端不应生成 serve：\n{client}"
    );
    assert!(both.contains("struct CatalogClient"));
    assert!(both.contains("fn serve_catalog"));
    assert!(
        client.contains("不会自动重试"),
        "catalog.find 标了 @idempotent，应生成说明而不是自动重试"
    );
    assert_ne!(client, both);
    assert_ne!(server, both);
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

// ---------------------------------------------------------------------------
// 客户端与资源代理
// ---------------------------------------------------------------------------

fn client_contract() -> String {
    generate(&Options {
        contract: fixture("client"),
        package: None,
        side: Side::Client,
    })
    .unwrap_or_else(|e| panic!("生成客户端失败：{e}"))
}

/// 取出 `marker` 之后、下一个同缩进的 `fn`/`struct`/`enum`/`impl` 之前的文本。
fn section_after<'a>(text: &'a str, marker: &str) -> &'a str {
    let at = text
        .find(marker)
        .unwrap_or_else(|| panic!("缺少 `{marker}`"));
    &text[at..]
}

#[test]
fn 客户端生成资源代理_构造函数_静态函数与五种流() {
    let out = client_contract();
    let chat = section_after(&out, "pub mod chat {");

    assert!(chat.contains("pub struct ChatClient {"));
    assert!(chat.contains("ctx: ::zpf_sdk::HostContext,"));
    assert!(chat.contains("svc: ::zpf_sdk::ServiceRef,"));
    assert!(chat.contains("BindMode::Rebindable"));
    assert!(chat.contains("selector.unwrap_or(\"\")"));

    assert!(chat.contains("pub struct Session {"));
    assert!(chat.contains("::zpf_sdk::contract::Resource<dyn SessionResource>"));
    assert!(chat.contains("pub fn local("));
    assert!(chat.contains("Resource::local_with_release(\"session\""));
    assert!(
        chat.contains("__on_release.on_release().await"),
        "本地对象要把资源的 on_release 带进对象表：\n{chat}"
    );
    assert!(chat.contains("fn handle(&self) -> ::std::option::Option<&::zpf_sdk::Handle>"));
    assert!(chat.contains("fn service(&self) -> ::std::option::Option<::zpf_sdk::ServiceRef>"));
    assert!(chat.contains("trait SessionResource"));
    assert!(chat.contains("async fn on_release(&self) {}"));

    assert!(chat.contains("async fn session_new("));
    assert!(chat.contains("\"session.new\""));
    assert!(chat.contains("async fn session_open_default("));
    assert!(chat.contains("\"session.open-default\""));
    assert!(chat.contains("\"session.send\""));
    assert!(chat.contains("\"session.close\""));

    // 五种流形态，调用运行时辅助而不是手写编解码。
    assert!(chat.contains("::zpf_sdk::contract::open::<"));
    assert!(chat.contains("::zpf_sdk::contract::open_result::<"));
    assert!(chat.contains("::zpf_sdk::contract::open_client_stream::<"));
    assert!(chat.contains("::zpf_sdk::contract::open_duplex::<"));
    assert!(chat.contains("::zpf_sdk::contract::open_duplex_result::<"));
    assert!(chat.contains("::zpf_sdk::contract::TypedReceiver<::std::string::String>"));
    assert!(chat.contains("::zpf_sdk::contract::ClientStream<u8, ::std::string::String>"));
    assert!(chat.contains(
        "::zpf_sdk::contract::ClientStream<u8, ::zpf_codec::WitResult<u32, ::std::string::String>>"
    ));
    assert!(chat.contains("::zpf_sdk::contract::PendingReceiver<"));
    assert!(chat.contains("::zpf_sdk::contract::call::<"));

    // 顶层 borrow 传引用；嵌套 borrow 用 Borrowed；own 按值。
    assert!(chat.contains("s: &'a Session"));
    assert!(
        chat.contains("::zpf_sdk::contract::Borrowed<'_, Session>")
            || chat.contains("::zpf_sdk::contract::Borrowed<'a, Session>")
    );
    assert!(chat.contains("s: Session"));

    // @idempotent 只写说明。
    assert!(chat.contains("不会自动重试"));
    assert!(!chat.contains("retry"));

    // 无返回值是 Result<()>，业务 result 是 WitResult。
    assert!(chat.contains("-> ::zpf_sdk::Result<()>"));
    assert!(chat.contains(
        "::zpf_sdk::Result<::zpf_codec::WitResult<::std::string::String, ::std::string::String>>"
    ));

    // 服务端 trait / dispatch 不属于本任务。
    assert!(!chat.contains("fn serve_"));
    assert!(!chat.contains("fn dispatch"));
    assert!(!chat.contains("trait Chat:"));
}

#[test]
fn 参数结构体按键序声明而非源码顺序() {
    let out = client_contract();
    let keyed = section_after(&out, "struct __ChatKeyedArgs");
    let end = keyed.find("\n}").expect("结构体结束");
    let body = &keyed[..=end];
    let id = body.find("id:").expect("id");
    let short = body.find("an_exactly_23_chars_key:").expect("23");
    let long = body.find("a_key_of_exactly_24_char:").expect("24");
    assert!(id < short && short < long, "键序应先比长度：\n{body}");

    let holder = section_after(&out, "pub struct Holder {");
    let end = holder.find("\n    }").expect("holder 结束");
    let body = &holder[..=end];
    let res = body.find("res:").unwrap();
    let item = body.find("item:").unwrap();
    let many = body.find("many:").unwrap();
    let maybe = body.find("maybe:").unwrap();
    assert!(
        res < item && item < many && many < maybe,
        "holder 字段键序：\n{body}"
    );
}

#[test]
fn 服务端一侧生成分发但不生成客户端() {
    let out = generate(&Options {
        contract: fixture("client"),
        package: None,
        side: Side::Server,
    })
    .unwrap();
    assert!(out.contains("pub struct Holder {"));
    assert!(out.contains("pub const INTERFACE:"));
    assert!(!out.contains("ChatClient"), "服务端不应生成客户端：\n{out}");
    assert!(
        !out.contains("fn lookup"),
        "服务端不应生成客户端查找：\n{out}"
    );
    assert_server_dispatch(&out);
}

#[test]
fn 流的数据帧含句柄时报错() {
    let frame = gen_err(
        "package t:p@1.0.0;\ninterface svc {\n  resource r;\n  f: func(input: stream<u8>) -> own<r>;\n}\n",
    );
    assert_err(&frame, "svc.f", "句柄");
    let err_ty = gen_err(
        "package t:p@1.0.0;\ninterface svc {\n  resource r;\n  f: func() -> result<stream<u8>, own<r>>;\n}\n",
    );
    assert_err(&err_ty, "svc.f", "句柄");
}

#[test]
fn 流函数的非流参数可以在任意位置带句柄() {
    let out = gen_ok(
        "package t:p@1.0.0;\n\
         interface svc {\n\
           resource r;\n\
           record box { item: borrow<r> }\n\
           variant slot { filled(own<r>), empty }\n\
           f: func(\n\
             s: borrow<r>,\n\
             items: list<own<r>>,\n\
             maybe: option<borrow<r>>,\n\
             pair: tuple<borrow<r>, u32>,\n\
             outcome: result<own<r>, string>,\n\
             boxed: box,\n\
             slot: slot,\n\
           ) -> stream<u8>;\n\
         }\n",
    );
    assert!(
        out.contains("::zpf_sdk::contract::open::<"),
        "非流参数里的句柄应生成打开流，而不是拒绝：\n{out}"
    );
    assert!(
        out.contains("::zpf_sdk::contract::Borrowed"),
        "borrow 仍按借出序列化：\n{out}"
    );
    assert!(
        !out.contains("不能携带句柄"),
        "非流参数里的句柄不应被拒绝：\n{out}"
    );
}

#[test]
fn 借用记录里的字节与浮点按值拷出() {
    let out = gen_ok(
        "package t:p@1.0.0;\n\
         interface svc {\n\
           resource r;\n\
           record box { item: borrow<r>, blob: list<u8>, n: f32, items: list<borrow<r>>, maybe: option<borrow<r>> }\n\
           variant slot { filled(borrow<r>), empty }\n\
           use-it: func(b: box, s: slot);\n\
         }\n",
    );
    assert!(
        out.contains("blob: (&(b).blob).clone()"),
        "list<u8> 应克隆出 Vec，而不是对临时值取引用：\n{out}"
    );
    assert!(out.contains("n: *(&(b).n)"), "f32 应解引用：\n{out}");
    assert!(
        out.contains("(&(b).items).iter()"),
        "嵌套 list 的方法调用要包住引用：\n{out}"
    );
    assert!(
        out.contains("(&(b).maybe).as_ref()"),
        "嵌套 option 的方法调用要包住引用：\n{out}"
    );
    assert!(
        out.contains(
            "Slot::Filled(__p0) => __SerSlot::Filled(::zpf_sdk::contract::Borrowed(__p0))"
        ),
        "variant 的 borrow 载荷应包成 Borrowed：\n{out}"
    );
}

#[test]
fn 流函数的非流参数带句柄时客户端照常生成() {
    let text =
        "package t:p@1.0.0;\ninterface svc {\n  resource r;\n  f: func(s: borrow<r>) -> stream<u8>;\n}\n";
    let dir = tempdir();
    let file = dir.join("contract.wit");
    std::fs::write(&file, text).unwrap();
    let client = generate(&Options {
        side: Side::Client,
        ..opts(file.clone())
    })
    .unwrap_or_else(|e| panic!("客户端应生成带句柄的打开请求：{e}"));
    assert!(client.contains("::zpf_sdk::contract::open::<"), "{client}");
    assert!(client.contains("Borrowed"), "{client}");
    let server = generate(&Options {
        side: Side::Server,
        ..opts(file)
    })
    .unwrap();
    assert!(server.contains("pub const INTERFACE:"));
    assert!(
        server.contains("fn dispatch_stream"),
        "带句柄的非流参数仍应生成服务端流分发：\n{server}"
    );
    assert!(
        server.contains("::zpf_sdk::contract::decode_args"),
        "入站句柄走 decode_args：\n{server}"
    );
    assert!(!server.contains("SvcClient"));
}

#[test]
fn 本地对象的流方法直接调用_trait() {
    let out = gen_ok(
        "package t:p@1.0.0;\n\
         interface svc {\n\
           resource r {\n\
             watch: func(n: u32) -> stream<u8>;\n\
             watch-result: func() -> result<stream<string>, string>;\n\
             upload: func(input: stream<u8>) -> u32;\n\
             chat: func(input: stream<u8>) -> stream<string>;\n\
             chat-result: func(input: stream<u8>) -> result<stream<string>, string>;\n\
           }\n\
         }\n",
    );
    assert!(
        out.contains("object.watch("),
        "本地流方法应调用 trait：\n{out}"
    );
    assert!(out.contains("object.watch_result("), "{out}");
    assert!(out.contains("object.upload("), "{out}");
    assert!(out.contains("object.chat("), "{out}");
    assert!(out.contains("object.chat_result("), "{out}");
    assert!(!out.contains("本地对象的流方法不能从代理发起"), "{out}");
    // 双向 result<stream> 的客户端返回值仍是 PendingReceiver，不改签名。
    assert!(
        out.contains("::zpf_sdk::contract::PendingReceiver<"),
        "{out}"
    );
    assert!(
        out.contains("::zpf_sdk::contract::open_duplex_result::<"),
        "{out}"
    );
}

#[test]
fn 本地对象的_borrow_参数直接调用_trait() {
    let out = gen_ok(
        "package t:p@1.0.0;\n\
         interface svc {\n\
           resource r {\n\
             peek: func(s: borrow<r>) -> u32;\n\
             nested: func(items: list<borrow<r>>, boxed: box);\n\
           }\n\
           record box { item: borrow<r> }\n\
         }\n",
    );
    assert!(
        out.contains("borrowed_proxy"),
        "borrow 应建成不释放调用方句柄的代理：\n{out}"
    );
    assert!(out.contains("object.peek("), "{out}");
    assert!(out.contains("object.nested("), "{out}");
    assert!(!out.contains("引用还原不成拥有的资源"), "{out}");
}

#[test]
fn 类型别名上的本地转发调用资源类型而非别名() {
    let out = gen_ok(
        "package t:p@1.0.0;\n\
         interface svc {\n\
           resource session {\n\
             peek: func(s: sess, h: holder);\n\
           }\n\
           type sess = borrow<session>;\n\
           record holder { item: sess }\n\
         }\n",
    );
    assert!(
        out.contains("Session::borrowed_proxy(s)"),
        "参数别名应调用资源类型：\n{out}"
    );
    assert!(
        out.contains("Session::borrowed_proxy(&(h).item)"),
        "记录字段的别名应调用资源类型：\n{out}"
    );
    assert!(
        !out.contains("Sess::borrowed_proxy"),
        "类型别名没有 borrowed_proxy：\n{out}"
    );
}

#[test]
fn 同一记录里的_own_与_borrow_在本地路径上所有权不同() {
    let out = gen_ok(
        "package t:p@1.0.0;\n\
         interface svc {\n\
           resource session {\n\
             take: func(p: pack);\n\
           }\n\
           record pack {\n\
             kept: borrow<session>,\n\
             owned: own<session>,\n\
           }\n\
         }\n",
    );
    assert!(
        out.contains("Session::borrowed_proxy(&(p).kept)"),
        "borrow 字段应是观察代理：\n{out}"
    );
    assert!(
        out.contains(
            "::zpf_sdk::contract::LocalTransfer::stage(__tx, <Session as ::zpf_sdk::contract::AsResource>::as_resource(&(p).owned))"
        ),
        "own 字段应预备转移，提交留给事务：\n{out}"
    );
    assert!(
        !out.contains("transferred_proxy(&(p).owned)"),
        "own 字段不能在 ? 链里调用 transferred_proxy：\n{out}"
    );
    assert!(
        !out.contains("Session::borrowed_proxy(&(p).owned)"),
        "own 字段不能建成不释放的观察代理：\n{out}"
    );
}

#[test]
fn 本地重建用事务提交_own_而不是在问号链里调用_transferred_proxy() {
    let out = gen_ok(
        "package t:p@1.0.0;\n\
         interface svc {\n\
           resource session {\n\
             take: func(p: pack);\n\
           }\n\
           record pack {\n\
             kept: borrow<session>,\n\
             first: own<session>,\n\
             second: own<session>,\n\
           }\n\
         }\n",
    );
    let call = out.find("object.take(").expect("本地调用 object.take");
    let start = out[..call].rfind("as_local").expect("本地分支");
    let local = &out[start..call];
    assert!(
        local.contains("::zpf_sdk::contract::LocalTransfer::build"),
        "整棵本地参数树应包在事务里：\n{local}"
    );
    assert!(
        local.contains("::zpf_sdk::contract::LocalTransfer::stage"),
        "own 字段应预备转移，而不是立刻提交：\n{local}"
    );
    assert!(
        local.contains("Session::borrowed_proxy(&(p).kept)"),
        "borrow 字段仍是观察代理：\n{local}"
    );
    assert!(
        !local.contains("transferred_proxy"),
        "本地重建不能在 ? 链里调用 transferred_proxy：\n{local}"
    );
}

fn 注入名冲突(wit_body: &str, path: &str, rust_name: &str) {
    let e = gen_err(&format!(
        "package t:p@1.0.0;\ninterface svc {{\n{wit_body}\n}}\n"
    ));
    assert_err(&e, path, rust_name);
    assert!(
        e.message.contains("重名") || e.message.contains("冲突") || e.message.contains("已有"),
        "应为中文的重名原因：{e}"
    );
}

#[test]
fn 函数名_lookup_与客户端方法冲突() {
    注入名冲突("lookup: func();", "svc.lookup", "lookup");
}

#[test]
fn 函数名_with_service_与客户端方法冲突() {
    注入名冲突("with-service: func();", "svc.with-service", "with_service");
}

#[test]
fn 资源方法名_service_与代理方法冲突() {
    注入名冲突(
        "resource r { service: func(); }",
        "svc.r.service",
        "service",
    );
}

#[test]
fn 资源方法名_local_与代理方法冲突() {
    注入名冲突("resource r { local: func(); }", "svc.r.local", "local");
}

#[test]
fn 资源方法名_handle_与代理方法冲突() {
    注入名冲突("resource r { handle: func(); }", "svc.r.handle", "handle");
}

#[test]
fn 资源方法名_on_release_与_trait_方法冲突() {
    注入名冲突(
        "resource r { on-release: func(); }",
        "svc.r.on-release",
        "on_release",
    );
}

#[test]
fn 资源方法名_borrowed_proxy_与代理方法冲突() {
    注入名冲突(
        "resource r { borrowed-proxy: func(); }",
        "svc.r.borrowed-proxy",
        "borrowed_proxy",
    );
}

#[test]
fn 资源方法名_transferred_proxy_与代理方法冲突() {
    注入名冲突(
        "resource r { transferred-proxy: func(); }",
        "svc.r.transferred-proxy",
        "transferred_proxy",
    );
}

#[test]
fn 资源方法名_as_resource_与代理方法冲突() {
    注入名冲突(
        "resource r { as-resource: func(); }",
        "svc.r.as-resource",
        "as_resource",
    );
}

#[test]
fn 函数名_dispatch_与服务端方法冲突() {
    注入名冲突("dispatch: func();", "svc.dispatch", "dispatch");
}

#[test]
fn 函数名_dispatch_stream_与服务端方法冲突() {
    注入名冲突(
        "dispatch-stream: func();",
        "svc.dispatch-stream",
        "dispatch_stream",
    );
}

#[test]
fn 函数名_serve_svc_与_serve_函数冲突() {
    注入名冲突("serve-svc: func();", "svc.serve-svc", "serve_svc");
}

#[test]
fn 接口_trait_与同名类型冲突_客户端仍可生成() {
    let text = "package t:p@1.0.0;\ninterface svc {\n  record svc { n: u32 }\n  ping: func();\n}\n";
    let e = gen_err(text);
    assert_err(&e, "svc", "Svc");
    assert!(
        e.message.contains("冲突") || e.message.contains("重名"),
        "{e}"
    );
    let dir = tempdir();
    let file = dir.join("contract.wit");
    std::fs::write(&file, text).unwrap();
    let client = generate(&Options {
        side: Side::Client,
        ..opts(file)
    })
    .unwrap_or_else(|err| panic!("客户端不生成接口 trait，同名类型应仍可生成：{err}"));
    assert!(client.contains("struct SvcClient"));
    assert!(!client.contains("trait Svc:"));
}

#[test]
fn 服务端生成接口_trait_资源_trait_与全部分发() {
    let out = generate(&Options {
        contract: fixture("client"),
        package: None,
        side: Side::Server,
    })
    .unwrap();
    assert_server_dispatch(&out);
    let chat = section_after(&out, "pub mod chat {");
    assert!(
        chat.contains("async fn session_new(&self, options: SessionOptions)"),
        "构造函数在接口 trait 上：\n{chat}"
    );
    assert!(
        chat.contains("async fn session_open_default(&self)"),
        "静态函数在接口 trait 上：\n{chat}"
    );
    assert!(
        chat.contains(
            "async fn watch(&self, filter: ::std::string::String, out: ::zpf_sdk::contract::TypedSender<::std::string::String>)"
        ),
        "返回 stream 的方法带 TypedSender：\n{chat}"
    );
    assert!(
        chat.contains(
            "async fn watch_result(&self, filter: ::std::string::String, out: ::zpf_sdk::contract::TypedSender<::std::string::String>) -> ::zpf_sdk::Result<::std::result::Result<(), ::std::string::String>>"
        ),
        "result<stream> 返回 Result<Result<(), E>>：\n{chat}"
    );
    assert!(
        chat.contains(
            "async fn upload(&self, name: ::std::string::String, input: ::zpf_sdk::contract::TypedReceiver<u8>) -> ::zpf_sdk::Result<::std::string::String>"
        ),
        "客户端流的返回值是最后一帧的类型：\n{chat}"
    );
    assert!(
        chat.contains(
            "async fn upload_result(&self, name: ::std::string::String, input: ::zpf_sdk::contract::TypedReceiver<u8>) -> ::zpf_sdk::Result<::zpf_codec::WitResult<u32, ::std::string::String>>"
        ),
        "{chat}"
    );
    assert!(
        chat.contains(
            "async fn duplex(&self, name: ::std::string::String, input: ::zpf_sdk::contract::TypedReceiver<u8>, out: ::zpf_sdk::contract::TypedSender<::std::string::String>)"
        ),
        "{chat}"
    );
    assert!(chat.contains("async fn duplex_result("), "{chat}");
    assert!(
        chat.contains("::zpf_sdk::contract::result_stream::<"),
        "result<stream> 走首帧收尾器：\n{chat}"
    );
    assert!(
        chat.contains("::zpf_sdk::contract::finish_with_value("),
        "客户端流的返回值作为最后一帧：\n{chat}"
    );
    assert!(
        chat.contains("objects.get("),
        "对象方法应按 token 取对象：\n{chat}"
    );
    assert!(
        chat.contains("downcast::<dyn SessionResource>"),
        "调用期间使用克隆出的 Arc：\n{chat}"
    );
    assert!(
        chat.contains("\"session.send\""),
        "对象方法的内核名是 resource.method：\n{chat}"
    );
    assert!(
        chat.contains("\"session.new\""),
        "构造函数打在接口上：\n{chat}"
    );
    assert!(
        !chat.contains("register_anonymous"),
        "本地对象登记走 ObjectTable / reply_with，不在生成代码里再写一套：\n{chat}"
    );
}

#[test]
fn 两侧都生成时客户端与服务端同时存在() {
    let out = generate(&Options {
        contract: fixture("client"),
        package: None,
        side: Side::Both,
    })
    .unwrap();
    assert!(out.contains("pub struct ChatClient"));
    assert_server_dispatch(&out);
    let client = generate(&Options {
        contract: fixture("client"),
        package: None,
        side: Side::Client,
    })
    .unwrap();
    assert!(!client.contains("fn serve_chat"));
    assert!(!client.contains("struct ChatServer"));
    assert!(!client.contains("trait Chat:"));
}

#[test]
fn types_接口不生成服务端() {
    let out = generate(&Options {
        side: Side::Server,
        ..opts(fixture("types-only"))
    })
    .unwrap();
    let types = section_after(&out, "pub mod types {");
    let catalog_at = types.find("pub mod catalog").unwrap_or(types.len());
    let types = &types[..catalog_at];
    assert!(
        !types.contains("fn serve_"),
        "types 接口只生成类型：\n{types}"
    );
    assert!(!types.contains("trait Types"));
}

/// 服务端输出里必须出现的分发形状。
fn assert_server_dispatch(out: &str) {
    assert!(out.contains("pub trait Chat:"), "应生成接口 trait：\n{out}");
    assert!(
        out.contains("pub trait SessionResource:"),
        "应生成资源 trait：\n{out}"
    );
    assert!(
        out.contains("async fn on_release(&self) {}"),
        "资源 trait 含 on_release：\n{out}"
    );
    assert!(
        out.contains("pub fn serve_chat<T: Chat>"),
        "应生成 serve_chat：\n{out}"
    );
    assert!(
        out.contains("pub struct ChatServer<T>"),
        "应生成 ChatServer：\n{out}"
    );
    assert!(
        out.contains("objects: ::zpf_sdk::contract::ObjectTable"),
        "对象表使用 SDK 的 ObjectTable：\n{out}"
    );
    assert!(
        out.contains("pub async fn dispatch(&self, mut call: ::zpf_sdk::Call)"),
        "应生成一元分发：\n{out}"
    );
    assert!(
        out.contains(
            "pub async fn dispatch_stream(&self, mut call: ::zpf_sdk::Call, end: ::zpf_sdk::StreamEnd)"
        ),
        "应生成流分发：\n{out}"
    );
    assert!(
        out.contains("\"$release\"") && out.contains("object_id != 0"),
        "$release 只处理非零 object_id：\n{out}"
    );
    assert!(out.contains("对象不存在"), "{out}");
    assert!(out.contains("方法不存在:"), "{out}");
    assert!(
        out.contains("LogLevel::Debug"),
        "不存在的 token 应记 debug：\n{out}"
    );
    assert!(
        out.contains("::zpf_sdk::contract::reply_with("),
        "应答里的本地对象经 reply_with 登记，失败由运行时回滚：\n{out}"
    );
    assert!(
        out.contains("::zpf_sdk::contract::decode_args"),
        "解码失败应由 decode_args 映射为 InvalidArgument：\n{out}"
    );
    assert!(
        out.contains("ctx.object_table()"),
        "服务端应使用宿主上下文上的那一张对象表：\n{out}"
    );
    assert!(
        !out.contains("ObjectTable::new("),
        "不能每个 serve_* 各自 new 一张从 1 编号的表：\n{out}"
    );
    assert!(
        out.contains("obj.release().await"),
        "$release 应调用对象自己的 on_release，而不是只认识本接口的资源：\n{out}"
    );
    assert!(
        !out.contains("fn release_object"),
        "按本接口资源名匹配会漏掉别的接口返回的 own：\n{out}"
    );
}

#[test]
fn 两个接口的服务端共用一张对象表() {
    let out = gen_ok(
        "package t:two@1.0.0;\n\
         interface alpha {\n\
           resource item {\n\
             ping: func() -> u32;\n\
           }\n\
           make: func() -> own<item>;\n\
         }\n\
         interface beta {\n\
           use alpha.{item};\n\
           mint: func() -> own<item>;\n\
         }\n",
    );
    let alpha = out.matches("ctx.object_table()").count();
    assert!(
        alpha >= 2,
        "alpha 与 beta 的 serve_* 都应取宿主上的同一张表：\n{out}"
    );
    assert!(
        !out.contains("ObjectTable::new("),
        "不能各自从 1 编号：\n{out}"
    );
    assert!(
        out.contains("fn serve_alpha") && out.contains("fn serve_beta"),
        "{out}"
    );
    assert!(
        out.contains("obj.release().await"),
        "没有声明 item 的 beta 也要能跑 item 的 on_release：\n{out}"
    );
    assert!(
        out.contains("\"item.ping\""),
        "item 的方法仍按共享表里的对象分发：\n{out}"
    );
    assert!(
        out.contains("Resource::local_with_release(\"item\""),
        "item 的 on_release 要在 local 时放进回调，beta 返回它时也能释放：\n{out}"
    );
}

// ───────────────────────────── ADR-015 开放变体 ─────────────────────────────

#[test]
fn 开放类型生成_non_exhaustive_与_unknown_兜底() {
    let out = gen_ok(
        "package t:open@1.0.0;\n\
         interface feed {\n\
           resource cursor {\n\
             step: func() -> u32;\n\
           }\n\
           /// @open\n\
           variant event {\n\
             text(string),\n\
             done,\n\
           }\n\
           /// 只有单元分支的开放 variant\n\
           /// @open\n\
           variant only-unit {\n\
             idle,\n\
           }\n\
           /// 只有载荷分支且含 borrow 的开放 variant\n\
           /// @open\n\
           variant borrowed-op {\n\
             peek(borrow<cursor>),\n\
           }\n\
           /// @open\n\
           enum stage {\n\
             init,\n\
             ready,\n\
           }\n\
           /// @open\n\
           flags caps {\n\
             read,\n\
             write,\n\
           }\n\
           variant closed-decision {\n\
             allow,\n\
             deny,\n\
           }\n\
           apply: func(op: borrowed-op, s: stage, c: caps) -> event;\n\
         }\n",
    );

    assert!(
        out.contains("#[non_exhaustive]\n        pub enum Event {"),
        "{out}"
    );
    assert!(
        out.contains("Unknown(::zpf_codec::serde_support::UnknownCase),"),
        "{out}"
    );
    assert!(
        out.contains("只用于接收与透传，业务代码不应主动构造"),
        "{out}"
    );
    assert!(
        out.contains("impl ::zpf_codec::serde_support::OpenVariant for Event"),
        "{out}"
    );
    assert!(
        out.contains("impl ::zpf_codec::serde_support::OpenVariant for OnlyUnit"),
        "{out}"
    );
    assert!(
        out.contains("#[non_exhaustive]\n        pub enum Stage {")
            && out.contains("Unknown(::std::string::String),"),
        "{out}"
    );
    assert!(
        out.contains("pub fn unknown(&self) -> &[::std::string::String]"),
        "{out}"
    );
    assert!(
        out.contains("enum __SerBorrowedOp<'a>")
            && out.contains("Unknown(&'a ::zpf_codec::serde_support::UnknownCase),"),
        "含 borrow 的开放 variant 借用序列化类型也应带 Unknown 分支：\n{out}"
    );
    assert!(
        out.contains(
            "#[derive(Debug, Clone, PartialEq, __serde::Serialize, __serde::Deserialize)]\n        #[serde(crate = \"::zpf_codec::serde\")]\n        pub enum ClosedDecision {"
        ),
        "未标注 @open 的封闭类型生成结果应保持不变：\n{out}"
    );
}

#[test]
fn 开放类型分支与_unknown_保留名冲突时报错() {
    let e = gen_err(
        "package t:open@1.0.0;\n\
         interface i {\n\
           /// @open\n\
           variant v { ok, unknown }\n\
         }\n",
    );
    assert_err(&e, "i.v.unknown", "Unknown");

    let e = gen_err(
        "package t:open@1.0.0;\n\
         interface i {\n\
           /// @open\n\
           enum e { ok, unknown }\n\
         }\n",
    );
    assert_err(&e, "i.e.unknown", "Unknown");
}
