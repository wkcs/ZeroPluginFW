//! 可编译性：把生成的代码放进一个独立的临时 crate，用 `cargo check --offline` 编译，并以
//! `#![deny(warnings)]` 确认模块级 `#[allow(...)]` 足以压住生成代码的告警。
//!
//! 类型侧依赖 `zpf-codec`（`default-features = false`）与 `zpf-sdk`（catalog 的服务端）。
//! 客户端与服务端侧同样依赖这两样，`zpf-codec` 保持 `default-features = false`。
//!
//! 临时 crate 放在 `CARGO_TARGET_TMPDIR` 下（跨次运行复用编译缓存），复制工作区的 `Cargo.lock`
//! 以固定依赖版本。找不到 cargo、或离线状态下依赖不全时**明确跳过**并打印原因；编译失败则测试失败。

use std::path::{Path, PathBuf};
use std::process::Command;

use zpf_bindgen::{generate, Options, Side};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("crates/zpf-bindgen 位于工作区根目录下两层")
        .to_path_buf()
}

fn cargo() -> Command {
    let mut cmd = Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()));
    // 外层 cargo 传下来的目标目录与构建参数不能影响临时 crate
    cmd.env_remove("CARGO_TARGET_DIR")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("CARGO_BUILD_RUSTFLAGS");
    cmd
}

fn skip(reason: &str) {
    eprintln!("跳过 compile_check：{reason}");
    println!("跳过 compile_check：{reason}");
}

#[test]
fn 生成的类型在只开_serde_路径时能编译() {
    match cargo().arg("--version").output() {
        Ok(o) if o.status.success() => {}
        Ok(o) => {
            return skip(&format!(
                "`cargo --version` 失败：{}",
                String::from_utf8_lossy(&o.stderr)
            ))
        }
        Err(e) => return skip(&format!("找不到 cargo：{e}")),
    }

    let root = workspace_root();
    // 只编译类型、常量，以及 catalog 的服务端（不含客户端）。
    let generated = generate(&Options {
        contract: Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/contracts/types-only"),
        package: None,
        side: Side::Server,
    })
    .unwrap();

    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("zpf-bindgen-compile-check");
    std::fs::create_dir_all(dir.join("src")).unwrap();
    let codec = root.join("crates/zpf-codec");
    let sdk = root.join("crates/zpf-sdk");
    std::fs::write(
        dir.join("Cargo.toml"),
        format!(
            "[package]\nname = \"zpf-bindgen-compile-check\"\nversion = \"0.0.0\"\nedition = \"2021\"\npublish = false\n\n\
             # 独立于本仓库的工作区\n[workspace]\n\n\
             [dependencies]\n\
             zpf-sdk = {{ path = {:?}, features = [\"contract\"] }}\n\
             zpf-codec = {{ path = {:?}, default-features = false }}\n",
            sdk.display().to_string(),
            codec.display().to_string()
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("src/lib.rs"),
        "#![deny(warnings)]\n\npub mod bindings {\n    include!(\"bindings.rs\");\n}\n\n\
         /// 使用几个生成的类型，确认它们在使用者的 crate 里可用。\n\
         pub fn roundtrip() -> bool {\n    \
             use bindings::zpf_demo::types::{Perms, Shape};\n    \
             let v = (Shape::Nothing, Perms::READ | Perms::WRITE);\n    \
             let bytes = ::zpf_codec::serde_support::to_vec(&v).unwrap();\n    \
             ::zpf_codec::serde_support::from_slice::<(Shape, Perms)>(&bytes).unwrap() == v\n}\n",
    )
    .unwrap();
    std::fs::write(dir.join("src/bindings.rs"), &generated).unwrap();
    std::fs::copy(root.join("Cargo.lock"), dir.join("Cargo.lock")).unwrap();

    let target = dir.join("target");
    let fetch = cargo()
        .args(["fetch", "--offline"])
        .current_dir(&dir)
        .output()
        .unwrap();
    if !fetch.status.success() {
        return skip(&format!(
            "离线状态下依赖不全（`cargo fetch --offline` 失败）：{}",
            String::from_utf8_lossy(&fetch.stderr)
        ));
    }

    let check = cargo()
        .args(["check", "--offline", "--quiet"])
        .env("CARGO_TARGET_DIR", &target)
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        check.status.success(),
        "生成的类型与 catalog 服务端在依赖 zpf-sdk 与 zpf-codec（default-features = false）时编译失败：\n{}",
        String::from_utf8_lossy(&check.stderr)
    );

    // 依赖闭包里不应出现 zpf-contract 与 wit-parser
    let tree = cargo()
        .args(["tree", "--offline", "-e", "normal", "--prefix", "none"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        tree.status.success(),
        "{}",
        String::from_utf8_lossy(&tree.stderr)
    );
    let tree = String::from_utf8_lossy(&tree.stdout);
    assert!(
        !tree.contains("zpf-contract") && !tree.contains("wit-parser"),
        "生成代码的依赖闭包不应含 zpf-contract / wit-parser：\n{tree}"
    );
}

#[test]
fn 生成的客户端能通过_cargo_check() {
    match cargo().arg("--version").output() {
        Ok(o) if o.status.success() => {}
        Ok(o) => {
            return skip(&format!(
                "`cargo --version` 失败：{}",
                String::from_utf8_lossy(&o.stderr)
            ))
        }
        Err(e) => return skip(&format!("找不到 cargo：{e}")),
    }

    let root = workspace_root();
    // 用生成器的当前输出，而不是只比较快照文本。资源代理的 `as_resource` 必须能类型检查。
    let generated = generate(&Options {
        contract: Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/contracts/client"),
        package: None,
        side: Side::Client,
    })
    .unwrap();
    // 夹具快照没有「记录里的 own」。这条契约会生成 LocalTransfer::stage 的完全限定调用。
    let local_wit = Path::new(env!("CARGO_TARGET_TMPDIR")).join("zpf-bindgen-client-local.wit");
    std::fs::write(
        &local_wit,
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
    )
    .unwrap();
    let local = generate(&Options {
        contract: local_wit,
        package: None,
        side: Side::Client,
    })
    .unwrap();

    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("zpf-bindgen-client-compile");
    std::fs::create_dir_all(dir.join("src")).unwrap();
    let codec = root.join("crates/zpf-codec");
    let sdk = root.join("crates/zpf-sdk");
    std::fs::write(
        dir.join("Cargo.toml"),
        format!(
            "[package]\nname = \"zpf-bindgen-client-compile\"\nversion = \"0.0.0\"\nedition = \"2021\"\npublish = false\n\n\
             # 独立于本仓库的工作区\n[workspace]\n\n\
             [dependencies]\n\
             zpf-sdk = {{ path = {:?}, features = [\"contract\"] }}\n\
             zpf-codec = {{ path = {:?}, default-features = false }}\n",
            sdk.display().to_string(),
            codec.display().to_string(),
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("src/lib.rs"),
        "#![deny(warnings)]\n\n\
         pub mod bindings {\n    include!(\"bindings.rs\");\n}\n\n\
         pub mod local_own {\n    include!(\"local_own.rs\");\n}\n",
    )
    .unwrap();
    std::fs::write(dir.join("src/bindings.rs"), &generated).unwrap();
    std::fs::write(dir.join("src/local_own.rs"), &local).unwrap();
    std::fs::copy(root.join("Cargo.lock"), dir.join("Cargo.lock")).unwrap();

    let target = dir.join("target");
    let fetch = cargo()
        .args(["fetch", "--offline"])
        .current_dir(&dir)
        .output()
        .unwrap();
    if !fetch.status.success() {
        return skip(&format!(
            "离线状态下依赖不全（`cargo fetch --offline` 失败）：{}",
            String::from_utf8_lossy(&fetch.stderr)
        ));
    }

    let check = cargo()
        .args(["check", "--offline", "--quiet"])
        .env("CARGO_TARGET_DIR", &target)
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        check.status.success(),
        "生成的客户端在依赖 zpf-sdk 与 zpf-codec（default-features = false）时编译失败：\n{}",
        String::from_utf8_lossy(&check.stderr)
    );
}

#[test]
fn 生成的服务端能通过_cargo_check() {
    match cargo().arg("--version").output() {
        Ok(o) if o.status.success() => {}
        Ok(o) => {
            return skip(&format!(
                "`cargo --version` 失败：{}",
                String::from_utf8_lossy(&o.stderr)
            ))
        }
        Err(e) => return skip(&format!("找不到 cargo：{e}")),
    }

    let root = workspace_root();
    let contract = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/contracts/client");
    let server = generate(&Options {
        contract: contract.clone(),
        package: None,
        side: Side::Server,
    })
    .unwrap();
    let both = generate(&Options {
        contract,
        package: None,
        side: Side::Both,
    })
    .unwrap();

    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("zpf-bindgen-server-compile");
    std::fs::create_dir_all(dir.join("src")).unwrap();
    let codec = root.join("crates/zpf-codec");
    let sdk = root.join("crates/zpf-sdk");
    std::fs::write(
        dir.join("Cargo.toml"),
        format!(
            "[package]\nname = \"zpf-bindgen-server-compile\"\nversion = \"0.0.0\"\nedition = \"2021\"\npublish = false\n\n\
             # 独立于本仓库的工作区\n[workspace]\n\n\
             [dependencies]\n\
             zpf-sdk = {{ path = {:?}, features = [\"contract\"] }}\n\
             zpf-codec = {{ path = {:?}, default-features = false }}\n",
            sdk.display().to_string(),
            codec.display().to_string(),
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("src/lib.rs"),
        "#![deny(warnings)]\n\n\
         pub mod server_bindings {\n    include!(\"server.rs\");\n}\n\n\
         pub mod both_bindings {\n    include!(\"both.rs\");\n}\n\n\
         use server_bindings::zpf_session::chat::{\n    \
             serve_chat, BorrowBox, Chat, ChatServer, Holder, Session, SessionOptions, SessionResource,\n\
         };\n\
         use ::zpf_codec::WitResult;\n\
         use ::zpf_sdk::contract::{TypedReceiver, TypedSender};\n\
         use ::zpf_sdk::{Call, HostContext, Reply, Result, StreamEnd};\n\n\
         struct Sess;\n\n\
         #[::zpf_sdk::async_trait]\n\
         impl SessionResource for Sess {\n    \
             async fn send(&self, _msg: ::std::string::String, _out: TypedSender<::std::string::String>) -> Result<()> {\n        \
                 Ok(())\n    \
             }\n    \
             async fn close(&self) -> Result<()> {\n        \
                 Ok(())\n    \
             }\n\
         }\n\n\
         pub struct Imp;\n\n\
         #[::zpf_sdk::async_trait]\n\
         impl Chat for Imp {\n    \
             async fn session_new(&self, _options: SessionOptions) -> Result<Session> {\n        \
                 Ok(Session::local(Sess))\n    \
             }\n    \
             async fn session_open_default(&self) -> Result<Session> {\n        \
                 Ok(Session::local(Sess))\n    \
             }\n    \
             async fn complete(&self, req: ::std::string::String) -> Result<WitResult<::std::string::String, ::std::string::String>> {\n        \
                 Ok(WitResult::Ok(req))\n    \
             }\n    \
             async fn ping(&self) -> Result<()> {\n        \
                 Ok(())\n    \
             }\n    \
             async fn watch(&self, _filter: ::std::string::String, _out: TypedSender<::std::string::String>) -> Result<()> {\n        \
                 Ok(())\n    \
             }\n    \
             async fn watch_result(\n        \
                 &self,\n        \
                 _filter: ::std::string::String,\n        \
                 _out: TypedSender<::std::string::String>,\n    \
             ) -> Result<::std::result::Result<(), ::std::string::String>> {\n        \
                 Ok(Ok(()))\n    \
             }\n    \
             async fn upload(&self, name: ::std::string::String, _input: TypedReceiver<u8>) -> Result<::std::string::String> {\n        \
                 Ok(name)\n    \
             }\n    \
             async fn upload_result(\n        \
                 &self,\n        \
                 _name: ::std::string::String,\n        \
                 _input: TypedReceiver<u8>,\n    \
             ) -> Result<WitResult<u32, ::std::string::String>> {\n        \
                 Ok(WitResult::Ok(1))\n    \
             }\n    \
             async fn duplex(\n        \
                 &self,\n        \
                 _name: ::std::string::String,\n        \
                 _input: TypedReceiver<u8>,\n        \
                 _out: TypedSender<::std::string::String>,\n    \
             ) -> Result<()> {\n        \
                 Ok(())\n    \
             }\n    \
             async fn duplex_result(\n        \
                 &self,\n        \
                 _name: ::std::string::String,\n        \
                 _input: TypedReceiver<u8>,\n        \
                 _out: TypedSender<::std::string::String>,\n    \
             ) -> Result<::std::result::Result<(), ::std::string::String>> {\n        \
                 Ok(Ok(()))\n    \
             }\n    \
             async fn take(&self, s: Session) -> Result<Session> {\n        \
                 Ok(s)\n    \
             }\n    \
             async fn peek(&self, _s: Session) -> Result<u32> {\n        \
                 Ok(0)\n    \
             }\n    \
             async fn nested_own(&self, _h: Holder) -> Result<::std::vec::Vec<Session>> {\n        \
                 Ok(::std::vec::Vec::new())\n    \
             }\n    \
             async fn nested_borrow(\n        \
                 &self,\n        \
                 _items: ::std::vec::Vec<Session>,\n        \
                 _maybe: ::std::option::Option<Session>,\n        \
                 _pair: (Session, u32),\n        \
                 _outcome: WitResult<Session, ::std::string::String>,\n        \
                 _boxed: BorrowBox,\n    \
             ) -> Result<()> {\n        \
                 Ok(())\n    \
             }\n    \
             async fn keyed(&self, _a_key_of_exactly_24_char: u8, _an_exactly_23_chars_key: u8, _id: u32) -> Result<()> {\n        \
                 Ok(())\n    \
             }\n\
         }\n\n\
         /// 提供者在 `init` 里登记，在 `invoke` / `open_stream` 里转发。\n\
         pub fn install(ctx: &HostContext) -> ChatServer<Imp> {\n    \
             let _attrs = server_bindings::zpf_session::chat::register_attributes();\n    \
             serve_chat(ctx, Imp)\n\
         }\n\n\
         pub async fn on_invoke(server: &ChatServer<Imp>, call: Call) -> Result<Reply> {\n    \
             server.dispatch(call).await\n\
         }\n\n\
         pub async fn on_stream(server: &ChatServer<Imp>, call: Call, end: StreamEnd) -> Result<()> {\n    \
             server.dispatch_stream(call, end).await\n\
         }\n",
    )
    .unwrap();
    std::fs::write(dir.join("src/server.rs"), &server).unwrap();
    std::fs::write(dir.join("src/both.rs"), &both).unwrap();
    std::fs::copy(root.join("Cargo.lock"), dir.join("Cargo.lock")).unwrap();

    let target = dir.join("target");
    let fetch = cargo()
        .args(["fetch", "--offline"])
        .current_dir(&dir)
        .output()
        .unwrap();
    if !fetch.status.success() {
        return skip(&format!(
            "离线状态下依赖不全（`cargo fetch --offline` 失败）：{}",
            String::from_utf8_lossy(&fetch.stderr)
        ));
    }

    let check = cargo()
        .args(["check", "--offline", "--quiet"])
        .env("CARGO_TARGET_DIR", &target)
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        check.status.success(),
        "生成的服务端在依赖 zpf-sdk 与 zpf-codec（default-features = false）时编译失败：\n{}",
        String::from_utf8_lossy(&check.stderr)
    );
}

#[test]
fn 两个接口在同一插件里能一起编译() {
    match cargo().arg("--version").output() {
        Ok(o) if o.status.success() => {}
        Ok(o) => {
            return skip(&format!(
                "`cargo --version` 失败：{}",
                String::from_utf8_lossy(&o.stderr)
            ))
        }
        Err(e) => return skip(&format!("找不到 cargo：{e}")),
    }

    let root = workspace_root();
    let wit = Path::new(env!("CARGO_TARGET_TMPDIR")).join("zpf-bindgen-two-ifaces.wit");
    std::fs::write(
        &wit,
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
    )
    .unwrap();
    let generated = generate(&Options {
        contract: wit,
        package: None,
        side: Side::Server,
    })
    .unwrap();

    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("zpf-bindgen-two-servers");
    std::fs::create_dir_all(dir.join("src")).unwrap();
    let codec = root.join("crates/zpf-codec");
    let sdk = root.join("crates/zpf-sdk");
    std::fs::write(
        dir.join("Cargo.toml"),
        format!(
            "[package]\nname = \"zpf-bindgen-two-servers\"\nversion = \"0.0.0\"\nedition = \"2021\"\npublish = false\n\n\
             # 独立于本仓库的工作区\n[workspace]\n\n\
             [dependencies]\n\
             zpf-sdk = {{ path = {:?}, features = [\"contract\"] }}\n\
             zpf-codec = {{ path = {:?}, default-features = false }}\n",
            sdk.display().to_string(),
            codec.display().to_string(),
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("src/lib.rs"),
        "#![deny(warnings)]\n\n\
         pub mod bindings {\n    include!(\"bindings.rs\");\n}\n\n\
         use bindings::t_two::alpha::{\n    \
             serve_alpha, Alpha, AlphaServer, Item, ItemResource,\n\
         };\n\
         use bindings::t_two::beta::{serve_beta, Beta, BetaServer};\n\
         use ::zpf_sdk::{Call, HostContext, Reply, Result};\n\n\
         struct Obj;\n\n\
         #[::zpf_sdk::async_trait]\n\
         impl ItemResource for Obj {\n    \
             async fn ping(&self) -> Result<u32> { Ok(1) }\n\
         }\n\n\
         pub struct Make;\n\n\
         #[::zpf_sdk::async_trait]\n\
         impl Alpha for Make {\n    \
             async fn make(&self) -> Result<Item> { Ok(Item::local(Obj)) }\n\
         }\n\n\
         pub struct Mint;\n\n\
         #[::zpf_sdk::async_trait]\n\
         impl Beta for Mint {\n    \
             async fn mint(&self) -> Result<Item> { Ok(Item::local(Obj)) }\n\
         }\n\n\
         /// 同一个上下文上的两个服务端。beta 返回 alpha 声明的 `item`。\n\
         pub fn install(ctx: &HostContext) -> (AlphaServer<Make>, BetaServer<Mint>) {\n    \
             (serve_alpha(ctx, Make), serve_beta(ctx, Mint))\n\
         }\n\n\
         pub async fn on_alpha(server: &AlphaServer<Make>, call: Call) -> Result<Reply> {\n    \
             server.dispatch(call).await\n\
         }\n\n\
         pub async fn on_beta(server: &BetaServer<Mint>, call: Call) -> Result<Reply> {\n    \
             server.dispatch(call).await\n\
         }\n",
    )
    .unwrap();
    std::fs::write(dir.join("src/bindings.rs"), &generated).unwrap();
    std::fs::copy(root.join("Cargo.lock"), dir.join("Cargo.lock")).unwrap();

    let target = dir.join("target");
    let fetch = cargo()
        .args(["fetch", "--offline"])
        .current_dir(&dir)
        .output()
        .unwrap();
    if !fetch.status.success() {
        return skip(&format!(
            "离线状态下依赖不全（`cargo fetch --offline` 失败）：{}",
            String::from_utf8_lossy(&fetch.stderr)
        ));
    }

    let check = cargo()
        .args(["check", "--offline", "--quiet"])
        .env("CARGO_TARGET_DIR", &target)
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        check.status.success(),
        "两个接口的服务端一起编译失败：\n{}",
        String::from_utf8_lossy(&check.stderr)
    );
}
