//! 可编译性：把生成的代码放进一个独立的临时 crate，用 `cargo check --offline` 编译，并以
//! `#![deny(warnings)]` 确认模块级 `#[allow(...)]` 足以压住生成代码的告警。
//!
//! 类型侧只依赖 `zpf-codec`（`default-features = false`）。客户端侧再依赖 `zpf-sdk`
//! （`contract` 特性，默认开启），`zpf-codec` 同样 `default-features = false`。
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
    // 只编译类型与常量。客户端由 `生成的客户端能通过_cargo_check` 编译。
    let generated = generate(&Options {
        contract: Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/contracts/types-only"),
        package: None,
        side: Side::Server,
    })
    .unwrap();

    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("zpf-bindgen-compile-check");
    std::fs::create_dir_all(dir.join("src")).unwrap();
    let codec = root.join("crates/zpf-codec");
    std::fs::write(
        dir.join("Cargo.toml"),
        format!(
            "[package]\nname = \"zpf-bindgen-compile-check\"\nversion = \"0.0.0\"\nedition = \"2021\"\npublish = false\n\n\
             # 独立于本仓库的工作区\n[workspace]\n\n\
             [dependencies]\nzpf-codec = {{ path = {:?}, default-features = false }}\n",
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
        "生成的代码在只依赖 zpf-codec（default-features = false）时编译失败：\n{}",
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
