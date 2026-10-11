//! 可编译性：把生成的代码放进一个独立的临时 crate，只依赖 `zpf-codec`（`default-features = false`，
//! 即使用者的真实依赖形态），用 `cargo check --offline` 编译，并以 `#![deny(warnings)]` 确认
//! 模块级 `#[allow(...)]` 足以压住生成代码的告警。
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
    // 只编译类型与常量。客户端会引用 zpf-sdk，真实编译留到 B5。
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
