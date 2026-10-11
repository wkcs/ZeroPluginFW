//! 依赖闭包检查：关闭默认特性（不含 `dynamic`）时，`zpf-codec` 的普通依赖里不能出现
//! `zpf-contract` 与 `wit-parser`。bindgen 生成的代码以 `default-features = false` 依赖本 crate，
//! 这条检查保证插件不会因为生成代码而拖入 WIT 解析器。
//!
//! 通过 `cargo tree --offline` 计算闭包（只读 `Cargo.lock` 与本地缓存，不需要网络）。

use std::collections::BTreeSet;
use std::process::Command;

/// 运行 `cargo tree`，返回闭包里的 crate 名字；找不到 cargo 时返回 `None`（调用方打印原因后跳过）。
fn closure(package: &str, extra: &[&str]) -> Option<BTreeSet<String>> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let mut cmd = Command::new(&cargo);
    cmd.current_dir(env!("CARGO_MANIFEST_DIR")).args([
        "tree",
        "-p",
        package,
        "-e",
        "normal",
        "--prefix",
        "none",
        "--offline",
    ]);
    cmd.args(extra);
    let output = match cmd.output() {
        Ok(o) => o,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("跳过依赖闭包检查：找不到 cargo（{cargo}）：{e}");
            return None;
        }
        Err(e) => panic!("无法运行 {cargo} tree：{e}"),
    };
    assert!(
        output.status.success(),
        "cargo tree 失败：\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).expect("cargo tree 的输出是 UTF-8");
    Some(
        text.lines()
            .filter_map(|line| line.split_whitespace().next())
            .map(str::to_string)
            .collect(),
    )
}

#[test]
fn 关闭默认特性时不依赖_zpf_contract_与_wit_parser() {
    let Some(names) = closure("zpf-codec", &["--no-default-features"]) else {
        return;
    };
    // 防止输出为空（命令或解析出错）时误判为通过
    for expected in ["zpf-codec", "serde", "ciborium", "serde_bytes"] {
        assert!(
            names.contains(expected),
            "闭包里应当有 {expected}：{names:?}"
        );
    }
    for forbidden in ["zpf-contract", "wit-parser"] {
        assert!(
            !names.contains(forbidden),
            "关闭默认特性时不应依赖 {forbidden}：{names:?}"
        );
    }
}

#[test]
fn 默认特性仍然包含动态路径的依赖() {
    let Some(names) = closure("zpf-codec", &[]) else {
        return;
    };
    assert!(names.contains("zpf-contract"), "{names:?}");
}
