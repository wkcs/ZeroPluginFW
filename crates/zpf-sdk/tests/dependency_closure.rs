//! 依赖闭包检查：开启 `contract` 特性（默认）的 SDK 依赖 `zpf-codec` 的 serde 路径，
//! 但普通依赖里不能出现 `zpf-contract` 与 `wit-parser`（插件不需要 WIT 解析器）。
//!
//! 通过 `cargo tree --offline` 计算闭包（只读 `Cargo.lock` 与本地缓存，不需要网络）。

use std::collections::BTreeSet;
use std::process::Command;

/// 运行 `cargo tree`，返回闭包里的 crate 名字；找不到 cargo 时返回 `None`（调用方打印原因后跳过）。
fn closure(extra: &[&str]) -> Option<BTreeSet<String>> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let mut cmd = Command::new(&cargo);
    cmd.current_dir(env!("CARGO_MANIFEST_DIR")).args([
        "tree",
        "-p",
        "zpf-sdk",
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
fn 默认特性依赖_zpf_codec_但不依赖_wit_parser() {
    let Some(names) = closure(&[]) else {
        return;
    };
    for expected in ["zpf-sdk", "zpf-abi", "zpf-codec", "serde"] {
        assert!(
            names.contains(expected),
            "闭包里应当有 {expected}：{names:?}"
        );
    }
    for forbidden in ["zpf-contract", "wit-parser"] {
        assert!(
            !names.contains(forbidden),
            "不应依赖 {forbidden}：{names:?}"
        );
    }
}

#[test]
fn 关闭_contract_特性时不依赖_zpf_codec() {
    let Some(names) = closure(&["--no-default-features"]) else {
        return;
    };
    assert!(names.contains("zpf-abi"), "{names:?}");
    assert!(!names.contains("zpf-codec"), "{names:?}");
}
