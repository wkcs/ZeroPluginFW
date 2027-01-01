//! 依赖闭包检查：内核只认 `ZLoaderVTable` 虚表，不认识 wasm；
//! `zpf-kernel` 的普通依赖里不能出现 `wasmtime`（以及 `zpf-loader-wasm`）。
//!
//! 通过 `cargo tree --offline` 计算闭包（只读 `Cargo.lock` 与本地缓存，不需要网络）。

use std::collections::BTreeSet;
use std::process::Command;

/// 运行 `cargo tree -p zpf-kernel -e normal --offline`，返回原始输出文本与闭包里的 crate 名字集合。
fn closure(extra: &[&str]) -> (String, BTreeSet<String>) {
    let cargo = env!("CARGO");
    let mut cmd = Command::new(cargo);
    cmd.current_dir(env!("CARGO_MANIFEST_DIR")).args([
        "tree",
        "-p",
        "zpf-kernel",
        "-e",
        "normal",
        "--prefix",
        "none",
        "--offline",
    ]);
    cmd.args(extra);
    let output = cmd
        .output()
        .unwrap_or_else(|e| panic!("无法运行 {cargo} tree：{e}"));
    assert!(
        output.status.success(),
        "cargo tree 失败：\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).expect("cargo tree 的输出是 UTF-8");
    let names = text
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .map(str::to_string)
        .collect();
    (text, names)
}

#[test]
fn 普通依赖闭包不含_wasmtime() {
    let (text, names) = closure(&[]);
    for expected in ["zpf-kernel", "zpf-abi", "tokio", "libloading"] {
        assert!(
            names.contains(expected),
            "闭包里应当有 {expected}：{names:?}"
        );
    }
    for forbidden in [
        "wasmtime",
        "wasmtime-wasi",
        "wasmtime-wasi-http",
        "zpf-loader-wasm",
        "zpf-zpp",
        "zpf-loader-proc",
        "zpf-loader-js",
        "zpf-loader-exec",
        "zpf-sdk-wasm",
        "zpf-dynamic",
        "zpf-pack",
        "zpf-plan",
        "zpf-plugin-host",
        "zpf-source-git",
        "zpf-source-http",
        "zpf-log",
        "zpf-config",
        // F3：原 `zpf-event` 插件已移除，进程内事件统一由 `zpf.kernel/ext@2.0.0` `observe` 模式承载

        // ZPF-D：确保微内核依赖闭包不反向引入独立沙箱库
        "zpf-sandbox",
    ] {
        assert!(
            !names.contains(forbidden),
            "不应依赖 {forbidden}：{names:?}"
        );
    }
    assert!(
        !text.contains("wasmtime"),
        "cargo tree 输出不应含 wasmtime：\n{text}"
    );
}
