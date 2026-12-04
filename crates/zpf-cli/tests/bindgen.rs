//! `zpf bindgen`：成功写出 `bindings.rs`，以及语言、缺文件、不支持类型的错误。

use std::fs;
use std::process::Command;

fn zpf(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_zpf"))
        .args(args)
        .output()
        .expect("运行 zpf")
}

fn stderr(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn 帮助信息写明输出为单个_bindings_rs() {
    let output = zpf(&["bindgen", "--help"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        text.contains("bindings.rs"),
        "帮助应说明写出单个 bindings.rs：{text}"
    );
}

#[test]
fn 成功生成_rust_绑定() {
    let dir = tempfile::tempdir().unwrap();
    let contract = dir.path().join("ping.wit");
    fs::write(
        &contract,
        "package t:ok@1.0.0;\ninterface ping { echo: func(m: string) -> string; }\n",
    )
    .unwrap();
    let out = dir.path().join("out");
    let output = zpf(&[
        "bindgen",
        "--contract",
        contract.to_str().unwrap(),
        "--side",
        "both",
        "--lang",
        "rust",
        "--out",
        out.to_str().unwrap(),
    ]);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = fs::read_to_string(out.join("bindings.rs")).expect("应写出 bindings.rs");
    assert!(text.contains("pub mod t_ok"), "{text}");
    assert!(text.contains("echo"), "{text}");
}

#[test]
fn 成功生成_ts_绑定且包含开放类型与客户端服务端() {
    let dir = tempfile::tempdir().unwrap();
    let contract = dir.path().join("ping.wit");
    fs::write(
        &contract,
        "package t:ok@1.0.0;\ninterface ping {\n  /// @open\n  variant ev { text(string), end }\n  echo: func(m: string) -> ev;\n}\n",
    )
    .unwrap();
    let out = dir.path().join("out-ts");
    let output = zpf(&[
        "bindgen",
        "--contract",
        contract.to_str().unwrap(),
        "--side",
        "both",
        "--lang",
        "ts",
        "--out",
        out.to_str().unwrap(),
    ]);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = fs::read_to_string(out.join("bindings.ts")).expect("应写出 bindings.ts");
    assert!(text.contains("export const t_ok = {"), "{text}");
    assert!(text.contains("export class PingClient"), "{text}");
    assert!(text.contains("export function implementPing"), "{text}");
    assert!(text.contains("$unknown: string"), "{text}");
}

#[test]
fn 契约不存在时退出码为_2且错误在_stderr() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("不存在.wit");
    let output = zpf(&[
        "bindgen",
        "--contract",
        missing.to_str().unwrap(),
        "--side",
        "server",
        "--out",
        dir.path().join("out").to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(2));
    let err = stderr(&output);
    assert!(!err.trim().is_empty(), "错误应写到 stderr");
    assert!(err.contains("不存在") || err.contains("无法读取"), "{err}");
    assert!(!dir.path().join("out").join("bindings.rs").exists());
}

#[test]
fn 契约含不支持类型时退出码为_2() {
    let dir = tempfile::tempdir().unwrap();
    let contract = dir.path().join("bad.wit");
    fs::write(
        &contract,
        "package t:bad@1.0.0;\ninterface i { f: func(a: option<option<u8>>); }\n",
    )
    .unwrap();
    let output = zpf(&[
        "bindgen",
        "--contract",
        contract.to_str().unwrap(),
        "--package",
        "t:bad",
        "--side",
        "client",
        "--out",
        dir.path().join("out").to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    let err = stderr(&output);
    assert!(err.contains("option<option"), "{err}");
}
