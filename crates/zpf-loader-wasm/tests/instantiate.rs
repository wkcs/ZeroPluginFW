//! 装入 `echo-provider-wasm` 并做一次一元回显。
//!
//! guest 不在工作区成员里，所以这里自己调用 `cargo build`。

use std::path::{Path, PathBuf};
use std::process::Command;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("工作区根目录")
}

fn target_installed() -> bool {
    let output = Command::new("rustc")
        .args(["--print", "sysroot"])
        .output()
        .expect("运行 rustc");
    if !output.status.success() {
        return false;
    }
    let sysroot = PathBuf::from(String::from_utf8_lossy(&output.stdout).trim());
    sysroot.join("lib/rustlib/wasm32-wasip2").is_dir()
}

fn guest_artifact(root: &Path) -> PathBuf {
    let target = std::env::var_os("CARGO_TARGET_DIR").map_or_else(
        || root.join("crates/zpf-conformance/plugins/echo-provider-wasm/target"),
        PathBuf::from,
    );
    target.join("wasm32-wasip2/debug/echo_provider_wasm.wasm")
}

fn build_guest(root: &Path) -> PathBuf {
    if !target_installed() {
        panic!("缺少 wasm32-wasip2 目标，请先执行 rustup target add wasm32-wasip2");
    }
    let manifest = root.join("crates/zpf-conformance/plugins/echo-provider-wasm/Cargo.toml");
    let output = Command::new("cargo")
        .args([
            "build",
            "--manifest-path",
            manifest.to_str().expect("清单路径是 UTF-8"),
            "--target",
            "wasm32-wasip2",
            "--offline",
        ])
        .current_dir(root)
        .output()
        .expect("启动 cargo 构建 guest");
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if !output.status.success() {
        if combined.contains("can't find crate")
            || combined.contains("target may not be installed")
            || combined.contains("is not installed")
        {
            panic!("构建 wasm guest 失败。请执行 rustup target add wasm32-wasip2\n{combined}");
        }
        panic!("构建 wasm guest 失败:\n{combined}");
    }
    let artifact = guest_artifact(root);
    assert!(
        artifact.is_file(),
        "找不到组件产物 {}。构建输出:\n{combined}",
        artifact.display()
    );
    artifact
}

#[tokio::test]
async fn 回显载荷原样返回() {
    let root = workspace_root();
    let wasm = build_guest(&root);
    let loaded = zpf_loader_wasm::load_for_test(&wasm)
        .await
        .expect("装入组件");
    let got = loaded.invoke(b"hi").await.expect("一元调用");
    assert_eq!(got, b"hi");
}
