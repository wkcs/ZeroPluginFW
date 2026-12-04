//! `zpf-plugin-host` 集成测试共用辅助：按需构建测试动态库 cdylib。

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

const PLUGIN_CRATES: [&str; 4] = ["echo-provider", "echo-consumer", "bad-abi", "no-entry"];
const EXPORTING_CRATES: [&str; 2] = ["echo-provider", "echo-consumer"];

pub fn workspace_root() -> PathBuf {
    let start = Path::new(env!("CARGO_MANIFEST_DIR"));
    start
        .ancestors()
        .find(|dir| {
            fs::read_to_string(dir.join("Cargo.toml"))
                .is_ok_and(|text| text.contains("[workspace]"))
        })
        .expect("找不到工作区根目录")
        .to_path_buf()
}

fn build_once() -> &'static Path {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT.get_or_init(|| {
        let root = workspace_root();
        let target_dir = root.join("target").join("zpf-plugin-host-test-plugins");
        let features: Vec<String> = EXPORTING_CRATES
            .iter()
            .map(|name| format!("{name}/zpf_export"))
            .collect();
        let mut cmd = Command::new(env!("CARGO"));
        cmd.current_dir(&root)
            .arg("build")
            .arg("--manifest-path")
            .arg(root.join("Cargo.toml"))
            .arg("--target-dir")
            .arg(&target_dir)
            .arg("--offline")
            .arg("--features")
            .arg(features.join(","));
        for name in PLUGIN_CRATES {
            cmd.arg("-p").arg(name);
        }
        let out = cmd.output().expect("运行 cargo build 构建测试插件失败");
        assert!(
            out.status.success(),
            "构建测试动态库失败:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        target_dir.join("debug")
    })
}

pub fn library_path(crate_name: &str) -> PathBuf {
    let file = format!(
        "{}{}{}",
        std::env::consts::DLL_PREFIX,
        crate_name.replace('-', "_"),
        std::env::consts::DLL_SUFFIX
    );
    let path = build_once().join(file);
    assert!(path.is_file(), "找不到动态库产物 {}", path.display());
    path
}

pub fn host_bin_path() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_zpf-plugin-host"))
}
