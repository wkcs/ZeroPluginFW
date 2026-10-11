//! 构建预研插件的 cdylib。
//!
//! 与 `zpf-conformance` 的动态加载测试一样，由调用方进程自己运行 `cargo build`，
//! 目标目录放在工作区 `target/zpf-adr004-plugins` 下，与正在运行的 `cargo test` / `cargo bench` 不共用构建目录，
//! 所以不会互相等锁。同一个进程里每种 profile 只构建一次。
//!
//! - 测试用 debug（编译快）；
//! - 基准与 footprint 测量**必须**用 release：[`Profile::Release`]。

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

/// 构建 profile。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    Debug,
    Release,
}

impl Profile {
    fn dir_name(self) -> &'static str {
        match self {
            Profile::Debug => "debug",
            Profile::Release => "release",
        }
    }
}

/// 需要构建成动态库的预研插件（包名）。
const PLUGIN_CRATES: [&str; 3] = ["spike-echo", "spike-ffi", "spike-fetch"];

/// 带 `#[zpf_plugin]` 宏、需要打开 `zpf_export` 特性才会导出入口符号的插件。
const EXPORTING_CRATES: [&str; 2] = ["spike-echo", "spike-fetch"];

/// 工作区根目录：从本 crate 的目录向上找到含 `[workspace]` 的 `Cargo.toml`。
pub fn workspace_root() -> PathBuf {
    let start = Path::new(env!("CARGO_MANIFEST_DIR"));
    start
        .ancestors()
        .find(|dir| {
            std::fs::read_to_string(dir.join("Cargo.toml"))
                .is_ok_and(|text| text.contains("[workspace]"))
        })
        .unwrap_or_else(|| panic!("在 {} 之上找不到工作区根目录", start.display()))
        .to_path_buf()
}

/// 构建插件用的独立目标目录。
pub fn plugin_target_dir() -> PathBuf {
    workspace_root().join("target").join("zpf-adr004-plugins")
}

/// 已经构建好的插件动态库所在目录。
#[derive(Debug, Clone)]
pub struct PluginLibs {
    dir: PathBuf,
}

impl PluginLibs {
    /// 某个插件 crate（包名，如 `spike-echo`）的动态库路径。
    pub fn path(&self, crate_name: &str) -> PathBuf {
        let file = format!(
            "{}{}{}",
            std::env::consts::DLL_PREFIX,
            crate_name.replace('-', "_"),
            std::env::consts::DLL_SUFFIX
        );
        let path = self.dir.join(file);
        assert!(path.is_file(), "构建之后找不到产物 {}", path.display());
        path
    }
}

/// 构建全部预研插件的 cdylib（必要时），返回产物目录。每种 profile 在整个进程里只构建一次。
pub fn build_plugin_libs(profile: Profile) -> PluginLibs {
    static DEBUG: OnceLock<PathBuf> = OnceLock::new();
    static RELEASE: OnceLock<PathBuf> = OnceLock::new();
    let cell = match profile {
        Profile::Debug => &DEBUG,
        Profile::Release => &RELEASE,
    };
    let dir = cell.get_or_init(|| {
        let root = workspace_root();
        let target_dir = plugin_target_dir();
        let features: Vec<String> = EXPORTING_CRATES
            .iter()
            .map(|name| format!("{name}/zpf_export"))
            .collect();
        let mut command = Command::new(env!("CARGO"));
        command
            .current_dir(&root)
            .arg("build")
            .arg("--manifest-path")
            .arg(root.join("Cargo.toml"))
            .arg("--target-dir")
            .arg(&target_dir)
            // 依赖在 `cargo test` / `cargo bench` 之前已经下载好，构建期间不需要也不应该联网
            .arg("--offline")
            .arg("--features")
            .arg(features.join(","));
        if profile == Profile::Release {
            command.arg("--release");
        }
        for name in PLUGIN_CRATES {
            command.arg("-p").arg(name);
        }
        let output = command
            .output()
            .unwrap_or_else(|e| panic!("无法运行 cargo build: {e}"));
        assert!(
            output.status.success(),
            "构建预研插件失败（{}）:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        target_dir.join(profile.dir_name())
    });
    PluginLibs { dir: dir.clone() }
}
