//! 动态加载（dlopen）所需的测试设施：构建插件 cdylib、把产物与清单摆进临时应用目录、用 `Boot` 得到内核构建器。
//!
//! 插件 cdylib 由测试进程自己调用 `cargo build` 构建，`--target-dir` 放在工作区
//! `target/zpf-conformance-plugins` 下，与正在运行的 `cargo test` 不共用构建目录，所以不会互相等锁。
//! 同一个测试进程里只构建一次（`OnceLock`），多个测试并发调用时其余的阻塞等待。

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use tempfile::TempDir;
use zpf_conformance::manifests::{
    bare_native_manifest, echo2_manifest, with_native_target, PUBLISHER,
};
use zpf_kernel::boot::{Boot, HOST_TARGET};
use zpf_kernel::kernel::KernelBuilder;

use super::{Options, Runtime};

const ECHO_PROVIDER_WASM_MANIFEST: &str = include_str!("../../plugins/echo-provider-wasm/zpf.toml");
const ECHO_CONSUMER_WASM_MANIFEST: &str = include_str!("../../plugins/echo-consumer-wasm/zpf.toml");
const ECHO_PROVIDER_JS_MANIFEST: &str = include_str!("../../plugins/js-echo-provider/zpf.toml");
const ECHO_PROVIDER_JS_ENTRY: &str = include_str!("../../plugins/js-echo-provider/index.mjs");
const ECHO_CONSUMER_JS_MANIFEST: &str = include_str!("../../plugins/js-echo-consumer/zpf.toml");
const ECHO_CONSUMER_JS_ENTRY: &str = include_str!("../../plugins/js-echo-consumer/index.mjs");

/// 需要构建成动态库的测试插件（包名）。
const PLUGIN_CRATES: [&str; 4] = ["echo-provider", "echo-consumer", "bad-abi", "no-entry"];

/// 带 `#[zpf_plugin]` 宏、需要打开 `zpf_export` 特性才会导出入口符号的插件。
const EXPORTING_CRATES: [&str; 2] = ["echo-provider", "echo-consumer"];

/// 工作区根目录：从本 crate 的目录向上找到含 `[workspace]` 的 `Cargo.toml`。
pub fn workspace_root() -> PathBuf {
    let start = Path::new(env!("CARGO_MANIFEST_DIR"));
    start
        .ancestors()
        .find(|dir| {
            fs::read_to_string(dir.join("Cargo.toml"))
                .is_ok_and(|text| text.contains("[workspace]"))
        })
        .unwrap_or_else(|| panic!("在 {} 之上找不到工作区根目录", start.display()))
        .to_path_buf()
}

/// 构建 cdylib 用的独立目标目录。
pub fn plugin_target_dir() -> PathBuf {
    workspace_root()
        .join("target")
        .join("zpf-conformance-plugins")
}

/// 构建全部测试插件（debug profile），返回产物所在目录。整个进程只执行一次。
fn build_once() -> &'static Path {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT.get_or_init(|| {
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
            // 依赖在 `cargo test` 之前已经下载好，测试期间不需要也不应该联网
            .arg("--offline")
            .arg("--features")
            .arg(features.join(","));
        for name in PLUGIN_CRATES {
            command.arg("-p").arg(name);
        }
        let output = command
            .output()
            .unwrap_or_else(|e| panic!("无法运行 cargo build: {e}"));
        assert!(
            output.status.success(),
            "构建测试插件失败（{}）:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        target_dir.join("debug")
    })
}

/// 某个测试插件的动态库产物路径（必要时先构建）。`crate_name` 是包名，例如 `echo-provider`。
///
/// 若设置了环境变量 `ZPF_PREBUILT_CDYLIB_DIR` 且其中包含对应动态库（例如双 `rustc` ABI 交叉测试中由 MSRV 编译的产物），
/// 则优先使用该预编译产物。
pub fn library_path(crate_name: &str) -> PathBuf {
    let file = format!(
        "{}{}{}",
        std::env::consts::DLL_PREFIX,
        crate_name.replace('-', "_"),
        std::env::consts::DLL_SUFFIX
    );
    if let Ok(prebuilt_dir) = std::env::var("ZPF_PREBUILT_CDYLIB_DIR") {
        let candidate = PathBuf::from(prebuilt_dir).join(&file);
        if candidate.is_file() {
            return candidate;
        }
    }
    let path = build_once().join(file);
    assert!(path.is_file(), "构建之后找不到产物 {}", path.display());
    path
}

/// 构建 `zpf-loader-wasm` cdylib 用的独立目标目录，避免与 `cargo test` 及纯 native 插件构建争用目录锁。
pub fn loader_wasm_target_dir() -> PathBuf {
    workspace_root()
        .join("target")
        .join("zpf-conformance-loader-wasm")
}

/// 按需构建开启 `zpf_export` 特性的 `zpf-loader-wasm` 动态库（整个进程只构建一次），返回产物路径。
pub fn loader_wasm_library_path() -> PathBuf {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT
        .get_or_init(|| {
            let root = workspace_root();
            let target_dir = loader_wasm_target_dir();
            let output = Command::new(env!("CARGO"))
                .current_dir(&root)
                .arg("build")
                .arg("--manifest-path")
                .arg(root.join("Cargo.toml"))
                .arg("--target-dir")
                .arg(&target_dir)
                .arg("--offline")
                .arg("-p")
                .arg("zpf-loader-wasm")
                .arg("--features")
                .arg("zpf-loader-wasm/zpf_export")
                .output()
                .unwrap_or_else(|e| panic!("无法运行 cargo build 构建 zpf-loader-wasm: {e}"));
            assert!(
                output.status.success(),
                "构建 zpf-loader-wasm cdylib 失败（{}）:\n{}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            );
            let file = format!(
                "{}zpf_loader_wasm{}",
                std::env::consts::DLL_PREFIX,
                std::env::consts::DLL_SUFFIX
            );
            let path = target_dir.join("debug").join(file);
            assert!(
                path.is_file(),
                "构建之后找不到 zpf-loader-wasm 产物 {}",
                path.display()
            );
            path
        })
        .clone()
}

/// 按需构建 `zpf-plugin-host` 可执行文件（独立 target 目录，整个测试进程只构建一次）。
pub fn plugin_host_bin_path() -> PathBuf {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT
        .get_or_init(|| {
            let root = workspace_root();
            let target_dir = root.join("target").join("zpf-conformance-proc-host");
            let output = Command::new(env!("CARGO"))
                .current_dir(&root)
                .arg("build")
                .arg("--manifest-path")
                .arg(root.join("Cargo.toml"))
                .arg("--target-dir")
                .arg(&target_dir)
                .arg("--offline")
                .arg("-p")
                .arg("zpf-plugin-host")
                .output()
                .unwrap_or_else(|e| panic!("无法运行 cargo build 构建 zpf-plugin-host: {e}"));
            assert!(
                output.status.success(),
                "构建 zpf-plugin-host 失败（{}）:\n{}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            );
            let path = target_dir
                .join("debug")
                .join(format!("zpf-plugin-host{}", std::env::consts::EXE_SUFFIX));
            assert!(
                path.is_file(),
                "构建之后找不到 zpf-plugin-host 产物 {}",
                path.display()
            );
            path
        })
        .clone()
}

/// 按需构建开启 `zpf_export` 特性的 `zpf-loader-proc` cdylib 动态库（整个进程只构建一次）。
pub fn loader_proc_library_path() -> PathBuf {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT
        .get_or_init(|| {
            let root = workspace_root();
            let target_dir = root.join("target").join("zpf-conformance-loader-proc");
            let output = Command::new(env!("CARGO"))
                .current_dir(&root)
                .arg("build")
                .arg("--manifest-path")
                .arg(root.join("Cargo.toml"))
                .arg("--target-dir")
                .arg(&target_dir)
                .arg("--offline")
                .arg("-p")
                .arg("zpf-loader-proc")
                .arg("--features")
                .arg("zpf-loader-proc/zpf_export")
                .output()
                .unwrap_or_else(|e| panic!("无法运行 cargo build 构建 zpf-loader-proc: {e}"));
            assert!(
                output.status.success(),
                "构建 zpf-loader-proc cdylib 失败（{}）:\n{}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            );
            let file = format!(
                "{}zpf_loader_proc{}",
                std::env::consts::DLL_PREFIX,
                std::env::consts::DLL_SUFFIX
            );
            let path = target_dir.join("debug").join(file);
            assert!(
                path.is_file(),
                "构建之后找不到 zpf-loader-proc 产物 {}",
                path.display()
            );
            path
        })
        .clone()
}

fn wasm_target_installed() -> bool {
    let output = Command::new("rustc")
        .args(["--print", "sysroot"])
        .output()
        .expect("无法运行 rustc 检查目标");
    if !output.status.success() {
        return false;
    }
    let sysroot = PathBuf::from(String::from_utf8_lossy(&output.stdout).trim());
    sysroot.join("lib/rustlib/wasm32-wasip2").is_dir()
}

/// 构建 wasm 组件用的独立目标目录。
pub fn wasm_target_dir() -> PathBuf {
    workspace_root().join("target").join("zpf-conformance-wasm")
}

fn build_wasm_guest(crate_name: &str) -> PathBuf {
    if !wasm_target_installed() {
        panic!("缺少 wasm32-wasip2 目标，请先执行 rustup target add wasm32-wasip2");
    }
    let root = workspace_root();
    let target_dir = wasm_target_dir();
    let manifest = root
        .join("crates/zpf-conformance/plugins")
        .join(crate_name)
        .join("Cargo.toml");
    let output = Command::new(env!("CARGO"))
        .current_dir(&root)
        .arg("build")
        .arg("--manifest-path")
        .arg(&manifest)
        .arg("--target")
        .arg("wasm32-wasip2")
        .arg("--target-dir")
        .arg(&target_dir)
        .arg("--offline")
        .output()
        .unwrap_or_else(|e| panic!("无法运行 cargo build 构建 {crate_name}: {e}"));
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
            panic!(
                "构建 wasm 组件 {crate_name} 失败，请先执行 rustup target add wasm32-wasip2\n{combined}"
            );
        }
        panic!("构建 wasm 组件 {crate_name} 失败:\n{combined}");
    }
    let artifact = target_dir
        .join("wasm32-wasip2/debug")
        .join(format!("{}.wasm", crate_name.replace('-', "_")));
    assert!(
        artifact.is_file(),
        "构建之后找不到 wasm 产物 {}: {combined}",
        artifact.display()
    );
    artifact
}

/// `echo-provider-wasm` 组件产物路径（整个进程只构建一次）。
pub fn provider_wasm_path() -> &'static Path {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT.get_or_init(|| build_wasm_guest("echo-provider-wasm"))
}

/// `echo-consumer-wasm` 组件产物路径（整个进程只构建一次）。
pub fn consumer_wasm_path() -> &'static Path {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT.get_or_init(|| build_wasm_guest("echo-consumer-wasm"))
}

/// `wasi-probe-wasm` 组件产物路径（整个进程只构建一次）。
pub fn wasi_probe_wasm_path() -> &'static Path {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT.get_or_init(|| build_wasm_guest("wasi-probe-wasm"))
}

/// 一个临时的应用目录：`zpf.app.toml` 加 `plugins/` 目录来源，随值一起删除。
pub struct App {
    dir: TempDir,
}

impl App {
    pub fn new() -> Self {
        let dir = tempfile::Builder::new()
            .prefix("zpf")
            .tempdir()
            .expect("创建临时目录失败");
        fs::create_dir(dir.path().join("plugins")).unwrap();
        Self { dir }
    }

    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    pub fn profile_path(&self) -> PathBuf {
        self.dir.path().join("zpf.app.toml")
    }

    pub fn plugins_dir(&self) -> PathBuf {
        self.dir.path().join("plugins")
    }

    /// 把 JS 插件清单与入口脚本写入 `plugins/<folder>/artifacts/index.mjs`。
    pub fn install_js(&self, folder: &str, manifest: &str, entry_source: &str) -> PathBuf {
        let root = self.plugins_dir().join(folder);
        let artifacts = root.join("artifacts");
        fs::create_dir_all(&artifacts).unwrap();
        fs::write(artifacts.join("index.mjs"), entry_source).unwrap();
        fs::write(root.join("zpf.toml"), manifest).unwrap();
        root
    }

    /// 把 `wasm` 组件复制到 `plugins/<folder>/artifacts/`，并写入 `manifest` 作为 `zpf.toml`。
    pub fn install_wasm(&self, folder: &str, manifest: &str, wasm: &Path) -> PathBuf {
        let root = self.plugins_dir().join(folder);
        let artifacts = root.join("artifacts");
        fs::create_dir_all(&artifacts).unwrap();
        let file_name = wasm.file_name().expect("wasm 产物应当有文件名");
        fs::copy(wasm, artifacts.join(file_name)).unwrap();
        fs::write(root.join("zpf.toml"), manifest).unwrap();
        root
    }

    /// 把 `library` 复制到 `plugins/<folder>/artifacts/`，并把 `manifest`（其中的占位目标）改写成
    /// 指向它的真实映射后写成 `zpf.toml`。返回插件根目录。
    pub fn install(&self, folder: &str, manifest: &str, library: &Path) -> PathBuf {
        let root = self.plugins_dir().join(folder);
        let artifacts = root.join("artifacts");
        fs::create_dir_all(&artifacts).unwrap();
        let file_name = library.file_name().expect("产物应当有文件名");
        fs::copy(library, artifacts.join(file_name)).unwrap();
        let relative = format!("artifacts/{}", file_name.to_string_lossy());
        let text = with_native_target(manifest, HOST_TARGET, &relative);
        fs::write(root.join("zpf.toml"), text).unwrap();
        root
    }

    /// 安装一个只测加载器行为的包（`bad-abi`、`no-entry`）：最小清单加上 `crate_name` 的动态库。
    pub fn install_bare(&self, folder: &str, plugin_name: &str, crate_name: &str) -> PathBuf {
        let library = library_path(crate_name);
        let file = library.file_name().expect("产物应当有文件名");
        let manifest = bare_native_manifest(
            plugin_name,
            HOST_TARGET,
            &format!("artifacts/{}", file.to_string_lossy()),
        );
        let root = self.install_manifest(folder, &manifest);
        fs::create_dir_all(root.join("artifacts")).unwrap();
        fs::copy(&library, root.join("artifacts").join(file)).unwrap();
        root
    }

    /// 原样写一份清单，不复制产物。
    pub fn install_manifest(&self, folder: &str, manifest: &str) -> PathBuf {
        let root = self.plugins_dir().join(folder);
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("zpf.toml"), manifest).unwrap();
        root
    }

    /// 写应用配置：请求 `plugins` 里的插件（名称，版本要求统一为 `^1`）。
    pub fn write_profile(&self, plugins: &[&str], initial_credit: Option<u32>) {
        let entries: Vec<(&str, String)> = plugins
            .iter()
            .map(|&name| (name, "{ version = \"^1\" }".to_string()))
            .collect();
        self.write_profile_entries(&entries, initial_credit);
    }

    /// 写带自定义条目属性（如 `loader_override`、`config`）的应用配置。
    pub fn write_profile_entries(&self, entries: &[(&str, String)], initial_credit: Option<u32>) {
        let requests: String = entries
            .iter()
            .map(|(name, spec)| format!("\"{name}\" = {spec}\n"))
            .collect();
        let kernel = initial_credit
            .map(|credit| format!("[kernel]\nstream_initial_credit = {credit}\n"))
            .unwrap_or_default();
        let text = format!(
            "schema = 1\n\n[app]\nname = \"conformance\"\n\n[publishers]\nzero = {{ key = \"{PUBLISHER}\" }}\n\n\
             [sources]\ncatalogs = [\"dir:./plugins\"]\n\n[plugins]\n{requests}\n{kernel}"
        );
        fs::write(self.profile_path(), text).unwrap();
    }

    pub fn boot(&self) -> Boot {
        Boot::new().profile(self.profile_path())
    }
}

/// 按需构建开启 `zpf_export` 特性的 `zpf-loader-js` cdylib 动态库（整个进程只构建一次）。
pub fn loader_js_library_path() -> PathBuf {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT
        .get_or_init(|| {
            let root = workspace_root();
            let target_dir = root.join("target").join("zpf-conformance-loader-js");
            let output = Command::new(env!("CARGO"))
                .current_dir(&root)
                .arg("build")
                .arg("--manifest-path")
                .arg(root.join("Cargo.toml"))
                .arg("--target-dir")
                .arg(&target_dir)
                .arg("--offline")
                .arg("-p")
                .arg("zpf-loader-js")
                .arg("--features")
                .arg("zpf-loader-js/zpf_export")
                .output()
                .unwrap_or_else(|e| panic!("无法运行 cargo build 构建 zpf-loader-js: {e}"));
            assert!(
                output.status.success(),
                "构建 zpf-loader-js cdylib 失败（{}）:\n{}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            );
            let file = format!(
                "{}zpf_loader_js{}",
                std::env::consts::DLL_PREFIX,
                std::env::consts::DLL_SUFFIX
            );
            let path = target_dir.join("debug").join(file);
            assert!(
                path.is_file(),
                "构建之后找不到 zpf-loader-js 产物 {}",
                path.display()
            );
            path
        })
        .clone()
}

/// 动态模式下 `Mode::Dynamic` 的内核构建器：把 echo-provider（可选再来一份 `test.echo2`）与
/// echo-consumer 的产物摆进临时应用目录，写好应用配置，用 `Boot` 得到构建器。
pub fn builder(options: &Options) -> (KernelBuilder, App) {
    let app = App::new();
    let needs_wasm_loader = options.provider == Runtime::Wasm || options.consumer == Runtime::Wasm;
    let needs_proc_loader = options.provider == Runtime::Proc || options.consumer == Runtime::Proc;
    let needs_js_loader = options.provider == Runtime::Js || options.consumer == Runtime::Js;

    let mut entries: Vec<(&str, String)> = Vec::new();
    if needs_wasm_loader {
        entries.push(("zpf.loader.wasm", "{ version = \"^1\" }".to_string()));
    }
    if needs_proc_loader {
        let host_bin = plugin_host_bin_path();
        entries.push((
            "zpf.loader.proc",
            format!("{{ version = \"^1\", config = {{ host_bin = {host_bin:?} }} }}"),
        ));
    }
    if needs_js_loader {
        entries.push(("zpf.loader.js", "{ version = \"^1\" }".to_string()));
    }

    let entry_spec = |rt: Runtime| match rt {
        Runtime::Proc => "{ version = \"^1\", loader_override = \"proc\" }".to_string(),
        Runtime::Native | Runtime::Wasm | Runtime::Js => "{ version = \"^1\" }".to_string(),
    };

    match options.provider {
        Runtime::Native | Runtime::Proc => {
            let provider_lib = library_path("echo-provider");
            app.install("echo", echo_provider::PLUGIN.manifest, &provider_lib);
            entries.push(("test.echo", entry_spec(options.provider)));
            if options.second_provider {
                app.install(
                    "echo2",
                    &echo2_manifest(echo_provider::PLUGIN.manifest),
                    &provider_lib,
                );
                entries.push(("test.echo2", entry_spec(options.provider)));
            }
        }
        Runtime::Wasm => {
            let provider_wasm = provider_wasm_path();
            app.install_wasm("echo", ECHO_PROVIDER_WASM_MANIFEST, provider_wasm);
            entries.push(("test.echo", entry_spec(Runtime::Wasm)));
            if options.second_provider {
                app.install_wasm(
                    "echo2",
                    &echo2_manifest(ECHO_PROVIDER_WASM_MANIFEST),
                    provider_wasm,
                );
                entries.push(("test.echo2", entry_spec(Runtime::Wasm)));
            }
        }
        Runtime::Js => {
            app.install_js("echo", ECHO_PROVIDER_JS_MANIFEST, ECHO_PROVIDER_JS_ENTRY);
            entries.push(("test.echo", entry_spec(Runtime::Js)));
            if options.second_provider {
                app.install_js(
                    "echo2",
                    &echo2_manifest(ECHO_PROVIDER_JS_MANIFEST),
                    ECHO_PROVIDER_JS_ENTRY,
                );
                entries.push(("test.echo2", entry_spec(Runtime::Js)));
            }
        }
    }

    match options.consumer {
        Runtime::Native | Runtime::Proc => {
            let consumer_lib = library_path("echo-consumer");
            app.install("consumer", echo_consumer::PLUGIN.manifest, &consumer_lib);
        }
        Runtime::Wasm => {
            let consumer_wasm = consumer_wasm_path();
            app.install_wasm("consumer", ECHO_CONSUMER_WASM_MANIFEST, consumer_wasm);
        }
        Runtime::Js => {
            app.install_js(
                "consumer",
                ECHO_CONSUMER_JS_MANIFEST,
                ECHO_CONSUMER_JS_ENTRY,
            );
        }
    }
    entries.push(("test.consumer", entry_spec(options.consumer)));

    app.write_profile_entries(&entries, options.initial_credit);
    let mut boot = app.boot();
    if needs_wasm_loader {
        boot = boot.static_plugin(&zpf_loader_wasm::PLUGIN);
    }
    if needs_proc_loader {
        boot = boot.static_plugin(&zpf_loader_proc::PLUGIN);
    }
    if needs_js_loader {
        boot = boot.static_plugin(&zpf_loader_js::PLUGIN);
    }
    let builder = boot
        .into_builder()
        .unwrap_or_else(|e| panic!("Boot 失败: {e}"));
    (builder, app)
}
