//! 20 插件冷启动基准（M3.5-4 提前校准，10 章第 4 节目标：命中预编译缓存时 `< 500 ms`）。
//!
//! 运行方式：
//! ```text
//! cargo bench -p zpf-conformance --bench cold_start_20
//! ```
//!
//! 测量定义：
//! - 真实内核路径：`Boot`（静态链接 `zpf_loader_wasm::PLUGIN`）+ 20 个独立 Wasm 插件（`demo.p01` ~ `demo.p20`）；
//! - 20 个插件各自携带唯一的合法 Wasm Custom Section，使 20 个 `.wasm` 文件拥有 20 个互不相同的 BLAKE3 内容哈希，
//!   真实覆盖 20 份独立 `.cwasm` 的冷编译落盘与反序列化映射，不共用单份缓存条目；
//! - 分别测量：
//!   1. **无缓存首次冷编译启动**（空缓存目录 -> 20 个插件全部 `Active`）；
//!   2. **命中预编译缓存冷启动**（保留 `.cwasm` 缓存目录，全新 `Boot` + `Kernel::start` 推进 20 个插件全部 `Active`，采样 15 轮）；
//!   3. **懒激活模式冷启动**（20 个插件均设 `activation = "lazy"`，全新 `Boot` + `Kernel::start` 完成静态预发布可查找，采样 15 轮）。

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use tokio::runtime::Builder;
use zpf_conformance::manifests::PUBLISHER;
use zpf_conformance::DriverFactory;
use zpf_kernel::boot::Boot;
use zpf_kernel::state::PluginState;

const PLUGIN_COUNT: usize = 20;
const CACHED_ITERS: usize = 15;

fn workspace_root() -> PathBuf {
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

fn run_cmd(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    (!text.is_empty()).then_some(text)
}

fn build_release_provider_wasm() -> PathBuf {
    let root = workspace_root();
    let target_dir = root.join("target").join("zpf-conformance-wasm");
    let manifest = root.join("crates/zpf-conformance/plugins/echo-provider-wasm/Cargo.toml");
    let output = Command::new(env!("CARGO"))
        .current_dir(&root)
        .args([
            "build",
            "--manifest-path",
            manifest.to_str().unwrap(),
            "--release",
            "--target",
            "wasm32-wasip2",
            "--target-dir",
            target_dir.to_str().unwrap(),
            "--offline",
        ])
        .output()
        .unwrap_or_else(|e| panic!("无法运行 cargo build 构建 echo-provider-wasm: {e}"));
    if !output.status.success() {
        panic!(
            "构建 release 版 echo-provider-wasm 失败:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let artifact = target_dir.join("wasm32-wasip2/release/echo_provider_wasm.wasm");
    assert!(artifact.is_file(), "找不到产物 {}", artifact.display());
    artifact
}

/// 在合法 Wasm 组件末尾追加一个唯一 Custom Section（section id = 0x00），
/// 使每个插件拥有不同内容哈希但保持 100% 合法组件二进制。
fn append_unique_custom_section(base: &[u8], tag: &str) -> Vec<u8> {
    let section_name = b"zpf.bench.id";
    let payload = tag.as_bytes();
    let mut body = Vec::with_capacity(1 + section_name.len() + payload.len());
    body.push(u8::try_from(section_name.len()).unwrap());
    body.extend_from_slice(section_name);
    body.extend_from_slice(payload);
    assert!(body.len() < 128, "单字节 LEB128 长度上限");

    let mut out = Vec::with_capacity(base.len() + 2 + body.len());
    out.extend_from_slice(base);
    out.push(0x00); // custom section id
    out.push(u8::try_from(body.len()).unwrap());
    out.extend_from_slice(&body);
    out
}

fn setup_20_plugins_dir(app_dir: &Path, base_wasm: &[u8], lazy: bool) -> PathBuf {
    let mut profile_plugins = String::from("\"zpf.loader.wasm\" = { version = \"^1\" }\n");
    let lifecycle_snippet = if lazy {
        "\n[runtime.lifecycle]\nactivation = \"lazy\"\n"
    } else {
        ""
    };

    for idx in 1..=PLUGIN_COUNT {
        let plugin_name = format!("demo.p{idx:02}");
        let folder = app_dir.join("plugins").join(&plugin_name);
        let artifacts = folder.join("artifacts");
        fs::create_dir_all(&artifacts).unwrap();

        let unique_wasm = append_unique_custom_section(base_wasm, &plugin_name);
        fs::write(artifacts.join("plugin.wasm"), unique_wasm).unwrap();

        let manifest = format!(
            "schema = 1\n\n\
             [plugin]\n\
             name = \"{plugin_name}\"\n\
             version = \"1.0.0\"\n\
             publisher = \"{PUBLISHER}\"\n\n\
             [runtime]\n\
             loader = \"wasm\"\n\
             entry = \"artifacts/plugin.wasm\"{lifecycle_snippet}\n\n\
             [contracts]\n\
             \"test.echo\" = \"^1\"\n\n\
             [[provides]]\n\
             interface = \"test.echo/echo@1.0.0\"\n\
             attributes = {{ slot = \"{idx}\" }}\n"
        );
        fs::write(folder.join("zpf.toml"), manifest).unwrap();
        profile_plugins.push_str(&format!("\"{plugin_name}\" = {{ version = \"^1\" }}\n"));
    }

    let profile_path = app_dir.path_buf().join("zpf.app.toml");
    let profile = format!(
        "schema = 1\n\n\
         [app]\n\
         name = \"bench-cold-start-20\"\n\
         data_dir = \"./data\"\n\n\
         [publishers]\n\
         zero = {{ key = \"{PUBLISHER}\" }}\n\n\
         [sources]\n\
         catalogs = [\"dir:./plugins\"]\n\n\
         [plugins]\n\
         {profile_plugins}"
    );
    fs::write(&profile_path, profile).unwrap();
    profile_path
}

trait PathBufExt {
    fn path_buf(&self) -> PathBuf;
}

impl PathBufExt for Path {
    fn path_buf(&self) -> PathBuf {
        self.to_path_buf()
    }
}

fn percentile(sorted: &[u64], quantile: f64) -> u64 {
    let rank = ((sorted.len() as f64) * quantile).ceil() as usize;
    let idx = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[idx]
}

fn fmt_ms(us: u64) -> String {
    format!("{:.2} ms ({us} µs)", (us as f64) / 1_000.0)
}

async fn run_once(profile_path: &Path, expected_state: PluginState) -> u64 {
    let start = Instant::now();
    let driver = DriverFactory::new();
    let kernel = Boot::new()
        .profile(profile_path)
        .static_plugin(&zpf_loader_wasm::PLUGIN)
        .into_builder()
        .expect("Boot 解析配置失败")
        .plugin(driver.spec())
        .build()
        .expect("构建内核失败");
    kernel.start().await.expect("启动内核失败");
    let elapsed_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);

    let statuses = kernel.status();
    let target_count = statuses
        .iter()
        .filter(|s| s.name.starts_with("demo.p") && s.state == expected_state)
        .count();
    assert_eq!(
        target_count, PLUGIN_COUNT,
        "20 个插件状态不符合预期 {expected_state:?}: {statuses:?}"
    );
    let demo_entries = kernel
        .registry()
        .list()
        .iter()
        .filter(|e| e.plugin.name.starts_with("demo.p"))
        .count();
    assert_eq!(
        demo_entries, PLUGIN_COUNT,
        "20 个插件的能力均应在启动后可查找"
    );

    kernel.shutdown().await;
    elapsed_us
}

fn main() {
    if cfg!(debug_assertions) {
        eprintln!("必须以 release 模式运行：cargo bench -p zpf-conformance --bench cold_start_20");
        std::process::exit(2);
    }

    let uname = run_cmd("uname", &["-srm"]).unwrap_or_else(|| "未知".to_string());
    let rustc_bin = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let rustc_ver = run_cmd(&rustc_bin, &["-V"]).unwrap_or_else(|| "未知".to_string());

    let wasm_artifact = build_release_provider_wasm();
    let base_wasm = fs::read(&wasm_artifact).expect("读取 wasm 产物");

    let rt = Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("创建 tokio 运行时失败");

    let (cold_compile_us, mut cached_samples_us, mut lazy_samples_us) = rt.block_on(async {
        let eager_dir = tempfile::tempdir().expect("创建 eager 临时目录");
        let eager_profile = setup_20_plugins_dir(eager_dir.path(), &base_wasm, false);

        // 1. 无缓存首次冷编译 + 启动 20 个插件
        let cold_us = run_once(&eager_profile, PluginState::Active).await;

        // 2. 命中 `.cwasm` 预编译缓存冷启动 20 个插件（采样 CACHED_ITERS 轮）
        let mut cached = Vec::with_capacity(CACHED_ITERS);
        for _ in 0..CACHED_ITERS {
            cached.push(run_once(&eager_profile, PluginState::Active).await);
        }

        // 3. 懒激活模式冷启动 20 个插件（采样 CACHED_ITERS 轮）
        let lazy_dir = tempfile::tempdir().expect("创建 lazy 临时目录");
        let lazy_profile = setup_20_plugins_dir(lazy_dir.path(), &base_wasm, true);
        let mut lazy = Vec::with_capacity(CACHED_ITERS);
        for _ in 0..CACHED_ITERS {
            lazy.push(run_once(&lazy_profile, PluginState::Resolved).await);
        }

        (cold_us, cached, lazy)
    });

    cached_samples_us.sort_unstable();
    lazy_samples_us.sort_unstable();

    let cached_p50 = percentile(&cached_samples_us, 0.50);
    let cached_p90 = percentile(&cached_samples_us, 0.90);
    let cached_p99 = percentile(&cached_samples_us, 0.99);

    let lazy_p50 = percentile(&lazy_samples_us, 0.50);
    let lazy_p99 = percentile(&lazy_samples_us, 0.99);

    println!("# 20 插件冷启动基准（Wasm 组件预编译缓存 + 按需 fuel + 懒激活）");
    println!();
    println!("## 测量环境");
    println!("- uname -srm: {uname}");
    println!("- rustc: {rustc_ver}");
    println!("- 插件数量: {PLUGIN_COUNT} 个独立 Wasm 组件（不同 BLAKE3 哈希）");
    println!("- 采样轮数: {CACHED_ITERS}");
    println!();
    println!("## 结果");
    println!(
        "- 首次无缓存冷编译启动（20 个插件全量编译 + Active）: {}",
        fmt_ms(cold_compile_us)
    );
    println!(
        "- 预编译缓存命中冷启动（20 个插件全量 Active）: min={}, p50={}, p90={}, p99={}, max={}",
        fmt_ms(cached_samples_us[0]),
        fmt_ms(cached_p50),
        fmt_ms(cached_p90),
        fmt_ms(cached_p99),
        fmt_ms(*cached_samples_us.last().unwrap()),
    );
    println!(
        "- 懒激活模式冷启动（20 个插件静态预发布可查找）: min={}, p50={}, p99={}, max={}",
        fmt_ms(lazy_samples_us[0]),
        fmt_ms(lazy_p50),
        fmt_ms(lazy_p99),
        fmt_ms(*lazy_samples_us.last().unwrap()),
    );

    assert!(
        cached_p50 < 500_000,
        "预编译缓存命中的 20 插件冷启动 p50 ({}) 超过 500 ms 目标！",
        fmt_ms(cached_p50)
    );
}
