//! native -> wasm 一元调用延迟基准（M3 校准）：1 KiB 载荷，`Codec::Raw`，不含业务额外分配。
//!
//! 运行方式（会自动以 release 构建本基准与 `echo-provider-wasm` 组件）：
//!
//! ```text
//! cargo bench -p zpf-conformance --bench wasm_unary
//! ```
//!
//! 测量定义：
//! - 真实内核路径：`Boot`（静态链接 `zpf_loader_wasm::PLUGIN`）+ `DriverFactory`；
//! - 被测组件：`echo-provider-wasm`（`--release --target wasm32-wasip2` 优化产物）的 `raw-echo` 方法；
//! - 顺序闭环：每次 `.await` 完成后再发起下一次，同一时刻只有一个调用在途；
//! - 载荷：1024 字节，`Codec::Raw`；
//! - 预热 1000 次，采样 10000 次，对逐次纳秒样本排序精确计算 `min`、`p50`、`p90`、`p99`、`max`。

use std::fs;
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use bytes::Bytes;
use tokio::runtime::Builder;
use zpf_conformance::manifests::PUBLISHER;
use zpf_conformance::DriverFactory;
use zpf_kernel::boot::Boot;
use zpf_kernel::instance::Codec;
use zpf_kernel::router::{BindMode, InvokeOpts};
use zpf_kernel::state::PluginState;

const PAYLOAD_LEN: usize = 1024;
const WARMUP_ITERS: usize = 1_000;
const SAMPLE_ITERS: usize = 10_000;

const ECHO_PROVIDER_WASM_MANIFEST: &str = include_str!("../plugins/echo-provider-wasm/zpf.toml");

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

fn wasm_target_installed() -> bool {
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let Ok(output) = Command::new(rustc).args(["--print", "sysroot"]).output() else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let sysroot = PathBuf::from(String::from_utf8_lossy(&output.stdout).trim());
    sysroot.join("lib/rustlib/wasm32-wasip2").is_dir()
}

fn build_release_provider_wasm() -> PathBuf {
    if !wasm_target_installed() {
        panic!("缺少 wasm32-wasip2 目标，请先执行 rustup target add wasm32-wasip2");
    }
    let root = workspace_root();
    let target_dir = root.join("target").join("zpf-conformance-wasm");
    let manifest = root.join("crates/zpf-conformance/plugins/echo-provider-wasm/Cargo.toml");
    let output = Command::new(env!("CARGO"))
        .current_dir(&root)
        .arg("build")
        .arg("--manifest-path")
        .arg(&manifest)
        .arg("--release")
        .arg("--target")
        .arg("wasm32-wasip2")
        .arg("--target-dir")
        .arg(&target_dir)
        .arg("--offline")
        .output()
        .unwrap_or_else(|e| panic!("无法运行 cargo build 构建 echo-provider-wasm: {e}"));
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
                "构建 wasm 组件 echo-provider-wasm 失败，请先执行 rustup target add wasm32-wasip2\n{combined}"
            );
        }
        panic!("构建 release 版 echo-provider-wasm 失败:\n{combined}");
    }
    let artifact = target_dir.join("wasm32-wasip2/release/echo_provider_wasm.wasm");
    assert!(
        artifact.is_file(),
        "构建之后找不到 release wasm 产物 {}: {combined}",
        artifact.display()
    );
    artifact
}

/// 在升序排列的非空样本切片上按 nearest-rank 计算精确分位数（`quantile` 属于 `(0.0, 1.0]`）。
fn percentile(sorted: &[u64], quantile: f64) -> u64 {
    assert!(!sorted.is_empty(), "样本不能为空");
    let rank = ((sorted.len() as f64) * quantile).ceil() as usize;
    let idx = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[idx]
}

fn format_ns_and_us(ns: u64) -> String {
    let us = (ns as f64) / 1_000.0;
    format!("{ns} ns ({us:.1} µs)")
}

fn main() {
    if cfg!(debug_assertions) {
        eprintln!("必须以 release 模式运行：cargo bench -p zpf-conformance --bench wasm_unary");
        std::process::exit(2);
    }

    let uname = run_cmd("uname", &["-srm"]).unwrap_or_else(|| "未知".to_string());
    let rustc_bin = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let rustc_ver = run_cmd(&rustc_bin, &["-V"]).unwrap_or_else(|| "未知".to_string());
    #[cfg(target_os = "macos")]
    let cpu = run_cmd("sysctl", &["-n", "machdep.cpu.brand_string"])
        .unwrap_or_else(|| "未知".to_string());
    #[cfg(not(target_os = "macos"))]
    let cpu = "见系统信息".to_string();

    let wasm_artifact = build_release_provider_wasm();

    let rt = Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("创建 tokio 运行时失败");

    let mut samples_ns = rt.block_on(async {
        let app_dir = tempfile::tempdir().expect("创建临时应用目录失败");
        let echo_artifacts = app_dir.path().join("plugins/echo/artifacts");
        fs::create_dir_all(&echo_artifacts).unwrap();
        fs::copy(
            &wasm_artifact,
            echo_artifacts.join("echo_provider_wasm.wasm"),
        )
        .unwrap();
        fs::write(
            app_dir.path().join("plugins/echo/zpf.toml"),
            ECHO_PROVIDER_WASM_MANIFEST,
        )
        .unwrap();

        let profile_path = app_dir.path().join("zpf.app.toml");
        let profile = format!(
            "schema = 1\n\n[app]\nname = \"bench-wasm-unary\"\n\n\
             [publishers]\nzero = {{ key = \"{PUBLISHER}\" }}\n\n\
             [sources]\ncatalogs = [\"dir:./plugins\"]\n\n\
             [plugins]\n\
             \"zpf.loader.wasm\" = {{ version = \"^1\" }}\n\
             \"test.echo\" = {{ version = \"^1\" }}\n"
        );
        fs::write(&profile_path, profile).unwrap();

        let driver = DriverFactory::new();
        let kernel = Boot::new()
            .profile(&profile_path)
            .static_plugin(&zpf_loader_wasm::PLUGIN)
            .into_builder()
            .expect("Boot 解析配置失败")
            .plugin(driver.spec())
            .build()
            .expect("构建内核失败");
        kernel.start().await.expect("启动内核失败");

        for st in kernel.status() {
            assert_eq!(
                st.state,
                PluginState::Active,
                "插件 {} 未进入 Active: {:?}",
                st.name,
                st.reason
            );
        }

        let host = driver.host();
        let target = host
            .lookup_one("test.echo/echo@^1", None, BindMode::Rebindable)
            .expect("查找 test.echo/echo@^1 失败");

        let payload = Bytes::from(
            (0..PAYLOAD_LEN)
                .map(|i| (i % 251) as u8)
                .collect::<Vec<u8>>(),
        );

        // 先校验一次往返语义与零额外前缀
        let verify = host
            .invoke(
                target,
                "raw-echo",
                payload.clone(),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await
            .expect("raw-echo 校验调用失败");
        assert_eq!(verify.codec, Codec::Raw);
        assert_eq!(verify.payload, payload);

        // 预热 1000 次
        for _ in 0..WARMUP_ITERS {
            let reply = host
                .invoke(
                    target,
                    "raw-echo",
                    payload.clone(),
                    Codec::Raw,
                    InvokeOpts::default(),
                )
                .await
                .expect("预热调用失败");
            assert_eq!(black_box(reply.payload.len()), PAYLOAD_LEN);
        }

        // 采样 10000 次（顺序闭环）
        let mut samples = Vec::with_capacity(SAMPLE_ITERS);
        for _ in 0..SAMPLE_ITERS {
            let start = Instant::now();
            let reply = host
                .invoke(
                    target,
                    "raw-echo",
                    payload.clone(),
                    Codec::Raw,
                    InvokeOpts::default(),
                )
                .await
                .expect("采样调用失败");
            let elapsed_ns = u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX);
            assert_eq!(black_box(reply.payload.len()), PAYLOAD_LEN);
            samples.push(elapsed_ns);
        }

        let _ = host.release(target);
        kernel.shutdown().await;
        samples
    });

    samples_ns.sort_unstable();
    let min_ns = samples_ns[0];
    let p50_ns = percentile(&samples_ns, 0.50);
    let p90_ns = percentile(&samples_ns, 0.90);
    let p99_ns = percentile(&samples_ns, 0.99);
    let max_ns = *samples_ns.last().expect("样本非空");

    println!("# native -> wasm 一元调用延迟基准（1 KiB 载荷，Codec::Raw）");
    println!();
    println!("## 测量环境");
    println!("- uname -srm: {uname}");
    println!("- CPU: {cpu}");
    println!("- rustc: {rustc_ver}");
    println!("- 宿主二进制 profile: release");
    println!(
        "- wasm 组件: {} (release, wasm32-wasip2)",
        wasm_artifact.display()
    );
    println!("- 载荷大小: {PAYLOAD_LEN} B (Codec::Raw, 方法 raw-echo, 无业务额外分配)");
    println!("- 预热次数: {WARMUP_ITERS}");
    println!("- 采样次数: {}", samples_ns.len());
    println!();
    println!("## 结果");
    println!("- min: {}", format_ns_and_us(min_ns));
    println!("- p50: {}", format_ns_and_us(p50_ns));
    println!("- p90: {}", format_ns_and_us(p90_ns));
    println!("- p99: {}", format_ns_and_us(p99_ns));
    println!("- max: {}", format_ns_and_us(max_ns));
}
