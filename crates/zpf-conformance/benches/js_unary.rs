//! native -> JS（stdio ZPP，1 KiB 载荷，`Codec::Raw`）一元调用延迟基准（M3-3 校准）。
//!
//! 运行方式：
//! ```text
//! cargo bench -p zpf-conformance --bench js_unary
//! ```

use std::fs;
use std::hint::black_box;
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
const WARMUP_ITERS: usize = 300;
const SAMPLE_ITERS: usize = 3_000;

const ECHO_PROVIDER_JS_MANIFEST: &str = include_str!("../plugins/js-echo-provider/zpf.toml");
const ECHO_PROVIDER_JS_ENTRY: &str = include_str!("../plugins/js-echo-provider/index.mjs");

fn percentile(sorted: &[u64], quantile: f64) -> u64 {
    assert!(!sorted.is_empty(), "样本不能为空");
    let rank = ((sorted.len() as f64) * quantile).ceil() as usize;
    let idx = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[idx]
}

fn main() {
    let rt = Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("构建 Tokio 运行时失败");

    rt.block_on(async {
        let tmp = tempfile::Builder::new()
            .prefix("zpf-bench-js-")
            .tempdir()
            .expect("创建基准临时目录失败");
        let echo_dir = tmp.path().join("plugins/echo/artifacts");
        fs::create_dir_all(&echo_dir).unwrap();
        fs::write(echo_dir.join("index.mjs"), ECHO_PROVIDER_JS_ENTRY).unwrap();
        fs::write(
            tmp.path().join("plugins/echo/zpf.toml"),
            ECHO_PROVIDER_JS_MANIFEST,
        )
        .unwrap();

        let profile_path = tmp.path().join("zpf.app.toml");
        let profile = format!(
            "schema = 1\n\n[app]\nname = \"js-unary-bench\"\n\n[publishers]\nzero = {{ key = \"{PUBLISHER}\" }}\n\n\
             [sources]\ncatalogs = [\"dir:./plugins\"]\n\n[plugins]\n\"zpf.loader.js\" = {{ version = \"^1\" }}\n\"test.echo\" = {{ version = \"^1\" }}\n"
        );
        fs::write(&profile_path, profile).unwrap();

        let driver = DriverFactory::new();
        let kernel = Boot::new()
            .profile(&profile_path)
            .static_plugin(&zpf_loader_js::PLUGIN)
            .into_builder()
            .expect("Boot 失败")
            .plugin(driver.spec())
            .build()
            .expect("构建内核失败");
        kernel.start().await.expect("启动内核失败");
        assert_eq!(kernel.state("test.echo"), Some(PluginState::Active));

        let host = driver.host();
        let echo = host
            .lookup_one("test.echo/echo@^1", None, BindMode::Sticky)
            .expect("查找 test.echo 失败");
        let payload = Bytes::from(vec![0x5a_u8; PAYLOAD_LEN]);

        for _ in 0..WARMUP_ITERS {
            let reply = host
                .invoke(
                    echo,
                    "raw-echo",
                    black_box(payload.clone()),
                    Codec::Raw,
                    InvokeOpts::default(),
                )
                .await
                .expect("预热调用失败");
            assert_eq!(reply.payload.len(), PAYLOAD_LEN);
        }

        let mut samples_ns = Vec::with_capacity(SAMPLE_ITERS);
        for _ in 0..SAMPLE_ITERS {
            let t0 = Instant::now();
            let reply = host
                .invoke(
                    echo,
                    "raw-echo",
                    black_box(payload.clone()),
                    Codec::Raw,
                    InvokeOpts::default(),
                )
                .await
                .expect("采样调用失败");
            black_box(reply);
            samples_ns.push(t0.elapsed().as_nanos() as u64);
        }

        samples_ns.sort_unstable();
        let min_us = samples_ns[0] as f64 / 1_000.0;
        let p50_us = percentile(&samples_ns, 0.50) as f64 / 1_000.0;
        let p90_us = percentile(&samples_ns, 0.90) as f64 / 1_000.0;
        let p99_us = percentile(&samples_ns, 0.99) as f64 / 1_000.0;
        let max_us = *samples_ns.last().unwrap() as f64 / 1_000.0;

        println!("=== native -> JS (stdio ZPP, 1 KiB Raw) 一元调用延迟基准 ===");
        println!("样本数: {SAMPLE_ITERS} (预热 {WARMUP_ITERS})");
        println!(
            "min = {min_us:.1} µs | p50 = {p50_us:.1} µs | p90 = {p90_us:.1} µs | p99 = {p99_us:.1} µs | max = {max_us:.1} µs"
        );

        let _ = host.release(echo);
        kernel.shutdown().await;
    });
}
