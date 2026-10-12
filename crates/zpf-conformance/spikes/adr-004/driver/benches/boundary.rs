//! 跨边界调用延迟基准（ADR-004）：1 KiB 载荷。`a_full_wt*` 是 `Raw`、不含 CBOR；`a_full_cbor_wt*` 含 CBOR 编解码。
//!
//! 运行（在仓库根目录，**release**，只在 `cargo bench` 时运行，不进入 `cargo test`）：
//!
//! ```text
//! cargo bench -p adr004-driver --bench boundary -- --warm-up-time 1 --measurement-time 3
//! ```
//!
//! # 测量定义
//!
//! 每个场景都是**顺序闭环**：调用方 `await` 一次调用完成之后再发起下一次（同一时刻只有一个调用在途），
//! 测的是“空闲系统上单次调用的端到端耗时”，不是吞吐。
//!
//! | 场景 | 路径 |
//! | --- | --- |
//! | `timer_floor` | 空 Future：只有 `Instant::now()` 两次读取与 `await` 的下限 |
//! | `base_a_direct` | 基线：同进程直接调用方案 A 插件的处理函数 `Plugin::invoke`（`spike-echo` 的 rlib） |
//! | `base_b_direct`、`base_b_yield_direct` | 基线：同进程直接 `await` 方案 B 插件的异步处理函数（`spike-ffi` 的 rlib） |
//! | `floor_thread_roundtrip` | 下限参照：两个普通线程用 `mpsc` 往返一次 1 KiB（不涉及 SDK、tokio、FFI），即操作系统的“唤醒另一个线程再被唤醒回来”的开销 |
//! | `floor_tokio_spawn_hop` | 下限参照：向另一个 1 工作线程的 tokio 运行时 `spawn` 一个立即完成的任务并 `await` 它（SDK 跨运行时调度的模式，不含 FFI） |
//! | `a_full_wt{1,2}` | **(a)** 方案 A 全链路：内核 `Router` -> `NativeInstance` -> dlopen 的 cdylib（SDK 自建运行时，工作线程处理）-> `ZCompletion` -> 返回 |
//! | `a_full_cbor_wt{1,2}` | 与 `a_full_wt*` 同一条全链路，载荷是 1024 字节的 CBOR 字节串。计时含调用方编码、插件解码后再编码、调用方解码 |
//! | `b_ffi_echo`、`b_ffi_yield` | **(b)** 方案 B 原型：dlopen 的 cdylib 导出返回 `FfiFuture` 的函数，宿主 tokio 运行时 `.await` |
//! | `c_boundary_wt{1,2}_tokio` | **(c)** A 的“仅边界”原型：直接 `ZInstanceVTable.invoke` + `ZCompletion`，调用方是 tokio 任务（oneshot 唤醒） |
//! | `c_boundary_wt1_sync` | (c) 的变体：调用方是普通线程，用 `mpsc` 阻塞等待（与 tokio 唤醒路径对照，帮助分析时间花在哪里） |
//!
//! “额外延迟” = 经过边界的耗时 − 对应基线的耗时。(b) 与 (c) 同样只含边界，可以直接比较；(a) 额外含内核路由与完成表。
//!
//! # 统计
//!
//! 每个场景先后做两件事：
//!
//! 1. **criterion** 的 `iter_custom` 批量计时（criterion 自己决定每个样本的迭代数，样本数默认 100）：给出 slope 估计，
//!    以及从 `new/sample.json` 算出的“每样本均值（总时间/迭代数）的中位数”。批量均值不受计时器分辨率影响，适合亚微秒场景；
//! 2. **逐次调用计时**：先预热 1 秒，再对每次调用单独用 `Instant` 计时，记入 hdrhistogram（3 位有效数字），
//!    样本数默认 200000（环境变量 `ADR004_SAMPLES` 可改），报告 p50、p90、p99、p99.9、最小、最大。
//!    注意 `Instant` 的分辨率：Apple Silicon 上约 41.7 ns（24 MHz 计数器），`timer_floor` 场景给出了这个下限。
//!
//! 环境变量：`ADR004_ONLY=子串` 只运行名字包含该子串的场景；`ADR004_SAMPLES=N` 逐次计时的样本数。

use std::future::Future;
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use adr004_driver::app::{AppDir, Env, Kind};
use adr004_driver::boundary::RawPlugin;
use adr004_driver::ffi::FfiPlugin;
use adr004_driver::plugins::{build_plugin_libs, workspace_root, PluginLibs, Profile};
use bytes::Bytes;
use criterion::Criterion;
use hdrhistogram::Histogram;
use spike_echo::SpikeEcho;
use tokio::runtime::{Builder, Runtime};
use zpf_sdk::{Call, Codec, Metadata, Plugin};

/// 一个场景的结果。
#[derive(Debug)]
struct Row {
    name: String,
    crit_slope_ns: Option<f64>,
    crit_sample_median_ns: Option<f64>,
    p50: u64,
    p90: u64,
    p99: u64,
    p999: u64,
    min: u64,
    max: u64,
    samples: u64,
}

struct Bench {
    criterion: Criterion,
    rt: Runtime,
    libs: PluginLibs,
    scratch: tempfile::TempDir,
    rows: Vec<Row>,
    samples: usize,
    only: Option<String>,
    payload: Bytes,
}

fn criterion_home() -> PathBuf {
    if let Ok(home) = std::env::var("CRITERION_HOME") {
        return PathBuf::from(home);
    }
    if let Ok(dir) = std::env::var("CARGO_TARGET_DIR") {
        return PathBuf::from(dir).join("criterion");
    }
    workspace_root().join("target").join("criterion")
}

fn read_json(path: &Path) -> Option<serde_json::Value> {
    serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()
}

/// 从 criterion 的输出里读出 slope 估计与“每样本均值的中位数”。
fn criterion_numbers(name: &str) -> (Option<f64>, Option<f64>) {
    let dir = criterion_home().join("boundary").join(name).join("new");
    let slope = read_json(&dir.join("estimates.json")).and_then(|v| {
        v["slope"]["point_estimate"]
            .as_f64()
            .or_else(|| v["mean"]["point_estimate"].as_f64())
    });
    let median = read_json(&dir.join("sample.json")).and_then(|v| {
        let iters = v["iters"].as_array()?;
        let times = v["times"].as_array()?;
        let mut per: Vec<f64> = iters
            .iter()
            .zip(times)
            .filter_map(|(i, t)| Some(t.as_f64()? / i.as_f64()?))
            .collect();
        if per.is_empty() {
            return None;
        }
        per.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let n = per.len();
        Some(if n % 2 == 1 {
            per[n / 2]
        } else {
            (per[n / 2 - 1] + per[n / 2]) / 2.0
        })
    });
    (slope, median)
}

impl Bench {
    fn enabled(&self, name: &str) -> bool {
        self.only
            .as_ref()
            .map_or(true, |only| name.contains(only.as_str()))
    }

    /// 复制一份 cdylib 到临时目录（每个场景用不同的文件，互不共享映像）。
    fn copy_lib(&self, crate_name: &str, tag: &str) -> PathBuf {
        let source = self.libs.path(crate_name);
        let dest = self.scratch.path().join(format!(
            "{}{}_{tag}{}",
            std::env::consts::DLL_PREFIX,
            crate_name.replace('-', "_"),
            std::env::consts::DLL_SUFFIX
        ));
        std::fs::copy(&source, &dest).unwrap();
        dest
    }

    /// 运行一个场景：criterion 批量计时，然后逐次计时记直方图。
    fn run<F, Fut>(&mut self, name: &str, call: F)
    where
        F: Fn() -> Fut,
        Fut: Future<Output = ()>,
    {
        println!("\n=== 场景 {name} ===");
        let rt = &self.rt;
        {
            let mut group = self.criterion.benchmark_group("boundary");
            group.bench_function(name, |b| {
                b.iter_custom(|iters| {
                    rt.block_on(async {
                        let start = Instant::now();
                        for _ in 0..iters {
                            call().await;
                        }
                        start.elapsed()
                    })
                })
            });
            group.finish();
        }
        let samples = self.samples;
        let hist = rt.block_on(async {
            let warm = Instant::now();
            while warm.elapsed() < Duration::from_secs(1) {
                call().await;
            }
            let mut hist = Histogram::<u64>::new_with_bounds(1, 100_000_000_000, 3).unwrap();
            for _ in 0..samples {
                let start = Instant::now();
                call().await;
                let ns = u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX);
                hist.record(ns.max(1)).unwrap();
            }
            hist
        });
        let (crit_slope_ns, crit_sample_median_ns) = criterion_numbers(name);
        let row = Row {
            name: name.to_string(),
            crit_slope_ns,
            crit_sample_median_ns,
            p50: hist.value_at_quantile(0.50),
            p90: hist.value_at_quantile(0.90),
            p99: hist.value_at_quantile(0.99),
            p999: hist.value_at_quantile(0.999),
            min: hist.min(),
            max: hist.max(),
            samples: hist.len(),
        };
        println!(
            "逐次计时: p50 {} ns, p99 {} ns（{} 个样本）",
            row.p50, row.p99, row.samples
        );
        self.rows.push(row);
    }

    // ---- 各个场景的装配 ----

    fn floor_thread_roundtrip(&mut self) {
        if !self.enabled("floor_thread_roundtrip") {
            return;
        }
        let (req_tx, req_rx) = std::sync::mpsc::channel::<Bytes>();
        let (resp_tx, resp_rx) = std::sync::mpsc::channel::<Bytes>();
        let worker = std::thread::spawn(move || {
            while let Ok(payload) = req_rx.recv() {
                if resp_tx.send(payload).is_err() {
                    return;
                }
            }
        });
        let payload = self.payload.clone();
        self.run("floor_thread_roundtrip", || async {
            req_tx.send(payload.clone()).unwrap();
            assert_eq!(black_box(resp_rx.recv().unwrap().len()), 1024);
        });
        drop(req_tx);
        worker.join().unwrap();
    }

    fn floor_tokio_spawn_hop(&mut self) {
        if !self.enabled("floor_tokio_spawn_hop") {
            return;
        }
        let other = Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let handle = other.handle().clone();
        let payload = self.payload.clone();
        self.run("floor_tokio_spawn_hop", || async {
            let payload = payload.clone();
            let out = handle.spawn(async move { payload }).await.unwrap();
            assert_eq!(black_box(out.len()), 1024);
        });
    }

    fn timer_floor(&mut self) {
        if self.enabled("timer_floor") {
            self.run("timer_floor", || async {});
        }
    }

    fn base_a_direct(&mut self) {
        if !self.enabled("base_a_direct") {
            return;
        }
        let plugin = SpikeEcho;
        let payload = self.payload.clone();
        // `Call` 持有句柄、不能 `Clone`，每次迭代按同样的字段新建（与原先克隆模板的开销相当）
        let template = || Call {
            method: "echo".to_string(),
            payload: payload.clone(),
            codec: Codec::Raw,
            meta: Metadata::default(),
            handles: Vec::new(),
            object_id: 0,
        };
        self.run("base_a_direct", || async {
            let reply = plugin.invoke(template()).await.unwrap();
            assert_eq!(black_box(reply.payload.len()), 1024);
        });
    }

    fn base_b_direct(&mut self) {
        let payload = self.payload.clone();
        if self.enabled("base_b_direct") {
            self.run("base_b_direct", || async {
                let out = spike_ffi::handle(payload.to_vec()).await;
                assert_eq!(black_box(out.len()), 1024);
            });
        }
        if self.enabled("base_b_yield_direct") {
            self.run("base_b_yield_direct", || async {
                let out = spike_ffi::handle_yield(payload.to_vec()).await;
                assert_eq!(black_box(out.len()), 1024);
            });
        }
    }

    fn b_ffi(&mut self) {
        if !self.enabled("b_ffi") {
            return;
        }
        let plugin = FfiPlugin::load(&self.copy_lib("spike-ffi", "b"));
        let payload = self.payload.clone();
        // 先验证正确性再测量
        assert_eq!(self.rt.block_on(plugin.echo(&payload)), payload);
        assert_eq!(self.rt.block_on(plugin.echo_yield(&payload)), payload);
        if self.enabled("b_ffi_echo") {
            self.run("b_ffi_echo", || async {
                assert_eq!(black_box(plugin.echo(&payload).await.len()), 1024);
            });
        }
        if self.enabled("b_ffi_yield") {
            self.run("b_ffi_yield", || async {
                assert_eq!(black_box(plugin.echo_yield(&payload).await.len()), 1024);
            });
        }
    }

    fn c_boundary(&mut self, worker_threads: u32) {
        let tokio_name = format!("c_boundary_wt{worker_threads}_tokio");
        let sync_name = format!("c_boundary_wt{worker_threads}_sync");
        let want_sync = worker_threads == 1 && self.enabled(&sync_name);
        if !self.enabled(&tokio_name) && !want_sync {
            return;
        }
        let plugin = RawPlugin::load(
            &self.copy_lib("spike-echo", &format!("c{worker_threads}")),
            worker_threads,
        );
        let payload = self.payload.clone();
        assert_eq!(
            self.rt.block_on(plugin.invoke("echo", &payload)).unwrap(),
            payload
        );
        if self.enabled(&tokio_name) {
            self.run(&tokio_name, || async {
                let out = plugin.invoke("echo", &payload).await.unwrap();
                assert_eq!(black_box(out.len()), 1024);
            });
        }
        if want_sync {
            // 调用方不是 tokio 任务：`block_on` 里的 Future 立即完成，真正的等待发生在 `mpsc::recv`
            self.run(&sync_name, || async {
                let out = plugin.invoke_blocking("echo", &payload).unwrap();
                assert_eq!(black_box(out.len()), 1024);
            });
        }
    }

    fn a_full(&mut self, worker_threads: u32) {
        let name = format!("a_full_wt{worker_threads}");
        if !self.enabled(&name) {
            return;
        }
        let app = AppDir::create(&self.libs, Kind::Echo, 1, Some(worker_threads));
        let env = self.rt.block_on(Env::start(app));
        let payload = self.payload.clone();
        let reply = self
            .rt
            .block_on(env.call(0, "echo", payload.clone()))
            .unwrap();
        assert_eq!(reply.payload, payload);
        self.run(&name, || async {
            let reply = env.call(0, "echo", payload.clone()).await.unwrap();
            assert_eq!(black_box(reply.payload.len()), 1024);
        });
        self.rt.block_on(env.shutdown());
    }

    /// 与 `a_full` 同一条内核路径，把 1024 字节编成 CBOR 字节串再调用 `echo_cbor`。
    ///
    /// 计时包含调用方 `to_vec`、插件 `from_slice` 后再 `to_vec`、调用方 `from_slice`。
    /// 线上长度是 1027 字节（`0x59 0x04 0x00` 加 1024 字节）。
    fn a_full_cbor(&mut self, worker_threads: u32) {
        let name = format!("a_full_cbor_wt{worker_threads}");
        if !self.enabled(&name) {
            return;
        }
        let app = AppDir::create(&self.libs, Kind::Echo, 1, Some(worker_threads));
        let env = self.rt.block_on(Env::start(app));
        let raw = self.payload.clone();
        let encode = move || {
            let body = zpf_codec::serde_support::serde_bytes::Bytes::new(raw.as_ref());
            Bytes::from(zpf_codec::serde_support::to_vec(&body).expect("CBOR 编码"))
        };
        let reply = self
            .rt
            .block_on(env.call_with(0, "echo_cbor", encode(), zpf_kernel::instance::Codec::Cbor))
            .unwrap();
        let decoded: zpf_codec::serde_support::serde_bytes::ByteBuf =
            zpf_codec::serde_support::from_slice(&reply.payload).unwrap();
        assert_eq!(decoded.as_ref(), self.payload.as_ref());
        let raw = self.payload.clone();
        self.run(&name, || async {
            let body = zpf_codec::serde_support::serde_bytes::Bytes::new(raw.as_ref());
            let payload = Bytes::from(zpf_codec::serde_support::to_vec(&body).unwrap());
            let reply = env
                .call_with(0, "echo_cbor", payload, zpf_kernel::instance::Codec::Cbor)
                .await
                .unwrap();
            let decoded: zpf_codec::serde_support::serde_bytes::ByteBuf =
                zpf_codec::serde_support::from_slice(&reply.payload).unwrap();
            assert_eq!(black_box(decoded.len()), 1024);
        });
        self.rt.block_on(env.shutdown());
    }
}

fn print_report(rows: &[Row]) {
    println!("\n## 结果汇总（单位 ns）\n");
    println!("| 场景 | criterion slope | criterion 每样本均值的中位数 | 逐次 p50 | p90 | p99 | p99.9 | 最小 | 最大 | 样本数 |");
    println!("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |");
    let f = |v: Option<f64>| v.map_or("-".to_string(), |v| format!("{v:.0}"));
    for r in rows {
        println!(
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            r.name,
            f(r.crit_slope_ns),
            f(r.crit_sample_median_ns),
            r.p50,
            r.p90,
            r.p99,
            r.p999,
            r.min,
            r.max,
            r.samples
        );
    }
}

fn main() {
    if cfg!(debug_assertions) {
        eprintln!("必须用 release 编译运行：cargo bench -p adr004-driver --bench boundary");
        std::process::exit(2);
    }
    println!("# 跨边界调用延迟（1 KiB；Raw 与 CBOR）\n\n## 测量环境\n");
    adr004_driver::sysinfo::print_environment();
    println!("- 插件构建 profile: release（由 build_plugin_libs(Profile::Release) 构建）");

    let samples = std::env::var("ADR004_SAMPLES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(200_000);
    let mut bench = Bench {
        criterion: Criterion::default().configure_from_args(),
        // 宿主运行时：两个工作线程；调用方循环在 `block_on` 里（主线程）
        rt: Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap(),
        libs: build_plugin_libs(Profile::Release),
        scratch: tempfile::tempdir().unwrap(),
        rows: Vec::new(),
        samples,
        only: std::env::var("ADR004_ONLY").ok(),
        payload: Bytes::from((0..1024u32).map(|i| (i % 251) as u8).collect::<Vec<u8>>()),
    };

    bench.timer_floor();
    bench.floor_thread_roundtrip();
    bench.floor_tokio_spawn_hop();
    bench.base_a_direct();
    bench.base_b_direct();
    bench.b_ffi();
    bench.c_boundary(1);
    bench.c_boundary(2);
    bench.a_full(1);
    bench.a_full(2);
    bench.a_full_cbor(1);
    bench.a_full_cbor(2);

    bench.criterion.final_summary();
    print_report(&bench.rows);

    let json: Vec<serde_json::Value> = bench
        .rows
        .iter()
        .map(|r| {
            serde_json::json!({
                "scenario": r.name, "criterion_slope_ns": r.crit_slope_ns,
                "criterion_sample_median_ns": r.crit_sample_median_ns,
                "p50_ns": r.p50, "p90_ns": r.p90, "p99_ns": r.p99, "p999_ns": r.p999,
                "min_ns": r.min, "max_ns": r.max, "samples": r.samples,
            })
        })
        .collect();
    let out_dir = workspace_root().join("target").join("adr004");
    std::fs::create_dir_all(&out_dir).unwrap();
    let path = out_dir.join("boundary-latency.json");
    std::fs::write(&path, serde_json::to_string_pretty(&json).unwrap()).unwrap();
    println!("\n原始数据已写入 {}", path.display());
}
