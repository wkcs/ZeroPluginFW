//! 测量 N 个 native 插件（方案 A）的线程数与常驻内存。
//!
//! 用法（在仓库根目录，**必须 release**）：
//!
//! ```text
//! cargo run --release -p adr004-driver --bin footprint -- [--reps 7] [--count 30] [--kinds echo,fetch]
//! ```
//!
//! 每次测量都在一个**独立的子进程**里完成（本程序以 `child` 子命令重新启动自己）：
//!
//! - 基线子进程：内核已启动，只有驱动插件（纯 Rust，没有运行时、没有线程），零个 native 插件；
//! - 对比子进程：内核启动，并通过 `Boot` 真正 `dlopen` N 个**不同文件**的动态库副本（清单名字也各不相同），
//!   每个插件完成一次 1 KiB 回显调用（确保它的运行时真正拉起工作线程），并校验 N 份映像的静态变量地址互不相同。
//!
//! 子进程就绪后空闲等待，由**父进程**用 `ps`（macOS）或 `/proc`（Linux）读取它的 RSS 与线程数，
//! 读取动作不扰动被测进程。每种配置重复 `--reps` 次，基线与对比交替执行（奇偶轮先后顺序对调），
//! 增量按“同一轮的对比减基线”计算。

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use adr004_driver::app::{AppDir, Env, Kind};
use adr004_driver::plugins::{build_plugin_libs, Profile};
use adr004_driver::procstat::{read_process_stats, ProcStats};
use adr004_driver::stats::summarize;
use bytes::Bytes;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("child") {
        child(&args[1..]);
    } else {
        orchestrate(&args);
    }
}

fn arg_value(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

// ---------------------------------------------------------------------------
// 子进程
// ---------------------------------------------------------------------------

/// 子进程：启动内核（可能带 N 个插件），完成一次调用，打印 READY，然后等待父进程关闭 stdin。
fn child(args: &[String]) {
    let workdir = PathBuf::from(arg_value(args, "--workdir").expect("缺少 --workdir"));
    let expect: usize = arg_value(args, "--expect")
        .expect("缺少 --expect")
        .parse()
        .expect("--expect 应当是整数");

    // 宿主运行时：两个工作线程，基线与对比一致
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("创建宿主运行时失败");
    runtime.block_on(async {
        let env = Env::start_from_profile(&workdir.join("zpf.app.toml"), expect, None).await;
        let payload = Bytes::from(vec![0xABu8; 1024]);
        for index in 0..env.targets.len() {
            let reply = env
                .call(index, "echo", payload.clone())
                .await
                .unwrap_or_else(|e| panic!("第 {index} 个插件调用失败: {e}"));
            assert_eq!(reply.payload, payload);
        }
        if expect > 0 {
            env.distinct_static_addrs().await;
        }
        // 保持内核存活直到进程退出：不做关闭，退出时由操作系统回收
        std::mem::forget(env);
    });
    println!("READY {}", peak_rss_kib());
    std::io::stdout().flush().unwrap();
    // 空闲等待，直到父进程关闭 stdin
    let mut sink = String::new();
    let _ = std::io::stdin().read_line(&mut sink);
    // 不执行运行时与插件的析构，直接退出
    std::process::exit(0);
}

/// 本进程到目前为止的峰值常驻内存（KiB），来自 `getrusage`：与 `ps` 的“当前 RSS”相互独立的另一个读数。
/// macOS 的 `ru_maxrss` 单位是字节，Linux 是 KiB。
#[cfg(unix)]
fn peak_rss_kib() -> u64 {
    // SAFETY: `rusage` 是纯数据结构，全零是合法的初始值；`getrusage` 只写入它。
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: `usage` 是有效的可写位置。
    let code = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
    assert_eq!(code, 0, "getrusage 失败");
    let raw = u64::try_from(usage.ru_maxrss).unwrap_or(0);
    if cfg!(target_os = "macos") {
        raw / 1024
    } else {
        raw
    }
}

#[cfg(not(unix))]
fn peak_rss_kib() -> u64 {
    0
}

// ---------------------------------------------------------------------------
// 父进程
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct Sample {
    stats: ProcStats,
    /// macOS 上用 `proc_pidinfo` 的交叉校验值
    cross_check: Option<ProcStats>,
    /// 子进程自己用 `getrusage` 报告的峰值 RSS（KiB）
    peak_kib: u64,
}

fn measure_child(workdir: &Path, expect: usize) -> Sample {
    let exe = std::env::current_exe().expect("无法确定自身路径");
    let mut child = Command::new(exe)
        .args(["child", "--workdir"])
        .arg(workdir)
        .args(["--expect", &expect.to_string()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("启动子进程失败");
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let peak_kib = loop {
        match lines.next() {
            Some(Ok(line)) if line.starts_with("READY ") => {
                break line["READY ".len()..]
                    .trim()
                    .parse::<u64>()
                    .expect("READY 后应当是峰值 RSS");
            }
            Some(Ok(_)) => {}
            _ => panic!("子进程在就绪之前退出"),
        }
    };
    let pid = child.id();
    // 等待分配与线程启动稳定：先睡 500ms，读两次（间隔 500ms），以第二次为准并检查两次之差
    std::thread::sleep(Duration::from_millis(500));
    let first = read_process_stats(pid).expect("读取子进程失败");
    std::thread::sleep(Duration::from_millis(500));
    let second = read_process_stats(pid).expect("读取子进程失败");
    assert_eq!(
        first.threads, second.threads,
        "线程数在两次读取之间变化了，进程没有稳定"
    );
    #[cfg(target_os = "macos")]
    let cross_check = adr004_driver::procstat::read_via_proc_pidinfo(pid).ok();
    #[cfg(not(target_os = "macos"))]
    let cross_check = None;
    drop(child.stdin.take()); // EOF：子进程退出
    let _ = child.wait();
    Sample {
        stats: second,
        cross_check,
        peak_kib,
    }
}

struct Config {
    label: String,
    kind: Kind,
    /// 写进清单的 worker_threads；`None` 表示不写（SDK 默认值）
    worker_threads: Option<u32>,
}

fn mib(kib: f64) -> f64 {
    kib / 1024.0
}

fn orchestrate(args: &[String]) {
    if cfg!(debug_assertions) {
        eprintln!("必须用 release 构建运行：cargo run --release -p adr004-driver --bin footprint");
        std::process::exit(2);
    }
    let reps: usize =
        arg_value(args, "--reps").map_or(7, |v| v.parse().expect("--reps 应当是整数"));
    let count: usize =
        arg_value(args, "--count").map_or(30, |v| v.parse().expect("--count 应当是整数"));
    let kinds: Vec<Kind> = arg_value(args, "--kinds")
        .unwrap_or_else(|| "echo,fetch".to_string())
        .split(',')
        .map(|name| Kind::from_name(name).unwrap_or_else(|| panic!("未知的插件种类 {name}")))
        .collect();
    assert!(reps >= 5, "每种配置至少重复 5 次");

    println!("# footprint：{count} 个 native 插件（方案 A）的线程数与常驻内存\n");
    println!("## 测量环境\n");
    adr004_driver::sysinfo::print_environment();
    println!("- 重复次数: {reps}（每种配置，基线与对比交替）\n");

    let libs = build_plugin_libs(Profile::Release);
    let mut configs = Vec::new();
    for kind in &kinds {
        configs.push(Config {
            label: format!("{}，worker_threads = 1", kind.name()),
            kind: *kind,
            worker_threads: Some(1),
        });
        configs.push(Config {
            label: format!("{}，worker_threads = 2（当前默认，清单不写）", kind.name()),
            kind: *kind,
            worker_threads: None,
        });
    }

    let baseline_app = AppDir::create(&libs, Kind::Echo, 0, None);
    let mut json_rows = Vec::new();

    for config in &configs {
        let app = AppDir::create(&libs, config.kind, count, config.worker_threads);
        let lib_size = std::fs::metadata(libs.path(config.kind.crate_name()))
            .map(|m| m.len())
            .unwrap_or(0);
        println!("## 配置：{}\n", config.label);
        println!(
            "动态库文件大小：{:.2} MiB（单份 {}）\n",
            lib_size as f64 / 1048576.0,
            config.kind.crate_name()
        );

        let mut base_rss = Vec::new();
        let mut base_thr = Vec::new();
        let mut with_rss = Vec::new();
        let mut with_thr = Vec::new();
        let mut d_rss = Vec::new();
        let mut d_thr = Vec::new();
        let mut cross_diff = Vec::new();
        let mut d_peak = Vec::new();
        println!("| 轮次 | 基线 RSS (MiB) | 基线线程 | {count} 插件 RSS (MiB) | {count} 插件线程 | RSS 增量 (MiB) | 线程增量 | proc_pidinfo 校验 RSS (MiB，基线/对比) |");
        println!("| --- | --- | --- | --- | --- | --- | --- | --- |");
        for rep in 0..reps {
            let (base, with) = if rep.is_multiple_of(2) {
                let b = measure_child(baseline_app.root(), 0);
                let w = measure_child(app.root(), count);
                (b, w)
            } else {
                let w = measure_child(app.root(), count);
                let b = measure_child(baseline_app.root(), 0);
                (b, w)
            };
            let dr = with.stats.rss_kib as f64 - base.stats.rss_kib as f64;
            let dt = f64::from(with.stats.threads) - f64::from(base.stats.threads);
            let cross = match (base.cross_check, with.cross_check) {
                (Some(b), Some(w)) => {
                    cross_diff.push(w.rss_kib as f64 - b.rss_kib as f64);
                    format!(
                        "{:.1} / {:.1}",
                        mib(b.rss_kib as f64),
                        mib(w.rss_kib as f64)
                    )
                }
                _ => "-".to_string(),
            };
            println!(
                "| {} | {:.1} | {} | {:.1} | {} | {:.1} | {} | {} |",
                rep + 1,
                mib(base.stats.rss_kib as f64),
                base.stats.threads,
                mib(with.stats.rss_kib as f64),
                with.stats.threads,
                mib(dr),
                dt,
                cross
            );
            base_rss.push(base.stats.rss_kib as f64);
            base_thr.push(f64::from(base.stats.threads));
            with_rss.push(with.stats.rss_kib as f64);
            with_thr.push(f64::from(with.stats.threads));
            d_rss.push(dr);
            d_peak.push(with.peak_kib as f64 - base.peak_kib as f64);
            d_thr.push(dt);
            json_rows.push(serde_json::json!({
                "config": config.label, "rep": rep + 1,
                "base_rss_kib": base.stats.rss_kib, "base_threads": base.stats.threads,
                "with_rss_kib": with.stats.rss_kib, "with_threads": with.stats.threads,
            }));
        }

        let row = |name: &str, values: &[f64], unit_mib: bool| {
            let s = summarize(values).unwrap();
            let f = |v: f64| {
                if unit_mib {
                    format!("{:.1}", mib(v))
                } else {
                    format!("{v:.0}")
                }
            };
            println!("| {name} | {} | {} | {} |", f(s.median), f(s.min), f(s.max));
        };
        println!("\n汇总（{reps} 轮）：\n");
        println!("| 指标 | 中位数 | 最小 | 最大 |");
        println!("| --- | --- | --- | --- |");
        row("基线 RSS (MiB)", &base_rss, true);
        row("基线线程数", &base_thr, false);
        row(&format!("{count} 插件 RSS (MiB)"), &with_rss, true);
        row(&format!("{count} 插件线程数"), &with_thr, false);
        row("RSS 增量 (MiB)", &d_rss, true);
        row("线程增量", &d_thr, false);
        row("峰值 RSS 增量 (MiB，子进程 getrusage 自报)", &d_peak, true);
        let per_rss: Vec<f64> = d_rss.iter().map(|v| v / count as f64).collect();
        let per_thr: Vec<f64> = d_thr.iter().map(|v| v / count as f64).collect();
        println!(
            "| 单插件平均 RSS 增量 (MiB) | {:.2} | {:.2} | {:.2} |",
            mib(summarize(&per_rss).unwrap().median),
            mib(summarize(&per_rss).unwrap().min),
            mib(summarize(&per_rss).unwrap().max)
        );
        println!(
            "| 单插件平均线程增量 | {:.2} | {:.2} | {:.2} |",
            summarize(&per_thr).unwrap().median,
            summarize(&per_thr).unwrap().min,
            summarize(&per_thr).unwrap().max
        );
        if !cross_diff.is_empty() {
            let s = summarize(&cross_diff).unwrap();
            println!(
                "\nproc_pidinfo 交叉校验的 RSS 增量（MiB）：中位数 {:.1}，最小 {:.1}，最大 {:.1}",
                mib(s.median),
                mib(s.min),
                mib(s.max)
            );
        }
        println!();
    }

    let out_dir = adr004_driver::plugins::workspace_root()
        .join("target")
        .join("adr004");
    std::fs::create_dir_all(&out_dir).unwrap();
    let path = out_dir.join("footprint.json");
    std::fs::write(&path, serde_json::to_string_pretty(&json_rows).unwrap()).unwrap();
    println!("原始数据已写入 {}", path.display());
}
