//! `zpf dev <app.toml>` 开发热重载模式。
//!
//! 行为约定（M3-3）：
//! 1. 目录插件免签名直接加载，内置挂载 `wasm`、`proc`、`js`、`exec` 四类官方加载器；
//! 2. 轮询监控 `app.toml`、`contracts/` 与全部 `dir:` 插件来源目录的文件内容指纹（自动排除 `.zpf` 数据目录、`target`、`node_modules` 与 `.git`）；
//! 3. 检测到清单、配置或插件产物变更时，按“停止当前实例 -> 卸载 -> 重新构建并启动内核”自动重载（开发期简化重载，不要求零丢调用）；
//! 4. 若某次保存导致配置或清单暂时语法错误，打印错误并继续监听下一次修复保存，不退出开发守护进程。

use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::oneshot;
use zpf_kernel::boot::{Boot, BootError};
use zpf_kernel::kernel::Kernel;
use zpf_kernel::profile::AppProfile;
use zpf_kernel::source::dir_from_spec;

use crate::format::{format_error_chain, format_status, outcome_of, Outcome};
use crate::{app_boot, print_events, write_line, SharedWriter, CONTRACTS_DIR};

/// 默认文件变更轮询间隔（250 ms）。
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// 计算应用配置、契约目录与所有本地 `dir:` 插件目录的确定性内容快照指纹。
///
/// 使用文件内容哈希（FNV-1a 64-bit + 字节长度）而非仅依赖文件系统时间戳，
/// 避免亚毫秒级快速连续修改因文件系统 mtime 精度不足漏检。
pub fn compute_watch_snapshot(app_path: &Path) -> BTreeMap<PathBuf, (u64, u64)> {
    let mut snapshot = BTreeMap::new();
    record_file(app_path, &mut snapshot);

    let base_dir = app_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let contracts_dir = base_dir.join(CONTRACTS_DIR);
    if contracts_dir.is_dir() {
        walk_dir(&contracts_dir, &mut snapshot);
    }

    if let Ok(raw) = std::fs::read_to_string(app_path) {
        if let Ok(profile) = AppProfile::parse(&raw, &app_path.display().to_string()) {
            for spec in &profile.sources.catalogs {
                if spec.starts_with("dir:") {
                    if let Ok(dir) = dir_from_spec(spec, base_dir) {
                        if dir.is_dir() {
                            walk_dir(&dir, &mut snapshot);
                        }
                    }
                }
            }
        }
    }

    snapshot
}

fn walk_dir(dir: &Path, out: &mut BTreeMap<PathBuf, (u64, u64)>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        // 排除运行时可写数据目录与构建缓存，防止插件自身写数据触发死循环重载
        if matches!(name, ".zpf" | "target" | "node_modules" | ".git") {
            continue;
        }
        if path.is_dir() {
            walk_dir(&path, out);
        } else if path.is_file() {
            record_file(&path, out);
        }
    }
}

fn record_file(path: &Path, out: &mut BTreeMap<PathBuf, (u64, u64)>) {
    let Ok(bytes) = std::fs::read(path) else {
        return;
    };
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in &bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    out.insert(path.to_path_buf(), (bytes.len() as u64, hash));
}

struct RunningGeneration {
    kernel: Kernel,
    flush_tx: oneshot::Sender<()>,
    printer: tokio::task::JoinHandle<()>,
    start_failed: bool,
}

impl RunningGeneration {
    async fn stop_and_unload(self, out: &SharedWriter, print_final_status: bool) -> Outcome {
        self.kernel.shutdown().await;
        let _ = self.flush_tx.send(());
        let _ = self.printer.await;
        let statuses = self.kernel.status();
        if print_final_status {
            for st in &statuses {
                write_line(out, &format_status(st));
            }
        }
        outcome_of(&statuses, self.start_failed)
    }
}

async fn start_generation(
    app_path: &Path,
    customize: &(dyn Fn(Boot) -> Result<Kernel, BootError> + Send + Sync),
    out: &SharedWriter,
) -> Result<RunningGeneration, BootError> {
    let boot = app_boot(app_path);
    let kernel = customize(boot)?;
    let (flush_tx, flush_rx) = oneshot::channel::<()>();
    let printer = tokio::spawn(print_events(kernel.subscribe(), Arc::clone(out), flush_rx));
    let start_failed = match kernel.start().await {
        Ok(()) => false,
        Err(e) => {
            tracing::error!("zpf dev 启动编排存在错误: {e}");
            true
        }
    };
    Ok(RunningGeneration {
        kernel,
        flush_tx,
        printer,
        start_failed,
    })
}

/// 运行 `zpf dev` 循环（支持注入自定义构建钩子供集成测试挂载观测驱动或回调）。
pub async fn execute_dev_with<F, S>(
    app_path: &Path,
    poll_interval: Duration,
    customize: F,
    mut on_generation_started: impl FnMut(usize, &Kernel),
    out: SharedWriter,
    shutdown: S,
) -> Result<Outcome, BootError>
where
    F: Fn(Boot) -> Result<Kernel, BootError> + Send + Sync,
    S: Future<Output = ()>,
{
    let mut last_snapshot = compute_watch_snapshot(app_path);
    let mut generation_idx: usize = 1;
    let mut current: Option<RunningGeneration> =
        Some(start_generation(app_path, &customize, &out).await?);
    if let Some(gen_ref) = &current {
        on_generation_started(generation_idx, &gen_ref.kernel);
    }
    tracing::info!(
        generation = generation_idx,
        "zpf dev 开发模式已启动，正在监听插件与配置变更..."
    );

    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => {
                break;
            }
            _ = tokio::time::sleep(poll_interval) => {
                let next_snapshot = compute_watch_snapshot(app_path);
                if next_snapshot != last_snapshot {
                    last_snapshot = next_snapshot;
                    generation_idx += 1;
                    tracing::info!(
                        generation = generation_idx,
                        "检测到文件变更，执行停止 -> 卸载 -> 重新装入"
                    );
                    if let Some(running) = current.take() {
                        let _ = running.stop_and_unload(&out, false).await;
                    }
                    match start_generation(app_path, &customize, &out).await {
                        Ok(new_gen) => {
                            on_generation_started(generation_idx, &new_gen.kernel);
                            current = Some(new_gen);
                        }
                        Err(err) => {
                            eprintln!("{}", format_error_chain(&err));
                            tracing::warn!("重载构建失败，等待下一次文件保存重试...");
                        }
                    }
                }
            }
        }
    }

    match current {
        Some(running) => Ok(running.stop_and_unload(&out, true).await),
        None => Ok(Outcome::PluginFailed),
    }
}

/// 标准 `zpf dev` 执行入口。
pub async fn execute_dev(
    app_path: &Path,
    poll_interval: Duration,
    out: SharedWriter,
    shutdown: impl Future<Output = ()>,
) -> Result<Outcome, BootError> {
    execute_dev_with(
        app_path,
        poll_interval,
        |boot| boot.build(),
        |_, _| {},
        out,
        shutdown,
    )
    .await
}
