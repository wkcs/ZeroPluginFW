//! `zpf.log`：官方结构化日志汇聚、按插件级别过滤、内存环形缓冲、实时订阅流与文件落盘插件（ADR-011）。
//!
//! 关键设计：
//! - **不可伪造的调用方盖章**：通过入站 `Call.meta.caller` 提取真实插件名覆盖 `LogRecord.plugin`；
//! - **按插件动态分级**：支持在 `[config]` 设置 `default_level`、`ring_capacity`、`levels = { "<plugin>" = "debug" }` 与可选 `file = "..."`，并可在运行期通过 `set-level` 动态热调；
//! - **有状态蓝绿升级**：实现 `export_state` / `import_state`，升级时无损保留动态日志级别与环形缓冲区记录。

pub mod bindings {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

use std::collections::{BTreeMap, VecDeque};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use bindings::zpf_log::sink::{
    self, Field, LogFilter, LogLevel as WitLogLevel, LogRecord, Sink, SinkServer,
};
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use tokio::sync::broadcast::error::RecvError;
use zpf_sdk::contract::TypedSender;
use zpf_sdk::prelude::*;

const DEFAULT_RING_CAPACITY: usize = 1024;
const BROADCAST_CAPACITY: usize = 512;

tokio::task_local! {
    static CALLER_PLUGIN: String;
}

fn caller_name_from_meta(meta: &Metadata) -> String {
    meta.caller
        .as_deref()
        .and_then(|s| s.split('@').next())
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown")
        .to_string()
}

fn level_rank(level: WitLogLevel) -> u8 {
    match level {
        WitLogLevel::Trace => 0,
        WitLogLevel::Debug => 1,
        WitLogLevel::Info => 2,
        WitLogLevel::Warn => 3,
        WitLogLevel::Error => 4,
    }
}

fn parse_level_str(s: &str) -> Option<WitLogLevel> {
    match s.trim().to_ascii_lowercase().as_str() {
        "trace" => Some(WitLogLevel::Trace),
        "debug" => Some(WitLogLevel::Debug),
        "info" => Some(WitLogLevel::Info),
        "warn" | "warning" => Some(WitLogLevel::Warn),
        "error" => Some(WitLogLevel::Error),
        _ => None,
    }
}

fn level_name(level: WitLogLevel) -> &'static str {
    match level {
        WitLogLevel::Trace => "trace",
        WitLogLevel::Debug => "debug",
        WitLogLevel::Info => "info",
        WitLogLevel::Warn => "warn",
        WitLogLevel::Error => "error",
    }
}

fn matches_filter(rec: &LogRecord, filter: &LogFilter) -> bool {
    if let Some(target_plugin) = &filter.plugin {
        if !target_plugin.is_empty() && &rec.plugin != target_plugin {
            return false;
        }
    }
    if let Some(min) = filter.min_level {
        if level_rank(rec.level) < level_rank(min) {
            return false;
        }
    }
    true
}

#[derive(Debug, Default, Deserialize)]
struct LogPluginConfig {
    default_level: Option<String>,
    ring_capacity: Option<usize>,
    file: Option<PathBuf>,
    #[serde(default)]
    levels: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize)]
struct PersistedField {
    key: String,
    value: String,
}

#[derive(Serialize, Deserialize)]
struct PersistedRecord {
    timestamp_ms: u64,
    plugin: String,
    level: String,
    target: String,
    message: String,
    fields: Vec<PersistedField>,
}

#[derive(Serialize, Deserialize)]
struct PersistedLogState {
    default_level: String,
    levels: BTreeMap<String, String>,
    records: Vec<PersistedRecord>,
}

struct LogState {
    default_level: WitLogLevel,
    ring_capacity: usize,
    levels: BTreeMap<String, WitLogLevel>,
    ring: VecDeque<LogRecord>,
    file_path: Option<PathBuf>,
}

impl LogState {
    fn effective_min_level(&self, plugin: &str) -> WitLogLevel {
        self.levels
            .get(plugin)
            .copied()
            .unwrap_or(self.default_level)
    }
}

struct LogHandler {
    state: Arc<Mutex<LogState>>,
    tx: broadcast::Sender<LogRecord>,
}

/// `zpf.log` 官方插件实例。
pub struct LogPlugin {
    state: Arc<Mutex<LogState>>,
    server: SinkServer<LogHandler>,
}

#[zpf_plugin(manifest = "zpf.toml")]
#[zpf_sdk::async_trait]
impl Plugin for LogPlugin {
    async fn init(ctx: &HostContext) -> Result<Self> {
        let cfg_text = std::str::from_utf8(ctx.config())
            .map_err(|e| Error::invalid_argument(format!("zpf.log 配置不是合法 UTF-8: {e}")))?;
        let parsed: LogPluginConfig = if cfg_text.trim().is_empty() {
            LogPluginConfig::default()
        } else {
            toml::from_str(cfg_text)
                .map_err(|e| Error::invalid_argument(format!("zpf.log 配置解析失败: {e}")))?
        };

        let default_level = parsed
            .default_level
            .as_deref()
            .and_then(parse_level_str)
            .unwrap_or(WitLogLevel::Info);
        let ring_capacity = parsed.ring_capacity.unwrap_or(DEFAULT_RING_CAPACITY).max(1);
        let mut levels = BTreeMap::new();
        for (p, lv) in parsed.levels {
            let parsed_lv = parse_level_str(&lv).ok_or_else(|| {
                Error::invalid_argument(format!("未知的日志级别 `{lv}`（插件 `{p}`）"))
            })?;
            levels.insert(p, parsed_lv);
        }

        let state = Arc::new(Mutex::new(LogState {
            default_level,
            ring_capacity,
            levels,
            ring: VecDeque::with_capacity(ring_capacity.min(256)),
            file_path: parsed.file,
        }));
        let (tx, _) = broadcast::channel(BROADCAST_CAPACITY);

        ctx.register(sink::INTERFACE, &sink::register_attributes())?;
        let server = sink::serve_sink(
            ctx,
            LogHandler {
                state: state.clone(),
                tx,
            },
        );
        Ok(Self { state, server })
    }

    async fn export_state(&self) -> Result<Bytes> {
        let st = self.state.lock().unwrap();
        let snapshot = PersistedLogState {
            default_level: level_name(st.default_level).to_string(),
            levels: st
                .levels
                .iter()
                .map(|(k, v)| (k.clone(), level_name(*v).to_string()))
                .collect(),
            records: st
                .ring
                .iter()
                .map(|r| PersistedRecord {
                    timestamp_ms: r.timestamp_ms,
                    plugin: r.plugin.clone(),
                    level: level_name(r.level).to_string(),
                    target: r.target.clone(),
                    message: r.message.clone(),
                    fields: r
                        .fields
                        .iter()
                        .map(|f| PersistedField {
                            key: f.key.clone(),
                            value: f.value.clone(),
                        })
                        .collect(),
                })
                .collect(),
        };
        let encoded = toml::to_string(&snapshot)
            .map_err(|e| Error::internal(format!("序列化 zpf.log 状态失败: {e}")))?;
        Ok(Bytes::from(encoded))
    }

    async fn import_state(&self, data: Bytes) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let text = std::str::from_utf8(&data)
            .map_err(|e| Error::invalid_argument(format!("导入状态非 UTF-8: {e}")))?;
        let restored: PersistedLogState = toml::from_str(text)
            .map_err(|e| Error::invalid_argument(format!("解析 zpf.log 状态失败: {e}")))?;
        let mut st = self.state.lock().unwrap();
        if let Some(dl) = parse_level_str(&restored.default_level) {
            st.default_level = dl;
        }
        st.levels.clear();
        for (k, v) in restored.levels {
            if let Some(lv) = parse_level_str(&v) {
                st.levels.insert(k, lv);
            }
        }
        st.ring.clear();
        let cap = st.ring_capacity;
        for r in restored.records {
            if st.ring.len() >= cap {
                st.ring.pop_front();
            }
            st.ring.push_back(LogRecord {
                timestamp_ms: r.timestamp_ms,
                plugin: r.plugin,
                level: parse_level_str(&r.level).unwrap_or(WitLogLevel::Info),
                target: r.target,
                message: r.message,
                fields: r
                    .fields
                    .into_iter()
                    .map(|f| Field {
                        key: f.key,
                        value: f.value,
                    })
                    .collect(),
            });
        }
        Ok(())
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        let caller = caller_name_from_meta(&call.meta);
        CALLER_PLUGIN
            .scope(caller, self.server.dispatch(call))
            .await
    }

    async fn open_stream(&self, call: Call, stream: StreamEnd) -> Result<()> {
        let caller = caller_name_from_meta(&call.meta);
        CALLER_PLUGIN
            .scope(caller, self.server.dispatch_stream(call, stream))
            .await
    }
}

fn append_jsonl_line(path: &PathBuf, rec: &LogRecord) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
        let escaped_msg = rec.message.replace('\\', "\\\\").replace('"', "\\\"");
        let _ = writeln!(
            file,
            "{{\"ts\":{},\"plugin\":\"{}\",\"level\":\"{}\",\"target\":\"{}\",\"msg\":\"{}\"}}",
            rec.timestamp_ms,
            rec.plugin,
            level_name(rec.level),
            rec.target,
            escaped_msg
        );
    }
}

#[zpf_sdk::async_trait]
impl Sink for LogHandler {
    async fn emit(&self, mut entry: LogRecord) -> Result<()> {
        let authentic_caller = CALLER_PLUGIN
            .try_with(Clone::clone)
            .unwrap_or_else(|_| "unknown".to_string());
        entry.plugin = authentic_caller;
        if entry.timestamp_ms == 0 {
            entry.timestamp_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
                .unwrap_or(0);
        }

        let file_to_write = {
            let mut st = self.state.lock().unwrap();
            let min_lv = st.effective_min_level(&entry.plugin);
            if level_rank(entry.level) < level_rank(min_lv) {
                return Ok(());
            }
            if st.ring.len() >= st.ring_capacity {
                st.ring.pop_front();
            }
            st.ring.push_back(entry.clone());
            st.file_path.clone()
        };

        if let Some(path) = &file_to_write {
            append_jsonl_line(path, &entry);
        }
        let _ = self.tx.send(entry);
        Ok(())
    }

    async fn set_level(&self, plugin: String, min_level: WitLogLevel) -> Result<()> {
        let mut st = self.state.lock().unwrap();
        if plugin == "*" || plugin.is_empty() {
            st.default_level = min_level;
        } else {
            st.levels.insert(plugin, min_level);
        }
        Ok(())
    }

    async fn recent(&self, filter: LogFilter, limit: u32) -> Result<Vec<LogRecord>> {
        let max_n = limit as usize;
        if max_n == 0 {
            return Ok(Vec::new());
        }
        let st = self.state.lock().unwrap();
        let mut matched: Vec<LogRecord> = st
            .ring
            .iter()
            .rev()
            .filter(|r| matches_filter(r, &filter))
            .take(max_n)
            .cloned()
            .collect();
        matched.reverse();
        Ok(matched)
    }

    async fn tail(&self, filter: LogFilter, out: TypedSender<LogRecord>) -> Result<()> {
        out.accept();
        let mut rx = self.tx.subscribe();
        loop {
            tokio::select! {
                biased;
                () = out.closed() => return Ok(()),
                item = rx.recv() => match item {
                    Ok(rec) => {
                        if matches_filter(&rec, &filter) && out.send(&rec).await.is_err() {
                            return Ok(());
                        }
                    }
                    Err(RecvError::Lagged(_)) => continue,
                    Err(RecvError::Closed) => return Ok(()),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::bindings::zpf_log::sink::{
        Field, LogFilter, LogLevel as WitLogLevel, LogRecord, SinkClient,
    };
    use super::PLUGIN;
    use bytes::Bytes;
    use zpf_codec::serde_support::{from_slice, to_vec};
    use zpf_kernel::ids::InterfaceReq;
    use zpf_kernel::kernel::{Kernel, PluginSpec, UnloadPolicy};

    const PUB_OFFICIAL: &str = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k";

    mod worker_plugin {
        use bytes::Bytes;
        use zpf_sdk::prelude::*;

        pub struct Worker {
            ctx: HostContext,
        }

        #[zpf_sdk::async_trait]
        impl Plugin for Worker {
            async fn init(ctx: &HostContext) -> Result<Self> {
                ctx.register("demo.worker/run@1.0.0", &[])?;
                Ok(Self { ctx: ctx.clone() })
            }

            async fn invoke(&self, _call: Call) -> Result<Reply> {
                self.ctx
                    .emit_log(
                        LogLevel::Debug,
                        "worker::step",
                        "debug-ignored-initially",
                        &[("step", "1")],
                    )
                    .await;
                self.ctx
                    .emit_log(
                        LogLevel::Info,
                        "worker::step",
                        "info-captured",
                        &[("step", "2")],
                    )
                    .await;
                Ok(Reply::new(Bytes::from_static(b"done"), Codec::Raw))
            }
        }

        pub static WORKER_PLUGIN: StaticPlugin = static_plugin::<Worker>(
            r#"
schema = 1

[plugin]
name = "demo.worker"
version = "1.0.0"
publisher = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k"

[runtime]
loader = "native"

[contracts]
"zpf.log" = "^1.0"

[[requires]]
interface = "zpf.log/sink@^1"
optional = true

[[provides]]
interface = "demo.worker/run@1.0.0"
"#,
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn zpf_log_filtering_ring_tail_file_and_adr011_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let log_file = dir.path().join("structured.jsonl");
        let cfg = format!(
            "default_level = \"info\"\nring_capacity = 4\nfile = '{}'\n",
            log_file.display()
        );

        let log_spec = PluginSpec::static_native(&PLUGIN)
            .unwrap()
            .with_config(Bytes::from(cfg));
        let worker_spec = PluginSpec::static_native(&worker_plugin::WORKER_PLUGIN).unwrap();

        let kernel = Kernel::builder()
            .with_host_requires(vec![
                (
                    PUB_OFFICIAL.to_string(),
                    InterfaceReq::parse("zpf.log/sink@^1").unwrap(),
                ),
                (
                    PUB_OFFICIAL.to_string(),
                    InterfaceReq::parse("demo.worker/run@^1").unwrap(),
                ),
            ])
            .plugin(log_spec)
            .plugin(worker_spec)
            .build()
            .unwrap();

        kernel.start().await.unwrap();
        let host = kernel.host_context();
        let log_ref = host
            .lookup_one(
                "zpf.log/sink@^1",
                None,
                zpf_kernel::router::BindMode::Rebindable,
            )
            .unwrap();
        let worker_ref = host
            .lookup_one(
                "demo.worker/run@^1",
                None,
                zpf_kernel::router::BindMode::Rebindable,
            )
            .unwrap();

        // 1) 先订阅实时 tail 流
        let mut tail_end = host
            .open_stream(
                log_ref,
                "tail",
                Bytes::from(
                    to_vec(&LogFilterWrapper {
                        filter: LogFilter {
                            plugin: None,
                            min_level: None,
                        },
                    })
                    .unwrap(),
                ),
                zpf_kernel::instance::Codec::Cbor,
                zpf_kernel::router::InvokeOpts {
                    no_deadline: true,
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        // 2) 触发 worker 执行 HostContext::emit_log（ADR-011）：Debug 被过滤，Info 进入汇聚
        host.invoke(
            worker_ref,
            "go",
            Bytes::new(),
            zpf_kernel::instance::Codec::Raw,
            Default::default(),
        )
        .await
        .unwrap();

        let Some(zpf_kernel::stream::Frame::Data(frame_bytes)) =
            tokio::time::timeout(Duration::from_secs(2), tail_end.rx.recv())
                .await
                .unwrap()
        else {
            panic!("tail 流应收到实时结构化日志帧");
        };
        let tailed: LogRecord = from_slice(&frame_bytes).unwrap();
        assert_eq!(
            tailed.plugin, "demo.worker",
            "调用方身份必须由内核元数据不可伪造地填入"
        );
        assert_eq!(tailed.level, WitLogLevel::Info);
        assert_eq!(tailed.message, "info-captured");
        assert_eq!(
            tailed.fields,
            vec![Field {
                key: "step".into(),
                value: "2".into()
            }]
        );

        // 3) 动态将 demo.worker 级别调低为 Debug 后再次触发，两条都应进入环形缓冲区与文件
        host.invoke(
            log_ref,
            "set-level",
            Bytes::from(
                to_vec(&SetLevelArgs {
                    plugin: "demo.worker".into(),
                    min_level: WitLogLevel::Debug,
                })
                .unwrap(),
            ),
            zpf_kernel::instance::Codec::Cbor,
            Default::default(),
        )
        .await
        .unwrap();

        host.invoke(
            worker_ref,
            "go",
            Bytes::new(),
            zpf_kernel::instance::Codec::Raw,
            Default::default(),
        )
        .await
        .unwrap();

        let recent_rep = host
            .invoke(
                log_ref,
                "recent",
                Bytes::from(
                    to_vec(&RecentArgs {
                        limit: 10,
                        filter: LogFilter {
                            plugin: Some("demo.worker".into()),
                            min_level: None,
                        },
                    })
                    .unwrap(),
                ),
                zpf_kernel::instance::Codec::Cbor,
                Default::default(),
            )
            .await
            .unwrap();
        let records: Vec<LogRecord> = from_slice(&recent_rep.payload).unwrap();
        assert_eq!(records.len(), 3);
        assert_eq!(records[1].level, WitLogLevel::Debug);
        assert!(std::fs::read_to_string(&log_file)
            .unwrap()
            .contains("debug-ignored-initially"));

        // 4) 卸载 zpf.log 后调用 worker：ADR-011 自动回退到 ZHostApi.log，绝不报错崩溃！
        drop(tail_end);
        let _ = SinkClient::with_service;
        kernel
            .unload("zpf.log", UnloadPolicy::Detach)
            .await
            .unwrap();
        let after_unload = host
            .invoke(
                worker_ref,
                "go",
                Bytes::new(),
                zpf_kernel::instance::Codec::Raw,
                Default::default(),
            )
            .await
            .unwrap();
        assert_eq!(&after_unload.payload[..], b"done");

        host.release(log_ref).unwrap();
        host.release(worker_ref).unwrap();
        kernel.shutdown().await;
    }

    #[derive(serde::Serialize)]
    struct LogFilterWrapper {
        filter: LogFilter,
    }

    #[derive(serde::Serialize)]
    struct SetLevelArgs {
        plugin: String,
        #[serde(rename = "min-level")]
        min_level: WitLogLevel,
    }

    #[derive(serde::Serialize)]
    struct RecentArgs {
        limit: u32,
        filter: LogFilter,
    }
}
