//! `host_group` 同组 JS 插件共享单进程守护管理（03 章第 5.2 节）。
//!
//! 运行目录、分组、引擎类型与路径、网络权限和额外模块均相同的插件共享一个
//! `zpf-js-host --group-control <uds>` 子进程，但每个插件各自建立独立的 UDS ZPP 数据连接；
//! 组内引用计数归零时优雅关闭守护进程，任一成员触发故障或进程被强杀时整组连接同步断开并自动驱逐失效记录。
//!
//! 安全警告：显式 `host_group` 仅限同引擎、同权限的互信插件合池使用（因 Deno 组进程使用无限制
//! `--allow-read` 及 `plugin_data.parent()`，Node 组进程未开启 `--permission`）。

#[cfg(unix)]
mod imp {
    use std::collections::{BTreeMap, HashMap};
    use std::path::{Path, PathBuf};
    use std::process::Stdio;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::time::Duration;

    use serde::{Deserialize, Serialize};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
    use tokio::process::{Child, Command};
    use tokio::sync::Mutex as AsyncMutex;
    use zpf_abi::status;
    use zpf_loader_proc::adapter::SpawnStrategy;
    use zpf_loader_proc::env_policy::EnvPolicy;
    use zpf_loader_proc::host_bridge::HostSlot;
    use zpf_loader_proc::load::loader_runtime;
    use zpf_loader_proc::options::ProcLoadError;
    use zpf_loader_proc::process::{spawn_stream_logger, ManagedChild};
    use zpf_zpp::transport::{UdsCleanupGuard, UdsServer};
    use zpf_zpp::ZppCodec;

    use crate::engine::{JsEngineKind, ResolvedEngine};
    use crate::options::JsRuntimeOptions;
    use crate::sandbox_args::{
        build_deno_import_map_arg, infer_sdk_root, serialize_extra_modules_env,
    };

    #[derive(Serialize)]
    struct MountCommand<'a> {
        cmd: &'static str,
        id: u64,
        plugin_id: &'a str,
        entry: &'a str,
        socket: &'a str,
        codec: &'a str,
    }

    #[derive(Deserialize)]
    struct MountAck {
        id: u64,
        ok: bool,
        pid: Option<u32>,
    }

    struct GroupDaemon {
        pid: Option<u32>,
        child: Child,
        ctrl_writer: OwnedWriteHalf,
        ctrl_reader: BufReader<OwnedReadHalf>,
        ctrl_guard: UdsCleanupGuard,
        active_sessions: usize,
        next_req_id: AtomicU64,
    }

    impl GroupDaemon {
        fn is_alive(&mut self) -> bool {
            matches!(self.child.try_wait(), Ok(None))
        }

        async fn shutdown_and_reap(mut self) {
            let _ = self
                .ctrl_writer
                .write_all(b"{\"cmd\":\"shutdown\"}\n")
                .await;
            let _ = self.ctrl_writer.flush().await;
            if tokio::time::timeout(Duration::from_millis(500), self.child.wait())
                .await
                .is_err()
            {
                let _ = self.child.kill().await;
                let _ = self.child.wait().await;
            }
            let mut g = self.ctrl_guard;
            g.cleanup();
        }

        async fn force_kill(mut self) {
            let _ = self.child.kill().await;
            let _ = self.child.wait().await;
            let mut g = self.ctrl_guard;
            g.cleanup();
        }
    }

    /// 同类引擎可能来自不同的宿主批准路径，分组时必须同时区分类型和可执行文件。
    type GroupKey = (
        PathBuf,
        String,
        (JsEngineKind, PathBuf),
        Vec<String>,
        Vec<(String, PathBuf)>,
    );
    type GroupCell = Arc<AsyncMutex<Option<GroupDaemon>>>;

    fn group_key(
        run_dir: &Path,
        effective_group: &str,
        engine: &ResolvedEngine,
        net: &[String],
        extra_modules: &BTreeMap<String, PathBuf>,
    ) -> GroupKey {
        let mut sorted_net: Vec<String> = net.to_vec();
        sorted_net.sort();
        sorted_net.dedup();
        let sorted_extra_modules: Vec<(String, PathBuf)> = extra_modules
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        (
            run_dir.to_path_buf(),
            effective_group.to_owned(),
            (engine.kind, engine.binary.clone()),
            sorted_net,
            sorted_extra_modules,
        )
    }

    #[test]
    fn approved_js_engines_do_not_share_group_cells_across_binary_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let cell = |binary: &str| {
            let engine = ResolvedEngine {
                kind: JsEngineKind::Node,
                binary: tmp.path().join(binary),
                version: semver::Version::new(22, 0, 0),
            };
            cell_for(&group_key(
                tmp.path(),
                "group",
                &engine,
                &[],
                &BTreeMap::new(),
            ))
        };
        assert!(Arc::ptr_eq(&cell("a/node"), &cell("a/node")));
        assert!(!Arc::ptr_eq(&cell("a/node"), &cell("b/node")));
    }

    fn group_table() -> &'static Mutex<HashMap<GroupKey, GroupCell>> {
        static TABLE: OnceLock<Mutex<HashMap<GroupKey, GroupCell>>> = OnceLock::new();
        TABLE.get_or_init(|| Mutex::new(HashMap::new()))
    }

    fn cell_for(key: &GroupKey) -> GroupCell {
        let mut map = group_table()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(
            map.entry(key.clone())
                .or_insert_with(|| Arc::new(AsyncMutex::new(None))),
        )
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_group_daemon(
        engine: &ResolvedEngine,
        js_host_script: &Path,
        env_policy: &EnvPolicy,
        options: &JsRuntimeOptions,
        wire_codec: ZppCodec,
        extra_modules: &BTreeMap<String, PathBuf>,
        host: HostSlot,
    ) -> Result<GroupDaemon, ProcLoadError> {
        let run_dir = env_policy.uds_run_dir();
        let ctrl_server = UdsServer::bind(&run_dir, "js-grp-ctrl").map_err(|e| {
            ProcLoadError::new(
                status::INVALID_ARGUMENT,
                format!("绑定 host_group 控制 UDS 失败: {e}"),
            )
        })?;
        let ctrl_path = ctrl_server.path().to_path_buf();
        let mem_mib = (options.memory_limit / (1024 * 1024)).max(16);
        let sdk_root = infer_sdk_root(js_host_script);

        let mut cmd = Command::new(&engine.binary);
        cmd.env_clear()
            .envs(env_policy.filtered_env())
            .env("ZPF_ZPP_CODEC", wire_codec.as_str())
            .env("ZPF_JS_NET_ALLOW", env_policy.net().join(","))
            .current_dir(env_policy.plugin_data())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(extra_modules_json) = serialize_extra_modules_env(extra_modules) {
            cmd.env("ZPF_JS_EXTRA_MODULES", extra_modules_json);
        }

        match engine.kind {
            JsEngineKind::Bun => {
                // 强制禁用自动安装与 .env 文件加载，保证离线与环境隔离安全边界
                cmd.arg("run").arg("--no-install").arg("--no-env-file");
            }
            JsEngineKind::Deno => {
                let import_map_arg = build_deno_import_map_arg(&sdk_root, extra_modules);
                // 注意：共享进程组内多个插件的数据目录通常位于同一父目录下，此处以 plugin_data.parent()
                // 作为同组共享可写目录边界，因此仅限显式配置 host_group 的互信插件合池使用。
                let plugin_data = env_policy.plugin_data();
                let plugin_data_parent = plugin_data.parent().unwrap_or(plugin_data);
                let mut write_set = std::collections::BTreeSet::new();
                for p in [run_dir.as_path(), plugin_data_parent] {
                    write_set.insert(p.to_string_lossy().into_owned());
                    if let Ok(canon) = std::fs::canonicalize(p) {
                        write_set.insert(canon.to_string_lossy().into_owned());
                    }
                }
                let allow_write = write_set.into_iter().collect::<Vec<_>>().join(",");
                cmd.arg("run")
                    .arg("--no-prompt")
                    .arg("--cached-only")
                    .arg(import_map_arg)
                    .arg(format!("--v8-flags=--max-old-space-size={mem_mib}"))
                    .arg("--allow-read")
                    .arg(format!("--allow-write={allow_write}"))
                    .arg("--allow-env=ZPF_ZPP_CODEC,ZPF_JS_NET_ALLOW,ZPF_JS_EXTRA_MODULES");
                if !env_policy.net().is_empty() {
                    cmd.arg(format!("--allow-net={}", env_policy.net().join(",")));
                }
            }
            JsEngineKind::Node => {
                cmd.arg("--no-warnings")
                    .arg(format!("--max-old-space-size={mem_mib}"));
                if engine.version >= semver::Version::new(22, 6, 0) {
                    cmd.arg("--experimental-strip-types");
                }
            }
        }
        cmd.arg(js_host_script)
            .arg("--group-control")
            .arg(&ctrl_path)
            .arg("--codec")
            .arg(wire_codec.as_str());

        let mut child = cmd.spawn().map_err(|e| {
            ProcLoadError::new(
                status::INTERNAL,
                format!("启动 host_group 守护进程失败: {e}"),
            )
        })?;
        let pid = child.id();
        if let Some(stdout) = child.stdout.take() {
            spawn_stream_logger(stdout, host.clone(), "js-group", "stdout");
        }
        if let Some(stderr) = child.stderr.take() {
            spawn_stream_logger(stderr, host, "js-group", "stderr");
        }

        let accept_res =
            tokio::time::timeout(options.handshake_timeout, ctrl_server.accept_once()).await;
        let (ctrl_r, ctrl_w, ctrl_guard) = match accept_res {
            Ok(Ok(parts)) => parts,
            Ok(Err(e)) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                return Err(ProcLoadError::new(
                    status::PLUGIN_FAULT,
                    format!("host_group 守护进程连接控制套接字失败: {e}"),
                ));
            }
            Err(_) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                return Err(ProcLoadError::new(
                    status::DEADLINE_EXCEEDED,
                    "等待 host_group 守护进程连接超时",
                ));
            }
        };

        Ok(GroupDaemon {
            pid,
            child,
            ctrl_writer: ctrl_w,
            ctrl_reader: BufReader::new(ctrl_r),
            ctrl_guard,
            active_sessions: 0,
            next_req_id: AtomicU64::new(1),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn mount_in_group(
        effective_group: &str,
        engine: &ResolvedEngine,
        js_host_script: &Path,
        entry_path: &Path,
        plugin_id: &str,
        env_policy: &EnvPolicy,
        options: &JsRuntimeOptions,
        wire_codec: ZppCodec,
        extra_modules: &BTreeMap<String, PathBuf>,
        host: HostSlot,
    ) -> Result<SpawnStrategy, ProcLoadError> {
        let run_dir = env_policy.uds_run_dir();
        let key = group_key(
            &run_dir,
            effective_group,
            engine,
            env_policy.net(),
            extra_modules,
        );
        let cell = cell_for(&key);

        let mut guard = cell.lock().await;
        if let Some(existing) = guard.as_mut() {
            if !existing.is_alive() {
                if let Some(dead) = guard.take() {
                    dead.force_kill().await;
                }
            }
        }
        if guard.is_none() {
            let daemon = start_group_daemon(
                engine,
                js_host_script,
                env_policy,
                options,
                wire_codec,
                extra_modules,
                host,
            )
            .await?;
            *guard = Some(daemon);
        }

        let daemon = guard.as_mut().expect("daemon initialized");
        let data_server = UdsServer::bind(&run_dir, "js-grp-data").map_err(|e| {
            ProcLoadError::new(
                status::INVALID_ARGUMENT,
                format!("绑定插件组数据套接字失败: {e}"),
            )
        })?;
        let sock_path = data_server.path().to_path_buf();
        let req_id = daemon.next_req_id.fetch_add(1, Ordering::Relaxed);
        let entry_str = entry_path.to_string_lossy();
        let sock_str = sock_path.to_string_lossy();
        let cmd_json = serde_json::to_string(&MountCommand {
            cmd: "mount",
            id: req_id,
            plugin_id,
            entry: &entry_str,
            socket: &sock_str,
            codec: wire_codec.as_str(),
        })
        .unwrap();

        if let Err(e) = daemon
            .ctrl_writer
            .write_all(format!("{cmd_json}\n").as_bytes())
            .await
        {
            if let Some(dead) = guard.take() {
                dead.force_kill().await;
            }
            return Err(ProcLoadError::new(
                status::PLUGIN_FAULT,
                format!("向 host_group 发送挂载命令失败: {e}"),
            ));
        }
        let _ = daemon.ctrl_writer.flush().await;

        let mut ack_line = String::new();
        let ack_pid = match tokio::time::timeout(
            options.handshake_timeout,
            daemon.ctrl_reader.read_line(&mut ack_line),
        )
        .await
        {
            Ok(Ok(n)) if n > 0 => {
                let ack: MountAck = serde_json::from_str(&ack_line).map_err(|e| {
                    ProcLoadError::new(
                        status::PLUGIN_FAULT,
                        format!("解析 host_group 挂载应答失败: {e}"),
                    )
                })?;
                if ack.id != req_id || !ack.ok {
                    return Err(ProcLoadError::new(
                        status::PLUGIN_FAULT,
                        "host_group 拒绝挂载插件",
                    ));
                }
                ack.pid
            }
            _ => {
                if let Some(dead) = guard.take() {
                    dead.force_kill().await;
                }
                return Err(ProcLoadError::new(
                    status::PLUGIN_FAULT,
                    "host_group 守护进程未响应挂载请求",
                ));
            }
        };

        let accept_res =
            tokio::time::timeout(options.handshake_timeout, data_server.accept_once()).await;
        let (reader, writer, uds_guard) = match accept_res {
            Ok(Ok(parts)) => parts,
            Ok(Err(e)) => {
                return Err(ProcLoadError::new(
                    status::PLUGIN_FAULT,
                    format!("等待 host_group 数据连接失败: {e}"),
                ))
            }
            Err(_) => {
                return Err(ProcLoadError::new(
                    status::DEADLINE_EXCEEDED,
                    "等待 host_group 数据连接超时",
                ))
            }
        };

        daemon.active_sessions += 1;
        let pid = ack_pid.or(daemon.pid);
        drop(guard);

        let cell_graceful = Arc::clone(&cell);
        let key_graceful = key.clone();
        let on_graceful = move || {
            loader_runtime().spawn(async move {
                let mut g = cell_graceful.lock().await;
                let should_stop = if let Some(d) = g.as_mut() {
                    d.active_sessions = d.active_sessions.saturating_sub(1);
                    d.active_sessions == 0
                } else {
                    false
                };
                if should_stop {
                    if let Some(d) = g.take() {
                        d.shutdown_and_reap().await;
                    }
                    group_table()
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(&key_graceful);
                }
            });
        };

        let cell_force = Arc::clone(&cell);
        let key_force = key;
        let on_force = move || {
            let c = Arc::clone(&cell_force);
            let k = key_force.clone();
            loader_runtime().spawn(async move {
                let mut g = c.lock().await;
                if let Some(d) = g.take() {
                    d.force_kill().await;
                }
                group_table()
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&k);
            });
        };

        let managed = ManagedChild::shared_session(pid, uds_guard, on_graceful, on_force);
        Ok(SpawnStrategy::Preconnected {
            reader: Box::pin(reader),
            writer: Box::pin(writer),
            child: managed,
        })
    }
}

#[cfg(unix)]
pub use imp::mount_in_group;

// Windows 暂回退至 `zpf-loader-proc/src/process.rs` 单进程路径（已设置 `CREATE_NO_WINDOW`）；
// 后续实现 Named Pipe 共享进程池时亦须设置 `CREATE_NO_WINDOW (0x0800_0000)`。
#[cfg(not(unix))]
#[allow(clippy::too_many_arguments)]
pub async fn mount_in_group(
    _effective_group: &str,
    _engine: &crate::engine::ResolvedEngine,
    _js_host_script: &std::path::Path,
    _entry_path: &std::path::Path,
    _plugin_id: &str,
    _env_policy: &zpf_loader_proc::env_policy::EnvPolicy,
    _options: &crate::options::JsRuntimeOptions,
    _wire_codec: zpf_zpp::ZppCodec,
    _extra_modules: &std::collections::BTreeMap<String, std::path::PathBuf>,
    _host: zpf_loader_proc::host_bridge::HostSlot,
) -> Result<zpf_loader_proc::adapter::SpawnStrategy, zpf_loader_proc::options::ProcLoadError> {
    Err(zpf_loader_proc::options::ProcLoadError::new(
        zpf_abi::status::INVALID_ARGUMENT,
        "当前平台尚未支持 JS host_group UDS 模式",
    ))
}
