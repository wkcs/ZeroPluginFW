//! `zpf.config`：官方运行期动态配置存储、命名空间访问控制与 `watch` 热刷新插件。
//!
//! 关键设计：
//! - **命名空间隔离**：基于内核注入的不可伪造 `Call.meta.caller`，普通插件仅允许读取和订阅自身命名空间（`plugin == caller` 或 `plugin == ""` 自动映射为 `caller`）；在 `[config]` 的 `managers` 列表中登记的管理插件以及嵌入式宿主 `"host"` 拥有跨命名空间读写权限；
//! - **TOML 值合法性校验**：`set` 写入时验证 `value_toml` 必须能被解析为合法 TOML 值（如 `"\"gpt-5\""`、`42`、`{ timeout = 10 }`），非法文本拒绝写入；
//! - **有状态蓝绿升级**：实现 `export_state` / `import_state`，热升级时无损继承全局 `revision` 与全部命名空间配置项。

pub mod bindings {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use bindings::zpf_config::store::{self, ConfigChange, ConfigEntry, Store, StoreServer};
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use tokio::sync::broadcast::error::RecvError;
use zpf_codec::WitResult;
use zpf_sdk::contract::TypedSender;
use zpf_sdk::prelude::*;

const BROADCAST_CAPACITY: usize = 256;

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

fn validate_toml_value(value_toml: &str) -> std::result::Result<(), String> {
    let wrapped = format!("v = {value_toml}\n");
    toml::from_str::<toml::Table>(&wrapped)
        .map(|_| ())
        .map_err(|e| format!("非法的 TOML 值 `{value_toml}`: {e}"))
}

#[derive(Debug, Default, Deserialize)]
struct ConfigPluginInit {
    #[serde(default)]
    managers: Vec<String>,
    #[serde(default)]
    allow_self_write: bool,
    #[serde(default)]
    namespaces: BTreeMap<String, toml::Table>,
}

#[derive(Clone, Serialize, Deserialize)]
struct StoredItem {
    value_toml: String,
    revision: u64,
}

#[derive(Serialize, Deserialize)]
struct PersistedConfigState {
    revision: u64,
    namespaces: BTreeMap<String, BTreeMap<String, StoredItem>>,
}

struct ConfigState {
    revision: u64,
    managers: BTreeSet<String>,
    allow_self_write: bool,
    namespaces: BTreeMap<String, BTreeMap<String, StoredItem>>,
}

impl ConfigState {
    fn is_manager(&self, caller: &str) -> bool {
        caller == "host" || caller == "zpf.kernel" || self.managers.contains(caller)
    }

    fn resolve_target_for_read(&self, caller: &str, requested: &str) -> Result<String> {
        let target = if requested.is_empty() {
            caller
        } else {
            requested
        };
        if target == caller || self.is_manager(caller) {
            Ok(target.to_string())
        } else {
            Err(Error::new(
                ErrorCode::PermissionDenied,
                format!("插件 `{caller}` 无权读取 `{target}` 的配置命名空间"),
            ))
        }
    }

    fn check_write(&self, caller: &str, target: &str) -> std::result::Result<(), String> {
        if self.is_manager(caller) || (self.allow_self_write && caller == target) {
            Ok(())
        } else {
            Err(format!(
                "调用方 `{caller}` 无权修改插件 `{target}` 的动态配置"
            ))
        }
    }
}

struct ConfigHandler {
    state: Arc<Mutex<ConfigState>>,
    tx: broadcast::Sender<ConfigChange>,
}

/// `zpf.config` 官方插件实例。
pub struct ConfigPlugin {
    state: Arc<Mutex<ConfigState>>,
    server: StoreServer<ConfigHandler>,
}

#[zpf_plugin(manifest = "zpf.toml")]
#[zpf_sdk::async_trait]
impl Plugin for ConfigPlugin {
    async fn init(ctx: &HostContext) -> Result<Self> {
        let cfg_text = std::str::from_utf8(ctx.config())
            .map_err(|e| Error::invalid_argument(format!("zpf.config 配置非 UTF-8: {e}")))?;
        let parsed: ConfigPluginInit = if cfg_text.trim().is_empty() {
            ConfigPluginInit::default()
        } else {
            toml::from_str(cfg_text)
                .map_err(|e| Error::invalid_argument(format!("zpf.config 配置解析失败: {e}")))?
        };

        let mut revision = 0u64;
        let mut namespaces: BTreeMap<String, BTreeMap<String, StoredItem>> = BTreeMap::new();
        for (ns, tbl) in parsed.namespaces {
            let entry_map = namespaces.entry(ns).or_default();
            for (k, v) in tbl {
                revision += 1;
                entry_map.insert(
                    k,
                    StoredItem {
                        value_toml: v.to_string(),
                        revision,
                    },
                );
            }
        }

        let state = Arc::new(Mutex::new(ConfigState {
            revision,
            managers: parsed.managers.into_iter().collect(),
            allow_self_write: parsed.allow_self_write,
            namespaces,
        }));
        let (tx, _) = broadcast::channel(BROADCAST_CAPACITY);

        ctx.register(store::INTERFACE, &store::register_attributes())?;
        let server = store::serve_store(
            ctx,
            ConfigHandler {
                state: state.clone(),
                tx,
            },
        );
        Ok(Self { state, server })
    }

    async fn export_state(&self) -> Result<Bytes> {
        let st = self.state.lock().unwrap();
        let snap = PersistedConfigState {
            revision: st.revision,
            namespaces: st.namespaces.clone(),
        };
        let encoded = toml::to_string(&snap)
            .map_err(|e| Error::internal(format!("序列化 zpf.config 状态失败: {e}")))?;
        Ok(Bytes::from(encoded))
    }

    async fn import_state(&self, data: Bytes) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let text = std::str::from_utf8(&data)
            .map_err(|e| Error::invalid_argument(format!("导入状态非 UTF-8: {e}")))?;
        let snap: PersistedConfigState = toml::from_str(text)
            .map_err(|e| Error::invalid_argument(format!("反序列化 zpf.config 状态失败: {e}")))?;
        let mut st = self.state.lock().unwrap();
        st.revision = snap.revision;
        st.namespaces = snap.namespaces;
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

#[zpf_sdk::async_trait]
impl Store for ConfigHandler {
    async fn get(&self, plugin: String, key: String) -> Result<Option<ConfigEntry>> {
        let caller = CALLER_PLUGIN
            .try_with(Clone::clone)
            .unwrap_or_else(|_| "unknown".to_string());
        let st = self.state.lock().unwrap();
        let target = st.resolve_target_for_read(&caller, &plugin)?;
        Ok(st
            .namespaces
            .get(&target)
            .and_then(|ns| ns.get(&key))
            .map(|item| ConfigEntry {
                plugin: target,
                key,
                value_toml: item.value_toml.clone(),
                revision: item.revision,
            }))
    }

    async fn list_entries(&self, plugin: String) -> Result<Vec<ConfigEntry>> {
        let caller = CALLER_PLUGIN
            .try_with(Clone::clone)
            .unwrap_or_else(|_| "unknown".to_string());
        let st = self.state.lock().unwrap();
        let target = st.resolve_target_for_read(&caller, &plugin)?;
        let mut out = Vec::new();
        if let Some(ns) = st.namespaces.get(&target) {
            for (k, item) in ns {
                out.push(ConfigEntry {
                    plugin: target.clone(),
                    key: k.clone(),
                    value_toml: item.value_toml.clone(),
                    revision: item.revision,
                });
            }
        }
        Ok(out)
    }

    async fn set(
        &self,
        plugin: String,
        key: String,
        value_toml: String,
    ) -> Result<WitResult<u64, String>> {
        if plugin.trim().is_empty() || key.trim().is_empty() {
            return Ok(WitResult::Err("plugin 与 key 不能为空".to_string()));
        }
        if let Err(msg) = validate_toml_value(&value_toml) {
            return Ok(WitResult::Err(msg));
        }
        let caller = CALLER_PLUGIN
            .try_with(Clone::clone)
            .unwrap_or_else(|_| "unknown".to_string());

        let rev = {
            let mut st = self.state.lock().unwrap();
            if let Err(msg) = st.check_write(&caller, &plugin) {
                return Ok(WitResult::Err(msg));
            }
            st.revision += 1;
            let rev = st.revision;
            st.namespaces.entry(plugin.clone()).or_default().insert(
                key.clone(),
                StoredItem {
                    value_toml: value_toml.clone(),
                    revision: rev,
                },
            );
            rev
        };

        let _ = self.tx.send(ConfigChange {
            plugin,
            key,
            value_toml: Some(value_toml),
            revision: rev,
        });
        Ok(WitResult::Ok(rev))
    }

    async fn remove(&self, plugin: String, key: String) -> Result<WitResult<u64, String>> {
        let caller = CALLER_PLUGIN
            .try_with(Clone::clone)
            .unwrap_or_else(|_| "unknown".to_string());
        let rev = {
            let mut st = self.state.lock().unwrap();
            if let Err(msg) = st.check_write(&caller, &plugin) {
                return Ok(WitResult::Err(msg));
            }
            st.revision += 1;
            let rev = st.revision;
            if let Some(ns) = st.namespaces.get_mut(&plugin) {
                ns.remove(&key);
            }
            rev
        };
        let _ = self.tx.send(ConfigChange {
            plugin,
            key,
            value_toml: None,
            revision: rev,
        });
        Ok(WitResult::Ok(rev))
    }

    async fn watch(&self, plugin: String, out: TypedSender<ConfigChange>) -> Result<()> {
        let caller = CALLER_PLUGIN
            .try_with(Clone::clone)
            .unwrap_or_else(|_| "unknown".to_string());
        let watch_all = {
            let st = self.state.lock().unwrap();
            if plugin == "*" {
                if !st.is_manager(&caller) {
                    return Err(Error::new(
                        ErrorCode::PermissionDenied,
                        format!("插件 `{caller}` 无权订阅全局 `*` 配置变更流"),
                    ));
                }
                true
            } else {
                let target = st.resolve_target_for_read(&caller, &plugin)?;
                if target != plugin && !plugin.is_empty() {
                    return Err(Error::new(ErrorCode::PermissionDenied, "命名空间不匹配"));
                }
                false
            }
        };
        let expected_ns = if plugin.is_empty() { caller } else { plugin };

        out.accept();
        let mut rx = self.tx.subscribe();
        loop {
            tokio::select! {
                biased;
                () = out.closed() => return Ok(()),
                item = rx.recv() => match item {
                    Ok(ev) => {
                        if (watch_all || ev.plugin == expected_ns) && out.send(&ev).await.is_err() {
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

    use super::bindings::zpf_config::store::{ConfigChange, ConfigEntry};
    use super::PLUGIN;
    use bytes::Bytes;
    use zpf_codec::serde_support::{from_slice, to_vec};
    use zpf_codec::WitResult;
    use zpf_kernel::ids::InterfaceReq;
    use zpf_kernel::kernel::{Kernel, PluginSpec};

    const PUB_OFFICIAL: &str = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k";

    mod reader_plugin {
        use super::super::bindings::zpf_config::store::StoreClient;
        use bytes::Bytes;
        use zpf_codec::WitResult;
        use zpf_sdk::prelude::*;

        pub struct Reader {
            ctx: HostContext,
        }

        #[zpf_sdk::async_trait]
        impl Plugin for Reader {
            async fn init(ctx: &HostContext) -> Result<Self> {
                ctx.register("demo.reader/api@1.0.0", &[])?;
                Ok(Self { ctx: ctx.clone() })
            }

            async fn invoke(&self, call: Call) -> Result<Reply> {
                let store_ref =
                    self.ctx
                        .lookup_one("zpf.config/store@^1", "", BindMode::Rebindable)?;
                let client = StoreClient::with_service(&self.ctx, store_ref);
                let out = match call.method.as_str() {
                    "read-own" => {
                        let got = client
                            .get("demo.reader".into(), "model".into(), InvokeOpts::default())
                            .await?;
                        got.map(|e| format!("{}@{}", e.value_toml, e.revision))
                            .unwrap_or_else(|| "none".into())
                    }
                    "read-other" => {
                        // 尝试越权读取别家命名空间：应返回 PermissionDenied
                        let res = client
                            .get(
                                "demo.secret".into(),
                                "api_key".into(),
                                InvokeOpts::default(),
                            )
                            .await;
                        let _ = self.ctx.release(store_ref);
                        return res.map(|_| Reply::new(Bytes::new(), Codec::Raw));
                    }
                    "try-write" => match client
                        .set(
                            "demo.reader".into(),
                            "model".into(),
                            "\"hacked\"".into(),
                            InvokeOpts::default(),
                        )
                        .await?
                    {
                        WitResult::Ok(r) => format!("ok:{r}"),
                        WitResult::Err(msg) => format!("denied:{msg}"),
                    },
                    _ => "unknown".into(),
                };
                let _ = self.ctx.release(store_ref);
                Ok(Reply::new(Bytes::from(out), Codec::Raw))
            }
        }

        pub static READER_PLUGIN: StaticPlugin = static_plugin::<Reader>(
            r#"
schema = 1

[plugin]
name = "demo.reader"
version = "1.0.0"
publisher = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k"

[runtime]
loader = "native"

[contracts]
"zpf.config" = "^1.0"

[[requires]]
interface = "zpf.config/store@^1"

[[provides]]
interface = "demo.reader/api@1.0.0"
"#,
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn zpf_config_namespace_acl_watch_hot_reload_and_stateful_upgrade() {
        let init_cfg = r#"
[namespaces."demo.reader"]
model = "gpt-4o"

[namespaces."demo.secret"]
api_key = "top-secret"
"#;
        let cfg_spec = PluginSpec::static_native(&PLUGIN)
            .unwrap()
            .with_config(Bytes::from_static(init_cfg.as_bytes()));
        let reader_spec = PluginSpec::static_native(&reader_plugin::READER_PLUGIN).unwrap();

        let kernel = Kernel::builder()
            .with_host_requires(vec![
                (
                    PUB_OFFICIAL.to_string(),
                    InterfaceReq::parse("zpf.config/store@^1").unwrap(),
                ),
                (
                    PUB_OFFICIAL.to_string(),
                    InterfaceReq::parse("demo.reader/api@^1").unwrap(),
                ),
            ])
            .plugin(cfg_spec)
            .plugin(reader_spec)
            .build()
            .unwrap();

        kernel.start().await.unwrap();
        let host = kernel.host_context();
        let store_ref = host
            .lookup_one(
                "zpf.config/store@^1",
                None,
                zpf_kernel::router::BindMode::Rebindable,
            )
            .unwrap();
        let reader_ref = host
            .lookup_one(
                "demo.reader/api@^1",
                None,
                zpf_kernel::router::BindMode::Rebindable,
            )
            .unwrap();

        // 1) 普通插件可读自身命名空间，越权读其他命名空间被 PermissionDenied，未授权写被拒绝
        let own = host
            .invoke(
                reader_ref,
                "read-own",
                Bytes::new(),
                zpf_kernel::instance::Codec::Raw,
                Default::default(),
            )
            .await
            .unwrap();
        assert_eq!(&own.payload[..], b"\"gpt-4o\"@1");

        let cross_err = host
            .invoke(
                reader_ref,
                "read-other",
                Bytes::new(),
                zpf_kernel::instance::Codec::Raw,
                Default::default(),
            )
            .await
            .expect_err("跨命名空间读取必须被拒绝");
        assert_eq!(
            cross_err.code,
            zpf_kernel::error::ErrorCode::PermissionDenied
        );

        let write_attempt = host
            .invoke(
                reader_ref,
                "try-write",
                Bytes::new(),
                zpf_kernel::instance::Codec::Raw,
                Default::default(),
            )
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&write_attempt.payload).starts_with("denied:"));

        // 2) 宿主订阅 watch("demo.reader") 流并在线热更新配置
        let mut watch_end = host
            .open_stream(
                store_ref,
                "watch",
                Bytes::from(
                    to_vec(&WatchArgs {
                        plugin: "demo.reader".into(),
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

        let set_rep = host
            .invoke(
                store_ref,
                "set",
                Bytes::from(
                    to_vec(&SetArgs {
                        key: "model".into(),
                        plugin: "demo.reader".into(),
                        value_toml: "\"claude-sonnet-4\"".into(),
                    })
                    .unwrap(),
                ),
                zpf_kernel::instance::Codec::Cbor,
                Default::default(),
            )
            .await
            .unwrap();
        let set_res: WitResult<u64, String> = from_slice(&set_rep.payload).unwrap();
        assert_eq!(set_res, WitResult::Ok(3));

        let Some(zpf_kernel::stream::Frame::Data(ev_bytes)) =
            tokio::time::timeout(Duration::from_secs(2), watch_end.rx.recv())
                .await
                .unwrap()
        else {
            panic!("watch 流应收到配置热变更事件");
        };
        let ev: ConfigChange = from_slice(&ev_bytes).unwrap();
        assert_eq!(ev.plugin, "demo.reader");
        assert_eq!(ev.key, "model");
        assert_eq!(ev.value_toml.as_deref(), Some("\"claude-sonnet-4\""));
        assert_eq!(ev.revision, 3);
        drop(watch_end);

        // 3) 执行有状态蓝绿升级（1.0.0 -> 1.1.0）：动态修改的配置与 revision 无损保留
        let v2_manifest_toml = PLUGIN
            .manifest
            .replace("version = \"1.0.0\"", "version = \"1.1.0\"");
        let v2_static = Box::leak(Box::new(zpf_sdk::StaticPlugin {
            manifest: Box::leak(v2_manifest_toml.into_boxed_str()),
            entry: zpf_sdk::abi::ZPluginEntry {
                size: PLUGIN.entry.size,
                abi_major: PLUGIN.entry.abi_major,
                abi_minor: PLUGIN.entry.abi_minor,
                _pad: PLUGIN.entry._pad,
                create: PLUGIN.entry.create,
            },
        }));
        let upgraded_spec = PluginSpec::static_native(v2_static).unwrap();
        kernel
            .upgrade_with_spec("zpf.config", upgraded_spec)
            .await
            .unwrap();

        let get_after = host
            .invoke(
                store_ref,
                "get",
                Bytes::from(
                    to_vec(&GetArgs {
                        key: "model".into(),
                        plugin: "demo.reader".into(),
                    })
                    .unwrap(),
                ),
                zpf_kernel::instance::Codec::Cbor,
                Default::default(),
            )
            .await
            .unwrap();
        let got_after: Option<ConfigEntry> = from_slice(&get_after.payload).unwrap();
        let entry = got_after.expect("有状态升级后动态配置应完整保留");
        assert_eq!(entry.value_toml, "\"claude-sonnet-4\"");
        assert_eq!(entry.revision, 3);

        host.release(store_ref).unwrap();
        host.release(reader_ref).unwrap();
        kernel.shutdown().await;
    }

    #[derive(serde::Serialize)]
    struct WatchArgs {
        plugin: String,
    }

    #[derive(serde::Serialize)]
    struct SetArgs {
        key: String,
        plugin: String,
        #[serde(rename = "value-toml")]
        value_toml: String,
    }

    #[derive(serde::Serialize)]
    struct GetArgs {
        key: String,
        plugin: String,
    }
}
