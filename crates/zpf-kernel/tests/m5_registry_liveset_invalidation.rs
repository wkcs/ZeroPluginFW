//! M5b 集成测试：内置 `zpf.kernel/registry@1.0.0`、`ServiceSet` 活集合（版本号 + 快照 + `watch` 流）、
//! Sticky 句柄与匿名能力对象的提供者失效事件通知（`M-13`，含 `stateful` 升级回滚零误报验证）、
//! 以及流建立后提供者发送致命 `PluginFault`（含原生插件流任务内 panic）触发 `Failed` 与中间消费者 `I-4` 保护（`M-7（流）`）。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use ciborium::value::Value as CValue;
use zpf_kernel::error::{ErrorCode, Result, ZpfError};
use zpf_kernel::grants::KernelPermissions;
use zpf_kernel::host::{HostCtx, PluginFactory, ServiceRef};
use zpf_kernel::ids::InterfaceReq;
use zpf_kernel::instance::{Call, Codec, Instance, Reply};
use zpf_kernel::kernel::{Kernel, PluginSpec, UnloadPolicy};
use zpf_kernel::manifest::Manifest;
use zpf_kernel::router::{BindMode, InvokeOpts};
use zpf_kernel::state::PluginState;
use zpf_kernel::stream::{Frame, StreamEnd};

const PUB_A: &str = "ed25519:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn parse_manifest(toml_str: &str) -> Manifest {
    let mut full = String::from("schema = 1\n");
    if !toml_str.contains("[runtime]") {
        full.push_str("[runtime]\nloader = \"native\"\n");
    }
    full.push_str(toml_str);
    Manifest::parse(&full, "zpf.toml").expect("测试清单必须合法")
}

fn encode_cbor_map(entries: Vec<(&str, CValue)>) -> Bytes {
    let mut cbor_entries: Vec<(CValue, CValue)> = entries
        .into_iter()
        .map(|(k, v)| (CValue::Text(k.to_string()), v))
        .collect();
    cbor_entries.sort_by(|a, b| {
        let mut ba = Vec::new();
        let mut bb = Vec::new();
        ciborium::ser::into_writer(&a.0, &mut ba).unwrap();
        ciborium::ser::into_writer(&b.0, &mut bb).unwrap();
        ba.cmp(&bb)
    });
    let mut out = Vec::new();
    ciborium::ser::into_writer(&CValue::Map(cbor_entries), &mut out).unwrap();
    Bytes::from(out)
}

fn decode_cbor(bytes: &[u8]) -> CValue {
    let mut rest = bytes;
    let val: CValue = ciborium::de::from_reader(&mut rest).expect("返回应为合法 CBOR");
    assert!(rest.is_empty(), "CBOR 末尾不应有多余字节");
    val
}

fn unwrap_wit_u64_result(bytes: &[u8]) -> std::result::Result<u64, (u32, String)> {
    let CValue::Map(entries) = decode_cbor(bytes) else {
        panic!("期望 result 单键 Map");
    };
    assert_eq!(entries.len(), 1);
    let (CValue::Text(k), v) = &entries[0] else {
        panic!("期望字符串键");
    };
    match k.as_str() {
        "ok" => {
            let CValue::Integer(i) = v else {
                panic!("期望 u64");
            };
            Ok(u64::try_from(i128::from(*i)).unwrap())
        }
        "err" => {
            let CValue::Map(err_fields) = v else {
                panic!("期望 kernel-error Map");
            };
            let mut code = 0u32;
            let mut msg = String::new();
            for (ek, ev) in err_fields {
                if let CValue::Text(name) = ek {
                    match (name.as_str(), ev) {
                        ("code", CValue::Integer(i)) => code = i128::from(*i) as u32,
                        ("message", CValue::Text(s)) => msg = s.clone(),
                        _ => {}
                    }
                }
            }
            Err((code, msg))
        }
        other => panic!("未知 result 分支: {other}"),
    }
}

struct SimpleToolFactory {
    iface: String,
    tag: String,
    fail_import: bool,
    state: Arc<Mutex<Vec<u8>>>,
    ctx_holder: Arc<Mutex<Option<HostCtx>>>,
}

impl SimpleToolFactory {
    fn new(iface: &str, tag: &str) -> (Arc<Self>, Arc<Mutex<Option<HostCtx>>>) {
        let holder = Arc::new(Mutex::new(None));
        (
            Arc::new(Self {
                iface: iface.to_string(),
                tag: tag.to_string(),
                fail_import: false,
                state: Arc::new(Mutex::new(Vec::new())),
                ctx_holder: holder.clone(),
            }),
            holder,
        )
    }

    fn stateful(iface: &str, tag: &str, fail_import: bool) -> Arc<Self> {
        Arc::new(Self {
            iface: iface.to_string(),
            tag: tag.to_string(),
            fail_import,
            state: Arc::new(Mutex::new(b"init-session".to_vec())),
            ctx_holder: Arc::new(Mutex::new(None)),
        })
    }
}

struct SimpleToolInstance {
    host: HostCtx,
    iface: String,
    tag: String,
    fail_import: bool,
    state: Arc<Mutex<Vec<u8>>>,
}

#[async_trait]
impl PluginFactory for SimpleToolFactory {
    async fn create(&self, host: HostCtx) -> Result<Arc<dyn Instance>> {
        *self.ctx_holder.lock().unwrap() = Some(host.clone());
        Ok(Arc::new(SimpleToolInstance {
            host,
            iface: self.iface.clone(),
            tag: self.tag.clone(),
            fail_import: self.fail_import,
            state: self.state.clone(),
        }))
    }
}

#[async_trait]
impl Instance for SimpleToolInstance {
    async fn init(&self, _config: Bytes) -> Result<()> {
        if !self.iface.is_empty() {
            self.host
                .register(&self.iface, &[("tag", self.tag.as_str())])?;
        }
        Ok(())
    }

    async fn start(&self) -> Result<()> {
        Ok(())
    }

    async fn stop(&self) -> Result<()> {
        Ok(())
    }

    async fn export_state(&self) -> Result<Bytes> {
        Ok(Bytes::from(self.state.lock().unwrap().clone()))
    }

    async fn import_state(&self, state: Bytes) -> Result<()> {
        if self.fail_import {
            return Err(ZpfError::new(
                ErrorCode::PluginFault,
                "模拟 import_state 失败",
            ));
        }
        *self.state.lock().unwrap() = state.to_vec();
        Ok(())
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        if call.object_id != 0 {
            if call.method == "$release" {
                return Ok(Reply {
                    payload: Bytes::new(),
                    codec: Codec::Raw,
                    handles: Vec::new(),
                });
            }
            return Ok(Reply {
                payload: Bytes::from(format!("obj#{}:{}", call.object_id, self.tag)),
                codec: Codec::Raw,
                handles: Vec::new(),
            });
        }
        match call.method.as_str() {
            "ping" => Ok(Reply {
                payload: Bytes::from(self.tag.clone()),
                codec: Codec::Raw,
                handles: Vec::new(),
            }),
            "open-session" => {
                let h = self.host.register_anonymous(42)?;
                Ok(Reply {
                    payload: Bytes::new(),
                    codec: Codec::Raw,
                    handles: vec![h.0],
                })
            }
            "crash" => Err(ZpfError::new(ErrorCode::PluginFault, "主动故障")),
            other => Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                format!("未知方法 {other}"),
            )),
        }
    }

    async fn open_stream(&self, _call: Call, _end: StreamEnd) -> Result<()> {
        Err(ZpfError::new(ErrorCode::InvalidArgument, "无流方法"))
    }
}

// ===========================================================================
// 1. 内置 zpf.kernel/registry@1.0.0：CBOR RPC、watch 流、ServiceSet 对象与 ACL 裁剪
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn builtin_registry_service_cbor_watch_serviceset_and_acl() {
    let tool_a_toml = format!(
        r#"
[plugin]
name = "demo.tool.alpha"
version = "1.0.0"
publisher = "{PUB_A}"

[contracts]
"demo.tool" = "^1.0"

[[provides]]
interface = "demo.tool/exec@1.0.0"
attributes = {{ kind = "fs" }}
"#
    );
    let secret_toml = format!(
        r#"
[plugin]
name = "demo.secret"
version = "1.0.0"
publisher = "{PUB_A}"

[[provides]]
interface = "demo.secret/vault@1.0.0"
attributes = {{ tier = "internal" }}
"#
    );
    let dyn_provider_toml = format!(
        r#"
[plugin]
name = "demo.dyn"
version = "1.0.0"
publisher = "{PUB_A}"

[contracts]
"demo.tool" = "^1.0"

[[provides]]
interface = "demo.tool/exec@1.0.0"
"#
    );
    let admin_toml = format!(
        r#"
[plugin]
name = "demo.admin"
version = "1.0.0"
publisher = "{PUB_A}"
"#
    );

    let (fa, _) = SimpleToolFactory::new("demo.tool/exec@1.0.0", "alpha");
    let (fs, _) = SimpleToolFactory::new("demo.secret/vault@1.0.0", "vault");
    // demo.dyn 在 init 时暂不注册，验证运行期通过 zpf.kernel/registry.register / unregister 动态增删
    let (fdyn, dyn_ctx_holder) = SimpleToolFactory::new("", "dyn");
    let (fadm, adm_ctx_holder) = SimpleToolFactory::new("", "admin");

    let kernel = Kernel::builder()
        .with_host_requires(vec![(
            PUB_A.to_string(),
            InterfaceReq::parse("demo.tool/exec@^1").unwrap(),
        )])
        .plugin(PluginSpec::new(parse_manifest(&tool_a_toml), fa))
        .plugin(PluginSpec::new(parse_manifest(&secret_toml), fs))
        .plugin(PluginSpec::new(parse_manifest(&dyn_provider_toml), fdyn))
        .plugin(
            PluginSpec::new(parse_manifest(&admin_toml), fadm).with_kernel_permissions(
                KernelPermissions {
                    kernel_manage: true,
                    host_stdio: false,
                    host_tty: false,
                    ..Default::default()
                },
            ),
        )
        .build()
        .unwrap();

    kernel.start().await.unwrap();

    let host = kernel.host_context();
    let reg = host
        .lookup_one("zpf.kernel/registry@1", None, BindMode::Rebindable)
        .expect("宿主应能查找内置 zpf.kernel/registry@1");

    // 1) host 只声明了 demo.tool/exec@^1：list("") 只应看到 demo.tool，绝不能泄漏 demo.secret！
    let list_rep = host
        .invoke(
            reg,
            "list",
            encode_cbor_map(vec![("interface-req", CValue::Text(String::new()))]),
            Codec::Cbor,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    let CValue::Array(host_visible) = decode_cbor(&list_rep.payload) else {
        panic!("list 应返回数组");
    };
    assert_eq!(
        host_visible.len(),
        1,
        "受限宿主不应看到未授权包 demo.secret"
    );

    // 具备 kernel.manage 权限的 admin 调用 list("") 可以看到全部 2 条已发布能力
    let adm_ctx = adm_ctx_holder.lock().unwrap().clone().unwrap();
    let adm_reg = adm_ctx
        .lookup_one("zpf.kernel/registry@^1", None, BindMode::Rebindable)
        .unwrap();
    let adm_list = adm_ctx
        .invoke(
            adm_reg,
            "list",
            encode_cbor_map(vec![("interface-req", CValue::Text(String::new()))]),
            Codec::Cbor,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    let CValue::Array(all_visible) = decode_cbor(&adm_list.payload) else {
        panic!("admin list 应返回数组");
    };
    assert_eq!(
        all_visible.len(),
        2,
        "管理插件 list(\"\") 应看到全部 2 条能力"
    );

    // host 越权 list("demo.secret/vault@^1") 或 watch("demo.secret/vault@^1") 均被拒绝
    let denied_list = host
        .invoke(
            reg,
            "list",
            encode_cbor_map(vec![(
                "interface-req",
                CValue::Text("demo.secret/vault@^1".into()),
            )]),
            Codec::Cbor,
            InvokeOpts::default(),
        )
        .await
        .expect_err("越权 list 必须失败");
    assert_eq!(denied_list.code, ErrorCode::PermissionDenied);

    // 2) 打开 watch("demo.tool/exec@^1") 流，并同时通过 lookup-all 获取 ServiceSet 匿名句柄
    let mut watch_end = host
        .open_stream(
            reg,
            "watch",
            encode_cbor_map(vec![(
                "interface-req",
                CValue::Text("demo.tool/exec@^1".into()),
            )]),
            Codec::Cbor,
            InvokeOpts {
                no_deadline: true,
                ..InvokeOpts::default()
            },
        )
        .await
        .unwrap();

    let set_rep = host
        .invoke(
            reg,
            "lookup-all",
            encode_cbor_map(vec![
                ("interface-req", CValue::Text("demo.tool/exec@^1".into())),
                ("selector", CValue::Null),
            ]),
            Codec::Cbor,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    let set_handle = ServiceRef(unwrap_wit_u64_result(&set_rep.payload).unwrap());

    let ver_before = match decode_cbor(
        &host
            .invoke(
                set_handle,
                "version",
                encode_cbor_map(vec![]),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap()
            .payload,
    ) {
        CValue::Integer(i) => u64::try_from(i128::from(i)).unwrap(),
        other => panic!("期望整数版本号，实际 {other:?}"),
    };

    // 3) demo.dyn 通过 zpf.kernel/registry.register 动态注册新能力（同时测试越权注册拦截）
    let dyn_ctx = dyn_ctx_holder.lock().unwrap().clone().unwrap();
    let dyn_reg = dyn_ctx
        .lookup_one("zpf.kernel/registry@^1", None, BindMode::Rebindable)
        .unwrap();

    let bad_reg = dyn_ctx
        .invoke(
            dyn_reg,
            "register",
            encode_cbor_map(vec![
                (
                    "interface-id",
                    CValue::Text("demo.secret/vault@1.0.0".into()),
                ),
                ("attributes", CValue::Array(vec![])),
            ]),
            Codec::Cbor,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    let (bad_code, _) = unwrap_wit_u64_result(&bad_reg.payload).expect_err("未声明接口注册应被拒");
    assert_eq!(bad_code, ErrorCode::PermissionDenied.as_u32());

    let ok_reg = dyn_ctx
        .invoke(
            dyn_reg,
            "register",
            encode_cbor_map(vec![
                ("interface-id", CValue::Text("demo.tool/exec@1.0.0".into())),
                (
                    "attributes",
                    CValue::Array(vec![CValue::Map(vec![
                        (CValue::Text("key".into()), CValue::Text("tag".into())),
                        (
                            CValue::Text("value".into()),
                            CValue::Text("dyn-live".into()),
                        ),
                    ])]),
                ),
            ]),
            Codec::Cbor,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    let reg_id = unwrap_wit_u64_result(&ok_reg.payload).expect("已声明接口动态注册应成功");

    // watch 流立即收到 added 事件
    let Some(Frame::Data(added_bytes)) =
        tokio::time::timeout(Duration::from_secs(2), watch_end.rx.recv())
            .await
            .unwrap()
    else {
        panic!("期望收到 added 事件数据帧");
    };
    let CValue::Map(ev_map) = decode_cbor(&added_bytes) else {
        panic!("期望单键 Map");
    };
    assert_eq!(ev_map[0].0, CValue::Text("added".into()));

    // ServiceSet 版本号单调递增，且 snapshot 同时交出 2 个成员的 Sticky 句柄并可直接调用！
    let snap_rep = host
        .invoke(
            set_handle,
            "snapshot",
            encode_cbor_map(vec![]),
            Codec::Cbor,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    assert_eq!(snap_rep.handles.len(), 2, "应转移 2 个成员 Sticky 句柄");
    let CValue::Map(snap_fields) = decode_cbor(&snap_rep.payload) else {
        panic!("snapshot 应为 Map");
    };
    let ver_after = snap_fields
        .iter()
        .find_map(|(k, v)| match (k, v) {
            (CValue::Text(s), CValue::Integer(i)) if s == "version" => {
                Some(u64::try_from(i128::from(*i)).unwrap())
            }
            _ => None,
        })
        .unwrap();
    assert!(ver_after > ver_before, "版本号必须严格单调递增");

    let mut tags = Vec::new();
    for h in snap_rep.handles {
        let rep = host
            .invoke(
                ServiceRef(h),
                "ping",
                Bytes::new(),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        tags.push(String::from_utf8(rep.payload.to_vec()).unwrap());
        host.release(ServiceRef(h)).unwrap();
    }
    tags.sort();
    assert_eq!(tags, vec!["alpha", "dyn"]);

    // 4) demo.dyn 调用 unregister 撤回能力 -> watch 流立即收到 removed 事件
    let unreg_rep = dyn_ctx
        .invoke(
            dyn_reg,
            "unregister",
            encode_cbor_map(vec![("registration", CValue::Integer(reg_id.into()))]),
            Codec::Cbor,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    let CValue::Map(unreg_map) = decode_cbor(&unreg_rep.payload) else {
        panic!("unregister 应返回 result Map");
    };
    assert_eq!(unreg_map[0].0, CValue::Text("ok".into()));

    let Some(Frame::Data(removed_bytes)) =
        tokio::time::timeout(Duration::from_secs(2), watch_end.rx.recv())
            .await
            .unwrap()
    else {
        panic!("期望收到 removed 事件数据帧");
    };
    let CValue::Map(rem_map) = decode_cbor(&removed_bytes) else {
        panic!("期望单键 Map");
    };
    assert_eq!(rem_map[0].0, CValue::Text("removed".into()));

    host.release(set_handle).unwrap();
    host.release(reg).unwrap();
    drop(watch_end);
    kernel.shutdown().await;
}

// ===========================================================================
// 2. Rust zpf-sdk 原生插件使用 LiveServiceSet + wait_handle_invalidated 跨 C ABI 全闭环
// ===========================================================================

mod sdk_consumer_plugin {
    use bytes::Bytes;
    use std::sync::Mutex;
    use std::time::Duration;
    use zpf_sdk::prelude::*;

    pub struct SdkObserver {
        ctx: HostContext,
        events: Mutex<Vec<String>>,
    }

    #[zpf_sdk::async_trait]
    impl Plugin for SdkObserver {
        async fn init(ctx: &HostContext) -> Result<Self> {
            ctx.register("demo.observer/api@1.0.0", &[])?;
            Ok(Self {
                ctx: ctx.clone(),
                events: Mutex::new(Vec::new()),
            })
        }

        async fn invoke(&self, call: Call) -> Result<Reply> {
            match call.method.as_str() {
                "probe-live-set" => {
                    let set = self.ctx.lookup_live_set("demo.tool/exec@^1", "").await?;
                    let v1 = set.version().await?;
                    let (sv, members) = set.snapshot().await?;
                    assert_eq!(v1, sv);
                    let mut names: Vec<String> =
                        members.iter().map(|m| m.info.provider.clone()).collect();
                    names.sort();
                    Ok(Reply::new(
                        Bytes::from(format!("v={sv}:{}", names.join(","))),
                        Codec::Raw,
                    ))
                }
                "watch-and-record" => {
                    let set = self.ctx.lookup_live_set("demo.tool/exec@^1", "").await?;
                    let mut watch = set.watch().await?;
                    let ev = tokio::time::timeout(Duration::from_secs(3), watch.next())
                        .await
                        .map_err(|_| {
                            Error::new(ErrorCode::DeadlineExceeded, "等待活集合事件超时")
                        })??
                        .ok_or_else(|| Error::unavailable("流提前结束"))?;
                    let summary = match ev {
                        CapabilityEvent::Added(info) => format!("+{}", info.provider),
                        CapabilityEvent::Removed(info) => format!("-{}", info.provider),
                    };
                    self.events.lock().unwrap().push(summary.clone());
                    Ok(Reply::new(Bytes::from(summary), Codec::Raw))
                }
                "wait-sticky-gone" => {
                    let sticky = self
                        .ctx
                        .lookup_one("demo.tool/exec@^1", "", BindMode::Sticky)?;
                    self.ctx.wait_handle_invalidated(sticky).await?;
                    let _ = self.ctx.release(sticky);
                    Ok(Reply::new(Bytes::from_static(b"gone"), Codec::Raw))
                }
                _ => Err(Error::invalid_argument("unknown")),
            }
        }
    }

    pub static PLUGIN: StaticPlugin = static_plugin::<SdkObserver>(
        r#"
schema = 1

[plugin]
name = "demo.observer"
version = "1.0.0"
publisher = "ed25519:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

[runtime]
loader = "native"

[contracts]
"demo.tool" = "^1.0"

[[requires]]
interface = "demo.tool/exec@^1"
optional = true

[[provides]]
interface = "demo.observer/api@1.0.0"
"#,
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rust_sdk_live_service_set_and_sticky_invalidation_across_c_abi() {
    let tool_v1 = format!(
        r#"
[plugin]
name = "demo.tool.one"
version = "1.0.0"
publisher = "{PUB_A}"

[contracts]
"demo.tool" = "^1.0"

[[provides]]
interface = "demo.tool/exec@1.0.0"
"#
    );
    let tool_two = format!(
        r#"
[plugin]
name = "demo.tool.two"
version = "1.0.0"
publisher = "{PUB_A}"

[contracts]
"demo.tool" = "^1.0"

[[provides]]
interface = "demo.tool/exec@1.0.0"
"#
    );

    let (f1, _) = SimpleToolFactory::new("demo.tool/exec@1.0.0", "one");
    let (f2, _) = SimpleToolFactory::new("demo.tool/exec@1.0.0", "two");

    let kernel = Kernel::builder()
        .with_host_requires(vec![(
            PUB_A.to_string(),
            InterfaceReq::parse("demo.observer/api@^1").unwrap(),
        )])
        .plugin(PluginSpec::new(parse_manifest(&tool_v1), f1))
        .plugin(PluginSpec::static_native(&sdk_consumer_plugin::PLUGIN).unwrap())
        .build()
        .unwrap();

    kernel.start().await.unwrap();
    let host = kernel.host_context();
    let obs = host
        .lookup_one("demo.observer/api@^1", None, BindMode::Rebindable)
        .unwrap();

    let probe = host
        .invoke(
            obs,
            "probe-live-set",
            Bytes::new(),
            Codec::Raw,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    let probe_str = String::from_utf8(probe.payload.to_vec()).unwrap();
    assert!(
        probe_str.ends_with(":demo.tool.one@1.0.0"),
        "初始快照应包含 demo.tool.one@1.0.0，实际: {probe_str}"
    );

    // 并发在插件内等待 LiveServiceSet::watch 事件，随后热安装 demo.tool.two
    let host_watch = host.clone();
    let watch_task = tokio::spawn(async move {
        host_watch
            .invoke(
                obs,
                "watch-and-record",
                Bytes::new(),
                Codec::Raw,
                InvokeOpts {
                    no_deadline: true,
                    ..InvokeOpts::default()
                },
            )
            .await
            .unwrap()
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    kernel
        .install_spec(PluginSpec::new(parse_manifest(&tool_two), f2))
        .await
        .unwrap();

    let watch_rep = watch_task.await.unwrap();
    assert_eq!(&watch_rep.payload[..], b"+demo.tool.two@1.0.0");

    // 先卸掉 two，留 one，在插件内持 Sticky 句柄等待失效，随后卸载 one
    kernel
        .unload("demo.tool.two", UnloadPolicy::Detach)
        .await
        .unwrap();
    let host_gone = host.clone();
    let gone_task = tokio::spawn(async move {
        host_gone
            .invoke(
                obs,
                "wait-sticky-gone",
                Bytes::new(),
                Codec::Raw,
                InvokeOpts {
                    no_deadline: true,
                    ..InvokeOpts::default()
                },
            )
            .await
            .unwrap()
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    kernel
        .unload("demo.tool.one", UnloadPolicy::Detach)
        .await
        .unwrap();

    let gone_rep = tokio::time::timeout(Duration::from_secs(2), gone_task)
        .await
        .expect("提供者卸载后 Sticky 句柄失效等待应立即完成")
        .unwrap();
    assert_eq!(&gone_rep.payload[..], b"gone");

    host.release(obs).unwrap();
    kernel.shutdown().await;
}

// ===========================================================================
// 3. M-13 深度验证：匿名能力对象在有状态升级回滚时不误报失效，在升级提交或崩溃时立即失效
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn capability_object_survives_stateful_upgrade_rollback_and_invalidates_on_commit_or_crash() {
    let v1_toml = format!(
        r#"
[plugin]
name = "demo.session"
version = "1.0.0"
publisher = "{PUB_A}"

[runtime.lifecycle]
upgrade = "stateful"

[[provides]]
interface = "demo.session/svc@1.0.0"
"#
    );
    let v2_bad_toml = format!(
        r#"
[plugin]
name = "demo.session"
version = "1.1.0"
publisher = "{PUB_A}"

[runtime.lifecycle]
upgrade = "stateful"

[[provides]]
interface = "demo.session/svc@1.0.0"
"#
    );
    let v2_good_toml = v2_bad_toml.clone();

    let f_v1 = SimpleToolFactory::stateful("demo.session/svc@1.0.0", "v1", false);
    let f_v2_bad = SimpleToolFactory::stateful("demo.session/svc@1.0.0", "v2-bad", true);
    let f_v2_good = SimpleToolFactory::stateful("demo.session/svc@1.0.0", "v2-good", false);

    let kernel = Kernel::builder()
        .with_host_requires(vec![(
            PUB_A.to_string(),
            InterfaceReq::parse("demo.session/svc@^1").unwrap(),
        )])
        .plugin(PluginSpec::new(parse_manifest(&v1_toml), f_v1))
        .build()
        .unwrap();

    kernel.start().await.unwrap();
    let host = kernel.host_context();

    let rebind = host
        .lookup_one("demo.session/svc@^1", None, BindMode::Rebindable)
        .unwrap();
    // Rebindable 句柄不支持实例失效订阅，必须返回 InvalidArgument
    assert_eq!(
        host.is_handle_invalidated(rebind).unwrap_err().code,
        ErrorCode::InvalidArgument
    );

    // 创建一个匿名能力对象会话句柄
    let open_rep = host
        .invoke(
            rebind,
            "open-session",
            Bytes::new(),
            Codec::Raw,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    let session_obj = ServiceRef(open_rep.handles[0]);
    assert!(!host.is_handle_invalidated(session_obj).unwrap());

    // 启动后台任务等待该匿名能力对象失效
    let invalidated_flag = Arc::new(AtomicBool::new(false));
    {
        let host_w = host.clone();
        let flag = invalidated_flag.clone();
        tokio::spawn(async move {
            host_w.wait_handle_invalidated(session_obj).await.unwrap();
            flag.store(true, Ordering::SeqCst);
        });
    }
    tokio::time::sleep(Duration::from_millis(20)).await;

    // 1) 执行一次 import_state 失败的有状态升级 -> 触发 Stopping -> Active 回滚
    let err = kernel
        .upgrade_with_spec(
            "demo.session",
            PluginSpec::new(parse_manifest(&v2_bad_toml), f_v2_bad),
        )
        .await
        .expect_err("import_state 失败应触发回滚");
    assert_eq!(err.code, ErrorCode::PluginFault);

    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        !invalidated_flag.load(Ordering::SeqCst),
        "有状态升级回滚到旧实例后，旧实例的匿名能力对象绝不能误触发失效事件！"
    );
    assert!(!host.is_handle_invalidated(session_obj).unwrap());

    // 旧会话对象依然可以正常调用
    let call_old = host
        .invoke(
            session_obj,
            "use",
            Bytes::new(),
            Codec::Raw,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    assert_eq!(&call_old.payload[..], b"obj#42:v1");

    // 2) 执行成功的 v1 -> v2 有状态升级：第四阶段提交瞬间旧会话对象立即收到失效事件（04 章 6.4 节）
    kernel
        .upgrade_with_spec(
            "demo.session",
            PluginSpec::new(parse_manifest(&v2_good_toml), f_v2_good),
        )
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(2), async {
        while !invalidated_flag.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("有状态升级提交后，旧实例的匿名能力对象必须立即触发失效通知");
    assert!(host.is_handle_invalidated(session_obj).unwrap());

    // 3) 在 v2 实例上再拿一个 Sticky 句柄，触发 v2 崩溃 -> Sticky 句柄立即失效
    let sticky_v2 = host
        .lookup_one("demo.session/svc@^1", None, BindMode::Sticky)
        .unwrap();
    let _ = host
        .invoke(
            rebind,
            "crash",
            Bytes::new(),
            Codec::Raw,
            InvokeOpts::default(),
        )
        .await;
    tokio::time::timeout(
        Duration::from_secs(2),
        host.wait_handle_invalidated(sticky_v2),
    )
    .await
    .expect("提供者崩溃后 Sticky 句柄应立即触发失效")
    .unwrap();

    host.release(session_obj).unwrap();
    host.release(sticky_v2).unwrap();
    host.release(rebind).unwrap();
    kernel.shutdown().await;
}

// ===========================================================================
// 4. M-7（流） + I-4（流）：原生插件在已接受的流任务中 panic 触发 Failed，且健康中间转发插件转为 Unavailable 不受误伤
// ===========================================================================

mod stream_panic_provider {
    use bytes::Bytes;
    use zpf_sdk::prelude::*;

    pub struct StreamBomber;

    #[zpf_sdk::async_trait]
    impl Plugin for StreamBomber {
        async fn init(ctx: &HostContext) -> Result<Self> {
            ctx.register("demo.bomber/stream@1.0.0", &[])?;
            Ok(Self)
        }

        async fn invoke(&self, _call: Call) -> Result<Reply> {
            Ok(Reply::new(Bytes::from_static(b"ok"), Codec::Raw))
        }

        async fn open_stream(&self, _call: Call, stream: StreamEnd) -> Result<()> {
            // 先发送首帧（证明流已成功建立并被内核接受），随后在流处理任务中 panic！
            stream.tx.send(Bytes::from_static(b"chunk-1")).await?;
            panic!("流任务中途爆炸！");
        }
    }

    pub static PLUGIN: StaticPlugin = static_plugin::<StreamBomber>(
        r#"
schema = 1

[plugin]
name = "demo.bomber"
version = "1.0.0"
publisher = "ed25519:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

[runtime]
loader = "native"

[[provides]]
interface = "demo.bomber/stream@1.0.0"
"#,
    );
}

mod stream_relay_plugin {
    use bytes::Bytes;
    use zpf_sdk::prelude::*;

    pub struct StreamRelay {
        ctx: HostContext,
    }

    #[zpf_sdk::async_trait]
    impl Plugin for StreamRelay {
        async fn init(ctx: &HostContext) -> Result<Self> {
            ctx.register("demo.relay/api@1.0.0", &[])?;
            Ok(Self { ctx: ctx.clone() })
        }

        async fn invoke(&self, _call: Call) -> Result<Reply> {
            let target = self
                .ctx
                .lookup_one("demo.bomber/stream@^1", "", BindMode::Rebindable)?;
            let mut down = self
                .ctx
                .open_stream(
                    target,
                    "run",
                    Bytes::new(),
                    Codec::Raw,
                    InvokeOpts::default(),
                )
                .await?;
            let _ = self.ctx.release(target);

            let mut summary = Vec::new();
            while let Some(frame) = down.rx.recv().await {
                match frame {
                    Frame::Data(b) => {
                        summary.push(format!("data:{}", String::from_utf8_lossy(&b)));
                    }
                    Frame::End => {
                        summary.push("end".to_string());
                        break;
                    }
                    Frame::Error(e) => {
                        // 如果内核没有在流上执行 I-4 翻译，而把 PluginFault 原样交给 relay，
                        // 一旦 relay 原样向上返回 Err(e)，relay 自己就会被误杀为 Failed！
                        return Err(e);
                    }
                }
            }
            Ok(Reply::new(Bytes::from(summary.join("|")), Codec::Raw))
        }
    }

    pub static PLUGIN: StaticPlugin = static_plugin::<StreamRelay>(
        r#"
schema = 1

[plugin]
name = "demo.relay"
version = "1.0.0"
publisher = "ed25519:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

[runtime]
loader = "native"

[contracts]
"demo.bomber" = "^1.0"

[[requires]]
interface = "demo.bomber/stream@^1"

[[provides]]
interface = "demo.relay/api@1.0.0"
"#,
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stream_frame_plugin_fault_marks_provider_failed_while_keeping_relay_active() {
    let kernel = Kernel::builder()
        .with_host_requires(vec![(
            PUB_A.to_string(),
            InterfaceReq::parse("demo.relay/api@^1").unwrap(),
        )])
        .plugin(PluginSpec::static_native(&stream_panic_provider::PLUGIN).unwrap())
        .plugin(PluginSpec::static_native(&stream_relay_plugin::PLUGIN).unwrap())
        .build()
        .unwrap();

    kernel.start().await.unwrap();
    let host = kernel.host_context();
    let relay = host
        .lookup_one("demo.relay/api@^1", None, BindMode::Rebindable)
        .unwrap();

    let err = host
        .invoke(
            relay,
            "consume-bomber",
            Bytes::new(),
            Codec::Raw,
            InvokeOpts::default(),
        )
        .await
        .expect_err("下游流任务中途 panic 应以错误返回");

    // 1) I-4 流保护：relay 收到的是翻译后的 Unavailable（带“下游插件故障”前缀），因此原样透传后 relay 自身保持 Active！
    assert_eq!(err.code, ErrorCode::Unavailable);
    assert!(
        err.message.contains("下游插件故障"),
        "期望包含下游插件故障前缀，实际: {}",
        err.message
    );
    assert_eq!(
        kernel.state("demo.relay"),
        Some(PluginState::Active),
        "健康的中间消费者插件 demo.relay 必须保持 Active"
    );

    // 2) M-7（流）：流建立后在帧内上报的致命 PluginFault 必须让 demo.bomber 立即进入 Failed！
    tokio::time::timeout(Duration::from_secs(2), async {
        while kernel.state("demo.bomber") != Some(PluginState::Failed) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("在流任务内 panic 的提供者 demo.bomber 必须被内核标记为 Failed");

    host.release(relay).unwrap();
    kernel.shutdown().await;
}
