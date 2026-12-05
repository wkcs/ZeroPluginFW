//! M5a 集成测试：`zpf.kernel/lifecycle@1.0.0` CBOR 服务、运行期热安装/卸载三策略、
//! 持续并发压测零丢调用无状态/有状态蓝绿热升级与三处失败回滚、`unload_safe` 物理卸载与退回逻辑卸载、
//! 以及运行期故障注入与指数退避重启（04 章第 4~9 节）。

use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use ciborium::value::Value as CValue;
use tokio::task::JoinSet;
use zpf_kernel::boot::dynamic::{physical_unload_count, retained_library_count};
use zpf_kernel::boot::HOST_TARGET;
use zpf_kernel::error::{ErrorCode, Result, ZpfError};
use zpf_kernel::grants::KernelPermissions;
use zpf_kernel::host::{HostCtx, PluginFactory};
use zpf_kernel::instance::{Call, Codec, Instance, Reply};
use zpf_kernel::kernel::{Kernel, PluginSpec, UnloadPolicy};
use zpf_kernel::manifest::Manifest;
use zpf_kernel::router::{BindMode, InvokeOpts};
use zpf_kernel::state::PluginState;
use zpf_kernel::stream::{Frame, StreamEnd};

const PUB_A: &str = "ed25519:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn parse_manifest(toml_str: &str) -> Manifest {
    Manifest::parse(toml_str, "zpf.toml").expect("测试清单必须合法")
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

fn unwrap_wit_unit_result(bytes: &[u8]) -> std::result::Result<(), (u32, String)> {
    let CValue::Map(entries) = decode_cbor(bytes) else {
        panic!("期望 result 单键 Map");
    };
    assert_eq!(entries.len(), 1);
    let (CValue::Text(k), v) = &entries[0] else {
        panic!("期望字符串键");
    };
    match k.as_str() {
        "ok" => Ok(()),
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

struct CaptureHostFactory {
    provides: Vec<String>,
    tag: String,
    delay: Duration,
    captured: Arc<Mutex<Option<HostCtx>>>,
}

impl CaptureHostFactory {
    fn new(provides: &[&str], tag: &str) -> (Arc<Self>, Arc<Mutex<Option<HostCtx>>>) {
        Self::with_delay(provides, tag, Duration::ZERO)
    }

    fn with_delay(
        provides: &[&str],
        tag: &str,
        delay: Duration,
    ) -> (Arc<Self>, Arc<Mutex<Option<HostCtx>>>) {
        let cap = Arc::new(Mutex::new(None));
        (
            Arc::new(Self {
                provides: provides.iter().map(|s| (*s).to_string()).collect(),
                tag: tag.to_string(),
                delay,
                captured: cap.clone(),
            }),
            cap,
        )
    }
}

struct SimpleServiceInstance {
    host: HostCtx,
    provides: Vec<String>,
    tag: String,
    delay: Duration,
}

#[async_trait]
impl PluginFactory for CaptureHostFactory {
    async fn create(&self, host: HostCtx) -> Result<Arc<dyn Instance>> {
        *self.captured.lock().unwrap() = Some(host.clone());
        Ok(Arc::new(SimpleServiceInstance {
            host,
            provides: self.provides.clone(),
            tag: self.tag.clone(),
            delay: self.delay,
        }))
    }
}

#[async_trait]
impl Instance for SimpleServiceInstance {
    async fn init(&self, _config: Bytes) -> Result<()> {
        for iface in &self.provides {
            self.host.register(iface, &[])?;
        }
        Ok(())
    }

    async fn start(&self) -> Result<()> {
        Ok(())
    }

    async fn stop(&self) -> Result<()> {
        Ok(())
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        Ok(Reply {
            payload: Bytes::from(format!("{}:{}", self.tag, call.method)),
            codec: Codec::Raw,
            handles: Vec::new(),
        })
    }

    async fn open_stream(&self, _call: Call, _end: StreamEnd) -> Result<()> {
        Err(ZpfError::new(ErrorCode::InvalidArgument, "no stream"))
    }
}

// =========================================================================
// 1. zpf.kernel/lifecycle@1.0.0 CBOR status / watch / audit 与 ACL 端到端验证
// =========================================================================

#[tokio::test]
async fn lifecycle_cbor_status_watch_and_audit_end_to_end() {
    let admin_manifest = parse_manifest(&format!(
        r#"
schema = 1
[plugin]
name = "demo.admin"
version = "1.0.0"
publisher = "{PUB_A}"
[runtime]
loader = "native"
[permissions]
kernel = ["manage"]
"#
    ));
    let observer_manifest = parse_manifest(&format!(
        r#"
schema = 1
[plugin]
name = "demo.observer"
version = "1.0.0"
publisher = "{PUB_A}"
[runtime]
loader = "native"
"#
    ));
    let worker_manifest = parse_manifest(&format!(
        r#"
schema = 1
[plugin]
name = "demo.worker"
version = "1.0.0"
publisher = "{PUB_A}"
[runtime]
loader = "native"
[[provides]]
interface = "demo.worker/job@1.0.0"
"#
    ));

    let (admin_f, admin_host_slot) = CaptureHostFactory::new(&[], "admin");
    let (obs_f, obs_host_slot) = CaptureHostFactory::new(&[], "obs");
    let (worker_f, _) = CaptureHostFactory::new(&["demo.worker/job@1.0.0"], "worker");

    let kernel = Kernel::builder()
        .plugin(
            PluginSpec::new(admin_manifest, admin_f).with_kernel_permissions(KernelPermissions {
                kernel_manage: true,
                ..Default::default()
            }),
        )
        .plugin(PluginSpec::new(observer_manifest, obs_f))
        .build()
        .unwrap();
    kernel.stage_runtime_spec(
        "staged:demo.worker",
        PluginSpec::new(worker_manifest, worker_f),
    );
    kernel.start().await.unwrap();

    let admin_host = admin_host_slot.lock().unwrap().clone().unwrap();
    let obs_host = obs_host_slot.lock().unwrap().clone().unwrap();

    // 观察者插件无 kernel.manage，但允许调用只读 status、watch 流、audit 流
    let obs_lc = obs_host
        .lookup_one("zpf.kernel/lifecycle@^1", None, BindMode::Rebindable)
        .unwrap();
    let status_reply = obs_host
        .invoke(
            obs_lc,
            "status",
            encode_cbor_map(vec![]),
            Codec::Cbor,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    let CValue::Array(initial_statuses) = decode_cbor(&status_reply.payload) else {
        panic!("status 应返回 CBOR 数组");
    };
    assert_eq!(initial_statuses.len(), 2);

    let mut watch_stream = obs_host
        .open_stream(
            obs_lc,
            "watch",
            encode_cbor_map(vec![]),
            Codec::Cbor,
            InvokeOpts {
                no_deadline: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let mut audit_stream = obs_host
        .open_stream(
            obs_lc,
            "audit",
            encode_cbor_map(vec![]),
            Codec::Cbor,
            InvokeOpts {
                no_deadline: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();

    // 观察者越权调用 install 必须在路由层被拦截为 PermissionDenied
    let denied = obs_host
        .invoke(
            obs_lc,
            "install",
            encode_cbor_map(vec![("spec", CValue::Text("staged:demo.worker".into()))]),
            Codec::Cbor,
            InvokeOpts::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(denied.code, ErrorCode::PermissionDenied);

    // 管理插件调用 install 动态装入 demo.worker
    let admin_lc = admin_host
        .lookup_one("zpf.kernel/lifecycle@^1", None, BindMode::Rebindable)
        .unwrap();
    let install_reply = admin_host
        .invoke(
            admin_lc,
            "install",
            encode_cbor_map(vec![("spec", CValue::Text("staged:demo.worker".into()))]),
            Codec::Cbor,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    unwrap_wit_unit_result(&install_reply.payload).expect("install 应成功返回 ok");
    assert_eq!(kernel.state("demo.worker"), Some(PluginState::Active));

    // 验证 watch 流收到 demo.worker 进入 active 的事件帧
    let mut saw_worker_active = false;
    for _ in 0..4 {
        let Some(Frame::Data(frame_bytes)) =
            tokio::time::timeout(Duration::from_secs(2), watch_stream.rx.recv())
                .await
                .unwrap()
        else {
            panic!("watch 流应收到数据帧");
        };
        watch_stream.rx.grant(1);
        let CValue::Map(fields) = decode_cbor(&frame_bytes) else {
            panic!("lifecycle-event 应为 Map");
        };
        let plugin = fields
            .iter()
            .find_map(|(k, v)| match (k, v) {
                (CValue::Text(ks), CValue::Text(vs)) if ks == "plugin" => Some(vs.as_str()),
                _ => None,
            })
            .unwrap_or("");
        let to_state = fields
            .iter()
            .find_map(|(k, v)| match (k, v) {
                (CValue::Text(ks), CValue::Text(vs)) if ks == "to-state" => Some(vs.as_str()),
                _ => None,
            })
            .unwrap_or("");
        if plugin == "demo.worker" && to_state == "active" {
            saw_worker_active = true;
            break;
        }
    }
    assert!(
        saw_worker_active,
        "watch 流应收到 demo.worker -> active 事件"
    );

    // 验证 audit 流先后收到观察者越权的 acl-denied 事件与管理员的 management-op 事件帧
    let mut saw_acl_denied = false;
    let mut saw_mgmt_op = false;
    for _ in 0..2 {
        let Some(Frame::Data(audit_bytes)) =
            tokio::time::timeout(Duration::from_secs(2), audit_stream.rx.recv())
                .await
                .unwrap()
        else {
            panic!("audit 流应收到审计事件帧");
        };
        audit_stream.rx.grant(1);
        let CValue::Map(audit_variant) = decode_cbor(&audit_bytes) else {
            panic!("audit-event 应为单键 Map");
        };
        assert_eq!(audit_variant.len(), 1);
        let (CValue::Text(case), CValue::Text(detail)) = &audit_variant[0] else {
            panic!("audit-event 键值应为字符串");
        };
        match case.as_str() {
            "acl-denied" => {
                assert!(detail.contains("demo.observer"), "{detail}");
                saw_acl_denied = true;
            }
            "management-op" => {
                assert!(
                    detail.contains("caller=demo.admin") && detail.contains("op=install"),
                    "{detail}"
                );
                saw_mgmt_op = true;
            }
            other => panic!("意外的审计事件分支: {other}"),
        }
    }
    assert!(
        saw_acl_denied && saw_mgmt_op,
        "audit 流应同时收到 acl-denied 与 management-op"
    );

    drop(watch_stream);
    drop(audit_stream);
    kernel.shutdown().await;
}

// =========================================================================
// 2. 动态 install 增量锁定冲突检测 + unload 三策略（block / detach / cascade）
// =========================================================================

#[tokio::test]
async fn runtime_install_locks_active_versions_and_unload_three_policies() {
    let admin_manifest = parse_manifest(&format!(
        r#"
schema = 1
[plugin]
name = "demo.admin"
version = "1.0.0"
publisher = "{PUB_A}"
[runtime]
loader = "native"
[permissions]
kernel = ["manage"]
"#
    ));
    let base_manifest = parse_manifest(&format!(
        r#"
schema = 1
[plugin]
name = "demo.base"
version = "1.0.0"
publisher = "{PUB_A}"
[runtime]
loader = "native"
[[provides]]
interface = "demo.base/svc@1.0.0"
"#
    ));
    let cap_user_manifest = parse_manifest(&format!(
        r#"
schema = 1
[plugin]
name = "demo.cap-user"
version = "1.0.0"
publisher = "{PUB_A}"
[runtime]
loader = "native"
[contracts]
"demo.tool" = "^1"
[[requires]]
interface = "demo.tool/run@^1"
when = "lazy"
optional = true
"#
    ));
    let tool_manifest = parse_manifest(&format!(
        r#"
schema = 1
[plugin]
name = "demo.tool"
version = "1.0.0"
publisher = "{PUB_A}"
[runtime]
loader = "native"
[[provides]]
interface = "demo.tool/run@1.0.0"
"#
    ));

    let (admin_f, admin_host_slot) = CaptureHostFactory::new(&[], "admin");
    let (base_f, _) = CaptureHostFactory::new(&["demo.base/svc@1.0.0"], "base-v1.0");
    let (cap_user_f, cap_user_host_slot) = CaptureHostFactory::new(&[], "cap-user");
    let (tool_f, _) = CaptureHostFactory::new(&["demo.tool/run@1.0.0"], "tool-v1");

    let kernel = Kernel::builder()
        .plugin(
            PluginSpec::new(admin_manifest, admin_f).with_kernel_permissions(KernelPermissions {
                kernel_manage: true,
                ..Default::default()
            }),
        )
        .plugin(PluginSpec::new(base_manifest, base_f))
        .plugin(PluginSpec::new(cap_user_manifest, cap_user_f))
        .build()
        .unwrap();

    // 冲突包：要求 demo.base ^1.2，而当前运行中的 demo.base 锁定在 1.0.0
    let conflict_manifest = parse_manifest(&format!(
        r#"
schema = 1
[plugin]
name = "demo.conflict-app"
version = "1.0.0"
publisher = "{PUB_A}"
[runtime]
loader = "native"
[dependencies]
"demo.base" = "^1.2"
"#
    ));
    let (conflict_f, _) = CaptureHostFactory::new(&[], "conflict");
    kernel.stage_runtime_spec(
        "staged:conflict-app",
        PluginSpec::new(conflict_manifest, conflict_f),
    );

    // 兼容硬依赖包：demo.mid -> demo.base ^1.0，demo.leaf -> demo.mid ^1.0
    let mid_manifest = parse_manifest(&format!(
        r#"
schema = 1
[plugin]
name = "demo.mid"
version = "1.0.0"
publisher = "{PUB_A}"
[runtime]
loader = "native"
[dependencies]
"demo.base" = "^1.0"
"#
    ));
    let leaf_manifest = parse_manifest(&format!(
        r#"
schema = 1
[plugin]
name = "demo.leaf"
version = "1.0.0"
publisher = "{PUB_A}"
[runtime]
loader = "native"
[dependencies]
"demo.mid" = "^1.0"
"#
    ));
    let (mid_f, _) = CaptureHostFactory::new(&[], "mid");
    let (leaf_f, _) = CaptureHostFactory::new(&[], "leaf");
    kernel.stage_runtime_spec("staged:mid", PluginSpec::new(mid_manifest, mid_f));
    kernel.stage_runtime_spec("staged:leaf", PluginSpec::new(leaf_manifest, leaf_f));
    kernel.stage_runtime_spec(
        "staged:tool",
        PluginSpec::new(tool_manifest.clone(), tool_f.clone()),
    );

    kernel.start().await.unwrap();
    let admin_host = admin_host_slot.lock().unwrap().clone().unwrap();
    let cap_user_host = cap_user_host_slot.lock().unwrap().clone().unwrap();
    let lc = admin_host
        .lookup_one("zpf.kernel/lifecycle@^1", None, BindMode::Rebindable)
        .unwrap();

    // 1) 安装与锁定版本冲突的插件：必须拒绝并提示“需要先升级插件 `demo.base`”，且绝不改动运行中的 demo.base
    let conflict_rep = admin_host
        .invoke(
            lc,
            "install",
            encode_cbor_map(vec![("spec", CValue::Text("staged:conflict-app".into()))]),
            Codec::Cbor,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    let (err_code, err_msg) =
        unwrap_wit_unit_result(&conflict_rep.payload).expect_err("冲突安装必须失败");
    assert_eq!(err_code, ErrorCode::Incompatible.as_u32());
    assert!(
        err_msg.contains("需要先升级插件 `demo.base`"),
        "应明确提示需先升级冲突上游: {err_msg}"
    );
    assert_eq!(kernel.state("demo.base"), Some(PluginState::Active));

    // 2) 动态热安装 demo.tool，验证能力消费者立即可绑定调用；再以 detach 卸载 demo.tool，再重装自动重绑
    unwrap_wit_unit_result(
        &admin_host
            .invoke(
                lc,
                "install",
                encode_cbor_map(vec![("spec", CValue::Text("staged:tool".into()))]),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap()
            .payload,
    )
    .unwrap();
    let tool_ref = cap_user_host
        .lookup_one("demo.tool/run@^1", None, BindMode::Rebindable)
        .unwrap();
    let r1 = cap_user_host
        .invoke(
            tool_ref,
            "exec",
            Bytes::new(),
            Codec::Raw,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    assert_eq!(&r1.payload[..], b"tool-v1:exec");

    unwrap_wit_unit_result(
        &admin_host
            .invoke(
                lc,
                "unload",
                encode_cbor_map(vec![
                    ("plugin", CValue::Text("demo.tool".into())),
                    ("policy", CValue::Text("detach".into())),
                ]),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap()
            .payload,
    )
    .unwrap();
    assert_eq!(kernel.state("demo.tool"), Some(PluginState::Unloaded));
    assert_eq!(kernel.state("demo.cap-user"), Some(PluginState::Active));
    // 卸载期间 Rebindable 调用返回 Unavailable
    assert_eq!(
        cap_user_host
            .invoke(
                tool_ref,
                "exec",
                Bytes::new(),
                Codec::Raw,
                InvokeOpts::default()
            )
            .await
            .unwrap_err()
            .code,
        ErrorCode::Unavailable
    );

    // 重新安装 demo.tool，既有 Rebindable 引用无需重新 lookup 自动恢复工作
    let (tool_f2, _) = CaptureHostFactory::new(&["demo.tool/run@1.0.0"], "tool-reinstalled");
    kernel.stage_runtime_spec("staged:tool-v2", PluginSpec::new(tool_manifest, tool_f2));
    unwrap_wit_unit_result(
        &admin_host
            .invoke(
                lc,
                "install",
                encode_cbor_map(vec![("spec", CValue::Text("staged:tool-v2".into()))]),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap()
            .payload,
    )
    .unwrap();
    let r2 = cap_user_host
        .invoke(
            tool_ref,
            "exec",
            Bytes::new(),
            Codec::Raw,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    assert_eq!(&r2.payload[..], b"tool-reinstalled:exec");

    // 3) 安装硬依赖链 demo.mid -> demo.leaf，测试 block / detach 拒绝与 cascade 递归级联卸载
    kernel.install("staged:mid").await.unwrap();
    kernel.install("staged:leaf").await.unwrap();
    assert_eq!(kernel.state("demo.mid"), Some(PluginState::Active));
    assert_eq!(kernel.state("demo.leaf"), Some(PluginState::Active));

    for policy in ["block", "detach"] {
        let rep = admin_host
            .invoke(
                lc,
                "unload",
                encode_cbor_map(vec![
                    ("plugin", CValue::Text("demo.base".into())),
                    ("policy", CValue::Text(policy.into())),
                ]),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        let (_, msg) = unwrap_wit_unit_result(&rep.payload).expect_err("存在硬依赖方必须拒绝");
        assert!(msg.contains("demo.mid"), "错误应列出直接硬依赖方: {msg}");
    }
    assert_eq!(kernel.state("demo.base"), Some(PluginState::Active));

    // cascade 策略递归先卸载 demo.leaf -> demo.mid -> demo.base
    unwrap_wit_unit_result(
        &admin_host
            .invoke(
                lc,
                "unload",
                encode_cbor_map(vec![
                    ("plugin", CValue::Text("demo.base".into())),
                    ("policy", CValue::Text("cascade".into())),
                ]),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap()
            .payload,
    )
    .unwrap();
    assert_eq!(kernel.state("demo.leaf"), Some(PluginState::Unloaded));
    assert_eq!(kernel.state("demo.mid"), Some(PluginState::Unloaded));
    assert_eq!(kernel.state("demo.base"), Some(PluginState::Unloaded));
    assert_eq!(kernel.state("demo.cap-user"), Some(PluginState::Active));

    kernel.shutdown().await;
}

// =========================================================================
// 3. 持续并发压测零丢调用热升级（无状态 + 有状态）与三阶段失败回滚
// =========================================================================

struct StatefulCounterFactory {
    version_tag: String,
    initial_counter: Arc<AtomicU64>,
    fail_init: bool,
    fail_import: bool,
    fail_start: bool,
}

struct StatefulCounterInstance {
    host: HostCtx,
    version_tag: String,
    counter: Arc<AtomicU64>,
    fail_init: bool,
    fail_import: bool,
    fail_start: bool,
}

#[async_trait]
impl PluginFactory for StatefulCounterFactory {
    async fn create(&self, host: HostCtx) -> Result<Arc<dyn Instance>> {
        Ok(Arc::new(StatefulCounterInstance {
            host,
            version_tag: self.version_tag.clone(),
            counter: self.initial_counter.clone(),
            fail_init: self.fail_init,
            fail_import: self.fail_import,
            fail_start: self.fail_start,
        }))
    }
}

#[async_trait]
impl Instance for StatefulCounterInstance {
    async fn init(&self, _config: Bytes) -> Result<()> {
        if self.fail_init {
            return Err(ZpfError::new(ErrorCode::Internal, "注入 init 失败"));
        }
        self.host.register("demo.counter/api@1.0.0", &[])?;
        Ok(())
    }

    async fn start(&self) -> Result<()> {
        if self.fail_start {
            return Err(ZpfError::new(ErrorCode::Internal, "注入 start 失败"));
        }
        Ok(())
    }

    async fn stop(&self) -> Result<()> {
        Ok(())
    }

    async fn export_state(&self) -> Result<Bytes> {
        let val = self.counter.load(Ordering::SeqCst);
        Ok(Bytes::copy_from_slice(&val.to_le_bytes()))
    }

    async fn import_state(&self, state: Bytes) -> Result<()> {
        if self.fail_import {
            return Err(ZpfError::new(ErrorCode::Internal, "注入 import_state 失败"));
        }
        let arr: [u8; 8] = state
            .as_ref()
            .try_into()
            .map_err(|_| ZpfError::new(ErrorCode::InvalidArgument, "状态字节长度错误"))?;
        self.counter
            .store(u64::from_le_bytes(arr), Ordering::SeqCst);
        Ok(())
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        match call.method.as_str() {
            "inc" => {
                tokio::time::sleep(Duration::from_millis(1)).await;
                let next = self.counter.fetch_add(1, Ordering::SeqCst) + 1;
                Ok(Reply {
                    payload: Bytes::from(format!("{}:{next}", self.version_tag)),
                    codec: Codec::Raw,
                    handles: Vec::new(),
                })
            }
            "get" => {
                let cur = self.counter.load(Ordering::SeqCst);
                Ok(Reply {
                    payload: Bytes::from(format!("{}:{cur}", self.version_tag)),
                    codec: Codec::Raw,
                    handles: Vec::new(),
                })
            }
            other => Err(ZpfError::new(ErrorCode::InvalidArgument, other)),
        }
    }

    async fn open_stream(&self, _call: Call, _end: StreamEnd) -> Result<()> {
        Err(ZpfError::new(ErrorCode::InvalidArgument, "no stream"))
    }
}

fn counter_manifest(version: &str) -> Manifest {
    parse_manifest(&format!(
        r#"
schema = 1
[plugin]
name = "demo.counter"
version = "{version}"
publisher = "{PUB_A}"
[runtime]
loader = "native"
[runtime.lifecycle]
upgrade = "stateful"
[[provides]]
interface = "demo.counter/api@1.0.0"
"#
    ))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stateless_and_stateful_blue_green_upgrade_zero_dropped_calls_and_rollbacks() {
    let caller_manifest = parse_manifest(&format!(
        r#"
schema = 1
[plugin]
name = "demo.caller"
version = "1.0.0"
publisher = "{PUB_A}"
[runtime]
loader = "native"
[contracts]
"demo.echo" = "^1"
"demo.counter" = "^1"
"#
    ));
    let echo_v10_manifest = parse_manifest(&format!(
        r#"
schema = 1
[plugin]
name = "demo.echo"
version = "1.0.0"
publisher = "{PUB_A}"
[runtime]
loader = "native"
[runtime.lifecycle]
upgrade = "stateless"
[[provides]]
interface = "demo.echo/api@1.0.0"
"#
    ));
    let echo_v11_manifest = parse_manifest(&format!(
        r#"
schema = 1
[plugin]
name = "demo.echo"
version = "1.1.0"
publisher = "{PUB_A}"
[runtime]
loader = "native"
[runtime.lifecycle]
upgrade = "stateless"
[[provides]]
interface = "demo.echo/api@1.0.0"
"#
    ));

    let (caller_f, caller_host_slot) = CaptureHostFactory::new(&[], "caller");
    let (echo_v10_f, _) =
        CaptureHostFactory::with_delay(&["demo.echo/api@1.0.0"], "v1.0", Duration::from_millis(2));
    let (echo_v11_f, _) =
        CaptureHostFactory::with_delay(&["demo.echo/api@1.0.0"], "v1.1", Duration::from_millis(2));

    let v10_counter = Arc::new(AtomicU64::new(0));
    let counter_v10_f = Arc::new(StatefulCounterFactory {
        version_tag: "c1.0".into(),
        initial_counter: v10_counter,
        fail_init: false,
        fail_import: false,
        fail_start: false,
    });

    let kernel = Kernel::builder()
        .plugin(PluginSpec::new(echo_v10_manifest, echo_v10_f))
        .plugin(PluginSpec::new(counter_manifest("1.0.0"), counter_v10_f))
        .plugin(PluginSpec::new(caller_manifest, caller_f))
        .build()
        .unwrap();
    kernel.start().await.unwrap();

    let caller_host = caller_host_slot.lock().unwrap().clone().unwrap();

    // --- A. 无状态蓝绿热升级持续并发压测：0 丢调用 ---
    let echo_ref = caller_host
        .lookup_one("demo.echo/api@^1", None, BindMode::Rebindable)
        .unwrap();
    let stop_echo_load = Arc::new(AtomicBool::new(false));
    let saw_v10 = Arc::new(AtomicUsize::new(0));
    let saw_v11 = Arc::new(AtomicUsize::new(0));
    let mut echo_workers = JoinSet::new();
    for _ in 0..8 {
        let h = caller_host.clone();
        let stop = stop_echo_load.clone();
        let c10 = saw_v10.clone();
        let c11 = saw_v11.clone();
        echo_workers.spawn(async move {
            let mut local_calls = 0usize;
            while !stop.load(Ordering::Relaxed) {
                let rep = h
                    .invoke(
                        echo_ref,
                        "ping",
                        Bytes::new(),
                        Codec::Raw,
                        InvokeOpts::default(),
                    )
                    .await
                    .expect("无状态热升级期间绝不能丢失任何并发调用");
                if rep.payload.starts_with(b"v1.0:") {
                    c10.fetch_add(1, Ordering::Relaxed);
                } else if rep.payload.starts_with(b"v1.1:") {
                    c11.fetch_add(1, Ordering::Relaxed);
                }
                local_calls += 1;
            }
            local_calls
        });
    }

    while saw_v10.load(Ordering::Relaxed) < 40 {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    kernel
        .upgrade_with_spec("demo.echo", PluginSpec::new(echo_v11_manifest, echo_v11_f))
        .await
        .expect("无状态升级应成功");
    while saw_v11.load(Ordering::Relaxed) < 40 {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    stop_echo_load.store(true, Ordering::Relaxed);
    let mut total_echo_calls = 0usize;
    while let Some(res) = echo_workers.join_next().await {
        total_echo_calls += res.unwrap();
    }
    assert!(total_echo_calls >= 80);
    assert!(saw_v10.load(Ordering::Relaxed) >= 40);
    assert!(saw_v11.load(Ordering::Relaxed) >= 40);

    // --- B. 有状态蓝绿热升级持续并发压测 + 三阶段失败注入回滚：0 丢调用 & 计数精确守恒 ---
    let counter_ref = caller_host
        .lookup_one("demo.counter/api@^1", None, BindMode::Rebindable)
        .unwrap();
    let stop_counter_load = Arc::new(AtomicBool::new(false));
    let mut counter_workers = JoinSet::new();
    for _ in 0..6 {
        let h = caller_host.clone();
        let stop = stop_counter_load.clone();
        counter_workers.spawn(async move {
            let mut incs = 0u64;
            while !stop.load(Ordering::Relaxed) {
                h.invoke(
                    counter_ref,
                    "inc",
                    Bytes::new(),
                    Codec::Raw,
                    InvokeOpts::default(),
                )
                .await
                .expect("有状态升级及回滚切换窗口期间绝不能丢失任何并发调用");
                incs += 1;
            }
            incs
        });
    }

    tokio::time::sleep(Duration::from_millis(20)).await;

    // 1) 注入 init 失败 -> 回滚到 c1.0
    let bad_init = Arc::new(StatefulCounterFactory {
        version_tag: "bad-init".into(),
        initial_counter: Arc::new(AtomicU64::new(0)),
        fail_init: true,
        fail_import: false,
        fail_start: false,
    });
    assert!(kernel
        .upgrade_with_spec(
            "demo.counter",
            PluginSpec::new(counter_manifest("1.0.1"), bad_init)
        )
        .await
        .is_err());
    assert_eq!(kernel.state("demo.counter"), Some(PluginState::Active));

    // 2) 注入 import_state 失败 -> Stopping -> Active 回滚并放行排队调用
    let bad_import = Arc::new(StatefulCounterFactory {
        version_tag: "bad-import".into(),
        initial_counter: Arc::new(AtomicU64::new(0)),
        fail_init: false,
        fail_import: true,
        fail_start: false,
    });
    assert!(kernel
        .upgrade_with_spec(
            "demo.counter",
            PluginSpec::new(counter_manifest("1.0.2"), bad_import)
        )
        .await
        .is_err());
    assert_eq!(kernel.state("demo.counter"), Some(PluginState::Active));

    // 3) 注入 start 失败 -> Stopping -> Active 回滚并放行排队调用
    let bad_start = Arc::new(StatefulCounterFactory {
        version_tag: "bad-start".into(),
        initial_counter: Arc::new(AtomicU64::new(0)),
        fail_init: false,
        fail_import: false,
        fail_start: true,
    });
    assert!(kernel
        .upgrade_with_spec(
            "demo.counter",
            PluginSpec::new(counter_manifest("1.0.3"), bad_start)
        )
        .await
        .is_err());
    assert_eq!(kernel.state("demo.counter"), Some(PluginState::Active));

    // 4) 正常有状态热升级到 1.1.0（c1.1），迁移计数并无缝接管流量
    let v11_counter = Arc::new(AtomicU64::new(0));
    let good_v11 = Arc::new(StatefulCounterFactory {
        version_tag: "c1.1".into(),
        initial_counter: v11_counter.clone(),
        fail_init: false,
        fail_import: false,
        fail_start: false,
    });
    kernel
        .upgrade_with_spec(
            "demo.counter",
            PluginSpec::new(counter_manifest("1.1.0"), good_v11),
        )
        .await
        .expect("有状态热升级应成功完成状态迁移");

    tokio::time::sleep(Duration::from_millis(25)).await;
    stop_counter_load.store(true, Ordering::Relaxed);
    let mut expected_total_incs = 0u64;
    while let Some(res) = counter_workers.join_next().await {
        expected_total_incs += res.unwrap();
    }

    let final_get = caller_host
        .invoke(
            counter_ref,
            "get",
            Bytes::new(),
            Codec::Raw,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    let final_str = std::str::from_utf8(&final_get.payload).unwrap();
    assert_eq!(
        final_str,
        format!("c1.1:{expected_total_incs}"),
        "3 次失败回滚 + 1 次有状态热升级全过程后计数值必须与客户端成功调用总数逐次守恒"
    );

    kernel.shutdown().await;
}

// =========================================================================
// 4. 真实 cdylib 原生插件 `unload_safe = true` 物理卸载 vs 持有匿名对象时退回逻辑卸载
// =========================================================================

fn compile_minimal_cdylib(out_dir: &Path, lib_stem: &str, iface: &str, salt: u64) -> String {
    let filename = format!(
        "{}{lib_stem}.{}",
        std::env::consts::DLL_PREFIX,
        std::env::consts::DLL_EXTENSION
    );
    let out_path = out_dir.join(&filename);
    let src_path = out_dir.join(format!("{lib_stem}.rs"));
    let abi_lib = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../zpf-abi/src/lib.rs")
        .canonicalize()
        .unwrap();
    let src = format!(
        r#"
#![allow(dead_code)]
#[path = {abi_lib:?}]
mod zpf_abi;

use std::ffi::c_void;
use zpf_abi::{{
    codec, status, ZBytes, ZCall, ZCompletion, ZFrame, ZHostApi, ZInstance, ZInstanceVTable,
    ZPluginEntry, ZResult, ZStreamParams, ABI_MAJOR, ABI_MINOR,
}};

#[used]
static SALT_ANCHOR: u64 = {salt};

struct State {{
    host: ZHostApi,
}}

unsafe extern "C" fn release_boxed_bytes(owner: *mut c_void) {{
    drop( unsafe {{ Box::from_raw(owner as *mut [u8; 8]) }} );
}}

fn owned_handle_list_bytes(handle: u64) -> ZBytes {{
    let boxed = Box::new(handle.to_le_bytes());
    let ptr = boxed.as_ptr();
    let owner = Box::into_raw(boxed) as *mut c_void;
    ZBytes {{
        ptr,
        len: 8,
        owner,
        release: Some(release_boxed_bytes),
    }}
}}

unsafe extern "C" fn vt_init(this: *mut c_void, mut cfg: ZBytes, done: ZCompletion) {{
    unsafe {{ cfg.release() }};
    let st = unsafe {{ &*(this as *const State) }};
    let mut res = unsafe {{ (st.host.register)(st.host.host, ZBytes::borrowed(b"{iface}"), ZBytes::EMPTY) }};
    let code = res.code;
    unsafe {{
        res.payload.release();
        res.details.release();
        res.handles.release();
    }}
    let reply = if code == status::OK {{
        ZResult::ok(ZBytes::EMPTY, codec::RAW)
    }} else {{
        ZResult::err(code, false, ZBytes::borrowed(b"register failed"))
    }};
    unsafe {{ (done.complete)(done.ctx, reply) }};
}}

unsafe extern "C" fn vt_start(_this: *mut c_void, done: ZCompletion) {{
    let _ = unsafe {{ std::ptr::read_volatile(&SALT_ANCHOR) }};
    unsafe {{ (done.complete)(done.ctx, ZResult::ok(ZBytes::EMPTY, codec::RAW)) }};
}}

unsafe extern "C" fn vt_stop(_this: *mut c_void, done: ZCompletion) {{
    unsafe {{ (done.complete)(done.ctx, ZResult::ok(ZBytes::EMPTY, codec::RAW)) }};
}}

unsafe extern "C" fn vt_invoke(this: *mut c_void, mut call: ZCall, done: ZCompletion) {{
    let st = unsafe {{ &*(this as *const State) }};
    let is_make_anon = unsafe {{ call.method.as_slice() }} == b"make_anon";
    unsafe {{
        call.method.release();
        call.payload.release();
        call.caller.release();
        call.origin.release();
        call.traceparent.release();
        call.headers.release();
        call.handles.release();
    }}
    if is_make_anon {{
        let mut anon_res = unsafe {{ (st.host.register_anonymous)(st.host.host, 77) }};
        if anon_res.code != status::OK {{
            let c = anon_res.code;
            unsafe {{
                anon_res.payload.release();
                anon_res.details.release();
                anon_res.handles.release();
                (done.complete)(done.ctx, ZResult::err(c, false, ZBytes::borrowed(b"anon err")));
            }}
            return;
        }}
        let slice = unsafe {{ anon_res.payload.as_slice() }};
        let mut arr = [0u8; 8];
        arr.copy_from_slice(slice);
        let h = u64::from_le_bytes(arr);
        unsafe {{
            anon_res.payload.release();
            anon_res.details.release();
            anon_res.handles.release();
        }}
        let mut out = ZResult::ok(ZBytes::EMPTY, codec::RAW);
        out.handles = owned_handle_list_bytes(h);
        unsafe {{ (done.complete)(done.ctx, out) }};
        return;
    }}
    unsafe {{ (done.complete)(done.ctx, ZResult::ok(ZBytes::EMPTY, codec::RAW)) }};
}}

unsafe extern "C" fn vt_cancel(_this: *mut c_void, _call_id: u64) {{}}

unsafe extern "C" fn vt_stream_open(
    _this: *mut c_void,
    mut call: ZCall,
    _sid: u64,
    _params: ZStreamParams,
    done: ZCompletion,
) {{
    unsafe {{
        call.method.release();
        call.payload.release();
        call.caller.release();
        call.origin.release();
        call.traceparent.release();
        call.headers.release();
        call.handles.release();
        (done.complete)(done.ctx, ZResult::err(status::INVALID_ARGUMENT, false, ZBytes::EMPTY));
    }}
}}

unsafe extern "C" fn vt_stream_frame(_this: *mut c_void, _sid: u64, mut frame: ZFrame) {{
    unsafe {{ frame.data.release() }};
}}

unsafe extern "C" fn vt_stream_grant(_this: *mut c_void, _sid: u64, _credit: u32) {{}}

unsafe extern "C" fn vt_destroy(this: *mut c_void) {{
    drop(unsafe {{ Box::from_raw(this as *mut State) }});
}}

static VTABLE: ZInstanceVTable = ZInstanceVTable {{
    size: core::mem::size_of::<ZInstanceVTable>(),
    init: vt_init,
    start: vt_start,
    stop: vt_stop,
    invoke: vt_invoke,
    cancel: vt_cancel,
    stream_open: vt_stream_open,
    stream_frame: vt_stream_frame,
    stream_grant: vt_stream_grant,
    destroy: vt_destroy,
    update_grants: None,
}};

unsafe extern "C" fn create(host: *const ZHostApi, out: *mut ZInstance) -> u32 {{
    let b = Box::new(State {{ host: unsafe {{ std::ptr::read(host) }} }});
    unsafe {{
        (*out).this = Box::into_raw(b) as *mut c_void;
        (*out).vtable = &VTABLE;
    }}
    status::OK
}}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zpf_plugin_entry_v1(entry: *mut ZPluginEntry) -> u32 {{
    unsafe {{
        (*entry).size = core::mem::size_of::<ZPluginEntry>();
        (*entry).abi_major = ABI_MAJOR;
        (*entry).abi_minor = ABI_MINOR;
        (*entry)._pad = 0;
        (*entry).create = create;
    }}
    status::OK
}}
"#
    );
    std::fs::write(&src_path, src).unwrap();
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
    let status = Command::new(rustc)
        .args([
            "--crate-type",
            "cdylib",
            "--edition",
            "2024",
            "-O",
            src_path.to_str().unwrap(),
            "-o",
            out_path.to_str().unwrap(),
        ])
        .status()
        .expect("调用 rustc 编译测试 cdylib 失败");
    assert!(status.success(), "编译测试 cdylib 失败");
    filename
}

#[tokio::test]
async fn native_unload_safe_physical_dlclose_and_veto_fallback_to_logical_unload() {
    let tmp = tempfile::tempdir().unwrap();

    // 插件 1：unload_safe = true，无遗留匿名对象，卸载应触发物理 dlclose
    let dir1 = tmp.path().join("pkg-clean");
    std::fs::create_dir_all(&dir1).unwrap();
    let lib1 = compile_minimal_cdylib(&dir1, "clean_u1", "demo.clean/svc@1.0.0", 1001);
    std::fs::write(
        dir1.join("zpf.toml"),
        format!(
            r#"
schema = 1
[plugin]
name = "demo.clean"
version = "1.0.0"
publisher = "{PUB_A}"
[runtime]
loader = "native"
unload_safe = true
[runtime.native.targets]
"{HOST_TARGET}" = "{lib1}"
[[provides]]
interface = "demo.clean/svc@1.0.0"
"#
        ),
    )
    .unwrap();

    // 插件 2：unload_safe = true，但外部消费者持有其创建的匿名对象，卸载时必须退回逻辑卸载
    let dir2 = tmp.path().join("pkg-anon");
    std::fs::create_dir_all(&dir2).unwrap();
    let lib2 = compile_minimal_cdylib(&dir2, "anon_u2", "demo.anon/svc@1.0.0", 2002);
    std::fs::write(
        dir2.join("zpf.toml"),
        format!(
            r#"
schema = 1
[plugin]
name = "demo.anon"
version = "1.0.0"
publisher = "{PUB_A}"
[runtime]
loader = "native"
unload_safe = true
[runtime.native.targets]
"{HOST_TARGET}" = "{lib2}"
[[provides]]
interface = "demo.anon/svc@1.0.0"
"#
        ),
    )
    .unwrap();

    let caller_manifest = parse_manifest(&format!(
        r#"
schema = 1
[plugin]
name = "demo.holder"
version = "1.0.0"
publisher = "{PUB_A}"
[runtime]
loader = "native"
[contracts]
"demo.clean" = "^1"
"demo.anon" = "^1"
"#
    ));
    let (holder_f, holder_host_slot) = CaptureHostFactory::new(&[], "holder");

    let kernel = Kernel::builder()
        .plugin(PluginSpec::new(caller_manifest, holder_f))
        .build()
        .unwrap();
    kernel.start().await.unwrap();
    let holder_host = holder_host_slot.lock().unwrap().clone().unwrap();

    let phys_before = physical_unload_count();
    let retained_before = retained_library_count();

    // 安装并调用 demo.clean，然后卸载 -> 应物理卸载（physical_unload_count + 1，retained 不变）
    kernel.install(dir1.to_str().unwrap()).await.unwrap();
    let clean_ref = holder_host
        .lookup_one("demo.clean/svc@^1", None, BindMode::Rebindable)
        .unwrap();
    holder_host
        .invoke(
            clean_ref,
            "ping",
            Bytes::new(),
            Codec::Raw,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    kernel
        .unload("demo.clean", UnloadPolicy::Detach)
        .await
        .unwrap();
    assert_eq!(physical_unload_count(), phys_before + 1);
    assert_eq!(retained_library_count(), retained_before);

    // 安装 demo.anon，由 holder 获取并继续持有其匿名服务对象句柄，随后卸载 demo.anon -> 应否决物理卸载，退回逻辑卸载！
    kernel.install(dir2.to_str().unwrap()).await.unwrap();
    let anon_svc = holder_host
        .lookup_one("demo.anon/svc@^1", None, BindMode::Rebindable)
        .unwrap();
    let reply = holder_host
        .invoke(
            anon_svc,
            "make_anon",
            Bytes::new(),
            Codec::Raw,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    assert_eq!(reply.handles.len(), 1, "应收到一个匿名对象句柄");
    let _held_anon_handle = reply.handles[0];

    kernel
        .unload("demo.anon", UnloadPolicy::Detach)
        .await
        .unwrap();
    assert_eq!(
        physical_unload_count(),
        phys_before + 1,
        "仍被外部持有匿名对象时严禁执行物理 dlclose"
    );
    assert_eq!(
        retained_library_count(),
        retained_before + 1,
        "应安全退回逻辑卸载并记入常驻库表"
    );

    kernel.shutdown().await;
}

// =========================================================================
// 5. 运行期故障注入、指数退避自动重启、窗口预算耗尽与手动 restart 恢复
// =========================================================================

struct FlakyFactory {
    creations: Arc<AtomicUsize>,
    arm_fault: Arc<AtomicBool>,
}

struct FlakyInstance {
    host: HostCtx,
    gen: usize,
    arm_fault: Arc<AtomicBool>,
}

#[async_trait]
impl PluginFactory for FlakyFactory {
    async fn create(&self, host: HostCtx) -> Result<Arc<dyn Instance>> {
        let gen = self.creations.fetch_add(1, Ordering::SeqCst) + 1;
        Ok(Arc::new(FlakyInstance {
            host,
            gen,
            arm_fault: self.arm_fault.clone(),
        }))
    }
}

#[async_trait]
impl Instance for FlakyInstance {
    async fn init(&self, _config: Bytes) -> Result<()> {
        self.host.register("demo.flaky/svc@1.0.0", &[])?;
        Ok(())
    }

    async fn start(&self) -> Result<()> {
        Ok(())
    }

    async fn stop(&self) -> Result<()> {
        Ok(())
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        if call.method == "boom" || self.arm_fault.swap(false, Ordering::SeqCst) {
            return Err(ZpfError::new(ErrorCode::PluginFault, "模拟运行期致命崩溃"));
        }
        Ok(Reply {
            payload: Bytes::from(format!("gen={}", self.gen)),
            codec: Codec::Raw,
            handles: Vec::new(),
        })
    }

    async fn open_stream(&self, _call: Call, _end: StreamEnd) -> Result<()> {
        Err(ZpfError::new(ErrorCode::InvalidArgument, "no stream"))
    }
}

#[tokio::test]
async fn fault_injection_exponential_backoff_restart_and_window_limit() {
    let flaky_manifest = parse_manifest(&format!(
        r#"
schema = 1
[plugin]
name = "demo.flaky"
version = "1.0.0"
publisher = "{PUB_A}"
[runtime]
loader = "native"
[runtime.lifecycle]
restart = "on-failure"
max_restarts = 2
restart_backoff = "20ms..80ms"
[[provides]]
interface = "demo.flaky/svc@1.0.0"
"#
    ));
    let caller_manifest = parse_manifest(&format!(
        r#"
schema = 1
[plugin]
name = "demo.caller"
version = "1.0.0"
publisher = "{PUB_A}"
[runtime]
loader = "native"
[contracts]
"demo.flaky" = "^1"
"#
    ));

    let creations = Arc::new(AtomicUsize::new(0));
    let arm_fault = Arc::new(AtomicBool::new(false));
    let flaky_f = Arc::new(FlakyFactory {
        creations: creations.clone(),
        arm_fault: arm_fault.clone(),
    });
    let (caller_f, caller_host_slot) = CaptureHostFactory::new(&[], "caller");

    let kernel = Kernel::builder()
        .plugin(PluginSpec::new(flaky_manifest, flaky_f))
        .plugin(PluginSpec::new(caller_manifest, caller_f))
        .build()
        .unwrap();
    kernel.start().await.unwrap();
    let caller_host = caller_host_slot.lock().unwrap().clone().unwrap();
    let svc = caller_host
        .lookup_one("demo.flaky/svc@^1", None, BindMode::Rebindable)
        .unwrap();

    // 初始第 1 代实例
    let r1 = caller_host
        .invoke(svc, "ok", Bytes::new(), Codec::Raw, InvokeOpts::default())
        .await
        .unwrap();
    assert_eq!(&r1.payload[..], b"gen=1");

    // 注入第 1 次致命故障 -> 自动退避重启为 gen=2
    let _ = caller_host
        .invoke(svc, "boom", Bytes::new(), Codec::Raw, InvokeOpts::default())
        .await;
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Ok(rep) = caller_host
                .invoke(svc, "ok", Bytes::new(), Codec::Raw, InvokeOpts::default())
                .await
            {
                if &rep.payload[..] == b"gen=2" {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("第 1 次崩溃后应自动退避重启至 gen=2");

    // 注入第 2 次致命故障 -> 自动退避重启为 gen=3
    let _ = caller_host
        .invoke(svc, "boom", Bytes::new(), Codec::Raw, InvokeOpts::default())
        .await;
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Ok(rep) = caller_host
                .invoke(svc, "ok", Bytes::new(), Codec::Raw, InvokeOpts::default())
                .await
            {
                if &rep.payload[..] == b"gen=3" {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("第 2 次崩溃后应自动退避重启至 gen=3");

    // 注入第 3 次致命故障 -> 超出窗口内 max_restarts = 2，必须停留在 Failed！
    let _ = caller_host
        .invoke(svc, "boom", Bytes::new(), Codec::Raw, InvokeOpts::default())
        .await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(kernel.state("demo.flaky"), Some(PluginState::Failed));
    assert_eq!(creations.load(Ordering::SeqCst), 3);

    // 手动调用 restart 可将其恢复到 Active（gen=4）
    kernel.restart("demo.flaky").await.unwrap();
    assert_eq!(kernel.state("demo.flaky"), Some(PluginState::Active));
    let r4 = caller_host
        .invoke(svc, "ok", Bytes::new(), Codec::Raw, InvokeOpts::default())
        .await
        .unwrap();
    assert_eq!(&r4.payload[..], b"gen=4");

    kernel.shutdown().await;
}
