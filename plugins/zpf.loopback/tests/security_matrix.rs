//! ADR-021 / `zpf.loopback` 端到端安全测试矩阵。
//!
//! 覆盖全部 5 组（8 项）安全验收场景及 Tasks 1–5 收紧后的安全不变量：
//! 1. 无权限拒绝（完整覆盖 ACL 4 象限：未声明未授予、仅声明未授予、经真实 `Boot` + `zpf.app.toml`
//!    验证仅授予未声明 `declared=false, granted=true` 交集为 false 被拒且对照组 `declared=true, granted=true` 放行，
//!    以及 `lifecycle.update-grants` 禁止运行期放开 `loopback.capture`）；
//! 2. 非回环拒绝（请求 `bind_host` 非回环、配置 `default_bind_host` 非回环、非法 `req.path` 脱敏、
//!    DNS Rebinding 恶意 `Host` / 省略端口 `Host` / 跨地址族 `Host` 均返回 403 并记 `host_header_mismatch`）；
//! 3. IPv4 (`127.0.0.1`) 与 IPv6 (`::1`) 随机端口一次性捕获、二次 TCP 连接拒绝与重复 `wait` 拒绝；
//! 4. 超时自动关闭（等待中超时 + 未调用 `wait()` 后台自动超时防端口泄漏）；
//! 5. 句柄 Drop 触发 `$release` 提前关闭端口；
//! 6. `permissive` 每次使用触发宿主审批回调、拒绝、未注册回调 fail-closed；
//! 7. `strict` 默认拒绝与经 Policy Ceiling 收紧拒绝（`strict_policy_disallowed`）、显式允许放行、
//!    生产模式 `zpf.app.toml` 校验拒绝与显式批准通过；
//! 8. 全生命周期 `AuditEvent::LoopbackCapture`（含 `lifecycle.audit` 流）均携带 `mode=<mode>`，
//!    且被拒请求与成功捕获审计绝不含原始查询参数值或恶意 `Host` 域名。

use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast::error::TryRecvError;
use zpf_codec::serde_support::{from_slice, to_vec};
use zpf_codec::WitResult;
use zpf_kernel::boot::{Boot, BootError};
use zpf_kernel::embedded::EmbeddedKernel;
use zpf_kernel::error::ErrorCode;
use zpf_kernel::grants::KernelPermissions;
use zpf_kernel::ids::InterfaceReq;
use zpf_kernel::instance::Codec;
use zpf_kernel::kernel::{AuditEvent, Kernel, PluginSpec};
use zpf_kernel::loopback::{FnLoopbackApprover, LoopbackApproval, LoopbackApprover};
use zpf_kernel::router::{BindMode, InvokeOpts};
use zpf_kernel::security::{SecurityMode, SecurityPolicy};
use zpf_kernel::state::PluginState;
use zpf_kernel::stream::Frame;
use zpf_loopback::bindings::zpf_loopback::redirect::Captured;
use zpf_loopback::{plugin_spec, plugin_spec_with_config, LoopbackConfig};

const PUB_OFFICIAL: &str = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k";

#[derive(Debug, Serialize, Deserialize)]
struct OpenCmd {
    path: String,
    timeout_ms: u64,
    success_html: Option<String>,
    bind_host: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct OpenReply {
    slot_id: u64,
    redirect_uri: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct SlotCmd {
    slot_id: u64,
}

/// 通用 OAuth 测试消费插件（纯 `zpf-sdk`，自身无任何 `net` 或监听权限）。
mod demo_oauth_plugin {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    use bytes::Bytes;
    use serde::Serialize;
    use zpf_codec::serde_support::{from_slice, to_vec};
    use zpf_codec::WitResult;
    use zpf_loopback::bindings::zpf_loopback::redirect::{
        Capture, CaptureRequest, Captured, RedirectClient,
    };
    use zpf_sdk::prelude::*;

    use super::{OpenCmd, OpenReply, SlotCmd};

    pub struct DemoOauth {
        ctx: HostContext,
        next_slot: AtomicU64,
        captures: Mutex<HashMap<u64, Arc<Capture>>>,
    }

    #[zpf_sdk::async_trait]
    impl Plugin for DemoOauth {
        async fn init(ctx: &HostContext) -> Result<Self> {
            let name = ctx.plugin_id().split('@').next().unwrap_or("demo.oauth");
            ctx.register(&format!("{name}/ctrl@1.0.0"), &[])?;
            Ok(Self {
                ctx: ctx.clone(),
                next_slot: AtomicU64::new(1),
                captures: Mutex::new(HashMap::new()),
            })
        }

        async fn invoke(&self, call: Call) -> Result<Reply> {
            match call.method.as_str() {
                "open" => {
                    let cmd: OpenCmd = from_slice(&call.payload)
                        .map_err(|e| Error::invalid_argument(e.to_string()))?;
                    let client = RedirectClient::lookup(&self.ctx, None)?;
                    let res = client
                        .open(
                            CaptureRequest {
                                path: cmd.path,
                                timeout_ms: cmd.timeout_ms,
                                success_html: cmd.success_html,
                                bind_host: cmd.bind_host,
                            },
                            InvokeOpts::default(),
                        )
                        .await?;
                    let out: WitResult<OpenReply, String> = match res {
                        WitResult::Ok(cap) => {
                            let uri = cap.redirect_uri(InvokeOpts::default()).await?;
                            let slot_id = self.next_slot.fetch_add(1, Ordering::Relaxed);
                            self.captures.lock().unwrap().insert(slot_id, Arc::new(cap));
                            WitResult::Ok(OpenReply {
                                slot_id,
                                redirect_uri: uri,
                            })
                        }
                        WitResult::Err(msg) => WitResult::Err(msg),
                    };
                    let bytes = to_vec(&out).map_err(|e| Error::internal(e.to_string()))?;
                    Ok(Reply::new(Bytes::from(bytes), Codec::Cbor))
                }
                "wait" => {
                    let cmd: SlotCmd = from_slice(&call.payload)
                        .map_err(|e| Error::invalid_argument(e.to_string()))?;
                    let cap = self
                        .captures
                        .lock()
                        .unwrap()
                        .get(&cmd.slot_id)
                        .cloned()
                        .ok_or_else(|| Error::not_found("capture slot 不存在"))?;
                    let res: WitResult<Captured, String> = cap.wait(InvokeOpts::default()).await?;
                    let bytes = to_vec(&res).map_err(|e| Error::internal(e.to_string()))?;
                    Ok(Reply::new(Bytes::from(bytes), Codec::Cbor))
                }
                "drop-capture" => {
                    let cmd: SlotCmd = from_slice(&call.payload)
                        .map_err(|e| Error::invalid_argument(e.to_string()))?;
                    let removed = self.captures.lock().unwrap().remove(&cmd.slot_id);
                    drop(removed);
                    Ok(Reply::new(Bytes::new(), Codec::Raw))
                }
                "try-grant-loopback" => {
                    let lc =
                        self.ctx
                            .lookup_one("zpf.kernel/lifecycle@^1", "", BindMode::Rebindable)?;
                    #[derive(Serialize)]
                    struct UpdateGrantsArgs {
                        grants: zpf_codec::serde_support::serde_bytes::ByteBuf,
                        plugin: String,
                    }
                    let grants_toml = b"loopback = [\"capture\"]\n".to_vec();
                    let payload = to_vec(&UpdateGrantsArgs {
                        grants: zpf_codec::serde_support::serde_bytes::ByteBuf::from(grants_toml),
                        plugin: "demo.unpriv".to_string(),
                    })
                    .map_err(|e| Error::internal(e.to_string()))?;
                    let rep = self
                        .ctx
                        .invoke(
                            lc,
                            "update-grants",
                            Bytes::from(payload),
                            Codec::Cbor,
                            InvokeOpts::default(),
                        )
                        .await?;
                    let _ = self.ctx.release(lc);
                    Ok(rep)
                }
                other => Err(Error::invalid_argument(format!("未知方法 `{other}`"))),
            }
        }
    }

    pub static OAUTH_PLUGIN: StaticPlugin = static_plugin::<DemoOauth>(
        r#"
schema = 1

[plugin]
name = "demo.oauth"
version = "1.0.0"
publisher = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k"

[runtime]
loader = "native"

[contracts]
"zpf.loopback" = "^1.0"

[[requires]]
interface = "zpf.loopback/redirect@^1"

[[provides]]
interface = "demo.oauth/ctrl@1.0.0"

[permissions]
loopback = ["capture"]
"#,
    );

    pub static UNPRIV_PLUGIN: StaticPlugin = static_plugin::<DemoOauth>(
        r#"
schema = 1

[plugin]
name = "demo.unpriv"
version = "1.0.0"
publisher = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k"

[runtime]
loader = "native"

[contracts]
"zpf.loopback" = "^1.0"

[[requires]]
interface = "zpf.loopback/redirect@^1"

[[provides]]
interface = "demo.unpriv/ctrl@1.0.0"
"#,
    );

    pub static MGR_PLUGIN: StaticPlugin = static_plugin::<DemoOauth>(
        r#"
schema = 1

[plugin]
name = "demo.mgr"
version = "1.0.0"
publisher = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k"

[runtime]
loader = "native"

[[provides]]
interface = "demo.mgr/ctrl@1.0.0"

[permissions]
kernel = ["manage"]
"#,
    );
}

fn allow_all_approver() -> Arc<dyn LoopbackApprover> {
    Arc::new(FnLoopbackApprover::new(|_| async {
        LoopbackApproval::Allow
    }))
}

fn parse_addr_from_uri(uri: &str) -> SocketAddr {
    let rest = uri.strip_prefix("http://").expect("必须是 http:// URI");
    let authority = rest.split('/').next().unwrap();
    authority
        .parse::<SocketAddr>()
        .expect("合法回环 SocketAddr")
}

async fn send_http(addr: SocketAddr, req: &str) -> std::io::Result<String> {
    let mut s = TcpStream::connect(addr).await?;
    s.write_all(req.as_bytes()).await?;
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// 轮询等待目标回环地址关闭并稳定返回 `ConnectionRefused`，避免脆弱的单次固定 sleep。
async fn wait_until_port_closed(addr: SocketAddr, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if matches!(
            TcpStream::connect(addr).await,
            Err(e) if e.kind() == ErrorKind::ConnectionRefused
        ) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

/// 轮询收集 `AuditEvent::LoopbackCapture` 审计日志，直到满足谓词或达到超时上限。
async fn collect_loopback_audits_until(
    rx: &mut tokio::sync::broadcast::Receiver<AuditEvent>,
    out: &mut Vec<String>,
    timeout: Duration,
    predicate: impl Fn(&[String]) -> bool,
) {
    let deadline = Instant::now() + timeout;
    loop {
        loop {
            match rx.try_recv() {
                Ok(AuditEvent::LoopbackCapture(msg)) => out.push(msg),
                Ok(_) => {}
                Err(TryRecvError::Lagged(_)) => continue,
                Err(TryRecvError::Empty | TryRecvError::Closed) => break,
            }
        }
        if predicate(out) {
            return;
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return;
        };
        match tokio::time::timeout(remaining, rx.recv()).await {
            Ok(Ok(AuditEvent::LoopbackCapture(msg))) => out.push(msg),
            Ok(Ok(_)) => {}
            Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {}
            Ok(Err(tokio::sync::broadcast::error::RecvError::Closed)) | Err(_) => return,
        }
    }
}

/// 断言给定批次的全部 `LoopbackCapture` 审计事件均携带指定 `mode=<expected_mode>`，
/// 且不包含任何禁止出现的敏感凭据或恶意域名子串。
fn assert_loopback_audits_mode_and_redaction(
    events: &[String],
    expected_mode: &str,
    forbidden_needles: &[&str],
) {
    assert!(
        !events.is_empty(),
        "预期至少有一条 LoopbackCapture 审计事件"
    );
    let mode_tag = format!("mode={expected_mode}");
    for msg in events {
        assert!(
            msg.contains(&mode_tag),
            "全生命周期 LoopbackCapture 审计必须携带 `{mode_tag}`，实际: {msg}"
        );
        for needle in forbidden_needles {
            assert!(
                !msg.contains(needle),
                "审计事件严禁泄露敏感信息 `{needle}`，实际: {msg}"
            );
        }
    }
}

async fn call_open(
    kernel: &Kernel,
    ctrl_iface: &str,
    cmd: OpenCmd,
) -> zpf_kernel::error::Result<WitResult<OpenReply, String>> {
    let host = kernel.host_context();
    let r = host.lookup_one(ctrl_iface, None, BindMode::Rebindable)?;
    let rep = host
        .invoke(
            r,
            "open",
            Bytes::from(to_vec(&cmd).unwrap()),
            Codec::Cbor,
            InvokeOpts::default(),
        )
        .await;
    let _ = host.release(r);
    rep.map(|ok| from_slice(&ok.payload).unwrap())
}

async fn call_wait(kernel: &Kernel, ctrl_iface: &str, slot_id: u64) -> WitResult<Captured, String> {
    let host = kernel.host_context();
    let r = host
        .lookup_one(ctrl_iface, None, BindMode::Rebindable)
        .unwrap();
    let rep = host
        .invoke(
            r,
            "wait",
            Bytes::from(to_vec(&SlotCmd { slot_id }).unwrap()),
            Codec::Cbor,
            InvokeOpts {
                no_deadline: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let _ = host.release(r);
    from_slice(&rep.payload).unwrap()
}

async fn call_drop(kernel: &Kernel, ctrl_iface: &str, slot_id: u64) {
    let host = kernel.host_context();
    let r = host
        .lookup_one(ctrl_iface, None, BindMode::Rebindable)
        .unwrap();
    let _ = host
        .invoke(
            r,
            "drop-capture",
            Bytes::from(to_vec(&SlotCmd { slot_id }).unwrap()),
            Codec::Cbor,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    let _ = host.release(r);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unprivileged_plugins_are_denied_and_update_grants_cannot_grant_loopback() {
    let kernel = Kernel::builder()
        .with_security_policy(SecurityPolicy::permissive_default())
        .with_loopback_approver(allow_all_approver())
        .with_host_requires(vec![
            (
                PUB_OFFICIAL.to_string(),
                InterfaceReq::parse("demo.unpriv/ctrl@^1").unwrap(),
            ),
            (
                PUB_OFFICIAL.to_string(),
                InterfaceReq::parse("demo.oauth/ctrl@^1").unwrap(),
            ),
            (
                PUB_OFFICIAL.to_string(),
                InterfaceReq::parse("demo.mgr/ctrl@^1").unwrap(),
            ),
        ])
        .plugin(plugin_spec().unwrap())
        // demo.unpriv：既未声明也未授予
        .plugin(PluginSpec::static_native(&demo_oauth_plugin::UNPRIV_PLUGIN).unwrap())
        // demo.oauth：仅声明未授予（默认 KernelPermissions::default() -> loopback_capture = false）
        .plugin(PluginSpec::static_native(&demo_oauth_plugin::OAUTH_PLUGIN).unwrap())
        .plugin(
            PluginSpec::static_native(&demo_oauth_plugin::MGR_PLUGIN)
                .unwrap()
                .with_kernel_permissions(KernelPermissions {
                    kernel_manage: true,
                    ..Default::default()
                }),
        )
        .build()
        .unwrap();

    let mut audit_rx = kernel.subscribe_audit();
    kernel.start().await.unwrap();

    for ctrl in ["demo.unpriv/ctrl@^1", "demo.oauth/ctrl@^1"] {
        let err = call_open(
            &kernel,
            ctrl,
            OpenCmd {
                path: "/cb".into(),
                timeout_ms: 5_000,
                success_html: None,
                bind_host: None,
            },
        )
        .await
        .expect_err("未获授 loopback.capture 的插件必须被内核 ACL 拒绝");
        assert_eq!(err.code, ErrorCode::PermissionDenied, "{ctrl}");
    }

    // lifecycle.update-grants 禁止在运行期动态授予 loopback.capture
    let host = kernel.host_context();
    let mgr = host
        .lookup_one("demo.mgr/ctrl@^1", None, BindMode::Rebindable)
        .unwrap();
    let rep = host
        .invoke(
            mgr,
            "try-grant-loopback",
            Bytes::new(),
            Codec::Cbor,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    let decoded: ciborium::Value = ciborium::de::from_reader(rep.payload.as_ref()).unwrap();
    let err_entries = match &decoded {
        ciborium::Value::Map(entries) => entries.iter().find_map(|(k, v)| match (k, v) {
            (ciborium::Value::Text(key), ciborium::Value::Map(err_map)) if key == "err" => {
                Some(err_map.as_slice())
            }
            _ => None,
        }),
        _ => None,
    }
    .unwrap_or_else(|| {
        panic!("update-grants 拒绝应答必须是含 `err` Map 键的 CBOR Map，实际: {decoded:?}")
    });
    let err_code = err_entries.iter().find_map(|(k, v)| match (k, v) {
        (ciborium::Value::Text(key), ciborium::Value::Integer(n)) if key == "code" => {
            u64::try_from(*n).ok()
        }
        _ => None,
    });
    let err_msg = err_entries.iter().find_map(|(k, v)| match (k, v) {
        (ciborium::Value::Text(key), ciborium::Value::Text(msg)) if key == "message" => {
            Some(msg.as_str())
        }
        _ => None,
    });
    assert_eq!(
        err_code,
        Some(u64::from(ErrorCode::PermissionDenied.as_u32())),
        "update-grants 拒绝错误码必须为 PermissionDenied: {decoded:?}"
    );
    assert!(
        err_msg.is_some_and(|m| m.contains("loopback")),
        "update-grants 错误消息必须指明禁止动态授予 loopback: {decoded:?}"
    );
    host.release(mgr).unwrap();

    let mut acl_denied_count = 0usize;
    while let Ok(ev) = audit_rx.try_recv() {
        if matches!(ev, AuditEvent::AclDenied(_)) {
            acl_denied_count += 1;
        }
    }
    assert!(acl_denied_count >= 2, "ACL 拒绝必须产生 AclDenied 审计事件");
    kernel.shutdown().await;

    // 经真实 Boot + zpf.app.toml 路径端到端验证 ACL 第 4 象限：
    // - demo.unpriv：declared = false, granted = true -> compute_kernel_permissions 交集为 false -> ACL 拒绝 + AclDenied 审计；
    // - demo.oauth：declared = true, granted = true（对照组，使用完全相同的 [grants] 语法）-> 生效放行，自证配置命中。
    let tmp = tempfile::tempdir().unwrap();
    let boot_profile = tmp.path().join("zpf.app.toml");
    let profile_toml = format!(
        r#"
schema = 1

[app]
name = "loopback-acl-quadrant4"
mode = "development"

[publishers]
official = {{ key = "{PUB_OFFICIAL}" }}

[[host.requires]]
interface = "demo.unpriv/ctrl@^1"
publisher = "official"

[[host.requires]]
interface = "demo.oauth/ctrl@^1"
publisher = "official"

[plugins]
"demo.unpriv" = {{ version = "^1.0", publisher = "official" }}
"demo.oauth" = {{ version = "^1.0", publisher = "official" }}

[grants."demo.unpriv"]
loopback = ["capture"]

[grants."demo.oauth"]
loopback = ["capture"]
"#
    );
    std::fs::write(&boot_profile, profile_toml).unwrap();

    let boot_kernel = Boot::new()
        .static_plugin(&demo_oauth_plugin::UNPRIV_PLUGIN)
        .static_plugin(&demo_oauth_plugin::OAUTH_PLUGIN)
        .profile(&boot_profile)
        .security_policy(SecurityPolicy::permissive_default())
        .loopback_approver(allow_all_approver())
        .into_builder()
        .unwrap()
        .plugin(plugin_spec().unwrap())
        .build()
        .unwrap();

    let mut boot_audit_rx = boot_kernel.subscribe_audit();
    boot_kernel.start().await.unwrap();
    assert_eq!(boot_kernel.state("demo.unpriv"), Some(PluginState::Active));
    assert_eq!(boot_kernel.state("demo.oauth"), Some(PluginState::Active));

    // 对照组（declared = true, granted = true）：成功打开并随即释放
    let WitResult::Ok(ctrl_opened) = call_open(
        &boot_kernel,
        "demo.oauth/ctrl@^1",
        OpenCmd {
            path: "/acl-control".into(),
            timeout_ms: 5_000,
            success_html: None,
            bind_host: None,
        },
    )
    .await
    .unwrap() else {
        panic!("对照组 demo.oauth (declared=true, granted=true) 应获授生效权限并放行");
    };
    call_drop(&boot_kernel, "demo.oauth/ctrl@^1", ctrl_opened.slot_id).await;

    // 第 4 象限（declared = false, granted = true）：清单未声明，交集为 false，内核 ACL 必须拒绝
    let q4_err = call_open(
        &boot_kernel,
        "demo.unpriv/ctrl@^1",
        OpenCmd {
            path: "/acl-q4".into(),
            timeout_ms: 5_000,
            success_html: None,
            bind_host: None,
        },
    )
    .await
    .expect_err("清单未声明但配置授予（declared=false, granted=true）必须经交集计算被 ACL 拒绝");
    assert_eq!(q4_err.code, ErrorCode::PermissionDenied);

    let mut saw_q4_acl_denied = false;
    while let Ok(ev) = boot_audit_rx.try_recv() {
        if let AuditEvent::AclDenied(msg) = ev {
            if msg.contains("demo.unpriv") {
                saw_q4_acl_denied = true;
            }
        }
    }
    assert!(
        saw_q4_acl_denied,
        "ACL 第 4 象限拒绝必须产生含 demo.unpriv 的 AuditEvent::AclDenied 审计事件"
    );
    boot_kernel.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn non_loopback_bind_hosts_and_dns_rebinding_are_rejected_and_audited() {
    let kernel = Kernel::builder()
        .with_security_policy(SecurityPolicy::permissive_default())
        .with_loopback_approver(allow_all_approver())
        .with_host_requires(vec![(
            PUB_OFFICIAL.to_string(),
            InterfaceReq::parse("demo.oauth/ctrl@^1").unwrap(),
        )])
        .plugin(plugin_spec().unwrap())
        .plugin(
            PluginSpec::static_native(&demo_oauth_plugin::OAUTH_PLUGIN)
                .unwrap()
                .with_kernel_permissions(KernelPermissions {
                    loopback_capture: true,
                    ..Default::default()
                }),
        )
        .build()
        .unwrap();

    let mut audit_rx = kernel.subscribe_audit();
    kernel.start().await.unwrap();

    // 1. 拒绝所有非回环或带端口的 bind_host
    for bad_host in [
        "0.0.0.0",
        "::",
        "192.168.1.10",
        "8.8.8.8",
        "localhost",
        "127.0.0.1:8080",
        "127.0.0.2",
    ] {
        let res = call_open(
            &kernel,
            "demo.oauth/ctrl@^1",
            OpenCmd {
                path: "/cb".into(),
                timeout_ms: 5_000,
                success_html: None,
                bind_host: Some(bad_host.into()),
            },
        )
        .await
        .unwrap();
        assert!(
            matches!(res, WitResult::Err(_)),
            "非回环/非法 bind_host `{bad_host}` 必须被拒绝"
        );
    }

    // 2. 非法 req.path（携带查询串与敏感凭据）被拒绝，且审计仅记 path=<invalid>、不泄露凭据
    let bad_path_res = call_open(
        &kernel,
        "demo.oauth/ctrl@^1",
        OpenCmd {
            path: "/cb?code=LEAK".into(),
            timeout_ms: 5_000,
            success_html: None,
            bind_host: None,
        },
    )
    .await
    .unwrap();
    assert!(
        matches!(bad_path_res, WitResult::Err(_)),
        "包含 `?` 查询串的非法 req.path 必须被拒绝"
    );

    // 3. IPv4 监听器下校验恶意 Host、省略端口 Host (`127.0.0.1`)、跨地址族 Host (`[::1]:<port>`)
    let v4_bad_hosts = [
        ("evil_domain", "SECRET_REBIND_CODE"),
        ("omit_port", "SECRET_OMIT_PORT_CODE"),
        ("cross_family", "SECRET_CROSS_FAMILY_CODE"),
    ];
    let mut expected_host_mismatches = 0usize;
    for (case, secret) in v4_bad_hosts {
        let WitResult::Ok(opened) = call_open(
            &kernel,
            "demo.oauth/ctrl@^1",
            OpenCmd {
                path: "/cb".into(),
                timeout_ms: 5_000,
                success_html: None,
                bind_host: None,
            },
        )
        .await
        .unwrap() else {
            panic!("合法回环 open 应成功 ({case})");
        };
        let addr = parse_addr_from_uri(&opened.redirect_uri);
        let host_header = match case {
            "evil_domain" => format!("evil.attacker.example:{}", addr.port()),
            "omit_port" => "127.0.0.1".to_string(),
            "cross_family" => format!("[::1]:{}", addr.port()),
            _ => unreachable!(),
        };
        let resp = send_http(
            addr,
            &format!("GET /cb?code={secret} HTTP/1.1\r\nHost: {host_header}\r\n\r\n"),
        )
        .await
        .unwrap();
        assert!(
            resp.starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "非法 Host `{host_header}` ({case}) 必须返回 403 Forbidden，实际: {resp}"
        );
        assert!(
            !resp.contains(secret) && !resp.contains("evil.attacker.example"),
            "403 错误响应不得反射原始查询参数或恶意 Host: {resp}"
        );
        let wait_res = call_wait(&kernel, "demo.oauth/ctrl@^1", opened.slot_id).await;
        assert!(
            matches!(wait_res, WitResult::Err(ref msg) if msg.contains("DNS Rebinding")),
            "Host 校验失败后 wait 应返回 DNS Rebinding 错误 ({case}): {wait_res:?}"
        );
        assert!(
            wait_until_port_closed(addr, Duration::from_secs(2)).await,
            "Host 校验失败后监听端口必须立即关闭 ({case})"
        );
        expected_host_mismatches += 1;
    }

    // 4. 若当前环境支持 IPv6 回环，补充校验 IPv6 监听器拒绝省略端口 `[::1]` 与跨地址族 `127.0.0.1:<port>`
    if TcpListener::bind("[::1]:0").await.is_ok() {
        for (case, secret) in [
            ("v6_omit_port", "SECRET_V6_OMIT_PORT"),
            ("v6_cross_family", "SECRET_V6_CROSS_FAMILY"),
        ] {
            let WitResult::Ok(opened) = call_open(
                &kernel,
                "demo.oauth/ctrl@^1",
                OpenCmd {
                    path: "/cb".into(),
                    timeout_ms: 5_000,
                    success_html: None,
                    bind_host: Some("::1".into()),
                },
            )
            .await
            .unwrap() else {
                panic!("IPv6 ::1 open 应成功 ({case})");
            };
            let addr = parse_addr_from_uri(&opened.redirect_uri);
            let host_header = match case {
                "v6_omit_port" => "[::1]".to_string(),
                "v6_cross_family" => format!("127.0.0.1:{}", addr.port()),
                _ => unreachable!(),
            };
            let resp = send_http(
                addr,
                &format!("GET /cb?code={secret} HTTP/1.1\r\nHost: {host_header}\r\n\r\n"),
            )
            .await
            .unwrap();
            assert!(
                resp.starts_with("HTTP/1.1 403 Forbidden\r\n"),
                "IPv6 非法 Host `{host_header}` ({case}) 必须返回 403 Forbidden，实际: {resp}"
            );
            assert!(
                !resp.contains(secret) && !resp.contains(&host_header),
                "IPv6 403 错误响应不得反射原始查询参数或非法 Host: {resp}"
            );
            let wait_res = call_wait(&kernel, "demo.oauth/ctrl@^1", opened.slot_id).await;
            assert!(
                matches!(wait_res, WitResult::Err(ref msg) if msg.contains("DNS Rebinding")),
                "IPv6 Host 校验失败后 wait 应返回 DNS Rebinding 错误 ({case}): {wait_res:?}"
            );
            assert!(
                wait_until_port_closed(addr, Duration::from_secs(2)).await,
                "IPv6 Host 校验失败后监听端口必须立即关闭 ({case})"
            );
            expected_host_mismatches += 1;
        }
    }

    let mut loopback_audits = Vec::new();
    collect_loopback_audits_until(
        &mut audit_rx,
        &mut loopback_audits,
        Duration::from_secs(2),
        |evs| {
            evs.iter()
                .filter(|m| m.contains("reason=host_header_mismatch"))
                .count()
                >= expected_host_mismatches
        },
    )
    .await;

    assert_loopback_audits_mode_and_redaction(
        &loopback_audits,
        "permissive",
        &[
            "LEAK",
            "SECRET_REBIND_CODE",
            "SECRET_OMIT_PORT_CODE",
            "SECRET_CROSS_FAMILY_CODE",
            "SECRET_V6_OMIT_PORT",
            "SECRET_V6_CROSS_FAMILY",
            "evil.attacker.example",
        ],
    );

    let non_loopback_audits = loopback_audits
        .iter()
        .filter(|m| m.contains("action=rejected") && m.contains("reason=non_loopback_bind_host"))
        .count();
    let invalid_path_audits = loopback_audits
        .iter()
        .filter(|m| {
            m.contains("action=rejected")
                && m.contains("reason=invalid_path")
                && m.contains("path=<invalid>")
        })
        .count();
    let host_mismatch_audits = loopback_audits
        .iter()
        .filter(|m| m.contains("action=rejected") && m.contains("reason=host_header_mismatch"))
        .count();

    assert_eq!(non_loopback_audits, 7, "{loopback_audits:?}");
    assert_eq!(invalid_path_audits, 1, "{loopback_audits:?}");
    assert_eq!(
        host_mismatch_audits, expected_host_mismatches,
        "{loopback_audits:?}"
    );

    // 5. 非回环默认配置直接令插件 init 失败
    let bad_kernel = Kernel::builder()
        .plugin(
            plugin_spec_with_config(LoopbackConfig {
                default_bind_host: "0.0.0.0".into(),
                ..Default::default()
            })
            .unwrap(),
        )
        .build()
        .unwrap();
    bad_kernel.start().await.unwrap();
    assert_eq!(bad_kernel.state("zpf.loopback"), Some(PluginState::Failed));
    bad_kernel.shutdown().await;
    kernel.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn single_shot_ipv4_and_ipv6_capture_rejects_second_request_and_redacts_audit() {
    let kernel = Kernel::builder()
        .with_security_policy(SecurityPolicy::permissive_default())
        .with_loopback_approver(allow_all_approver())
        .with_host_requires(vec![(
            PUB_OFFICIAL.to_string(),
            InterfaceReq::parse("demo.oauth/ctrl@^1").unwrap(),
        )])
        .plugin(plugin_spec().unwrap())
        .plugin(
            PluginSpec::static_native(&demo_oauth_plugin::OAUTH_PLUGIN)
                .unwrap()
                .with_kernel_permissions(KernelPermissions {
                    loopback_capture: true,
                    ..Default::default()
                }),
        )
        .build()
        .unwrap();

    let mut audit_rx = kernel.subscribe_audit();
    kernel.start().await.unwrap();

    // 同时订阅 zpf.kernel/lifecycle.audit 流验证线上 CBOR 编码
    let host = kernel.host_context();
    let lc = host
        .lookup_one("zpf.kernel/lifecycle@^1", None, BindMode::Rebindable)
        .unwrap();
    let mut audit_stream = host
        .open_stream(
            lc,
            "audit",
            Bytes::new(),
            Codec::Cbor,
            InvokeOpts {
                no_deadline: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();

    // 1. IPv4 (127.0.0.1) 一次性捕获
    let WitResult::Ok(opened) = call_open(
        &kernel,
        "demo.oauth/ctrl@^1",
        OpenCmd {
            path: "/oauth/callback".into(),
            timeout_ms: 10_000,
            success_html: Some("<h1>Done</h1>".into()),
            bind_host: None,
        },
    )
    .await
    .unwrap() else {
        panic!("open 应成功");
    };
    let addr = parse_addr_from_uri(&opened.redirect_uri);
    assert!(addr.ip().is_loopback() && addr.port() != 0);

    let resp = send_http(
        addr,
        &format!(
            "GET /oauth/callback?code=SUPER_SECRET_OAUTH_CODE&state=STATE_SECRET_VALUE%201+ok HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            addr.port()
        ),
    )
    .await
    .unwrap();
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(resp.contains("Cache-Control: no-store"));
    assert!(resp.contains("Referrer-Policy: no-referrer"));
    assert!(resp.ends_with("<h1>Done</h1>"));

    let WitResult::Ok(captured) = call_wait(&kernel, "demo.oauth/ctrl@^1", opened.slot_id).await
    else {
        panic!("wait 应返回 Captured");
    };
    assert_eq!(
        captured.query,
        vec![
            ("code".to_string(), "SUPER_SECRET_OAUTH_CODE".to_string()),
            ("state".to_string(), "STATE_SECRET_VALUE 1 ok".to_string()),
        ]
    );

    // 二次 TCP 连接与重复 wait 均被拒绝
    assert!(
        wait_until_port_closed(addr, Duration::from_secs(2)).await,
        "单次捕获完成后必须立即关闭监听端口"
    );
    assert!(matches!(
        call_wait(&kernel, "demo.oauth/ctrl@^1", opened.slot_id).await,
        WitResult::Err(_)
    ));

    // 校验内核审计广播与 lifecycle.audit 流（含 mode=<mode> 与脱敏断言）
    let mut events = Vec::new();
    collect_loopback_audits_until(&mut audit_rx, &mut events, Duration::from_secs(2), |evs| {
        evs.iter().any(|m| m.contains("action=captured"))
    })
    .await;
    assert_loopback_audits_mode_and_redaction(
        &events,
        "permissive",
        &[
            "SUPER_SECRET_OAUTH_CODE",
            "STATE_SECRET_VALUE",
            "STATE_SECRET_VALUE%201+ok",
        ],
    );
    assert!(
        events.iter().any(|m| m.contains("action=approved")),
        "{events:?}"
    );
    assert!(
        events.iter().any(|m| m.contains("action=opened")),
        "{events:?}"
    );
    assert!(
        events
            .iter()
            .any(|m| m.contains("action=captured") && m.contains("query_keys=code,state")),
        "{events:?}"
    );

    let mut saw_stream_loopback = false;
    let mut saw_stream_captured = false;
    while let Ok(Some(Frame::Data(bytes))) =
        tokio::time::timeout(Duration::from_millis(250), audit_stream.rx.recv()).await
    {
        let text = format!(
            "{:?}",
            ciborium::de::from_reader::<ciborium::Value, _>(bytes.as_ref()).unwrap()
        );
        if text.contains("loopback-capture") {
            assert!(
                text.contains("mode=permissive"),
                "lifecycle.audit 流事件必须携带 mode=permissive: {text}"
            );
            assert!(!text.contains("SUPER_SECRET_OAUTH_CODE"));
            assert!(!text.contains("STATE_SECRET_VALUE"));
            saw_stream_loopback = true;
            if text.contains("action=captured") && text.contains("query_keys=code,state") {
                saw_stream_captured = true;
            }
        }
    }
    assert!(
        saw_stream_loopback && saw_stream_captured,
        "lifecycle.audit 流必须输出脱敏的 loopback-capture 捕获事件"
    );
    drop(audit_stream);
    host.release(lc).unwrap();

    // 2. IPv6 (::1) 一次性捕获（若当前环境支持 IPv6 回环）
    if TcpListener::bind("[::1]:0").await.is_ok() {
        let WitResult::Ok(v6) = call_open(
            &kernel,
            "demo.oauth/ctrl@^1",
            OpenCmd {
                path: "/v6".into(),
                timeout_ms: 10_000,
                success_html: None,
                bind_host: Some("::1".into()),
            },
        )
        .await
        .unwrap() else {
            panic!("IPv6 ::1 open 应成功");
        };
        assert!(v6.redirect_uri.starts_with("http://[::1]:"));
        let v6_addr = parse_addr_from_uri(&v6.redirect_uri);
        let resp = send_http(
            v6_addr,
            &format!(
                "GET /v6?code=V6_SECRET_TOKEN HTTP/1.1\r\nHost: [::1]:{}\r\n\r\n",
                v6_addr.port()
            ),
        )
        .await
        .unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
        let WitResult::Ok(cap) = call_wait(&kernel, "demo.oauth/ctrl@^1", v6.slot_id).await else {
            panic!("IPv6 wait 应成功");
        };
        assert_eq!(
            cap.query,
            vec![("code".to_string(), "V6_SECRET_TOKEN".to_string())]
        );
        assert!(
            wait_until_port_closed(v6_addr, Duration::from_secs(2)).await,
            "IPv6 单次捕获完成后必须立即关闭监听端口"
        );
        assert!(matches!(
            call_wait(&kernel, "demo.oauth/ctrl@^1", v6.slot_id).await,
            WitResult::Err(_)
        ));

        let mut v6_events = Vec::new();
        collect_loopback_audits_until(&mut audit_rx, &mut v6_events, Duration::from_secs(2), |e| {
            e.iter()
                .any(|m| m.contains("action=captured") && m.contains("bind=::1"))
        })
        .await;
        assert_loopback_audits_mode_and_redaction(&v6_events, "permissive", &["V6_SECRET_TOKEN"]);
        assert!(
            v6_events
                .iter()
                .any(|m| m.contains("action=captured") && m.contains("bind=::1")),
            "IPv6 捕获必须产出含 bind=::1 的 action=captured 审计事件: {v6_events:?}"
        );
    }

    kernel.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn timeout_and_handle_drop_close_listener_without_leaks() {
    let kernel = Kernel::builder()
        .with_security_policy(SecurityPolicy::permissive_default())
        .with_loopback_approver(allow_all_approver())
        .with_host_requires(vec![(
            PUB_OFFICIAL.to_string(),
            InterfaceReq::parse("demo.oauth/ctrl@^1").unwrap(),
        )])
        .plugin(plugin_spec().unwrap())
        .plugin(
            PluginSpec::static_native(&demo_oauth_plugin::OAUTH_PLUGIN)
                .unwrap()
                .with_kernel_permissions(KernelPermissions {
                    loopback_capture: true,
                    ..Default::default()
                }),
        )
        .build()
        .unwrap();

    let mut audit_rx = kernel.subscribe_audit();
    kernel.start().await.unwrap();

    // 1. 等待中超时关闭
    let WitResult::Ok(s1) = call_open(
        &kernel,
        "demo.oauth/ctrl@^1",
        OpenCmd {
            path: "/t1".into(),
            timeout_ms: 120,
            success_html: None,
            bind_host: None,
        },
    )
    .await
    .unwrap() else {
        panic!("open 应成功");
    };
    let a1 = parse_addr_from_uri(&s1.redirect_uri);
    let wait_res = call_wait(&kernel, "demo.oauth/ctrl@^1", s1.slot_id).await;
    assert!(matches!(wait_res, WitResult::Err(msg) if msg.contains("timeout")));
    assert!(
        wait_until_port_closed(a1, Duration::from_secs(2)).await,
        "等待中超时后必须立即关闭监听端口"
    );

    // 2. open 后未调用 wait，后台超时仍自动关闭监听
    //    先等待后台发出 action=timeout 审计，再连接探测端口，避免探测连接提前消费一次性监听。
    let WitResult::Ok(s2) = call_open(
        &kernel,
        "demo.oauth/ctrl@^1",
        OpenCmd {
            path: "/t2".into(),
            timeout_ms: 120,
            success_html: None,
            bind_host: None,
        },
    )
    .await
    .unwrap() else {
        panic!("open 应成功");
    };
    let a2 = parse_addr_from_uri(&s2.redirect_uri);
    let mut events = Vec::new();
    collect_loopback_audits_until(&mut audit_rx, &mut events, Duration::from_secs(3), |evs| {
        evs.iter()
            .any(|m| m.contains("action=timeout") && m.contains("path=/t2"))
    })
    .await;
    assert!(
        wait_until_port_closed(a2, Duration::from_secs(2)).await,
        "未调用 wait() 的会话超时后必须由后台自动关闭监听端口"
    );

    // 3. Drop 句柄触发 $release 提前关闭监听
    //    先等待 $release 触发的 action=closed 审计，再连接探测端口，避免与异步 $release 竞争。
    let WitResult::Ok(s3) = call_open(
        &kernel,
        "demo.oauth/ctrl@^1",
        OpenCmd {
            path: "/t3".into(),
            timeout_ms: 60_000,
            success_html: None,
            bind_host: None,
        },
    )
    .await
    .unwrap() else {
        panic!("open 应成功");
    };
    let a3 = parse_addr_from_uri(&s3.redirect_uri);
    call_drop(&kernel, "demo.oauth/ctrl@^1", s3.slot_id).await;
    collect_loopback_audits_until(&mut audit_rx, &mut events, Duration::from_secs(3), |evs| {
        evs.iter()
            .any(|m| m.contains("action=closed") && m.contains("path=/t3"))
    })
    .await;
    assert!(
        wait_until_port_closed(a3, Duration::from_secs(2)).await,
        "Drop capture 句柄后应经 $release 关闭监听端口"
    );

    assert_loopback_audits_mode_and_redaction(&events, "permissive", &[]);
    let timeout_audits = events
        .iter()
        .filter(|m| m.contains("action=timeout"))
        .count();
    let closed_audits = events
        .iter()
        .filter(|m| m.contains("action=closed"))
        .count();
    assert!(timeout_audits >= 2, "{events:?}");
    assert!(closed_audits >= 1, "{events:?}");
    kernel.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn permissive_approver_and_strict_policy_and_production_profile_gate() {
    // 1. permissive 无审批回调 -> fail-closed 拒绝并记录 mode=permissive 审计
    let k_no_approver = Kernel::builder()
        .with_security_policy(SecurityPolicy::permissive_default())
        .with_host_requires(vec![(
            PUB_OFFICIAL.to_string(),
            InterfaceReq::parse("demo.oauth/ctrl@^1").unwrap(),
        )])
        .plugin(plugin_spec().unwrap())
        .plugin(
            PluginSpec::static_native(&demo_oauth_plugin::OAUTH_PLUGIN)
                .unwrap()
                .with_kernel_permissions(KernelPermissions {
                    loopback_capture: true,
                    ..Default::default()
                }),
        )
        .build()
        .unwrap();
    let mut no_approver_audit = k_no_approver.subscribe_audit();
    k_no_approver.start().await.unwrap();
    assert_eq!(
        call_open(
            &k_no_approver,
            "demo.oauth/ctrl@^1",
            OpenCmd {
                path: "/cb".into(),
                timeout_ms: 5_000,
                success_html: None,
                bind_host: None,
            },
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::PermissionDenied
    );
    let mut no_approver_events = Vec::new();
    collect_loopback_audits_until(
        &mut no_approver_audit,
        &mut no_approver_events,
        Duration::from_secs(2),
        |evs| {
            evs.iter()
                .any(|m| m.contains("reason=no_approver_registered"))
        },
    )
    .await;
    assert_loopback_audits_mode_and_redaction(&no_approver_events, "permissive", &[]);
    assert!(
        no_approver_events
            .iter()
            .any(|m| m.contains("action=denied") && m.contains("reason=no_approver_registered")),
        "{no_approver_events:?}"
    );
    k_no_approver.shutdown().await;

    // 2. permissive 有审批回调：校验每次触发且元数据完整
    let count = Arc::new(AtomicUsize::new(0));
    let count_cl = count.clone();
    let approver = Arc::new(FnLoopbackApprover::new(move |req| {
        let idx = count_cl.fetch_add(1, Ordering::SeqCst);
        let ok_meta = req.caller_plugin == "demo.oauth"
            && !req.origin.is_empty()
            && req.bind_host == "127.0.0.1"
            && req.path == "/cb"
            && req.timeout_ms == 5_000
            && req.security_mode == SecurityMode::Permissive;
        async move {
            if ok_meta && idx < 2 {
                LoopbackApproval::Allow
            } else {
                LoopbackApproval::Deny("用户拒绝第 3 次".into())
            }
        }
    }));

    let ek = EmbeddedKernel::builder()
        .security_policy(SecurityPolicy::permissive_default())
        .loopback_approver(approver)
        .host_contract_package("zpf.loopback")
        .host_requires(vec![(
            PUB_OFFICIAL.to_string(),
            InterfaceReq::parse("demo.oauth/ctrl@^1").unwrap(),
        )])
        .plugin_spec(plugin_spec().unwrap())
        .plugin_spec(
            PluginSpec::static_native(&demo_oauth_plugin::OAUTH_PLUGIN)
                .unwrap()
                .with_kernel_permissions(KernelPermissions {
                    loopback_capture: true,
                    ..Default::default()
                }),
        )
        .build()
        .await
        .unwrap();

    let mut ek_audit = ek.kernel().subscribe_audit();
    // 通过 EmbeddedKernel 验证连续调用 2 次放行、第 3 次拒绝
    let ek_host = ek.kernel().host_context();
    let host_r = ek_host
        .lookup_one("demo.oauth/ctrl@^1", None, BindMode::Rebindable)
        .unwrap();
    let cmd_bytes = Bytes::from(
        to_vec(&OpenCmd {
            path: "/cb".into(),
            timeout_ms: 5_000,
            success_html: None,
            bind_host: None,
        })
        .unwrap(),
    );
    for _ in 0..2 {
        let rep = ek_host
            .invoke(
                host_r,
                "open",
                cmd_bytes.clone(),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        let WitResult::Ok(_) = from_slice::<WitResult<OpenReply, String>>(&rep.payload).unwrap()
        else {
            panic!("前两次审批应放行");
        };
    }
    let denied = ek_host
        .invoke(
            host_r,
            "open",
            cmd_bytes,
            Codec::Cbor,
            InvokeOpts::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(denied.code, ErrorCode::PermissionDenied);
    assert_eq!(
        count.load(Ordering::SeqCst),
        3,
        "每次 open 都必须触发审批回调"
    );
    let mut ek_events = Vec::new();
    collect_loopback_audits_until(&mut ek_audit, &mut ek_events, Duration::from_secs(2), |e| {
        e.iter().any(|m| m.contains("reason=approver_denied"))
    })
    .await;
    assert_loopback_audits_mode_and_redaction(&ek_events, "permissive", &[]);
    assert!(
        ek_events
            .iter()
            .any(|m| m.contains("action=denied") && m.contains("reason=approver_denied")),
        "审批回调拒绝必须产出 action=denied 与 reason=approver_denied 审计事件: {ek_events:?}"
    );
    ek_host.release(host_r).unwrap();
    ek.shutdown().await.unwrap();

    // 3. strict 默认策略（allow_loopback_capture = false）直接以 PermissionDenied 拒绝并记 strict_policy_disallowed
    let k_strict_default = Kernel::builder()
        .with_security_policy(SecurityPolicy::strict_default())
        .with_loopback_approver(allow_all_approver())
        .with_host_requires(vec![(
            PUB_OFFICIAL.to_string(),
            InterfaceReq::parse("demo.oauth/ctrl@^1").unwrap(),
        )])
        .plugin(plugin_spec().unwrap())
        .plugin(
            PluginSpec::static_native(&demo_oauth_plugin::OAUTH_PLUGIN)
                .unwrap()
                .with_kernel_permissions(KernelPermissions {
                    loopback_capture: true,
                    ..Default::default()
                }),
        )
        .build()
        .unwrap();
    let mut strict_def_audit = k_strict_default.subscribe_audit();
    k_strict_default.start().await.unwrap();
    let err = call_open(
        &k_strict_default,
        "demo.oauth/ctrl@^1",
        OpenCmd {
            path: "/strict-default".into(),
            timeout_ms: 5_000,
            success_html: None,
            bind_host: None,
        },
    )
    .await
    .expect_err("strict 默认策略未显式允许 loopback.capture 必须拒绝");
    assert_eq!(err.code, ErrorCode::PermissionDenied);
    let mut strict_def_events = Vec::new();
    collect_loopback_audits_until(
        &mut strict_def_audit,
        &mut strict_def_events,
        Duration::from_secs(2),
        |evs| {
            evs.iter()
                .any(|m| m.contains("reason=strict_policy_disallowed"))
        },
    )
    .await;
    assert_loopback_audits_mode_and_redaction(&strict_def_events, "strict", &[]);
    assert!(
        strict_def_events
            .iter()
            .any(|m| m.contains("action=denied") && m.contains("reason=strict_policy_disallowed")),
        "{strict_def_events:?}"
    );
    k_strict_default.shutdown().await;

    // 4. Policy Ceiling 单向收紧：上层 strict_default + 下层 permissive_default 不可降级，
    //    同样以 PermissionDenied 拒绝并记录 strict_policy_disallowed
    let ek_ceiling = EmbeddedKernel::builder()
        .security_policy(SecurityPolicy::strict_default())
        .security_policy(SecurityPolicy::permissive_default())
        .loopback_approver(allow_all_approver())
        .host_contract_package("zpf.loopback")
        .host_requires(vec![(
            PUB_OFFICIAL.to_string(),
            InterfaceReq::parse("demo.oauth/ctrl@^1").unwrap(),
        )])
        .plugin_spec(plugin_spec().unwrap())
        .plugin_spec(
            PluginSpec::static_native(&demo_oauth_plugin::OAUTH_PLUGIN)
                .unwrap()
                .with_kernel_permissions(KernelPermissions {
                    loopback_capture: true,
                    ..Default::default()
                }),
        )
        .build()
        .await
        .unwrap();
    assert_eq!(
        ek_ceiling.kernel().security_policy().mode,
        SecurityMode::Strict
    );
    assert!(!ek_ceiling.kernel().security_policy().allow_loopback_capture);
    let mut ceiling_audit = ek_ceiling.kernel().subscribe_audit();
    let ceiling_err = call_open(
        ek_ceiling.kernel(),
        "demo.oauth/ctrl@^1",
        OpenCmd {
            path: "/strict-ceiling".into(),
            timeout_ms: 5_000,
            success_html: None,
            bind_host: None,
        },
    )
    .await
    .expect_err("Policy Ceiling 收紧后的策略必须以 PermissionDenied 拒绝");
    assert_eq!(ceiling_err.code, ErrorCode::PermissionDenied);
    let mut ceiling_events = Vec::new();
    collect_loopback_audits_until(
        &mut ceiling_audit,
        &mut ceiling_events,
        Duration::from_secs(2),
        |evs| {
            evs.iter()
                .any(|m| m.contains("reason=strict_policy_disallowed"))
        },
    )
    .await;
    assert_loopback_audits_mode_and_redaction(&ceiling_events, "strict", &[]);
    assert!(
        ceiling_events
            .iter()
            .any(|m| m.contains("action=denied") && m.contains("reason=strict_policy_disallowed")),
        "{ceiling_events:?}"
    );
    ek_ceiling.shutdown().await.unwrap();

    // 5. strict 显式 allow_loopback_capture = true 放行，全生命周期审计均携带 mode=strict
    let mut strict_allow = SecurityPolicy::strict_default();
    strict_allow.allow_loopback_capture = true;
    let k_strict_ok = Kernel::builder()
        .with_security_policy(strict_allow)
        .with_host_requires(vec![(
            PUB_OFFICIAL.to_string(),
            InterfaceReq::parse("demo.oauth/ctrl@^1").unwrap(),
        )])
        .plugin(plugin_spec().unwrap())
        .plugin(
            PluginSpec::static_native(&demo_oauth_plugin::OAUTH_PLUGIN)
                .unwrap()
                .with_kernel_permissions(KernelPermissions {
                    loopback_capture: true,
                    ..Default::default()
                }),
        )
        .build()
        .unwrap();
    let mut strict_ok_audit = k_strict_ok.subscribe_audit();
    k_strict_ok.start().await.unwrap();
    let WitResult::Ok(strict_opened) = call_open(
        &k_strict_ok,
        "demo.oauth/ctrl@^1",
        OpenCmd {
            path: "/strict".into(),
            timeout_ms: 5_000,
            success_html: None,
            bind_host: None,
        },
    )
    .await
    .unwrap() else {
        panic!("strict 显式允许后应放行");
    };
    let strict_addr = parse_addr_from_uri(&strict_opened.redirect_uri);
    call_drop(&k_strict_ok, "demo.oauth/ctrl@^1", strict_opened.slot_id).await;
    let mut strict_ok_events = Vec::new();
    collect_loopback_audits_until(
        &mut strict_ok_audit,
        &mut strict_ok_events,
        Duration::from_secs(2),
        |evs| evs.iter().any(|m| m.contains("action=closed")),
    )
    .await;
    assert!(
        wait_until_port_closed(strict_addr, Duration::from_secs(2)).await,
        "strict 模式下释放句柄后必须关闭监听端口"
    );
    assert_loopback_audits_mode_and_redaction(&strict_ok_events, "strict", &[]);
    assert!(
        strict_ok_events
            .iter()
            .any(|m| m.contains("action=approved")),
        "{strict_ok_events:?}"
    );
    assert!(
        strict_ok_events.iter().any(|m| m.contains("action=opened")),
        "{strict_ok_events:?}"
    );
    assert!(
        strict_ok_events.iter().any(|m| m.contains("action=closed")),
        "{strict_ok_events:?}"
    );
    k_strict_ok.shutdown().await;

    // 6. 生产模式 zpf.app.toml 校验：默认拒绝，显式设置 allow_production_loopback = true 后通过
    let tmp = tempfile::tempdir().unwrap();
    let prod_profile = tmp.path().join("zpf.app.toml");
    let base_toml = format!(
        "schema = 1\n[app]\nname = \"prod\"\nmode = \"production\"\n\
         [publishers]\nofficial = {{ key = \"{PUB_OFFICIAL}\" }}\n\
         [grants.\"demo.oauth\"]\nloopback = [\"capture\"]\n"
    );
    std::fs::write(&prod_profile, &base_toml).unwrap();
    let err = Boot::new().profile(&prod_profile).build().err().unwrap();
    assert!(matches!(err, BootError::Profile(_)), "{err}");

    std::fs::write(
        &prod_profile,
        format!("{base_toml}\n[kernel]\nallow_production_loopback = true\n"),
    )
    .unwrap();
    let prod_kernel = Boot::new()
        .profile(&prod_profile)
        .security_policy(SecurityPolicy::strict_default())
        .build()
        .expect("显式设置 allow_production_loopback 后应通过配置校验");
    assert_eq!(prod_kernel.security_policy().mode, SecurityMode::Strict);
}
