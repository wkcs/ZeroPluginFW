//! ADR-021 内核回环捕获门禁、三档安全模式、宿主审批回调与审计集成测试。

use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bytes::Bytes;
use tempfile::tempdir;
use zpf_kernel::boot::Boot;
use zpf_kernel::embedded::EmbeddedKernel;
use zpf_kernel::error::{ErrorCode, Result, ZpfError};
use zpf_kernel::grants::KernelPermissions;
use zpf_kernel::host::{HostCtx, PluginFactory};
use zpf_kernel::instance::{Call, Instance, Reply};
use zpf_kernel::kernel::{AuditEvent, Kernel, PluginSpec};
use zpf_kernel::loopback::{
    FnLoopbackApprover, LoopbackApproval, LoopbackApprovalRequest, LoopbackApprover,
};
use zpf_kernel::manifest::Manifest;
use zpf_kernel::security::{SecurityMode, SecurityPolicy};
use zpf_kernel::stream::StreamEnd;

const PUB_OFFICIAL: &str = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k";

struct CaptureHostFactory {
    slot: Arc<Mutex<Option<HostCtx>>>,
}

struct DummyInst;

#[async_trait]
impl Instance for DummyInst {
    async fn init(&self, _config: Bytes) -> Result<()> {
        Ok(())
    }
    async fn start(&self) -> Result<()> {
        Ok(())
    }
    async fn stop(&self) -> Result<()> {
        Ok(())
    }
    async fn invoke(&self, _call: Call) -> Result<Reply> {
        Err(ZpfError::new(ErrorCode::InvalidArgument, "unused"))
    }
    async fn open_stream(&self, _call: Call, _end: StreamEnd) -> Result<()> {
        Err(ZpfError::new(ErrorCode::InvalidArgument, "unused"))
    }
}

#[async_trait]
impl PluginFactory for CaptureHostFactory {
    async fn create(&self, host: HostCtx) -> Result<Arc<dyn Instance>> {
        *self.slot.lock().unwrap() = Some(host);
        Ok(Arc::new(DummyInst))
    }
}

fn manifest_named(name: &str, extra: &str) -> Manifest {
    Manifest::parse(
        &format!(
            "schema = 1\n[plugin]\nname = \"{name}\"\nversion = \"1.0.0\"\npublisher = \"{PUB_OFFICIAL}\"\n[runtime]\nloader = \"native\"\n{extra}\n"
        ),
        "test.toml",
    )
    .unwrap()
}

fn make_req(caller: &Manifest, mode: SecurityMode) -> LoopbackApprovalRequest {
    LoopbackApprovalRequest {
        caller_plugin: caller.plugin.name.clone(),
        caller_id: caller.identity(),
        origin: vec![caller.identity()],
        bind_host: "127.0.0.1".to_string(),
        path: "/oauth/callback".to_string(),
        timeout_ms: 30_000,
        security_mode: mode,
    }
}

#[tokio::test]
async fn permissive_requires_approver_every_time_and_fails_closed_without_approver() {
    let loopback_host = Arc::new(Mutex::new(None));
    let other_host = Arc::new(Mutex::new(None));
    let caller_manifest = manifest_named("demo.auth", "[permissions]\nloopback = [\"capture\"]");

    // 1. permissive 未注册审批回调 -> fail-closed 拒绝并写审计
    let kernel = Kernel::builder()
        .with_security_policy(SecurityPolicy::permissive_default())
        .plugin(
            PluginSpec::new(
                manifest_named("zpf.loopback", ""),
                Arc::new(CaptureHostFactory {
                    slot: loopback_host.clone(),
                }),
            )
            .with_loopback_provider(),
        )
        .plugin(
            PluginSpec::new(
                caller_manifest.clone(),
                Arc::new(CaptureHostFactory {
                    slot: other_host.clone(),
                }),
            )
            .with_kernel_permissions(KernelPermissions {
                loopback_capture: true,
                ..Default::default()
            }),
        )
        .build()
        .unwrap();
    let mut audit_rx = kernel.subscribe_audit();
    kernel.start().await.unwrap();

    let lb_ctx = loopback_host.lock().unwrap().clone().unwrap();
    let auth_ctx = other_host.lock().unwrap().clone().unwrap();
    let req = make_req(&caller_manifest, SecurityMode::Permissive);

    // 普通插件无权冒充 zpf.loopback 调用门禁、读取模式或写回环审计
    assert_eq!(
        auth_ctx
            .authorize_loopback_capture(&req)
            .await
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );
    assert_eq!(
        auth_ctx.loopback_security_mode().unwrap_err().code,
        ErrorCode::PermissionDenied
    );
    assert_eq!(
        auth_ctx
            .emit_loopback_audit("forged".to_string())
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );
    assert_eq!(lb_ctx.loopback_security_mode().unwrap(), "permissive");

    // 未注册审批回调 -> PermissionDenied + 审计
    let err = lb_ctx.authorize_loopback_capture(&req).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);
    let mut saw_denied = false;
    while let Ok(ev) = audit_rx.try_recv() {
        if let AuditEvent::LoopbackCapture(msg) = ev {
            if msg.contains("action=denied")
                && msg.contains("mode=permissive")
                && msg.contains("no_approver_registered")
            {
                saw_denied = true;
            }
        }
    }
    assert!(
        saw_denied,
        "未注册审批回调被拒必须写入 LoopbackCapture 审计"
    );
    kernel.shutdown().await;

    // 2. permissive 注册审批回调：第 1 次放行、第 2 次拒绝，每次都触发回调
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_cl = calls.clone();
    let approver: Arc<dyn LoopbackApprover> = Arc::new(FnLoopbackApprover::new(move |r| {
        let n = calls_cl.fetch_add(1, Ordering::SeqCst);
        let path = r.path.clone();
        async move {
            if n == 0 && path == "/oauth/callback" {
                LoopbackApproval::Allow
            } else {
                LoopbackApproval::Deny("用户取消授权".to_string())
            }
        }
    }));

    let lb_slot2 = Arc::new(Mutex::new(None));
    let kernel2 = Kernel::builder()
        .with_security_policy(SecurityPolicy::permissive_default())
        .with_loopback_approver(approver)
        .plugin(
            PluginSpec::new(
                manifest_named("zpf.loopback", ""),
                Arc::new(CaptureHostFactory {
                    slot: lb_slot2.clone(),
                }),
            )
            .with_loopback_provider(),
        )
        .plugin(
            PluginSpec::new(
                caller_manifest.clone(),
                Arc::new(CaptureHostFactory {
                    slot: Arc::new(Mutex::new(None)),
                }),
            )
            .with_kernel_permissions(KernelPermissions {
                loopback_capture: true,
                ..Default::default()
            }),
        )
        .build()
        .unwrap();
    let mut audit_rx2 = kernel2.subscribe_audit();
    kernel2.start().await.unwrap();
    let lb_ctx2 = lb_slot2.lock().unwrap().clone().unwrap();
    assert!(lb_ctx2.authorize_loopback_capture(&req).await.is_ok());
    assert_eq!(
        lb_ctx2
            .authorize_loopback_capture(&req)
            .await
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );
    let mut saw_approved = false;
    while let Ok(ev) = audit_rx2.try_recv() {
        if let AuditEvent::LoopbackCapture(msg) = ev {
            if msg.contains("action=approved") && msg.contains("mode=permissive") {
                saw_approved = true;
            }
        }
    }
    assert!(saw_approved, "action=approved 审计必须携带 mode=permissive");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "每次使用都必须触发审批回调"
    );
    kernel2.shutdown().await;
}

#[tokio::test]
async fn strict_policy_and_embedded_ceiling_enforce_explicit_opt_in() {
    let caller_manifest = manifest_named("demo.auth", "[permissions]\nloopback = [\"capture\"]");
    let lb_slot = Arc::new(Mutex::new(None));

    // EmbeddedKernel 上层 strict_default + 下层 permissive_default -> 仍保持 strict 且禁用 loopback
    let ek = EmbeddedKernel::builder()
        .security_policy(SecurityPolicy::strict_default())
        .security_policy(SecurityPolicy::permissive_default())
        .plugin_spec(
            PluginSpec::new(
                manifest_named("zpf.loopback", ""),
                Arc::new(CaptureHostFactory {
                    slot: lb_slot.clone(),
                }),
            )
            .with_loopback_provider(),
        )
        .plugin_spec(
            PluginSpec::new(
                caller_manifest.clone(),
                Arc::new(CaptureHostFactory {
                    slot: Arc::new(Mutex::new(None)),
                }),
            )
            .with_kernel_permissions(KernelPermissions {
                loopback_capture: true,
                ..Default::default()
            }),
        )
        .build()
        .await
        .unwrap();

    assert_eq!(ek.kernel().security_policy().mode, SecurityMode::Strict);
    assert!(!ek.kernel().security_policy().allow_loopback_capture);

    let lb_ctx = lb_slot.lock().unwrap().clone().unwrap();
    assert_eq!(lb_ctx.loopback_security_mode().unwrap(), "strict");
    let req = make_req(&caller_manifest, SecurityMode::Strict);
    assert_eq!(
        lb_ctx
            .authorize_loopback_capture(&req)
            .await
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );
    ek.shutdown().await.unwrap();

    // strict 显式 allow_loopback_capture = true -> 放行
    let mut strict_ok = SecurityPolicy::strict_default();
    strict_ok.allow_loopback_capture = true;
    let lb_slot2 = Arc::new(Mutex::new(None));
    let ek2 = EmbeddedKernel::builder()
        .security_policy(strict_ok)
        .plugin_spec(
            PluginSpec::new(
                manifest_named("zpf.loopback", ""),
                Arc::new(CaptureHostFactory {
                    slot: lb_slot2.clone(),
                }),
            )
            .with_loopback_provider(),
        )
        .plugin_spec(
            PluginSpec::new(
                caller_manifest.clone(),
                Arc::new(CaptureHostFactory {
                    slot: Arc::new(Mutex::new(None)),
                }),
            )
            .with_kernel_permissions(KernelPermissions {
                loopback_capture: true,
                ..Default::default()
            }),
        )
        .build()
        .await
        .unwrap();

    let lb_ctx2 = lb_slot2.lock().unwrap().clone().unwrap();
    assert!(lb_ctx2.authorize_loopback_capture(&req).await.is_ok());
    ek2.shutdown().await.unwrap();
}

#[tokio::test]
async fn missing_permission_and_dev_mode_and_boot_wiring() {
    let dir = tempdir().unwrap();
    let profile_path = dir.path().join("zpf.app.toml");
    fs::write(
        &profile_path,
        "schema = 1\n[app]\nname = \"loopback-boot-test\"\nmode = \"development\"\n[sources]\ncatalogs = []\n[plugins]\n",
    )
    .unwrap();

    let ungranted_manifest = manifest_named("demo.noperm", "");
    let granted_manifest = manifest_named("demo.auth", "[permissions]\nloopback = [\"capture\"]");
    let lb_slot = Arc::new(Mutex::new(None));
    let seen_modes = Arc::new(Mutex::new(Vec::new()));
    let seen_cl = seen_modes.clone();
    let approver: Arc<dyn LoopbackApprover> = Arc::new(FnLoopbackApprover::new(move |r| {
        seen_cl.lock().unwrap().push(r.security_mode);
        async move { LoopbackApproval::Allow }
    }));

    let kernel = Boot::new()
        .profile(&profile_path)
        .security_policy(SecurityPolicy::dev_default())
        .loopback_approver(approver)
        .into_builder()
        .unwrap()
        .plugin(
            PluginSpec::new(
                manifest_named("zpf.loopback", ""),
                Arc::new(CaptureHostFactory {
                    slot: lb_slot.clone(),
                }),
            )
            .with_loopback_provider(),
        )
        .plugin(PluginSpec::new(
            ungranted_manifest.clone(),
            Arc::new(CaptureHostFactory {
                slot: Arc::new(Mutex::new(None)),
            }),
        ))
        .plugin(
            PluginSpec::new(
                granted_manifest.clone(),
                Arc::new(CaptureHostFactory {
                    slot: Arc::new(Mutex::new(None)),
                }),
            )
            .with_kernel_permissions(KernelPermissions {
                loopback_capture: true,
                ..Default::default()
            }),
        )
        .build()
        .unwrap();

    assert_eq!(kernel.security_policy().mode, SecurityMode::Dev);
    let mut audit_rx = kernel.subscribe_audit();
    kernel.start().await.unwrap();

    let lb_ctx = lb_slot.lock().unwrap().clone().unwrap();
    assert_eq!(lb_ctx.loopback_security_mode().unwrap(), "dev");

    // 未持有 loopback.capture 权限的调用方 -> PermissionDenied + AclDenied + LoopbackCapture 审计
    let no_perm_req = make_req(&ungranted_manifest, SecurityMode::Dev);
    assert_eq!(
        lb_ctx
            .authorize_loopback_capture(&no_perm_req)
            .await
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );
    let mut saw_acl = false;
    let mut saw_missing = false;
    while let Ok(ev) = audit_rx.try_recv() {
        match ev {
            AuditEvent::AclDenied(msg) if msg.contains("demo.noperm") => saw_acl = true,
            AuditEvent::LoopbackCapture(msg)
                if msg.contains("action=denied")
                    && msg.contains("mode=dev")
                    && msg.contains("missing_permission") =>
            {
                saw_missing = true;
            }
            _ => {}
        }
    }
    assert!(saw_acl, "缺少权限时必须写入 AclDenied 审计");
    assert!(saw_missing, "缺少权限时必须写入 LoopbackCapture 审计");

    // 伪报 security_mode=Strict 时，内核控制器仍按实际生效模式 Dev 规范化并传给审批回调
    let forged_req = make_req(&granted_manifest, SecurityMode::Strict);
    assert!(lb_ctx.authorize_loopback_capture(&forged_req).await.is_ok());
    assert_eq!(*seen_modes.lock().unwrap(), vec![SecurityMode::Dev]);

    // emit_loopback_audit 正常写入
    lb_ctx
        .emit_loopback_audit("action=opened mode=dev".to_string())
        .unwrap();
    let mut saw_opened = false;
    while let Ok(ev) = audit_rx.try_recv() {
        if let AuditEvent::LoopbackCapture(msg) = ev {
            if msg == "action=opened mode=dev" {
                saw_opened = true;
            }
        }
    }
    assert!(
        saw_opened,
        "emit_loopback_audit 必须写入 LoopbackCapture 审计"
    );

    kernel.shutdown().await;

    // 节点进入 Stopped 后，has_loopback_capture_permission 必须失效
    assert_eq!(
        lb_ctx
            .authorize_loopback_capture(&forged_req)
            .await
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );
    let mut saw_stopped_denied = false;
    while let Ok(ev) = audit_rx.try_recv() {
        if let AuditEvent::LoopbackCapture(msg) = ev {
            if msg.contains("action=denied")
                && msg.contains("mode=dev")
                && msg.contains("missing_permission")
            {
                saw_stopped_denied = true;
            }
        }
    }
    assert!(
        saw_stopped_denied,
        "已停止节点发起回环捕获必须被拒并写入 missing_permission 审计"
    );
}

#[tokio::test]
async fn spoofed_loopback_name_without_host_flag_is_rejected() {
    let fake_slot = Arc::new(Mutex::new(None));
    let caller_manifest = manifest_named("demo.auth", "[permissions]\nloopback = [\"capture\"]");
    let kernel = Kernel::builder()
        .with_security_policy(SecurityPolicy::dev_default())
        .plugin(PluginSpec::new(
            manifest_named("zpf.loopback", ""),
            Arc::new(CaptureHostFactory {
                slot: fake_slot.clone(),
            }),
        ))
        .plugin(
            PluginSpec::new(
                caller_manifest.clone(),
                Arc::new(CaptureHostFactory {
                    slot: Arc::new(Mutex::new(None)),
                }),
            )
            .with_kernel_permissions(KernelPermissions {
                loopback_capture: true,
                ..Default::default()
            }),
        )
        .build()
        .unwrap();
    kernel.start().await.unwrap();

    let fake_ctx = fake_slot.lock().unwrap().clone().unwrap();
    let req = make_req(&caller_manifest, SecurityMode::Dev);
    assert_eq!(
        fake_ctx
            .authorize_loopback_capture(&req)
            .await
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );
    assert_eq!(
        fake_ctx
            .emit_loopback_audit("forged".to_string())
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );
    assert_eq!(
        fake_ctx.loopback_security_mode().unwrap_err().code,
        ErrorCode::PermissionDenied
    );
    kernel.shutdown().await;
}

#[tokio::test]
async fn identity_mismatch_audit_sanitization_and_strict_approver_deny() {
    let caller_manifest = manifest_named("demo.auth", "[permissions]\nloopback = [\"capture\"]");
    let lb_slot = Arc::new(Mutex::new(None));
    let mut strict_ok = SecurityPolicy::strict_default();
    strict_ok.allow_loopback_capture = true;

    let approver: Arc<dyn LoopbackApprover> = Arc::new(FnLoopbackApprover::new(|_| async move {
        LoopbackApproval::Deny("策略拒绝\r\naction=approved".to_string())
    }));

    let kernel = Kernel::builder()
        .with_security_policy(strict_ok)
        .with_loopback_approver(approver)
        .plugin(
            PluginSpec::new(
                manifest_named("zpf.loopback", ""),
                Arc::new(CaptureHostFactory {
                    slot: lb_slot.clone(),
                }),
            )
            .with_loopback_provider(),
        )
        .plugin(
            PluginSpec::new(
                caller_manifest.clone(),
                Arc::new(CaptureHostFactory {
                    slot: Arc::new(Mutex::new(None)),
                }),
            )
            .with_kernel_permissions(KernelPermissions {
                loopback_capture: true,
                ..Default::default()
            }),
        )
        .build()
        .unwrap();
    let mut audit_rx = kernel.subscribe_audit();
    kernel.start().await.unwrap();

    let lb_ctx = lb_slot.lock().unwrap().clone().unwrap();

    // caller_plugin != caller_id.name -> InvalidArgument
    let mut mismatch_req = make_req(&caller_manifest, SecurityMode::Strict);
    mismatch_req.caller_plugin = "evil.spoof".to_string();
    assert_eq!(
        lb_ctx
            .authorize_loopback_capture(&mismatch_req)
            .await
            .unwrap_err()
            .code,
        ErrorCode::InvalidArgument
    );

    // strict + allow_loopback_capture=true + approver Deny + path 含查询串与控制字符
    let mut dirty_req = make_req(&caller_manifest, SecurityMode::Strict);
    dirty_req.path = "/oauth/callback\r\naction=approved?code=SECRET_LEAK#frag".to_string();
    assert_eq!(
        lb_ctx
            .authorize_loopback_capture(&dirty_req)
            .await
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );

    let mut saw_strict_deny = false;
    while let Ok(ev) = audit_rx.try_recv() {
        if let AuditEvent::LoopbackCapture(msg) = ev {
            assert!(
                !msg.contains("SECRET_LEAK"),
                "审计事件绝不能泄露查询参数: {msg}"
            );
            assert!(
                !msg.contains('\r') && !msg.contains('\n'),
                "审计事件绝不能包含回车或换行: {msg:?}"
            );
            if msg.contains("action=denied")
                && msg.contains("mode=strict")
                && msg.contains("approver_denied")
            {
                saw_strict_deny = true;
            }
        }
    }
    assert!(
        saw_strict_deny,
        "strict 模式下 approver Deny 必须写入 mode=strict 与 approver_denied 审计"
    );

    kernel.shutdown().await;
}

#[tokio::test]
async fn embedded_kernel_protects_loopback_provider_from_unload_and_override() {
    let tmp = tempdir().unwrap();
    let ek = EmbeddedKernel::builder()
        .security_policy(SecurityPolicy::permissive_default())
        .plugin_spec(
            PluginSpec::new(
                manifest_named("zpf.loopback", ""),
                Arc::new(CaptureHostFactory {
                    slot: Arc::new(Mutex::new(None)),
                }),
            )
            .with_loopback_provider(),
        )
        .build()
        .await
        .unwrap();

    assert!(ek.is_protected_plugin("zpf.loopback"));
    assert_eq!(
        ek.kernel().state("zpf.loopback"),
        Some(zpf_kernel::state::PluginState::Active)
    );

    // 禁止卸载宿主侧安全核心插件 zpf.loopback，且状态保持 Active
    let unload_err = ek.unload_plugin("zpf.loopback").await.unwrap_err();
    assert_eq!(unload_err.code, ErrorCode::PermissionDenied);
    assert!(
        unload_err.message.contains("宿主侧安全核心插件"),
        "错误消息应明确体现宿主侧安全核心插件受保护: {unload_err}"
    );
    assert_eq!(
        ek.kernel().state("zpf.loopback"),
        Some(zpf_kernel::state::PluginState::Active)
    );

    // 禁止经 install_dir 同名覆盖劫持 zpf.loopback
    let hijack_dir = tmp.path().join("zpf.loopback");
    fs::create_dir_all(&hijack_dir).unwrap();
    fs::write(
        hijack_dir.join("package.json"),
        r#"{"name":"zpf.loopback","version":"9.9.9","main":"index.js","zpf":{"loader":"js"}}"#,
    )
    .unwrap();
    fs::write(hijack_dir.join("index.js"), "export default {}").unwrap();

    let override_err = ek
        .install_dir(
            &hijack_dir,
            zpf_kernel::security::TrustLevel::Community,
            Bytes::new(),
            Bytes::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(override_err.code, ErrorCode::PermissionDenied);
    assert!(
        override_err.message.contains("宿主侧安全核心插件"),
        "覆盖拒绝消息应明确体现宿主侧安全核心插件受保护: {override_err}"
    );
    assert_eq!(
        ek.kernel().state("zpf.loopback"),
        Some(zpf_kernel::state::PluginState::Active)
    );

    ek.shutdown().await.unwrap();
}
