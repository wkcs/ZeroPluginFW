//! 07 章第 4 节 ACL 矩阵、内核级权限（`kernel.manage`、`host.stdio`）、`[host].requires` 与多 `compat_major` 共存集成测试。

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bytes::Bytes;
use zpf_kernel::error::{ErrorCode, Result, ZpfError};
use zpf_kernel::grants::{compute_kernel_permissions, KernelPermissions};
use zpf_kernel::host::{HostCtx, PluginFactory};
use zpf_kernel::ids::InterfaceReq;
use zpf_kernel::instance::{Call, Codec, Instance, Reply};
use zpf_kernel::kernel::{Kernel, KernelError, PluginSpec};
use zpf_kernel::manifest::Manifest;
use zpf_kernel::router::{BindMode, InvokeOpts};
use zpf_kernel::state::PluginState;
use zpf_kernel::stream::StreamEnd;

const PUB_A: &str = "ed25519:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

struct EchoProviderFactory {
    provides: Vec<String>,
    tag: String,
    captured_host: Arc<Mutex<Option<HostCtx>>>,
}

impl EchoProviderFactory {
    fn new(provides: &[&str], tag: &str) -> (Arc<Self>, Arc<Mutex<Option<HostCtx>>>) {
        let cap = Arc::new(Mutex::new(None));
        let f = Arc::new(Self {
            provides: provides.iter().map(|s| (*s).to_string()).collect(),
            tag: tag.to_string(),
            captured_host: cap.clone(),
        });
        (f, cap)
    }
}

struct EchoInstance {
    host: HostCtx,
    provides: Vec<String>,
    tag: String,
}

#[async_trait]
impl PluginFactory for EchoProviderFactory {
    async fn create(&self, host: HostCtx) -> Result<Arc<dyn Instance>> {
        *self.captured_host.lock().unwrap() = Some(host.clone());
        Ok(Arc::new(EchoInstance {
            host,
            provides: self.provides.clone(),
            tag: self.tag.clone(),
        }))
    }
}

#[async_trait]
impl Instance for EchoInstance {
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

fn parse_manifest(toml_str: &str) -> Manifest {
    Manifest::parse(toml_str, "zpf.toml").expect("测试清单必须合法")
}

#[tokio::test]
async fn loader_and_source_are_strictly_kernel_internal_only() {
    let src_manifest = parse_manifest(&format!(
        r#"
schema = 1
[plugin]
name = "demo.source.mock"
version = "1.0.0"
publisher = "{PUB_A}"
[runtime]
loader = "native"
[[provides]]
interface = "zpf.kernel/source@1.0.0"
attributes = {{ scheme = "mock" }}
"#
    ));
    let caller_manifest = parse_manifest(&format!(
        r#"
schema = 1
[plugin]
name = "demo.consumer"
version = "1.0.0"
publisher = "{PUB_A}"
[runtime]
loader = "native"
"#
    ));

    let (src_factory, _) = EchoProviderFactory::new(&["zpf.kernel/source@1.0.0"], "mock-source");
    let (caller_factory, caller_ctx) = EchoProviderFactory::new(&[], "consumer");

    let kernel = Kernel::builder()
        .with_host_requires(vec![(
            String::new(),
            InterfaceReq::parse("zpf.kernel/lifecycle@^1.0").unwrap(),
        )])
        .plugin(PluginSpec::new(src_manifest, src_factory))
        .plugin(
            PluginSpec::new(caller_manifest, caller_factory).with_kernel_permissions(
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

    // 1. 普通插件（即使拥有 kernel.manage）查找 zpf.kernel/source 或 zpf.kernel/loader 一律 PermissionDenied
    let plugin_ctx = caller_ctx.lock().unwrap().clone().unwrap();
    for forbidden in ["zpf.kernel/source@^1.0", "zpf.kernel/loader@^1.0"] {
        let err = plugin_ctx
            .lookup_one(forbidden, None, BindMode::Rebindable)
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied);
    }

    // 2. 嵌入式宿主 host_context 查找 zpf.kernel/source 或 zpf.kernel/loader 一律 PermissionDenied
    let host_ctx = kernel.host_context();
    for forbidden in ["zpf.kernel/source@^1.0", "zpf.kernel/loader@^1.0"] {
        let err = host_ctx
            .lookup_one(forbidden, None, BindMode::Rebindable)
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied);
    }

    // 3. 唯有内核自身 kernel_internal_context() 可查找并调用 zpf.kernel/source
    let internal_ctx = kernel.kernel_internal_context();
    let sref = internal_ctx
        .lookup_one(
            "zpf.kernel/source@^1.0",
            Some("scheme=mock"),
            BindMode::Rebindable,
        )
        .expect("内核内部上下文应可查找 source");
    let reply = internal_ctx
        .invoke(
            sref,
            "fetch",
            Bytes::new(),
            Codec::Raw,
            InvokeOpts::default(),
        )
        .await
        .expect("内核内部上下文应可调用 source.fetch");
    assert_eq!(reply.payload, Bytes::from_static(b"mock-source:fetch"));

    kernel.shutdown().await;
}

#[tokio::test]
async fn lifecycle_methods_enforce_kernel_manage_across_all_four_quadrants_and_host_requires() {
    let lc_manifest = parse_manifest(&format!(
        r#"
schema = 1
[plugin]
name = "demo.lifecycle.mock"
version = "1.0.0"
publisher = "{PUB_A}"
[runtime]
loader = "native"
[[provides]]
interface = "demo.lifecycle.mock/public@1.0.0"
[[provides]]
interface = "demo.lifecycle.mock/secret@1.0.0"
"#
    ));
    let (lc_factory, _) = EchoProviderFactory::new(
        &[
            "demo.lifecycle.mock/public@1.0.0",
            "demo.lifecycle.mock/secret@1.0.0",
        ],
        "lc",
    );

    // 构造四个调用者插件，覆盖 (declared, granted) 的全部 4 个象限
    let quadrants = [
        ("demo.q00", false, false),
        ("demo.q10", true, false),
        ("demo.q01", false, true),
        ("demo.q11", true, true),
    ];
    let mut builder = Kernel::builder()
        .with_host_requires(vec![(
            PUB_A.to_string(),
            InterfaceReq::parse("demo.lifecycle.mock/public@^1.0").unwrap(),
        )])
        .plugin(PluginSpec::new(lc_manifest, lc_factory));

    let mut ctx_slots = Vec::new();
    for (name, decl, grant) in quadrants {
        let perm_decl = if decl {
            "[permissions]\nkernel = [\"manage\"]\n"
        } else {
            ""
        };
        let m = parse_manifest(&format!(
            "schema = 1\n[plugin]\nname = {name:?}\nversion = \"1.0.0\"\npublisher = \"{PUB_A}\"\n\
             [runtime]\nloader = \"native\"\n{perm_decl}"
        ));
        let mut grant_tbl = toml::Table::new();
        if grant {
            grant_tbl.insert(
                "kernel".into(),
                toml::Value::Array(vec![toml::Value::String("manage".into())]),
            );
        }
        let perms = compute_kernel_permissions(&m.permissions, &grant_tbl);
        let (f, slot) = EchoProviderFactory::new(&[], name);
        builder = builder.plugin(PluginSpec::new(m, f).with_kernel_permissions(perms));
        ctx_slots.push((name, decl && grant, slot));
    }

    let kernel = builder.build().unwrap();
    kernel.start().await.unwrap();

    for (name, expect_mgmt_ok, slot) in &ctx_slots {
        let ctx = slot.lock().unwrap().clone().unwrap();
        for mode in [BindMode::Rebindable, BindMode::Sticky] {
            let sref = ctx
                .lookup_one("zpf.kernel/lifecycle@^1.0", None, mode)
                .unwrap();
            // 只读操作（一元 status 与流式 watch / audit）对所有插件均放行
            let rep = ctx
                .invoke(
                    sref,
                    "status",
                    Bytes::new(),
                    Codec::Cbor,
                    InvokeOpts::default(),
                )
                .await
                .unwrap_or_else(|e| panic!("{name} 调用只读 status 应成功: {e}"));
            assert!(!rep.payload.is_empty());
            for stream_ro in ["watch", "audit"] {
                let end = ctx
                    .open_stream(
                        sref,
                        stream_ro,
                        Bytes::new(),
                        Codec::Cbor,
                        InvokeOpts {
                            no_deadline: true,
                            ..Default::default()
                        },
                    )
                    .await
                    .unwrap_or_else(|e| panic!("{name} 打开只读流 {stream_ro} 应成功: {e}"));
                drop(end);
            }
            // 管理操作仅对 declared && granted == true 放行（缺少权限必须在路由层拦截为 PermissionDenied；
            // 拥有权限则放行进入内置服务，对空参数返回 InvalidArgument 而绝非 PermissionDenied）
            for mgmt in ["install", "unload", "upgrade", "restart", "update-grants"] {
                let res = ctx
                    .invoke(sref, mgmt, Bytes::new(), Codec::Cbor, InvokeOpts::default())
                    .await;
                if *expect_mgmt_ok {
                    assert!(
                        res.as_ref()
                            .err()
                            .is_none_or(|e| e.code != ErrorCode::PermissionDenied),
                        "{name} 拥有生效 kernel.manage，调用 {mgmt} 不应被 ACL 拒绝: {res:?}"
                    );
                } else {
                    let err = res.expect_err(&format!(
                        "{name} 缺少生效 kernel.manage，调用 {mgmt} 应拒绝"
                    ));
                    assert_eq!(err.code, ErrorCode::PermissionDenied);
                }
            }
        }
    }

    // 验证嵌入式宿主 [host].requires：已声明 public 放行，未声明 secret 拒绝
    let host_ctx = kernel.host_context();
    let pub_ref = host_ctx
        .lookup_one(
            "demo.lifecycle.mock/public@^1.0",
            None,
            BindMode::Rebindable,
        )
        .expect("[host].requires 已声明 public，应允许查找");
    let pub_rep = host_ctx
        .invoke(
            pub_ref,
            "ping",
            Bytes::new(),
            Codec::Raw,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    assert_eq!(pub_rep.payload, Bytes::from_static(b"lc:ping"));

    let sec_err = host_ctx
        .lookup_one(
            "demo.lifecycle.mock/secret@^1.0",
            None,
            BindMode::Rebindable,
        )
        .unwrap_err();
    assert_eq!(sec_err.code, ErrorCode::PermissionDenied);

    kernel.shutdown().await;
}

#[tokio::test]
async fn host_stdio_is_globally_exclusive_across_eager_and_lazy_plugins() {
    let m1 = parse_manifest(&format!(
        "schema = 1\n[plugin]\nname = \"demo.stdio.first\"\nversion = \"1.0.0\"\npublisher = \"{PUB_A}\"\n\
         [runtime]\nloader = \"native\"\n[permissions]\nhost = [\"stdio\"]\n"
    ));
    let m2 = parse_manifest(&format!(
        "schema = 1\n[plugin]\nname = \"demo.stdio.second\"\nversion = \"1.0.0\"\npublisher = \"{PUB_A}\"\n\
         [runtime]\nloader = \"native\"\n[permissions]\nhost = [\"stdio\"]\n"
    ));
    let m3_ungranted = parse_manifest(&format!(
        "schema = 1\n[plugin]\nname = \"demo.stdio.ungranted\"\nversion = \"1.0.0\"\npublisher = \"{PUB_A}\"\n\
         [runtime]\nloader = \"native\"\n[permissions]\nhost = [\"stdio\"]\n"
    ));
    let m4_lazy = parse_manifest(&format!(
        "schema = 1\n[plugin]\nname = \"demo.stdio.lazy\"\nversion = \"1.0.0\"\npublisher = \"{PUB_A}\"\n\
         [runtime]\nloader = \"native\"\n[runtime.lifecycle]\nactivation = \"lazy\"\n\
         [[provides]]\ninterface = \"demo.stdio.lazy/ui@1.0.0\"\n[permissions]\nhost = [\"stdio\"]\n"
    ));

    let stdio_perm = KernelPermissions {
        kernel_manage: false,
        host_stdio: true,
        host_tty: false,
        ..Default::default()
    };
    let (f1, _) = EchoProviderFactory::new(&[], "first");
    let (f2, _) = EchoProviderFactory::new(&[], "second");
    let (f3, _) = EchoProviderFactory::new(&[], "ungranted");
    let (f4, _) = EchoProviderFactory::new(&["demo.stdio.lazy/ui@1.0.0"], "lazy");

    let kernel = Kernel::builder()
        .with_host_requires(vec![(
            PUB_A.to_string(),
            InterfaceReq::parse("demo.stdio.lazy/ui@^1.0").unwrap(),
        )])
        .plugin(PluginSpec::new(m1, f1).with_kernel_permissions(stdio_perm.clone()))
        .plugin(PluginSpec::new(m2, f2).with_kernel_permissions(stdio_perm.clone()))
        .plugin(PluginSpec::new(m3_ungranted, f3))
        .plugin(PluginSpec::new(m4_lazy, f4).with_kernel_permissions(stdio_perm))
        .build()
        .unwrap();
    kernel.start().await.unwrap();

    assert_eq!(kernel.state("demo.stdio.first"), Some(PluginState::Active));
    assert_eq!(kernel.state("demo.stdio.second"), Some(PluginState::Failed));
    assert_eq!(
        kernel.state("demo.stdio.ungranted"),
        Some(PluginState::Active),
        "仅声明但未授予 host.stdio 的插件不参与冲突，正常启动"
    );
    assert_eq!(kernel.state("demo.stdio.lazy"), Some(PluginState::Resolved));

    // 触发懒激活节点：因 demo.stdio.first 仍活跃持有 host.stdio，懒激活冲突转入 Failed
    let host_ctx = kernel.host_context();
    let lazy_ref = host_ctx
        .lookup_one("demo.stdio.lazy/ui@^1.0", None, BindMode::Rebindable)
        .unwrap();
    let err = host_ctx
        .invoke(
            lazy_ref,
            "open",
            Bytes::new(),
            Codec::Raw,
            InvokeOpts::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Unavailable);
    assert!(err.message.contains("host.stdio"), "{err}");
    assert_eq!(kernel.state("demo.stdio.lazy"), Some(PluginState::Failed));

    kernel.shutdown().await;
}

#[tokio::test]
async fn multi_compat_major_versions_coexist_while_same_slot_is_rejected() {
    let v1 = parse_manifest(&format!(
        "schema = 1\n[plugin]\nname = \"demo.codec\"\nversion = \"1.2.0\"\npublisher = \"{PUB_A}\"\n\
         [runtime]\nloader = \"native\"\n[[provides]]\ninterface = \"demo.codec/api@1.2.0\"\n"
    ));
    let v1_dup = parse_manifest(&format!(
        "schema = 1\n[plugin]\nname = \"demo.codec\"\nversion = \"1.5.0\"\npublisher = \"{PUB_A}\"\n\
         [runtime]\nloader = \"native\"\n[[provides]]\ninterface = \"demo.codec/api@1.5.0\"\n"
    ));
    let v2 = parse_manifest(&format!(
        "schema = 1\n[plugin]\nname = \"demo.codec\"\nversion = \"2.0.0\"\npublisher = \"{PUB_A}\"\n\
         [runtime]\nloader = \"native\"\n[[provides]]\ninterface = \"demo.codec/api@2.0.0\"\n"
    ));

    // 1. 同一兼容主版本槽位（1.2.0 与 1.5.0）必须被 Duplicate 拒绝
    let (fd1, _) = EchoProviderFactory::new(&["demo.codec/api@1.2.0"], "v1");
    let (fd2, _) = EchoProviderFactory::new(&["demo.codec/api@1.5.0"], "v1-dup");
    let dup_res = Kernel::builder()
        .plugin(PluginSpec::new(v1.clone(), fd1))
        .plugin(PluginSpec::new(v1_dup, fd2))
        .build();
    assert!(matches!(dup_res, Err(KernelError::Duplicate(_))));

    // 2. 不同兼容主版本槽位（1.2.0 与 2.0.0）在同一内核实例共存并分别服务 ^1 与 ^2 请求
    let (f1, _) = EchoProviderFactory::new(&["demo.codec/api@1.2.0"], "v1");
    let (f2, _) = EchoProviderFactory::new(&["demo.codec/api@2.0.0"], "v2");
    let kernel = Kernel::builder()
        .with_host_requires(vec![(
            PUB_A.to_string(),
            InterfaceReq::parse("demo.codec/api@^1.0").unwrap(),
        )])
        .plugin(PluginSpec::new(v1, f1))
        .plugin(PluginSpec::new(v2, f2))
        .build()
        .unwrap();
    kernel.start().await.unwrap();

    let statuses = kernel.status();
    assert_eq!(statuses.len(), 2);
    assert!(statuses.iter().all(|s| s.state == PluginState::Active));

    let host_ctx = kernel.host_context();
    let r1 = host_ctx
        .lookup_one("demo.codec/api@^1.0", None, BindMode::Rebindable)
        .unwrap();
    let r2 = host_ctx
        .lookup_one("demo.codec/api@^2.0", None, BindMode::Rebindable)
        .unwrap();
    let rep1 = host_ctx
        .invoke(
            r1,
            "encode",
            Bytes::new(),
            Codec::Raw,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    let rep2 = host_ctx
        .invoke(
            r2,
            "encode",
            Bytes::new(),
            Codec::Raw,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    assert_eq!(rep1.payload, Bytes::from_static(b"v1:encode"));
    assert_eq!(rep2.payload, Bytes::from_static(b"v2:encode"));

    kernel.shutdown().await;
}
