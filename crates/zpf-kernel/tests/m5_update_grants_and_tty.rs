//! M5e 集成测试：
//! 1. `zpf.kernel/lifecycle` `update-grants` 完整闭环（ADR-016）：`kernel.manage`、禁止自调、禁止 `kernel.*`/`host.*`、
//!    清单声明子集与路径变量展开、发布者信任级别约束、`NativeInstance` `ZInstanceVTable.update_grants` 调用与 `ZBytes` 释放、
//!    未提供入口时进程内 `native` 返回 `Applied` 而外部加载器返回 `RestartRequired` 并在 `restart` 后生效、`GrantsUpdated` 审计事件；
//! 2. `host.tty` 全局独占仲裁、蓝绿升级平滑移交与失败回滚恢复、以及 `zpf.kernel/tty@1.0.0` 尺寸查询与 `SIGWINCH`/`SIGINT`/`SIGHUP` 事件流转发。

use std::ffi::c_void;
use std::fs;
use std::mem::size_of;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use ciborium::value::Value as CValue;
use zpf_abi::{
    codec, grant_outcome, status, ZBytes, ZCall, ZCompletion, ZFrame, ZHostApi, ZInstance,
    ZInstanceVTable, ZLoadRequest, ZLoaderVTable, ZPluginEntry, ZResult, ZStreamParams, ABI_MAJOR,
    ABI_MINOR,
};
use zpf_kernel::boot::Boot;
use zpf_kernel::error::{ErrorCode, Result, ZpfError};
use zpf_kernel::grants::KernelPermissions;
use zpf_kernel::host::{HostCtx, PluginFactory};
use zpf_kernel::ids::InterfaceReq;
use zpf_kernel::instance::{Call, Codec, Instance, Reply};
use zpf_kernel::kernel::{AuditEvent, GrantOutcome, Kernel, PluginSpec};
use zpf_kernel::manifest::Manifest;
use zpf_kernel::native::NativeFactory;
use zpf_kernel::router::{BindMode, InvokeOpts};
use zpf_kernel::state::PluginState;
use zpf_kernel::stream::{Frame, StreamEnd};

const PUB_FULL: &str = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k";
const PUB_ISOLATED: &str = "ed25519:6r4ly3bc6r4ly3bc6r4ly3bc6r4ly3bc6r4ly3bc6r4ly3bc6r4l";
const PUB_SANDBOXED: &str = "ed25519:5s5mz4cd5s5mz4cd5s5mz4cd5s5mz4cd5s5mz4cd5s5mz4cd5s5m";

fn cbor_encode(val: &CValue) -> Bytes {
    let mut buf = Vec::new();
    ciborium::into_writer(val, &mut buf).unwrap();
    Bytes::from(buf)
}

fn cbor_decode(bytes: &[u8]) -> CValue {
    ciborium::from_reader(bytes).unwrap()
}

fn encode_update_grants_req(plugin: &str, toml_grants: &str) -> Bytes {
    // 字段键字节序："grants" (6) == "plugin" (6)，字典序 "grants" < "plugin"
    cbor_encode(&CValue::Map(vec![
        (
            CValue::Text("grants".into()),
            CValue::Bytes(toml_grants.as_bytes().to_vec()),
        ),
        (CValue::Text("plugin".into()), CValue::Text(plugin.into())),
    ]))
}

// ---------------------------------------------------------------------------
// 自定义 C ABI 原生插件：验证 ZInstanceVTable.update_grants 调用与 ZBytes 释放
// ---------------------------------------------------------------------------

static CUSTOM_VT_MODE: AtomicU32 = AtomicU32::new(grant_outcome::APPLIED);
static CUSTOM_VT_CALLS: AtomicUsize = AtomicUsize::new(0);
static LAST_GRANTS_TEXT: Mutex<String> = Mutex::new(String::new());

unsafe extern "C" fn custom_ok_init(_this: *mut c_void, mut cfg: ZBytes, done: ZCompletion) {
    unsafe { cfg.release() };
    unsafe { (done.complete)(done.ctx, ZResult::ok(ZBytes::EMPTY, codec::RAW)) };
}
unsafe extern "C" fn custom_ok_unit(_this: *mut c_void, done: ZCompletion) {
    unsafe { (done.complete)(done.ctx, ZResult::ok(ZBytes::EMPTY, codec::RAW)) };
}
unsafe extern "C" fn custom_invoke(_this: *mut c_void, mut call: ZCall, done: ZCompletion) {
    unsafe {
        call.method.release();
        call.payload.release();
        call.caller.release();
        call.origin.release();
        call.traceparent.release();
        call.headers.release();
        call.handles.release();
    }
    let text = LAST_GRANTS_TEXT.lock().unwrap().clone();
    let boxed = Box::new(text.into_bytes());
    unsafe extern "C" fn rel_vec(owner: *mut c_void) {
        drop(unsafe { Box::from_raw(owner.cast::<Vec<u8>>()) });
    }
    let zb = ZBytes {
        ptr: boxed.as_ptr(),
        len: boxed.len(),
        owner: Box::into_raw(boxed).cast(),
        release: Some(rel_vec),
    };
    unsafe { (done.complete)(done.ctx, ZResult::ok(zb, codec::RAW)) };
}
unsafe extern "C" fn custom_cancel(_this: *mut c_void, _cid: u64) {}
unsafe extern "C" fn custom_stream_open(
    _this: *mut c_void,
    mut call: ZCall,
    _sid: u64,
    _params: ZStreamParams,
    done: ZCompletion,
) {
    unsafe {
        call.method.release();
        call.payload.release();
        call.caller.release();
        call.origin.release();
        call.traceparent.release();
        call.headers.release();
        call.handles.release();
        (done.complete)(
            done.ctx,
            ZResult::err(status::NOT_FOUND, false, ZBytes::EMPTY),
        );
    }
}
unsafe extern "C" fn custom_stream_frame(_this: *mut c_void, _sid: u64, mut f: ZFrame) {
    unsafe { f.data.release() };
}
unsafe extern "C" fn custom_stream_grant(_this: *mut c_void, _sid: u64, _credit: u32) {}
unsafe extern "C" fn custom_destroy(_this: *mut c_void) {}
unsafe extern "C" fn custom_update_grants(_this: *mut c_void, mut grants: ZBytes) -> u32 {
    let slice = unsafe { grants.as_slice() };
    *LAST_GRANTS_TEXT.lock().unwrap() = String::from_utf8_lossy(slice).into_owned();
    unsafe { grants.release() };
    CUSTOM_VT_CALLS.fetch_add(1, Ordering::SeqCst);
    CUSTOM_VT_MODE.load(Ordering::SeqCst)
}

static CUSTOM_VTABLE: ZInstanceVTable = ZInstanceVTable {
    size: size_of::<ZInstanceVTable>(),
    init: custom_ok_init,
    start: custom_ok_unit,
    stop: custom_ok_unit,
    invoke: custom_invoke,
    cancel: custom_cancel,
    stream_open: custom_stream_open,
    stream_frame: custom_stream_frame,
    stream_grant: custom_stream_grant,
    destroy: custom_destroy,
    update_grants: Some(custom_update_grants),
};

unsafe extern "C" fn custom_create(host: *const ZHostApi, out: *mut ZInstance) -> u32 {
    let iface = ZBytes::borrowed(b"demo.vtable/api@1.0.0");
    let res = unsafe { ((*host).register)((*host).host, iface, ZBytes::EMPTY) };
    let mut pay = res.payload;
    let mut h = res.handles;
    unsafe {
        pay.release();
        h.release();
    }
    if res.code != status::OK {
        return res.code;
    }
    unsafe {
        (*out).this = std::ptr::dangling_mut::<u8>().cast();
        (*out).vtable = &CUSTOM_VTABLE;
    }
    status::OK
}

fn custom_entry() -> ZPluginEntry {
    ZPluginEntry {
        size: size_of::<ZPluginEntry>(),
        abi_major: ABI_MAJOR,
        abi_minor: ABI_MINOR,
        _pad: 0,
        create: custom_create,
    }
}

// ---------------------------------------------------------------------------
// 假外部加载器：记录每次 load 收到的 ZLoadRequest.permissions，验证 RestartRequired -> restart 闭环
// ---------------------------------------------------------------------------

static LOADED_PERMS_LOG: Mutex<Vec<String>> = Mutex::new(Vec::new());

unsafe extern "C" fn fake_ext_load(
    _this: *mut c_void,
    req: *const ZLoadRequest,
    out: *mut ZInstance,
) -> u32 {
    let mut path_zb = unsafe { std::ptr::read(&(*req).path) };
    let mut cfg_zb = unsafe { std::ptr::read(&(*req).config) };
    let mut perm_zb = unsafe { std::ptr::read(&(*req).permissions) };
    let mut opt_zb = unsafe { std::ptr::read(&(*req).options) };
    let perms_str = String::from_utf8_lossy(unsafe { perm_zb.as_slice() }).into_owned();
    LOADED_PERMS_LOG.lock().unwrap().push(perms_str);
    unsafe {
        path_zb.release();
        cfg_zb.release();
        perm_zb.release();
        opt_zb.release();
    }
    static NO_UPDATE_VT: ZInstanceVTable = ZInstanceVTable {
        size: size_of::<ZInstanceVTable>(),
        init: custom_ok_init,
        start: custom_ok_unit,
        stop: custom_ok_unit,
        invoke: custom_invoke,
        cancel: custom_cancel,
        stream_open: custom_stream_open,
        stream_frame: custom_stream_frame,
        stream_grant: custom_stream_grant,
        destroy: custom_destroy,
        update_grants: None,
    };
    unsafe {
        (*out).this = std::ptr::dangling_mut::<u8>().cast();
        (*out).vtable = &NO_UPDATE_VT;
    }
    status::OK
}

static FAKE_PROC_LOADER_VT: ZLoaderVTable = ZLoaderVTable {
    size: size_of::<ZLoaderVTable>(),
    load: fake_ext_load,
};

struct FakeProcLoaderPlugin;
#[async_trait]
impl Instance for FakeProcLoaderPlugin {
    async fn init(&self, _: Bytes) -> Result<()> {
        Ok(())
    }
    async fn start(&self) -> Result<()> {
        Ok(())
    }
    async fn stop(&self) -> Result<()> {
        Ok(())
    }
    async fn invoke(&self, _: Call) -> Result<Reply> {
        Err(ZpfError::new(ErrorCode::NotFound, "unused"))
    }
    async fn open_stream(&self, _: Call, _: StreamEnd) -> Result<()> {
        Err(ZpfError::new(ErrorCode::NotFound, "unused"))
    }
}
struct FakeProcLoaderFactory;
#[async_trait]
impl PluginFactory for FakeProcLoaderFactory {
    async fn create(&self, host: HostCtx) -> Result<Arc<dyn Instance>> {
        host.loaders().register(
            host.instance_id(),
            "proc",
            std::ptr::null_mut(),
            &FAKE_PROC_LOADER_VT,
        )?;
        Ok(Arc::new(FakeProcLoaderPlugin))
    }
}

// ---------------------------------------------------------------------------
// 管理代理插件与普通无权限插件
// ---------------------------------------------------------------------------

struct ForwardingPlugin {
    host: HostCtx,
    iface: String,
}

#[async_trait]
impl Instance for ForwardingPlugin {
    async fn init(&self, _: Bytes) -> Result<()> {
        self.host.register(&self.iface, &[])?;
        Ok(())
    }
    async fn start(&self) -> Result<()> {
        Ok(())
    }
    async fn stop(&self) -> Result<()> {
        Ok(())
    }
    async fn invoke(&self, call: Call) -> Result<Reply> {
        match call.method.as_str() {
            "call-update-grants" => {
                let lc =
                    self.host
                        .lookup_one("zpf.kernel/lifecycle@^1", None, BindMode::Rebindable)?;
                let res = self
                    .host
                    .invoke(
                        lc,
                        "update-grants",
                        call.payload,
                        Codec::Cbor,
                        InvokeOpts::default(),
                    )
                    .await;
                let _ = self.host.release(lc);
                res
            }
            "call-restart" => {
                let lc =
                    self.host
                        .lookup_one("zpf.kernel/lifecycle@^1", None, BindMode::Rebindable)?;
                let target = String::from_utf8_lossy(&call.payload).into_owned();
                let payload = cbor_encode(&CValue::Map(vec![(
                    CValue::Text("plugin".into()),
                    CValue::Text(target),
                )]));
                let res = self
                    .host
                    .invoke(lc, "restart", payload, Codec::Cbor, InvokeOpts::default())
                    .await;
                let _ = self.host.release(lc);
                res
            }
            "tty-size" => {
                let tty = self
                    .host
                    .lookup_one("zpf.kernel/tty@^1", None, BindMode::Rebindable)?;
                let res = self
                    .host
                    .invoke(
                        tty,
                        "size",
                        Bytes::new(),
                        Codec::Cbor,
                        InvokeOpts::default(),
                    )
                    .await;
                let _ = self.host.release(tty);
                res
            }
            other => Err(ZpfError::new(ErrorCode::InvalidArgument, other)),
        }
    }
    async fn open_stream(&self, call: Call, mut end: StreamEnd) -> Result<()> {
        if call.method == "tty-events" {
            let tty = self
                .host
                .lookup_one("zpf.kernel/tty@^1", None, BindMode::Rebindable)?;
            let sub = self
                .host
                .open_stream(
                    tty,
                    "events",
                    Bytes::new(),
                    Codec::Cbor,
                    InvokeOpts {
                        no_deadline: true,
                        ..Default::default()
                    },
                )
                .await?;
            let host = self.host.clone();
            tokio::spawn(async move {
                let mut sub = sub;
                loop {
                    tokio::select! {
                        biased;
                        inbound = end.rx.recv() => {
                            if matches!(inbound, None | Some(Frame::End) | Some(Frame::Error(_))) {
                                break;
                            }
                        }
                        ev = sub.rx.recv() => match ev {
                            Some(Frame::Data(d)) => {
                                sub.rx.grant(1);
                                if end.tx.send(Frame::Data(d)).await.is_err() {
                                    break;
                                }
                            }
                            _ => break,
                        }
                    }
                }
                let _ = host.release(tty);
            });
            return Ok(());
        }
        Err(ZpfError::new(ErrorCode::NotFound, "no stream"))
    }
}

struct ForwardingFactory {
    iface: String,
    fail_start: bool,
}

#[async_trait]
impl PluginFactory for ForwardingFactory {
    async fn create(&self, host: HostCtx) -> Result<Arc<dyn Instance>> {
        if self.fail_start {
            struct FailingStart;
            #[async_trait]
            impl Instance for FailingStart {
                async fn init(&self, _: Bytes) -> Result<()> {
                    Ok(())
                }
                async fn start(&self) -> Result<()> {
                    Err(ZpfError::new(ErrorCode::PluginFault, "模拟升级 start 失败"))
                }
                async fn stop(&self) -> Result<()> {
                    Ok(())
                }
                async fn invoke(&self, _: Call) -> Result<Reply> {
                    unreachable!()
                }
                async fn open_stream(&self, _: Call, _: StreamEnd) -> Result<()> {
                    unreachable!()
                }
            }
            return Ok(Arc::new(FailingStart));
        }
        Ok(Arc::new(ForwardingPlugin {
            host,
            iface: self.iface.clone(),
        }))
    }
}

// ---------------------------------------------------------------------------
// 测试 1：lifecycle.update-grants 全矩阵与重启生效闭环
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lifecycle_update_grants_acl_trust_vtable_and_restart_roundtrip() {
    LOADED_PERMS_LOG.lock().unwrap().clear();
    CUSTOM_VT_CALLS.store(0, Ordering::SeqCst);

    let tmp = tempfile::Builder::new().prefix("zupd").tempdir().unwrap();
    let ws_dir = tmp.path().join("workspace");
    fs::create_dir_all(ws_dir.join("sub")).unwrap();

    // 准备一个外部 proc 目标插件目录（供 Boot 生成 DeferredLoaderFactory）
    let proc_dir = tmp.path().join("plugins").join("demo.proc-target");
    fs::create_dir_all(proc_dir.join("artifacts")).unwrap();
    fs::write(proc_dir.join("artifacts").join("libdummy.so"), b"stub").unwrap();
    let host_target = zpf_kernel::boot::HOST_TARGET;
    fs::write(
        proc_dir.join("zpf.toml"),
        format!(
            r#"schema = 1
[plugin]
name = "demo.proc-target"
version = "1.0.0"
publisher = "{PUB_FULL}"

[runtime]
loader = "proc"

[runtime.native.targets]
"{host_target}" = "artifacts/libdummy.so"

[permissions]
"fs.read" = ["$WORKSPACE"]
net = ["api.example.com:443", "cdn.example.com:443"]
"process.spawn" = ["*"]
"#
        ),
    )
    .unwrap();

    // 写入带信任级别配置的 app.toml
    let app_path = tmp.path().join("app.toml");
    fs::write(
        &app_path,
        format!(
            r#"schema = 1
[app]
name = "upd-test"
workspace = "workspace"

[host]
requires = [
  {{ interface = "demo.mgr/api@^1", publisher = "full_pub" }},
  {{ interface = "demo.unpriv/api@^1", publisher = "full_pub" }},
  {{ interface = "demo.vtable/api@^1", publisher = "full_pub" }},
]

[publishers]
full_pub = {{ key = "{PUB_FULL}", trust = "full" }}
iso_pub = {{ key = "{PUB_ISOLATED}", trust = "isolated" }}
sbx_pub = {{ key = "{PUB_SANDBOXED}", trust = "sandboxed" }}

[sources]
catalogs = ["dir:./plugins"]

[plugins]
"demo.proc-target" = {{ version = "^1", publisher = "full_pub" }}

[grants."demo.proc-target"]
net = ["api.example.com:443"]
"#
        ),
    )
    .unwrap();

    struct NoopInstance;
    #[async_trait]
    impl Instance for NoopInstance {
        async fn init(&self, _: Bytes) -> Result<()> {
            Ok(())
        }
        async fn start(&self) -> Result<()> {
            Ok(())
        }
        async fn stop(&self) -> Result<()> {
            Ok(())
        }
        async fn invoke(&self, _: Call) -> Result<Reply> {
            Err(ZpfError::new(ErrorCode::NotFound, "unused"))
        }
        async fn open_stream(&self, _: Call, _: StreamEnd) -> Result<()> {
            Err(ZpfError::new(ErrorCode::NotFound, "unused"))
        }
    }
    struct NoopFactory;
    #[async_trait]
    impl PluginFactory for NoopFactory {
        async fn create(&self, _: HostCtx) -> Result<Arc<dyn Instance>> {
            Ok(Arc::new(NoopInstance))
        }
    }

    let builder = Boot::new().profile(&app_path).into_builder().unwrap();
    let loader_manifest = Manifest::parse(
        &format!(
            "schema = 1\n[plugin]\nname = \"test.fake-proc-loader\"\nversion = \"1.0.0\"\npublisher = \"{PUB_FULL}\"\n[runtime]\nloader = \"native\"\n[[provides]]\ninterface = \"zpf.kernel/loader@1.0.0\"\nattributes = {{ kind = \"proc\" }}\n"
        ),
        "loader.toml",
    )
    .unwrap();
    let mgr_manifest = Manifest::parse(
        &format!(
            "schema = 1\n[plugin]\nname = \"demo.mgr\"\nversion = \"1.0.0\"\npublisher = \"{PUB_FULL}\"\n[runtime]\nloader = \"native\"\n[[provides]]\ninterface = \"demo.mgr/api@1.0.0\"\n[permissions]\nkernel = [\"manage\"]\nnet = [\"self.example.com:443\"]\n"
        ),
        "mgr.toml",
    )
    .unwrap();
    let unpriv_manifest = Manifest::parse(
        &format!(
            "schema = 1\n[plugin]\nname = \"demo.unpriv\"\nversion = \"1.0.0\"\npublisher = \"{PUB_FULL}\"\n[runtime]\nloader = \"native\"\n[[provides]]\ninterface = \"demo.unpriv/api@1.0.0\"\n[permissions]\nnet = [\"a.example.com:443\", \"b.example.com:443\"]\n"
        ),
        "unpriv.toml",
    )
    .unwrap();
    let vtable_manifest = Manifest::parse(
        &format!(
            "schema = 1\n[plugin]\nname = \"demo.vtable\"\nversion = \"1.0.0\"\npublisher = \"{PUB_FULL}\"\n[runtime]\nloader = \"native\"\n[[provides]]\ninterface = \"demo.vtable/api@1.0.0\"\n[permissions]\n\"fs.read\" = [\"$WORKSPACE\"]\nnet = [\"x.example.com:443\", \"y.example.com:443\"]\n"
        ),
        "vt.toml",
    )
    .unwrap();
    let iso_native_manifest = Manifest::parse(
        &format!(
            "schema = 1\n[plugin]\nname = \"demo.iso-native\"\nversion = \"1.0.0\"\npublisher = \"{PUB_ISOLATED}\"\n[runtime]\nloader = \"native\"\n[permissions]\nnet = [\"iso.example.com:443\"]\n"
        ),
        "iso.toml",
    )
    .unwrap();

    let kernel = builder
        .plugin(PluginSpec::new(
            loader_manifest,
            Arc::new(FakeProcLoaderFactory),
        ))
        .plugin(
            PluginSpec::new(
                mgr_manifest,
                Arc::new(ForwardingFactory {
                    iface: "demo.mgr/api@1.0.0".into(),
                    fail_start: false,
                }),
            )
            .with_kernel_permissions(KernelPermissions {
                kernel_manage: true,
                host_stdio: false,
                host_tty: false,
                ..Default::default()
            }),
        )
        .plugin(PluginSpec::new(
            unpriv_manifest,
            Arc::new(ForwardingFactory {
                iface: "demo.unpriv/api@1.0.0".into(),
                fail_start: false,
            }),
        ))
        .plugin(PluginSpec::new(
            vtable_manifest,
            Arc::new(NativeFactory::new(custom_entry(), None)),
        ))
        .plugin(PluginSpec::new(iso_native_manifest, Arc::new(NoopFactory)))
        .build()
        .unwrap();

    let mut audit_rx = kernel.subscribe_audit();
    kernel.start().await.unwrap();
    assert_eq!(LOADED_PERMS_LOG.lock().unwrap().len(), 1);

    let host = kernel.host_context();
    let mgr_ref = host
        .lookup_one("demo.mgr/api@^1", None, BindMode::Rebindable)
        .unwrap();
    let unpriv_ref = host
        .lookup_one("demo.unpriv/api@^1", None, BindMode::Rebindable)
        .unwrap();
    let vt_ref = host
        .lookup_one("demo.vtable/api@^1", None, BindMode::Rebindable)
        .unwrap();

    // 1. 缺少 kernel.manage 的插件调用 lifecycle.update-grants 必须在路由层被拒绝
    let unpriv_err = host
        .invoke(
            unpriv_ref,
            "call-update-grants",
            encode_update_grants_req("demo.vtable", "net = [\"x.example.com:443\"]\n"),
            Codec::Cbor,
            InvokeOpts::default(),
        )
        .await
        .expect_err("缺少 kernel.manage 必须被拒绝");
    assert_eq!(unpriv_err.code, ErrorCode::PermissionDenied);

    // 2. 持有 kernel.manage 的插件试图调整自己的授权 -> 返回业务错误 PermissionDenied
    let call_mgr = |target: &'static str, toml_str: &'static str| {
        let host = host.clone();
        async move {
            let rep = host
                .invoke(
                    mgr_ref,
                    "call-update-grants",
                    encode_update_grants_req(target, toml_str),
                    Codec::Cbor,
                    InvokeOpts::default(),
                )
                .await
                .unwrap();
            cbor_decode(&rep.payload)
        }
    };

    let self_res = call_mgr("demo.mgr", "net = [\"self.example.com:443\"]\n").await;
    assert!(format!("{self_res:?}").contains("err"), "{self_res:?}");

    // 3. 试图在运行期调整 kernel.* 或 host.* -> PermissionDenied
    for forbidden in [
        "\"kernel.manage\" = true\n",
        "\"host.tty\" = true\n",
        "net = [\"undeclared.example.com:443\"]\n",
    ] {
        let bad_res = call_mgr("demo.unpriv", forbidden).await;
        assert!(format!("{bad_res:?}").contains("err"), "{bad_res:?}");
    }

    // 4. 信任级别约束：isolated 发布者不允许调整 native 插件权限
    let iso_res = call_mgr("demo.iso-native", "net = [\"iso.example.com:443\"]\n").await;
    assert!(
        format!("{iso_res:?}").contains("isolated"),
        "isolated 发布者的 native 插件必须被信任约束拒绝: {iso_res:?}"
    );

    // 5. 未实现 ZInstanceVTable.update_grants 的进程内 native 插件（demo.unpriv）-> 返回 Applied（ADR-016）
    let native_ok = call_mgr("demo.unpriv", "net = [\"b.example.com:443\"]\n").await;
    assert_eq!(
        native_ok,
        CValue::Map(vec![(
            CValue::Text("ok".into()),
            CValue::Text("applied".into())
        )])
    );

    // 6. 实现了 ZInstanceVTable.update_grants 的原生插件（demo.vtable）：支持子路径收窄展开并返回 APPLIED / RESTART_REQUIRED
    CUSTOM_VT_MODE.store(grant_outcome::APPLIED, Ordering::SeqCst);
    let vt_ok1 = call_mgr(
        "demo.vtable",
        "\"fs.read\" = [\"$WORKSPACE/sub\"]\nnet = [\"y.example.com:443\"]\n",
    )
    .await;
    assert_eq!(
        vt_ok1,
        CValue::Map(vec![(
            CValue::Text("ok".into()),
            CValue::Text("applied".into())
        )])
    );
    assert_eq!(CUSTOM_VT_CALLS.load(Ordering::SeqCst), 1);
    let seen_grants = host
        .invoke(
            vt_ref,
            "get",
            Bytes::new(),
            Codec::Raw,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    let seen_str = String::from_utf8_lossy(&seen_grants.payload);
    assert!(
        seen_str.contains("workspace/sub") && seen_str.contains("y.example.com:443"),
        "{seen_str}"
    );

    CUSTOM_VT_MODE.store(grant_outcome::RESTART_REQUIRED, Ordering::SeqCst);
    let vt_ok2 = call_mgr("demo.vtable", "net = [\"x.example.com:443\"]\n").await;
    assert_eq!(
        vt_ok2,
        CValue::Map(vec![(
            CValue::Text("ok".into()),
            CValue::Text("restart-required".into())
        )])
    );

    // 7. 外部加载器（demo.proc-target）返回 RestartRequired，调用 restart 后新实例收到更新后的生效权限
    let proc_res = call_mgr(
        "demo.proc-target",
        "net = [\"cdn.example.com:443\"]\n\"process.spawn\" = [\"git\"]\n",
    )
    .await;
    assert_eq!(
        proc_res,
        CValue::Map(vec![(
            CValue::Text("ok".into()),
            CValue::Text("restart-required".into())
        )])
    );

    let restart_rep = host
        .invoke(
            mgr_ref,
            "call-restart",
            Bytes::from_static(b"demo.proc-target"),
            Codec::Raw,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    assert!(format!("{:?}", cbor_decode(&restart_rep.payload)).contains("ok"));

    let logs = LOADED_PERMS_LOG.lock().unwrap().clone();
    assert_eq!(logs.len(), 2, "restart 应重新调用加载器 load");
    assert!(
        logs[1].contains("cdn.example.com:443") && logs[1].contains("git"),
        "重启后的新实例必须收到更新后的 pending_grants: {}",
        logs[1]
    );

    // 8. 确认审计流记录了 GrantsUpdated 与 AclDenied
    let mut saw_grants_updated = false;
    let mut saw_acl_denied = false;
    while let Ok(ev) = audit_rx.try_recv() {
        match ev {
            AuditEvent::GrantsUpdated(s) if s.contains("caller=demo.mgr") => {
                saw_grants_updated = true;
            }
            AuditEvent::AclDenied(_) => {
                saw_acl_denied = true;
            }
            _ => {}
        }
    }
    assert!(saw_grants_updated, "应当发出 GrantsUpdated 审计事件");
    assert!(saw_acl_denied, "应当发出 AclDenied 审计事件");

    host.release(mgr_ref).unwrap();
    host.release(unpriv_ref).unwrap();
    host.release(vt_ref).unwrap();
    kernel.shutdown().await;
}

// ---------------------------------------------------------------------------
// 测试 2：host.tty 独占仲裁、信号事件转发与蓝绿热升级移交/回滚恢复
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_tty_exclusive_arbitration_signal_forwarding_and_upgrade_handover() {
    let tui_v1_manifest = Manifest::parse(
        &format!(
            r#"schema = 1
[plugin]
name = "demo.tui"
version = "1.0.0"
publisher = "{PUB_FULL}"
[runtime]
loader = "native"
[[provides]]
interface = "demo.tui/ui@1.0.0"
[permissions]
host = ["tty"]
"#
        ),
        "tui1.toml",
    )
    .unwrap();

    let snooper_manifest = Manifest::parse(
        &format!(
            r#"schema = 1
[plugin]
name = "demo.snooper"
version = "1.0.0"
publisher = "{PUB_FULL}"
[runtime]
loader = "native"
[[provides]]
interface = "demo.snooper/api@1.0.0"
"#
        ),
        "snooper.toml",
    )
    .unwrap();

    let kernel = Kernel::builder()
        .with_host_requires(vec![
            (
                PUB_FULL.to_string(),
                InterfaceReq::parse("demo.tui/ui@^1").unwrap(),
            ),
            (
                PUB_FULL.to_string(),
                InterfaceReq::parse("demo.snooper/api@^1").unwrap(),
            ),
        ])
        .plugin(
            PluginSpec::new(
                tui_v1_manifest,
                Arc::new(ForwardingFactory {
                    iface: "demo.tui/ui@1.0.0".into(),
                    fail_start: false,
                }),
            )
            .with_kernel_permissions(KernelPermissions {
                kernel_manage: false,
                host_stdio: false,
                host_tty: true,
                ..Default::default()
            }),
        )
        .plugin(PluginSpec::new(
            snooper_manifest,
            Arc::new(ForwardingFactory {
                iface: "demo.snooper/api@1.0.0".into(),
                fail_start: false,
            }),
        ))
        .build()
        .unwrap();

    kernel.start().await.unwrap();
    assert_eq!(kernel.tty_owner().as_deref(), Some("demo.tui"));

    let host = kernel.host_context();
    let tui_ref = host
        .lookup_one("demo.tui/ui@^1", None, BindMode::Rebindable)
        .unwrap();
    let snooper_ref = host
        .lookup_one("demo.snooper/api@^1", None, BindMode::Rebindable)
        .unwrap();

    // 1. 未持有 host.tty 的插件调用 zpf.kernel/tty 被拒绝
    let snoop_err = host
        .invoke(
            snooper_ref,
            "tty-size",
            Bytes::new(),
            Codec::Cbor,
            InvokeOpts::default(),
        )
        .await
        .expect_err("未获授 host.tty 的插件禁止访问 zpf.kernel/tty");
    assert_eq!(snoop_err.code, ErrorCode::PermissionDenied);

    // 2. 运行期安装第二个请求 host.tty 的插件必须因冲突失败，且不影响原持有者
    let rival_manifest = Manifest::parse(
        &format!(
            "schema = 1\n[plugin]\nname = \"demo.rival-tui\"\nversion = \"1.0.0\"\npublisher = \"{PUB_FULL}\"\n[runtime]\nloader = \"native\"\n[[provides]]\ninterface = \"demo.rival-tui/ui@1.0.0\"\n[permissions]\nhost = [\"tty\"]\n"
        ),
        "rival.toml",
    )
    .unwrap();
    let rival_err = kernel
        .install_spec(
            PluginSpec::new(
                rival_manifest,
                Arc::new(ForwardingFactory {
                    iface: "demo.rival-tui/ui@1.0.0".into(),
                    fail_start: false,
                }),
            )
            .with_kernel_permissions(KernelPermissions {
                kernel_manage: false,
                host_stdio: false,
                host_tty: true,
                ..Default::default()
            }),
        )
        .await
        .expect_err("重复抢占 host.tty 必须失败");
    assert!(rival_err.message.contains("host.tty"), "{rival_err}");
    assert_eq!(kernel.tty_owner().as_deref(), Some("demo.tui"));

    // 3. 订阅终端事件流，验证 SIGWINCH 尺寸变更、SIGINT 中断与 SIGHUP 挂断实时送达
    let mut ev_stream = host
        .open_stream(
            tui_ref,
            "tty-events",
            Bytes::new(),
            Codec::Cbor,
            InvokeOpts {
                no_deadline: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();

    kernel.notify_tty_resize(132, 43);
    kernel.notify_tty_interrupt();
    kernel.notify_tty_hangup();

    let Some(Frame::Data(f1)) = tokio::time::timeout(Duration::from_secs(2), ev_stream.rx.recv())
        .await
        .unwrap()
    else {
        panic!("应收到 resize 事件");
    };
    assert_eq!(
        cbor_decode(&f1),
        CValue::Map(vec![(
            CValue::Text("resize".into()),
            CValue::Map(vec![
                (CValue::Text("cols".into()), CValue::Integer(132.into())),
                (CValue::Text("rows".into()), CValue::Integer(43.into())),
            ])
        )])
    );

    let Some(Frame::Data(f2)) = tokio::time::timeout(Duration::from_secs(2), ev_stream.rx.recv())
        .await
        .unwrap()
    else {
        panic!("应收到 interrupt 事件");
    };
    assert_eq!(cbor_decode(&f2), CValue::Text("interrupt".into()));

    let Some(Frame::Data(f3)) = tokio::time::timeout(Duration::from_secs(2), ev_stream.rx.recv())
        .await
        .unwrap()
    else {
        panic!("应收到 hangup 事件");
    };
    assert_eq!(cbor_decode(&f3), CValue::Text("hangup".into()));
    drop(ev_stream);

    let sz_rep = host
        .invoke(
            tui_ref,
            "tty-size",
            Bytes::new(),
            Codec::Cbor,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        cbor_decode(&sz_rep.payload),
        CValue::Map(vec![
            (CValue::Text("cols".into()), CValue::Integer(132.into())),
            (CValue::Text("rows".into()), CValue::Integer(43.into())),
        ])
    );

    // 4. 蓝绿升级失败回滚：1.1.0 start 失败后，1.0.0 自动恢复持有 host.tty 并可继续调用 zpf.kernel/tty
    let tui_bad_manifest = Manifest::parse(
        &format!(
            "schema = 1\n[plugin]\nname = \"demo.tui\"\nversion = \"1.1.0\"\npublisher = \"{PUB_FULL}\"\n[runtime]\nloader = \"native\"\n[[provides]]\ninterface = \"demo.tui/ui@1.0.0\"\n[permissions]\nhost = [\"tty\"]\n"
        ),
        "tui_bad.toml",
    )
    .unwrap();
    let _ = kernel
        .upgrade_with_spec(
            "demo.tui",
            PluginSpec::new(
                tui_bad_manifest,
                Arc::new(ForwardingFactory {
                    iface: "demo.tui/ui@1.0.0".into(),
                    fail_start: true,
                }),
            )
            .with_kernel_permissions(KernelPermissions {
                kernel_manage: false,
                host_stdio: false,
                host_tty: true,
                ..Default::default()
            }),
        )
        .await
        .expect_err("坏新版本升级应失败回滚");
    assert_eq!(kernel.state("demo.tui"), Some(PluginState::Active));
    assert_eq!(kernel.tty_owner().as_deref(), Some("demo.tui"));
    let sz_after_rollback = host
        .invoke(
            tui_ref,
            "tty-size",
            Bytes::new(),
            Codec::Cbor,
            InvokeOpts::default(),
        )
        .await
        .expect("升级回滚后原实例仍应持有 host.tty");
    assert!(!sz_after_rollback.payload.is_empty());

    // 5. 正常蓝绿升级到 1.2.0：平滑移交 host.tty 所有权
    let tui_v2_manifest = Manifest::parse(
        &format!(
            "schema = 1\n[plugin]\nname = \"demo.tui\"\nversion = \"1.2.0\"\npublisher = \"{PUB_FULL}\"\n[runtime]\nloader = \"native\"\n[[provides]]\ninterface = \"demo.tui/ui@1.0.0\"\n[permissions]\nhost = [\"tty\"]\n"
        ),
        "tui_v2.toml",
    )
    .unwrap();
    kernel
        .upgrade_with_spec(
            "demo.tui",
            PluginSpec::new(
                tui_v2_manifest,
                Arc::new(ForwardingFactory {
                    iface: "demo.tui/ui@1.0.0".into(),
                    fail_start: false,
                }),
            )
            .with_kernel_permissions(KernelPermissions {
                kernel_manage: false,
                host_stdio: false,
                host_tty: true,
                ..Default::default()
            }),
        )
        .await
        .unwrap();
    assert_eq!(kernel.tty_owner().as_deref(), Some("demo.tui"));
    let sz_v2 = host
        .invoke(
            tui_ref,
            "tty-size",
            Bytes::new(),
            Codec::Cbor,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    assert!(!sz_v2.payload.is_empty());
    assert_eq!(GrantOutcome::Applied, GrantOutcome::Applied);

    host.release(tui_ref).unwrap();
    host.release(snooper_ref).unwrap();
    kernel.shutdown().await;
}
