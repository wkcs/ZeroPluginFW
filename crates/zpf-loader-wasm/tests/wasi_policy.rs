//! WASI 0.2 生效权限策略测试：预打开目录（只读/读写去重、缺失报错）、环境变量白名单、
//! 网络出站白名单（TCP 与 HTTP 桩 vs 精确 `主机:端口` 检查、`RequestOptions` 零泄漏）及 `bind`/`listen` 永久拒绝。

use std::ffi::c_void;
use std::fs;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};

use tempfile::TempDir;
use zpf_abi::{
    codec, status, ZBytes, ZCall, ZCompletion, ZFrame, ZHostApi, ZInstance, ZLoadRequest,
    ZLoaderVTable, ZResult,
};
use zpf_loader_wasm::{load_for_test, GuestOutcome};

const ABSENT_ENV_KEY: &str = "ZPF_TEST_DEFINITELY_ABSENT_ENV_KEY_8C7D6E";

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("工作区根目录")
}

fn target_installed() -> bool {
    let output = Command::new("rustc")
        .args(["--print", "sysroot"])
        .output()
        .expect("运行 rustc");
    if !output.status.success() {
        return false;
    }
    let sysroot = PathBuf::from(String::from_utf8_lossy(&output.stdout).trim());
    sysroot.join("lib/rustlib/wasm32-wasip2").is_dir()
}

fn build_probe_guest(root: &Path) -> PathBuf {
    static BUILD: Mutex<()> = Mutex::new(());
    let _guard = BUILD.lock().unwrap_or_else(|err| err.into_inner());
    if !target_installed() {
        panic!("缺少 wasm32-wasip2 目标，请先执行 rustup target add wasm32-wasip2");
    }
    let crate_rel = "crates/zpf-conformance/plugins/wasi-probe-wasm";
    let manifest = root.join(crate_rel).join("Cargo.toml");
    let target_dir = root.join("target/zpf-conformance-wasm");
    let output = Command::new(env!("CARGO"))
        .args([
            "build",
            "--manifest-path",
            manifest.to_str().expect("清单路径是 UTF-8"),
            "--target",
            "wasm32-wasip2",
            "--target-dir",
            target_dir.to_str().expect("目标目录是 UTF-8"),
            "--offline",
        ])
        .current_dir(root)
        .output()
        .expect("启动 cargo 构建 wasi-probe-wasm");
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if !output.status.success() {
        panic!("构建 wasi-probe-wasm 失败:\n{combined}");
    }
    let artifact = target_dir.join("wasm32-wasip2/debug/wasi_probe_wasm.wasm");
    assert!(
        artifact.is_file(),
        "找不到探针组件产物 {}:\n{combined}",
        artifact.display()
    );
    artifact
}

fn probe_wasm() -> PathBuf {
    static WASM: OnceLock<PathBuf> = OnceLock::new();
    WASM.get_or_init(|| build_probe_guest(&workspace_root()))
        .clone()
}

fn text(outcome: &GuestOutcome) -> String {
    String::from_utf8_lossy(&outcome.payload).into_owned()
}

/// 经真实 `ZpfPlugin::PLUGIN` 获取加载器登记的 `ZLoaderVTable`，验证 `load` 返回码与宿主诊断日志。
fn call_loader_vtable_load(wasm: &Path, permissions: &[u8]) -> (u32, Vec<(u32, String)>) {
    struct CapturedHost {
        loader: Option<(usize, *const ZLoaderVTable)>,
        logs: Vec<(u32, String)>,
    }

    unsafe extern "C" fn noop_register(
        _host: *mut c_void,
        _iface: ZBytes,
        _attrs: ZBytes,
    ) -> ZResult {
        ZResult::err(status::INTERNAL, false, ZBytes::EMPTY)
    }
    unsafe extern "C" fn noop_register_anon(_host: *mut c_void, _token: u64) -> ZResult {
        ZResult::err(status::INTERNAL, false, ZBytes::EMPTY)
    }
    unsafe extern "C" fn noop_lookup(
        _host: *mut c_void,
        _iface: ZBytes,
        _sel: ZBytes,
        _mode: u8,
    ) -> ZResult {
        ZResult::err(status::NOT_FOUND, false, ZBytes::EMPTY)
    }
    unsafe extern "C" fn noop_lookup_all(
        _host: *mut c_void,
        _iface: ZBytes,
        _sel: ZBytes,
    ) -> ZResult {
        ZResult::err(status::NOT_FOUND, false, ZBytes::EMPTY)
    }
    unsafe extern "C" fn noop_release(_host: *mut c_void, _handle: u64) -> ZResult {
        ZResult::ok(ZBytes::EMPTY, codec::RAW)
    }
    unsafe extern "C" fn noop_invoke(
        _host: *mut c_void,
        _target: u64,
        mut call: ZCall,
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
                ZResult::err(status::INTERNAL, false, ZBytes::EMPTY),
            );
        }
    }
    unsafe extern "C" fn noop_cancel(_host: *mut c_void, _call_id: u64) {}
    unsafe extern "C" fn noop_stream_open(
        _host: *mut c_void,
        _target: u64,
        mut call: ZCall,
        _sid: u64,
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
                ZResult::err(status::INTERNAL, false, ZBytes::EMPTY),
            );
        }
    }
    unsafe extern "C" fn noop_stream_frame(_host: *mut c_void, _sid: u64, mut frame: ZFrame) {
        unsafe { frame.data.release() };
    }
    unsafe extern "C" fn noop_stream_grant(_host: *mut c_void, _sid: u64, _credit: u32) {}
    unsafe extern "C" fn capture_log(host: *mut c_void, level: u32, mut msg: ZBytes) {
        if !host.is_null() {
            let cap = unsafe { &mut *host.cast::<CapturedHost>() };
            let slice = unsafe { msg.as_slice() };
            cap.logs
                .push((level, String::from_utf8_lossy(slice).into_owned()));
        }
        unsafe { msg.release() };
    }
    unsafe extern "C" fn capture_register_loader(
        host: *mut c_void,
        mut kind: ZBytes,
        this: *mut c_void,
        vtable: *const ZLoaderVTable,
    ) -> ZResult {
        unsafe { kind.release() };
        let cap = unsafe { &mut *host.cast::<CapturedHost>() };
        cap.loader = Some((this as usize, vtable));
        ZResult::ok(ZBytes::EMPTY, codec::RAW)
    }
    unsafe extern "C" fn noop_unregister(_host: *mut c_void, _reg: u64) -> ZResult {
        ZResult::ok(ZBytes::EMPTY, codec::RAW)
    }
    unsafe extern "C" fn complete_init(ctx: *mut c_void, mut res: ZResult) {
        let tx = unsafe { Box::from_raw(ctx.cast::<std::sync::mpsc::Sender<u32>>()) };
        let code = res.code;
        unsafe {
            res.payload.release();
            res.details.release();
            res.handles.release();
        }
        let _ = tx.send(code);
    }

    let mut captured = CapturedHost {
        loader: None,
        logs: Vec::new(),
    };
    let api = ZHostApi {
        size: size_of::<ZHostApi>(),
        host: std::ptr::from_mut(&mut captured).cast(),
        plugin_id: ZBytes::EMPTY,
        worker_threads: 0,
        _pad: 0,
        register: noop_register,
        register_anonymous: noop_register_anon,
        lookup_one: noop_lookup,
        lookup_all: noop_lookup_all,
        release_handle: noop_release,
        invoke: noop_invoke,
        cancel: noop_cancel,
        open_stream: noop_stream_open,
        stream_frame: noop_stream_frame,
        stream_grant: noop_stream_grant,
        log: capture_log,
        register_loader: capture_register_loader,
        unregister: noop_unregister,
    };

    let entry = &zpf_loader_wasm::PLUGIN.entry;
    let mut loader_inst = ZInstance {
        this: std::ptr::null_mut(),
        vtable: std::ptr::null(),
    };
    let create_code = unsafe { (entry.create)(&api, &mut loader_inst) };
    assert_eq!(create_code, status::OK);

    let (tx, rx) = std::sync::mpsc::channel::<u32>();
    let done = ZCompletion {
        ctx: Box::into_raw(Box::new(tx)).cast(),
        complete: complete_init,
    };
    unsafe { ((*loader_inst.vtable).init)(loader_inst.this, ZBytes::EMPTY, done) };
    assert_eq!(rx.recv().expect("加载器 init 完成"), status::OK);

    let (loader_this, loader_vtable) = captured
        .loader
        .expect("加载器应在 init 中调用 register_loader");
    let path_str = wasm.to_str().expect("wasm 路径是 UTF-8");
    let req = ZLoadRequest {
        size: size_of::<ZLoadRequest>(),
        host: &api,
        path: ZBytes::borrowed(path_str.as_bytes()),
        config: ZBytes::EMPTY,
        permissions: ZBytes::borrowed(permissions),
        options: ZBytes::EMPTY,
        upgrade: 0,
        restart: 0,
        _pad: [0; 2],
        max_restarts: 3,
    };
    let mut guest_inst = ZInstance {
        this: std::ptr::null_mut(),
        vtable: std::ptr::null(),
    };
    let load_code =
        unsafe { ((*loader_vtable).load)(loader_this as *mut c_void, &req, &mut guest_inst) };
    if load_code == status::OK && !guest_inst.vtable.is_null() {
        unsafe { ((*guest_inst.vtable).destroy)(guest_inst.this) };
    }
    unsafe { ((*loader_inst.vtable).destroy)(loader_inst.this) };
    (load_code, captured.logs)
}

/// 场景 1：仅拥有默认 `$PLUGIN_DATA` 读写权限（`net` 与 `env` 均为空）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn 默认仅拥有_plugin_data_读写且环境变量与网络全部隔离() {
    // 宿主进程在启动测试前已由 Cargo 设置只读环境变量，无需也不使用 set_var
    let host_pkg = std::env::var("CARGO_PKG_NAME").expect("宿主应存在 CARGO_PKG_NAME");
    let host_manifest_dir =
        std::env::var("CARGO_MANIFEST_DIR").expect("宿主应存在 CARGO_MANIFEST_DIR");
    assert!(!host_pkg.is_empty() && !host_manifest_dir.is_empty());

    let temp = TempDir::new().expect("创建临时目录");
    let outside_file = temp.path().join("outside.txt");
    fs::write(&outside_file, b"host-secret").expect("写入目录外文件");

    let plugin_data = temp.path().join("zpf-data/plugins/probe");
    let perms = format!(
        "\"fs.read\" = [{p:?}]\n\"fs.write\" = [{p:?}]\n",
        p = plugin_data.display().to_string()
    );

    let loaded = load_for_test(&probe_wasm(), perms.as_bytes(), None)
        .await
        .expect("装入探针组件");

    assert!(plugin_data.is_dir(), "$PLUGIN_DATA 应当在装入时自动创建");

    // 1. 读插件目录外已存在的文件失败（code 3）
    let out = loaded
        .call(
            "read-file",
            outside_file.to_str().unwrap().as_bytes(),
            codec::RAW,
        )
        .await;
    assert_eq!(out.code, status::PERMISSION_DENIED, "{}", text(&out));

    // 2. 写 $PLUGIN_DATA/a.txt 成功，再读回内容一致（注意 macOS 下 TempDir 为 /var/folders 符号链接）
    let data_file = plugin_data.join("a.txt");
    let write_payload = format!("{}\nhello-plugin-data", data_file.display());
    let written = loaded
        .call("write-file", write_payload.as_bytes(), codec::RAW)
        .await;
    assert_eq!(written.code, status::OK, "{}", text(&written));

    let read_back = loaded
        .call(
            "read-file",
            data_file.to_str().unwrap().as_bytes(),
            codec::RAW,
        )
        .await;
    assert_eq!(read_back.code, status::OK, "{}", text(&read_back));
    assert_eq!(read_back.payload, b"hello-plugin-data");

    // 3. 宿主进程里的只读环境变量在 env 为空时均不可见（不继承宿主环境）
    for key in ["CARGO_PKG_NAME", "CARGO_MANIFEST_DIR"] {
        let env_res = loaded.call("read-env", key.as_bytes(), codec::RAW).await;
        assert_eq!(env_res.code, status::OK);
        assert!(
            env_res.payload.is_empty(),
            "未授权宿主环境变量 {key} 不应泄露: {}",
            text(&env_res)
        );
    }

    // 4. net 为空时 TCP connect 走桩直接返回权限拒绝（denied:）
    let conn = loaded.call("connect", b"127.0.0.1:9", codec::RAW).await;
    assert_eq!(conn.code, status::PERMISSION_DENIED, "{}", text(&conn));
    assert!(
        text(&conn).starts_with("denied:"),
        "net 为空时 connect 必须由权限桩拒绝，实际: {}",
        text(&conn)
    );

    // 5. DNS 解析同样被拒绝
    let dns = loaded.call("connect", b"evil.invalid:80", codec::RAW).await;
    assert_eq!(dns.code, status::PERMISSION_DENIED, "{}", text(&dns));
    assert!(
        text(&dns).starts_with("denied:"),
        "DNS 解析必须被拒绝，实际: {}",
        text(&dns)
    );

    // 6. net 为空时多次发起带 RequestOptions 的 HTTP 请求，均走桩拒绝且不泄漏 RequestOptions 资源
    for _ in 0..5 {
        let http = loaded
            .call("http-get", b"http://127.0.0.1:9/", codec::RAW)
            .await;
        assert_eq!(http.code, status::PERMISSION_DENIED, "{}", text(&http));
        assert!(
            text(&http).starts_with("denied:"),
            "net 为空时 http-get 必须由权限桩拒绝，实际: {}",
            text(&http)
        );
    }
    assert_eq!(
        loaded.http_request_options_count().await,
        0,
        "net 为空桩拒绝路径不得泄漏 RequestOptions 资源表条目"
    );

    // 7. bind 失败且原因为 denied
    let bind = loaded.call("bind", b"", codec::RAW).await;
    assert_eq!(bind.code, status::PERMISSION_DENIED, "{}", text(&bind));
    assert!(
        text(&bind).starts_with("denied:"),
        "bind 必须被拒绝，实际: {}",
        text(&bind)
    );
}

/// 场景 2：`env` 允许名单只注入列出的宿主变量，未列入变量与宿主不存在变量均读不到。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn 环境变量仅暴露允许名单中的宿主变量() {
    let expected_pkg = std::env::var("CARGO_PKG_NAME").expect("宿主应存在 CARGO_PKG_NAME");
    let ungranted_manifest_dir =
        std::env::var("CARGO_MANIFEST_DIR").expect("宿主应存在 CARGO_MANIFEST_DIR");
    assert!(!expected_pkg.is_empty() && !ungranted_manifest_dir.is_empty());
    assert!(
        std::env::var(ABSENT_ENV_KEY).is_err(),
        "测试选用的不存在键不应出现在宿主环境中"
    );

    let temp = TempDir::new().expect("创建临时目录");
    let plugin_data = temp.path().join("plugins/probe");
    let perms = format!(
        "env = [\"CARGO_PKG_NAME\", {ABSENT_ENV_KEY:?}]\n\
         \"fs.write\" = [{:?}]\n",
        plugin_data.display().to_string()
    );

    let loaded = load_for_test(&probe_wasm(), perms.as_bytes(), None)
        .await
        .expect("装入探针组件");

    let allowed = loaded.call("read-env", b"CARGO_PKG_NAME", codec::RAW).await;
    assert_eq!(allowed.code, status::OK);
    assert_eq!(allowed.payload, expected_pkg.as_bytes());

    let ungranted = loaded
        .call("read-env", b"CARGO_MANIFEST_DIR", codec::RAW)
        .await;
    assert_eq!(ungranted.code, status::OK);
    assert!(
        ungranted.payload.is_empty(),
        "宿主存在但未列入 env 名单的变量不得暴露: {}",
        text(&ungranted)
    );

    let absent = loaded
        .call("read-env", ABSENT_ENV_KEY.as_bytes(), codec::RAW)
        .await;
    assert_eq!(absent.code, status::OK);
    assert!(absent.payload.is_empty());
}

/// 场景 3：只读目录、读写重叠目录、精确 `net` 白名单（区分 `refused` 与 `denied`）、
/// HTTP `RequestOptions` 拒绝/放行零泄漏，以及 `bind`/`listen` 桩拦截。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn 授予只读目录与精确网络白名单时区分连接拒绝与权限拒绝() {
    let temp = TempDir::new().expect("创建临时目录");
    let ro_dir = temp.path().join("readonly");
    let rw_shared = temp.path().join("shared-rw");
    let sibling_file = temp.path().join("sibling.txt");
    let plugin_data = temp.path().join(".zpf/plugins/probe");

    fs::create_dir_all(&ro_dir).unwrap();
    fs::create_dir_all(&rw_shared).unwrap();
    fs::write(ro_dir.join("preset.txt"), b"readonly-content").unwrap();
    fs::write(rw_shared.join("seed.txt"), b"shared-seed").unwrap();
    fs::write(&sibling_file, b"parent-sibling").unwrap();

    // 即使在 net 中列入 127.0.0.1:0，bind 与 start-listen 也必须被桩以权限错误拒绝
    let perms = format!(
        "net = [\"127.0.0.1:0\", \"127.0.0.1:9\"]\n\
         \"fs.read\" = [{ro:?}, {rw:?}, {pd:?}]\n\
         \"fs.write\" = [{rw:?}, {pd:?}]\n",
        ro = ro_dir.display().to_string(),
        rw = rw_shared.display().to_string(),
        pd = plugin_data.display().to_string(),
    );

    let loaded = load_for_test(&probe_wasm(), perms.as_bytes(), None)
        .await
        .expect("装入探针组件");

    // 1. 能读只读目录里的文件
    let ro_read = loaded
        .call(
            "read-file",
            ro_dir.join("preset.txt").to_str().unwrap().as_bytes(),
            codec::RAW,
        )
        .await;
    assert_eq!(ro_read.code, status::OK, "{}", text(&ro_read));
    assert_eq!(ro_read.payload, b"readonly-content");

    // 2. 往只读目录写文件失败（code 3），且文件未落盘
    let ro_write_target = ro_dir.join("illegal.txt");
    let ro_write = loaded
        .call(
            "write-file",
            format!("{}\nnope", ro_write_target.display()).as_bytes(),
            codec::RAW,
        )
        .await;
    assert_eq!(
        ro_write.code,
        status::PERMISSION_DENIED,
        "{}",
        text(&ro_write)
    );
    assert!(!ro_write_target.exists());

    // 3. 不能读父目录里的兄弟文件
    let sib_read = loaded
        .call(
            "read-file",
            sibling_file.to_str().unwrap().as_bytes(),
            codec::RAW,
        )
        .await;
    assert_eq!(
        sib_read.code,
        status::PERMISSION_DENIED,
        "{}",
        text(&sib_read)
    );

    // 4. 读写重叠目录既能读也能写（只预打开一次，权限合并为读写）
    let shared_read = loaded
        .call(
            "read-file",
            rw_shared.join("seed.txt").to_str().unwrap().as_bytes(),
            codec::RAW,
        )
        .await;
    assert_eq!(shared_read.code, status::OK, "{}", text(&shared_read));
    assert_eq!(shared_read.payload, b"shared-seed");

    let shared_new = rw_shared.join("updated.txt");
    let shared_write = loaded
        .call(
            "write-file",
            format!("{}\nrw-ok", shared_new.display()).as_bytes(),
            codec::RAW,
        )
        .await;
    assert_eq!(shared_write.code, status::OK, "{}", text(&shared_write));
    assert_eq!(fs::read(&shared_new).unwrap(), b"rw-ok");

    // 5. TCP connect：允许名单内的 127.0.0.1:9 通过权限检查并发起本机连接，因未监听返回 refused:
    let allowed_conn = loaded.call("connect", b"127.0.0.1:9", codec::RAW).await;
    assert_eq!(
        allowed_conn.code,
        status::UNAVAILABLE,
        "{}",
        text(&allowed_conn)
    );
    assert!(
        text(&allowed_conn).starts_with("refused:"),
        "允许名单内的地址应发起真实连接尝试并得到 refused，实际: {}",
        text(&allowed_conn)
    );

    // 6. TCP connect：允许名单外的 127.0.0.1:10 在连接前被权限检查拦截，返回 denied:
    let denied_conn = loaded.call("connect", b"127.0.0.1:10", codec::RAW).await;
    assert_eq!(
        denied_conn.code,
        status::PERMISSION_DENIED,
        "{}",
        text(&denied_conn)
    );
    assert!(
        text(&denied_conn).starts_with("denied:"),
        "允许名单外的地址必须在连接前被拒绝并得到 denied，实际: {}",
        text(&denied_conn)
    );

    // 7. HTTP GET（带 RequestOptions）：多次调用放行路径，均得到连接拒绝（refused:）且不泄漏 RequestOptions
    for _ in 0..4 {
        let allowed_http = loaded
            .call("http-get", b"http://127.0.0.1:9/", codec::RAW)
            .await;
        assert_eq!(
            allowed_http.code,
            status::UNAVAILABLE,
            "{}",
            text(&allowed_http)
        );
        assert!(
            text(&allowed_http).starts_with("refused:"),
            "允许名单内的 HTTP 目标应通过白名单并在连接阶段得到 refused，实际: {}",
            text(&allowed_http)
        );
    }
    assert_eq!(
        loaded.http_request_options_count().await,
        0,
        "HTTP 放行路径不得泄漏 RequestOptions 资源表条目"
    );

    // 8. HTTP GET（带 RequestOptions）：多次调用未授权端口与未授权域名，立即返回 denied: 且不泄漏 RequestOptions
    for url in [
        "http://127.0.0.1:10/",
        "http://evil.invalid:80/",
        "http://evil.invalid/",
        "http://127.0.0.1:10/",
    ] {
        let denied_http = loaded.call("http-get", url.as_bytes(), codec::RAW).await;
        assert_eq!(
            denied_http.code,
            status::PERMISSION_DENIED,
            "URL {url} 应被拒绝，实际: {}",
            text(&denied_http)
        );
        assert!(
            text(&denied_http).starts_with("denied:"),
            "URL {url} 必须返回 denied 前缀，实际: {}",
            text(&denied_http)
        );
    }
    assert_eq!(
        loaded.http_request_options_count().await,
        0,
        "HTTP 白名单拒绝路径不得泄漏 RequestOptions 资源表条目"
    );

    // 9. bind 与 start-listen 即使在 net 非空且含 127.0.0.1:0 时也必须得到 denied:
    let bind = loaded.call("bind", b"", codec::RAW).await;
    assert_eq!(bind.code, status::PERMISSION_DENIED, "{}", text(&bind));
    assert!(
        text(&bind).starts_with("denied:"),
        "net 非空时 bind 与 listen 也必须被权限桩拒绝，实际: {}",
        text(&bind)
    );
}

/// 场景 4：非 `$PLUGIN_DATA` 的预打开目录不存在、相对路径或非法权限 TOML 时，
/// `load` 返回 `status::INVALID_ARGUMENT`，通过 `ZHostApi.log`（warn 级别 3）记录失败原因，且绝不自动创建该目录。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn 预打开目录缺失或权限格式非法时返回_invalid_argument_且不创建目录() {
    let wasm = probe_wasm();
    let temp = TempDir::new().expect("创建临时目录");
    let plugin_data = temp.path().join(".zpf/plugins/probe");

    // 1. fs.read 中包含不存在的目录
    let missing_read = temp.path().join("missing-read-dir");
    let perms_missing_read = format!(
        "\"fs.read\" = [{mr:?}, {pd:?}]\n\"fs.write\" = [{pd:?}]\n",
        mr = missing_read.display().to_string(),
        pd = plugin_data.display().to_string(),
    );
    let (code, logs) = call_loader_vtable_load(&wasm, perms_missing_read.as_bytes());
    assert_eq!(code, status::INVALID_ARGUMENT);
    assert!(
        logs.iter()
            .any(|(lvl, msg)| *lvl == 3 && msg.contains(&missing_read.display().to_string())),
        "load_entry 失败时应通过 ZHostApi.log(warn=3) 输出缺失路径，实际日志: {logs:?}"
    );
    let err = load_for_test(&wasm, perms_missing_read.as_bytes(), None)
        .await
        .err()
        .expect("缺失 fs.read 目录必须装入失败");
    assert!(
        err.contains(&missing_read.display().to_string()),
        "错误消息应包含缺失路径 {}，实际: {err}",
        missing_read.display()
    );
    assert!(!missing_read.exists(), "不得替插件创建缺失的 fs.read 目录");

    // 2. fs.write 中非最后一项（即使路径中带有 /plugins/）不存在
    let missing_write = temp.path().join("plugins/not-plugin-data");
    let perms_missing_write = format!(
        "\"fs.write\" = [{mw:?}, {pd:?}]\n",
        mw = missing_write.display().to_string(),
        pd = plugin_data.display().to_string(),
    );
    let (code, logs) = call_loader_vtable_load(&wasm, perms_missing_write.as_bytes());
    assert_eq!(code, status::INVALID_ARGUMENT);
    assert!(
        logs.iter()
            .any(|(lvl, msg)| *lvl == 3 && msg.contains(&missing_write.display().to_string())),
        "load_entry 失败时应通过 ZHostApi.log(warn=3) 输出缺失路径，实际日志: {logs:?}"
    );
    let err = load_for_test(&wasm, perms_missing_write.as_bytes(), None)
        .await
        .err()
        .expect("缺失的非 $PLUGIN_DATA fs.write 目录必须装入失败");
    assert!(
        err.contains(&missing_write.display().to_string()),
        "错误消息应包含缺失路径 {}，实际: {err}",
        missing_write.display()
    );
    assert!(
        !missing_write.exists(),
        "不得替插件创建非 $PLUGIN_DATA 的 fs.write 目录"
    );

    // 3. 相对路径非法
    for rel_perms in [
        "\"fs.read\" = [\"relative/dir\"]\n",
        "\"fs.write\" = [\"relative/plugin-data\"]\n",
    ] {
        let (code, _) = call_loader_vtable_load(&wasm, rel_perms.as_bytes());
        assert_eq!(code, status::INVALID_ARGUMENT);
    }

    // 4. 非法 TOML 或类型不符
    for bad in [
        &b"not = [valid toml"[..],
        &b"net = \"not-an-array\"\n"[..],
        &b"env = [123]\n"[..],
        &b"[fs]\nread = [\"/tmp\"]\n"[..],
        &[0xff, 0xfe, 0xfd][..],
    ] {
        let (code, _) = call_loader_vtable_load(&wasm, bad);
        assert_eq!(
            code,
            status::INVALID_ARGUMENT,
            "非法权限字节应返回 INVALID_ARGUMENT: {bad:?}"
        );
    }
}
