//! `zpf-loader-proc` 子进程生命周期、环境白名单隔离、UDS/stdio、日志采集、心跳、崩溃与 `origin` 校验集成测试。

use std::ffi::c_void;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};
use zpf_abi::{
    codec, frame_kind, status, ZBytes, ZCall, ZCompletion, ZFrame, ZHostApi, ZInstance,
    ZLoadRequest, ZLoaderVTable, ZResult, ZStreamParams,
};
use zpf_loader_proc::{instance_child_pid, loader_vtable_for_test};

// ---------------------------------------------------------------------------
// 构建产物缓存（独立 target 目录，避免与 cargo test 锁争用）
// ---------------------------------------------------------------------------

fn workspace_root() -> PathBuf {
    let start = Path::new(env!("CARGO_MANIFEST_DIR"));
    start
        .ancestors()
        .find(|dir| {
            fs::read_to_string(dir.join("Cargo.toml"))
                .is_ok_and(|text| text.contains("[workspace]"))
        })
        .expect("找不到工作区根目录")
        .to_path_buf()
}

struct BuiltArtifacts {
    plugins_debug: PathBuf,
    host_bin: PathBuf,
    probe_bin: PathBuf,
}

fn artifacts() -> &'static BuiltArtifacts {
    static BUILT: OnceLock<BuiltArtifacts> = OnceLock::new();
    BUILT.get_or_init(|| {
        let root = workspace_root();
        let target_dir = root.join("target").join("zpf-loader-proc-tests");

        // 1. 构建 echo-provider / bad-abi / no-entry cdylib + zpf-plugin-host bin
        let out1 = Command::new(env!("CARGO"))
            .current_dir(&root)
            .arg("build")
            .arg("--manifest-path")
            .arg(root.join("Cargo.toml"))
            .arg("--target-dir")
            .arg(&target_dir)
            .arg("--offline")
            .arg("--features")
            .arg("echo-provider/zpf_export")
            .arg("-p")
            .arg("echo-provider")
            .arg("-p")
            .arg("bad-abi")
            .arg("-p")
            .arg("no-entry")
            .arg("-p")
            .arg("zpf-plugin-host")
            .output()
            .expect("运行 cargo build 构建测试插件与宿主失败");
        assert!(
            out1.status.success(),
            "构建测试插件与宿主失败:\n{}",
            String::from_utf8_lossy(&out1.stderr)
        );

        // 2. 构建可控 ZPP 子进程探针 example
        let out2 = Command::new(env!("CARGO"))
            .current_dir(&root)
            .arg("build")
            .arg("--manifest-path")
            .arg(root.join("Cargo.toml"))
            .arg("--target-dir")
            .arg(&target_dir)
            .arg("--offline")
            .arg("-p")
            .arg("zpf-loader-proc")
            .arg("--example")
            .arg("fake_zpp_child")
            .output()
            .expect("运行 cargo build 构建 fake_zpp_child 失败");
        assert!(
            out2.status.success(),
            "构建 fake_zpp_child 失败:\n{}",
            String::from_utf8_lossy(&out2.stderr)
        );

        let exe_suffix = std::env::consts::EXE_SUFFIX;
        let debug_dir = target_dir.join("debug");
        let host_bin = debug_dir.join(format!("zpf-plugin-host{exe_suffix}"));
        let probe_bin = debug_dir
            .join("examples")
            .join(format!("fake_zpp_child{exe_suffix}"));
        assert!(host_bin.is_file(), "缺少 {}", host_bin.display());
        assert!(probe_bin.is_file(), "缺少 {}", probe_bin.display());

        BuiltArtifacts {
            plugins_debug: debug_dir,
            host_bin,
            probe_bin,
        }
    })
}

fn plugin_cdylib(crate_name: &str) -> PathBuf {
    let file = format!(
        "{}{}{}",
        std::env::consts::DLL_PREFIX,
        crate_name.replace('-', "_"),
        std::env::consts::DLL_SUFFIX
    );
    let p = artifacts().plugins_debug.join(file);
    assert!(p.is_file(), "找不到测试动态库 {}", p.display());
    p
}

// ---------------------------------------------------------------------------
// 轻量级假内核 ZHostApi（测试直接驱动 ZLoaderVTable 与 ZInstanceVTable）
// ---------------------------------------------------------------------------

type FrameRecord = (u64, u32, u32, Vec<u8>);

struct MockKernel {
    plugin_id: String,
    logs: Mutex<Vec<(u32, String)>>,
    outbound_invokes: AtomicUsize,
    outbound_streams: AtomicUsize,
    stream_frames: Mutex<Vec<FrameRecord>>,
    frame_notify: mpsc::UnboundedSender<FrameRecord>,
}

struct MockHostBox {
    state: Arc<MockKernel>,
    raw_state: *const MockKernel,
    api: Box<ZHostApi>,
    frame_rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<FrameRecord>>,
}

unsafe impl Send for MockHostBox {}
unsafe impl Sync for MockHostBox {}

impl MockHostBox {
    fn new(plugin_id: &str) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        let state = Arc::new(MockKernel {
            plugin_id: plugin_id.to_owned(),
            logs: Mutex::new(Vec::new()),
            outbound_invokes: AtomicUsize::new(0),
            outbound_streams: AtomicUsize::new(0),
            stream_frames: Mutex::new(Vec::new()),
            frame_notify: tx,
        });
        let raw_state = Arc::into_raw(Arc::clone(&state));
        let api = Box::new(ZHostApi {
            size: std::mem::size_of::<ZHostApi>(),
            host: raw_state.cast_mut().cast::<c_void>(),
            plugin_id: ZBytes::borrowed(state.plugin_id.as_bytes()),
            worker_threads: 2,
            _pad: 0,
            register: mock_register,
            register_anonymous: mock_register_anon,
            lookup_one: mock_lookup_one,
            lookup_all: mock_lookup_all,
            invoke: mock_invoke,
            cancel: mock_cancel,
            open_stream: mock_open_stream,
            stream_frame: mock_stream_frame,
            stream_grant: mock_stream_grant,
            release_handle: mock_release,
            log: mock_log,
            register_loader: mock_register_loader,
            unregister: mock_unregister,
        });
        Self {
            state,
            raw_state,
            api,
            frame_rx: tokio::sync::Mutex::new(rx),
        }
    }

    fn api_ptr(&self) -> *const ZHostApi {
        &*self.api
    }
}

impl Drop for MockHostBox {
    fn drop(&mut self) {
        unsafe { drop(Arc::from_raw(self.raw_state)) };
    }
}

fn ok_u64_zresult(v: u64) -> ZResult {
    let bytes = Box::new(v.to_le_bytes().to_vec());
    ZResult::ok(
        ZBytes {
            ptr: bytes.as_ptr(),
            len: bytes.len(),
            owner: Box::into_raw(bytes).cast::<c_void>(),
            release: Some(release_vec),
        },
        codec::RAW,
    )
}

fn owned_vec_zbytes(v: Vec<u8>) -> ZBytes {
    if v.is_empty() {
        return ZBytes::EMPTY;
    }
    let b = Box::new(v);
    ZBytes {
        ptr: b.as_ptr(),
        len: b.len(),
        owner: Box::into_raw(b).cast::<c_void>(),
        release: Some(release_vec),
    }
}

unsafe extern "C" fn release_vec(owner: *mut c_void) {
    drop(unsafe { Box::from_raw(owner.cast::<Vec<u8>>()) });
}

unsafe extern "C" fn mock_register(_h: *mut c_void, _i: ZBytes, _a: ZBytes) -> ZResult {
    ok_u64_zresult(1)
}
unsafe extern "C" fn mock_register_anon(_h: *mut c_void, token: u64) -> ZResult {
    ok_u64_zresult(100 + token)
}
unsafe extern "C" fn mock_lookup_one(_h: *mut c_void, _r: ZBytes, _s: ZBytes, _m: u8) -> ZResult {
    ok_u64_zresult(1)
}
unsafe extern "C" fn mock_lookup_all(_h: *mut c_void, _r: ZBytes, _s: ZBytes) -> ZResult {
    ZResult::ok(ZBytes::EMPTY, codec::RAW)
}
unsafe extern "C" fn mock_release(_h: *mut c_void, _handle: u64) -> ZResult {
    ZResult::ok(ZBytes::EMPTY, codec::RAW)
}
unsafe extern "C" fn mock_unregister(_h: *mut c_void, _reg: u64) -> ZResult {
    ZResult::ok(ZBytes::EMPTY, codec::RAW)
}
unsafe extern "C" fn mock_register_loader(
    _h: *mut c_void,
    _k: ZBytes,
    _t: *mut c_void,
    _v: *const ZLoaderVTable,
) -> ZResult {
    ZResult::err(status::PERMISSION_DENIED, false, ZBytes::EMPTY)
}
unsafe extern "C" fn mock_cancel(_h: *mut c_void, _cid: u64) {}
unsafe extern "C" fn mock_stream_grant(_h: *mut c_void, _sid: u64, _c: u32) {}

unsafe extern "C" fn mock_invoke(
    host: *mut c_void,
    _target: u64,
    mut call: ZCall,
    done: ZCompletion,
) {
    let mk = unsafe { &*host.cast::<MockKernel>() };
    mk.outbound_invokes.fetch_add(1, Ordering::SeqCst);
    let payload = unsafe { call.payload.as_slice().to_vec() };
    unsafe {
        call.method.release();
        call.payload.release();
        call.caller.release();
        call.origin.release();
        call.traceparent.release();
        call.headers.release();
        call.handles.release();
    }
    let mut reply = b"kernel-ack:".to_vec();
    reply.extend_from_slice(&payload);
    let res = ZResult::ok(owned_vec_zbytes(reply), codec::RAW);
    unsafe { (done.complete)(done.ctx, res) };
}

unsafe extern "C" fn mock_open_stream(
    host: *mut c_void,
    _target: u64,
    mut call: ZCall,
    _sid: u64,
    done: ZCompletion,
) {
    let mk = unsafe { &*host.cast::<MockKernel>() };
    mk.outbound_streams.fetch_add(1, Ordering::SeqCst);
    unsafe {
        call.method.release();
        call.payload.release();
        call.caller.release();
        call.origin.release();
        call.traceparent.release();
        call.headers.release();
        call.handles.release();
    }
    let sp = ZStreamParams {
        initial_credit: 8,
        max_frame_size: 4096,
    };
    let res = ZResult::ok(owned_vec_zbytes(sp.to_le_bytes().to_vec()), codec::RAW);
    unsafe { (done.complete)(done.ctx, res) };
}

unsafe extern "C" fn mock_stream_frame(host: *mut c_void, sid: u64, mut frame: ZFrame) {
    let mk = unsafe { &*host.cast::<MockKernel>() };
    let data = unsafe { frame.data.as_slice().to_vec() };
    unsafe { frame.data.release() };
    let item = (sid, frame.kind, frame.code, data);
    mk.stream_frames.lock().unwrap().push(item.clone());
    let _ = mk.frame_notify.send(item);
}

unsafe extern "C" fn mock_log(host: *mut c_void, level: u32, message: ZBytes) {
    let mk = unsafe { &*host.cast::<MockKernel>() };
    let text = String::from_utf8_lossy(unsafe { message.as_slice() }).into_owned();
    mk.logs.lock().unwrap().push((level, text));
}

// ---------------------------------------------------------------------------
// 实例包装器：提供异步调用 ZInstanceVTable 的便捷方法与析构自动 destroy
// ---------------------------------------------------------------------------

struct LoadedProc {
    inst: Option<ZInstance>,
}

#[derive(Debug)]
struct CallOutcome {
    code: u32,
    pad0: u8,
    payload: Vec<u8>,
}

unsafe extern "C" fn oneshot_complete(ctx: *mut c_void, mut raw: ZResult) {
    let tx = unsafe { Box::from_raw(ctx.cast::<oneshot::Sender<CallOutcome>>()) };
    let payload = unsafe { raw.payload.as_slice().to_vec() };
    unsafe {
        raw.payload.release();
        raw.details.release();
        raw.handles.release();
    }
    let _ = tx.send(CallOutcome {
        code: raw.code,
        pad0: raw._pad[0],
        payload,
    });
}

fn make_completion() -> (ZCompletion, oneshot::Receiver<CallOutcome>) {
    let (tx, rx) = oneshot::channel();
    (
        ZCompletion {
            ctx: Box::into_raw(Box::new(tx)).cast::<c_void>(),
            complete: oneshot_complete,
        },
        rx,
    )
}

fn encode_str_list(items: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for s in items {
        out.extend_from_slice(&(s.len() as u32).to_le_bytes());
        out.extend_from_slice(s.as_bytes());
    }
    out
}

impl LoadedProc {
    fn try_load(
        host: &MockHostBox,
        library: &Path,
        permissions_toml: &str,
        options_toml: &str,
    ) -> Result<Self, u32> {
        let vt = loader_vtable_for_test();
        let req = ZLoadRequest {
            size: std::mem::size_of::<ZLoadRequest>(),
            host: host.api_ptr(),
            path: owned_vec_zbytes(library.to_string_lossy().into_owned().into_bytes()),
            config: ZBytes::EMPTY,
            permissions: owned_vec_zbytes(permissions_toml.as_bytes().to_vec()),
            options: owned_vec_zbytes(options_toml.as_bytes().to_vec()),
            upgrade: 0,
            restart: 0,
            _pad: [0; 2],
            max_restarts: 0,
        };
        let mut out = ZInstance {
            this: std::ptr::null_mut(),
            vtable: std::ptr::null(),
        };
        let code = unsafe { (vt.load)(std::ptr::null_mut(), &req, &mut out) };
        if code == status::OK {
            Ok(Self { inst: Some(out) })
        } else {
            Err(code)
        }
    }

    fn pid(&self) -> u32 {
        let inst = self.inst.as_ref().unwrap();
        unsafe { instance_child_pid(inst) }.expect("子进程 PID 应存在")
    }

    async fn init(&self) -> CallOutcome {
        let inst = self.inst.as_ref().unwrap();
        let (done, rx) = make_completion();
        unsafe { ((*inst.vtable).init)(inst.this, ZBytes::EMPTY, done) };
        rx.await.unwrap()
    }

    async fn start(&self) -> CallOutcome {
        let inst = self.inst.as_ref().unwrap();
        let (done, rx) = make_completion();
        unsafe { ((*inst.vtable).start)(inst.this, done) };
        rx.await.unwrap()
    }

    async fn stop(&self) -> CallOutcome {
        let inst = self.inst.as_ref().unwrap();
        let (done, rx) = make_completion();
        unsafe { ((*inst.vtable).stop)(inst.this, done) };
        rx.await.unwrap()
    }

    fn start_invoke_with_origin(
        &self,
        call_id: u64,
        method_name: &str,
        payload: &[u8],
        origin_triples: &[&str],
    ) -> oneshot::Receiver<CallOutcome> {
        let inst = self.inst.as_ref().unwrap();
        let (done, rx) = make_completion();
        let zcall = ZCall {
            call_id,
            method: owned_vec_zbytes(method_name.as_bytes().to_vec()),
            payload: owned_vec_zbytes(payload.to_vec()),
            codec: codec::RAW,
            _pad: [0; 7],
            caller: ZBytes::EMPTY,
            origin: owned_vec_zbytes(encode_str_list(origin_triples)),
            traceparent: ZBytes::EMPTY,
            headers: ZBytes::EMPTY,
            handles: ZBytes::EMPTY,
            deadline_ms: 0,
            object_id: 0,
        };
        unsafe { ((*inst.vtable).invoke)(inst.this, zcall, done) };
        rx
    }

    async fn invoke(&self, call_id: u64, method_name: &str, payload: &[u8]) -> CallOutcome {
        self.start_invoke_with_origin(call_id, method_name, payload, &[])
            .await
            .unwrap()
    }

    async fn open_stream_with_origin(
        &self,
        call_id: u64,
        sid: u64,
        method_name: &str,
        payload: &[u8],
        origin_triples: &[&str],
    ) -> CallOutcome {
        let inst = self.inst.as_ref().unwrap();
        let (done, rx) = make_completion();
        let zcall = ZCall {
            call_id,
            method: owned_vec_zbytes(method_name.as_bytes().to_vec()),
            payload: owned_vec_zbytes(payload.to_vec()),
            codec: codec::RAW,
            _pad: [0; 7],
            caller: ZBytes::EMPTY,
            origin: owned_vec_zbytes(encode_str_list(origin_triples)),
            traceparent: ZBytes::EMPTY,
            headers: ZBytes::EMPTY,
            handles: ZBytes::EMPTY,
            deadline_ms: 0,
            object_id: 0,
        };
        let params = ZStreamParams {
            initial_credit: 8,
            max_frame_size: 4096,
        };
        unsafe { ((*inst.vtable).stream_open)(inst.this, zcall, sid, params, done) };
        rx.await.unwrap()
    }

    fn destroy_now(&mut self) {
        if let Some(inst) = self.inst.take() {
            unsafe { ((*inst.vtable).destroy)(inst.this) };
        }
    }
}

impl Drop for LoadedProc {
    fn drop(&mut self) {
        self.destroy_now();
    }
}

// ---------------------------------------------------------------------------
// 9 项集成测试
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn env_isolation_and_working_directory_and_stderr_capture() {
    // 宿主当前一定存在只读变量 CARGO_PKG_NAME 与 CARGO_MANIFEST_DIR
    assert!(std::env::var("CARGO_PKG_NAME").is_ok());
    assert!(std::env::var("CARGO_MANIFEST_DIR").is_ok());

    let tmp = tempfile::Builder::new().prefix("zpl").tempdir().unwrap();
    let plugin_data = tmp.path().join("data/plugins/test.probe");
    let lib = plugin_cdylib("echo-provider");
    let opts = format!("host_bin = \"{}\"\n", artifacts().probe_bin.display());

    // 1. 不授予任何 env：两个变量在子进程内均不可见，且 cwd == $PLUGIN_DATA
    let host1 = MockHostBox::new("test.probe@1.0.0#7q3kx2ab");
    let perms_none = format!("\"fs.write\" = [\"{}\"]\n", plugin_data.display());
    let mut p1 = LoadedProc::try_load(&host1, &lib, &perms_none, &opts).unwrap();
    assert_eq!(p1.init().await.code, status::OK);

    let res1 = p1
        .invoke(1, "dump-env", b"CARGO_PKG_NAME,CARGO_MANIFEST_DIR,PATH")
        .await;
    assert_eq!(res1.code, status::OK);
    let dump1 = String::from_utf8_lossy(&res1.payload);
    assert!(
        dump1.contains(&format!(
            "cwd={}",
            std::fs::canonicalize(&plugin_data).unwrap().display()
        )) || dump1.contains(&format!("cwd={}", plugin_data.display())),
        "{dump1}"
    );
    assert!(dump1.contains("CARGO_PKG_NAME=<unset>"), "{dump1}");
    assert!(dump1.contains("CARGO_MANIFEST_DIR=<unset>"), "{dump1}");
    assert!(dump1.contains("PATH=<unset>"), "{dump1}");

    // 3. stderr 按行采集转发至 ZHostApi.log
    let emit = p1.invoke(2, "emit-stderr", b"hello-log").await;
    assert_eq!(emit.code, status::OK);
    for _ in 0..40 {
        let has_both = {
            let logs = host1.state.logs.lock().unwrap();
            logs.iter()
                .any(|(_, m)| m.contains("probe-stderr-line-1:hello-log"))
                && logs
                    .iter()
                    .any(|(_, m)| m.contains("probe-stderr-line-2:hello-log"))
        };
        if has_both {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let logs = host1.state.logs.lock().unwrap().clone();
    assert!(
        logs.iter()
            .any(|(_, m)| m.contains("probe-stderr-line-1:hello-log")),
        "{logs:?}"
    );
    assert!(
        logs.iter()
            .any(|(_, m)| m.contains("probe-stderr-line-2:hello-log")),
        "{logs:?}"
    );
    p1.destroy_now();

    // 2. 仅授权 env = ["CARGO_PKG_NAME"]：能读到 CARGO_PKG_NAME，仍读不到 CARGO_MANIFEST_DIR
    let host2 = MockHostBox::new("test.probe@1.0.0#7q3kx2ab");
    let perms_one = format!(
        "\"fs.write\" = [\"{}\"]\nenv = [\"CARGO_PKG_NAME\"]\n",
        plugin_data.display()
    );
    let mut p2 = LoadedProc::try_load(&host2, &lib, &perms_one, &opts).unwrap();
    assert_eq!(p2.init().await.code, status::OK);
    let res2 = p2
        .invoke(1, "dump-env", b"CARGO_PKG_NAME,CARGO_MANIFEST_DIR")
        .await;
    let dump2 = String::from_utf8_lossy(&res2.payload);
    assert!(dump2.contains("CARGO_PKG_NAME=zpf-loader-proc"), "{dump2}");
    assert!(dump2.contains("CARGO_MANIFEST_DIR=<unset>"), "{dump2}");
    p2.destroy_now();
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stdio_and_uds_transport_permissions_and_cleanup() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::Builder::new().prefix("zpu").tempdir().unwrap();
    let data_dir = tmp.path().join("d");
    let plugin_data = data_dir.join("plugins").join("test.echo");
    let perms = format!("\"fs.write\" = [\"{}\"]\n", plugin_data.display());
    let lib = plugin_cdylib("echo-provider");

    // UDS 模式
    let opts_uds = format!(
        "transport = \"uds\"\nhost_bin = \"{}\"\n",
        artifacts().host_bin.display()
    );
    let host = MockHostBox::new("test.echo@1.0.0#7q3kx2ab");
    let mut proc_inst = LoadedProc::try_load(&host, &lib, &perms, &opts_uds).unwrap();

    // 验证 $DATA/run 目录权限 0700，且其中的 .sock 文件权限为 0600
    let run_dir = data_dir.join("run");
    let dir_mode = fs::metadata(&run_dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700, "run 目录权限应为 0700，实际 {dir_mode:o}");

    let socks: Vec<_> = fs::read_dir(&run_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(socks.len(), 1, "应存在唯一的 .sock 文件");
    let sock_mode = fs::metadata(&socks[0]).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        sock_mode, 0o600,
        "sock 文件权限应为 0600，实际 {sock_mode:o}"
    );

    assert_eq!(proc_inst.init().await.code, status::OK);
    assert_eq!(proc_inst.start().await.code, status::OK);
    let echo = proc_inst.invoke(1, "echo", b"via-uds").await;
    assert_eq!(echo.code, status::OK);
    assert_eq!(echo.payload, b"test.echo:via-uds");
    assert_eq!(proc_inst.stop().await.code, status::OK);

    // destroy 后 .sock 文件必须已被清理
    proc_inst.destroy_now();
    assert!(
        !socks[0].exists(),
        "destroy 后 UDS 套接字文件应当已被清理: {}",
        socks[0].display()
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sigkill_crash_completes_inflight_call_and_stream_with_fatal_plugin_fault() {
    let tmp = tempfile::Builder::new().prefix("zpk").tempdir().unwrap();
    let plugin_data = tmp.path().join("data/plugins/test.echo");
    let perms = format!("\"fs.write\" = [\"{}\"]\n", plugin_data.display());
    let opts = format!("host_bin = \"{}\"\n", artifacts().host_bin.display());
    let lib = plugin_cdylib("echo-provider");

    let host = MockHostBox::new("test.echo@1.0.0#7q3kx2ab");
    let mut proc_inst = LoadedProc::try_load(&host, &lib, &perms, &opts).unwrap();
    assert_eq!(proc_inst.init().await.code, status::OK);
    assert_eq!(proc_inst.start().await.code, status::OK);

    // 打开一条双向 echo 流保持活跃
    let open_res = proc_inst
        .open_stream_with_origin(10, 2, "echo", b"", &[])
        .await;
    assert_eq!(open_res.code, status::OK);

    // 发起挂起的 sleep 调用
    let sleep_rx = proc_inst.start_invoke_with_origin(11, "sleep", b"600000", &[]);
    for _ in 0..50 {
        if proc_inst.invoke(12, "started_count", b"").await.payload == b"1" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // 对子进程发送 SIGKILL
    let pid = proc_inst.pid();
    unsafe {
        libc::kill(pid as i32, libc::SIGKILL);
    }

    // 1. 在途一元调用立即返回 fatal = true (_pad[0] == 0) 的 PLUGIN_FAULT
    let outcome = tokio::time::timeout(Duration::from_secs(3), sleep_rx)
        .await
        .expect("SIGKILL 后在途调用未立即唤醒")
        .unwrap();
    assert_eq!(outcome.code, status::PLUGIN_FAULT);
    assert_eq!(outcome.pad0, 0, "崩溃必须是 fatal PluginFault");

    // 2. 在途流收到 ERROR(PLUGIN_FAULT) 终止帧
    let mut rx = host.frame_rx.lock().await;
    let frame = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .expect("SIGKILL 后活跃流未收到错误终止帧")
        .unwrap();
    assert_eq!(frame.0, 2);
    assert_eq!(frame.1, frame_kind::ERROR);
    assert_eq!(frame.2, status::PLUGIN_FAULT);
    drop(rx);

    // 3. 后续新调用也立即返回 PLUGIN_FAULT
    let after = proc_inst.invoke(13, "echo", b"hi").await;
    assert_eq!(after.code, status::PLUGIN_FAULT);

    proc_inst.destroy_now();
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn heartbeat_three_consecutive_timeouts_trigger_fault() {
    let tmp = tempfile::Builder::new().prefix("zphb").tempdir().unwrap();
    let plugin_data = tmp.path().join("data/plugins/test.echo");
    let perms = format!("\"fs.write\" = [\"{}\"]\n", plugin_data.display());
    let opts = format!(
        "host_bin = \"{}\"\nping_interval = \"40ms\"\nping_timeout = \"40ms\"\nping_max_misses = 3\n",
        artifacts().host_bin.display()
    );
    let lib = plugin_cdylib("echo-provider");

    let host = MockHostBox::new("test.echo@1.0.0#7q3kx2ab");
    let mut proc_inst = LoadedProc::try_load(&host, &lib, &perms, &opts).unwrap();
    assert_eq!(proc_inst.init().await.code, status::OK);
    assert_eq!(proc_inst.start().await.code, status::OK);

    let sleep_rx = proc_inst.start_invoke_with_origin(1, "sleep", b"600000", &[]);
    for _ in 0..50 {
        if proc_inst.invoke(2, "started_count", b"").await.payload == b"1" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // 用 SIGSTOP 冻结子进程，使其无法响应 $/ping
    let pid = proc_inst.pid();
    unsafe {
        libc::kill(pid as i32, libc::SIGSTOP);
    }

    let outcome = tokio::time::timeout(Duration::from_secs(3), sleep_rx)
        .await
        .expect("心跳连续 3 次超时后应触发故障")
        .unwrap();
    assert_eq!(outcome.code, status::PLUGIN_FAULT);
    assert_eq!(outcome.pad0, 0);

    proc_inst.destroy_now();
    // 故障回调刚唤醒调用方就立即销毁，返回时子进程也必须已被 wait 回收。
    assert_eq!(
        unsafe { libc::kill(pid as i32, 0) },
        -1,
        "心跳故障后子进程仍存在"
    );
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ESRCH)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oversized_frame_triggers_protocol_fault() {
    let tmp = tempfile::Builder::new().prefix("zpo").tempdir().unwrap();
    let plugin_data = tmp.path().join("data/plugins/test.probe");
    let perms = format!("\"fs.write\" = [\"{}\"]\n", plugin_data.display());
    let opts = format!(
        "host_bin = \"{}\"\nmax_frame_size = \"64KiB\"\n",
        artifacts().probe_bin.display()
    );
    let lib = plugin_cdylib("echo-provider");

    let host = MockHostBox::new("test.probe@1.0.0#7q3kx2ab");
    let mut proc_inst = LoadedProc::try_load(&host, &lib, &perms, &opts).unwrap();
    assert_eq!(proc_inst.init().await.code, status::OK);

    let rx = proc_inst.start_invoke_with_origin(1, "trigger-oversize", b"", &[]);
    let outcome = tokio::time::timeout(Duration::from_secs(3), rx)
        .await
        .expect("超大帧后应立即断开并完成在途调用")
        .unwrap();
    assert_eq!(outcome.code, status::PLUGIN_FAULT);
    assert_eq!(outcome.pad0, 0);

    proc_inst.destroy_now();
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn frozen_child_ignoring_shutdown_and_sigterm_is_reaped_by_sigkill() {
    let tmp = tempfile::Builder::new().prefix("zpz").tempdir().unwrap();
    let plugin_data = tmp.path().join("data/plugins/test.echo");
    let perms = format!("\"fs.write\" = [\"{}\"]\n", plugin_data.display());
    let opts = format!(
        "host_bin = \"{}\"\nshutdown_grace = \"80ms\"\nping_interval = \"0s\"\n",
        artifacts().host_bin.display()
    );
    let lib = plugin_cdylib("echo-provider");

    let host = MockHostBox::new("test.echo@1.0.0#7q3kx2ab");
    let mut proc_inst = LoadedProc::try_load(&host, &lib, &perms, &opts).unwrap();
    let pid = proc_inst.pid();

    // 冻结子进程，使其既不能处理 zpp/shutdown 也不能处理 SIGTERM
    unsafe {
        libc::kill(pid as i32, libc::SIGSTOP);
    }

    proc_inst.destroy_now();

    // 验证子进程已被 SIGKILL + wait 彻底回收（kill(pid, 0) 返回 -1 ESRCH，无僵尸进程）
    let alive = unsafe { libc::kill(pid as i32, 0) };
    assert_eq!(alive, -1, "destroy 返回后子进程不应继续存活或处于僵尸态");
}

#[test]
fn load_time_abi_and_symbol_rejection() {
    let tmp = tempfile::Builder::new().prefix("zpb").tempdir().unwrap();
    let plugin_data = tmp.path().join("data/plugins/test.bad");
    let perms = format!("\"fs.write\" = [\"{}\"]\n", plugin_data.display());
    let opts = format!("host_bin = \"{}\"\n", artifacts().host_bin.display());
    let host = MockHostBox::new("test.bad@1.0.0#7q3kx2ab");

    for bad_crate in ["bad-abi", "no-entry"] {
        let lib = plugin_cdylib(bad_crate);
        let err_code = LoadedProc::try_load(&host, &lib, &perms, &opts)
            .err()
            .expect("非法动态库应当在 load 阶段被拒绝");
        assert_eq!(
            err_code,
            status::INCOMPATIBLE,
            "{bad_crate}，加载日志：{:?}",
            host.state.logs.lock().unwrap()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forged_origin_is_rejected_and_valid_inflight_origin_is_allowed() {
    let tmp = tempfile::Builder::new().prefix("zpfo").tempdir().unwrap();
    let plugin_data = tmp.path().join("data/plugins/test.probe");
    let perms = format!("\"fs.write\" = [\"{}\"]\n", plugin_data.display());
    let opts = format!("host_bin = \"{}\"\n", artifacts().probe_bin.display());
    let lib = plugin_cdylib("echo-provider");

    let host = MockHostBox::new("test.probe@1.0.0#7q3kx2ab");
    let mut proc_inst = LoadedProc::try_load(&host, &lib, &perms, &opts).unwrap();
    assert_eq!(proc_inst.init().await.code, status::OK);

    let pub_fp = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k";
    let origin_a = ["test.caller-a", "1.0.0", pub_fp];
    let origin_stream = ["test.stream-caller", "2.0.0", pub_fp];

    // 1. 无在途入站调用（本次入站 origin 为空）时，子进程伪造非空 origin 发 host/invoke 与 stream/open 均被拒绝
    let forged1 = proc_inst.invoke(1, "outbound-forged-origin", b"").await;
    assert_eq!(
        String::from_utf8_lossy(&forged1.payload),
        format!("err:{}", status::PERMISSION_DENIED)
    );
    let forged_stream = proc_inst
        .invoke(2, "outbound-stream-forged-origin", b"")
        .await;
    assert_eq!(
        String::from_utf8_lossy(&forged_stream.payload),
        format!("err:{}", status::PERMISSION_DENIED)
    );
    assert_eq!(
        host.state.outbound_invokes.load(Ordering::SeqCst),
        0,
        "伪造 origin 不得转发至内核 ZHostApi.invoke"
    );
    assert_eq!(
        host.state.outbound_streams.load(Ordering::SeqCst),
        0,
        "伪造 origin 不得转发至内核 ZHostApi.open_stream"
    );

    // 2. 在途入站调用携带 origin_a 时：
    //    - 子进程发空 origin -> 通过
    let empty_ok = proc_inst
        .start_invoke_with_origin(3, "outbound-empty-origin", b"", &origin_a)
        .await
        .unwrap();
    assert_eq!(empty_ok.payload, b"ok:kernel-ack:empty");

    //    - 子进程原样转发在途 origin_a -> 通过
    let fwd_ok = proc_inst
        .start_invoke_with_origin(4, "outbound-forward-origin", b"", &origin_a)
        .await
        .unwrap();
    assert_eq!(fwd_ok.payload, b"ok:kernel-ack:forward");

    //    - 子进程携带与在途 origin_a 不相等的伪造 origin -> 被拒绝
    let mismatch = proc_inst
        .start_invoke_with_origin(5, "outbound-forged-origin", b"", &origin_a)
        .await
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&mismatch.payload),
        format!("err:{}", status::PERMISSION_DENIED)
    );

    // 3. 记录入站 origin_a 并等该入站调用返回后，在无该 origin 在途时复用旧 origin_a -> 被拒绝！
    let rec = proc_inst
        .start_invoke_with_origin(6, "record-origin", b"", &origin_a)
        .await
        .unwrap();
    assert_eq!(rec.payload, b"recorded");

    let stale_after_invoke = proc_inst.invoke(7, "outbound-stale-origin", b"").await;
    assert_eq!(
        String::from_utf8_lossy(&stale_after_invoke.payload),
        format!("err:{}", status::PERMISSION_DENIED)
    );

    // 4. 入站流携带 origin_stream 期间允许转发，流收到 End 帧结束后再复用 origin_stream -> 被拒绝！
    let s_open = proc_inst
        .open_stream_with_origin(8, 2, "stream-with-origin", b"", &origin_stream)
        .await;
    assert_eq!(s_open.code, status::OK);

    let mut rx = host.frame_rx.lock().await;
    let f_data = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(f_data.3, b"ok:kernel-ack:from-stream");
    let f_end = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(f_end.1, frame_kind::END);
    drop(rx);

    let stale_after_stream = proc_inst.invoke(9, "outbound-stale-origin", b"").await;
    assert_eq!(
        String::from_utf8_lossy(&stale_after_stream.payload),
        format!("err:{}", status::PERMISSION_DENIED)
    );

    proc_inst.destroy_now();
}
