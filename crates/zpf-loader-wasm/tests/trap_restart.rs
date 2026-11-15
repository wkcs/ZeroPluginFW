//! Task C4：guest trap 与重启策略（`never` / `on-failure` / `always`、`max_restarts`、
//! 连续 trap 计数清零与保留、重建 `init` / `start` 故障升级、`pooled` 局部换实例不阻塞健康成员、
//! 并发 trap 额度原子预扣、入站流打开前 trap 的 non-fatal `_pad[0]` 透传及 `classify_reply` 句柄回收）。

use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::Duration;

use tempfile::TempDir;
use zpf_abi::{
    codec, frame_kind, status, ZBytes, ZCall, ZCompletion, ZFrame, ZHostApi, ZInstance,
    ZLoadRequest, ZLoaderVTable, ZResult,
};
use zpf_loader_wasm::{GuestOutcome, RawInbound, TestInstance};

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

fn permissions_for(temp: &TempDir, name: &str) -> String {
    let pd = temp.path().join(format!(".zpf/plugins/{name}"));
    format!("\"fs.write\" = [{:?}]\n", pd.display().to_string())
}

fn text(outcome: &GuestOutcome) -> String {
    String::from_utf8_lossy(&outcome.payload).into_owned()
}

fn inbound(call_id: u64, method: &str, payload: &[u8], deadline_ms: u64) -> RawInbound {
    RawInbound {
        call_id,
        object_id: 0,
        method: method.to_string(),
        payload: payload.to_vec(),
        codec: codec::RAW,
        caller: Vec::new(),
        origin: Vec::new(),
        traceparent: Vec::new(),
        headers: Vec::new(),
        handles: Vec::new(),
        deadline_ms,
    }
}

fn owned_zbytes(bytes: &[u8]) -> ZBytes {
    if bytes.is_empty() {
        return ZBytes::EMPTY;
    }
    let boxed = bytes.to_vec().into_boxed_slice();
    let len = boxed.len();
    let ptr = boxed.as_ptr();
    unsafe extern "C" fn release(owner: *mut c_void) {
        drop(unsafe { Box::from_raw(owner.cast::<Box<[u8]>>()) });
    }
    ZBytes {
        ptr,
        len,
        owner: Box::into_raw(Box::new(boxed)).cast(),
        release: Some(release),
    }
}

unsafe fn slice_of(bytes: &ZBytes) -> &[u8] {
    if bytes.len == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(bytes.ptr, bytes.len) }
    }
}

unsafe fn release_call(call: &mut ZCall) {
    unsafe {
        call.method.release();
        call.payload.release();
        call.caller.release();
        call.origin.release();
        call.traceparent.release();
        call.headers.release();
        call.handles.release();
    }
}

struct PendingCompletion {
    done: ZCompletion,
}

// SAFETY: `ZCompletion` 按 ABI 约定可在任意线程完成一次。
unsafe impl Send for PendingCompletion {}

#[derive(Default)]
struct ParkState {
    pending: HashMap<String, PendingCompletion>,
    enter_counts: HashMap<String, usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RecordedStreamFrame {
    sid: u64,
    kind: u32,
    code: u32,
    retryable: bool,
    data: Vec<u8>,
}

#[derive(Default)]
struct FakeHostHub {
    state: Mutex<ParkState>,
    cv: Condvar,
    logs: Mutex<Vec<(u32, String)>>,
    released_handles: Mutex<Vec<u64>>,
    slot1_reacquired_handles: Mutex<HashSet<u64>>,
    wrongly_deleted_slot1_handles: Mutex<Vec<u64>>,
    released_before_rebuild_init: Mutex<Option<Vec<u64>>>,
    register_seq: AtomicUsize,
    frames: Mutex<Vec<RecordedStreamFrame>>,
}

impl FakeHostHub {
    fn wait_entered(&self, tag: &str, timeout: Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if guard.pending.contains_key(tag) {
                return true;
            }
            let now = std::time::Instant::now();
            if now >= deadline {
                return false;
            }
            let (next, _) = self
                .cv
                .wait_timeout(guard, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            guard = next;
        }
    }

    fn release_one(&self, tag: &str, reply: &[u8]) -> bool {
        let pending = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let Some(item) = guard.pending.remove(tag) else {
                return false;
            };
            item
        };
        self.cv.notify_all();
        let res = ZResult::ok(ZBytes::borrowed(reply), codec::RAW);
        unsafe { (pending.done.complete)(pending.done.ctx, res) };
        true
    }

    fn release_all_remaining(&self) {
        let items: Vec<_> = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.pending.drain().collect()
        };
        self.cv.notify_all();
        for (_, item) in items {
            let res = ZResult::ok(ZBytes::borrowed(b"cleanup"), codec::RAW);
            unsafe { (item.done.complete)(item.done.ctx, res) };
        }
    }

    fn enter_count(&self, tag: &str) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .enter_counts
            .get(tag)
            .copied()
            .unwrap_or(0)
    }

    fn logs(&self) -> Vec<(u32, String)> {
        self.logs.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn released_handles(&self) -> Vec<u64> {
        self.released_handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn wrongly_deleted_slot1_handles(&self) -> Vec<u64> {
        self.wrongly_deleted_slot1_handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn released_before_rebuild_init(&self) -> Option<Vec<u64>> {
        self.released_before_rebuild_init
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn wait_stream_frames(
        &self,
        sid: u64,
        min_count: usize,
        timeout: Duration,
    ) -> Vec<RecordedStreamFrame> {
        let deadline = std::time::Instant::now() + timeout;
        let mut guard = self.frames.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            let matched: Vec<_> = guard.iter().filter(|f| f.sid == sid).cloned().collect();
            if matched.len() >= min_count {
                return matched;
            }
            let now = std::time::Instant::now();
            if now >= deadline {
                return matched;
            }
            let (next, _) = self
                .cv
                .wait_timeout(guard, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            guard = next;
        }
    }
}

unsafe extern "C" fn fake_register(
    host: *mut c_void,
    mut iface: ZBytes,
    mut attrs: ZBytes,
) -> ZResult {
    unsafe {
        iface.release();
        attrs.release();
    }
    let id = if host.is_null() {
        1u64
    } else {
        let hub = unsafe { &*host.cast::<FakeHostHub>() };
        (hub.register_seq.fetch_add(1, Ordering::SeqCst) + 1) as u64
    };
    ZResult::ok(owned_zbytes(&id.to_le_bytes()), codec::RAW)
}

unsafe extern "C" fn fake_u64_ok(_host: *mut c_void, _v: u64) -> ZResult {
    ZResult::ok(owned_zbytes(&9u64.to_le_bytes()), codec::RAW)
}

unsafe extern "C" fn fake_lookup_one(
    _host: *mut c_void,
    mut req: ZBytes,
    mut sel: ZBytes,
    _mode: u8,
) -> ZResult {
    unsafe {
        req.release();
        sel.release();
    }
    ZResult::ok(owned_zbytes(&42u64.to_le_bytes()), codec::RAW)
}

unsafe extern "C" fn fake_lookup_all(
    _host: *mut c_void,
    mut req: ZBytes,
    mut sel: ZBytes,
) -> ZResult {
    unsafe {
        req.release();
        sel.release();
    }
    ZResult::ok(ZBytes::EMPTY, codec::RAW)
}

unsafe extern "C" fn fake_invoke(
    host: *mut c_void,
    _handle: u64,
    mut call: ZCall,
    done: ZCompletion,
) {
    let method = String::from_utf8_lossy(unsafe { slice_of(&call.method) }).into_owned();
    let payload = String::from_utf8_lossy(unsafe { slice_of(&call.payload) }).into_owned();
    let raw_handles = unsafe { slice_of(&call.handles) }.to_vec();
    unsafe { release_call(&mut call) };

    if (method == "forward-own" || method == "forward-own-err" || method == "forward-own-then-spin")
        && !host.is_null()
    {
        let hub = unsafe { &*host.cast::<FakeHostHub>() };
        // 模拟内核 pass_handles 已将这批 own 句柄转给下游，且下游已将其转回本插件健康槽位 1 持有
        let mut reacquired = hub
            .slot1_reacquired_handles
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for chunk in raw_handles.chunks_exact(8) {
            let h = u64::from_le_bytes(chunk.try_into().unwrap());
            if h & (1u64 << 63) == 0 {
                reacquired.insert(h);
            }
        }
        drop(reacquired);
        let res = if method == "forward-own-err" {
            ZResult::err(
                status::INVALID_ARGUMENT,
                false,
                ZBytes::borrowed(b"downstream business error after taking own"),
            )
        } else {
            ZResult::ok(ZBytes::EMPTY, codec::RAW)
        };
        unsafe { (done.complete)(done.ctx, res) };
        return;
    }

    if method == "park" && !host.is_null() {
        let hub = unsafe { &*host.cast::<FakeHostHub>() };
        let tag = payload.split(':').next().unwrap_or(&payload).to_string();
        if tag == "rebuild-init" {
            let snap = hub.released_handles();
            *hub.released_before_rebuild_init
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(snap);
        }
        {
            let mut guard = hub.state.lock().unwrap_or_else(|e| e.into_inner());
            *guard.enter_counts.entry(tag.clone()).or_insert(0) += 1;
            guard.pending.insert(tag, PendingCompletion { done });
        }
        hub.cv.notify_all();
        return;
    }

    let res = ZResult::ok(ZBytes::EMPTY, codec::RAW);
    unsafe { (done.complete)(done.ctx, res) };
}

unsafe extern "C" fn fake_cancel(_host: *mut c_void, _call_id: u64) {}

unsafe extern "C" fn fake_open_stream(
    _host: *mut c_void,
    _handle: u64,
    mut call: ZCall,
    _sid: u64,
    done: ZCompletion,
) {
    unsafe { release_call(&mut call) };
    let res = ZResult::err(status::UNAVAILABLE, true, ZBytes::EMPTY);
    unsafe { (done.complete)(done.ctx, res) };
}

unsafe extern "C" fn fake_stream_frame(host: *mut c_void, sid: u64, mut frame: ZFrame) {
    let data = unsafe { slice_of(&frame.data) }.to_vec();
    let kind = frame.kind;
    let code = frame.code;
    let retryable = frame.retryable != 0;
    unsafe { frame.data.release() };
    if !host.is_null() {
        let hub = unsafe { &*host.cast::<FakeHostHub>() };
        hub.frames
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(RecordedStreamFrame {
                sid,
                kind,
                code,
                retryable,
                data,
            });
        hub.cv.notify_all();
    }
}

unsafe extern "C" fn fake_stream_grant(_host: *mut c_void, _sid: u64, _credit: u32) {}

unsafe extern "C" fn fake_release(host: *mut c_void, h: u64) -> ZResult {
    // 42 为 fake_lookup_one 发放的探测句柄，不混入业务应答句柄统计
    if !host.is_null() && h != 42 {
        let hub = unsafe { &*host.cast::<FakeHostHub>() };
        if hub
            .slot1_reacquired_handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&h)
        {
            hub.wrongly_deleted_slot1_handles
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(h);
        }
        hub.released_handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(h);
    }
    ZResult::ok(ZBytes::EMPTY, codec::RAW)
}

unsafe extern "C" fn fake_log(host: *mut c_void, level: u32, mut msg: ZBytes) {
    let text = String::from_utf8_lossy(unsafe { slice_of(&msg) }).into_owned();
    unsafe { msg.release() };
    if !host.is_null() {
        let hub = unsafe { &*host.cast::<FakeHostHub>() };
        hub.logs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((level, text));
    }
}

unsafe extern "C" fn noop_register_loader(
    _host: *mut c_void,
    mut kind: ZBytes,
    _this: *mut c_void,
    _vtable: *const ZLoaderVTable,
) -> ZResult {
    unsafe { kind.release() };
    ZResult::ok(ZBytes::EMPTY, codec::RAW)
}

unsafe extern "C" fn fake_unregister(_host: *mut c_void, _h: u64) -> ZResult {
    ZResult::ok(ZBytes::EMPTY, codec::RAW)
}

fn make_host_api(hub: &FakeHostHub) -> ZHostApi {
    ZHostApi {
        size: size_of::<ZHostApi>(),
        host: std::ptr::from_ref(hub).cast_mut().cast(),
        plugin_id: ZBytes::EMPTY,
        worker_threads: 0,
        _pad: 0,
        register: fake_register,
        register_anonymous: fake_u64_ok,
        lookup_one: fake_lookup_one,
        lookup_all: fake_lookup_all,
        invoke: fake_invoke,
        cancel: fake_cancel,
        open_stream: fake_open_stream,
        stream_frame: fake_stream_frame,
        stream_grant: fake_stream_grant,
        release_handle: fake_release,
        log: fake_log,
        register_loader: noop_register_loader,
        unregister: fake_unregister,
    }
}

struct RawVtableResult {
    code: u32,
    retryable: bool,
    pad: [u8; 2],
    message: String,
}

struct VtableLoaded {
    loader_inst: ZInstance,
    guest_inst: ZInstance,
}

impl VtableLoaded {
    fn init_and_start(&self) {
        for step in ["init", "start"] {
            let (tx, rx) = std::sync::mpsc::channel::<u32>();
            unsafe extern "C" fn complete(ctx: *mut c_void, mut res: ZResult) {
                let tx = unsafe { Box::from_raw(ctx.cast::<std::sync::mpsc::Sender<u32>>()) };
                let code = res.code;
                unsafe {
                    res.payload.release();
                    res.details.release();
                    res.handles.release();
                }
                let _ = tx.send(code);
            }
            let done = ZCompletion {
                ctx: Box::into_raw(Box::new(tx)).cast(),
                complete,
            };
            if step == "init" {
                unsafe {
                    ((*self.guest_inst.vtable).init)(self.guest_inst.this, ZBytes::EMPTY, done)
                };
            } else {
                unsafe { ((*self.guest_inst.vtable).start)(self.guest_inst.this, done) };
            }
            assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), status::OK);
        }
    }

    fn invoke_raw_result(&self, call_id: u64, method: &str, payload: &[u8]) -> RawVtableResult {
        unsafe extern "C" fn complete(ctx: *mut c_void, mut result: ZResult) {
            let tx =
                unsafe { Box::from_raw(ctx.cast::<std::sync::mpsc::Sender<RawVtableResult>>()) };
            let msg = String::from_utf8_lossy(unsafe { slice_of(&result.payload) }).into_owned();
            let out = RawVtableResult {
                code: result.code,
                retryable: result.retryable != 0,
                pad: result._pad,
                message: msg,
            };
            unsafe {
                result.payload.release();
                result.details.release();
                result.handles.release();
            }
            let _ = tx.send(out);
        }

        let (tx, rx) = std::sync::mpsc::channel();
        let done = ZCompletion {
            ctx: Box::into_raw(Box::new(tx)).cast(),
            complete,
        };
        let call = ZCall {
            call_id,
            method: owned_zbytes(method.as_bytes()),
            payload: owned_zbytes(payload),
            codec: codec::RAW,
            _pad: [0; 7],
            caller: ZBytes::EMPTY,
            origin: ZBytes::EMPTY,
            traceparent: ZBytes::EMPTY,
            headers: ZBytes::EMPTY,
            handles: ZBytes::EMPTY,
            deadline_ms: 0,
            object_id: 0,
        };
        unsafe { ((*self.guest_inst.vtable).invoke)(self.guest_inst.this, call, done) };
        rx.recv_timeout(Duration::from_secs(5))
            .expect("虚表 invoke 应在超时内完成")
    }
}

impl Drop for VtableLoaded {
    fn drop(&mut self) {
        if !self.guest_inst.vtable.is_null() {
            unsafe { ((*self.guest_inst.vtable).destroy)(self.guest_inst.this) };
            self.guest_inst.vtable = std::ptr::null();
        }
        if !self.loader_inst.vtable.is_null() {
            unsafe { ((*self.loader_inst.vtable).destroy)(self.loader_inst.this) };
            self.loader_inst.vtable = std::ptr::null();
        }
    }
}

fn load_via_vtable(
    wasm: &Path,
    permissions: &[u8],
    options: &[u8],
    upgrade: u8,
    restart: u8,
    max_restarts: u32,
    guest_api: &ZHostApi,
) -> Result<VtableLoaded, u32> {
    struct LoaderReg {
        loader: Option<(usize, *const ZLoaderVTable)>,
    }

    unsafe extern "C" fn capture_register_loader(
        host: *mut c_void,
        mut kind: ZBytes,
        this: *mut c_void,
        vtable: *const ZLoaderVTable,
    ) -> ZResult {
        unsafe { kind.release() };
        let cap = unsafe { &mut *host.cast::<LoaderReg>() };
        cap.loader = Some((this as usize, vtable));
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

    let mut reg = LoaderReg { loader: None };
    let loader_api = ZHostApi {
        size: size_of::<ZHostApi>(),
        host: std::ptr::from_mut(&mut reg).cast(),
        plugin_id: ZBytes::EMPTY,
        worker_threads: 0,
        _pad: 0,
        register: fake_register,
        register_anonymous: fake_u64_ok,
        lookup_one: fake_lookup_one,
        lookup_all: fake_lookup_all,
        invoke: fake_invoke,
        cancel: fake_cancel,
        open_stream: fake_open_stream,
        stream_frame: fake_stream_frame,
        stream_grant: fake_stream_grant,
        release_handle: fake_release,
        log: fake_log,
        register_loader: capture_register_loader,
        unregister: fake_unregister,
    };

    let entry = &zpf_loader_wasm::PLUGIN.entry;
    let mut loader_inst = ZInstance {
        this: std::ptr::null_mut(),
        vtable: std::ptr::null(),
    };
    assert_eq!(
        unsafe { (entry.create)(&loader_api, &mut loader_inst) },
        status::OK
    );

    let (tx, rx) = std::sync::mpsc::channel::<u32>();
    let done = ZCompletion {
        ctx: Box::into_raw(Box::new(tx)).cast(),
        complete: complete_init,
    };
    unsafe { ((*loader_inst.vtable).init)(loader_inst.this, ZBytes::EMPTY, done) };
    assert_eq!(rx.recv().expect("加载器 init 完成"), status::OK);

    let (loader_this, loader_vtable) = reg.loader.expect("加载器应已调用 register_loader");
    let path_str = wasm.to_str().expect("wasm 路径应为 UTF-8");
    let req = ZLoadRequest {
        size: size_of::<ZLoadRequest>(),
        host: guest_api,
        path: owned_zbytes(path_str.as_bytes()),
        config: ZBytes::EMPTY,
        permissions: owned_zbytes(permissions),
        options: owned_zbytes(options),
        upgrade,
        restart,
        _pad: [0; 2],
        max_restarts,
    };
    let mut guest_inst = ZInstance {
        this: std::ptr::null_mut(),
        vtable: std::ptr::null(),
    };
    let code =
        unsafe { ((*loader_vtable).load)(loader_this as *mut c_void, &req, &mut guest_inst) };
    if code == status::OK {
        Ok(VtableLoaded {
            loader_inst,
            guest_inst,
        })
    } else {
        unsafe { ((*loader_inst.vtable).destroy)(loader_inst.this) };
        Err(code)
    }
}

fn init_and_start(inst: &TestInstance, config: &[u8]) {
    assert_eq!(
        inst.begin_init_with(config)
            .recv_timeout(Duration::from_secs(5))
            .expect("init 完成"),
        status::OK
    );
    assert_eq!(
        inst.begin_start()
            .recv_timeout(Duration::from_secs(5))
            .expect("start 完成"),
        status::OK
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn always_and_on_failure_share_trap_budget_and_max_restarts_zero_never_rebuilds() {
    let wasm = probe_wasm();
    let temp = TempDir::new().unwrap();
    let hub = FakeHostHub::default();
    let api = make_host_api(&hub);

    // 1. 未知的 restart 编码（如 3）经 ZLoaderVTable.load 应被拒绝并返回 INVALID_ARGUMENT
    let perms_bad = permissions_for(&temp, "bad-restart");
    match load_via_vtable(&wasm, perms_bad.as_bytes(), b"", 0, 3, 1, &api) {
        Ok(_) => panic!("未知的 restart 编码必须装入失败"),
        Err(code) => assert_eq!(code, status::INVALID_ARGUMENT),
    }

    // 2. restart = 2（always）、max_restarts = 1：经真实虚表验证第一次 trap 返回 _pad[0] == 1，第二次 _pad[0] == 0
    let perms_always = permissions_for(&temp, "always-1");
    let loaded = load_via_vtable(&wasm, perms_always.as_bytes(), b"", 0, 2, 1, &api)
        .expect("restart = always 装入成功");
    loaded.init_and_start();

    let first = loaded.invoke_raw_result(1, "trap", b"");
    assert_eq!(first.code, status::PLUGIN_FAULT);
    assert!(first.retryable);
    assert_eq!(
        first.pad,
        [1, 0],
        "已成功换实例的 trap 必须将 ZResult._pad[0] 置为 1: {}",
        first.message
    );
    assert!(first.message.contains("trap"), "{}", first.message);

    let second = loaded.invoke_raw_result(2, "trap", b"");
    assert_eq!(second.code, status::PLUGIN_FAULT);
    assert!(second.retryable);
    assert_eq!(
        second.pad,
        [0, 0],
        "达到 max_restarts 上限后的 trap 必须保持 ZResult._pad[0] == 0: {}",
        second.message
    );
    drop(loaded);

    // 3. restart = 1（on-failure）、max_restarts = 0：一次都不换，第一次 trap 即 fatal
    let perms_zero = permissions_for(&temp, "on-failure-0");
    let inst_zero = TestInstance::open_with_lifecycle(
        &wasm,
        perms_zero.as_bytes(),
        b"",
        0,
        1,
        0,
        None,
        Some(&api),
    )
    .await
    .expect("装入 on-failure + max_restarts=0");
    init_and_start(&inst_zero, b"");

    let out_zero = inst_zero
        .invoke_raw(inbound(1, "trap", b"", 0))
        .recv_timeout(Duration::from_secs(5))
        .unwrap();
    assert_eq!(out_zero.code, status::PLUGIN_FAULT);
    assert!(
        out_zero.fatal,
        "max_restarts = 0 时第一次 trap 必须是 fatal"
    );
    inst_zero.destroy();

    // 4. restart = 0（never）、max_restarts = 5：忽略正数 max_restarts，第一次 trap 即 fatal
    let perms_never = permissions_for(&temp, "never-5");
    let inst_never = TestInstance::open_with_lifecycle(
        &wasm,
        perms_never.as_bytes(),
        b"",
        0,
        0,
        5,
        None,
        Some(&api),
    )
    .await
    .expect("装入 never + max_restarts=5");
    init_and_start(&inst_never, b"");

    let out_never = inst_never
        .invoke_raw(inbound(1, "trap", b"", 0))
        .recv_timeout(Duration::from_secs(5))
        .unwrap();
    assert_eq!(out_never.code, status::PLUGIN_FAULT);
    assert!(out_never.fatal, "restart = never 第一次 trap 必须是 fatal");
    inst_never.destroy();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn epoch_and_fuel_rebuilds_neither_increment_nor_reset_consecutive_trap_count() {
    let wasm = probe_wasm();
    let temp = TempDir::new().unwrap();

    // 1. epoch 打断既不增加连续 trap 计数，也不清零已有的连续 trap 计数
    {
        let perms = permissions_for(&temp, "epoch-preserve");
        let hub = FakeHostHub::default();
        let api = make_host_api(&hub);
        let inst = TestInstance::open_with_lifecycle(
            &wasm,
            perms.as_bytes(),
            b"",
            0,
            1,
            1,
            None,
            Some(&api),
        )
        .await
        .expect("装入 epoch 测试实例");
        init_and_start(&inst, b"");

        // 先触发两次 epoch 打断：计数保持为 0，不消耗 max_restarts = 1 额度
        for call_id in [1u64, 2] {
            let pre_epoch = inst
                .invoke_raw(inbound(call_id, "spin", b"", 25))
                .recv_timeout(Duration::from_secs(5))
                .unwrap();
            assert_eq!(pre_epoch.code, status::DEADLINE_EXCEEDED);
            assert!(!pre_epoch.fatal);
        }

        // 第一次普通 trap：计数从 0 变为 1，重建成功返回 non-fatal PluginFault
        let trap1 = inst
            .invoke_raw(inbound(3, "trap", b"", 0))
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        assert_eq!(trap1.code, status::PLUGIN_FAULT);
        assert!(!trap1.fatal, "epoch 不应消耗重启额度: {}", text(&trap1));
        assert!(text(&trap1).contains("trap"));

        // 紧接着触发 epoch 打断换实例：绝不能将连续 trap 计数 1 清零
        let mid_epoch = inst
            .invoke_raw(inbound(4, "spin", b"", 25))
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        assert_eq!(mid_epoch.code, status::DEADLINE_EXCEEDED);

        // 第二次普通 trap：因计数仍为 1 >= max_restarts(1)，立即返回 fatal PluginFault
        let trap2 = inst
            .invoke_raw(inbound(5, "trap", b"", 0))
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        assert_eq!(trap2.code, status::PLUGIN_FAULT);
        assert!(
            trap2.fatal,
            "epoch 换实例绝不能清零连续 trap 计数，第二次 trap 必须为 fatal: {}",
            text(&trap2)
        );
        inst.destroy();
    }

    // 2. fuel 耗尽既不增加连续 trap 计数，也不清零已有的连续 trap 计数
    {
        let perms = permissions_for(&temp, "fuel-preserve");
        let hub = FakeHostHub::default();
        let api = make_host_api(&hub);
        let inst = TestInstance::open_with_lifecycle(
            &wasm,
            perms.as_bytes(),
            b"fuel = 200000\n",
            0,
            1,
            1,
            None,
            Some(&api),
        )
        .await
        .expect("装入 fuel 测试实例");
        init_and_start(&inst, b"");

        for call_id in [10u64, 11] {
            let pre_fuel = inst
                .invoke_raw(inbound(call_id, "spin", b"", 0))
                .recv_timeout(Duration::from_secs(5))
                .unwrap();
            assert_eq!(pre_fuel.code, status::RESOURCE_EXHAUSTED);
            assert!(!pre_fuel.fatal);
        }

        let trap1 = inst
            .invoke_raw(inbound(12, "trap", b"", 0))
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        assert_eq!(trap1.code, status::PLUGIN_FAULT);
        assert!(!trap1.fatal, "fuel 不应消耗重启额度: {}", text(&trap1));
        assert!(text(&trap1).contains("trap"));

        let mid_fuel = inst
            .invoke_raw(inbound(13, "spin", b"", 0))
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        assert_eq!(mid_fuel.code, status::RESOURCE_EXHAUSTED);

        let trap2 = inst
            .invoke_raw(inbound(14, "trap", b"", 0))
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        assert_eq!(trap2.code, status::PLUGIN_FAULT);
        assert!(
            trap2.fatal,
            "fuel 换实例绝不能清零连续 trap 计数，第二次 trap 必须为 fatal: {}",
            text(&trap2)
        );
        inst.destroy();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rebuild_init_or_start_failure_turns_trap_into_fatal_fault_and_never_calls_export_state() {
    let wasm = probe_wasm();
    let temp = TempDir::new().unwrap();

    for mode in ["fail-init", "trap-init", "fail-start", "trap-start"] {
        let perms = permissions_for(&temp, &format!("rebuild-{mode}"));
        let hub = FakeHostHub::default();
        let api = make_host_api(&hub);
        // max_restarts = 3 额度充足，但只要换实例生命周期失败就必须视为额度耗尽并返回 fatal
        let inst = TestInstance::open_with_lifecycle(
            &wasm,
            perms.as_bytes(),
            b"",
            0,
            1,
            3,
            None,
            Some(&api),
        )
        .await
        .expect("装入实例");
        init_and_start(&inst, b"cfg");

        // 先做一次健康的 trap 重建，验证正常重建也绝不调用 export-state
        let ok_rebuild = inst
            .invoke_raw(inbound(1, "trap", b"", 0))
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        assert_eq!(ok_rebuild.code, status::PLUGIN_FAULT);
        assert!(!ok_rebuild.fatal, "mode={mode}: 首次健康重建应为 non-fatal");

        // 武装下次换实例的 init/start 故障
        let armed = inst
            .invoke_raw(inbound(2, "arm-rebuild-fault", mode.as_bytes(), 0))
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        assert_eq!(armed.code, status::OK);

        let failed_rebuild = inst
            .invoke_raw(inbound(3, "trap", b"", 0))
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        assert_eq!(failed_rebuild.code, status::PLUGIN_FAULT);
        assert!(
            failed_rebuild.fatal,
            "mode={mode}: 换实例生命周期失败必须返回 fatal PluginFault: {}",
            text(&failed_rebuild)
        );

        let after_pool_failed = inst
            .invoke_raw(inbound(4, "echo", b"hi", 0))
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        assert_eq!(after_pool_failed.code, status::PLUGIN_FAULT);
        assert!(after_pool_failed.fatal);

        let logs = hub.logs();
        assert!(
            logs.iter()
                .all(|(_, msg)| msg != "probe-export-state-called"),
            "mode={mode}: trap 后绝对禁止调用 export-state，实际日志: {logs:?}"
        );

        inst.destroy();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pooled_local_slot_rebuild_does_not_block_healthy_slot_and_concurrent_traps_atomically_reserve_budget(
) {
    let wasm = probe_wasm();
    let temp = TempDir::new().unwrap();
    let opts = b"concurrency = \"pooled\"\npool_size = 2\n";

    // 子场景 A：槽位 0 trap 后挂起在重建 init 门控期间，另一笔 echo 立即落到健康槽位 1 成功返回
    {
        let perms = permissions_for(&temp, "pooled-nonblocking");
        let hub = FakeHostHub::default();
        let api = make_host_api(&hub);
        let inst = TestInstance::open_with_lifecycle(
            &wasm,
            perms.as_bytes(),
            opts,
            0,
            1,
            2,
            None,
            Some(&api),
        )
        .await
        .expect("装入 pooled(2) 实例");
        init_and_start(&inst, b"pool-cfg");

        let arm = inst
            .invoke_raw(inbound(1, "arm-rebuild-fault", b"park-init", 0))
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        assert_eq!(arm.code, status::OK);

        // 槽位 0 触发 trap，随后新实例在 init 中挂起在 "rebuild-init" 门控
        let slot0_trap_rx = inst.invoke_raw(inbound(2, "trap", b"", 0));
        assert!(
            hub.wait_entered("rebuild-init", Duration::from_secs(5)),
            "槽位 0 重建 init 应当进入宿主门控挂起"
        );
        assert!(
            slot0_trap_rx.try_recv().is_err(),
            "门控放行前槽位 0 重建尚未完成"
        );

        // 在槽位 0 仍在重建、尚未完成的同一时刻，发起 echo 与 slot-ping：必须无需等待槽位 0 直接在槽位 1 成功返回！
        let healthy_echo = inst
            .invoke_raw(inbound(3, "echo", b"from-healthy-slot1", 0))
            .recv_timeout(Duration::from_secs(2))
            .expect("健康槽位 1 不应被槽位 0 的重建锁阻塞");
        assert_eq!(healthy_echo.code, status::OK);
        assert_eq!(healthy_echo.payload, b"from-healthy-slot1");

        let healthy_ping = inst
            .invoke_raw(inbound(4, "slot-ping", b"live", 0))
            .recv_timeout(Duration::from_secs(2))
            .expect("健康槽位 1 仍可立即响应");
        assert_eq!(healthy_ping.code, status::OK);
        assert!(text(&healthy_ping).contains("started=true;config=pool-cfg;tag=live"));

        // 放开槽位 0 的重建门控，槽位 0 重建完成并返回 non-fatal PluginFault
        assert!(hub.release_one("rebuild-init", b"go"));
        let slot0_trap_out = slot0_trap_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("门控放行后槽位 0 重建完成");
        assert_eq!(slot0_trap_out.code, status::PLUGIN_FAULT);
        assert!(!slot0_trap_out.fatal, "{}", text(&slot0_trap_out));
        assert!(text(&slot0_trap_out).contains("trap"));

        // 清理门控后两槽位均可并发服务
        let clr = inst
            .invoke_raw(inbound(5, "arm-rebuild-fault", b"clear", 0))
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        assert_eq!(clr.code, status::OK);

        hub.release_all_remaining();
        inst.destroy();
    }

    // 子场景 B：max_restarts = 1 时两个槽位并发 trap，必须原子预扣那唯一 1 次额度，绝不能双双重建 2 次
    {
        let perms = permissions_for(&temp, "pooled-atomic-budget");
        let hub = FakeHostHub::default();
        let api = make_host_api(&hub);
        let inst = TestInstance::open_with_lifecycle(
            &wasm,
            perms.as_bytes(),
            opts,
            0,
            1,
            1,
            None,
            Some(&api),
        )
        .await
        .expect("装入 pooled(2) max_restarts=1 实例");
        init_and_start(&inst, b"atomic-cfg");

        let arm = inst
            .invoke_raw(inbound(10, "arm-rebuild-fault", b"park-init", 0))
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        assert_eq!(arm.code, status::OK);

        // 槽位 0 先 trap 并卡在异步重建 init（若未在异步重建前原子预扣，此时计数仍为 0！）
        let trap0_rx = inst.invoke_raw(inbound(11, "trap", b"", 0));
        assert!(hub.wait_entered("rebuild-init", Duration::from_secs(5)));

        // 在槽位 0 尚未完成异步重建的窗口内，槽位 1 也触发 trap：
        // 因为唯一 1 次额度已被槽位 0 原子预扣，槽位 1 必须立即预扣失败并返回 fatal PluginFault，绝不发起第 2 次重建！
        let trap1_out = inst
            .invoke_raw(inbound(12, "trap", b"", 0))
            .recv_timeout(Duration::from_secs(2))
            .expect("槽位 1 预扣失败应立即返回，不应进入第二次 park-init 挂起");
        assert_eq!(trap1_out.code, status::PLUGIN_FAULT);
        assert!(
            trap1_out.fatal,
            "并发第二个 trap 超出 max_restarts=1 必须立即返回 fatal: {}",
            text(&trap1_out)
        );
        assert_eq!(
            hub.enter_count("rebuild-init"),
            1,
            "max_restarts = 1 下绝不能有第 2 个槽位进入重建 init"
        );

        assert!(hub.release_one("rebuild-init", b"done"));
        let trap0_out = trap0_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("槽位 0 结束");
        assert_eq!(trap0_out.code, status::PLUGIN_FAULT);
        assert_eq!(hub.enter_count("rebuild-init"), 1);

        hub.release_all_remaining();
        inst.destroy();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inbound_stream_trap_before_accept_propagates_nonfatal_pad_and_stream_open_resets_count() {
    let wasm = probe_wasm();
    let temp = TempDir::new().unwrap();

    // 1. handle-stream 在 accept_ok 前发生 trap：通过 PendingDone::reject 传递 non-fatal / fatal 标记
    {
        let perms = permissions_for(&temp, "stream-trap-open");
        let hub = FakeHostHub::default();
        let api = make_host_api(&hub);
        let inst = TestInstance::open_with_lifecycle(
            &wasm,
            perms.as_bytes(),
            b"",
            0,
            1,
            1,
            None,
            Some(&api),
        )
        .await
        .expect("装入实例");
        init_and_start(&inst, b"");

        let s1 = inst
            .begin_stream(1, 2, "stream-trap-open", b"", 4, 4096)
            .recv_timeout(Duration::from_secs(5))
            .expect("第一次流打开前 trap 完成");
        assert_eq!(s1.code, status::PLUGIN_FAULT);
        assert!(s1.retryable);
        assert!(
            !s1.fatal,
            "流打开前首次 trap 已成功换实例，PendingDone::reject 必须置 _pad[0] = 1（non-fatal）: {}",
            text(&s1)
        );
        assert!(text(&s1).contains("trap"));

        let s2 = inst
            .begin_stream(2, 4, "stream-trap-open", b"", 4, 4096)
            .recv_timeout(Duration::from_secs(5))
            .expect("第二次流打开前 trap 完成");
        assert_eq!(s2.code, status::PLUGIN_FAULT);
        assert!(
            s2.fatal,
            "连续第二次流打开前 trap 达到 max_restarts = 1，必须返回 fatal: {}",
            text(&s2)
        );

        inst.destroy();
    }

    // 2. 成功的流打开（调 stream_read 的 stream-echo，以及直接返回 Ok(()) 的 stream-noop）都将连续 trap 计数清零
    {
        let perms = permissions_for(&temp, "stream-open-resets");
        let hub = FakeHostHub::default();
        let api = make_host_api(&hub);
        let inst = TestInstance::open_with_lifecycle(
            &wasm,
            perms.as_bytes(),
            b"",
            0,
            1,
            1,
            None,
            Some(&api),
        )
        .await
        .expect("装入实例");
        init_and_start(&inst, b"");

        // 第一次 trap -> 连续计数 = 1
        let t1 = inst
            .invoke_raw(inbound(1, "trap", b"", 0))
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        assert_eq!(t1.code, status::PLUGIN_FAULT);
        assert!(!t1.fatal);

        // 打开 stream-echo：stream_read 触发 accept_ok，流成功打开（尚未推送 End 关闭流前就已经打开完成！）
        let open_echo = inst
            .begin_stream(2, 2, "stream-echo", b"", 4, 4096)
            .recv_timeout(Duration::from_secs(5))
            .expect("stream-echo 打开成功");
        assert_eq!(open_echo.code, status::OK);
        inst.push_end(2);
        // 等待流槽收尾
        let wait_deadline = std::time::Instant::now() + Duration::from_secs(2);
        while inst.has_stream(2) && std::time::Instant::now() < wait_deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        // 第二次 trap -> 因 stream-echo 成功打开已将计数清零，仍是 non-fatal（连续计数 = 1）
        let t2 = inst
            .invoke_raw(inbound(3, "trap", b"", 0))
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        assert_eq!(t2.code, status::PLUGIN_FAULT);
        assert!(!t2.fatal, "stream-echo 打开成功应已清零连续 trap 计数");

        // 打开 stream-noop（不调读写导入直接返回 Ok(())）：finish_stream 调 accept_ok 同样将计数清零
        let open_noop = inst
            .begin_stream(4, 4, "stream-noop", b"", 4, 4096)
            .recv_timeout(Duration::from_secs(5))
            .expect("stream-noop 打开成功");
        assert_eq!(open_noop.code, status::OK);

        // 第三次 trap -> 依然是 non-fatal
        let t3 = inst
            .invoke_raw(inbound(5, "trap", b"", 0))
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        assert_eq!(t3.code, status::PLUGIN_FAULT);
        assert!(!t3.fatal, "stream-noop 打开成功应已清零连续 trap 计数");

        inst.destroy();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn classify_reply_with_mixed_borrow_flag_releases_sibling_own_handles() {
    let wasm = probe_wasm();
    let temp = TempDir::new().unwrap();
    let perms = permissions_for(&temp, "mixed-bad-handles");
    let hub = FakeHostHub::default();
    let api = make_host_api(&hub);

    let inst =
        TestInstance::open_with_lifecycle(&wasm, perms.as_bytes(), b"", 0, 1, 2, None, Some(&api))
            .await
            .expect("装入实例");
    init_and_start(&inst, b"");

    let out = inst
        .invoke_raw(inbound(1, "mixed-bad-handles", b"", 0))
        .recv_timeout(Duration::from_secs(5))
        .unwrap();
    assert_eq!(out.code, status::PLUGIN_FAULT);
    assert!(out.retryable);
    assert!(out.fatal, "应答携带借用位属于协议违规，保持 fatal");
    assert!(out.handles.is_empty());

    let released: HashSet<u64> = hub.released_handles().into_iter().collect();
    assert_eq!(
        released,
        HashSet::from([41u64, 43u64]),
        "同批未置借用位的合法 own 句柄 [41, 43] 必须被释放，借用句柄 42 不得误释放"
    );

    // 顺手验证：on-failure 存活期间若入站调用携带了 own 句柄并在释放前发生 non-fatal trap，加载器同样回收该入站 own 句柄
    let mut trap_with_handles = inbound(2, "trap", b"", 0);
    trap_with_handles.handles = [51u64, 52u64 | (1u64 << 63)]
        .into_iter()
        .flat_map(u64::to_le_bytes)
        .collect();
    let trap_out = inst
        .invoke_raw(trap_with_handles)
        .recv_timeout(Duration::from_secs(5))
        .unwrap();
    assert_eq!(trap_out.code, status::PLUGIN_FAULT);
    assert!(!trap_out.fatal);
    let released_after: HashSet<u64> = hub.released_handles().into_iter().collect();
    assert_eq!(released_after, HashSet::from([41u64, 43u64, 51u64]));

    inst.destroy();
}

/// 回归测试（Issue 1）：槽位 0 收到入站 `own` 句柄 5、6、7（及借用句柄 8），
/// 在 trap 之前通过 `host.invoke` 将 5 作为 `own` 转给宿主（模拟 5 已被下游转回同插件的槽位 1 合法持有；覆盖下游返回 Ok 与 Err），
/// 并主动 `host.release(7)`，仅将 6 留在旧 `Store` 内后触发 `unreachable` trap：
/// 1. `release_handle(5)` 绝不能被调用（绝不误删已转出又转回其它槽位的合法句柄）；
/// 2. 未转出的 6 必须恰好释放 1 次，且释放发生在异步重建 `init` 开始之前；
/// 3. 已主动释放的 7 只释放 1 次，不会在销毁 `Store` 时重复释放。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trap_reclaims_only_unclaimed_inbound_own_handles_before_rebuild_init_without_deleting_transferred(
) {
    let wasm = probe_wasm();
    let temp = TempDir::new().unwrap();
    let opts = b"concurrency = \"pooled\"\npool_size = 2\n";

    for (downstream_method, extra_opt, expected_code) in [
        ("forward-own", "", status::PLUGIN_FAULT),
        ("forward-own-err", "", status::PLUGIN_FAULT),
        (
            "forward-own-then-spin",
            "fuel = 200000\n",
            status::RESOURCE_EXHAUSTED,
        ),
    ] {
        let perms = permissions_for(&temp, &format!("reclaim-{downstream_method}"));
        let hub = FakeHostHub::default();
        let api = make_host_api(&hub);
        let full_opts = format!(
            "{}{extra_opt}",
            std::str::from_utf8(opts).expect("opts UTF-8")
        );
        let inst = TestInstance::open_with_lifecycle(
            &wasm,
            perms.as_bytes(),
            full_opts.as_bytes(),
            0,
            1,
            2,
            None,
            Some(&api),
        )
        .await
        .expect("装入 pooled(2) 实例");
        init_and_start(&inst, b"reclaim-cfg");

        let arm = inst
            .invoke_raw(inbound(1, "arm-rebuild-fault", b"park-init", 0))
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        assert_eq!(arm.code, status::OK);

        let mut call = inbound(
            2,
            "transfer-first-own-then-trap",
            downstream_method.as_bytes(),
            0,
        );
        call.handles = [5u64, 6u64, 7u64, 8u64 | (1u64 << 63)]
            .into_iter()
            .flat_map(u64::to_le_bytes)
            .collect();

        let rx = inst.invoke_raw(call);
        assert!(
            hub.wait_entered("rebuild-init", Duration::from_secs(5)),
            "{downstream_method}: 槽位 0 重建 init 应当进入门控挂起"
        );

        // 关键时序断言：在重建 init 刚刚开始、尚未放行（更未 drop(lease)）时，
        // 句柄 6 必须已经完成释放，句柄 7 仅主动释放过 1 次，句柄 5 一次也未被误删！
        assert_eq!(
            hub.wrongly_deleted_slot1_handles(),
            Vec::<u64>::new(),
            "{downstream_method}: 已通过 host.invoke 转出的句柄 5 绝不能被误删"
        );
        assert_eq!(
            hub.released_before_rebuild_init(),
            Some(vec![7u64, 6u64]),
            "{downstream_method}: 未转出的入站 own 句柄 6 必须在重建 init 开始前释放，且已主动释放的 7 不重复释放"
        );

        assert!(hub.release_one("rebuild-init", b"ok"));
        let out = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("重建完成后调用返回");
        assert_eq!(out.code, expected_code);
        assert!(!out.fatal);

        // 重建与租约释放全部结束后，依然不能有任何延迟/重复的 release_handle 调用
        assert_eq!(
            hub.wrongly_deleted_slot1_handles(),
            Vec::<u64>::new(),
            "{downstream_method}: 重建结束后句柄 5 仍不得被误删"
        );
        assert_eq!(
            hub.released_handles(),
            vec![7u64, 6u64],
            "{downstream_method}: 重建结束后不得再发生任何额外句柄释放"
        );

        hub.release_all_remaining();
        inst.destroy();
    }
}

/// 回归测试（Issue 2）：入站流在 `accept_ok()` 打开成功**之后**于 `handle-stream` 读写期间发生 guest trap：
/// 1. `max_restarts = 1` 时：先有一次一元 trap（连续计数 = 1） -> 打开 `stream-trap-after-accept`：
///    `accept_ok()` 先将连续计数清零并返回 `OK`，随后流内 trap 将连续计数置为 `1`、以 `ERROR(PLUGIN_FAULT)` 帧终止流并原地重建槽位 ->
///    紧接着再触发一次一元 trap 时，因计数已为 `1 == max_restarts`，立即返回 **fatal** `PluginFault`；
/// 2. 超出 `max_restarts`（或 `restart = "never"`）的流内 trap 会将池置为失败态（`PoolFailed`），
///    随后的任何 `invoke` / `open_stream` 立即返回 **fatal** `PluginFault`。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inbound_stream_trap_after_accept_updates_consecutive_count_and_fails_pool_when_exhausted()
{
    let wasm = probe_wasm();
    let temp = TempDir::new().unwrap();

    // 1. max_restarts = 1：accept_ok 清零前序计数 -> 流内 trap 计入 1 次并原地重建 -> 下一次 trap 达到上限返回 fatal
    {
        let perms = permissions_for(&temp, "stream-trap-after-1");
        let hub = FakeHostHub::default();
        let api = make_host_api(&hub);
        let inst = TestInstance::open_with_lifecycle(
            &wasm,
            perms.as_bytes(),
            b"",
            0,
            1,
            1,
            None,
            Some(&api),
        )
        .await
        .expect("装入实例");
        init_and_start(&inst, b"");

        // 先触发一次普通一元 trap（连续计数 = 1）
        let t1 = inst
            .invoke_raw(inbound(1, "trap", b"", 0))
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        assert_eq!(t1.code, status::PLUGIN_FAULT);
        assert!(!t1.fatal);

        // 打开 stream-trap-after-accept（wait-read 模式）：
        // 先写一帧 "accepted" 触发 accept_ok（将计数清零并返回 OK），随后收到触发帧后在流内发生 trap（将计数重新置为 1 并重建槽位）
        let open_res = inst
            .begin_stream(2, 2, "stream-trap-after-accept", b"wait-read", 4, 4096)
            .recv_timeout(Duration::from_secs(5))
            .expect("accept_ok 后流打开应当成功完成");
        assert_eq!(
            open_res.code,
            status::OK,
            "stream-trap-after-accept 打开阶段应返回 OK: {}",
            text(&open_res)
        );

        inst.push_data(2, b"boom");
        let frames = hub.wait_stream_frames(2, 2, Duration::from_secs(5));
        assert_eq!(
            frames.len(),
            2,
            "期望收到首帧 DATA 与终止 ERROR 帧: {frames:?}"
        );
        assert_eq!(frames[0].kind, frame_kind::DATA);
        assert_eq!(frames[0].data, b"accepted");
        assert_eq!(frames[1].kind, frame_kind::ERROR);
        assert_eq!(frames[1].code, status::PLUGIN_FAULT);
        assert!(frames[1].retryable);
        assert!(
            String::from_utf8_lossy(&frames[1].data).contains("trap"),
            "流错误帧消息应含 trap: {:?}",
            frames[1]
        );

        // 紧接着再触发一次一元 trap：因流内 trap 已将连续计数置为 1 == max_restarts(1)（且期间无成功调用清零），立即返回 fatal！
        let t2 = inst
            .invoke_raw(inbound(3, "trap", b"", 0))
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        assert_eq!(t2.code, status::PLUGIN_FAULT);
        assert!(
            t2.fatal,
            "流内 trap 计入连续计数 1 后，下一次 trap 必须达到 max_restarts=1 返回 fatal: {}",
            text(&t2)
        );

        inst.destroy();
    }

    // 2. restart = never（0）及 max_restarts = 0：流内 trap 超出额度后直接把池置为失败态（PoolFailed），
    //    随后的 invoke 与 open_stream 立即返回 fatal PluginFault
    for (label, restart, max_restarts) in [("never", 0u8, 3u32), ("zero-budget", 1u8, 0u32)] {
        let perms = permissions_for(&temp, &format!("stream-trap-exhausted-{label}"));
        let hub = FakeHostHub::default();
        let api = make_host_api(&hub);
        let inst = TestInstance::open_with_lifecycle(
            &wasm,
            perms.as_bytes(),
            b"",
            0,
            restart,
            max_restarts,
            None,
            Some(&api),
        )
        .await
        .expect("装入实例");
        init_and_start(&inst, b"");

        let open_res = inst
            .begin_stream(1, 2, "stream-trap-after-accept", b"wait-read", 4, 4096)
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        assert_eq!(open_res.code, status::OK, "{label}: 打开应先成功");

        inst.push_data(2, b"boom");
        let frames = hub.wait_stream_frames(2, 2, Duration::from_secs(5));
        assert_eq!(frames.len(), 2, "{label}: {frames:?}");
        assert_eq!(frames[1].kind, frame_kind::ERROR);
        assert_eq!(frames[1].code, status::PLUGIN_FAULT);

        // 随后的 invoke 与 open_stream 均命中 PoolFailed，立即返回 fatal PluginFault
        let after_invoke = inst
            .invoke_raw(inbound(2, "echo", b"hi", 0))
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        assert_eq!(after_invoke.code, status::PLUGIN_FAULT);
        assert!(
            after_invoke.fatal,
            "{label}: 流内不可恢复 trap 后 invoke 必须返回 fatal PluginFault"
        );

        let after_stream = inst
            .begin_stream(3, 4, "stream-echo", b"", 4, 4096)
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        assert_eq!(after_stream.code, status::PLUGIN_FAULT);
        assert!(
            after_stream.fatal,
            "{label}: 流内不可恢复 trap 后 open_stream 必须返回 fatal PluginFault"
        );

        inst.destroy();
    }
}
