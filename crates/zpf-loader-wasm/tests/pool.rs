//! 实例池（`[runtime.wasm]` 的 `concurrency`、`pool_size`、`max_memory` 等选项）、
//! 最少负载（空闲最小编号）调度、重入语义与线性内存上限测试。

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
    codec, handle, status, ZBytes, ZCall, ZCompletion, ZFrame, ZHostApi, ZInstance, ZLoadRequest,
    ZLoaderVTable, ZResult,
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

fn permissions_for(temp: &TempDir) -> String {
    let pd = temp.path().join(".zpf/plugins/probe");
    format!("\"fs.write\" = [{:?}]\n", pd.display().to_string())
}

fn text(outcome: &GuestOutcome) -> String {
    String::from_utf8_lossy(&outcome.payload).into_owned()
}

fn plain_inbound(call_id: u64, method: &str, payload: &[u8]) -> RawInbound {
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
        deadline_ms: 0,
    }
}

fn encode_list(items: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for item in items {
        let len = u32::try_from(item.len()).expect("项长度");
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(item);
    }
    out
}

fn encode_handles(ids: &[u64]) -> Vec<u8> {
    ids.iter().copied().flat_map(u64::to_le_bytes).collect()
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
    call_id: u64,
    done: ZCompletion,
}

// SAFETY: `ZCompletion` 按 ABI 约定可在任意线程完成一次。
unsafe impl Send for PendingCompletion {}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ParkEvent {
    Enter { tag: String, detail: String },
    Exit { tag: String },
}

struct ParkState {
    in_flight: usize,
    max_in_flight: usize,
    active_call_ids: HashSet<u64>,
    pending: HashMap<String, PendingCompletion>,
    events: Vec<ParkEvent>,
}

/// 无自旋的假内核门控：用 `Mutex` + `Condvar` 精确同步宿主回调的进入与放行。
struct ParkHub {
    state: Mutex<ParkState>,
    cv: Condvar,
    logs: Mutex<Vec<(u32, String)>>,
    released_handles: Mutex<Vec<u64>>,
    register_calls: AtomicUsize,
    unregister_calls: AtomicUsize,
    live_registrations: Mutex<HashSet<u64>>,
    cancelled_call_ids: Mutex<Vec<u64>>,
}

impl Default for ParkHub {
    fn default() -> Self {
        Self {
            state: Mutex::new(ParkState {
                in_flight: 0,
                max_in_flight: 0,
                active_call_ids: HashSet::new(),
                pending: HashMap::new(),
                events: Vec::new(),
            }),
            cv: Condvar::new(),
            logs: Mutex::new(Vec::new()),
            released_handles: Mutex::new(Vec::new()),
            register_calls: AtomicUsize::new(0),
            unregister_calls: AtomicUsize::new(0),
            live_registrations: Mutex::new(HashSet::new()),
            cancelled_call_ids: Mutex::new(Vec::new()),
        }
    }
}

impl ParkHub {
    fn wait_until_entered(&self, tag: &str, timeout: Duration) -> bool {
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

    fn wait_until_in_flight(&self, target: usize, timeout: Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if guard.in_flight >= target {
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
            guard.active_call_ids.remove(&item.call_id);
            guard.in_flight = guard.in_flight.saturating_sub(1);
            guard.events.push(ParkEvent::Exit {
                tag: tag.to_string(),
            });
            item
        };
        self.cv.notify_all();
        let res = ZResult::ok(ZBytes::borrowed(reply), codec::RAW);
        unsafe { (pending.done.complete)(pending.done.ctx, res) };
        true
    }

    fn release_all_remaining(&self) {
        let items: Vec<(String, PendingCompletion)> = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let drained: Vec<_> = guard.pending.drain().collect();
            guard.active_call_ids.clear();
            guard.in_flight = 0;
            for (tag, _) in &drained {
                guard.events.push(ParkEvent::Exit { tag: tag.clone() });
            }
            drained
        };
        self.cv.notify_all();
        for (_, item) in items {
            let res = ZResult::ok(ZBytes::borrowed(b"cleanup"), codec::RAW);
            unsafe { (item.done.complete)(item.done.ctx, res) };
        }
    }

    fn snapshot(&self) -> (usize, usize, Vec<ParkEvent>) {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        (guard.in_flight, guard.max_in_flight, guard.events.clone())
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

    fn active_call_id_of(&self, tag: &str) -> Option<u64> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pending
            .get(tag)
            .map(|item| item.call_id)
    }

    fn cancelled_call_ids(&self) -> Vec<u64> {
        self.cancelled_call_ids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

unsafe extern "C" fn fake_register(
    host: *mut c_void,
    mut interface: ZBytes,
    mut attrs: ZBytes,
) -> ZResult {
    unsafe {
        interface.release();
        attrs.release();
    }
    let hub = unsafe { &*host.cast::<ParkHub>() };
    let id = (hub.register_calls.fetch_add(1, Ordering::SeqCst) + 1) as u64;
    hub.live_registrations
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(id);
    ZResult::ok(owned_zbytes(&id.to_le_bytes()), codec::RAW)
}

unsafe extern "C" fn fake_register_anon(_host: *mut c_void, _token: u64) -> ZResult {
    ZResult::ok(owned_zbytes(&9u64.to_le_bytes()), codec::RAW)
}

unsafe extern "C" fn fake_lookup_one(
    _host: *mut c_void,
    mut req: ZBytes,
    mut selector: ZBytes,
    _mode: u8,
) -> ZResult {
    unsafe {
        req.release();
        selector.release();
    }
    ZResult::ok(owned_zbytes(&42u64.to_le_bytes()), codec::RAW)
}

unsafe extern "C" fn fake_lookup_all(
    _host: *mut c_void,
    mut req: ZBytes,
    mut selector: ZBytes,
) -> ZResult {
    unsafe {
        req.release();
        selector.release();
    }
    ZResult::err(status::NOT_FOUND, false, ZBytes::EMPTY)
}

unsafe extern "C" fn fake_release(host: *mut c_void, h: u64) -> ZResult {
    if !host.is_null() {
        let hub = unsafe { &*host.cast::<ParkHub>() };
        // 42 是 lookup_one 返回的固定目标句柄，只记录业务测试句柄以便断言
        if h != 42 {
            hub.released_handles
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(h);
        }
    }
    ZResult::ok(ZBytes::EMPTY, codec::RAW)
}

unsafe extern "C" fn fake_invoke(
    host: *mut c_void,
    _target: u64,
    mut call: ZCall,
    done: ZCompletion,
) {
    let hub = unsafe { &*host.cast::<ParkHub>() };
    let call_id = call.call_id;
    let method = String::from_utf8_lossy(unsafe { slice_of(&call.method) }).into_owned();
    let payload_str = String::from_utf8_lossy(unsafe { slice_of(&call.payload) }).into_owned();
    unsafe { release_call(&mut call) };

    if method != "park" {
        let res = ZResult::err(
            status::INVALID_ARGUMENT,
            false,
            ZBytes::borrowed(b"unknown host method"),
        );
        unsafe { (done.complete)(done.ctx, res) };
        return;
    }

    let (tag, detail) = match payload_str.split_once(':') {
        Some((t, d)) => (t.to_string(), d.to_string()),
        None => (payload_str, String::new()),
    };
    {
        let mut guard = hub.state.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.active_call_ids.insert(call_id) {
            drop(guard);
            let msg = format!("call_id {call_id} 已有未完成的调用");
            let res = ZResult::err(
                status::INVALID_ARGUMENT,
                false,
                ZBytes::borrowed(msg.as_bytes()),
            );
            unsafe { (done.complete)(done.ctx, res) };
            return;
        }
        guard.in_flight += 1;
        guard.max_in_flight = guard.max_in_flight.max(guard.in_flight);
        guard.events.push(ParkEvent::Enter {
            tag: tag.clone(),
            detail,
        });
        guard
            .pending
            .insert(tag, PendingCompletion { call_id, done });
    }
    hub.cv.notify_all();
}

unsafe extern "C" fn fake_cancel(host: *mut c_void, call_id: u64) {
    if host.is_null() {
        return;
    }
    let hub = unsafe { &*host.cast::<ParkHub>() };
    hub.cancelled_call_ids
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(call_id);
    let victim = {
        let mut guard = hub.state.lock().unwrap_or_else(|e| e.into_inner());
        let found_tag = guard
            .pending
            .iter()
            .find_map(|(tag, item)| (item.call_id == call_id).then(|| tag.clone()));
        if let Some(tag) = found_tag {
            let item = guard.pending.remove(&tag).unwrap();
            guard.active_call_ids.remove(&call_id);
            guard.in_flight = guard.in_flight.saturating_sub(1);
            guard.events.push(ParkEvent::Exit { tag });
            Some(item)
        } else {
            None
        }
    };
    if let Some(item) = victim {
        hub.cv.notify_all();
        let res = ZResult::err(
            status::CANCELLED,
            false,
            ZBytes::borrowed(b"host cancelled"),
        );
        unsafe { (item.done.complete)(item.done.ctx, res) };
    }
}

unsafe extern "C" fn noop_open_stream(
    _host: *mut c_void,
    _target: u64,
    mut call: ZCall,
    _sid: u64,
    done: ZCompletion,
) {
    unsafe { release_call(&mut call) };
    let res = ZResult::err(status::UNAVAILABLE, true, ZBytes::EMPTY);
    unsafe { (done.complete)(done.ctx, res) };
}

unsafe extern "C" fn noop_stream_frame(_host: *mut c_void, _sid: u64, mut frame: ZFrame) {
    unsafe { frame.data.release() };
}

unsafe extern "C" fn noop_stream_grant(_host: *mut c_void, _sid: u64, _credit: u32) {}

unsafe extern "C" fn fake_log(host: *mut c_void, level: u32, mut msg: ZBytes) {
    if !host.is_null() {
        let hub = unsafe { &*host.cast::<ParkHub>() };
        let text = String::from_utf8_lossy(unsafe { slice_of(&msg) }).into_owned();
        hub.logs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((level, text));
    }
    unsafe { msg.release() };
}

unsafe extern "C" fn noop_register_loader(
    _host: *mut c_void,
    mut kind: ZBytes,
    _this: *mut c_void,
    _vtable: *const ZLoaderVTable,
) -> ZResult {
    unsafe { kind.release() };
    ZResult::err(status::INTERNAL, false, ZBytes::EMPTY)
}

unsafe extern "C" fn fake_unregister(host: *mut c_void, reg: u64) -> ZResult {
    if host.is_null() {
        return ZResult::err(status::INTERNAL, false, ZBytes::EMPTY);
    }
    let hub = unsafe { &*host.cast::<ParkHub>() };
    hub.unregister_calls.fetch_add(1, Ordering::SeqCst);
    let existed = hub
        .live_registrations
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&reg);
    if existed {
        ZResult::ok(ZBytes::EMPTY, codec::RAW)
    } else {
        ZResult::err(
            status::NOT_FOUND,
            false,
            ZBytes::borrowed(b"registration not found"),
        )
    }
}

fn make_host_api<'a>(hub: &'a ParkHub, plugin_id: &'a [u8]) -> ZHostApi {
    ZHostApi {
        size: size_of::<ZHostApi>(),
        host: std::ptr::from_ref(hub).cast_mut().cast(),
        plugin_id: if plugin_id.is_empty() {
            ZBytes::EMPTY
        } else {
            ZBytes::borrowed(plugin_id)
        },
        worker_threads: 0,
        _pad: 0,
        register: fake_register,
        register_anonymous: fake_register_anon,
        lookup_one: fake_lookup_one,
        lookup_all: fake_lookup_all,
        invoke: fake_invoke,
        cancel: fake_cancel,
        open_stream: noop_open_stream,
        stream_frame: noop_stream_frame,
        stream_grant: noop_stream_grant,
        release_handle: fake_release,
        log: fake_log,
        register_loader: noop_register_loader,
        unregister: fake_unregister,
    }
}

/// 经真实 `zpf_loader_wasm::PLUGIN` 登记的 `ZLoaderVTable.load` 装入组件，覆盖 C ABI `ZLoadRequest.options` 入口。
struct VtableLoaded {
    loader_inst: ZInstance,
    guest_inst: ZInstance,
}

impl VtableLoaded {
    fn invoke_raw(&self, inbound: RawInbound) -> std::sync::mpsc::Receiver<GuestOutcome> {
        unsafe extern "C" fn complete_outcome(ctx: *mut c_void, mut result: ZResult) {
            let tx = unsafe { Box::from_raw(ctx.cast::<std::sync::mpsc::Sender<GuestOutcome>>()) };
            let payload = unsafe { slice_of(&result.payload) }.to_vec();
            let details = unsafe { slice_of(&result.details) }.to_vec();
            let raw_handles = unsafe { slice_of(&result.handles) };
            let handles = raw_handles
                .chunks_exact(8)
                .map(|c| u64::from_le_bytes(c.try_into().expect("8 字节")))
                .collect();
            let out = GuestOutcome {
                code: result.code,
                retryable: result.retryable != 0,
                fatal: result.code == status::PLUGIN_FAULT && result._pad[0] != 1,
                codec: result.codec,
                payload,
                details: (!details.is_empty()).then_some(details),
                handles,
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
            complete: complete_outcome,
        };
        let call = ZCall {
            call_id: inbound.call_id,
            method: owned_zbytes(inbound.method.as_bytes()),
            payload: owned_zbytes(&inbound.payload),
            codec: inbound.codec,
            _pad: [0; 7],
            caller: owned_zbytes(&inbound.caller),
            origin: owned_zbytes(&inbound.origin),
            traceparent: owned_zbytes(&inbound.traceparent),
            headers: owned_zbytes(&inbound.headers),
            handles: owned_zbytes(&inbound.handles),
            deadline_ms: inbound.deadline_ms,
            object_id: inbound.object_id,
        };
        unsafe { ((*self.guest_inst.vtable).invoke)(self.guest_inst.this, call, done) };
        rx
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
        register_anonymous: fake_register_anon,
        lookup_one: fake_lookup_one,
        lookup_all: fake_lookup_all,
        invoke: fake_invoke,
        cancel: fake_cancel,
        open_stream: noop_open_stream,
        stream_frame: noop_stream_frame,
        stream_grant: noop_stream_grant,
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
        restart: 0,
        _pad: [0; 2],
        max_restarts: 3,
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pooled_two_calls_overlap_in_distinct_instances_and_lifecycle_loops_all_slots() {
    let wasm = probe_wasm();
    let temp = TempDir::new().expect("创建临时目录");
    let perms = permissions_for(&temp);
    let opts = b"concurrency = \"pooled\"\npool_size = 2\n";

    // 1. 经真实 ZLoaderVTable.load 传入 ZLoadRequest.options，验证两笔调用并发重叠进入不同实例
    {
        let hub = ParkHub::default();
        let api = make_host_api(&hub, b"test.probe@1.0.0#7q3kx2ab");
        let loaded = load_via_vtable(&wasm, perms.as_bytes(), opts, 0, &api)
            .expect("pooled + pool_size = 2 经虚表 load 应成功");

        let c1 = loaded.invoke_raw(plain_inbound(1, "park-invoke", b"vtable-a"));
        let c2 = loaded.invoke_raw(plain_inbound(2, "park-invoke", b"vtable-b"));

        let both_entered = hub.wait_until_in_flight(2, Duration::from_millis(500));
        if !both_entered {
            hub.release_all_remaining();
            panic!(
                "pooled(pool_size=2) 下两笔调用应同时挂起在宿主回调内（并发重叠），实际状态: {:?}",
                hub.snapshot()
            );
        }
        let (in_flight, max_in_flight, events_while_parked) = hub.snapshot();
        assert_eq!(in_flight, 2);
        assert_eq!(max_in_flight, 2);
        // 两个调用各自进入独立的 wasm 实例，因此两个实例上的 INSTANCE_CALLS 首次计数都为 seq=1
        assert_eq!(events_while_parked.len(), 2, "{events_while_parked:?}");
        for ev in &events_while_parked {
            match ev {
                ParkEvent::Enter { detail, .. } => assert_eq!(detail, "seq=1"),
                other => panic!("放行前不应出现退出事件: {other:?}"),
            }
        }

        assert!(hub.release_one("vtable-a", b"ok-a"));
        assert!(hub.release_one("vtable-b", b"ok-b"));

        let out1 = c1
            .recv_timeout(Duration::from_secs(5))
            .expect("vtable-a 完成");
        let out2 = c2
            .recv_timeout(Duration::from_secs(5))
            .expect("vtable-b 完成");
        assert_eq!(out1.code, status::OK, "{}", text(&out1));
        assert_eq!(out2.code, status::OK, "{}", text(&out2));
        assert_eq!(text(&out1), "vtable-a:seq=1:ok-a");
        assert_eq!(text(&out2), "vtable-b:seq=1:ok-b");

        let (_, _, events) = hub.snapshot();
        // 事件顺序是 Enter, Enter, Exit, Exit —— 严格证明两段执行区间真实重叠
        assert!(
            matches!(
                events.as_slice(),
                [
                    ParkEvent::Enter { .. },
                    ParkEvent::Enter { .. },
                    ParkEvent::Exit { .. },
                    ParkEvent::Exit { .. },
                ]
            ),
            "期望两次进入先于两次退出，实际: {events:?}"
        );
    }

    // 2. 经 TestInstance 验证 init(config) / start / stop 对池内每个成员均执行一次，且 register 去重只向内核登记一次
    {
        let hub = ParkHub::default();
        let api = make_host_api(&hub, b"test.probe@1.0.0#7q3kx2ab");
        let inst =
            TestInstance::open_with_options(&wasm, perms.as_bytes(), opts, 0, None, Some(&api))
                .await
                .expect("TestInstance::open_with_options 装入成功");

        assert_eq!(
            inst.begin_init_with(b"greeting=hello")
                .recv_timeout(Duration::from_secs(5))
                .expect("init 完成"),
            status::OK
        );
        assert_eq!(
            hub.register_calls.load(Ordering::SeqCst),
            1,
            "池内多个实例在 init 中注册同一接口时只应向内核登记 1 次"
        );
        assert_eq!(
            inst.begin_start()
                .recv_timeout(Duration::from_secs(5))
                .expect("start 完成"),
            status::OK
        );

        // 先占住槽位 0，再在槽位 1 上执行 slot-ping，确认两个槽位都收到了 config 并已 start
        let hold0 = inst.invoke_raw(plain_inbound(10, "park-invoke", b"hold-slot0"));
        assert!(
            hub.wait_until_entered("hold-slot0", Duration::from_secs(5)),
            "槽位 0 应进入宿主回调"
        );
        let ping1 = inst
            .invoke_raw(plain_inbound(11, "slot-ping", b"check-slot1"))
            .recv_timeout(Duration::from_secs(5))
            .expect("槽位 1 应立即完成 slot-ping");
        assert_eq!(ping1.code, status::OK, "{}", text(&ping1));
        assert_eq!(
            text(&ping1),
            "seq=1;started=true;config=greeting=hello;tag=check-slot1"
        );

        assert!(hub.release_one("hold-slot0", b"done0"));
        let out0 = hold0.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(out0.code, status::OK);

        let ping0 = inst
            .invoke_raw(plain_inbound(12, "slot-ping", b"check-slot0"))
            .recv_timeout(Duration::from_secs(5))
            .expect("槽位 0 应完成 slot-ping");
        assert_eq!(
            text(&ping0),
            "seq=2;started=true;config=greeting=hello;tag=check-slot0"
        );

        assert_eq!(
            inst.begin_stop()
                .recv_timeout(Duration::from_secs(5))
                .expect("stop 完成"),
            status::OK
        );
        let stop_logs = hub
            .logs()
            .into_iter()
            .filter(|(_, msg)| msg == "probe-slot-stop")
            .count();
        assert_eq!(stop_logs, 2, "stop 应依次调用池内全部 2 个实例");
        inst.destroy();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pooled_third_call_queues_and_scheduler_picks_smallest_idle_slot() {
    let wasm = probe_wasm();
    let temp = TempDir::new().expect("创建临时目录");
    let perms = permissions_for(&temp);
    let opts = b"concurrency = \"pooled\"\npool_size = 2\n";

    let hub = ParkHub::default();
    let api = make_host_api(&hub, b"test.probe@1.0.0#7q3kx2ab");
    let inst = TestInstance::open_with_options(&wasm, perms.as_bytes(), opts, 0, None, Some(&api))
        .await
        .expect("装入 pooled 实例");

    // 两个槽位都空闲时，连续两次串行调用都必须落到编号最小的空闲槽位 0（而非轮询到槽位 1）
    let warm1 = inst
        .invoke_raw(plain_inbound(1, "slot-ping", b"w1"))
        .recv_timeout(Duration::from_secs(5))
        .unwrap();
    let warm2 = inst
        .invoke_raw(plain_inbound(2, "slot-ping", b"w2"))
        .recv_timeout(Duration::from_secs(5))
        .unwrap();
    assert!(text(&warm1).starts_with("seq=1;"), "{}", text(&warm1));
    assert!(
        text(&warm2).starts_with("seq=2;"),
        "两个槽位都空闲时应始终选最小编号槽位 0，实际: {}",
        text(&warm2)
    );

    // 发起第 1 笔调用占住槽位 0（seq=3），再发起第 2 笔调用占住槽位 1（seq=1）
    let c1 = inst.invoke_raw(plain_inbound(3, "park-invoke", b"c1"));
    assert!(hub.wait_until_entered("c1", Duration::from_secs(5)));
    let c2 = inst.invoke_raw(plain_inbound(4, "park-invoke", b"c2"));
    assert!(
        hub.wait_until_entered("c2", Duration::from_millis(500)),
        "c2 应并发进入槽位 1"
    );

    // 此时 2 个槽位全忙，发起第 3 笔调用 c3：c3 必须排队，不能进入宿主回调
    let c3 = inst.invoke_raw(plain_inbound(5, "park-invoke", b"c3"));
    assert!(
        !hub.wait_until_entered("c3", Duration::from_millis(60)),
        "池已满时第 3 个调用应排队等待，不应进入第 3 个实例"
    );
    let (in_flight, max_in_flight, _) = hub.snapshot();
    assert_eq!(in_flight, 2);
    assert_eq!(max_in_flight, 2);

    // 先释放槽位 1 上的 c2（槽位 0 仍被 c1 占用），排队的 c3 应立即补位进入槽位 1（seq=2）
    assert!(hub.release_one("c2", b"r2"));
    let out2 = c2.recv_timeout(Duration::from_secs(5)).expect("c2 完成");
    assert_eq!(out2.code, status::OK);
    assert_eq!(text(&out2), "c2:seq=1:r2");

    assert!(
        hub.wait_until_entered("c3", Duration::from_secs(5)),
        "槽位 1 释放后 c3 应进入槽位 1"
    );
    assert!(hub.release_one("c3", b"r3"));
    let out3 = c3.recv_timeout(Duration::from_secs(5)).expect("c3 完成");
    assert_eq!(out3.code, status::OK);
    assert_eq!(
        text(&out3),
        "c3:seq=2:r3",
        "槽位 0 仍在忙时 c3 必须进入刚释放的槽位 1"
    );

    assert!(hub.release_one("c1", b"r1"));
    let out1 = c1.recv_timeout(Duration::from_secs(5)).expect("c1 完成");
    assert_eq!(out1.code, status::OK);
    assert_eq!(text(&out1), "c1:seq=3:r1");

    // 此时槽位 0 与槽位 1 都已空闲，下一次调用再次选中最小编号槽位 0（seq=4）
    let after = inst
        .invoke_raw(plain_inbound(6, "slot-ping", b"after"))
        .recv_timeout(Duration::from_secs(5))
        .unwrap();
    assert!(
        text(&after).starts_with("seq=4;"),
        "全部空闲后应重新选回槽位 0，实际: {}",
        text(&after)
    );
    inst.destroy();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn serial_default_explicit_and_pool_size_99_allow_at_most_one_inflight() {
    let wasm = probe_wasm();
    for (label, opts) in [
        ("empty-default", &b""[..]),
        ("explicit-serial", &b"concurrency = \"serial\"\n"[..]),
        (
            "serial-ignores-pool-size-99",
            &b"concurrency = \"serial\"\npool_size = 99\n"[..],
        ),
    ] {
        let temp = TempDir::new().expect("创建临时目录");
        let perms = permissions_for(&temp);
        let hub = ParkHub::default();
        let api = make_host_api(&hub, b"test.probe@1.0.0#7q3kx2ab");
        let inst =
            TestInstance::open_with_options(&wasm, perms.as_bytes(), opts, 0, None, Some(&api))
                .await
                .unwrap_or_else(|err| panic!("{label} 装入失败: {err}"));

        let c1 = inst.invoke_raw(plain_inbound(1, "park-invoke", b"s1"));
        assert!(
            hub.wait_until_entered("s1", Duration::from_secs(5)),
            "{label}: s1 应进入宿主回调"
        );
        let c2 = inst.invoke_raw(plain_inbound(2, "park-invoke", b"s2"));
        assert!(
            !hub.wait_until_entered("s2", Duration::from_millis(60)),
            "{label}: serial 模式下 s2 必须等 s1 退出后才进入"
        );

        assert!(hub.release_one("s1", b"ok1"));
        let out1 = c1.recv_timeout(Duration::from_secs(5)).expect("s1 完成");
        assert_eq!(out1.code, status::OK, "{label}: {}", text(&out1));
        assert_eq!(text(&out1), "s1:seq=1:ok1");

        assert!(
            hub.wait_until_entered("s2", Duration::from_secs(5)),
            "{label}: s1 结束后 s2 应进入同一实例"
        );
        assert!(hub.release_one("s2", b"ok2"));
        let out2 = c2.recv_timeout(Duration::from_secs(5)).expect("s2 完成");
        assert_eq!(out2.code, status::OK, "{label}: {}", text(&out2));
        assert_eq!(
            text(&out2),
            "s2:seq=2:ok2",
            "{label}: serial 模式只有一个实例，第二次调用应在同一实例上看到 seq=2"
        );

        let (_, max_in_flight, events) = hub.snapshot();
        assert_eq!(max_in_flight, 1, "{label}: 同时在途不得超过 1");
        assert_eq!(
            events,
            vec![
                ParkEvent::Enter {
                    tag: "s1".into(),
                    detail: "seq=1".into(),
                },
                ParkEvent::Exit { tag: "s1".into() },
                ParkEvent::Enter {
                    tag: "s2".into(),
                    detail: "seq=2".into(),
                },
                ParkEvent::Exit { tag: "s2".into() },
            ],
            "{label}: 执行顺序必须严格串行"
        );
        inst.destroy();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_options_and_conflicts_fail_load_with_invalid_argument() {
    let wasm = probe_wasm();
    let temp = TempDir::new().expect("创建临时目录");
    let perms = permissions_for(&temp);

    // 1. concurrency = "pooled" 且 upgrade = 1（stateful）：OpenError 与 ZHostApi.log 均同时含 pooled 与 stateful
    {
        let hub = ParkHub::default();
        let api = make_host_api(&hub, b"test.probe@1.0.0#7q3kx2ab");
        let opts = b"concurrency = \"pooled\"\npool_size = 2\n";

        let open_err = match TestInstance::open_with_options(
            &wasm,
            perms.as_bytes(),
            opts,
            1,
            None,
            Some(&api),
        )
        .await
        {
            Ok(_inst) => panic!("pooled + stateful 必须装入失败"),
            Err(err) => err,
        };
        assert_eq!(open_err.status, status::INVALID_ARGUMENT, "{open_err}");
        assert!(
            open_err.message.contains("pooled") && open_err.message.contains("stateful"),
            "OpenError.message 必须同时包含 pooled 和 stateful，实际: {}",
            open_err.message
        );

        let code = match load_via_vtable(&wasm, perms.as_bytes(), opts, 1, &api) {
            Ok(_loaded) => panic!("经 ZLoaderVTable.load 装入 pooled + stateful 必须失败"),
            Err(code) => code,
        };
        assert_eq!(code, status::INVALID_ARGUMENT);
        let logs = hub.logs();
        assert!(
            logs.iter()
                .any(|(lvl, msg)| *lvl == 3 && msg.contains("pooled") && msg.contains("stateful")),
            "ZHostApi.log(warn=3) 必须同时输出 pooled 和 stateful，实际日志: {logs:?}"
        );
    }

    // 2. 其余非法配置均使 load 返回 status::INVALID_ARGUMENT
    let invalid_cases: &[(&str, &[u8], u8)] = &[
        (
            "pooled-zero-size",
            b"concurrency = \"pooled\"\npool_size = 0\n",
            0,
        ),
        (
            "pooled-oversized",
            b"concurrency = \"pooled\"\npool_size = 1025\n",
            0,
        ),
        (
            "pooled-negative-size",
            b"concurrency = \"pooled\"\npool_size = -1\n",
            0,
        ),
        ("bad-concurrency", b"concurrency = \"nope\"\n", 0),
        ("max-memory-abc", b"max_memory = \"abc\"\n", 0),
        ("max-memory-zero-str", b"max_memory = \"0\"\n", 0),
        ("max-memory-zero-mib", b"max_memory = \"0MiB\"\n", 0),
        ("max-memory-zero-int", b"max_memory = 0\n", 0),
        ("max-memory-neg-str", b"max_memory = \"-1MiB\"\n", 0),
        ("max-memory-neg-int", b"max_memory = -1\n", 0),
        ("max-memory-unknown-unit", b"max_memory = \"4TiB\"\n", 0),
        ("unknown-field", b"unknown_field = 123\n", 0),
        (
            "bad-epoch-deadline",
            b"epoch_deadline = \"not-a-duration\"\n",
            0,
        ),
        ("negative-fuel", b"fuel = -5\n", 0),
        ("bad-toml-syntax", b"concurrency = = \"serial\"\n", 0),
        ("non-utf8", &[0xff, 0xfe], 0),
        ("bad-upgrade-code", b"", 2),
    ];
    for (name, bad_opts, upgrade) in invalid_cases {
        let hub = ParkHub::default();
        let api = make_host_api(&hub, b"test.probe@1.0.0#7q3kx2ab");
        let code = match load_via_vtable(&wasm, perms.as_bytes(), bad_opts, *upgrade, &api) {
            Ok(_loaded) => panic!("非法选项用例 `{name}` 应当装入失败"),
            Err(code) => code,
        };
        assert_eq!(
            code,
            status::INVALID_ARGUMENT,
            "用例 `{name}` 期望返回 INVALID_ARGUMENT，实际 {code}"
        );
    }

    // 3. 合法单位与前瞻字段（epoch_deadline、fuel）可正常解析装入
    for valid_opts in [
        &b"max_memory = 8388608\n"[..],
        &b"max_memory = \"8MiB\"\n"[..],
        &b"max_memory = \"8MB\"\n"[..],
        &b"epoch_deadline = \"50ms\"\nfuel = 1000\n"[..],
        &b"fuel = 0\n"[..],
    ] {
        let hub = ParkHub::default();
        let api = make_host_api(&hub, b"test.probe@1.0.0#7q3kx2ab");
        let loaded =
            load_via_vtable(&wasm, perms.as_bytes(), valid_opts, 0, &api).unwrap_or_else(|code| {
                panic!(
                    "合法选项 {:?} 装入失败，状态码 {code}，日志 {:?}",
                    String::from_utf8_lossy(valid_opts),
                    hub.logs()
                )
            });
        drop(loaded);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn max_memory_limit_rejects_excessive_linear_memory_growth() {
    let wasm = probe_wasm();
    let temp = TempDir::new().expect("创建临时目录");
    let perms = permissions_for(&temp);
    let hub = ParkHub::default();
    let api = make_host_api(&hub, b"test.probe@1.0.0#7q3kx2ab");

    // 1. 默认 max_memory = 256MiB：分配并写入 16 MiB 成功
    let default_inst =
        TestInstance::open_with_options(&wasm, perms.as_bytes(), b"", 0, None, Some(&api))
            .await
            .expect("默认 max_memory 装入成功");
    let ok_16m = default_inst
        .invoke_raw(plain_inbound(
            1,
            "alloc-bytes",
            (16 * 1024 * 1024).to_string().as_bytes(),
        ))
        .recv_timeout(Duration::from_secs(10))
        .expect("默认上限下 16MiB 分配返回");
    assert_eq!(ok_16m.code, status::OK, "{}", text(&ok_16m));
    default_inst.destroy();

    // 2. max_memory = "4MiB"：64 KiB 分配成功，16 MiB 触发 memory.grow 被 ResourceLimiter 拒绝
    let capped_inst = TestInstance::open_with_options(
        &wasm,
        perms.as_bytes(),
        b"max_memory = \"4MiB\"\n",
        0,
        None,
        Some(&api),
    )
    .await
    .expect("4MiB 上限装入成功");

    let small_ok = capped_inst
        .invoke_raw(plain_inbound(
            2,
            "alloc-bytes",
            (64 * 1024).to_string().as_bytes(),
        ))
        .recv_timeout(Duration::from_secs(5))
        .expect("64KiB 分配完成");
    assert_eq!(small_ok.code, status::OK, "{}", text(&small_ok));

    let denied_grow = capped_inst
        .invoke_raw(plain_inbound(
            3,
            "alloc-bytes",
            (16 * 1024 * 1024).to_string().as_bytes(),
        ))
        .recv_timeout(Duration::from_secs(5))
        .expect("16MiB try_reserve_exact 完成");
    assert_eq!(
        denied_grow.code,
        status::RESOURCE_EXHAUSTED,
        "4MiB 上限下 16MiB try_reserve_exact 应因 memory.grow 拒绝而失败: {}",
        text(&denied_grow)
    );

    let trapped_grow = capped_inst
        .invoke_raw(plain_inbound(
            4,
            "alloc-unchecked",
            (16 * 1024 * 1024).to_string().as_bytes(),
        ))
        .recv_timeout(Duration::from_secs(5))
        .expect("16MiB Vec::with_capacity 完成");
    assert_eq!(
        trapped_grow.code,
        status::PLUGIN_FAULT,
        "4MiB 上限下 16MiB Vec::with_capacity 应因 memory.grow 拒绝而触发 OOM trap: {}",
        text(&trapped_grow)
    );
    capped_inst.destroy();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pooled_reentry_uses_idle_slot_and_returns_unavailable_when_all_slots_busy() {
    let wasm = probe_wasm();
    let temp = TempDir::new().expect("创建临时目录");
    let perms = permissions_for(&temp);
    let opts = b"concurrency = \"pooled\"\npool_size = 2\n";
    let publisher = b"ed25519:0102030400000000000000000000000000000000000000000000000000000000";

    let hub = ParkHub::default();
    let api = make_host_api(&hub, b"test.probe@1.0.0#01020304");
    let inst = TestInstance::open_with_options(&wasm, perms.as_bytes(), opts, 0, None, Some(&api))
        .await
        .expect("装入 pooled(2) 实例");

    // 顺手核对畸形 origin（项数不是 3 的倍数）立即返回 InvalidArgument 并释放入站 own 句柄
    let mut bad_origin = plain_inbound(90, "slot-ping", b"bad");
    bad_origin.origin = encode_list(&[b"test.driver", b"1.0.0"]);
    bad_origin.handles = encode_handles(&[33, 44 | handle::BORROW_FLAG]);
    let bad_out = inst
        .invoke_raw(bad_origin)
        .recv_timeout(Duration::from_secs(2))
        .expect("畸形 origin 立即返回");
    assert_eq!(bad_out.code, status::INVALID_ARGUMENT, "{}", text(&bad_out));
    assert_eq!(hub.released_handles(), vec![33]);

    // 1. 外层调用 outer-0 占住实例 0 并挂起在宿主回调
    let outer0 = inst.invoke_raw(plain_inbound(1, "park-invoke", b"outer-0"));
    assert!(hub.wait_until_entered("outer-0", Duration::from_secs(5)));

    // 此时实例 1 空闲：带有本插件 origin 的自调用重入应正常调度到实例 1 并成功返回！
    let self_origin = encode_list(&[
        b"test.driver",
        b"1.0.0",
        publisher,
        b"test.probe",
        b"1.0.0",
        publisher,
    ]);
    let mut reentry_ok = plain_inbound(2, "slot-ping", b"inner-ok");
    reentry_ok.origin = self_origin.clone();
    let r1_out = inst
        .invoke_raw(reentry_ok)
        .recv_timeout(Duration::from_secs(2))
        .expect("有空闲实例时重入应成功返回");
    assert_eq!(
        r1_out.code,
        status::OK,
        "池内有空闲实例 1 时重入调用不应被拒绝: {}",
        text(&r1_out)
    );
    assert!(
        text(&r1_out).starts_with("seq=1;") && text(&r1_out).ends_with("tag=inner-ok"),
        "重入调用应在实例 1 上执行: {}",
        text(&r1_out)
    );

    // 2. 再发起 outer-1 占住实例 1，使池内两个实例都在忙
    let outer1 = inst.invoke_raw(plain_inbound(3, "park-invoke", b"outer-1"));
    assert!(hub.wait_until_entered("outer-1", Duration::from_secs(5)));

    // 此时实例 0 与实例 1 全部在忙：再次重入本插件必须立即返回 Unavailable（可重试）并释放 own 句柄，绝不死锁
    let mut reentry_busy = plain_inbound(4, "slot-ping", b"inner-busy");
    reentry_busy.origin = self_origin;
    reentry_busy.handles = encode_handles(&[77, 88 | handle::BORROW_FLAG]);
    let r2_out = inst
        .invoke_raw(reentry_busy)
        .recv_timeout(Duration::from_secs(2))
        .expect("全部实例在忙时重入应立即返回 Unavailable");
    assert_eq!(r2_out.code, status::UNAVAILABLE, "{}", text(&r2_out));
    assert!(
        r2_out.retryable,
        "重入返回的 Unavailable 必须标记为 retryable"
    );
    assert_eq!(hub.released_handles(), vec![33, 77]);

    assert!(hub.release_one("outer-0", b"done-0"));
    assert!(hub.release_one("outer-1", b"done-1"));
    assert_eq!(
        outer0.recv_timeout(Duration::from_secs(5)).unwrap().code,
        status::OK
    );
    assert_eq!(
        outer1.recv_timeout(Duration::from_secs(5)).unwrap().code,
        status::OK
    );
    inst.destroy();

    // 3. 假内核无 plugin_id 路径（ZBytes::EMPTY）：有空闲槽位时正常调度，全忙且 outbound_inflight > 0 时立即返回 Unavailable
    let hub_no_id = ParkHub::default();
    let api_no_id = make_host_api(&hub_no_id, b"");
    let inst_no_id =
        TestInstance::open_with_options(&wasm, perms.as_bytes(), opts, 0, None, Some(&api_no_id))
            .await
            .expect("装入无 plugin_id 的 pooled(2) 实例");
    let f0 = inst_no_id.invoke_raw(plain_inbound(10, "park-invoke", b"f0"));
    assert!(hub_no_id.wait_until_entered("f0", Duration::from_secs(5)));
    let f_inner_ok = inst_no_id
        .invoke_raw(plain_inbound(11, "slot-ping", b"f-ok"))
        .recv_timeout(Duration::from_secs(2))
        .expect("无 plugin_id 但有空闲槽位时应成功调度");
    assert_eq!(f_inner_ok.code, status::OK);

    let f1 = inst_no_id.invoke_raw(plain_inbound(12, "park-invoke", b"f1"));
    assert!(hub_no_id.wait_until_entered("f1", Duration::from_secs(5)));
    let f_inner_busy = inst_no_id
        .invoke_raw(plain_inbound(13, "slot-ping", b"f-busy"))
        .recv_timeout(Duration::from_secs(2))
        .expect("无 plugin_id 且全忙有出站在途时立即返回 Unavailable");
    assert_eq!(f_inner_busy.code, status::UNAVAILABLE);
    assert!(f_inner_busy.retryable);
    assert!(hub_no_id.release_one("f0", b"ok"));
    assert!(hub_no_id.release_one("f1", b"ok"));
    assert_eq!(
        f0.recv_timeout(Duration::from_secs(5)).unwrap().code,
        status::OK
    );
    assert_eq!(
        f1.recv_timeout(Duration::from_secs(5)).unwrap().code,
        status::OK
    );
    inst_no_id.destroy();

    // 4. 生命周期成员失败传播：init 或 start 任一成员返回错误则立即传播该错误码
    let fail_init_inst =
        TestInstance::open_with_options(&wasm, perms.as_bytes(), opts, 0, None, Some(&api_no_id))
            .await
            .unwrap();
    assert_eq!(
        fail_init_inst
            .begin_init_with(b"fail-init")
            .recv_timeout(Duration::from_secs(5))
            .unwrap(),
        status::INVALID_ARGUMENT
    );
    fail_init_inst.destroy();

    let fail_start_inst =
        TestInstance::open_with_options(&wasm, perms.as_bytes(), opts, 0, None, Some(&api_no_id))
            .await
            .unwrap();
    assert_eq!(
        fail_start_inst
            .begin_init_with(b"fail-start")
            .recv_timeout(Duration::from_secs(5))
            .unwrap(),
        status::OK
    );
    assert_eq!(
        fail_start_inst
            .begin_start()
            .recv_timeout(Duration::from_secs(5))
            .unwrap(),
        status::INVALID_ARGUMENT
    );
    fail_start_inst.destroy();
}

/// 回归测试（Issue 1）：
/// 1. 单槽位对同一 `(interface, attrs)` 注册两次必须得到两个不同注册号 `h1 != h2`，
///    `unregister(h1)` 成功且保留 `h2`，重复 `unregister(h1)` 返回 `NotFound`，`unregister(h2)` 成功；
/// 2. `pooled(pool_size = 2)` 下两槽位在 `init` 中注册同一能力（内核只收到 1 次 `register`），
///    随后两槽位在 `stop` 中各自调用 `unregister(h)` 均成功（内核只收到 1 次 `unregister`），
///    且同一槽位对同一 `h` 重复 `unregister` 返回 `NotFound`。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn issue1_registration_ordinals_and_pooled_unregister_ownership() {
    let wasm = probe_wasm();
    let temp = TempDir::new().expect("创建临时目录");
    let perms = permissions_for(&temp);

    // 1. 单槽位同键连续注册两次
    {
        let hub = ParkHub::default();
        let api = make_host_api(&hub, b"test.probe@1.0.0#7q3kx2ab");
        let inst =
            TestInstance::open_with_options(&wasm, perms.as_bytes(), b"", 0, None, Some(&api))
                .await
                .expect("装入 serial 实例");

        let r1 = inst
            .invoke_raw(plain_inbound(1, "register-iface", b"test.echo/echo@1.0.0"))
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        let r2 = inst
            .invoke_raw(plain_inbound(2, "register-iface", b"test.echo/echo@1.0.0"))
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        assert_eq!(r1.code, status::OK, "{}", text(&r1));
        assert_eq!(r2.code, status::OK, "{}", text(&r2));
        let h1: u64 = text(&r1).parse().unwrap();
        let h2: u64 = text(&r2).parse().unwrap();
        assert_ne!(
            h1, h2,
            "同一槽位对相同 (interface, attrs) 连续注册两次必须向内核登记两次并返回不同注册号"
        );
        assert_eq!(hub.register_calls.load(Ordering::SeqCst), 2);

        let u1 = inst
            .invoke_raw(plain_inbound(3, "unregister-id", h1.to_string().as_bytes()))
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        assert_eq!(u1.code, status::OK, "{}", text(&u1));
        assert!(
            hub.live_registrations.lock().unwrap().contains(&h2),
            "撤回 h1 后 h2 仍应保留在内核注册表中"
        );

        let u1_dup = inst
            .invoke_raw(plain_inbound(4, "unregister-id", h1.to_string().as_bytes()))
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        assert_eq!(
            u1_dup.code,
            status::NOT_FOUND,
            "重复撤回同一注册号应返回 NOT_FOUND: {}",
            text(&u1_dup)
        );

        let u2 = inst
            .invoke_raw(plain_inbound(5, "unregister-id", h2.to_string().as_bytes()))
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        assert_eq!(u2.code, status::OK, "{}", text(&u2));
        assert!(hub.live_registrations.lock().unwrap().is_empty());
        inst.destroy();
    }

    // 2. pooled(pool_size = 2)：init 注册去重，stop 多槽位各自 unregister(h) 全部成功且内核只收到 1 次 unregister
    {
        let hub = ParkHub::default();
        let api = make_host_api(&hub, b"test.probe@1.0.0#7q3kx2ab");
        let opts = b"concurrency = \"pooled\"\npool_size = 2\n";
        let inst =
            TestInstance::open_with_options(&wasm, perms.as_bytes(), opts, 0, None, Some(&api))
                .await
                .expect("装入 pooled(2) 实例");

        assert_eq!(
            inst.begin_init_with(b"unregister-on-stop")
                .recv_timeout(Duration::from_secs(5))
                .unwrap(),
            status::OK
        );
        assert_eq!(
            hub.register_calls.load(Ordering::SeqCst),
            1,
            "池内 2 个槽位 init 注册同一能力只应向内核调用 1 次 register"
        );

        assert_eq!(
            inst.begin_stop()
                .recv_timeout(Duration::from_secs(5))
                .expect("stop 完成"),
            status::OK,
            "池内两个槽位在 stop 中各自 unregister 自己的注册号应当全部成功"
        );
        assert_eq!(
            hub.unregister_calls.load(Ordering::SeqCst),
            1,
            "池内两个槽位撤回同一共享注册号时只应向内核调用 1 次 unregister"
        );
        inst.destroy();
    }

    // 2b. pooled(pool_size = 2)：init 内部先 register 再立即 unregister，槽位 0 与槽位 1 的 init 均应成功
    {
        let hub = ParkHub::default();
        let api = make_host_api(&hub, b"test.probe@1.0.0#7q3kx2ab");
        let opts = b"concurrency = \"pooled\"\npool_size = 2\n";
        let inst =
            TestInstance::open_with_options(&wasm, perms.as_bytes(), opts, 0, None, Some(&api))
                .await
                .expect("装入 pooled(2) 实例");

        assert_eq!(
            inst.begin_init_with(b"register-and-unregister-in-init")
                .recv_timeout(Duration::from_secs(5))
                .expect("init 完成"),
            status::OK,
            "init 内执行 register + unregister 时槽位 1 复用注册号后也应拥有本地持有权使 unregister 成功"
        );
        assert_eq!(hub.register_calls.load(Ordering::SeqCst), 1);
        assert_eq!(hub.unregister_calls.load(Ordering::SeqCst), 1);
        inst.destroy();
    }

    // 3. pooled(pool_size = 2)：同一槽位重复 unregister(h) 必须返回 NotFound，另一槽位首次 unregister(h) 仍成功
    {
        let hub = ParkHub::default();
        let api = make_host_api(&hub, b"test.probe@1.0.0#7q3kx2ab");
        let opts = b"concurrency = \"pooled\"\npool_size = 2\n";
        let inst =
            TestInstance::open_with_options(&wasm, perms.as_bytes(), opts, 0, None, Some(&api))
                .await
                .unwrap();
        assert_eq!(
            inst.begin_init()
                .recv_timeout(Duration::from_secs(5))
                .unwrap(),
            status::OK
        );
        let id_out = inst
            .invoke_raw(plain_inbound(10, "init-reg-id", b""))
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        let h: u64 = text(&id_out).parse().unwrap();
        assert!(h > 0);

        // 槽位 0（最小空闲编号）首次 unregister(h) 成功，槽位 0 再次 unregister(h) 返回 NotFound
        let first_u = inst
            .invoke_raw(plain_inbound(11, "unregister-id", h.to_string().as_bytes()))
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        assert_eq!(first_u.code, status::OK, "{}", text(&first_u));

        let dup_u_slot0 = inst
            .invoke_raw(plain_inbound(12, "unregister-id", h.to_string().as_bytes()))
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        assert_eq!(
            dup_u_slot0.code,
            status::NOT_FOUND,
            "槽位 0 重复 unregister(h) 必须返回 NOT_FOUND"
        );

        // 占住槽位 0，让槽位 1 执行首次 unregister(h)：应当成功，再次在槽位 1 执行则返回 NotFound
        let hold0 = inst.invoke_raw(plain_inbound(13, "park-invoke", b"hold-s0"));
        assert!(hub.wait_until_entered("hold-s0", Duration::from_secs(5)));

        let first_u_slot1 = inst
            .invoke_raw(plain_inbound(14, "unregister-id", h.to_string().as_bytes()))
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        assert_eq!(first_u_slot1.code, status::OK, "{}", text(&first_u_slot1));

        let dup_u_slot1 = inst
            .invoke_raw(plain_inbound(15, "unregister-id", h.to_string().as_bytes()))
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        assert_eq!(dup_u_slot1.code, status::NOT_FOUND);
        assert_eq!(hub.unregister_calls.load(Ordering::SeqCst), 1);

        assert!(hub.release_one("hold-s0", b"ok"));
        assert_eq!(
            hold0.recv_timeout(Duration::from_secs(5)).unwrap().code,
            status::OK
        );
        inst.destroy();
    }
}

/// 回归测试（Issue 2）：
/// `serial`（`pool_size = 1`）下调用 1 占住槽位，调用 2 与调用 3 依次入队等待；
/// 当调用 2 被取消（或 deadline 超时）且恰好消费了调用 1 归还槽位发出的 `notify_one()` 时，
/// 调用 2 退出前必须接力 `notify_one()` 唤醒调用 3，调用 3 绝不能挂死！
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn issue2_acquire_slot_relays_wakeup_when_queued_waiter_cancels_or_expires() {
    let wasm = probe_wasm();
    let temp = TempDir::new().expect("创建临时目录");
    let perms = permissions_for(&temp);
    let hub = ParkHub::default();
    let api = make_host_api(&hub, b"test.probe@1.0.0#7q3kx2ab");
    let inst = TestInstance::open_with_options(&wasm, perms.as_bytes(), b"", 0, None, Some(&api))
        .await
        .expect("装入 serial 实例");

    // 1. 排队者取消接力：通过 wait_queued_waiters 精确等待 c2、c3 依序入队，再触发取消与释放
    for round in 0..8u64 {
        let base = round * 10 + 1;
        let tag = format!("hold-r{round}");
        let c1 = inst.invoke_raw(plain_inbound(base, "park-invoke", tag.as_bytes()));
        assert!(hub.wait_until_entered(&tag, Duration::from_secs(5)));

        let c2 = inst.invoke_raw(plain_inbound(base + 1, "slot-ping", b"queued-cancel"));
        assert!(
            inst.wait_queued_waiters(1, Duration::from_secs(5)),
            "c2 应进入排队队列队头"
        );
        let c3 = inst.invoke_raw(plain_inbound(base + 2, "slot-ping", b"queued-survivor"));
        assert!(
            inst.wait_queued_waiters(2, Duration::from_secs(5)),
            "c3 应排在 c2 之后进入排队队列"
        );

        // 先置位 c2 的取消原子位，紧接着立刻释放 c1 触发 SlotLease::drop -> notify_one()
        inst.cancel(base + 1);
        assert!(hub.release_one(&tag, b"released"));

        assert_eq!(
            c1.recv_timeout(Duration::from_secs(5))
                .expect("c1 完成")
                .code,
            status::OK
        );
        assert_eq!(
            c2.recv_timeout(Duration::from_secs(5))
                .expect("c2 取消返回")
                .code,
            status::CANCELLED
        );
        let out3 = c3
            .recv_timeout(Duration::from_secs(5))
            .unwrap_or_else(|_| panic!("第 {round} 轮：排在后面的 c3 未收到接力唤醒而挂死！"));
        assert_eq!(out3.code, status::OK, "{}", text(&out3));
    }

    // 2. 排队者 deadline 到期退出：精确确认 c2、c3 已入队，等 c2 因 deadline 退出后释放 c1，c3 正常完成
    //    （单步精确命中“先吃 notify_one 再因 deadline 退出接力”的时钟边界已由 pool::tests 暂停时钟单测覆盖）
    {
        let c1 = inst.invoke_raw(plain_inbound(200, "park-invoke", b"hold-dl"));
        assert!(hub.wait_until_entered("hold-dl", Duration::from_secs(5)));

        let mut c2_req = plain_inbound(201, "slot-ping", b"queued-dl");
        c2_req.deadline_ms = 120;
        let c2 = inst.invoke_raw(c2_req);
        assert!(inst.wait_queued_waiters(1, Duration::from_secs(5)));
        let c3 = inst.invoke_raw(plain_inbound(202, "slot-ping", b"after-dl"));
        assert!(inst.wait_queued_waiters(2, Duration::from_secs(5)));

        assert_eq!(
            c2.recv_timeout(Duration::from_secs(5))
                .expect("c2 排队超时返回")
                .code,
            status::DEADLINE_EXCEEDED
        );
        assert!(hub.release_one("hold-dl", b"ok"));

        assert_eq!(
            c1.recv_timeout(Duration::from_secs(5)).unwrap().code,
            status::OK
        );
        let out3 = c3
            .recv_timeout(Duration::from_secs(5))
            .expect("deadline 超时的排队者退出后 c3 必须正常唤醒完成");
        assert_eq!(out3.code, status::OK, "{}", text(&out3));
    }

    inst.destroy();
}

/// 回归测试（Issue 3）：
/// `pool_size = 2` 下槽位 1 有一笔在途出站 `host.invoke`，槽位 0 调用 `host.cancel(...)`
/// 传入槽位 1 的真实宿主 `host_id` 或原始 `guest_id` 时，绝不能跨槽位误取消槽位 1 的在途调用！
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn issue3_outbound_cancel_does_not_hit_other_slots_inflight_calls() {
    let wasm = probe_wasm();
    let temp = TempDir::new().expect("创建临时目录");
    let perms = permissions_for(&temp);
    let opts = b"concurrency = \"pooled\"\npool_size = 2\n";
    let hub = ParkHub::default();
    let api = make_host_api(&hub, b"test.probe@1.0.0#7q3kx2ab");
    let inst = TestInstance::open_with_options(&wasm, perms.as_bytes(), opts, 0, None, Some(&api))
        .await
        .expect("装入 pooled(2) 实例");

    // 先占住槽位 0，使 victim 调用落到槽位 1 并挂起在出站 host.invoke
    let hold_s0 = inst.invoke_raw(plain_inbound(1, "park-invoke", b"occupy-s0"));
    assert!(hub.wait_until_entered("occupy-s0", Duration::from_secs(5)));

    let victim_s1 = inst.invoke_raw(plain_inbound(2, "park-invoke", b"victim-s1"));
    assert!(hub.wait_until_entered("victim-s1", Duration::from_secs(5)));
    let slot1_host_id = hub
        .active_call_id_of("victim-s1")
        .expect("应能拿到槽位 1 在途调用的宿主 call_id");

    // 释放槽位 0，使后续调用落到空闲的槽位 0，而槽位 1 的 victim-s1 仍在途
    assert!(hub.release_one("occupy-s0", b"freed"));
    assert_eq!(
        hold_s0.recv_timeout(Duration::from_secs(5)).unwrap().code,
        status::OK
    );

    // 槽位 0 尝试用槽位 1 的宿主 host_id 以及原始 guest_id(1000) 调用 host.cancel
    for forged_id in [slot1_host_id, 1_000u64] {
        let cancel_out = inst
            .invoke_raw(plain_inbound(
                30 + forged_id % 7,
                "cancel-outbound",
                forged_id.to_string().as_bytes(),
            ))
            .recv_timeout(Duration::from_secs(5))
            .expect("cancel-outbound 返回");
        assert_eq!(cancel_out.code, status::OK, "{}", text(&cancel_out));
    }

    assert!(
        hub.cancelled_call_ids().is_empty(),
        "槽位 0 未在途的 guest_id 不得触发宿主 ZHostApi.cancel，实际收到: {:?}",
        hub.cancelled_call_ids()
    );

    // 槽位 1 的在途调用未受影响，正常放行成功返回
    assert!(
        hub.release_one("victim-s1", b"still-alive"),
        "槽位 1 的在途调用不应被跨槽位误取消"
    );
    let victim_out = victim_s1
        .recv_timeout(Duration::from_secs(5))
        .expect("victim-s1 完成");
    assert_eq!(victim_out.code, status::OK, "{}", text(&victim_out));
    assert_eq!(text(&victim_out), "victim-s1:seq=1:still-alive");

    inst.destroy();
}
