//! 一元调用：提供者方法、入站元数据、出站 `host.invoke`。
//!
//! guest 不在工作区成员里，所以这里自己调用 `cargo build`。

use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use zpf_abi::{
    codec, handle, status, ZBytes, ZCall, ZCompletion, ZFrame, ZHostApi, ZLoaderVTable, ZResult,
};
use zpf_loader_wasm::{CallCanceller, GuestOutcome, RawInbound, TestInstance};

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

fn build_guest(root: &Path, crate_rel: &str, wasm_name: &str) -> PathBuf {
    static BUILD: Mutex<()> = Mutex::new(());
    let _guard = BUILD.lock().unwrap_or_else(|err| err.into_inner());
    if !target_installed() {
        panic!("缺少 wasm32-wasip2 目标，请先执行 rustup target add wasm32-wasip2");
    }
    let manifest = root.join(crate_rel).join("Cargo.toml");
    let output = Command::new("cargo")
        .args([
            "build",
            "--manifest-path",
            manifest.to_str().expect("清单路径是 UTF-8"),
            "--target",
            "wasm32-wasip2",
            "--offline",
        ])
        .current_dir(root)
        .output()
        .expect("启动 cargo 构建 guest");
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if !output.status.success() {
        panic!("构建 wasm guest 失败:\n{combined}");
    }
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .map_or_else(|| root.join(crate_rel).join("target"), PathBuf::from);
    let artifact = target.join("wasm32-wasip2/debug").join(wasm_name);
    assert!(artifact.is_file(), "找不到组件产物 {}", artifact.display());
    artifact
}

fn provider_wasm() -> PathBuf {
    static WASM: OnceLock<PathBuf> = OnceLock::new();
    WASM.get_or_init(|| {
        build_guest(
            &workspace_root(),
            "crates/zpf-conformance/plugins/echo-provider-wasm",
            "echo_provider_wasm.wasm",
        )
    })
    .clone()
}

fn consumer_wasm() -> PathBuf {
    static WASM: OnceLock<PathBuf> = OnceLock::new();
    WASM.get_or_init(|| {
        build_guest(
            &workspace_root(),
            "crates/zpf-conformance/plugins/echo-consumer-wasm",
            "echo_consumer_wasm.wasm",
        )
    })
    .clone()
}

fn permissions(data: &Path) -> String {
    format!("\"fs.write\" = [{:?}]\n", data.display().to_string())
}

fn temp_data(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "zpf-unary-{}-{}-{}",
        name,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("时钟")
            .as_nanos()
    ))
}

fn text(outcome: &GuestOutcome) -> String {
    String::from_utf8_lossy(&outcome.payload).into_owned()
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

/// 与内核 `ErrorCode::default_retryable` 相同。
fn default_retryable(code: u32) -> bool {
    matches!(code, 2 | 9)
}

struct Seen {
    lookup_interface: Mutex<String>,
    lookup_selector_len: AtomicUsize,
    lookup_mode: AtomicU8,
    method: Mutex<String>,
    payload: Mutex<Vec<u8>>,
    caller_len: AtomicUsize,
    origin_len: AtomicUsize,
    origin_bytes: Mutex<Vec<u8>>,
    traceparent_bytes: Mutex<Vec<u8>>,
    deadline_ms: AtomicU64,
    call_id: AtomicU64,
    target: AtomicU64,
    codec: AtomicU8,
    entered: AtomicBool,
    hold: AtomicBool,
    pending: Mutex<Option<ZCompletion>>,
    released: Mutex<Vec<u64>>,
    /// 非 0 时，假内核的完成回调带上这个句柄。
    reply_handle: AtomicU64,
    inbound_id: AtomicU64,
    after_log: AtomicBool,
    released_after_log: AtomicBool,
    canceller: Mutex<Option<CallCanceller>>,
    /// guest 出站 `invoke` 写进 `ZCall.handles` 的原始字节。
    outbound_handles: Mutex<Vec<u8>>,
    /// 非空时，假内核的完成回调按顺序带上这些句柄（可含借用位）。
    reply_handles: Mutex<Vec<u64>>,
    /// `register_anonymous` 收到的 token。没调用过是 `u64::MAX`。
    anon_token: AtomicU64,
}

impl Default for Seen {
    fn default() -> Self {
        Self {
            lookup_interface: Mutex::new(String::new()),
            lookup_selector_len: AtomicUsize::new(0),
            lookup_mode: AtomicU8::new(0xff),
            method: Mutex::new(String::new()),
            payload: Mutex::new(Vec::new()),
            caller_len: AtomicUsize::new(usize::MAX),
            origin_len: AtomicUsize::new(usize::MAX),
            origin_bytes: Mutex::new(Vec::new()),
            traceparent_bytes: Mutex::new(Vec::new()),
            deadline_ms: AtomicU64::new(u64::MAX),
            call_id: AtomicU64::new(u64::MAX),
            target: AtomicU64::new(0),
            codec: AtomicU8::new(0xff),
            entered: AtomicBool::new(false),
            hold: AtomicBool::new(false),
            pending: Mutex::new(None),
            released: Mutex::new(Vec::new()),
            reply_handle: AtomicU64::new(0),
            inbound_id: AtomicU64::new(0),
            after_log: AtomicBool::new(false),
            released_after_log: AtomicBool::new(false),
            canceller: Mutex::new(None),
            outbound_handles: Mutex::new(Vec::new()),
            reply_handles: Mutex::new(Vec::new()),
            anon_token: AtomicU64::new(u64::MAX),
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|err| err.into_inner())
}

unsafe fn slice_of(bytes: &ZBytes) -> &[u8] {
    if bytes.len == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(bytes.ptr, bytes.len) }
    }
}

fn owned_bytes(bytes: &[u8]) -> ZBytes {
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

fn unavailable(message: &'static str) -> ZResult {
    ZResult::err(
        status::UNAVAILABLE,
        true,
        ZBytes::borrowed(message.as_bytes()),
    )
}

unsafe extern "C" fn stub_register(
    _: *mut c_void,
    mut interface: ZBytes,
    mut attrs: ZBytes,
) -> ZResult {
    unsafe {
        interface.release();
        attrs.release();
    }
    unavailable("register 桩")
}

unsafe extern "C" fn fake_register_anonymous(host: *mut c_void, token: u64) -> ZResult {
    if !host.is_null() {
        let seen = unsafe { &*host.cast::<Seen>() };
        seen.anon_token.store(token, Ordering::SeqCst);
    }
    // 句柄 9 与 token 7 故意不同，避免把登记号误当成 object-id。
    ZResult::ok(owned_bytes(&9u64.to_le_bytes()), codec::RAW)
}

unsafe extern "C" fn fake_lookup_one(
    host: *mut c_void,
    mut req: ZBytes,
    mut selector: ZBytes,
    mode: u8,
) -> ZResult {
    let seen = unsafe { &*host.cast::<Seen>() };
    let interface = String::from_utf8_lossy(unsafe { slice_of(&req) }).into_owned();
    *lock(&seen.lookup_interface) = interface;
    seen.lookup_selector_len
        .store(selector.len, Ordering::SeqCst);
    seen.lookup_mode.store(mode, Ordering::SeqCst);
    unsafe {
        req.release();
        selector.release();
    }
    ZResult::ok(owned_bytes(&42u64.to_le_bytes()), codec::RAW)
}

unsafe extern "C" fn stub_lookup_all(
    _: *mut c_void,
    mut req: ZBytes,
    mut selector: ZBytes,
) -> ZResult {
    unsafe {
        req.release();
        selector.release();
    }
    unavailable("lookup_all 桩")
}

unsafe extern "C" fn fake_invoke(
    host: *mut c_void,
    handle: u64,
    mut call: ZCall,
    done: ZCompletion,
) {
    let seen = unsafe { &*host.cast::<Seen>() };
    let method = String::from_utf8_lossy(unsafe { slice_of(&call.method) }).into_owned();
    let payload = unsafe { slice_of(&call.payload) }.to_vec();
    *lock(&seen.method) = method;
    *lock(&seen.payload) = payload;
    seen.caller_len.store(call.caller.len, Ordering::SeqCst);
    seen.origin_len.store(call.origin.len, Ordering::SeqCst);
    *lock(&seen.origin_bytes) = unsafe { slice_of(&call.origin) }.to_vec();
    *lock(&seen.traceparent_bytes) = unsafe { slice_of(&call.traceparent) }.to_vec();
    seen.deadline_ms.store(call.deadline_ms, Ordering::SeqCst);
    seen.call_id.store(call.call_id, Ordering::SeqCst);
    seen.target.store(handle, Ordering::SeqCst);
    seen.codec.store(call.codec, Ordering::SeqCst);
    let reply_codec = call.codec;
    *lock(&seen.outbound_handles) = unsafe { slice_of(&call.handles) }.to_vec();
    seen.entered.store(true, Ordering::SeqCst);
    unsafe { release_call(&mut call) };
    if seen.hold.load(Ordering::SeqCst) {
        *lock(&seen.pending) = Some(done);
        return;
    }
    let mut ids = lock(&seen.reply_handles).clone();
    let reply_handle = seen.reply_handle.load(Ordering::SeqCst);
    if reply_handle != 0 {
        ids.push(reply_handle);
    }
    let handle_bytes: Vec<u8> = ids.iter().copied().flat_map(u64::to_le_bytes).collect();
    let mut result = ZResult::ok(ZBytes::borrowed(b"pong"), reply_codec);
    if !handle_bytes.is_empty() {
        result.handles = ZBytes::borrowed(&handle_bytes);
    }
    unsafe { (done.complete)(done.ctx, result) };
}

unsafe extern "C" fn stub_cancel(_: *mut c_void, _: u64) {}

unsafe extern "C" fn stub_open_stream(
    _: *mut c_void,
    _: u64,
    mut call: ZCall,
    _: u64,
    done: ZCompletion,
) {
    unsafe { release_call(&mut call) };
    unsafe { (done.complete)(done.ctx, unavailable("open_stream 桩")) };
}

unsafe extern "C" fn stub_stream_frame(_: *mut c_void, _: u64, mut frame: ZFrame) {
    unsafe { frame.data.release() };
}

unsafe extern "C" fn stub_stream_grant(_: *mut c_void, _: u64, _: u32) {}

unsafe extern "C" fn stub_release_handle(host: *mut c_void, handle: u64) -> ZResult {
    if !host.is_null() {
        let seen = unsafe { &*host.cast::<Seen>() };
        lock(&seen.released).push(handle);
        if seen.after_log.load(Ordering::SeqCst) {
            seen.released_after_log.store(true, Ordering::SeqCst);
        }
    }
    ZResult::ok(ZBytes::EMPTY, codec::RAW)
}

unsafe extern "C" fn stub_log(host: *mut c_void, _: u32, mut message: ZBytes) {
    let text = String::from_utf8_lossy(unsafe { slice_of(&message) }).into_owned();
    unsafe { message.release() };
    if text != "after-invoke" || host.is_null() {
        return;
    }
    let seen = unsafe { &*host.cast::<Seen>() };
    seen.after_log.store(true, Ordering::SeqCst);
    let call_id = seen.inbound_id.load(Ordering::SeqCst);
    if let Some(cancel) = lock(&seen.canceller).as_ref() {
        cancel.cancel(call_id);
    }
}

unsafe extern "C" fn stub_register_loader(
    _: *mut c_void,
    mut kind: ZBytes,
    _: *mut c_void,
    _: *const ZLoaderVTable,
) -> ZResult {
    unsafe { kind.release() };
    unavailable("register_loader 桩")
}

unsafe extern "C" fn stub_unregister(_: *mut c_void, _: u64) -> ZResult {
    unavailable("unregister 桩")
}

fn fake_host(seen: &Seen) -> ZHostApi {
    ZHostApi {
        size: std::mem::size_of::<ZHostApi>(),
        host: std::ptr::from_ref(seen).cast_mut().cast(),
        plugin_id: ZBytes::borrowed(b"test.consumer@1.0.0#00"),
        worker_threads: 0,
        _pad: 0,
        register: stub_register,
        register_anonymous: fake_register_anonymous,
        lookup_one: fake_lookup_one,
        lookup_all: stub_lookup_all,
        invoke: fake_invoke,
        cancel: stub_cancel,
        open_stream: stub_open_stream,
        stream_frame: stub_stream_frame,
        stream_grant: stub_stream_grant,
        release_handle: stub_release_handle,
        log: stub_log,
        register_loader: stub_register_loader,
        unregister: stub_unregister,
    }
}

async fn load_provider(name: &str) -> zpf_loader_wasm::LoadedComponent {
    let data = temp_data(name);
    let perms = permissions(&data);
    zpf_loader_wasm::load_for_test(&provider_wasm(), perms.as_bytes(), None)
        .await
        .expect("装入提供者")
}

#[tokio::test]
async fn echo_原样返回载荷与编码() {
    let loaded = load_provider("echo").await;
    for codec_byte in [codec::CBOR, codec::JSON, codec::RAW] {
        let out = loaded.call("echo", b"hi", codec_byte).await;
        assert_eq!(out.code, status::OK, "{}", text(&out));
        assert_eq!(out.payload, b"hi");
        assert_eq!(out.codec, codec_byte);
    }
}

#[tokio::test]
async fn fail_按错误码失败且可重试与内核一致() {
    let loaded = load_provider("fail").await;
    for code in 1u32..=10 {
        let out = loaded
            .call("fail", code.to_string().as_bytes(), codec::RAW)
            .await;
        assert_eq!(out.code, code, "{}", text(&out));
        assert_eq!(
            out.retryable,
            default_retryable(code),
            "错误码 {code} 的 retryable"
        );
        assert!(text(&out).contains("fail 方法按请求失败"), "{}", text(&out));
    }
    let bad = loaded.call("fail", b"nope", codec::RAW).await;
    assert_eq!(bad.code, status::INVALID_ARGUMENT, "{}", text(&bad));
    assert_eq!(bad.details, None);
}

#[tokio::test]
async fn guest_返回_error_details_经虚表原样透传到宿主() {
    let data = temp_data("fail-details");
    let perms = permissions(&data);
    let inst = TestInstance::open(&provider_wasm(), perms.as_bytes(), None, None)
        .await
        .expect("装入提供者");
    let detail_bytes = vec![0x00, 0x7f, b'z', b'p', b'f', 0xff];
    let out = wait_outcome(inst.invoke_raw(plain_inbound(31, 0, "fail-details", &detail_bytes)));
    assert_eq!(out.code, status::INVALID_ARGUMENT, "{}", text(&out));
    assert!(!out.retryable);
    assert!(text(&out).contains("fail-details"), "{}", text(&out));
    assert_eq!(out.details.as_deref(), Some(detail_bytes.as_slice()));

    // 空 details 归一为 ZBytes::EMPTY（宿主收到 None）
    let empty_out = wait_outcome(inst.invoke_raw(plain_inbound(32, 0, "fail-details", b"")));
    assert_eq!(empty_out.code, status::INVALID_ARGUMENT);
    assert_eq!(empty_out.details, None);
    inst.destroy();
}

#[tokio::test]
async fn 未知方法返回_invalid_argument() {
    let loaded = load_provider("unknown").await;
    let out = loaded.call("no-such-method", b"x", codec::RAW).await;
    assert_eq!(out.code, status::INVALID_ARGUMENT, "{}", text(&out));
    assert!(!out.retryable);
}

#[tokio::test]
async fn 入站调用带上元数据与句柄位() {
    let data = temp_data("meta");
    let perms = permissions(&data);
    let inst = TestInstance::open(&provider_wasm(), perms.as_bytes(), None, None)
        .await
        .expect("装入提供者");
    let borrowed = 2 | handle::BORROW_FLAG;
    let expected = format!(
        "caller=app@1#ff;origin=app,1.0.0,ff;trace=00-trace;deadline=99;headers=x-req=1,x-b=two;object=7;handles=1,{borrowed}"
    );
    let done = inst.invoke_raw(RawInbound {
        call_id: 3,
        object_id: 7,
        method: "meta".into(),
        payload: Vec::new(),
        codec: codec::RAW,
        caller: b"app@1#ff".to_vec(),
        origin: encode_list(&[b"app", b"1.0.0", b"ff"]),
        traceparent: b"00-trace".to_vec(),
        headers: encode_list(&[b"x-req", b"1", b"x-b", b"two"]),
        handles: [1u64, borrowed]
            .into_iter()
            .flat_map(u64::to_le_bytes)
            .collect(),
        deadline_ms: 99,
    });
    let out = done
        .recv_timeout(Duration::from_secs(10))
        .expect("入站调用没有完成");
    assert_eq!(out.code, status::OK, "{}", text(&out));
    assert_eq!(text(&out), expected);
    inst.destroy();
}

#[tokio::test]
async fn 应答句柄原样交回_借用位则是插件故障() {
    let loaded = load_provider("handles").await;
    let ok = loaded.call("give-handle", b"", codec::RAW).await;
    assert_eq!(ok.code, status::OK, "{}", text(&ok));
    assert_eq!(ok.handles, vec![5]);

    let bad = loaded.call("bad-handle", b"", codec::RAW).await;
    assert_eq!(bad.code, status::PLUGIN_FAULT, "{}", text(&bad));
    assert!(bad.retryable, "PluginFault 默认可重试，内核据此标成致命");
    assert!(bad.handles.is_empty(), "置位借用位的句柄表不能写进 ZResult");
}

#[tokio::test]
async fn 消费者_ping_调用宿主_invoke_且_caller_为空() {
    let seen = Seen::default();
    let api = fake_host(&seen);
    let data = temp_data("ping");
    let perms = permissions(&data);
    let loaded = zpf_loader_wasm::load_for_test(&consumer_wasm(), perms.as_bytes(), Some(&api))
        .await
        .expect("装入消费者");
    let init = loaded.init(&[]).await;
    assert_eq!(init.code, status::OK, "{}", text(&init));
    assert_eq!(
        lock(&seen.lookup_interface).as_str(),
        "test.echo/echo@1.0.0"
    );
    assert_eq!(seen.lookup_selector_len.load(Ordering::SeqCst), 0);
    assert_eq!(seen.lookup_mode.load(Ordering::SeqCst), 0);

    let out = loaded.call("ping", b"hi", codec::JSON).await;
    assert_eq!(out.code, status::OK, "{}", text(&out));
    assert_eq!(out.payload, b"pong");
    assert_eq!(out.codec, codec::JSON);
    assert_eq!(lock(&seen.method).as_str(), "echo");
    assert_eq!(lock(&seen.payload).as_slice(), b"hi");
    assert_eq!(seen.caller_len.load(Ordering::SeqCst), 0, "caller 由内核填");
    assert_eq!(seen.origin_len.load(Ordering::SeqCst), 0, "origin 由内核填");
    assert_eq!(seen.deadline_ms.load(Ordering::SeqCst), 42);
    assert_eq!(seen.call_id.load(Ordering::SeqCst), 11);
    assert_eq!(seen.target.load(Ordering::SeqCst), 42);
    assert_eq!(seen.codec.load(Ordering::SeqCst), codec::JSON);
}

#[tokio::test]
async fn 出站_invoke_等待期间_destroy_以取消结束() {
    let seen = Seen::default();
    seen.hold.store(true, Ordering::SeqCst);
    let api = fake_host(&seen);
    let data = temp_data("cancel-invoke");
    let perms = permissions(&data);
    let inst = TestInstance::open(&consumer_wasm(), perms.as_bytes(), None, Some(&api))
        .await
        .expect("装入消费者");
    let init = inst.begin_init();
    assert_eq!(
        init.recv_timeout(Duration::from_secs(10))
            .expect("init 没有完成"),
        status::OK
    );
    let done = inst.begin_call(9, "ping", b"wait");
    let start = std::time::Instant::now();
    while !seen.entered.load(Ordering::SeqCst) {
        if start.elapsed() > Duration::from_secs(10) {
            panic!("guest 没有进入 host.invoke");
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        inst.destroy();
        let _ = tx.send(());
    });
    rx.recv_timeout(Duration::from_secs(10))
        .expect("destroy 没有在在途 host.invoke 结束后返回");
    assert_eq!(
        done.recv_timeout(Duration::from_secs(1))
            .expect("完成回调没有被调用"),
        status::CANCELLED
    );
    let pending = lock(&seen.pending).take();
    if let Some(pending) = pending {
        let result = ZResult::err(status::CANCELLED, false, ZBytes::borrowed(b"late"));
        unsafe { (pending.complete)(pending.ctx, result) };
    }
}

fn wait_entered(seen: &Seen) {
    let start = std::time::Instant::now();
    while !seen.entered.load(Ordering::SeqCst) {
        if start.elapsed() > Duration::from_secs(10) {
            panic!("guest 没有进入 host.invoke");
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn finish_pending(seen: &Seen, result: ZResult) {
    let pending = lock(&seen.pending).take().expect("完成回调还在");
    unsafe { (pending.complete)(pending.ctx, result) };
}

#[tokio::test]
async fn 取消出站_invoke_时释放应答句柄() {
    let seen = Seen::default();
    seen.hold.store(true, Ordering::SeqCst);
    let api = fake_host(&seen);
    let data = temp_data("release-on-cancel");
    let perms = permissions(&data);
    let inst = TestInstance::open(&consumer_wasm(), perms.as_bytes(), None, Some(&api))
        .await
        .expect("装入消费者");
    let init = inst.begin_init();
    assert_eq!(
        init.recv_timeout(Duration::from_secs(10))
            .expect("init 没有完成"),
        status::OK
    );
    let done = inst.begin_call(9, "ping", b"wait");
    wait_entered(&seen);
    inst.cancel(9);
    assert_eq!(
        done.recv_timeout(Duration::from_secs(10))
            .expect("取消后入站调用没有结束"),
        status::CANCELLED
    );
    let handle_bytes = 77u64.to_le_bytes();
    let mut result = ZResult::ok(ZBytes::borrowed(b"late"), codec::RAW);
    result.handles = ZBytes::borrowed(&handle_bytes);
    finish_pending(&seen, result);
    assert_eq!(lock(&seen.released).as_slice(), &[77]);
}

#[tokio::test]
async fn 取消后_stop_里的_invoke_会等到完成回调() {
    let seen = Seen::default();
    seen.hold.store(true, Ordering::SeqCst);
    let api = fake_host(&seen);
    let data = temp_data("stop-after-cancel");
    let perms = permissions(&data);
    let inst = TestInstance::open(&consumer_wasm(), perms.as_bytes(), None, Some(&api))
        .await
        .expect("装入消费者");
    let init = inst.begin_init();
    assert_eq!(
        init.recv_timeout(Duration::from_secs(10))
            .expect("init 没有完成"),
        status::OK
    );
    let ping = inst.begin_call(9, "ping", b"wait");
    wait_entered(&seen);
    inst.cancel(9);
    assert_eq!(
        ping.recv_timeout(Duration::from_secs(10))
            .expect("取消后入站调用没有结束"),
        status::CANCELLED
    );
    finish_pending(
        &seen,
        ZResult::err(status::CANCELLED, false, ZBytes::borrowed(b"late")),
    );

    seen.entered.store(false, Ordering::SeqCst);
    let stop = inst.begin_stop();
    wait_entered(&seen);
    std::thread::sleep(Duration::from_millis(50));
    assert!(
        matches!(stop.try_recv(), Err(std::sync::mpsc::TryRecvError::Empty)),
        "stop 的 host.invoke 不应在完成回调之前变成取消"
    );
    assert_eq!(seen.call_id.load(Ordering::SeqCst), 12);
    assert_eq!(lock(&seen.payload).as_slice(), b"from-stop");
    finish_pending(&seen, ZResult::ok(ZBytes::borrowed(b"pong"), codec::RAW));
    assert_eq!(
        stop.recv_timeout(Duration::from_secs(10))
            .expect("stop 没有在完成回调之后结束"),
        status::OK
    );
}

#[tokio::test]
async fn guest_拿到句柄之后取消仍要释放且不交给内核() {
    let seen = Seen::default();
    seen.reply_handle.store(77, Ordering::SeqCst);
    seen.inbound_id.store(9, Ordering::SeqCst);
    let api = fake_host(&seen);
    let data = temp_data("release-after-reply");
    let perms = permissions(&data);
    let inst = TestInstance::open(&consumer_wasm(), perms.as_bytes(), None, Some(&api))
        .await
        .expect("装入消费者");
    *lock(&seen.canceller) = Some(inst.canceller());
    let init = inst.begin_init();
    assert_eq!(
        init.recv_timeout(Duration::from_secs(10))
            .expect("init 没有完成"),
        status::OK
    );
    let done = inst.invoke_raw(RawInbound {
        call_id: 9,
        object_id: 0,
        method: "ping".into(),
        payload: b"hi".to_vec(),
        codec: codec::RAW,
        caller: Vec::new(),
        origin: Vec::new(),
        traceparent: Vec::new(),
        headers: Vec::new(),
        handles: Vec::new(),
        deadline_ms: 0,
    });
    let out = done
        .recv_timeout(Duration::from_secs(10))
        .expect("入站调用没有完成");
    assert_eq!(out.code, status::CANCELLED, "{}", text(&out));
    assert!(
        out.handles.is_empty(),
        "取消后的应答不能把句柄交给内核: {:?}",
        out.handles
    );
    assert!(seen.after_log.load(Ordering::SeqCst), "guest 应先拿到句柄");
    assert_eq!(lock(&seen.released).as_slice(), &[77]);
    assert!(
        seen.released_after_log.load(Ordering::SeqCst),
        "释放必须发生在 guest 已经拿到句柄之后"
    );
}

fn encode_handles(ids: &[u64]) -> Vec<u8> {
    ids.iter().copied().flat_map(u64::to_le_bytes).collect()
}

fn plain_inbound(call_id: u64, object_id: u64, method: &str, payload: &[u8]) -> RawInbound {
    RawInbound {
        call_id,
        object_id,
        method: method.into(),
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

fn wait_outcome(done: std::sync::mpsc::Receiver<GuestOutcome>) -> GuestOutcome {
    done.recv_timeout(Duration::from_secs(10))
        .expect("入站调用没有完成")
}

/// 入站 `ZCall.handles` 里一个普通编号和一个置位 63 的编号，guest 看到的列表保留这一位。
#[tokio::test]
async fn 入站句柄列表保留借用位() {
    let data = temp_data("inbound-handles");
    let perms = permissions(&data);
    let inst = TestInstance::open(&provider_wasm(), perms.as_bytes(), None, None)
        .await
        .expect("装入提供者");
    let borrowed = 2 | handle::BORROW_FLAG;
    let mut inbound = plain_inbound(3, 0, "meta", b"");
    inbound.handles = encode_handles(&[1, borrowed]);
    let out = wait_outcome(inst.invoke_raw(inbound));
    assert_eq!(out.code, status::OK, "{}", text(&out));
    assert!(
        text(&out).ends_with(&format!("object=0;handles=1,{borrowed}")),
        "guest 应看到原样句柄，实际 {}",
        text(&out)
    );
}

/// guest 应答 `handles: [7]`。内核完成回调里的句柄是 8 字节小端 `7`。
#[tokio::test]
async fn 应答句柄_7_以八字节小端交回内核() {
    let data = temp_data("reply-seven");
    let perms = permissions(&data);
    let inst = TestInstance::open(&provider_wasm(), perms.as_bytes(), None, None)
        .await
        .expect("装入提供者");
    let out = wait_outcome(inst.invoke_raw(plain_inbound(4, 0, "reply-seven", b"")));
    assert_eq!(out.code, status::OK, "{}", text(&out));
    assert_eq!(
        out.handles,
        vec![7],
        "ZResult.handles 应是 8 字节小端 7，实际 {:?}",
        out.handles
    );
}

/// guest 应答 `handles: [1 << 63]`。内核收到 PluginFault，句柄表不写入 ZResult。
#[tokio::test]
async fn 应答借用位句柄是插件故障且不交付列表() {
    let data = temp_data("reply-borrow");
    let perms = permissions(&data);
    let inst = TestInstance::open(&provider_wasm(), perms.as_bytes(), None, None)
        .await
        .expect("装入提供者");
    let out = wait_outcome(inst.invoke_raw(plain_inbound(5, 0, "bad-handle", b"")));
    assert_eq!(out.code, status::PLUGIN_FAULT, "{}", text(&out));
    assert!(out.retryable, "PluginFault 默认可重试，内核据此标成致命");
    assert!(
        out.handles.is_empty(),
        "置位借用位的句柄表不能写进 ZResult: {:?}",
        out.handles
    );
}

/// guest 调用 `register-anonymous(7)`，假内核返回句柄 9。随后入站 `object_id = 7` 对 guest 可见。
#[tokio::test]
async fn 匿名服务_token_与随后的_object_id_原样可见() {
    let seen = Seen::default();
    let api = fake_host(&seen);
    let data = temp_data("anon-token");
    let perms = permissions(&data);
    let inst = TestInstance::open(&provider_wasm(), perms.as_bytes(), None, Some(&api))
        .await
        .expect("装入提供者");
    let made = wait_outcome(inst.invoke_raw(plain_inbound(6, 0, "obj-new", b"7")));
    assert_eq!(made.code, status::OK, "{}", text(&made));
    assert_eq!(seen.anon_token.load(Ordering::SeqCst), 7);
    assert_eq!(text(&made), "9");
    assert_eq!(made.handles, vec![9]);

    let who = wait_outcome(inst.invoke_raw(plain_inbound(7, 7, "obj-whoami", b"")));
    assert_eq!(who.code, status::OK, "{}", text(&who));
    assert_eq!(text(&who), "object=7");
}

/// 出站 `invoke` 把句柄原样写入 `ZCall.handles`，借用位不被清掉。内核应答里的借用位同样回到 guest。
#[tokio::test]
async fn 出站_invoke_原样传递含借用位的句柄() {
    let seen = Seen::default();
    let borrowed_in = 5 | handle::BORROW_FLAG;
    let borrowed_out = 6 | handle::BORROW_FLAG;
    *lock(&seen.reply_handles) = vec![8, borrowed_out];
    let api = fake_host(&seen);
    let data = temp_data("outbound-handles");
    let perms = permissions(&data);
    let inst = TestInstance::open(&consumer_wasm(), perms.as_bytes(), None, Some(&api))
        .await
        .expect("装入消费者");
    let init = inst.begin_init();
    assert_eq!(
        init.recv_timeout(Duration::from_secs(10))
            .expect("init 没有完成"),
        status::OK
    );

    let mut inbound = plain_inbound(8, 0, "relay-handles", b"body");
    inbound.handles = encode_handles(&[4, borrowed_in]);
    let out = wait_outcome(inst.invoke_raw(inbound));
    assert_eq!(out.code, status::OK, "{}", text(&out));
    assert_eq!(
        lock(&seen.outbound_handles).as_slice(),
        encode_handles(&[4, borrowed_in]).as_slice(),
        "出站 ZCall.handles 应保留借用位"
    );
    assert_eq!(text(&out), format!("8,{borrowed_out}"));
    assert!(
        out.handles.is_empty(),
        "guest 只在载荷里报告内核句柄，不应把借用位写回 ZResult"
    );
}

#[tokio::test]
async fn 外部并发调用排队依次完成而非拒绝() {
    let seen = Seen::default();
    let api = fake_host(&seen);
    let gate = zpf_loader_wasm::HoldGate::new();
    let data = temp_data("queue-external");
    let perms = permissions(&data);
    let inst = TestInstance::open(
        &provider_wasm(),
        perms.as_bytes(),
        Some(std::sync::Arc::clone(&gate)),
        Some(&api),
    )
    .await
    .expect("装入提供者");

    let first = inst.begin_hold(1, b"first");
    gate.wait_entered();

    let second = inst.invoke_raw(plain_inbound(2, 0, "echo", b"second"));
    let third = inst.invoke_raw(plain_inbound(3, 0, "echo", b"third"));
    std::thread::sleep(Duration::from_millis(30));
    assert!(
        matches!(second.try_recv(), Err(std::sync::mpsc::TryRecvError::Empty)),
        "外部并发调用应当排队等待，而不是立即返回 Unavailable"
    );

    gate.release();
    assert_eq!(
        first
            .recv_timeout(Duration::from_secs(10))
            .expect("第一笔调用没有完成"),
        status::OK
    );
    let out2 = wait_outcome(second);
    let out3 = wait_outcome(third);
    assert_eq!(out2.code, status::OK, "{}", text(&out2));
    assert_eq!(out2.payload, b"second");
    assert_eq!(out3.code, status::OK, "{}", text(&out3));
    assert_eq!(out3.payload, b"third");
    inst.destroy();
}

#[tokio::test]
async fn 真实内核路径自调用重入立即返回_unavailable_且释放_own_句柄() {
    let seen = Seen::default();
    seen.hold.store(true, Ordering::SeqCst);
    let mut api = fake_host(&seen);
    let publisher = b"ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k";
    api.plugin_id = ZBytes::borrowed(b"test.consumer@1.0.0#7q3kx2ab");
    let data = temp_data("self-reentry-real");
    let perms = permissions(&data);
    let inst = TestInstance::open(&consumer_wasm(), perms.as_bytes(), None, Some(&api))
        .await
        .expect("装入消费者");
    let init = inst.begin_init();
    assert_eq!(
        init.recv_timeout(Duration::from_secs(10))
            .expect("init 没有完成"),
        status::OK
    );

    let first = inst.begin_call(1, "ping", b"wait");
    wait_entered(&seen);

    // origin 链包含 A -> B -> A（本实例 test.consumer@1.0.0#7q3kx2ab 在链中）：属于重入
    let mut reentry = plain_inbound(2, 0, "ping", b"loop");
    reentry.origin = encode_list(&[
        b"test.driver",
        b"1.0.0",
        publisher,
        b"test.consumer",
        b"1.0.0",
        publisher,
        b"test.mid",
        b"1.0.0",
        publisher,
    ]);
    reentry.handles = encode_handles(&[55, 66 | handle::BORROW_FLAG]);
    let out = inst
        .invoke_raw(reentry)
        .recv_timeout(Duration::from_secs(2))
        .expect("自调用重入应当立即完成而非死锁");
    assert_eq!(out.code, status::UNAVAILABLE, "{}", text(&out));
    assert!(out.retryable, "自调用重入返回的 Unavailable 必须可重试");
    assert_eq!(
        lock(&seen.released).as_slice(),
        &[55],
        "被拒绝的重入调用必须释放入站 own 句柄"
    );

    // 不含本实例的外部调用仍应排队等待，并在第一笔完成后执行
    let mut external = plain_inbound(3, 0, "open-sid", b"");
    external.origin = encode_list(&[b"test.driver", b"1.0.0", publisher]);
    let ext_done = inst.invoke_raw(external);
    std::thread::sleep(Duration::from_millis(30));
    assert!(
        matches!(
            ext_done.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Empty)
        ),
        "origin 不含本实例的外部调用应当排队"
    );

    seen.hold.store(false, Ordering::SeqCst);
    finish_pending(&seen, ZResult::ok(ZBytes::borrowed(b"pong"), codec::RAW));
    assert_eq!(
        first
            .recv_timeout(Duration::from_secs(10))
            .expect("第一笔调用没有完成"),
        status::OK
    );
    let ext_out = wait_outcome(ext_done);
    // stub_open_stream 返回 Unavailable("open_stream 桩")，证明外部调用排到了执行机会
    assert_eq!(ext_out.code, status::UNAVAILABLE);
    assert!(
        text(&ext_out).contains("open_stream 桩"),
        "{}",
        text(&ext_out)
    );
    inst.destroy();
}

#[tokio::test]
async fn 假内核无_plugin_id_时出站在途期间重入立即返回_unavailable() {
    let seen = Seen::default();
    seen.hold.store(true, Ordering::SeqCst);
    let mut api = fake_host(&seen);
    api.plugin_id = ZBytes::EMPTY;
    let data = temp_data("self-reentry-fake");
    let perms = permissions(&data);
    let inst = TestInstance::open(&consumer_wasm(), perms.as_bytes(), None, Some(&api))
        .await
        .expect("装入消费者");
    let init = inst.begin_init();
    assert_eq!(
        init.recv_timeout(Duration::from_secs(10))
            .expect("init 没有完成"),
        status::OK
    );

    let first = inst.begin_call(1, "ping", b"wait");
    wait_entered(&seen);

    let reentry = wait_outcome(inst.invoke_raw(plain_inbound(2, 0, "ping", b"loop")));
    assert_eq!(reentry.code, status::UNAVAILABLE, "{}", text(&reentry));
    assert!(reentry.retryable);

    finish_pending(&seen, ZResult::ok(ZBytes::borrowed(b"pong"), codec::RAW));
    assert_eq!(
        first
            .recv_timeout(Duration::from_secs(10))
            .expect("第一笔调用没有完成"),
        status::OK
    );
    inst.destroy();

    // 对照：plugin_id 为空但无出站在途（停在 log("hold")）时，外部调用应排队而非拒绝
    let gate = zpf_loader_wasm::HoldGate::new();
    let data2 = temp_data("no-plugin-id-queue");
    let perms2 = permissions(&data2);
    let inst2 = TestInstance::open(
        &provider_wasm(),
        perms2.as_bytes(),
        Some(std::sync::Arc::clone(&gate)),
        Some(&api),
    )
    .await
    .expect("装入提供者");
    let hold_done = inst2.begin_hold(10, b"hold");
    gate.wait_entered();
    let queued_done = inst2.invoke_raw(plain_inbound(11, 0, "echo", b"queued-ok"));
    std::thread::sleep(Duration::from_millis(20));
    assert!(
        matches!(
            queued_done.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Empty)
        ),
        "无出站在途时应当排队"
    );
    gate.release();
    assert_eq!(
        hold_done
            .recv_timeout(Duration::from_secs(10))
            .expect("hold 未完成"),
        status::OK
    );
    let queued_out = wait_outcome(queued_done);
    assert_eq!(queued_out.code, status::OK, "{}", text(&queued_out));
    assert_eq!(queued_out.payload, b"queued-ok");
    inst2.destroy();
}

#[tokio::test]
async fn 排队期间被取消时释放入站句柄并以_cancelled_结束() {
    let seen = Seen::default();
    let api = fake_host(&seen);
    let gate = zpf_loader_wasm::HoldGate::new();
    let data = temp_data("queue-cancel");
    let perms = permissions(&data);
    let inst = TestInstance::open(
        &provider_wasm(),
        perms.as_bytes(),
        Some(std::sync::Arc::clone(&gate)),
        Some(&api),
    )
    .await
    .expect("装入提供者");

    let first = inst.begin_hold(1, b"hold");
    gate.wait_entered();

    let mut queued = plain_inbound(2, 0, "echo", b"never");
    queued.handles = encode_handles(&[88, 99 | handle::BORROW_FLAG]);
    let queued_done = inst.invoke_raw(queued);
    std::thread::sleep(Duration::from_millis(20));
    inst.cancel(2);

    let out = queued_done
        .recv_timeout(Duration::from_secs(2))
        .expect("排队取消应当在前序调用仍阻塞时立即完成");
    assert_eq!(out.code, status::CANCELLED, "{}", text(&out));
    assert_eq!(lock(&seen.released).as_slice(), &[88]);

    gate.release();
    assert_eq!(
        first
            .recv_timeout(Duration::from_secs(10))
            .expect("第一笔调用没有完成"),
        status::OK
    );
    inst.destroy();
}

#[tokio::test]
async fn 排队期间_deadline_到期返回_deadline_exceeded_未到期则扣减剩余时间() {
    let seen = Seen::default();
    let api = fake_host(&seen);
    let gate = zpf_loader_wasm::HoldGate::new();
    let data = temp_data("queue-deadline");
    let perms = permissions(&data);
    let inst = TestInstance::open(
        &provider_wasm(),
        perms.as_bytes(),
        Some(std::sync::Arc::clone(&gate)),
        Some(&api),
    )
    .await
    .expect("装入提供者");

    let first = inst.begin_hold(1, b"hold");
    gate.wait_entered();

    let mut expiring = plain_inbound(2, 0, "echo", b"too-late");
    expiring.deadline_ms = 40;
    expiring.handles = encode_handles(&[89]);
    let expiring_done = inst.invoke_raw(expiring);

    let mut surviving = plain_inbound(3, 0, "meta", b"");
    surviving.deadline_ms = 2_000;
    let surviving_done = inst.invoke_raw(surviving);

    let exp_out = expiring_done
        .recv_timeout(Duration::from_secs(2))
        .expect("排队期间 deadline 到期应当立即完成");
    assert_eq!(
        exp_out.code,
        status::DEADLINE_EXCEEDED,
        "{}",
        text(&exp_out)
    );
    assert_eq!(lock(&seen.released).as_slice(), &[89]);

    std::thread::sleep(Duration::from_millis(60));
    gate.release();
    assert_eq!(
        first
            .recv_timeout(Duration::from_secs(10))
            .expect("第一笔调用没有完成"),
        status::OK
    );
    let surv_out = wait_outcome(surviving_done);
    assert_eq!(surv_out.code, status::OK, "{}", text(&surv_out));
    let meta = text(&surv_out);
    let dl: u64 = meta
        .split(';')
        .find_map(|part| part.strip_prefix("deadline="))
        .expect("meta 含有 deadline")
        .parse()
        .expect("deadline 是数字");
    assert!(
        (1..2_000).contains(&dl),
        "排队后传给 guest 的 deadline_ms 应已扣减且至少为 1，实际 {dl}"
    );
    inst.destroy();
}

#[tokio::test]
async fn 入站上下文向出站_invoke_传播_origin_traceparent_与_deadline() {
    let seen = Seen::default();
    let api = fake_host(&seen);
    let data = temp_data("propagate-scope");
    let perms = permissions(&data);
    let inst = TestInstance::open(&consumer_wasm(), perms.as_bytes(), None, Some(&api))
        .await
        .expect("装入消费者");
    let init = inst.begin_init();
    assert_eq!(
        init.recv_timeout(Duration::from_secs(10))
            .expect("init 没有完成"),
        status::OK
    );

    let origin = encode_list(&[
        b"test.driver",
        b"1.0.0",
        b"ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k",
    ]);
    let mut inbound = plain_inbound(10, 0, "relay-handles", b"x");
    inbound.origin = origin.clone();
    inbound.traceparent = b"00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01".to_vec();
    inbound.deadline_ms = 500;
    let out = wait_outcome(inst.invoke_raw(inbound));
    assert_eq!(out.code, status::OK, "{}", text(&out));
    assert_eq!(seen.caller_len.load(Ordering::SeqCst), 0);
    assert_eq!(lock(&seen.origin_bytes).as_slice(), origin.as_slice());
    assert_eq!(
        lock(&seen.traceparent_bytes).as_slice(),
        b"00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"
    );
    let propagated_dl = seen.deadline_ms.load(Ordering::SeqCst);
    assert!(
        (1..=500).contains(&propagated_dl),
        "出站 deadline_ms 应传播入站剩余毫秒数，实际 {propagated_dl}"
    );

    // guest 显式传入 deadline_ms=42，入站 deadline_ms=15 时取较小值
    let mut tighter = plain_inbound(11, 0, "ping", b"x");
    tighter.deadline_ms = 15;
    let out2 = wait_outcome(inst.invoke_raw(tighter));
    assert_eq!(out2.code, status::OK, "{}", text(&out2));
    let merged = seen.deadline_ms.load(Ordering::SeqCst);
    assert!(
        (1..=15).contains(&merged),
        "合并 deadline_ms 应取较小值且至少为 1，实际 {merged}"
    );
    inst.destroy();
}

#[tokio::test]
async fn 借用位入站句柄用于出站_target_与_release_时剥离借用位() {
    let seen = Seen::default();
    let api = fake_host(&seen);
    let data = temp_data("strip-borrow-bit");
    let perms = permissions(&data);
    let inst = TestInstance::open(&provider_wasm(), perms.as_bytes(), None, Some(&api))
        .await
        .expect("装入提供者");

    // 入站句柄置位位 63，guest 调用 obj-keep 再 obj-kept-call + obj-kept-drop：
    // 传给内核 invoke 的 target 与 release_handle 的编号必须是去掉位 63 的纯编号 7。
    let mut keep = plain_inbound(20, 0, "obj-keep", b"");
    keep.handles = encode_handles(&[7 | handle::BORROW_FLAG]);
    let keep_out = wait_outcome(inst.invoke_raw(keep));
    assert_eq!(keep_out.code, status::OK, "{}", text(&keep_out));
    assert_eq!(text(&keep_out), "7");

    let call_out = wait_outcome(inst.invoke_raw(plain_inbound(21, 0, "obj-kept-call", b"")));
    assert_eq!(call_out.code, status::OK, "{}", text(&call_out));
    assert_eq!(seen.target.load(Ordering::SeqCst), 7);

    let drop_out = wait_outcome(inst.invoke_raw(plain_inbound(22, 0, "obj-kept-drop", b"")));
    assert_eq!(drop_out.code, status::OK, "{}", text(&drop_out));
    assert_eq!(lock(&seen.released).as_slice(), &[7]);
    inst.destroy();
}
