//! 流、背压与取消。假 `ZHostApi` 扮演内核。
//!
//! guest 不在工作区成员里，所以这里自己调用 `cargo build`。

use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use zpf_abi::{
    codec, frame_kind, status, ZBytes, ZCall, ZCompletion, ZFrame, ZHostApi, ZLoaderVTable,
    ZResult, ZStreamParams,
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
        "zpf-stream-{}-{}-{}",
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

struct RecordedFrame {
    kind: u32,
    code: u32,
    data: Vec<u8>,
}

struct Seen {
    logs: Mutex<Vec<String>>,
    frames: Mutex<Vec<RecordedFrame>>,
    open_sid: AtomicU64,
    open_call_id: AtomicU64,
    open_entered: AtomicBool,
    hold_open: AtomicBool,
    complete_on_cancel: AtomicBool,
    cancel_entered: AtomicBool,
    pending: Mutex<Option<ZCompletion>>,
    grants: Mutex<Vec<(u64, u32)>>,
}

impl Default for Seen {
    fn default() -> Self {
        Self {
            logs: Mutex::new(Vec::new()),
            frames: Mutex::new(Vec::new()),
            open_sid: AtomicU64::new(u64::MAX),
            open_call_id: AtomicU64::new(u64::MAX),
            open_entered: AtomicBool::new(false),
            hold_open: AtomicBool::new(false),
            complete_on_cancel: AtomicBool::new(false),
            cancel_entered: AtomicBool::new(false),
            pending: Mutex::new(None),
            grants: Mutex::new(Vec::new()),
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

unsafe extern "C" fn stub_register_anonymous(_: *mut c_void, _: u64) -> ZResult {
    unavailable("register_anonymous 桩")
}

unsafe extern "C" fn fake_lookup_one(
    _: *mut c_void,
    mut req: ZBytes,
    mut selector: ZBytes,
    _: u8,
) -> ZResult {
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

unsafe extern "C" fn stub_invoke(_: *mut c_void, _: u64, mut call: ZCall, done: ZCompletion) {
    unsafe { release_call(&mut call) };
    unsafe { (done.complete)(done.ctx, unavailable("invoke 桩")) };
}

unsafe extern "C" fn fake_cancel(host: *mut c_void, _call_id: u64) {
    if host.is_null() {
        return;
    }
    let seen = unsafe { &*host.cast::<Seen>() };
    seen.cancel_entered.store(true, Ordering::SeqCst);
    if !seen.complete_on_cancel.load(Ordering::SeqCst) {
        return;
    }
    // 模拟内核在取消返回之前已经用成功完成了 open_stream，桥接已经起来。
    if let Some(done) = lock(&seen.pending).take() {
        finish_open(done);
    }
}

unsafe extern "C" fn fake_open_stream(
    host: *mut c_void,
    _: u64,
    mut call: ZCall,
    sid: u64,
    done: ZCompletion,
) {
    let seen = unsafe { &*host.cast::<Seen>() };
    seen.open_sid.store(sid, Ordering::SeqCst);
    seen.open_call_id.store(call.call_id, Ordering::SeqCst);
    seen.open_entered.store(true, Ordering::SeqCst);
    unsafe { release_call(&mut call) };
    if seen.hold_open.load(Ordering::SeqCst) {
        *lock(&seen.pending) = Some(done);
        return;
    }
    finish_open(done);
}

unsafe extern "C" fn record_frame(host: *mut c_void, _: u64, mut frame: ZFrame) {
    let data = unsafe { slice_of(&frame.data) }.to_vec();
    let recorded = RecordedFrame {
        kind: frame.kind,
        code: frame.code,
        data,
    };
    unsafe { frame.data.release() };
    if host.is_null() {
        return;
    }
    let seen = unsafe { &*host.cast::<Seen>() };
    lock(&seen.frames).push(recorded);
}

unsafe extern "C" fn record_grant(host: *mut c_void, sid: u64, credit: u32) {
    if host.is_null() || credit == 0 {
        return;
    }
    let seen = unsafe { &*host.cast::<Seen>() };
    lock(&seen.grants).push((sid, credit));
}

unsafe extern "C" fn stub_release_handle(_: *mut c_void, _: u64) -> ZResult {
    ZResult::ok(ZBytes::EMPTY, codec::RAW)
}

unsafe extern "C" fn record_log(host: *mut c_void, _: u32, mut message: ZBytes) {
    let text = String::from_utf8_lossy(unsafe { slice_of(&message) }).into_owned();
    unsafe { message.release() };
    if host.is_null() {
        return;
    }
    let seen = unsafe { &*host.cast::<Seen>() };
    lock(&seen.logs).push(text);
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
        plugin_id: ZBytes::borrowed(b"test.echo@1.0.0#00"),
        worker_threads: 0,
        _pad: 0,
        register: stub_register,
        register_anonymous: stub_register_anonymous,
        lookup_one: fake_lookup_one,
        lookup_all: stub_lookup_all,
        invoke: stub_invoke,
        cancel: fake_cancel,
        open_stream: fake_open_stream,
        stream_frame: record_frame,
        stream_grant: record_grant,
        release_handle: stub_release_handle,
        log: record_log,
        register_loader: stub_register_loader,
        unregister: stub_unregister,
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

fn finish_open(done: ZCompletion) {
    let params = ZStreamParams {
        initial_credit: 1,
        max_frame_size: 1024,
    };
    let bytes = params.to_le_bytes();
    let result = ZResult::ok(ZBytes::borrowed(&bytes), codec::RAW);
    unsafe { (done.complete)(done.ctx, result) };
}

fn has_log(seen: &Seen, needle: &str) -> bool {
    lock(&seen.logs).iter().any(|item| item.contains(needle))
}

fn data_frames(seen: &Seen) -> Vec<Vec<u8>> {
    lock(&seen.frames)
        .iter()
        .filter(|frame| frame.kind == frame_kind::DATA)
        .map(|frame| frame.data.clone())
        .collect()
}

/// 打开已经以错误结束时立刻失败，避免把「还没实现」误当成超时。
///
/// 流被接受时完成码是成功，读取或写入仍可能挂着。这种完成先收下来，不能当成失败。
fn wait_log(
    seen: &Seen,
    done: &std::sync::mpsc::Receiver<GuestOutcome>,
    needle: &str,
    early: &mut Option<GuestOutcome>,
) {
    let start = std::time::Instant::now();
    loop {
        if has_log(seen, needle) {
            return;
        }
        match done.try_recv() {
            Ok(out) if out.code == status::OK => *early = Some(out),
            Ok(out) => panic!(
                "在看到 {needle} 之前流就结束了: code={} {}",
                out.code,
                text(&out)
            ),
            // 接受时的成功完成可能已经被上一轮取走，发送端随之关掉。
            Err(std::sync::mpsc::TryRecvError::Empty)
            | Err(std::sync::mpsc::TryRecvError::Disconnected) => {}
        }
        if start.elapsed() > Duration::from_secs(10) {
            panic!("没有等到日志 {needle}，现有 {:?}", lock(&seen.logs));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

async fn open_provider(name: &str, api: &ZHostApi) -> TestInstance {
    let data = temp_data(name);
    let perms = permissions(&data);
    TestInstance::open(&provider_wasm(), perms.as_bytes(), None, Some(api))
        .await
        .expect("装入提供者")
}

fn assert_still_waiting(done: &std::sync::mpsc::Receiver<GuestOutcome>, why: &str) {
    match done.try_recv() {
        Err(std::sync::mpsc::TryRecvError::Empty) => {}
        Ok(out) => {
            assert_eq!(
                out.code,
                status::OK,
                "{why}，实际 code={} {}",
                out.code,
                text(&out)
            );
        }
        Err(std::sync::mpsc::TryRecvError::Disconnected) => panic!("完成通道断开"),
    }
}

#[tokio::test]
async fn 没有帧时_stream_read_挂起_推入数据帧后返回() {
    let seen = Seen::default();
    let api = fake_host(&seen);
    let inst = open_provider("read", &api).await;
    let done = inst.begin_stream(5, 2, "echo", b"", 0, 1024);
    let mut early = None;
    wait_log(&seen, &done, "before-read", &mut early);
    std::thread::sleep(Duration::from_millis(50));
    assert!(
        !has_log(&seen, "data:"),
        "队列是空的时候 stream-read 不应返回数据帧: {:?}",
        lock(&seen.logs)
    );
    assert_still_waiting(&done, "队列为空不能当成失败");
    inst.push_data(2, b"hi");
    wait_log(&seen, &done, "data:hi", &mut early);
    inst.destroy();
}

#[tokio::test]
async fn 额度为零时_stream_write_挂起_grant_后发出帧() {
    let seen = Seen::default();
    let api = fake_host(&seen);
    let inst = open_provider("write", &api).await;
    let done = inst.begin_stream(6, 2, "count", b"1", 0, 1024);
    let mut early = None;
    wait_log(&seen, &done, "before-write", &mut early);
    std::thread::sleep(Duration::from_millis(50));
    assert!(
        data_frames(&seen).is_empty(),
        "额度为 0 时不应把帧交给内核: {:?}",
        data_frames(&seen)
    );
    assert!(
        !has_log(&seen, "wrote"),
        "stream-write 在拿到额度之前返回了"
    );
    assert_still_waiting(&done, "额度不足不能当成失败");
    inst.grant(2, 1);
    let start = std::time::Instant::now();
    loop {
        if data_frames(&seen).iter().any(|data| data == b"0") && has_log(&seen, "wrote") {
            break;
        }
        if start.elapsed() > Duration::from_secs(10) {
            panic!(
                "grant 之后没有收到数据帧。日志 {:?} 帧 {:?}",
                lock(&seen.logs),
                data_frames(&seen)
            );
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    inst.destroy();
}

#[tokio::test]
async fn 等待_stream_read_时取消返回_cancelled() {
    let seen = Seen::default();
    let api = fake_host(&seen);
    let inst = open_provider("cancel", &api).await;
    let done = inst.begin_stream(7, 4, "echo", b"", 0, 1024);
    let mut early = None;
    wait_log(&seen, &done, "before-read", &mut early);
    std::thread::sleep(Duration::from_millis(50));
    assert!(
        !lock(&seen.logs)
            .iter()
            .any(|item| item.starts_with("read-err:")),
        "还没取消，stream-read 不应先返回错误: {:?}",
        lock(&seen.logs)
    );
    inst.cancel(7);
    std::thread::sleep(Duration::from_millis(20));
    // 取消之后再来的帧不能被当成这次读取的结果。
    inst.push_data(4, b"late");
    wait_log(&seen, &done, "read-err:7", &mut early);
    assert!(
        !has_log(&seen, "data:"),
        "取消后不能再把数据帧交给 guest: {:?}",
        lock(&seen.logs)
    );
    let out = match early {
        Some(out) => out,
        None => done
            .recv_timeout(Duration::from_secs(10))
            .expect("取消后流打开没有结束"),
    };
    assert_ne!(
        out.code,
        status::PLUGIN_FAULT,
        "取消不能映射成插件故障: {}",
        text(&out)
    );
    assert!(
        out.code == status::OK || out.code == status::CANCELLED,
        "取消后的结果应是 Cancelled 或已经接受的打开，实际 code={} {}",
        out.code,
        text(&out)
    );
    for frame in lock(&seen.frames).iter() {
        if frame.kind == frame_kind::ERROR {
            assert_eq!(frame.code, status::CANCELLED, "错误帧也应是取消");
        }
    }
    inst.destroy();
}

#[tokio::test]
async fn guest_stream_open_使用从_1_开始的奇数_sid() {
    let seen = Seen::default();
    seen.hold_open.store(true, Ordering::SeqCst);
    let api = fake_host(&seen);
    let data = temp_data("sid");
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

    let first = inst.invoke_raw(open_sid_call(8));
    wait_open(&seen, &first);
    assert_eq!(seen.open_sid.load(Ordering::SeqCst), 1, "第一条流的 sid");
    assert_eq!(seen.open_call_id.load(Ordering::SeqCst), 21);
    assert!(
        matches!(first.try_recv(), Err(std::sync::mpsc::TryRecvError::Empty)),
        "内核还没完成 open_stream，guest 不应返回"
    );
    finish_pending(&seen);
    let first_out = first
        .recv_timeout(Duration::from_secs(10))
        .expect("第一次 stream-open 没有返回");
    assert_eq!(first_out.code, status::OK, "{}", text(&first_out));
    assert_eq!(text(&first_out), "1");

    seen.open_entered.store(false, Ordering::SeqCst);
    let second = inst.invoke_raw(open_sid_call(9));
    wait_open(&seen, &second);
    assert_eq!(seen.open_sid.load(Ordering::SeqCst), 3, "第二条流的 sid");
    finish_pending(&seen);
    let second_out = second
        .recv_timeout(Duration::from_secs(10))
        .expect("第二次 stream-open 没有返回");
    assert_eq!(second_out.code, status::OK, "{}", text(&second_out));
    assert_eq!(text(&second_out), "3");
    inst.destroy();
}

fn open_sid_call(call_id: u64) -> RawInbound {
    RawInbound {
        call_id,
        object_id: 0,
        method: "open-sid".into(),
        payload: Vec::new(),
        codec: codec::RAW,
        caller: Vec::new(),
        origin: Vec::new(),
        traceparent: Vec::new(),
        headers: Vec::new(),
        handles: Vec::new(),
        deadline_ms: 0,
    }
}

fn wait_open(seen: &Seen, done: &std::sync::mpsc::Receiver<GuestOutcome>) {
    let start = std::time::Instant::now();
    loop {
        if seen.open_entered.load(Ordering::SeqCst) {
            return;
        }
        match done.try_recv() {
            Ok(out) => panic!(
                "stream-open 在内核完成前返回: code={} {}",
                out.code,
                text(&out)
            ),
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
            Err(std::sync::mpsc::TryRecvError::Disconnected) => panic!("完成通道断开"),
        }
        if start.elapsed() > Duration::from_secs(10) {
            panic!("guest 没有调用 host.stream-open");
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn grants_of(seen: &Seen, sid: u64) -> u32 {
    lock(&seen.grants)
        .iter()
        .filter(|(item, _)| *item == sid)
        .map(|(_, credit)| *credit)
        .sum()
}

fn wait_until(mut ready: impl FnMut() -> bool, what: &str) {
    let start = std::time::Instant::now();
    while !ready() {
        if start.elapsed() > Duration::from_secs(10) {
            panic!("没有等到{what}");
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[tokio::test]
async fn 接收端离开后再推入的数据帧归还额度() {
    let seen = Seen::default();
    let api = fake_host(&seen);
    let inst = open_provider("gone", &api).await;
    let done = inst.begin_stream(10, 6, "count", b"0", 0, 1024);
    let mut early = None;
    wait_log(&seen, &done, "before-write", &mut early);
    wait_until(
        || {
            lock(&seen.frames)
                .iter()
                .any(|frame| frame.kind == frame_kind::END)
        },
        "本端结束帧",
    );
    inst.push_data(6, b"late");
    wait_until(|| grants_of(&seen, 6) >= 1, "离开后的额度归还");
    inst.destroy();
}

#[tokio::test]
async fn stream_open_在内核成功之后被取消_随后的数据帧归还额度() {
    let seen = Seen::default();
    seen.hold_open.store(true, Ordering::SeqCst);
    seen.complete_on_cancel.store(true, Ordering::SeqCst);
    let api = fake_host(&seen);
    let data = temp_data("open-cancel");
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
    let opened = inst.invoke_raw(open_sid_call(8));
    wait_open(&seen, &opened);
    let sid = seen.open_sid.load(Ordering::SeqCst);
    inst.cancel(8);
    let out = opened
        .recv_timeout(Duration::from_secs(10))
        .expect("取消后 stream-open 没有结束");
    assert_eq!(out.code, status::CANCELLED, "{}", text(&out));
    inst.push_data(sid, b"late");
    wait_until(
        || grants_of(&seen, sid) >= 1,
        "内核已接受后取消，迟到数据帧的额度归还",
    );
    inst.destroy();
}

#[tokio::test]
async fn 打开取消后完成回调才落地_随后的数据帧归还额度() {
    let seen = Seen::default();
    seen.hold_open.store(true, Ordering::SeqCst);
    let api = fake_host(&seen);
    let data = temp_data("open-cancel-late");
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
    let opened = inst.invoke_raw(open_sid_call(8));
    wait_open(&seen, &opened);
    let sid = seen.open_sid.load(Ordering::SeqCst);
    inst.cancel(8);
    wait_until(
        || seen.cancel_entered.load(Ordering::SeqCst),
        "取消进入宿主",
    );
    // 旧实现看到票里还没有 OK 就会摘掉 sid 并返回。留出这段时间。
    std::thread::sleep(Duration::from_millis(50));
    finish_pending(&seen);
    let out = opened
        .recv_timeout(Duration::from_secs(10))
        .expect("取消后 stream-open 没有结束");
    assert_eq!(out.code, status::CANCELLED, "{}", text(&out));
    inst.push_data(sid, b"late");
    wait_until(
        || grants_of(&seen, sid) >= 1,
        "完成回调晚于取消时，数据帧仍要还额度",
    );
    inst.destroy();
}

#[tokio::test]
async fn stream_cancel_调用内核取消路径且已排队的数据帧仍可读() {
    let seen = Seen::default();
    let api = fake_host(&seen);
    let gate = zpf_loader_wasm::HoldGate::new();
    let data = temp_data("stream-cancel");
    let perms = permissions(&data);
    let inst = TestInstance::open(
        &provider_wasm(),
        perms.as_bytes(),
        Some(std::sync::Arc::clone(&gate)),
        Some(&api),
    )
    .await
    .expect("装入提供者");
    let done = inst.begin_stream(11, 8, "cancel-queued", b"", 0, 1024);
    gate.wait_entered();
    inst.push_data(8, b"hi");
    gate.release();
    let mut early = None;
    wait_log(&seen, &done, "data:hi", &mut early);
    wait_until(
        || {
            lock(&seen.frames)
                .iter()
                .any(|frame| frame.kind == frame_kind::ERROR && frame.code == status::CANCELLED)
        },
        "内核收到取消错误帧",
    );
    inst.destroy();
}

#[tokio::test]
async fn 两端结束后表里不再留着这条流且数据帧归还额度() {
    let seen = Seen::default();
    let api = fake_host(&seen);
    let inst = open_provider("finished", &api).await;
    let done = inst.begin_stream(12, 10, "echo", b"", 1, 1024);
    let mut early = None;
    wait_log(&seen, &done, "before-read", &mut early);
    inst.push_data(10, b"hi");
    wait_log(&seen, &done, "data:hi", &mut early);
    inst.push_end(10);
    wait_until(
        || {
            lock(&seen.frames)
                .iter()
                .any(|frame| frame.kind == frame_kind::END)
        },
        "本端结束帧",
    );
    assert!(!inst.has_stream(10), "两端都结束后表里不能再留着这条流");
    let before = grants_of(&seen, 10);
    assert!(before >= 1, "结束前到达的数据帧要还额度，实际 {before}");
    inst.push_data(10, b"late");
    wait_until(
        || grants_of(&seen, 10) > before,
        "摘掉之后的数据帧仍要还额度",
    );
    inst.destroy();
}

fn finish_pending(seen: &Seen) {
    let pending = lock(&seen.pending)
        .take()
        .expect("open_stream 的完成回调还在");
    finish_open(pending);
}

#[tokio::test]
async fn 前序调用占用实例时_stream_open_排队等待释放后打开() {
    let seen = Seen::default();
    let api = fake_host(&seen);
    let gate = zpf_loader_wasm::HoldGate::new();
    let data = temp_data("stream-queue");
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

    let stream_done = inst.begin_stream(2, 12, "count", b"1", 1, 1024);
    std::thread::sleep(Duration::from_millis(30));
    assert!(
        matches!(
            stream_done.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Empty)
        ),
        "外部 stream_open 应当排队等待，而不是立即返回 Unavailable"
    );

    gate.release();
    assert_eq!(
        first
            .recv_timeout(Duration::from_secs(10))
            .expect("前序调用未完成"),
        status::OK
    );
    let out = stream_done
        .recv_timeout(Duration::from_secs(10))
        .expect("排队后的流打开没有完成");
    assert_eq!(out.code, status::OK, "{}", text(&out));
    wait_until(
        || data_frames(&seen).iter().any(|frame| frame == b"0"),
        "排队后的 count 流发出首帧",
    );
    inst.destroy();
}
