//! `[runtime.wasm]` 的 `epoch_deadline`、调用级 `deadline`、`fuel`、跨实例零串扰、
//! 重建时 `init` / `start` 故障隔离及入站流限制测试。

use std::ffi::c_void;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use tempfile::TempDir;
use zpf_abi::{
    codec, frame_kind, status, ZBytes, ZCall, ZCompletion, ZFrame, ZHostApi, ZLoaderVTable, ZResult,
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

/// 接收完成结果；若在超时内未收到（仅在功能未实现导致死循环未被打断时发生），
/// 放弃 `TestInstance` 的同步 `destroy` 等待并直接 `panic!`，避免 RED 阶段挂死测试进程。
fn recv_or_leak_panic<T>(
    inst: &mut Option<TestInstance>,
    rx: std::sync::mpsc::Receiver<T>,
    timeout: Duration,
    what: &str,
) -> T {
    match rx.recv_timeout(timeout) {
        Ok(val) => val,
        Err(err) => {
            std::mem::forget(inst.take());
            panic!("{what} 在 {timeout:?} 内未完成（可能未被 epoch/fuel 打断）: {err}");
        }
    }
}

fn init_and_start(inst: &mut Option<TestInstance>, config: &[u8]) {
    let init_rx = inst.as_ref().unwrap().begin_init_with(config);
    assert_eq!(
        recv_or_leak_panic(inst, init_rx, Duration::from_secs(5), "init"),
        status::OK
    );
    let start_rx = inst.as_ref().unwrap().begin_start();
    assert_eq!(
        recv_or_leak_panic(inst, start_rx, Duration::from_secs(5), "start"),
        status::OK
    );
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OutFrame {
    sid: u64,
    kind: u32,
    code: u32,
    retryable: bool,
    data: Vec<u8>,
}

#[derive(Default)]
struct StreamRecorder {
    frames: Mutex<Vec<OutFrame>>,
    cv: Condvar,
    register_seq: AtomicUsize,
}

impl StreamRecorder {
    fn wait_frames(&self, sid: u64, min_count: usize, timeout: Duration) -> Vec<OutFrame> {
        let deadline = Instant::now() + timeout;
        let mut guard = self.frames.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            let matched: Vec<_> = guard.iter().filter(|f| f.sid == sid).cloned().collect();
            if matched.len() >= min_count {
                return matched;
            }
            let now = Instant::now();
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

unsafe extern "C" fn rec_register(
    host: *mut c_void,
    mut iface: ZBytes,
    mut attrs: ZBytes,
) -> ZResult {
    unsafe {
        iface.release();
        attrs.release();
    }
    let rec = unsafe { &*host.cast::<StreamRecorder>() };
    let id = (rec.register_seq.fetch_add(1, Ordering::SeqCst) + 1) as u64;
    ZResult::ok(owned_zbytes(&id.to_le_bytes()), codec::RAW)
}

unsafe extern "C" fn rec_u64_ok(_host: *mut c_void, _v: u64) -> ZResult {
    ZResult::ok(ZBytes::EMPTY, codec::RAW)
}

unsafe extern "C" fn rec_lookup_one(
    _host: *mut c_void,
    mut req: ZBytes,
    mut sel: ZBytes,
    _mode: u8,
) -> ZResult {
    unsafe {
        req.release();
        sel.release();
    }
    ZResult::err(status::NOT_FOUND, false, ZBytes::EMPTY)
}

unsafe extern "C" fn rec_lookup_all(
    _host: *mut c_void,
    mut req: ZBytes,
    mut sel: ZBytes,
) -> ZResult {
    unsafe {
        req.release();
        sel.release();
    }
    ZResult::err(status::NOT_FOUND, false, ZBytes::EMPTY)
}

unsafe extern "C" fn rec_invoke(
    _host: *mut c_void,
    _target: u64,
    mut call: ZCall,
    done: ZCompletion,
) {
    unsafe { release_call(&mut call) };
    let res = ZResult::err(status::UNAVAILABLE, true, ZBytes::EMPTY);
    unsafe { (done.complete)(done.ctx, res) };
}

unsafe extern "C" fn rec_cancel(_host: *mut c_void, _call_id: u64) {}

unsafe extern "C" fn rec_open_stream(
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

unsafe extern "C" fn rec_stream_frame(host: *mut c_void, sid: u64, mut frame: ZFrame) {
    let data = unsafe { slice_of(&frame.data) }.to_vec();
    let item = OutFrame {
        sid,
        kind: frame.kind,
        code: frame.code,
        retryable: frame.retryable != 0,
        data,
    };
    unsafe { frame.data.release() };
    let rec = unsafe { &*host.cast::<StreamRecorder>() };
    rec.frames
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(item);
    rec.cv.notify_all();
}

unsafe extern "C" fn rec_stream_grant(_host: *mut c_void, _sid: u64, _credit: u32) {}

unsafe extern "C" fn rec_log(_host: *mut c_void, _level: u32, mut msg: ZBytes) {
    unsafe { msg.release() };
}

unsafe extern "C" fn rec_loader(
    _host: *mut c_void,
    mut kind: ZBytes,
    _this: *mut c_void,
    _vt: *const ZLoaderVTable,
) -> ZResult {
    unsafe { kind.release() };
    ZResult::err(status::INTERNAL, false, ZBytes::EMPTY)
}

fn recorder_host_api(rec: &StreamRecorder) -> ZHostApi {
    ZHostApi {
        size: size_of::<ZHostApi>(),
        host: std::ptr::from_ref(rec).cast_mut().cast(),
        plugin_id: ZBytes::borrowed(b"test.probe@1.0.0#01020304"),
        worker_threads: 0,
        _pad: 0,
        register: rec_register,
        register_anonymous: rec_u64_ok,
        lookup_one: rec_lookup_one,
        lookup_all: rec_lookup_all,
        invoke: rec_invoke,
        cancel: rec_cancel,
        open_stream: rec_open_stream,
        stream_frame: rec_stream_frame,
        stream_grant: rec_stream_grant,
        release_handle: rec_u64_ok,
        log: rec_log,
        register_loader: rec_loader,
        unregister: rec_u64_ok,
    }
}

/// 1. `epoch_deadline = "50ms"`，无调用级 deadline，调用 `spin`：
///    返回 `DeadlineExceeded`（code 6, retryable = false），不是 `PluginFault`；
///    随后在同一实例上普通调用成功，且新槽位已重放 `init` 与 `start`。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn epoch_deadline_interrupts_spin_and_rebuilds_slot_with_init_and_start() {
    let wasm = probe_wasm();
    let temp = TempDir::new().unwrap();
    let perms = permissions_for(&temp, "epoch-only");
    let opts = b"epoch_deadline = \"50ms\"\n";

    let mut inst = Some(
        TestInstance::open_with_options(&wasm, perms.as_bytes(), opts, 0, None, None)
            .await
            .expect("装入 epoch_deadline 组件"),
    );
    init_and_start(&mut inst, b"epoch-cfg");

    // 先做一次普通调用使原实例 seq = 1
    let before_rx = inst
        .as_ref()
        .unwrap()
        .invoke_raw(inbound(1, "slot-ping", b"before", 0));
    let before = recv_or_leak_panic(&mut inst, before_rx, Duration::from_secs(2), "before");
    assert_eq!(before.code, status::OK);
    assert_eq!(
        text(&before),
        "seq=1;started=true;config=epoch-cfg;tag=before"
    );

    // 死循环 spin 在 50ms 被 epoch 打断，返回 DeadlineExceeded
    let spin_rx = inst
        .as_ref()
        .unwrap()
        .invoke_raw(inbound(2, "spin", b"", 0));
    let spin_out = recv_or_leak_panic(&mut inst, spin_rx, Duration::from_secs(2), "spin");
    assert_eq!(
        spin_out.code,
        status::DEADLINE_EXCEEDED,
        "{}",
        text(&spin_out)
    );
    assert!(!spin_out.retryable);

    // 紧接着调用普通方法成功，且 seq 重置为 1、started=true、config=epoch-cfg，证明已换新实例并重放 init/start
    let after_rx = inst
        .as_ref()
        .unwrap()
        .invoke_raw(inbound(3, "slot-ping", b"after", 0));
    let after = recv_or_leak_panic(&mut inst, after_rx, Duration::from_secs(2), "after");
    assert_eq!(after.code, status::OK, "{}", text(&after));
    assert_eq!(
        text(&after),
        "seq=1;started=true;config=epoch-cfg;tag=after"
    );
}

/// 2. 调用自带 deadline（30ms），未配置 `epoch_deadline`，调用 `spin`：
///    同样被 epoch 打断，返回 `DeadlineExceeded`，随后普通调用成功。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn call_deadline_without_epoch_option_interrupts_spin_and_recovers() {
    let wasm = probe_wasm();
    let temp = TempDir::new().unwrap();
    let perms = permissions_for(&temp, "call-dl");

    let mut inst = Some(
        TestInstance::open_with_options(&wasm, perms.as_bytes(), b"", 0, None, None)
            .await
            .expect("装入缺省选项组件"),
    );
    init_and_start(&mut inst, b"call-dl-cfg");

    let spin_rx = inst
        .as_ref()
        .unwrap()
        .invoke_raw(inbound(1, "spin", b"", 30));
    let spin_out = recv_or_leak_panic(&mut inst, spin_rx, Duration::from_secs(2), "spin");
    assert_eq!(
        spin_out.code,
        status::DEADLINE_EXCEEDED,
        "{}",
        text(&spin_out)
    );
    assert!(!spin_out.retryable);

    let ok_rx = inst
        .as_ref()
        .unwrap()
        .invoke_raw(inbound(2, "slot-ping", b"recovered", 0));
    let ok_out = recv_or_leak_panic(&mut inst, ok_rx, Duration::from_secs(2), "slot-ping");
    assert_eq!(ok_out.code, status::OK, "{}", text(&ok_out));
    assert_eq!(
        text(&ok_out),
        "seq=1;started=true;config=call-dl-cfg;tag=recovered"
    );
}

/// 3. 调用 deadline 与 `epoch_deadline` 两者都有时，取较早者，总耗时远小于 1s。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn earlier_of_call_deadline_and_epoch_deadline_wins() {
    let wasm = probe_wasm();
    let temp = TempDir::new().unwrap();

    // 3a: call_deadline = 30ms, epoch_deadline = 2s -> ~30ms 返回
    {
        let perms = permissions_for(&temp, "min-call");
        let mut inst = Some(
            TestInstance::open_with_options(
                &wasm,
                perms.as_bytes(),
                b"epoch_deadline = \"2s\"\n",
                0,
                None,
                None,
            )
            .await
            .expect("装入 epoch_deadline = 2s 组件"),
        );
        init_and_start(&mut inst, b"c1");

        let started = Instant::now();
        let rx = inst
            .as_ref()
            .unwrap()
            .invoke_raw(inbound(1, "spin", b"", 30));
        let out = recv_or_leak_panic(&mut inst, rx, Duration::from_secs(2), "spin-min-call");
        let elapsed = started.elapsed();
        assert_eq!(out.code, status::DEADLINE_EXCEEDED);
        assert!(
            elapsed < Duration::from_millis(800),
            "call_deadline=30ms 应优先于 epoch_deadline=2s，实际耗时 {elapsed:?}"
        );

        let ping_rx = inst
            .as_ref()
            .unwrap()
            .invoke_raw(inbound(2, "slot-ping", b"ok", 0));
        let ping = recv_or_leak_panic(&mut inst, ping_rx, Duration::from_secs(2), "ping");
        assert_eq!(ping.code, status::OK);
    }

    // 3b: call_deadline = 2s, epoch_deadline = 30ms -> ~30ms 返回
    {
        let perms = permissions_for(&temp, "min-epoch");
        let mut inst = Some(
            TestInstance::open_with_options(
                &wasm,
                perms.as_bytes(),
                b"epoch_deadline = \"30ms\"\n",
                0,
                None,
                None,
            )
            .await
            .expect("装入 epoch_deadline = 30ms 组件"),
        );
        init_and_start(&mut inst, b"c2");

        let started = Instant::now();
        let rx = inst
            .as_ref()
            .unwrap()
            .invoke_raw(inbound(1, "spin", b"", 2_000));
        let out = recv_or_leak_panic(&mut inst, rx, Duration::from_secs(2), "spin-min-epoch");
        let elapsed = started.elapsed();
        assert_eq!(out.code, status::DEADLINE_EXCEEDED);
        assert!(
            elapsed < Duration::from_millis(800),
            "epoch_deadline=30ms 应优先于 call_deadline=2s，实际耗时 {elapsed:?}"
        );

        let ping_rx = inst
            .as_ref()
            .unwrap()
            .invoke_raw(inbound(2, "slot-ping", b"ok", 0));
        let ping = recv_or_leak_panic(&mut inst, ping_rx, Duration::from_secs(2), "ping");
        assert_eq!(ping.code, status::OK);
    }
}

/// 4. 两者都没有时不武装 epoch；任一有值时返回 `true`；非法 `epoch_deadline` 装入报错。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn epoch_not_armed_when_both_deadlines_absent_and_invalid_humantime_rejected() {
    let wasm = probe_wasm();
    let temp = TempDir::new().unwrap();

    let bad_err = TestInstance::open_with_options(
        &wasm,
        permissions_for(&temp, "bad-epoch").as_bytes(),
        b"epoch_deadline = \"not-a-duration\"\n",
        0,
        None,
        None,
    )
    .await
    .err()
    .expect("非法 humantime 必须拒绝装入");
    assert_eq!(bad_err.status, status::INVALID_ARGUMENT);

    let unarmed_inst = TestInstance::open_with_options(
        &wasm,
        permissions_for(&temp, "unarmed").as_bytes(),
        b"",
        0,
        None,
        None,
    )
    .await
    .expect("装入无期限组件");
    assert!(
        !unarmed_inst.epoch_armed(None),
        "无调用 deadline 且未配置 epoch_deadline 时不应武装 epoch"
    );
    assert!(
        unarmed_inst.epoch_armed(Some(Duration::from_millis(25))),
        "有调用 deadline 时必须武装 epoch"
    );
    unarmed_inst.destroy();

    let armed_inst = TestInstance::open_with_options(
        &wasm,
        permissions_for(&temp, "armed").as_bytes(),
        b"epoch_deadline = \"50ms\"\n",
        0,
        None,
        None,
    )
    .await
    .expect("装入配置了 epoch_deadline 的组件");
    assert!(
        armed_inst.epoch_armed(None),
        "配置了 epoch_deadline 时即使无调用 deadline 也应武装 epoch"
    );
    assert!(armed_inst.epoch_armed(Some(Duration::from_millis(25))));
    armed_inst.destroy();
}

/// 5. `fuel = 1000` 打断 `spin` 返回 `ResourceExhausted`（code 8, retryable = false）；
///    按每次调用补充 fuel 使后续轻量调用持续成功；`fuel = 0` 与缺省相同不限制大循环计算。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fuel_exhaustion_returns_resource_exhausted_refills_per_call_and_zero_disables_limit() {
    let wasm = probe_wasm();
    let temp = TempDir::new().unwrap();

    // 5a: fuel = 1000 时，init/start 用 u64::MAX 不受限，调用 spin 返回 ResourceExhausted
    {
        let perms = permissions_for(&temp, "fuel-1000");
        let mut inst = Some(
            TestInstance::open_with_options(
                &wasm,
                perms.as_bytes(),
                b"fuel = 1000\n",
                0,
                None,
                None,
            )
            .await
            .expect("装入 fuel = 1000 组件"),
        );
        init_and_start(&mut inst, b"fuel-cfg");

        let spin_rx = inst
            .as_ref()
            .unwrap()
            .invoke_raw(inbound(1, "spin", b"", 0));
        let spin_out = recv_or_leak_panic(&mut inst, spin_rx, Duration::from_secs(2), "fuel-spin");
        assert_eq!(
            spin_out.code,
            status::RESOURCE_EXHAUSTED,
            "{}",
            text(&spin_out)
        );
        assert!(!spin_out.retryable);
    }

    // 5b: 给每次调用充足但有限的配额（如 fuel = 200_000）：spin 耗尽返回 ResourceExhausted，
    //     紧接着连续多次带分配的 slot-ping 调用均成功且每次调用独立补充配额
    {
        let perms = permissions_for(&temp, "fuel-refill");
        let mut inst = Some(
            TestInstance::open_with_options(
                &wasm,
                perms.as_bytes(),
                b"fuel = 200000\n",
                0,
                None,
                None,
            )
            .await
            .expect("装入 fuel = 200000 组件"),
        );
        init_and_start(&mut inst, b"refill-cfg");

        let spin_rx = inst
            .as_ref()
            .unwrap()
            .invoke_raw(inbound(1, "spin", b"", 0));
        let spin_out = recv_or_leak_panic(&mut inst, spin_rx, Duration::from_secs(2), "spin");
        assert_eq!(spin_out.code, status::RESOURCE_EXHAUSTED);
        assert!(!spin_out.retryable);

        // 重建后连续 5 次 slot-ping，若未按每次调用补充 fuel 则累计消耗会耗尽配额
        for i in 1..=5 {
            let rx = inst
                .as_ref()
                .unwrap()
                .invoke_raw(inbound(10 + i, "slot-ping", b"ok", 0));
            let out = recv_or_leak_panic(&mut inst, rx, Duration::from_secs(2), "slot-ping");
            assert_eq!(out.code, status::OK, "第 {i} 次调用应成功: {}", text(&out));
            assert_eq!(
                text(&out),
                format!("seq={i};started=true;config=refill-cfg;tag=ok")
            );
        }
    }

    // 5c: fuel = 0 与缺省相同，大步数纯计算循环正常完成
    for (name, opts) in [
        ("fuel-zero", &b"fuel = 0\n"[..]),
        ("fuel-default", &b""[..]),
    ] {
        let perms = permissions_for(&temp, name);
        let mut inst = Some(
            TestInstance::open_with_options(&wasm, perms.as_bytes(), opts, 0, None, None)
                .await
                .expect("装入无 fuel 限制组件"),
        );
        init_and_start(&mut inst, b"unlimited");

        let burn_rx = inst
            .as_ref()
            .unwrap()
            .invoke_raw(inbound(1, "burn-steps", b"300000", 0));
        let burn_out = recv_or_leak_panic(&mut inst, burn_rx, Duration::from_secs(5), "burn-steps");
        assert_eq!(burn_out.code, status::OK, "{}", text(&burn_out));
        assert!(
            text(&burn_out).starts_with("seq=1;acc="),
            "{}",
            text(&burn_out)
        );
    }
}

/// 6. 并发隔离与定时器清理：
///    - 快速调用返回后立即清理定时任务，不会在旧期限到达时误杀同一实例上的后续调用；
///    - 两个独立实例以及同一个 `pooled(2)` 插件的两个槽位共享全局 `Engine`，
///      短期限槽位触发 `increment_epoch()` 绝不会误打断正在跑长期限或无期限计算的其它槽位。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn timer_cleanup_and_cross_store_epoch_isolation() {
    let wasm = probe_wasm();
    let temp = TempDir::new().unwrap();

    // 6a: 定时器清理：先发一笔 35ms deadline 的快速调用立即返回，等 20ms 后紧接着跑 60ms 无期限计算，
    //     若第一笔的 35ms 定时器未被清理，它将在第二笔执行到 ~15ms 时触发并误杀或污染状态
    {
        let perms = permissions_for(&temp, "timer-cleanup");
        let mut inst = Some(
            TestInstance::open_with_options(&wasm, perms.as_bytes(), b"", 0, None, None)
                .await
                .expect("装入组件"),
        );
        init_and_start(&mut inst, b"clean");

        let fast_rx = inst
            .as_ref()
            .unwrap()
            .invoke_raw(inbound(1, "slot-ping", b"fast", 35));
        let fast_out = recv_or_leak_panic(&mut inst, fast_rx, Duration::from_secs(2), "fast");
        assert_eq!(fast_out.code, status::OK);

        tokio::time::sleep(Duration::from_millis(20)).await;
        let second_rx = inst
            .as_ref()
            .unwrap()
            .invoke_raw(inbound(2, "burn-ms", b"60", 0));
        let second_out =
            recv_or_leak_panic(&mut inst, second_rx, Duration::from_secs(2), "second-burn");
        assert_eq!(second_out.code, status::OK, "{}", text(&second_out));
        assert!(
            text(&second_out).starts_with("seq=2;"),
            "同一槽位不应被残留定时器误打断重建: {}",
            text(&second_out)
        );
    }

    // 6b: 跨实例隔离：实例 B 未武装 epoch 跑 130ms 纯计算；实例 A 配置 25ms 连续跑 2 次 spin 触发 increment_epoch()
    {
        let mut inst_a = Some(
            TestInstance::open_with_options(
                &wasm,
                permissions_for(&temp, "iso-a").as_bytes(),
                b"epoch_deadline = \"25ms\"\n",
                0,
                None,
                None,
            )
            .await
            .expect("装入实例 A"),
        );
        let mut inst_b = Some(
            TestInstance::open_with_options(
                &wasm,
                permissions_for(&temp, "iso-b").as_bytes(),
                b"",
                0,
                None,
                None,
            )
            .await
            .expect("装入实例 B"),
        );
        init_and_start(&mut inst_a, b"a");
        init_and_start(&mut inst_b, b"b");
        assert!(!inst_b.as_ref().unwrap().epoch_armed(None));

        let b_rx = inst_b
            .as_ref()
            .unwrap()
            .invoke_raw(inbound(1, "burn-ms", b"130", 0));

        // 在实例 B 正在紧循环计算期间，实例 A 连续两次触发全局 increment_epoch()
        for call_id in [10, 11] {
            let a_rx = inst_a
                .as_ref()
                .unwrap()
                .invoke_raw(inbound(call_id, "spin", b"", 0));
            let a_out =
                recv_or_leak_panic(&mut inst_a, a_rx, Duration::from_secs(2), "inst_a spin");
            assert_eq!(a_out.code, status::DEADLINE_EXCEEDED);
        }

        let b_out = recv_or_leak_panic(&mut inst_b, b_rx, Duration::from_secs(3), "inst_b burn");
        assert_eq!(
            b_out.code,
            status::OK,
            "未武装 epoch 的实例 B 绝不能被实例 A 的 increment_epoch() 误打断: {}",
            text(&b_out)
        );
        assert!(text(&b_out).starts_with("seq=1;"), "{}", text(&b_out));
    }

    // 6c: 同一 pooled(pool_size = 2) 插件内两个槽位：槽位 0 带 1500ms 期限跑 130ms 计算，
    //     槽位 1 带 25ms 期限跑 spin 被打断并原地重建，绝不误杀或阻塞槽位 0
    {
        let mut pooled = Some(
            TestInstance::open_with_options(
                &wasm,
                permissions_for(&temp, "iso-pooled").as_bytes(),
                b"concurrency = \"pooled\"\npool_size = 2\n",
                0,
                None,
                None,
            )
            .await
            .expect("装入 pooled(2) 组件"),
        );
        init_and_start(&mut pooled, b"p2");

        let long_rx = pooled
            .as_ref()
            .unwrap()
            .invoke_raw(inbound(1, "burn-ms", b"130", 1_500));
        // 稍让槽位 0 先进入紧循环，再让槽位 1 跑 25ms spin
        tokio::time::sleep(Duration::from_millis(10)).await;
        let short_rx = pooled
            .as_ref()
            .unwrap()
            .invoke_raw(inbound(2, "spin", b"", 25));

        let short_out = recv_or_leak_panic(
            &mut pooled,
            short_rx,
            Duration::from_secs(2),
            "pooled short spin",
        );
        assert_eq!(short_out.code, status::DEADLINE_EXCEEDED);

        let long_out = recv_or_leak_panic(
            &mut pooled,
            long_rx,
            Duration::from_secs(3),
            "pooled long burn",
        );
        assert_eq!(
            long_out.code,
            status::OK,
            "跑 1500ms 期限的槽位 0 绝不能被槽位 1 的 25ms increment_epoch() 误杀: {}",
            text(&long_out)
        );
        assert!(text(&long_out).starts_with("seq=1;"), "{}", text(&long_out));
    }

    // 6d: 饱和 worker 线程防饿死：pooled(pool_size = 6) 同时发起 6 路 spin 占满全部加载器工作线程，
    //     独立的 epoch_timer_runtime 仍能准时触发打断并恢复全部槽位
    {
        let mut sat = Some(
            TestInstance::open_with_options(
                &wasm,
                permissions_for(&temp, "saturated-workers").as_bytes(),
                b"concurrency = \"pooled\"\npool_size = 6\nepoch_deadline = \"40ms\"\n",
                0,
                None,
                None,
            )
            .await
            .expect("装入 pooled(6) 组件"),
        );
        init_and_start(&mut sat, b"sat");

        let rxs: Vec<_> = (1..=6)
            .map(|id| {
                sat.as_ref()
                    .unwrap()
                    .invoke_raw(inbound(id, "spin", b"", 0))
            })
            .collect();
        for rx in rxs {
            let out = recv_or_leak_panic(&mut sat, rx, Duration::from_secs(6), "saturated spin");
            assert_eq!(out.code, status::DEADLINE_EXCEEDED);
        }
        let ok_rx = sat
            .as_ref()
            .unwrap()
            .invoke_raw(inbound(99, "slot-ping", b"alive", 0));
        let ok_out = recv_or_leak_panic(&mut sat, ok_rx, Duration::from_secs(2), "sat ping");
        assert_eq!(ok_out.code, status::OK);
    }
}

/// 7. 换实例时 `init` 或 `start` 返回错误或发生 wasm trap：
///    本次调用返回 `PluginFault`（code 9），且损坏槽位不再放回空闲实例被后续调用误用。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rebuild_init_or_start_failure_returns_plugin_fault_and_retires_broken_slot() {
    let wasm = probe_wasm();
    let temp = TempDir::new().unwrap();

    for (case_name, fault_mode, opts) in [
        (
            "reinit-err-epoch",
            &b"fail-init"[..],
            &b"epoch_deadline = \"25ms\"\n"[..],
        ),
        (
            "reinit-trap-fuel",
            &b"trap-init"[..],
            &b"fuel = 200000\n"[..],
        ),
        (
            "restart-err-fuel",
            &b"fail-start"[..],
            &b"fuel = 200000\n"[..],
        ),
        (
            "restart-trap-epoch",
            &b"trap-start"[..],
            &b"epoch_deadline = \"25ms\"\n"[..],
        ),
    ] {
        let perms = permissions_for(&temp, case_name);
        let mut inst = Some(
            TestInstance::open_with_options(&wasm, perms.as_bytes(), opts, 0, None, None)
                .await
                .expect("装入组件"),
        );
        init_and_start(&mut inst, b"normal-boot");

        let arm_rx =
            inst.as_ref()
                .unwrap()
                .invoke_raw(inbound(1, "arm-rebuild-fault", fault_mode, 0));
        let arm_out = recv_or_leak_panic(&mut inst, arm_rx, Duration::from_secs(2), "arm");
        assert_eq!(arm_out.code, status::OK, "{case_name}: {}", text(&arm_out));

        let spin_rx = inst
            .as_ref()
            .unwrap()
            .invoke_raw(inbound(2, "spin", b"", 0));
        let spin_out = recv_or_leak_panic(
            &mut inst,
            spin_rx,
            Duration::from_secs(2),
            "spin-rebuild-fail",
        );
        assert_eq!(
            spin_out.code,
            status::PLUGIN_FAULT,
            "{case_name}: 重建失败必须返回 PluginFault，实际 code={} msg={}",
            spin_out.code,
            text(&spin_out)
        );
        assert!(spin_out.retryable, "{case_name}: PluginFault 默认可重试");

        // 紧接着再发起普通调用：绝不能落到未完成 init/start 的半成品实例返回 OK，也绝不能永久挂死
        let after_rx =
            inst.as_ref()
                .unwrap()
                .invoke_raw(inbound(3, "slot-ping", b"must-not-run", 0));
        let after_out = recv_or_leak_panic(
            &mut inst,
            after_rx,
            Duration::from_secs(2),
            "after-broken-pool",
        );
        assert_eq!(
            after_out.code,
            status::PLUGIN_FAULT,
            "{case_name}: 损坏槽位绝不能被误用执行后续调用: {}",
            text(&after_out)
        );
    }
}

/// 8. 入站流路径（`vt_stream_open` / `handle-stream`）同样强制执行 `epoch` 与 `fuel` 并在打断后重建槽位。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inbound_stream_enforces_epoch_and_fuel_and_rebuilds_slot() {
    let wasm = probe_wasm();
    let temp = TempDir::new().unwrap();

    // 8a: epoch 打断（含打开前 spin 与 accept 后 spin）
    {
        let rec = StreamRecorder::default();
        let api = recorder_host_api(&rec);
        let perms = permissions_for(&temp, "stream-epoch");
        let mut inst = Some(
            TestInstance::open_with_options(&wasm, perms.as_bytes(), b"", 0, None, Some(&api))
                .await
                .expect("装入流测试组件"),
        );
        init_and_start(&mut inst, b"s-epoch");

        // 打开阶段 spin + 30ms 流级 deadline -> open 直接返回 DEADLINE_EXCEEDED
        let open_spin = inst.as_ref().unwrap().begin_stream_with_deadline(
            1,
            2,
            "stream-spin-open",
            b"",
            8,
            4096,
            30,
        );
        let open_out = recv_or_leak_panic(
            &mut inst,
            open_spin,
            Duration::from_secs(2),
            "stream-spin-open",
        );
        assert_eq!(
            open_out.code,
            status::DEADLINE_EXCEEDED,
            "{}",
            text(&open_out)
        );
        assert!(!open_out.retryable);

        // accept 后 spin + 30ms 流级 deadline -> open 返回 OK，首帧为 "ready"，随后收到 ERROR(DEADLINE_EXCEEDED)
        let after_accept = inst.as_ref().unwrap().begin_stream_with_deadline(
            2,
            4,
            "stream-spin-after-accept",
            b"",
            8,
            4096,
            30,
        );
        let accept_out = recv_or_leak_panic(
            &mut inst,
            after_accept,
            Duration::from_secs(2),
            "stream-spin-after-accept",
        );
        assert_eq!(accept_out.code, status::OK, "{}", text(&accept_out));
        let frames = rec.wait_frames(4, 2, Duration::from_secs(2));
        assert_eq!(frames.len(), 2, "{frames:?}");
        assert_eq!(frames[0].kind, frame_kind::DATA);
        assert_eq!(frames[0].data, b"ready");
        assert_eq!(frames[1].kind, frame_kind::ERROR);
        assert_eq!(frames[1].code, status::DEADLINE_EXCEEDED);
        assert!(!frames[1].retryable);

        // 重建后正常 stream-echo 往返成功，且 seq=1、started=true
        let echo_open = inst
            .as_ref()
            .unwrap()
            .begin_stream(3, 6, "stream-echo", b"", 8, 4096);
        inst.as_ref().unwrap().push_data(6, b"hello");
        inst.as_ref().unwrap().push_end(6);
        let echo_out =
            recv_or_leak_panic(&mut inst, echo_open, Duration::from_secs(2), "stream-echo");
        assert_eq!(echo_out.code, status::OK);
        let echo_frames = rec.wait_frames(6, 2, Duration::from_secs(2));
        assert_eq!(echo_frames.len(), 2, "{echo_frames:?}");
        assert_eq!(echo_frames[0].kind, frame_kind::DATA);
        assert_eq!(echo_frames[0].data, b"seq=1;started=true:hello");
        assert_eq!(echo_frames[1].kind, frame_kind::END);
    }

    // 8b: fuel = 200_000 打断入站流 spin 并重建槽位
    {
        let rec = StreamRecorder::default();
        let api = recorder_host_api(&rec);
        let perms = permissions_for(&temp, "stream-fuel");
        let mut inst = Some(
            TestInstance::open_with_options(
                &wasm,
                perms.as_bytes(),
                b"fuel = 200000\n",
                0,
                None,
                Some(&api),
            )
            .await
            .expect("装入流 fuel 组件"),
        );
        init_and_start(&mut inst, b"s-fuel");

        let open_spin = inst
            .as_ref()
            .unwrap()
            .begin_stream(1, 2, "stream-spin-open", b"", 8, 4096);
        let open_out = recv_or_leak_panic(
            &mut inst,
            open_spin,
            Duration::from_secs(2),
            "stream-fuel-spin-open",
        );
        assert_eq!(
            open_out.code,
            status::RESOURCE_EXHAUSTED,
            "{}",
            text(&open_out)
        );
        assert!(!open_out.retryable);

        let echo_open = inst
            .as_ref()
            .unwrap()
            .begin_stream(2, 4, "stream-echo", b"", 8, 4096);
        inst.as_ref().unwrap().push_data(4, b"world");
        inst.as_ref().unwrap().push_end(4);
        let echo_out = recv_or_leak_panic(
            &mut inst,
            echo_open,
            Duration::from_secs(2),
            "stream-fuel-echo",
        );
        assert_eq!(echo_out.code, status::OK);
        let echo_frames = rec.wait_frames(4, 2, Duration::from_secs(2));
        assert_eq!(echo_frames.len(), 2, "{echo_frames:?}");
        assert_eq!(echo_frames[0].data, b"seq=1;started=true:world");
        assert_eq!(echo_frames[1].kind, frame_kind::END);
    }
}
