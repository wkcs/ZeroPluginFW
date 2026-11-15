//! Task C5：健康实例与已损坏实例上的状态迁移（`export_state` / `import_state`）测试。
//!
//! 覆盖：
//! - `TestInstance`、`LoadedComponent`、`Adapter` 具体类型上的 `export_state` / `import_state` 往返与跨实例迁移；
//! - guest 自身的 `export-state` / `import-state` 主动返回业务 `Err(Error)` 时原样传出且实例保持健康；
//! - `restart = "never"` 或 `max_restarts = 0` 下因 guest trap 损坏摘除后拒绝 `export_state` 与 `import_state`，
//!   错误消息包含 `已损坏` 且不调用 guest 导出函数；
//! - 执行 `export_state` 或 `import_state` 期间发生 guest trap 时退役损坏 `Store` 并返回 `PluginFault`，
//!   后续再次调用报告 `已损坏`；
//! - 普通 trap 处理路径（无论是否原地重建）绝不调用 `export-state`。

mod common;

use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::size_of;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::Duration;

use common::{
    init_and_start, noop_register_loader, owned_zbytes, permissions_for, plain_inbound, probe_wasm,
    release_call, slice_of, text,
};
use tempfile::TempDir;
use zpf_abi::{codec, status, ZBytes, ZCall, ZCompletion, ZFrame, ZHostApi, ZResult};
use zpf_loader_wasm::{load_for_test, Adapter, TestInstance};

struct PendingPark {
    done: ZCompletion,
}

// SAFETY: `ZCompletion` 按 ABI 约定可跨线程完成一次。
unsafe impl Send for PendingPark {}

#[derive(Default)]
struct LogRecorder {
    logs: Mutex<Vec<(u32, String)>>,
    register_seq: AtomicUsize,
    parked: Mutex<HashMap<String, PendingPark>>,
    cv: Condvar,
}

impl LogRecorder {
    fn clear_logs(&self) {
        self.logs.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    fn count_log(&self, needle: &str) -> usize {
        self.logs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|(_, msg)| msg == needle)
            .count()
    }

    fn logs(&self) -> Vec<(u32, String)> {
        self.logs.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn wait_parked(&self, tag: &str, timeout: Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        let mut guard = self.parked.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if guard.contains_key(tag) {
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

    fn release_parked(&self, tag: &str, reply: &[u8]) -> bool {
        let item = self
            .parked
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(tag);
        let Some(pending) = item else {
            return false;
        };
        self.cv.notify_all();
        let res = ZResult::ok(owned_zbytes(reply), codec::RAW);
        unsafe { (pending.done.complete)(pending.done.ctx, res) };
        true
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
    let id = if host.is_null() {
        1u64
    } else {
        let rec = unsafe { &*host.cast::<LogRecorder>() };
        (rec.register_seq.fetch_add(1, Ordering::SeqCst) + 1) as u64
    };
    ZResult::ok(owned_zbytes(&id.to_le_bytes()), codec::RAW)
}

unsafe extern "C" fn rec_register_anon(_host: *mut c_void, _token: u64) -> ZResult {
    ZResult::ok(owned_zbytes(&1u64.to_le_bytes()), codec::RAW)
}

unsafe extern "C" fn rec_lookup_one(
    _host: *mut c_void,
    mut req: ZBytes,
    mut sel: ZBytes,
    _mode: u8,
) -> ZResult {
    let iface = String::from_utf8_lossy(unsafe { slice_of(&req) }).into_owned();
    unsafe {
        req.release();
        sel.release();
    }
    if iface == "test.driver/probe@^1" {
        return ZResult::ok(owned_zbytes(&1u64.to_le_bytes()), codec::RAW);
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
    ZResult::ok(ZBytes::EMPTY, codec::RAW)
}

unsafe extern "C" fn rec_invoke(
    host: *mut c_void,
    _target: u64,
    mut call: ZCall,
    done: ZCompletion,
) {
    let method = String::from_utf8_lossy(unsafe { slice_of(&call.method) }).into_owned();
    let payload = String::from_utf8_lossy(unsafe { slice_of(&call.payload) }).into_owned();
    unsafe { release_call(&mut call) };
    if !host.is_null() && method == "park" {
        let rec = unsafe { &*host.cast::<LogRecorder>() };
        let tag = payload
            .split_once(':')
            .map(|(t, _)| t.to_string())
            .unwrap_or(payload);
        rec.parked
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(tag, PendingPark { done });
        rec.cv.notify_all();
        return;
    }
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

unsafe extern "C" fn rec_stream_frame(_host: *mut c_void, _sid: u64, mut frame: ZFrame) {
    unsafe { frame.data.release() };
}

unsafe extern "C" fn rec_stream_grant(_host: *mut c_void, _sid: u64, _credit: u32) {}

unsafe extern "C" fn rec_release(_host: *mut c_void, _handle: u64) -> ZResult {
    ZResult::ok(ZBytes::EMPTY, codec::RAW)
}

unsafe extern "C" fn rec_log(host: *mut c_void, level: u32, mut msg: ZBytes) {
    if !host.is_null() {
        let rec = unsafe { &*host.cast::<LogRecorder>() };
        let text = String::from_utf8_lossy(unsafe { slice_of(&msg) }).into_owned();
        rec.logs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((level, text));
    }
    unsafe { msg.release() };
}

unsafe extern "C" fn rec_unregister(_host: *mut c_void, _reg: u64) -> ZResult {
    ZResult::ok(ZBytes::EMPTY, codec::RAW)
}

fn make_recorder_api(rec: &LogRecorder) -> ZHostApi {
    ZHostApi {
        size: size_of::<ZHostApi>(),
        host: std::ptr::from_ref(rec).cast_mut().cast(),
        plugin_id: ZBytes::EMPTY,
        worker_threads: 0,
        _pad: 0,
        register: rec_register,
        register_anonymous: rec_register_anon,
        lookup_one: rec_lookup_one,
        lookup_all: rec_lookup_all,
        invoke: rec_invoke,
        cancel: rec_cancel,
        open_stream: rec_open_stream,
        stream_frame: rec_stream_frame,
        stream_grant: rec_stream_grant,
        release_handle: rec_release,
        log: rec_log,
        register_loader: noop_register_loader,
        unregister: rec_unregister,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn healthy_instance_roundtrips_state_and_migrates_into_second_instance() {
    let wasm = probe_wasm();
    let temp = TempDir::new().expect("创建临时目录");

    // 1. TestInstance（upgrade = 1 stateful）：first 导入导出，迁移到 second 后 echo 带出状态前缀
    let perms1 = permissions_for(&temp, "state-first");
    let rec1 = LogRecorder::default();
    let api1 = make_recorder_api(&rec1);
    let first = TestInstance::open_with_options(
        &wasm,
        perms1.as_bytes(),
        b"fuel = 500\nepoch_deadline = \"80ms\"\n",
        1,
        None,
        Some(&api1),
    )
    .await
    .expect("装入 stateful first 实例");
    init_and_start(&first, b"v=1");

    assert_eq!(first.export_state().await.expect("初始空状态导出成功"), b"");
    first
        .import_state(b"v1".to_vec())
        .await
        .expect("first 导入状态 v1 成功");
    let exported = first.export_state().await.expect("first 导出状态成功");
    assert_eq!(exported, b"v1");

    let perms2 = permissions_for(&temp, "state-second");
    let rec2 = LogRecorder::default();
    let api2 = make_recorder_api(&rec2);
    let second =
        TestInstance::open_with_options(&wasm, perms2.as_bytes(), b"", 1, None, Some(&api2))
            .await
            .expect("装入 stateful second 实例");
    init_and_start(&second, b"v=2");

    second
        .import_state(exported)
        .await
        .expect("second 导入迁移状态成功");

    let empty_echo = second
        .invoke_raw(plain_inbound(1, "echo", b""))
        .recv_timeout(Duration::from_secs(5))
        .expect("空载荷 echo 完成");
    assert_eq!(empty_echo.code, status::OK, "{}", text(&empty_echo));
    assert_eq!(empty_echo.payload, b"v1");

    let suffixed_echo = second
        .invoke_raw(plain_inbound(2, "echo", b":ok"))
        .recv_timeout(Duration::from_secs(5))
        .expect("带载荷 echo 完成");
    assert_eq!(suffixed_echo.code, status::OK, "{}", text(&suffixed_echo));
    assert_eq!(suffixed_echo.payload, b"v1:ok");

    // 验证状态迁移以 u64::MAX fuel 执行：即使 first 配置了极小单次调用 fuel = 500，64 KiB 二进制状态也能无损导入导出，
    // 且退出状态入口后普通调用的 fuel = 500 限制依然生效。
    let mut large_bin = vec![0x00, 0xff, 0xfe, 0x42];
    large_bin.extend((0..65_536usize).map(|i| (i % 251) as u8));
    first
        .import_state(large_bin.clone())
        .await
        .expect("极小调用 fuel 配置不应限制 import_state");
    let roundtripped_bin = first
        .export_state()
        .await
        .expect("极小调用 fuel 配置不应限制 export_state");
    assert_eq!(roundtripped_bin, large_bin);

    let spin_out = first
        .invoke_raw(plain_inbound(3, "spin", b""))
        .recv_timeout(Duration::from_secs(5))
        .expect("spin 被 fuel 打断");
    assert_eq!(spin_out.code, status::RESOURCE_EXHAUSTED);

    first.destroy();
    second.destroy();

    // 2. LoadedComponent 与 Adapter 具体类型上的公开 export_state / import_state
    let perms_lc1 = permissions_for(&temp, "lc-first");
    let rec_lc = LogRecorder::default();
    let api_lc = make_recorder_api(&rec_lc);
    let lc_first = load_for_test(&wasm, perms_lc1.as_bytes(), Some(&api_lc))
        .await
        .expect("load_for_test first");
    assert_eq!(lc_first.init(b"").await.code, status::OK);
    lc_first
        .import_state(b"from-loaded".to_vec())
        .await
        .expect("LoadedComponent::import_state");
    let lc_bytes = lc_first
        .export_state()
        .await
        .expect("LoadedComponent::export_state");
    assert_eq!(lc_bytes, b"from-loaded");

    let perms_lc2 = permissions_for(&temp, "lc-second");
    let lc_second = load_for_test(&wasm, perms_lc2.as_bytes(), Some(&api_lc))
        .await
        .expect("load_for_test second");
    assert_eq!(lc_second.init(b"").await.code, status::OK);
    let adapter_ref: &Adapter = lc_second.adapter();
    adapter_ref
        .import_state(lc_bytes)
        .await
        .expect("Adapter::import_state");
    assert_eq!(
        adapter_ref
            .export_state()
            .await
            .expect("Adapter::export_state"),
        b"from-loaded"
    );
    let echoed = lc_second.call("stateful-echo", b"|tail", codec::RAW).await;
    assert_eq!(echoed.code, status::OK);
    assert_eq!(echoed.payload, b"from-loaded|tail");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn guest_business_error_in_export_or_import_state_propagates_verbatim_and_keeps_instance_healthy(
) {
    let wasm = probe_wasm();
    let temp = TempDir::new().expect("创建临时目录");
    let perms = permissions_for(&temp, "state-biz-err");
    let rec = LogRecorder::default();
    let api = make_recorder_api(&rec);

    let inst = TestInstance::open_with_options(&wasm, perms.as_bytes(), b"", 1, None, Some(&api))
        .await
        .expect("装入实例");
    init_and_start(&inst, b"");

    inst.import_state(b"keep-me".to_vec())
        .await
        .expect("导入初始状态");

    // 1. import-state 主动返回业务 Err(Error { code: 4, retryable: false, ... })
    let imp_err = inst
        .import_state(b"__fail_import__".to_vec())
        .await
        .expect_err("业务拒绝导入应返回 Err");
    assert_eq!(imp_err.code, status::INVALID_ARGUMENT);
    assert!(!imp_err.retryable);
    assert!(!imp_err.fatal);
    assert_eq!(imp_err.message, "探针拒绝导入该状态");

    // 实例依旧健康，原有状态未丢失
    assert_eq!(inst.export_state().await.expect("实例仍健康"), b"keep-me");
    let ok1 = inst
        .invoke_raw(plain_inbound(1, "echo", b":alive"))
        .recv_timeout(Duration::from_secs(5))
        .expect("echo 完成");
    assert_eq!(ok1.code, status::OK);
    assert_eq!(ok1.payload, b"keep-me:alive");

    // 2. export-state 主动返回业务 Err(Error { code: UNAVAILABLE(2), retryable: true, ... })
    let arm_out = inst
        .invoke_raw(plain_inbound(2, "arm-state-fault", b"fail-export"))
        .recv_timeout(Duration::from_secs(5))
        .expect("武装 fail-export 完成");
    assert_eq!(arm_out.code, status::OK);

    let exp_err = inst
        .export_state()
        .await
        .expect_err("业务拒绝导出应返回 Err");
    assert_eq!(exp_err.code, status::UNAVAILABLE);
    assert!(exp_err.retryable);
    assert!(!exp_err.fatal);
    assert_eq!(exp_err.message, "探针拒绝导出状态");

    // 清除业务错误开关后，状态导出与普通调用仍完全正常
    let clear_out = inst
        .invoke_raw(plain_inbound(3, "arm-state-fault", b"clear"))
        .recv_timeout(Duration::from_secs(5))
        .expect("清除状态故障完成");
    assert_eq!(clear_out.code, status::OK);
    assert_eq!(inst.export_state().await.expect("恢复导出"), b"keep-me");

    inst.destroy();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn corrupted_instance_after_unrecovered_trap_rejects_export_and_import_without_calling_guest()
{
    let wasm = probe_wasm();
    let temp = TempDir::new().expect("创建临时目录");

    // 同时覆盖 restart = "never" (0, max_restarts = 3) 与 restart = "on-failure" (1, max_restarts = 0)
    for (label, restart, max_restarts) in [("never", 0u8, 3u32), ("max-restarts-zero", 1u8, 0u32)] {
        let perms = permissions_for(&temp, &format!("corrupted-{label}"));
        let rec = LogRecorder::default();
        let api = make_recorder_api(&rec);
        let inst = TestInstance::open_with_lifecycle(
            &wasm,
            perms.as_bytes(),
            b"",
            1,
            restart,
            max_restarts,
            None,
            Some(&api),
        )
        .await
        .expect("装入实例");
        init_and_start(&inst, b"");

        inst.import_state(b"before-trap".to_vec())
            .await
            .expect("trap 前导入状态成功");
        rec.clear_logs();

        let trap_out = inst
            .invoke_raw(plain_inbound(1, "trap", b""))
            .recv_timeout(Duration::from_secs(5))
            .expect("trap 调用返回");
        assert_eq!(trap_out.code, status::PLUGIN_FAULT, "{label}");
        assert!(trap_out.fatal, "{label}: 未重建的 trap 必须是 fatal");
        assert_eq!(
            rec.count_log("probe-export-state-called"),
            0,
            "{label}: trap 处理路径绝不能调用 guest export-state，日志: {:?}",
            rec.logs()
        );

        let exp_err = inst
            .export_state()
            .await
            .expect_err("已损坏实例调用 export_state 必须失败");
        assert_eq!(exp_err.code, status::PLUGIN_FAULT, "{label}: {exp_err}");
        assert!(
            exp_err.message.contains("已损坏"),
            "{label}: export_state 错误消息必须包含 `已损坏`，实际: {}",
            exp_err.message
        );
        assert_eq!(
            rec.count_log("probe-export-state-called"),
            0,
            "{label}: 损坏实例拒绝 export_state 时不得调用 guest export-state 导出函数"
        );

        let imp_err = inst
            .import_state(b"after-trap".to_vec())
            .await
            .expect_err("已损坏实例调用 import_state 必须失败");
        assert_eq!(imp_err.code, status::PLUGIN_FAULT, "{label}: {imp_err}");
        assert!(
            imp_err.message.contains("已损坏"),
            "{label}: import_state 错误消息必须包含 `已损坏`，实际: {}",
            imp_err.message
        );
        assert_eq!(
            rec.count_log("probe-import-state-called"),
            0,
            "{label}: 损坏实例拒绝 import_state 时不得调用 guest import-state 导出函数"
        );

        inst.destroy();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trap_inside_export_or_import_state_retires_slot_and_subsequent_calls_report_corrupted() {
    let wasm = probe_wasm();
    let temp = TempDir::new().expect("创建临时目录");

    // 1. export_state 执行期间 guest 自身发生 trap -> 摘除退役损坏 Store，后续报 `已损坏`
    {
        let perms = permissions_for(&temp, "trap-in-export");
        let rec = LogRecorder::default();
        let api = make_recorder_api(&rec);
        let inst = TestInstance::open_with_lifecycle(
            &wasm,
            perms.as_bytes(),
            b"",
            1,
            1,
            3,
            None,
            Some(&api),
        )
        .await
        .expect("装入实例");
        init_and_start(&inst, b"");

        let arm = inst
            .invoke_raw(plain_inbound(1, "arm-state-fault", b"trap-export"))
            .recv_timeout(Duration::from_secs(5))
            .expect("武装 trap-export");
        assert_eq!(arm.code, status::OK);
        rec.clear_logs();

        let err = inst
            .export_state()
            .await
            .expect_err("export_state 内 trap 必须返回错误");
        assert_eq!(err.code, status::PLUGIN_FAULT, "{err}");
        assert!(err.fatal, "{err}");
        assert_eq!(rec.count_log("probe-export-state-called"), 1);

        rec.clear_logs();
        let err_again = inst
            .export_state()
            .await
            .expect_err("退役后再次调用 export_state 必须拒绝");
        assert_eq!(err_again.code, status::PLUGIN_FAULT);
        assert!(
            err_again.message.contains("已损坏"),
            "再次 export_state 必须报告 `已损坏`，实际: {}",
            err_again.message
        );
        assert_eq!(
            rec.count_log("probe-export-state-called"),
            0,
            "槽位退役后不得再次进入 guest export-state"
        );

        let imp_again = inst
            .import_state(b"x".to_vec())
            .await
            .expect_err("退役后调用 import_state 必须拒绝");
        assert!(
            imp_again.message.contains("已损坏"),
            "退役后 import_state 必须报告 `已损坏`，实际: {}",
            imp_again.message
        );
        assert_eq!(rec.count_log("probe-import-state-called"), 0);

        let inv_after = inst
            .invoke_raw(plain_inbound(2, "echo", b"x"))
            .recv_timeout(Duration::from_secs(5))
            .expect("退役后普通调用返回");
        assert_eq!(inv_after.code, status::PLUGIN_FAULT);

        inst.destroy();
    }

    // 2. import_state 执行期间 guest 自身发生 trap -> 摘除退役损坏 Store，后续报 `已损坏`
    {
        let perms = permissions_for(&temp, "trap-in-import");
        let rec = LogRecorder::default();
        let api = make_recorder_api(&rec);
        let inst = TestInstance::open_with_lifecycle(
            &wasm,
            perms.as_bytes(),
            b"",
            1,
            1,
            3,
            None,
            Some(&api),
        )
        .await
        .expect("装入实例");
        init_and_start(&inst, b"");
        rec.clear_logs();

        let err = inst
            .import_state(b"__trap_import__".to_vec())
            .await
            .expect_err("import_state 内 trap 必须返回错误");
        assert_eq!(err.code, status::PLUGIN_FAULT, "{err}");
        assert!(err.fatal, "{err}");
        assert_eq!(rec.count_log("probe-import-state-called"), 1);

        rec.clear_logs();
        let exp_after = inst
            .export_state()
            .await
            .expect_err("import_state trap 退役后调用 export_state 必须失败");
        assert_eq!(exp_after.code, status::PLUGIN_FAULT);
        assert!(
            exp_after.message.contains("已损坏"),
            "后续 export_state 必须报告 `已损坏`，实际: {}",
            exp_after.message
        );
        assert_eq!(rec.count_log("probe-export-state-called"), 0);

        let imp_after = inst
            .import_state(b"ok".to_vec())
            .await
            .expect_err("import_state trap 退役后再次 import_state 必须失败");
        assert!(
            imp_after.message.contains("已损坏"),
            "后续 import_state 必须报告 `已损坏`，实际: {}",
            imp_after.message
        );
        assert_eq!(rec.count_log("probe-import-state-called"), 0);

        inst.destroy();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ordinary_trap_paths_with_or_without_rebuild_never_call_export_state() {
    let wasm = probe_wasm();
    let temp = TempDir::new().expect("创建临时目录");
    let perms = permissions_for(&temp, "trap-no-export");
    let rec = LogRecorder::default();
    let api = make_recorder_api(&rec);

    // on-failure, max_restarts = 1：第 1 次 trap 原地重建，第 2 次 trap 连续达上限不再重建
    let inst =
        TestInstance::open_with_lifecycle(&wasm, perms.as_bytes(), b"", 1, 1, 1, None, Some(&api))
            .await
            .expect("装入实例");
    init_and_start(&inst, b"");

    inst.import_state(b"ephemeral:".to_vec())
        .await
        .expect("导入临时状态");
    rec.clear_logs();

    // 第 1 次 trap（重建路径）：绝不调用 export-state，且重建后的新实例不会保留旧状态
    let trap1 = inst
        .invoke_raw(plain_inbound(1, "trap", b""))
        .recv_timeout(Duration::from_secs(5))
        .expect("第 1 次 trap 返回");
    assert_eq!(trap1.code, status::PLUGIN_FAULT);
    assert!(!trap1.fatal);
    assert_eq!(
        rec.count_log("probe-export-state-called"),
        0,
        "原地重建路径绝不能调用 export-state"
    );

    // 重建后实例健康，状态为空（再次印证 trap 重建未自动迁移旧状态）
    assert_eq!(inst.export_state().await.expect("重建后新实例健康"), b"");
    rec.clear_logs();

    // 为了测连续第 2 次 trap（不经过成功 invoke 清零计数），重开一只 max_restarts = 1 的实例连触发两次 trap
    inst.destroy();

    let perms2 = permissions_for(&temp, "trap-no-export-2");
    let inst2 =
        TestInstance::open_with_lifecycle(&wasm, perms2.as_bytes(), b"", 1, 1, 1, None, Some(&api))
            .await
            .expect("装入实例 2");
    init_and_start(&inst2, b"");
    rec.clear_logs();

    let t1 = inst2
        .invoke_raw(plain_inbound(10, "trap", b""))
        .recv_timeout(Duration::from_secs(5))
        .expect("连续 trap 1");
    assert_eq!(t1.code, status::PLUGIN_FAULT);
    assert!(!t1.fatal);

    let t2 = inst2
        .invoke_raw(plain_inbound(11, "trap", b""))
        .recv_timeout(Duration::from_secs(5))
        .expect("连续 trap 2");
    assert_eq!(t2.code, status::PLUGIN_FAULT);
    assert!(t2.fatal);
    assert_eq!(
        rec.count_log("probe-export-state-called"),
        0,
        "无论是否重建，普通 trap 处理路径绝不调用 export-state"
    );

    let exp_err = inst2.export_state().await.expect_err("已达上限退役后拒绝");
    assert!(exp_err.message.contains("已损坏"));
    assert_eq!(rec.count_log("probe-export-state-called"), 0);

    inst2.destroy();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pooled_partial_slot_retirement_exports_from_healthy_peer_until_all_slots_corrupted() {
    let wasm = probe_wasm();
    let temp = TempDir::new().expect("创建临时目录");
    let perms = permissions_for(&temp, "pooled-partial-retire");
    let rec = LogRecorder::default();
    let api = make_recorder_api(&rec);

    // pooled(pool_size = 2), restart = "never" (0)
    let inst = TestInstance::open_with_lifecycle(
        &wasm,
        perms.as_bytes(),
        b"concurrency = \"pooled\"\npool_size = 2\n",
        0,
        0,
        3,
        None,
        Some(&api),
    )
    .await
    .expect("装入 pooled(2) 实例");
    init_and_start(&inst, b"");

    // 1. 先给槽位 0 写入状态 `slot0-doomed`，再占住槽位 0 使第二笔 `set-state` 精确写入槽位 1
    let set0 = inst
        .invoke_raw(plain_inbound(1, "set-state", b"slot0-doomed"))
        .recv_timeout(Duration::from_secs(5))
        .expect("槽位 0 set-state 完成");
    assert_eq!(set0.code, status::OK);

    let hold0 = inst.invoke_raw(plain_inbound(2, "park-invoke", b"hold-slot0"));
    assert!(
        rec.wait_parked("hold-slot0", Duration::from_secs(5)),
        "槽位 0 应挂起在宿主回调内"
    );

    let set1 = inst
        .invoke_raw(plain_inbound(3, "set-state", b"slot1-healthy"))
        .recv_timeout(Duration::from_secs(5))
        .expect("槽位 1 set-state 完成");
    assert_eq!(set1.code, status::OK);

    assert!(rec.release_parked("hold-slot0", b"released"));
    assert_eq!(
        hold0.recv_timeout(Duration::from_secs(5)).unwrap().code,
        status::OK
    );

    // 2. 此时两个槽位都空闲，发起 `trap` 按最小编号命中槽位 0，restart = "never" 使槽位 0 退役并置池失败
    rec.clear_logs();
    let trap0 = inst
        .invoke_raw(plain_inbound(4, "trap", b""))
        .recv_timeout(Duration::from_secs(5))
        .expect("槽位 0 trap 返回");
    assert_eq!(trap0.code, status::PLUGIN_FAULT);
    assert!(trap0.fatal);

    // 普通 RPC 路径依然因池失败而拒绝后续调用
    let rpc_after_fail = inst
        .invoke_raw(plain_inbound(5, "echo", b"x"))
        .recv_timeout(Duration::from_secs(5))
        .expect("池失败后普通 RPC 立即返回");
    assert_eq!(rpc_after_fail.code, status::PLUGIN_FAULT);

    // 3. 槽位 1 从未发生 trap 依然健康：`export_state` 与 `import_state` 自动挑选健康的槽位 1 成功执行
    let exported = inst
        .export_state()
        .await
        .expect("槽位 0 退役后应挑选健康的槽位 1 成功导出状态");
    assert_eq!(exported, b"slot1-healthy");
    assert_eq!(rec.count_log("probe-export-state-called"), 1);

    inst.import_state(b"slot1-updated".to_vec())
        .await
        .expect("应在健康的槽位 1 上成功导入状态");
    assert_eq!(
        inst.export_state()
            .await
            .expect("再次从槽位 1 导出更新后的状态"),
        b"slot1-updated"
    );

    // 4. 让仅存的槽位 1 也在 import_state 期间发生 trap 退役 -> 池内已无任何健康成员
    let trap1 = inst
        .import_state(b"__trap_import__".to_vec())
        .await
        .expect_err("槽位 1 在 import_state 内 trap 应返回错误");
    assert_eq!(trap1.code, status::PLUGIN_FAULT);
    assert!(trap1.fatal);

    rec.clear_logs();
    let no_healthy_exp = inst
        .export_state()
        .await
        .expect_err("全部槽位退役后无健康成员，export_state 必须失败");
    assert_eq!(no_healthy_exp.code, status::PLUGIN_FAULT);
    assert!(
        no_healthy_exp.message.contains("已损坏"),
        "无健康成员时错误消息必须包含 `已损坏`，实际: {}",
        no_healthy_exp.message
    );
    assert_eq!(
        rec.count_log("probe-export-state-called"),
        0,
        "无健康成员时不得调用 guest export-state"
    );

    let no_healthy_imp = inst
        .import_state(b"never".to_vec())
        .await
        .expect_err("全部槽位退役后无健康成员，import_state 必须失败");
    assert!(no_healthy_imp.message.contains("已损坏"));
    assert_eq!(rec.count_log("probe-import-state-called"), 0);

    inst.destroy();
}
