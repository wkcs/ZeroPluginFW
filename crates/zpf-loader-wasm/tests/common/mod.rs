//! `state` 与 `reenter` 集成测试共用的探针组件构建与 C ABI 辅助工具。
#![allow(dead_code)]

use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use tempfile::TempDir;
use zpf_abi::{codec, status, StrList, ZBytes, ZCall, ZLoaderVTable, ZResult};
use zpf_loader_wasm::{GuestOutcome, RawInbound, TestInstance};

pub const PUBLISHER_ALPHA: &str =
    "ed25519:0102030400000000000000000000000000000000000000000000000000000000";
pub const PUBLISHER_BETA: &str =
    "ed25519:0506070800000000000000000000000000000000000000000000000000000000";
pub const PUBLISHER_DRIVER: &str =
    "ed25519:0a0b0c0d00000000000000000000000000000000000000000000000000000000";

pub fn workspace_root() -> PathBuf {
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

pub fn probe_wasm() -> PathBuf {
    static WASM: OnceLock<PathBuf> = OnceLock::new();
    WASM.get_or_init(|| build_probe_guest(&workspace_root()))
        .clone()
}

pub fn permissions_for(temp: &TempDir, name: &str) -> String {
    let pd = temp.path().join(format!(".zpf/plugins/{name}"));
    format!("\"fs.write\" = [{:?}]\n", pd.display().to_string())
}

pub fn text(outcome: &GuestOutcome) -> String {
    String::from_utf8_lossy(&outcome.payload).into_owned()
}

pub fn plain_inbound(call_id: u64, method: &str, payload: &[u8]) -> RawInbound {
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

pub fn init_and_start(inst: &TestInstance, config: &[u8]) {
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

pub fn encode_str_list(items: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for item in items {
        let bytes = item.as_bytes();
        let len = u32::try_from(bytes.len()).expect("字符串项长度");
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(bytes);
    }
    out
}

pub fn decode_str_list(bytes: &[u8]) -> Vec<String> {
    StrList::new(bytes)
        .map(|item| {
            let slice = item.expect("合法字符串列表项");
            std::str::from_utf8(slice).expect("合法 UTF-8").to_string()
        })
        .collect()
}

pub fn encode_handles(ids: &[u64]) -> Vec<u8> {
    ids.iter().copied().flat_map(u64::to_le_bytes).collect()
}

pub fn owned_zbytes(bytes: &[u8]) -> ZBytes {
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

pub unsafe fn slice_of(bytes: &ZBytes) -> &[u8] {
    if bytes.len == 0 || bytes.ptr.is_null() {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(bytes.ptr, bytes.len) }
    }
}

pub unsafe fn release_call(call: &mut ZCall) {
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

pub unsafe extern "C" fn noop_register_loader(
    _host: *mut c_void,
    mut kind: ZBytes,
    _this: *mut c_void,
    _vtable: *const ZLoaderVTable,
) -> ZResult {
    unsafe { kind.release() };
    ZResult::err(status::INTERNAL, false, ZBytes::EMPTY)
}
