//! 把一个 wasm 组件实例适配成 `ZInstance`。

use std::ffi::c_void;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use tokio::sync::Mutex;
use wasmtime::component::{Component, HasSelf, Linker};
use wasmtime::{Engine, Store};
use zpf_abi::{codec, status, ZBytes, ZCall, ZCompletion, ZFrame, ZInstanceVTable, ZResult};

use crate::bindings::zpf::guest::types::{self, Call, Codec, Metadata};
use crate::bindings::ZpfPlugin;
use crate::state::State;

/// 已经实例化的组件。测试和 `ZInstance` 虚表都通过它调用 guest。
pub struct Adapter {
    store: Mutex<Store<State>>,
    guest: ZpfPlugin,
    busy: Arc<AtomicBool>,
}

impl Adapter {
    pub async fn open(engine: &Engine, path: &Path, permissions: &[u8]) -> Result<Self, OpenError> {
        let component = Component::from_file(engine, path).map_err(|err| {
            OpenError::new(
                status::INVALID_ARGUMENT,
                format!("读取组件 {} 失败: {err}", path.display()),
            )
        })?;
        let data_dir = prepare_plugin_data(permissions, path)?;
        let busy = Arc::new(AtomicBool::new(false));
        let state = State::new(&data_dir, busy.clone()).map_err(|err| {
            OpenError::new(status::INVALID_ARGUMENT, format!("准备 WASI 失败: {err}"))
        })?;
        let mut linker = Linker::new(engine);
        wasmtime_wasi::p2::add_to_linker_async(&mut linker)
            .map_err(|err| OpenError::new(status::INTERNAL, format!("链接 WASI 失败: {err}")))?;
        // 完整的 `add_to_linker_async` 会再挂一轮代理世界里的 WASI，和上面重复。
        wasmtime_wasi_http::p2::add_only_http_to_linker_async(&mut linker)
            .map_err(|err| OpenError::new(status::INTERNAL, format!("链接 HTTP 失败: {err}")))?;
        crate::bindings::zpf::guest::host::add_to_linker::<_, HasSelf<State>>(
            &mut linker,
            |state| state,
        )
        .map_err(|err| OpenError::new(status::INTERNAL, format!("链接宿主失败: {err}")))?;
        let mut store = Store::new(engine, state);
        let guest = ZpfPlugin::instantiate_async(&mut store, &component, &linker)
            .await
            .map_err(|err| OpenError::new(status::INTERNAL, format!("实例化组件失败: {err}")))?;
        Ok(Self {
            store: Mutex::new(store),
            guest,
            busy,
        })
    }

    /// 一元调用，载荷原样走 `handle-invoke`。
    pub async fn invoke(&self, payload: &[u8]) -> Result<Vec<u8>, String> {
        let call = inbound_call(1, 0, "echo", payload.to_vec(), codec::RAW, 0);
        let (payload, _codec) = self.call_invoke(call).await.map_err(|err| err.message)?;
        Ok(payload)
    }

    pub async fn call_init(&self, config: Vec<u8>) -> Result<(), GuestFail> {
        let _entered = Busy::enter(&self.busy);
        let mut store = self.store.lock().await;
        let guest = self.guest.zpf_guest_plugin();
        map_empty(guest.call_init(&mut *store, &config).await)
    }

    pub async fn call_start(&self) -> Result<(), GuestFail> {
        let _entered = Busy::enter(&self.busy);
        let mut store = self.store.lock().await;
        let guest = self.guest.zpf_guest_plugin();
        map_empty(guest.call_start(&mut *store).await)
    }

    pub async fn call_stop(&self) -> Result<(), GuestFail> {
        let _entered = Busy::enter(&self.busy);
        let mut store = self.store.lock().await;
        let guest = self.guest.zpf_guest_plugin();
        map_empty(guest.call_stop(&mut *store).await)
    }

    pub async fn call_invoke(&self, call: Call) -> Result<(Vec<u8>, u8), GuestFail> {
        let entered = Busy::enter(&self.busy);
        let mut store = self.store.lock().await;
        let guest = self.guest.zpf_guest_plugin();
        let result = guest.call_handle_invoke(&mut *store, &call).await;
        drop(store);
        drop(entered);
        match result {
            Ok(Ok(reply)) => Ok((reply.payload, codec_to_u8(reply.codec))),
            Ok(Err(err)) => Err(GuestFail {
                code: err.code,
                retryable: err.retryable,
                message: err.message,
            }),
            Err(err) => Err(GuestFail {
                code: status::PLUGIN_FAULT,
                retryable: true,
                message: format!("组件陷阱: {err}"),
            }),
        }
    }
}

pub struct GuestFail {
    pub code: u32,
    pub retryable: bool,
    pub message: String,
}

pub struct OpenError {
    pub status: u32,
    pub message: String,
}

impl OpenError {
    fn new(status: u32, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

struct Busy(Arc<AtomicBool>);

impl Busy {
    fn enter(flag: &Arc<AtomicBool>) -> Self {
        flag.store(true, Ordering::SeqCst);
        Self(Arc::clone(flag))
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

fn inbound_call(
    id: u64,
    object_id: u64,
    method: &str,
    payload: Vec<u8>,
    codec_byte: u8,
    deadline_ms: u64,
) -> Call {
    Call {
        id,
        object_id,
        method: method.to_string(),
        payload,
        codec: codec_from_u8(codec_byte),
        handles: Vec::new(),
        meta: Metadata {
            caller: String::new(),
            origin: Vec::new(),
            traceparent: None,
            deadline_ms: (deadline_ms != 0).then_some(deadline_ms),
            headers: Vec::new(),
        },
    }
}

fn codec_from_u8(value: u8) -> Codec {
    match value {
        codec::CBOR => Codec::Cbor,
        codec::JSON => Codec::Json,
        _ => Codec::Raw,
    }
}

pub fn codec_to_u8(value: Codec) -> u8 {
    match value {
        Codec::Cbor => codec::CBOR,
        Codec::Json => codec::JSON,
        Codec::Raw => codec::RAW,
    }
}

fn map_empty(result: wasmtime::Result<Result<(), types::Error>>) -> Result<(), GuestFail> {
    match result {
        Ok(Ok(())) => Ok(()),
        Ok(Err(err)) => Err(GuestFail {
            code: err.code,
            retryable: err.retryable,
            message: err.message,
        }),
        Err(err) => Err(GuestFail {
            code: status::PLUGIN_FAULT,
            retryable: true,
            message: format!("组件陷阱: {err}"),
        }),
    }
}

fn finish_empty(guard: DoneGuard, outcome: Result<(), GuestFail>) {
    match &outcome {
        Ok(()) => guard.finish(ZResult::ok(ZBytes::EMPTY, codec::RAW)),
        Err(err) => guard.finish(guest_zresult(err.code, err.retryable, &err.message)),
    }
}

fn guest_zresult(code: u32, retryable: bool, message: &str) -> ZResult {
    ZResult::err(code, retryable, ZBytes::borrowed(message.as_bytes()))
}

/// 完成回调的守卫：任务中途丢掉时仍完成一次，避免内核一直等。
struct DoneGuard {
    done: Option<ZCompletion>,
}

impl DoneGuard {
    fn new(done: ZCompletion) -> Self {
        Self { done: Some(done) }
    }

    fn finish(mut self, result: ZResult) {
        if let Some(done) = self.done.take() {
            unsafe { (done.complete)(done.ctx, result) };
        }
    }
}

impl Drop for DoneGuard {
    fn drop(&mut self) {
        if let Some(done) = self.done.take() {
            let result = ZResult::err(
                status::INTERNAL,
                false,
                ZBytes::borrowed("加载器没有完成这次调用".as_bytes()),
            );
            unsafe { (done.complete)(done.ctx, result) };
        }
    }
}

fn spawn_detached(fut: impl std::future::Future<Output = ()> + Send + 'static) {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(fut);
        return;
    }
    crate::load::loader_runtime().spawn(fut);
}

pub static INSTANCE_VTABLE: ZInstanceVTable = ZInstanceVTable {
    size: std::mem::size_of::<ZInstanceVTable>(),
    init: vt_init,
    start: vt_start,
    stop: vt_stop,
    invoke: vt_invoke,
    cancel: vt_cancel,
    stream_open: vt_stream_open,
    stream_frame: vt_stream_frame,
    stream_grant: vt_stream_grant,
    destroy: vt_destroy,
};

unsafe extern "C" fn vt_init(this: *mut c_void, mut config: ZBytes, done: ZCompletion) {
    let bytes = copy_bytes(&config);
    unsafe { config.release() };
    let guard = DoneGuard::new(done);
    let this = this as usize;
    spawn_detached(async move {
        let adapter = unsafe { &*(this as *const Adapter) };
        let outcome = adapter.call_init(bytes).await;
        finish_empty(guard, outcome);
    });
}

unsafe extern "C" fn vt_start(this: *mut c_void, done: ZCompletion) {
    let guard = DoneGuard::new(done);
    let this = this as usize;
    spawn_detached(async move {
        let adapter = unsafe { &*(this as *const Adapter) };
        finish_empty(guard, adapter.call_start().await);
    });
}

unsafe extern "C" fn vt_stop(this: *mut c_void, done: ZCompletion) {
    let guard = DoneGuard::new(done);
    let this = this as usize;
    spawn_detached(async move {
        let adapter = unsafe { &*(this as *const Adapter) };
        finish_empty(guard, adapter.call_stop().await);
    });
}

unsafe extern "C" fn vt_invoke(this: *mut c_void, mut call: ZCall, done: ZCompletion) {
    let owned = take_zcall(&mut call);
    let guard = DoneGuard::new(done);
    let this = this as usize;
    spawn_detached(async move {
        let adapter = unsafe { &*(this as *const Adapter) };
        let inbound = inbound_call(
            owned.id,
            owned.object_id,
            &owned.method,
            owned.payload,
            owned.codec,
            owned.deadline_ms,
        );
        let outcome = adapter.call_invoke(inbound).await;
        match &outcome {
            Ok((payload, reply_codec)) => {
                let result = ZResult::ok(ZBytes::borrowed(payload), *reply_codec);
                guard.finish(result);
            }
            Err(err) => {
                let result = guest_zresult(err.code, err.retryable, &err.message);
                guard.finish(result);
            }
        }
    });
}

unsafe extern "C" fn vt_cancel(_this: *mut c_void, _call_id: u64) {}

unsafe extern "C" fn vt_stream_open(
    _this: *mut c_void,
    mut call: ZCall,
    _sid: u64,
    _params: zpf_abi::ZStreamParams,
    done: ZCompletion,
) {
    release_zcall(&mut call);
    DoneGuard::new(done).finish(guest_zresult(status::INVALID_ARGUMENT, false, "流尚未实现"));
}

unsafe extern "C" fn vt_stream_frame(_this: *mut c_void, _sid: u64, mut frame: ZFrame) {
    unsafe { frame.data.release() };
}

unsafe extern "C" fn vt_stream_grant(_this: *mut c_void, _sid: u64, _credit: u32) {}

unsafe extern "C" fn vt_destroy(this: *mut c_void) {
    if this.is_null() {
        return;
    }
    drop(unsafe { Box::from_raw(this.cast::<Adapter>()) });
}

struct OwnedCall {
    id: u64,
    object_id: u64,
    method: String,
    payload: Vec<u8>,
    codec: u8,
    deadline_ms: u64,
}

fn take_zcall(call: &mut ZCall) -> OwnedCall {
    let owned = OwnedCall {
        id: call.call_id,
        object_id: call.object_id,
        method: String::from_utf8_lossy(&copy_bytes(&call.method)).into_owned(),
        payload: copy_bytes(&call.payload),
        codec: call.codec,
        deadline_ms: call.deadline_ms,
    };
    release_zcall(call);
    owned
}

fn release_zcall(call: &mut ZCall) {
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

fn copy_bytes(bytes: &ZBytes) -> Vec<u8> {
    if bytes.len == 0 {
        Vec::new()
    } else {
        // SAFETY: len > 0 时 ptr 在 release 之前指向 len 字节。
        unsafe { std::slice::from_raw_parts(bytes.ptr, bytes.len).to_vec() }
    }
}

fn prepare_plugin_data(
    permissions: &[u8],
    component: &Path,
) -> Result<std::path::PathBuf, OpenError> {
    let dir = plugin_data_dir(permissions, component);
    std::fs::create_dir_all(&dir).map_err(|err| {
        OpenError::new(
            status::INVALID_ARGUMENT,
            format!("创建插件数据目录 {} 失败: {err}", dir.display()),
        )
    })?;
    let dir = std::fs::canonicalize(&dir).unwrap_or(dir);
    Ok(dir)
}

/// 权限 TOML 里 `fs.write` 最后一项包含 `/plugins/` 的路径。解析失败则用当前目录下的固定位置。
fn plugin_data_dir(permissions: &[u8], component: &Path) -> std::path::PathBuf {
    if let Some(dir) = last_plugin_write(permissions) {
        return dir;
    }
    let name = component
        .file_stem()
        .and_then(|stem| stem.to_str())
        .filter(|stem| !stem.is_empty())
        .unwrap_or("wasm-guest");
    std::env::current_dir()
        .unwrap_or_else(|_| std::path::PathBuf::from("."))
        .join(".zpf")
        .join("plugins")
        .join(name)
}

fn last_plugin_write(permissions: &[u8]) -> Option<std::path::PathBuf> {
    if permissions.is_empty() {
        return None;
    }
    let text = std::str::from_utf8(permissions).ok()?;
    let table: toml::Table = toml::from_str(text).ok()?;
    let writes = table.get("fs.write")?.as_array()?;
    writes.iter().rev().find_map(|item| {
        let path = item.as_str()?;
        path.contains("/plugins/")
            .then(|| std::path::PathBuf::from(path))
    })
}
