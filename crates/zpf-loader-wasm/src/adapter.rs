//! 把一个 wasm 组件实例适配成 `ZInstance`。

use std::collections::HashMap;
use std::ffi::c_void;
use std::future::Future;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex as StdMutex};

use tokio::sync::Mutex;
use wasmtime::component::{Component, HasSelf, Linker};
use wasmtime::{Engine, Store};
use zpf_abi::{codec, status, ZBytes, ZCall, ZCompletion, ZFrame, ZInstanceVTable, ZResult};

use crate::bindings::zpf::guest::types::{self, Call, Codec, Metadata};
use crate::bindings::ZpfPlugin;
use crate::state::{HoldGate, State};

/// 已经实例化的组件。测试和 `ZInstance` 虚表都通过它调用 guest。
///
/// 虚表里的 `this` 是 `Arc::into_raw` 的指针。在途任务各自再持有一份 `Arc`，
/// `destroy` 必须先取消并等这些任务结束，才能丢掉 `Store`。
pub struct Adapter {
    store: Mutex<Store<State>>,
    guest: ZpfPlugin,
    busy: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    flights: Arc<Flights>,
    calls: StdMutex<HashMap<u64, Arc<AtomicBool>>>,
}

/// 在途虚表任务的计数。`destroy` 等到它归零。
struct Flights {
    count: StdMutex<usize>,
    cv: Condvar,
}

struct Flight(Arc<Flights>);

impl Flight {
    fn enter(flights: &Arc<Flights>) -> Self {
        let mut count = flights.count.lock().unwrap_or_else(|err| err.into_inner());
        *count += 1;
        Self(Arc::clone(flights))
    }
}

impl Drop for Flight {
    fn drop(&mut self) {
        let mut count = self.0.count.lock().unwrap_or_else(|err| err.into_inner());
        *count -= 1;
        if *count == 0 {
            self.0.cv.notify_all();
        }
    }
}

impl Adapter {
    pub async fn open(engine: &Engine, path: &Path, permissions: &[u8]) -> Result<Self, OpenError> {
        Self::open_with(engine, path, permissions, None).await
    }

    pub async fn open_with(
        engine: &Engine,
        path: &Path,
        permissions: &[u8],
        hold: Option<Arc<HoldGate>>,
    ) -> Result<Self, OpenError> {
        let component = Component::from_file(engine, path).map_err(|err| {
            OpenError::new(
                status::INVALID_ARGUMENT,
                format!("读取组件 {} 失败: {err}", path.display()),
            )
        })?;
        let data_dir = prepare_plugin_data(permissions, path)?;
        let busy = Arc::new(AtomicBool::new(false));
        let shutdown = Arc::new(AtomicBool::new(false));
        let state =
            State::new(&data_dir, busy.clone(), Arc::clone(&shutdown), hold).map_err(|err| {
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
            shutdown,
            flights: Arc::new(Flights {
                count: StdMutex::new(0),
                cv: Condvar::new(),
            }),
            calls: StdMutex::new(HashMap::new()),
        })
    }

    /// 一元调用，载荷原样走 `handle-invoke`。
    pub async fn invoke(&self, payload: &[u8]) -> Result<Vec<u8>, String> {
        let call = inbound_call(1, 0, "echo", payload.to_vec(), codec::RAW, 0);
        let stop = Arc::new(AtomicBool::new(false));
        let (payload, _codec) = self
            .call_invoke(call, stop)
            .await
            .map_err(|err| err.message)?;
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

    pub async fn call_invoke(
        &self,
        call: Call,
        stop: Arc<AtomicBool>,
    ) -> Result<(Vec<u8>, u8), GuestFail> {
        let entered = Busy::enter(&self.busy);
        let mut store = self.store.lock().await;
        store.data_mut().bind_call_stop(stop);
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

fn spawn_tracked(adapter: &Arc<Adapter>, fut: impl Future<Output = ()> + Send + 'static) {
    let flight = Flight::enter(&adapter.flights);
    // 任务放在加载器自己的运行时上。`destroy` 是同步的，而且内核往往已经
    // 在另一个运行时里调用它；若任务跟调用方挤在同一个运行时，等待会把自己卡住。
    crate::load::loader_runtime().spawn(async move {
        fut.await;
        // 任务里的 `Arc` 在 `fut` 结束时已经放下。计数归零后再让 `destroy` 继续。
        drop(flight);
    });
}

fn register_call(adapter: &Adapter, call_id: u64) -> Arc<AtomicBool> {
    let flag = Arc::new(AtomicBool::new(false));
    adapter
        .calls
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .insert(call_id, Arc::clone(&flag));
    flag
}

fn unregister_call(adapter: &Adapter, call_id: u64) {
    adapter
        .calls
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .remove(&call_id);
}

impl Adapter {
    fn cancel_call(&self, call_id: u64) {
        if let Some(flag) = self
            .calls
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .get(&call_id)
            .cloned()
        {
            flag.store(true, Ordering::SeqCst);
        }
    }

    /// 取消全部在途调用，并等到它们的任务退出。返回之后才能释放 `Store`。
    fn shutdown_and_wait(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let flags: Vec<_> = self
            .calls
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .values()
            .cloned()
            .collect();
        for flag in flags {
            flag.store(true, Ordering::SeqCst);
        }
        let mut count = self
            .flights
            .count
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        while *count > 0 {
            count = self
                .flights
                .cv
                .wait(count)
                .unwrap_or_else(|err| err.into_inner());
        }
    }
}

/// 从虚表 `this` 再拿一份 `Arc`。
///
/// # Safety
///
/// `this` 必须是 `Arc::into_raw` 得到的指针，而且那份 `Arc` 还活着
/// （`destroy` 还没归还最后一份所有权）。这里只增加强引用计数。
/// 返回的 `Arc` 离开作用域后，指针本身仍然有效，直到 `destroy` 回收它。
unsafe fn clone_adapter(this: *mut c_void) -> Arc<Adapter> {
    let ptr = this.cast::<Adapter>().cast_const();
    Arc::increment_strong_count(ptr);
    Arc::from_raw(ptr)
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
    // SAFETY: 内核在 `destroy` 之前调用。`this` 指向仍活着的 `Arc<Adapter>`。
    let adapter = unsafe { clone_adapter(this) };
    let task = Arc::clone(&adapter);
    spawn_tracked(&adapter, async move {
        let guard = DoneGuard::new(done);
        let outcome = task.call_init(bytes).await;
        finish_empty(guard, outcome);
    });
}

unsafe extern "C" fn vt_start(this: *mut c_void, done: ZCompletion) {
    // SAFETY: 同 `vt_init`。
    let adapter = unsafe { clone_adapter(this) };
    let task = Arc::clone(&adapter);
    spawn_tracked(&adapter, async move {
        let guard = DoneGuard::new(done);
        finish_empty(guard, task.call_start().await);
    });
}

unsafe extern "C" fn vt_stop(this: *mut c_void, done: ZCompletion) {
    // SAFETY: 同 `vt_init`。
    let adapter = unsafe { clone_adapter(this) };
    let task = Arc::clone(&adapter);
    spawn_tracked(&adapter, async move {
        let guard = DoneGuard::new(done);
        finish_empty(guard, task.call_stop().await);
    });
}

unsafe extern "C" fn vt_invoke(this: *mut c_void, mut call: ZCall, done: ZCompletion) {
    let owned = take_zcall(&mut call);
    // SAFETY: 同 `vt_init`。克隆在 `spawn` 之前完成，任务持有的 `Arc` 保证
    // 后续解引用时对象还活着；`destroy` 会等这个任务结束才释放 `Store`。
    let adapter = unsafe { clone_adapter(this) };
    let call_id = owned.id;
    let stop = register_call(&adapter, call_id);
    let task = Arc::clone(&adapter);
    spawn_tracked(&adapter, async move {
        let guard = DoneGuard::new(done);
        let inbound = inbound_call(
            owned.id,
            owned.object_id,
            &owned.method,
            owned.payload,
            owned.codec,
            owned.deadline_ms,
        );
        let outcome = task.call_invoke(inbound, Arc::clone(&stop)).await;
        unregister_call(&task, call_id);
        if stop.load(Ordering::SeqCst) || task.shutdown.load(Ordering::SeqCst) {
            guard.finish(guest_zresult(status::CANCELLED, false, "调用被取消"));
            return;
        }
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

unsafe extern "C" fn vt_cancel(this: *mut c_void, call_id: u64) {
    if this.is_null() {
        return;
    }
    // SAFETY: 同 `vt_init`。`destroy` 之后内核不再调用 `cancel`。
    let adapter = unsafe { clone_adapter(this) };
    adapter.cancel_call(call_id);
}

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
    // SAFETY: `this` 是 `load` 里 `Arc::into_raw` 的那一份所有权，只在这里回收一次。
    // 在途任务还持有其它克隆时，先取消并等待它们结束，再丢弃 `Store`。
    // 指针只在这份 `Arc` 还活着时解引用；等待返回后任务已经放下自己的克隆。
    let adapter = unsafe { Arc::from_raw(this.cast::<Adapter>().cast_const()) };
    adapter.shutdown_and_wait();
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

/// `fs.write` 的最后一项是要创建并预打开的插件数据根目录。
/// 计划 A 把 `$PLUGIN_DATA` 追加在最后。前面的预打开路径这里不创建。
/// 解析失败时用当前目录下的 `.zpf/plugins/<组件名>`。
fn plugin_data_dir(permissions: &[u8], component: &Path) -> std::path::PathBuf {
    if let Some(dir) = last_fs_write(permissions) {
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

fn last_fs_write(permissions: &[u8]) -> Option<std::path::PathBuf> {
    if permissions.is_empty() {
        return None;
    }
    let text = std::str::from_utf8(permissions).ok()?;
    let table: toml::Table = toml::from_str(text).ok()?;
    let writes = table.get("fs.write")?.as_array()?;
    let path = writes.last()?.as_str()?;
    if path.is_empty() {
        return None;
    }
    Some(std::path::PathBuf::from(path))
}

/// 虚表上的实例，给装入测试调用 `invoke` / `cancel` / `destroy`。
///
/// `this` 与内核拿到的一样，是 `Arc::into_raw` 的指针。
pub struct TestInstance {
    this: *mut c_void,
}

// SAFETY: `this` 指向 `Arc<Adapter>`，`Adapter` 是 `Send`。只在 `destroy` 前跨线程使用。
unsafe impl Send for TestInstance {}

impl TestInstance {
    pub async fn open(
        path: &Path,
        permissions: &[u8],
        hold: Option<Arc<HoldGate>>,
    ) -> Result<Self, String> {
        let adapter = Adapter::open_with(crate::load::engine(), path, permissions, hold)
            .await
            .map_err(|err| err.message)?;
        Ok(Self {
            this: Arc::into_raw(Arc::new(adapter)).cast_mut().cast(),
        })
    }

    /// 发起一次方法名为 `hold` 的调用。guest 会进入阻塞的 `host.log`。
    pub fn begin_hold(&self, call_id: u64, payload: &[u8]) -> std::sync::mpsc::Receiver<u32> {
        let (tx, rx) = std::sync::mpsc::channel();
        let done = ZCompletion {
            ctx: Box::into_raw(Box::new(tx)).cast(),
            complete: complete_status,
        };
        let call = ZCall {
            call_id,
            method: owned_zbytes(b"hold"),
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
        // SAFETY: `this` 仍由本对象持有，`destroy` 还没调用。
        unsafe { (INSTANCE_VTABLE.invoke)(self.this, call, done) };
        rx
    }

    pub fn cancel(&self, call_id: u64) {
        // SAFETY: 同 `begin_hold`。
        unsafe { (INSTANCE_VTABLE.cancel)(self.this, call_id) };
    }

    pub fn destroy(mut self) {
        self.destroy_in_place();
    }

    fn destroy_in_place(&mut self) {
        let this = std::mem::replace(&mut self.this, std::ptr::null_mut());
        if !this.is_null() {
            // SAFETY: 归还 `Arc::into_raw` 的那一份所有权，只调用一次。
            unsafe { (INSTANCE_VTABLE.destroy)(this) };
        }
    }
}

impl Drop for TestInstance {
    fn drop(&mut self) {
        self.destroy_in_place();
    }
}

unsafe extern "C" fn complete_status(ctx: *mut c_void, result: ZResult) {
    // SAFETY: `ctx` 是 `begin_hold` 放进去的 `Box<Sender<u32>>`，完成回调只触发一次。
    let tx = unsafe { Box::from_raw(ctx.cast::<std::sync::mpsc::Sender<u32>>()) };
    let _ = tx.send(result.code);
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
