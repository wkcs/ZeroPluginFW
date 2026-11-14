//! 把一个 wasm 组件实例适配成 `ZInstance`。

use std::collections::HashMap;
use std::ffi::c_void;
use std::future::Future;
use std::mem::offset_of;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex as StdMutex};

use tokio::sync::{Mutex, MutexGuard};
use wasmtime::component::{Component, HasSelf, Linker};
use wasmtime::{Engine, Store};
use zpf_abi::{
    codec, frame_kind, handle, status, HandleList, StrList, ZBytes, ZCall, ZCompletion, ZFrame,
    ZHostApi, ZInstanceVTable, ZResult, ZStreamParams,
};

use crate::bindings::zpf::guest::types::{self, Call, Codec, Metadata};
use crate::bindings::ZpfPlugin;
use crate::state::{HoldGate, HostSlot, InboundScope, State};
use crate::streams::{decode_in_frame, StreamHub, StreamSlot};

/// 已经实例化的组件。测试和 `ZInstance` 虚表都通过它调用 guest。
///
/// 虚表里的 `this` 是 `Arc::into_raw` 的指针。在途任务各自再持有一份 `Arc`，
/// `destroy` 必须先取消并等这些任务结束，才能丢掉 `Store`。
pub struct Adapter {
    store: Mutex<Store<State>>,
    guest: ZpfPlugin,
    busy: Arc<AtomicBool>,
    outbound_inflight: Arc<AtomicUsize>,
    host: HostSlot,
    shutdown: Arc<AtomicBool>,
    flights: Arc<Flights>,
    calls: StdMutex<HashMap<u64, Arc<AtomicBool>>>,
    streams: Arc<StreamHub>,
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
    pub async fn open(
        engine: &Engine,
        path: &Path,
        permissions: &[u8],
        host: HostSlot,
    ) -> Result<Self, OpenError> {
        Self::open_with(engine, path, permissions, None, host).await
    }

    pub async fn open_with(
        engine: &Engine,
        path: &Path,
        permissions: &[u8],
        hold: Option<Arc<HoldGate>>,
        host: HostSlot,
    ) -> Result<Self, OpenError> {
        let component = Component::from_file(engine, path).map_err(|err| {
            OpenError::new(
                status::INVALID_ARGUMENT,
                format!("读取组件 {} 失败: {err}", path.display()),
            )
        })?;
        let data_dir = prepare_plugin_data(permissions, path)?;
        let busy = Arc::new(AtomicBool::new(false));
        let outbound_inflight = Arc::new(AtomicUsize::new(0));
        let shutdown = Arc::new(AtomicBool::new(false));
        let streams = Arc::new(StreamHub::new(host.get()));
        let state = State::new(
            &data_dir,
            Arc::clone(&shutdown),
            Arc::clone(&outbound_inflight),
            hold,
            host,
            Arc::clone(&streams),
        )
        .map_err(|err| {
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
            outbound_inflight,
            host,
            shutdown,
            flights: Arc::new(Flights {
                count: StdMutex::new(0),
                cv: Condvar::new(),
            }),
            calls: StdMutex::new(HashMap::new()),
            streams,
        })
    }

    /// 走 `probe`。该方法会在载荷后附加 `|zpf-guest`，用来确认调用进了 guest。
    /// `echo` 原样返回，不能用来做这个判断。
    pub async fn invoke(&self, payload: &[u8]) -> Result<Vec<u8>, String> {
        let outcome = self.call_method("probe", payload, codec::RAW).await;
        if outcome.code == status::OK {
            Ok(outcome.payload)
        } else {
            Err(String::from_utf8_lossy(&outcome.payload).into_owned())
        }
    }

    pub(crate) async fn init_outcome(&self, config: Vec<u8>) -> GuestOutcome {
        match self.call_init(config).await {
            Ok(()) => GuestOutcome::success(Vec::new(), codec::RAW, Vec::new()),
            Err(err) => GuestOutcome::from_fail(err),
        }
    }

    pub(crate) async fn call_method(
        &self,
        method: &str,
        payload: &[u8],
        codec_byte: u8,
    ) -> GuestOutcome {
        let call = inbound_call(1, 0, method, payload.to_vec(), codec_byte, 0);
        let stop = Arc::new(AtomicBool::new(false));
        match self.call_invoke(call, stop).await {
            Ok(reply) => GuestOutcome::success(reply.payload, reply.codec, reply.handles),
            Err(err) => GuestOutcome::from_fail(err),
        }
    }

    pub async fn call_init(&self, config: Vec<u8>) -> Result<(), GuestFail> {
        let mut store = self.store.lock().await;
        let entered = Busy::enter(&self.busy);
        bind_entry(&mut store, fresh_stop(), InboundScope::default());
        let guest = self.guest.zpf_guest_plugin();
        let result = map_empty(guest.call_init(&mut *store, &config).await);
        unbind_entry(&mut store);
        drop(entered);
        drop(store);
        result
    }

    pub async fn call_start(&self) -> Result<(), GuestFail> {
        let mut store = self.store.lock().await;
        let entered = Busy::enter(&self.busy);
        bind_entry(&mut store, fresh_stop(), InboundScope::default());
        let guest = self.guest.zpf_guest_plugin();
        let result = map_empty(guest.call_start(&mut *store).await);
        unbind_entry(&mut store);
        drop(entered);
        drop(store);
        result
    }

    pub async fn call_stop(&self) -> Result<(), GuestFail> {
        let mut store = self.store.lock().await;
        let entered = Busy::enter(&self.busy);
        bind_entry(&mut store, fresh_stop(), InboundScope::default());
        let guest = self.guest.zpf_guest_plugin();
        let result = map_empty(guest.call_stop(&mut *store).await);
        unbind_entry(&mut store);
        drop(entered);
        drop(store);
        result
    }

    async fn call_invoke(&self, call: Call, stop: Arc<AtomicBool>) -> Result<GuestOk, GuestFail> {
        let store = self.store.lock().await;
        self.run_invoke_locked(store, call, stop, InboundScope::default())
            .await
    }

    async fn run_invoke_locked(
        &self,
        mut store: MutexGuard<'_, Store<State>>,
        call: Call,
        stop: Arc<AtomicBool>,
        scope: InboundScope,
    ) -> Result<GuestOk, GuestFail> {
        let entered = Busy::enter(&self.busy);
        bind_entry(&mut store, stop, scope);
        let guest = self.guest.zpf_guest_plugin();
        let result = guest.call_handle_invoke(&mut *store, &call).await;
        unbind_entry(&mut store);
        drop(entered);
        drop(store);
        match result {
            Ok(Ok(reply)) => classify_reply(reply),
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

    async fn run_stream_locked(
        &self,
        mut store: MutexGuard<'_, Store<State>>,
        call: Call,
        sid: u64,
        stop: Arc<AtomicBool>,
        scope: InboundScope,
    ) -> Result<(), GuestFail> {
        let entered = Busy::enter(&self.busy);
        bind_entry(&mut store, stop, scope);
        let guest = self.guest.zpf_guest_plugin();
        let result = guest.call_handle_stream(&mut *store, &call, sid).await;
        unbind_entry(&mut store);
        drop(entered);
        drop(store);
        map_empty(result)
    }

    /// 判定入站调用是否属于本实例的自调用重入（含 `A -> B -> A` 间接环）。
    ///
    /// - 真实内核路径（`ZHostApi.plugin_id` 非空）：当本实例正忙且入站 `origin` 含有本实例身份时为重入；
    ///   不在 `origin` 中则属于外部并发调用，应当排队等待 `Store` 锁。
    /// - 假内核单测路径（`ZHostApi` 为空或 `plugin_id` 为空）：当本实例正忙且有在途出站调用时视为重入。
    fn is_self_reentry(&self, origin: &[String]) -> bool {
        if !self.busy.load(Ordering::SeqCst) {
            return false;
        }
        match read_plugin_ident(self.host) {
            Some((self_name, self_version, self_short_fp)) => {
                origin.chunks_exact(3).any(|triple| {
                    triple[0] == self_name
                        && triple[1] == self_version
                        && short_fingerprint(&triple[2]) == self_short_fp
                })
            }
            None => self.outbound_inflight.load(Ordering::SeqCst) > 0,
        }
    }

    async fn acquire_store(
        &self,
        stop: &Arc<AtomicBool>,
        deadline: Option<tokio::time::Instant>,
    ) -> StoreAcquire<'_> {
        if stop.load(Ordering::SeqCst) || self.shutdown.load(Ordering::SeqCst) {
            return StoreAcquire::Cancelled;
        }
        if let Ok(store) = self.store.try_lock() {
            if stop.load(Ordering::SeqCst) || self.shutdown.load(Ordering::SeqCst) {
                return StoreAcquire::Cancelled;
            }
            return StoreAcquire::Ready {
                store,
                waited: false,
            };
        }
        let store = tokio::select! {
            biased;
            () = crate::host_impl::until_stopped(Arc::clone(&self.shutdown), Arc::clone(stop)) => {
                return StoreAcquire::Cancelled;
            }
            () = wait_deadline(deadline) => {
                return StoreAcquire::DeadlineExceeded;
            }
            store = self.store.lock() => store,
        };
        if stop.load(Ordering::SeqCst) || self.shutdown.load(Ordering::SeqCst) {
            return StoreAcquire::Cancelled;
        }
        if let Some(dl) = deadline {
            if tokio::time::Instant::now() >= dl {
                return StoreAcquire::DeadlineExceeded;
            }
        }
        StoreAcquire::Ready {
            store,
            waited: true,
        }
    }
}

enum StoreAcquire<'a> {
    Ready {
        store: MutexGuard<'a, Store<State>>,
        waited: bool,
    },
    Cancelled,
    DeadlineExceeded,
}

async fn wait_deadline(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(dl) => tokio::time::sleep_until(dl).await,
        None => std::future::pending().await,
    }
}

fn short_fingerprint(fingerprint: &str) -> &str {
    let key = fingerprint.strip_prefix("ed25519:").unwrap_or(fingerprint);
    key.get(..8).unwrap_or(key)
}

/// 从 `ZHostApi.plugin_id`（格式 `名称@版本#短指纹`）读取本实例三元组。
fn read_plugin_ident(slot: HostSlot) -> Option<(String, String, String)> {
    let ptr = slot.get();
    if ptr.is_null() {
        return None;
    }
    // SAFETY: 非空表开头至少有 `size: usize`。
    let size = unsafe { ptr.cast::<usize>().read() };
    let offset = offset_of!(ZHostApi, plugin_id);
    if size < offset + std::mem::size_of::<ZBytes>() {
        return None;
    }
    // SAFETY: `plugin_id` 由宿主借用并在实例存活期间有效，不能调用 `release`。
    let raw = unsafe { ptr.byte_add(offset).cast::<ZBytes>().read() };
    if raw.len == 0 {
        return None;
    }
    let slice = unsafe { std::slice::from_raw_parts(raw.ptr, raw.len) };
    let text = std::str::from_utf8(slice).ok()?;
    let (head, short_fp) = text.rsplit_once('#')?;
    let (name, version) = head.split_once('@')?;
    if name.is_empty() || version.is_empty() || short_fp.is_empty() {
        return None;
    }
    Some((name.to_string(), version.to_string(), short_fp.to_string()))
}

struct GuestOk {
    payload: Vec<u8>,
    codec: u8,
    handles: Vec<u64>,
}

/// 应答句柄必须全是 own。出现借用位就当成插件故障，并且不把这张表交回内核。
fn classify_reply(reply: crate::bindings::zpf::guest::types::Reply) -> Result<GuestOk, GuestFail> {
    if reply
        .handles
        .iter()
        .any(|item| item & handle::BORROW_FLAG != 0)
    {
        return Err(GuestFail {
            code: status::PLUGIN_FAULT,
            retryable: true,
            message: "应答句柄不允许置位借用标志".into(),
        });
    }
    Ok(GuestOk {
        payload: reply.payload,
        codec: codec_to_u8(reply.codec),
        handles: reply.handles,
    })
}

pub struct GuestFail {
    pub code: u32,
    pub retryable: bool,
    pub message: String,
}

/// 测试看到的一次 guest 调用结果。失败时 `payload` 是错误消息。
pub struct GuestOutcome {
    pub code: u32,
    pub retryable: bool,
    pub codec: u8,
    pub payload: Vec<u8>,
    pub handles: Vec<u64>,
}

impl GuestOutcome {
    fn success(payload: Vec<u8>, codec: u8, handles: Vec<u64>) -> Self {
        Self {
            code: status::OK,
            retryable: false,
            codec,
            payload,
            handles,
        }
    }

    fn from_fail(err: GuestFail) -> Self {
        Self {
            code: err.code,
            retryable: err.retryable,
            codec: codec::RAW,
            payload: err.message.into_bytes(),
            handles: Vec::new(),
        }
    }
}

/// 测试直接填进 `ZCall` 的入站字段。字节串按 ABI 编码，不在这里再解释。
pub struct RawInbound {
    pub call_id: u64,
    pub object_id: u64,
    pub method: String,
    pub payload: Vec<u8>,
    pub codec: u8,
    pub caller: Vec<u8>,
    pub origin: Vec<u8>,
    pub traceparent: Vec<u8>,
    pub headers: Vec<u8>,
    pub handles: Vec<u8>,
    pub deadline_ms: u64,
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

/// 处理函数返回之后补上终止帧，或者在还没接受时让打开失败。
fn finish_stream(hub: &StreamHub, sid: u64, outcome: Result<(), GuestFail>) {
    let Some(slot) = hub.get(sid) else {
        return;
    };
    match outcome {
        Ok(()) => {
            slot.accept_ok();
            let send = slot.begin_terminal();
            // 先封住接收端再发终止帧。测试看到终止帧时，流槽已经按两端结束摘掉。
            hub.mark_receiver_gone(sid);
            if send {
                hub.send_end(sid);
            }
        }
        Err(err) => {
            if slot.reject(err.code, err.retryable, &err.message) {
                hub.remove(sid);
                return;
            }
            let send = slot.begin_terminal();
            slot.fail_writers(err.code, err.retryable, err.message.clone());
            hub.mark_receiver_gone(sid);
            if send {
                hub.send_error(sid, err.code, err.retryable, &err.message);
            }
        }
    }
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

fn fresh_stop() -> Arc<AtomicBool> {
    Arc::new(AtomicBool::new(false))
}

fn bind_entry(store: &mut Store<State>, stop: Arc<AtomicBool>, scope: InboundScope) {
    store.data_mut().bind_entry(stop, scope);
}

fn unbind_entry(store: &mut Store<State>) {
    store.data_mut().unbind_entry();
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
    // SAFETY: 同 `vt_init`。克隆在 `spawn` 之前完成，任务持有的 `Arc` 保证
    // 后续解引用时对象还活着；`destroy` 会等这个任务结束才释放 `Store`。
    let adapter = unsafe { clone_adapter(this) };
    let mut owned = match take_inbound(&mut call, adapter.host) {
        Ok(owned) => owned,
        Err(message) => {
            DoneGuard::new(done).finish(guest_zresult(status::INVALID_ARGUMENT, false, &message));
            return;
        }
    };
    if adapter.is_self_reentry(&owned.origin) {
        crate::host_impl::release_handles_via_slot(adapter.host, &owned.handles);
        DoneGuard::new(done).finish(guest_zresult(status::UNAVAILABLE, true, "没有空闲实例"));
        return;
    }
    let call_id = owned.id;
    let stop = register_call(&adapter, call_id);
    let task = Arc::clone(&adapter);
    spawn_tracked(&adapter, async move {
        let guard = DoneGuard::new(done);
        let store = match task.acquire_store(&stop, owned.deadline).await {
            StoreAcquire::Ready { store, waited } => {
                if waited {
                    if let Some(dl) = owned.deadline {
                        owned.deadline_ms = crate::host_impl::remaining_deadline_ms(dl);
                    }
                }
                store
            }
            StoreAcquire::Cancelled => {
                unregister_call(&task, call_id);
                crate::host_impl::release_handles_via_slot(task.host, &owned.handles);
                guard.finish(guest_zresult(status::CANCELLED, false, "调用被取消"));
                return;
            }
            StoreAcquire::DeadlineExceeded => {
                unregister_call(&task, call_id);
                crate::host_impl::release_handles_via_slot(task.host, &owned.handles);
                guard.finish(guest_zresult(
                    status::DEADLINE_EXCEEDED,
                    false,
                    "调用排队等待超过 deadline",
                ));
                return;
            }
        };
        let (inbound, scope) = guest_call_and_scope(owned);
        let outcome = task
            .run_invoke_locked(store, inbound, Arc::clone(&stop), scope)
            .await;
        unregister_call(&task, call_id);
        if stop.load(Ordering::SeqCst) || task.shutdown.load(Ordering::SeqCst) {
            // 出站调用已经成功，guest 把句柄放进了应答，这时才看到取消。
            // 整份换成 `Cancelled` 之前要把这些句柄还回去，不能直接丢掉。
            if let Ok(reply) = &outcome {
                crate::host_impl::release_handles_via_slot(task.host, &reply.handles);
            }
            guard.finish(guest_zresult(status::CANCELLED, false, "调用被取消"));
            return;
        }
        match &outcome {
            Ok(reply) => {
                let encoded = encode_handles(&reply.handles);
                let mut result = ZResult::ok(ZBytes::borrowed(&reply.payload), reply.codec);
                if !encoded.is_empty() {
                    result.handles = ZBytes::borrowed(&encoded);
                }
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
    this: *mut c_void,
    mut call: ZCall,
    sid: u64,
    params: ZStreamParams,
    done: ZCompletion,
) {
    if this.is_null() {
        release_zcall(&mut call);
        DoneGuard::new(done).finish(guest_zresult(
            status::INVALID_ARGUMENT,
            false,
            "实例已经销毁",
        ));
        return;
    }
    // SAFETY: 同 `vt_init`。
    let adapter = unsafe { clone_adapter(this) };
    let mut owned = match take_inbound(&mut call, adapter.host) {
        Ok(owned) => owned,
        Err(message) => {
            DoneGuard::new(done).finish(guest_zresult(status::INVALID_ARGUMENT, false, &message));
            return;
        }
    };
    if adapter.is_self_reentry(&owned.origin) {
        crate::host_impl::release_handles_via_slot(adapter.host, &owned.handles);
        DoneGuard::new(done).finish(guest_zresult(status::UNAVAILABLE, true, "没有空闲实例"));
        return;
    }
    let call_id = owned.id;
    let stop = register_call(&adapter, call_id);
    let slot = StreamSlot::from_kernel(params.initial_credit, params.max_frame_size as usize, done);
    if !adapter.streams.try_insert(sid, Arc::clone(&slot)) {
        crate::host_impl::release_handles_via_slot(adapter.host, &owned.handles);
        slot.reject(status::INVALID_ARGUMENT, false, "流编号已经存在");
        unregister_call(&adapter, call_id);
        return;
    }
    let task = Arc::clone(&adapter);
    spawn_tracked(&adapter, async move {
        let store = match task.acquire_store(&stop, owned.deadline).await {
            StoreAcquire::Ready { store, waited } => {
                if waited {
                    if let Some(dl) = owned.deadline {
                        owned.deadline_ms = crate::host_impl::remaining_deadline_ms(dl);
                    }
                }
                store
            }
            StoreAcquire::Cancelled => {
                unregister_call(&task, call_id);
                crate::host_impl::release_handles_via_slot(task.host, &owned.handles);
                finish_stream(
                    &task.streams,
                    sid,
                    Err(GuestFail {
                        code: status::CANCELLED,
                        retryable: false,
                        message: "调用被取消".into(),
                    }),
                );
                return;
            }
            StoreAcquire::DeadlineExceeded => {
                unregister_call(&task, call_id);
                crate::host_impl::release_handles_via_slot(task.host, &owned.handles);
                finish_stream(
                    &task.streams,
                    sid,
                    Err(GuestFail {
                        code: status::DEADLINE_EXCEEDED,
                        retryable: false,
                        message: "流打开排队等待超过 deadline".into(),
                    }),
                );
                return;
            }
        };
        let (inbound, scope) = guest_call_and_scope(owned);
        let outcome = task
            .run_stream_locked(store, inbound, sid, Arc::clone(&stop), scope)
            .await;
        unregister_call(&task, call_id);
        let outcome = if (stop.load(Ordering::SeqCst) || task.shutdown.load(Ordering::SeqCst))
            && outcome.is_ok()
        {
            Err(GuestFail {
                code: status::CANCELLED,
                retryable: false,
                message: "调用被取消".into(),
            })
        } else {
            outcome
        };
        finish_stream(&task.streams, sid, outcome);
    });
}

unsafe extern "C" fn vt_stream_frame(this: *mut c_void, sid: u64, mut frame: ZFrame) {
    let kind = frame.kind;
    let code = frame.code;
    let retryable = frame.retryable;
    let data = copy_bytes(&frame.data);
    unsafe { frame.data.release() };
    if this.is_null() {
        return;
    }
    let Some(incoming) = decode_in_frame(kind, code, retryable, data) else {
        return;
    };
    // SAFETY: 同 `vt_init`。内核在 `destroy` 返回之前才调用。
    let adapter = unsafe { clone_adapter(this) };
    adapter.streams.push(sid, incoming);
}

unsafe extern "C" fn vt_stream_grant(this: *mut c_void, sid: u64, credit: u32) {
    if this.is_null() {
        return;
    }
    // SAFETY: 同 `vt_stream_frame`。只加额度，不拿 `Store` 锁。
    let adapter = unsafe { clone_adapter(this) };
    adapter.streams.grant(sid, credit);
}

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
    caller: String,
    origin_raw: Vec<u8>,
    origin: Vec<String>,
    traceparent: Option<String>,
    headers: Vec<(String, String)>,
    handles: Vec<u64>,
    deadline_ms: u64,
    deadline: Option<tokio::time::Instant>,
}

fn take_inbound(call: &mut ZCall, host: HostSlot) -> Result<OwnedCall, String> {
    let method_bytes = copy_bytes(&call.method);
    let payload = copy_bytes(&call.payload);
    let caller_bytes = copy_bytes(&call.caller);
    let origin_bytes = copy_bytes(&call.origin);
    let trace_bytes = copy_bytes(&call.traceparent);
    let header_bytes = copy_bytes(&call.headers);
    let handle_bytes = copy_bytes(&call.handles);
    let id = call.call_id;
    let object_id = call.object_id;
    let codec_byte = call.codec;
    let deadline_ms = call.deadline_ms;
    release_zcall(call);

    let parse_inner = || -> Result<OwnedCall, String> {
        let handles = decode_raw_handles(&handle_bytes)?;
        let method = utf8(&method_bytes, "方法名")?;
        let caller = utf8(&caller_bytes, "caller")?;
        let origin = decode_strings(&origin_bytes, "origin")?;
        let traceparent = if trace_bytes.is_empty() {
            None
        } else {
            Some(utf8(&trace_bytes, "traceparent")?)
        };
        let header_items = decode_strings(&header_bytes, "headers")?;
        if !header_items.len().is_multiple_of(2) {
            return Err("headers 的项数必须是偶数".into());
        }
        let headers = header_items
            .chunks(2)
            .map(|pair| (pair[0].clone(), pair[1].clone()))
            .collect();
        let deadline = match deadline_ms {
            0 => None,
            ms => Some(
                std::time::Instant::now()
                    .checked_add(std::time::Duration::from_millis(ms))
                    .map(tokio::time::Instant::from_std)
                    .ok_or_else(|| "deadline_ms 过大".to_string())?,
            ),
        };
        Ok(OwnedCall {
            id,
            object_id,
            method,
            payload,
            codec: codec_byte,
            caller,
            origin_raw: origin_bytes,
            origin,
            traceparent,
            headers,
            handles,
            deadline_ms,
            deadline,
        })
    };
    match parse_inner() {
        Ok(owned) => Ok(owned),
        Err(err) => {
            crate::host_impl::release_handles_via_slot(host, &lenient_own_handles(&handle_bytes));
            Err(err)
        }
    }
}

fn lenient_own_handles(bytes: &[u8]) -> Vec<u64> {
    HandleList::new(bytes)
        .filter_map(|item| match item {
            Ok((id, false)) => Some(id),
            _ => None,
        })
        .collect()
}

fn guest_call_and_scope(owned: OwnedCall) -> (Call, InboundScope) {
    let scope = InboundScope {
        origin_raw: owned.origin_raw,
        traceparent: owned.traceparent.clone(),
        deadline: owned.deadline,
    };
    let call = Call {
        id: owned.id,
        object_id: owned.object_id,
        method: owned.method,
        payload: owned.payload,
        codec: codec_from_u8(owned.codec),
        handles: owned.handles,
        meta: Metadata {
            caller: owned.caller,
            origin: owned.origin,
            traceparent: owned.traceparent,
            deadline_ms: (owned.deadline_ms != 0).then_some(owned.deadline_ms),
            headers: owned.headers,
        },
    };
    (call, scope)
}

fn utf8(bytes: &[u8], what: &str) -> Result<String, String> {
    std::str::from_utf8(bytes)
        .map(str::to_string)
        .map_err(|_| format!("{what} 不是 UTF-8"))
}

fn decode_strings(bytes: &[u8], what: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for item in StrList::new(bytes) {
        let item = item.map_err(|err| format!("{what} 的字符串列表编码错误: {err:?}"))?;
        out.push(utf8(item, what)?);
    }
    Ok(out)
}

/// 用 `HandleList` 解码，再把位 63 原样拼回去。
fn decode_raw_handles(bytes: &[u8]) -> Result<Vec<u64>, String> {
    let mut out = Vec::new();
    for item in HandleList::new(bytes) {
        match item {
            Ok((id, borrowed)) => {
                out.push(if borrowed {
                    id | handle::BORROW_FLAG
                } else {
                    id
                });
            }
            Err(_) => return Err("handles 的长度不是 8 的倍数".into()),
        }
    }
    Ok(out)
}

fn encode_handles(ids: &[u64]) -> Vec<u8> {
    ids.iter().copied().flat_map(u64::to_le_bytes).collect()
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

/// 测试用的取消器。`this` 在 `destroy` 之前可从宿主回调线程调用。
pub struct CallCanceller {
    this: *mut c_void,
}

// SAFETY: 与 `TestInstance` 相同，只复制指针。`cancel` 在销毁前可跨线程调用。
unsafe impl Send for CallCanceller {}
// SAFETY: 同上。并发 `cancel` 只置位原子标记。
unsafe impl Sync for CallCanceller {}

impl CallCanceller {
    pub fn cancel(&self, call_id: u64) {
        if self.this.is_null() {
            return;
        }
        // SAFETY: `this` 来自仍活着的 `TestInstance`，`destroy` 还没调用。
        unsafe { (INSTANCE_VTABLE.cancel)(self.this, call_id) };
    }
}

impl TestInstance {
    pub async fn open(
        path: &Path,
        permissions: &[u8],
        hold: Option<Arc<HoldGate>>,
        host: Option<&ZHostApi>,
    ) -> Result<Self, String> {
        let host = HostSlot::new(host.map(std::ptr::from_ref).unwrap_or(std::ptr::null()));
        let adapter = Adapter::open_with(crate::load::engine(), path, permissions, hold, host)
            .await
            .map_err(|err| err.message)?;
        Ok(Self {
            this: Arc::into_raw(Arc::new(adapter)).cast_mut().cast(),
        })
    }

    pub fn begin_init(&self) -> std::sync::mpsc::Receiver<u32> {
        let (tx, rx) = std::sync::mpsc::channel();
        let done = ZCompletion {
            ctx: Box::into_raw(Box::new(tx)).cast(),
            complete: complete_status,
        };
        // SAFETY: `this` 仍由本对象持有，`destroy` 还没调用。
        unsafe { (INSTANCE_VTABLE.init)(self.this, ZBytes::EMPTY, done) };
        rx
    }

    pub fn begin_stop(&self) -> std::sync::mpsc::Receiver<u32> {
        let (tx, rx) = std::sync::mpsc::channel();
        let done = ZCompletion {
            ctx: Box::into_raw(Box::new(tx)).cast(),
            complete: complete_status,
        };
        // SAFETY: `this` 仍由本对象持有，`destroy` 还没调用。
        unsafe { (INSTANCE_VTABLE.stop)(self.this, done) };
        rx
    }

    /// 发起一次方法名为 `hold` 的调用。guest 会进入阻塞的 `host.log`。
    pub fn begin_hold(&self, call_id: u64, payload: &[u8]) -> std::sync::mpsc::Receiver<u32> {
        self.begin_call(call_id, "hold", payload)
    }

    pub fn begin_call(
        &self,
        call_id: u64,
        method: &str,
        payload: &[u8],
    ) -> std::sync::mpsc::Receiver<u32> {
        let (tx, rx) = std::sync::mpsc::channel();
        let done = ZCompletion {
            ctx: Box::into_raw(Box::new(tx)).cast(),
            complete: complete_status,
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
        // SAFETY: `this` 仍由本对象持有，`destroy` 还没调用。
        unsafe { (INSTANCE_VTABLE.invoke)(self.this, call, done) };
        rx
    }

    /// 用调用方准备好的 ABI 字节发起入站调用，完成时带回载荷与句柄。
    pub fn invoke_raw(&self, inbound: RawInbound) -> std::sync::mpsc::Receiver<GuestOutcome> {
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
        // SAFETY: 同 `begin_call`。
        unsafe { (INSTANCE_VTABLE.invoke)(self.this, call, done) };
        rx
    }

    /// 内核打开一条流。`sid` 用内核分配的编号；完成时带回 guest 的结果。
    pub fn begin_stream(
        &self,
        call_id: u64,
        sid: u64,
        method: &str,
        payload: &[u8],
        initial_credit: u32,
        max_frame_size: u32,
    ) -> std::sync::mpsc::Receiver<GuestOutcome> {
        let (tx, rx) = std::sync::mpsc::channel();
        let done = ZCompletion {
            ctx: Box::into_raw(Box::new(tx)).cast(),
            complete: complete_outcome,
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
        let params = ZStreamParams {
            initial_credit,
            max_frame_size,
        };
        // SAFETY: `this` 仍由本对象持有，`destroy` 还没调用。
        unsafe { (INSTANCE_VTABLE.stream_open)(self.this, call, sid, params, done) };
        rx
    }

    /// 往这条流的接收队列推一帧数据。缓冲只在本次调用期间有效。
    pub fn push_data(&self, sid: u64, data: &[u8]) {
        if self.this.is_null() {
            return;
        }
        let frame = ZFrame {
            kind: frame_kind::DATA,
            code: 0,
            retryable: 0,
            _pad: [0; 7],
            data: ZBytes::borrowed(data),
        };
        // SAFETY: 同 `begin_stream`。`data` 活过这次同步调用。
        unsafe { (INSTANCE_VTABLE.stream_frame)(self.this, sid, frame) };
    }

    /// 往这条流送一个结束帧。
    pub fn push_end(&self, sid: u64) {
        if self.this.is_null() {
            return;
        }
        let frame = ZFrame {
            kind: frame_kind::END,
            code: 0,
            retryable: 0,
            _pad: [0; 7],
            data: ZBytes::EMPTY,
        };
        // SAFETY: 同 `push_data`。
        unsafe { (INSTANCE_VTABLE.stream_frame)(self.this, sid, frame) };
    }

    /// 归还 guest 的发送额度。
    pub fn grant(&self, sid: u64, credit: u32) {
        if self.this.is_null() {
            return;
        }
        // SAFETY: 同 `begin_stream`。
        unsafe { (INSTANCE_VTABLE.stream_grant)(self.this, sid, credit) };
    }

    /// 这条流是否还在表里。两端都结束后应为 false；sink 只还额度，不算还在。
    pub fn has_stream(&self, sid: u64) -> bool {
        if self.this.is_null() {
            return false;
        }
        // SAFETY: `this` 仍由本对象持有，`destroy` 还没调用。
        let adapter = unsafe { clone_adapter(self.this) };
        adapter.streams.contains(sid)
    }

    pub fn canceller(&self) -> CallCanceller {
        CallCanceller { this: self.this }
    }

    pub fn cancel(&self, call_id: u64) {
        self.canceller().cancel(call_id);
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

unsafe extern "C" fn complete_outcome(ctx: *mut c_void, mut result: ZResult) {
    // SAFETY: `ctx` 是 `invoke_raw` 放进去的发送端，完成回调只触发一次。
    let tx = unsafe { Box::from_raw(ctx.cast::<std::sync::mpsc::Sender<GuestOutcome>>()) };
    let payload = copy_bytes(&result.payload);
    let handles = decode_handle_bytes(&result.handles);
    let outcome = GuestOutcome {
        code: result.code,
        retryable: result.retryable != 0,
        codec: result.codec,
        payload,
        handles,
    };
    unsafe {
        result.payload.release();
        result.details.release();
        result.handles.release();
    }
    let _ = tx.send(outcome);
}

fn decode_handle_bytes(bytes: &ZBytes) -> Vec<u64> {
    let raw = copy_bytes(bytes);
    if !raw.len().is_multiple_of(8) {
        return Vec::new();
    }
    raw.chunks_exact(8)
        .map(|chunk| u64::from_le_bytes(chunk.try_into().expect("8 字节")))
        .collect()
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
