//! 双向 C ABI（`ZInstanceVTable` / `ZHostApi`）与 ZPP 连接桥接核心。

use std::collections::HashMap;
use std::ffi::c_void;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, RwLock, RwLockReadGuard};

use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot, watch};
use zpf_abi::{
    codec, frame_kind, status, ZBytes, ZCall, ZCompletion, ZFrame, ZHostApi, ZInstance,
    ZInstanceVTable, ZLoaderVTable, ZResult, ZStreamParams,
};
use zpf_zpp::messages::{
    method, CancelParams, EmptyObject, HandleResult, HandlesResult, HostLogParams, InitParams,
    InvokeParams, InvokeResult, LookupAllParams, LookupOneParams, PingParams, PingResult,
    RegisterAnonymousParams, RegisterParams, RegisterResult, ReleaseParams, StreamCancelParams,
    StreamFrameParams, StreamGrantParams, StreamOpenParams, StreamOpenResult, UnregisterParams,
};
use zpf_zpp::{BoxRpcFuture, Connection, RpcError, RpcHandler, WireValue, DEFAULT_MAX_FRAME_SIZE};

use crate::wire::{
    conn_err_to_zresult, decode_kv_list, invoke_params_to_zcall, invoke_result_to_zresult, lock,
    owned_bytes, owned_string, params_to_zframe, rpc_err_to_zresult, stream_open_params_to_zcall,
    stream_open_result_to_zresult, zframe_to_params, zresult_err, zresult_handles, zresult_u64,
    OwnedZResult, RawOutboundCall,
};

const DEFAULT_INITIAL_CREDIT: u32 = 64;

// ---------------------------------------------------------------------------
// 入站全局完成表（宿主 -> 插件：防止插件重复完成或迟到完成造成释放后使用）
// ---------------------------------------------------------------------------

type InboundHandler = Box<dyn FnOnce(OwnedZResult) + Send>;

fn inbound_table() -> &'static Mutex<HashMap<usize, InboundHandler>> {
    static TABLE: OnceLock<Mutex<HashMap<usize, InboundHandler>>> = OnceLock::new();
    TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

static NEXT_INBOUND_KEY: AtomicUsize = AtomicUsize::new(1);

fn register_inbound(handler: InboundHandler) -> (usize, ZCompletion) {
    let mut table = lock(inbound_table());
    let key = loop {
        let k = NEXT_INBOUND_KEY.fetch_add(1, Ordering::Relaxed);
        if k != 0 && !table.contains_key(&k) {
            break k;
        }
    };
    table.insert(key, handler);
    drop(table);
    (
        key,
        ZCompletion {
            ctx: key as *mut c_void,
            complete: inbound_complete_entry,
        },
    )
}

fn unregister_inbound(key: usize) -> bool {
    let removed = lock(inbound_table()).remove(&key);
    removed.is_some()
}

unsafe extern "C" fn inbound_complete_entry(ctx: *mut c_void, raw: ZResult) {
    // 无论是否仍在等待，先接管并释放插件交来的 ZBytes 缓冲
    let owned = OwnedZResult::from_raw(raw);
    let _ = catch_unwind(AssertUnwindSafe(move || {
        let key = ctx as usize;
        if let Some(handler) = lock(inbound_table()).remove(&key) {
            handler(owned);
        }
    }));
}

// ---------------------------------------------------------------------------
// 受读写锁保护的插件实例闸门（保证 destroy 期间无并发 vtable/callback 访问）
// ---------------------------------------------------------------------------

struct LoadedPlugin {
    this: *mut c_void,
    vtable: ZInstanceVTable,
}

unsafe impl Send for LoadedPlugin {}
unsafe impl Sync for LoadedPlugin {}

struct PluginGate {
    inner: RwLock<Option<LoadedPlugin>>,
}

struct PluginAccess<'a> {
    guard: RwLockReadGuard<'a, Option<LoadedPlugin>>,
}

impl PluginGate {
    fn new() -> Self {
        Self {
            inner: RwLock::new(None),
        }
    }

    fn set(&self, instance: ZInstance) {
        let vtable = unsafe { ZInstanceVTable::read_compat(instance.vtable) }
            .expect("library::load_and_create 已校验 ZInstanceVTable::read_compat");
        *self.inner.write().unwrap_or_else(PoisonError::into_inner) = Some(LoadedPlugin {
            this: instance.this,
            vtable,
        });
    }

    fn acquire(&self) -> Option<PluginAccess<'_>> {
        let guard = self.inner.try_read().ok()?;
        guard.is_some().then_some(PluginAccess { guard })
    }

    fn destroy(&self) {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let Some(inst) = guard.take() else {
            return;
        };
        let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
            (inst.vtable.destroy)(inst.this)
        }));
    }
}

impl PluginAccess<'_> {
    fn this(&self) -> *mut c_void {
        self.guard.as_ref().map_or(std::ptr::null_mut(), |i| i.this)
    }

    fn vtable(&self) -> &ZInstanceVTable {
        &self.guard.as_ref().expect("acquire 已确认实例存在").vtable
    }
}

// ---------------------------------------------------------------------------
// 出站完成单元（插件 -> 宿主：保证插件提供的 ZCompletion 恰好调用一次）
// ---------------------------------------------------------------------------

struct OutboundDoneCell {
    done: Mutex<Option<ZCompletion>>,
}

impl OutboundDoneCell {
    fn new(done: ZCompletion) -> Arc<Self> {
        Arc::new(Self {
            done: Mutex::new(Some(done)),
        })
    }

    fn complete_with(&self, gate: &PluginGate, make: impl FnOnce() -> ZResult) -> bool {
        let Some(done) = lock(&self.done).take() else {
            return false;
        };
        if let Some(_access) = gate.acquire() {
            let res = make();
            let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
                (done.complete)(done.ctx, res);
            }));
            true
        } else {
            false
        }
    }

    fn is_pending(&self) -> bool {
        lock(&self.done).is_some()
    }
}

impl Drop for OutboundDoneCell {
    fn drop(&mut self) {
        if let Some(done) = lock(&self.done).take() {
            let res = zresult_err(status::INTERNAL, false, "子进程宿主放弃了未完成的异步操作");
            let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
                (done.complete)(done.ctx, res);
            }));
        }
    }
}

// ---------------------------------------------------------------------------
// 单向出站通知保序通道（保证同流帧、额度、取消与日志严格 FIFO 非阻塞发出）
// ---------------------------------------------------------------------------

enum OutboundNotice {
    StreamFrame(StreamFrameParams),
    StreamGrant(StreamGrantParams),
    Cancel(CancelParams),
    Log(HostLogParams),
    ReleaseHandle(u64),
}

struct OutboundCallEntry {
    rpc_id: u64,
    cell: Arc<OutboundDoneCell>,
}

/// `zpf-plugin-host` 双向桥接核心状态。
pub struct Bridge {
    rt_handle: Handle,
    plugin_id: String,
    plugin_gate: PluginGate,
    closed: AtomicBool,
    negotiated_credit: AtomicU32,
    negotiated_max_frame: AtomicU32,
    conn: Mutex<Option<Connection>>,
    notice_tx: mpsc::UnboundedSender<OutboundNotice>,
    notice_rx: Mutex<Option<mpsc::UnboundedReceiver<OutboundNotice>>>,
    /// 在途入站请求：`rpc_id -> call_id`，用于处理宿主发来的 `$/cancel` 及断连清理。
    inbound_calls: Mutex<HashMap<u64, u64>>,
    /// 在途出站请求：`call_id -> OutboundCallEntry`，用于插件调用 `ZHostApi.cancel`。
    outbound_calls: Mutex<HashMap<u64, OutboundCallEntry>>,
    shutdown_tx: watch::Sender<bool>,
}

/// 持有 `Arc<Bridge>`、固定地址 `ZHostApi` 与裸指针生命周期的句柄。
pub struct BridgeHolder {
    pub bridge: Arc<Bridge>,
    host_raw: *const Bridge,
    api_ptr: *mut ZHostApi,
}

unsafe impl Send for BridgeHolder {}
unsafe impl Sync for BridgeHolder {}

impl BridgeHolder {
    /// 创建桥接实例及固定在堆上的 `ZHostApi`。
    pub fn new(
        rt_handle: Handle,
        plugin_id: String,
        worker_threads: u32,
        shutdown_tx: watch::Sender<bool>,
    ) -> Self {
        let (notice_tx, notice_rx) = mpsc::unbounded_channel();
        let bridge = Arc::new(Bridge {
            rt_handle,
            plugin_id,
            plugin_gate: PluginGate::new(),
            closed: AtomicBool::new(false),
            negotiated_credit: AtomicU32::new(DEFAULT_INITIAL_CREDIT),
            negotiated_max_frame: AtomicU32::new(DEFAULT_MAX_FRAME_SIZE),
            conn: Mutex::new(None),
            notice_tx,
            notice_rx: Mutex::new(Some(notice_rx)),
            inbound_calls: Mutex::new(HashMap::new()),
            outbound_calls: Mutex::new(HashMap::new()),
            shutdown_tx,
        });

        let host_raw = Arc::into_raw(Arc::clone(&bridge));
        let api = Box::new(build_host_api(
            host_raw.cast_mut().cast::<c_void>(),
            &bridge.plugin_id,
            worker_threads,
        ));
        let api_ptr = Box::into_raw(api);

        Self {
            bridge,
            host_raw,
            api_ptr,
        }
    }

    /// 获取传给 `ZPluginEntry.create` 的 `*const ZHostApi` 指针。
    pub fn host_api_ptr(&self) -> *const ZHostApi {
        self.api_ptr
    }

    /// 优雅关闭闸门并在阻塞线程池调用插件 `vtable.destroy`。
    pub async fn shutdown_and_destroy(&self) {
        self.bridge.close_gate_and_cancel_outbound();
        let bridge = Arc::clone(&self.bridge);
        let _ = tokio::task::spawn_blocking(move || {
            bridge.plugin_gate.destroy();
        })
        .await;
    }
}

impl Drop for BridgeHolder {
    fn drop(&mut self) {
        self.bridge.close_gate_and_cancel_outbound();
        self.bridge.plugin_gate.destroy();
        unsafe {
            drop(Arc::from_raw(self.host_raw));
            drop(Box::from_raw(self.api_ptr));
        }
    }
}

impl Bridge {
    /// 绑定加载成功的插件 `ZInstance`。
    pub fn attach_plugin(&self, instance: ZInstance) {
        self.plugin_gate.set(instance);
    }

    /// 绑定建立好的 ZPP `Connection` 并启动出站单向通知顺序转发任务。
    pub fn bind_connection(&self, conn: Connection) {
        *lock(&self.conn) = Some(conn.clone());
        if let Some(mut rx) = lock(&self.notice_rx).take() {
            self.rt_handle.spawn(async move {
                while let Some(notice) = rx.recv().await {
                    let send_res = match notice {
                        OutboundNotice::StreamFrame(p) => {
                            conn.notify(method::STREAM_FRAME, &p).await
                        }
                        OutboundNotice::StreamGrant(p) => {
                            conn.notify(method::STREAM_GRANT, &p).await
                        }
                        OutboundNotice::Cancel(p) => conn.notify(method::CANCEL, &p).await,
                        OutboundNotice::Log(p) => conn.notify(method::HOST_LOG, &p).await,
                        OutboundNotice::ReleaseHandle(handle) => conn
                            .request::<_, EmptyObject>(
                                method::HOST_RELEASE,
                                &ReleaseParams { handle },
                            )
                            .await
                            .map(|_| ()),
                    };
                    if send_res.is_err() {
                        break;
                    }
                }
            });
        }
    }

    /// 记录 `zpp/hello` 握手协商后的流默认参数。
    pub fn set_negotiated_limits(&self, initial_credit: u32, max_frame_size: u32) {
        if initial_credit > 0 {
            self.negotiated_credit
                .store(initial_credit, Ordering::Release);
        }
        if max_frame_size > 0 {
            self.negotiated_max_frame
                .store(max_frame_size, Ordering::Release);
        }
    }

    fn default_credit(&self) -> u32 {
        self.negotiated_credit.load(Ordering::Acquire)
    }

    fn default_max_frame(&self) -> u32 {
        self.negotiated_max_frame.load(Ordering::Acquire)
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn connection(&self) -> Result<Connection, RpcError> {
        if self.is_closed() {
            return Err(RpcError::new(status::UNAVAILABLE, "插件实例正在关闭"));
        }
        lock(&self.conn)
            .clone()
            .ok_or_else(|| RpcError::new(status::UNAVAILABLE, "ZPP 连接尚未就绪"))
    }

    /// 关闭宿主出站闸门，并以 `CANCELLED` 完成所有未决出站调用。
    pub fn close_gate_and_cancel_outbound(&self) {
        self.closed.store(true, Ordering::Release);
        let drained: Vec<_> = lock(&self.outbound_calls)
            .drain()
            .map(|(_, entry)| entry)
            .collect();
        for entry in drained {
            entry.cell.complete_with(&self.plugin_gate, || {
                zresult_err(status::CANCELLED, false, "插件宿主关闭，出站调用已取消")
            });
        }
        // 同时取消所有在途入站调用，帮助插件内部挂起任务尽快退出
        let inbound_cids: Vec<u64> = lock(&self.inbound_calls).values().copied().collect();
        if let Some(access) = self.plugin_gate.acquire() {
            for cid in inbound_cids {
                let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
                    (access.vtable().cancel)(access.this(), cid);
                }));
            }
        }
    }

    /// 在插件线程上同步发起 ZPP 请求并阻塞等待应答（与 `zpf-plugin-host` 自身 Tokio 运行时隔离，不死锁）。
    fn block_on_rpc<P, R>(&self, method_name: &'static str, params: P) -> ZResult
    where
        P: serde::Serialize + Send + Sync + 'static,
        R: serde::de::DeserializeOwned + Send + 'static,
        ZResult: FromRpcOk<R>,
    {
        let conn = match self.connection() {
            Ok(c) => c,
            Err(e) => return rpc_err_to_zresult(&e),
        };
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        self.rt_handle.spawn(async move {
            let res = conn.request::<P, R>(method_name, &params).await;
            let _ = tx.send(res);
        });

        let waited = if Handle::try_current().is_ok() {
            tokio::task::block_in_place(|| rx.recv())
        } else {
            rx.recv()
        };

        match waited {
            Ok(Ok(val)) => ZResult::from_rpc_ok(val),
            Ok(Err(err)) => conn_err_to_zresult(err),
            Err(_) => zresult_err(status::UNAVAILABLE, false, "ZPP 运行时已关闭"),
        }
    }

    /// 向插件 `ZInstanceVTable` 发起一次异步回调并等待 `ZCompletion`。
    async fn dispatch_inbound(
        &self,
        rpc_id: u64,
        call_id: Option<u64>,
        invoke_fn: impl FnOnce(&ZInstanceVTable, *mut c_void, ZCompletion),
    ) -> Result<OwnedZResult, RpcError> {
        if self.is_closed() {
            return Err(RpcError::new(status::UNAVAILABLE, "插件实例已关闭"));
        }
        if let Some(cid) = call_id {
            lock(&self.inbound_calls).insert(rpc_id, cid);
        }
        let mut inbound_guard = InboundCallGuard {
            bridge: self,
            rpc_id,
            has_entry: call_id.is_some(),
        };

        let (tx, rx) = oneshot::channel();
        let (comp_key, done) = register_inbound(Box::new(move |res| {
            let _ = tx.send(res);
        }));

        {
            let Some(access) = self.plugin_gate.acquire() else {
                unregister_inbound(comp_key);
                return Err(RpcError::new(status::UNAVAILABLE, "插件实例已销毁"));
            };
            let panicked = catch_unwind(AssertUnwindSafe(|| {
                invoke_fn(access.vtable(), access.this(), done);
            }))
            .is_err();
            if panicked {
                unregister_inbound(comp_key);
                return Err(
                    RpcError::new(status::PLUGIN_FAULT, "插件 vtable 入口发生 panic").with_data(
                        false,
                        None,
                        Some(true),
                    ),
                );
            }
        }

        let mut comp_guard = InboundCompGuard {
            key: comp_key,
            armed: true,
        };
        let res = rx
            .await
            .map_err(|_| RpcError::new(status::UNAVAILABLE, "插件未完成回调即已关闭"));
        comp_guard.armed = false;
        inbound_guard.finish();
        res
    }
}

struct InboundCallGuard<'a> {
    bridge: &'a Bridge,
    rpc_id: u64,
    has_entry: bool,
}

impl InboundCallGuard<'_> {
    fn finish(&mut self) {
        if self.has_entry {
            lock(&self.bridge.inbound_calls).remove(&self.rpc_id);
            self.has_entry = false;
        }
    }
}

impl Drop for InboundCallGuard<'_> {
    fn drop(&mut self) {
        self.finish();
    }
}

struct InboundCompGuard {
    key: usize,
    armed: bool,
}

impl Drop for InboundCompGuard {
    fn drop(&mut self) {
        if self.armed {
            unregister_inbound(self.key);
        }
    }
}

trait FromRpcOk<R> {
    fn from_rpc_ok(val: R) -> ZResult;
}

impl FromRpcOk<EmptyObject> for ZResult {
    fn from_rpc_ok(_: EmptyObject) -> ZResult {
        ZResult::ok(ZBytes::EMPTY, codec::RAW)
    }
}

impl FromRpcOk<RegisterResult> for ZResult {
    fn from_rpc_ok(val: RegisterResult) -> ZResult {
        zresult_u64(val.registration)
    }
}

impl FromRpcOk<HandleResult> for ZResult {
    fn from_rpc_ok(val: HandleResult) -> ZResult {
        zresult_u64(val.handle)
    }
}

impl FromRpcOk<HandlesResult> for ZResult {
    fn from_rpc_ok(val: HandlesResult) -> ZResult {
        zresult_handles(&val.handles)
    }
}

// ---------------------------------------------------------------------------
// RpcHandler 实现（处理宿主 -> 子进程的请求与通知）
// ---------------------------------------------------------------------------

impl RpcHandler for Bridge {
    fn on_request(&self, id: u64, method_name: String, params: WireValue) -> BoxRpcFuture<'_> {
        Box::pin(async move {
            match method_name.as_str() {
                method::PING => {
                    let p: PingParams = params.into_typed().map_err(|e| {
                        RpcError::new(status::INVALID_ARGUMENT, format!("$/ping 参数错误: {e}"))
                    })?;
                    WireValue::from_typed(&PingResult { seq: p.seq })
                        .map_err(|e| RpcError::new(status::INTERNAL, e.to_string()))
                }
                method::PLUGIN_INIT => {
                    let p: InitParams = params.into_typed().map_err(|e| {
                        RpcError::new(
                            status::INVALID_ARGUMENT,
                            format!("plugin/init 参数错误: {e}"),
                        )
                    })?;
                    let config = p.config.0;
                    let owned = self
                        .dispatch_inbound(id, None, move |vt, this, done| unsafe {
                            (vt.init)(this, owned_bytes(config), done);
                        })
                        .await?;
                    let ok = owned.into_empty()?;
                    WireValue::from_typed(&ok)
                        .map_err(|e| RpcError::new(status::INTERNAL, e.to_string()))
                }
                method::PLUGIN_START => {
                    let owned = self
                        .dispatch_inbound(id, None, |vt, this, done| unsafe {
                            (vt.start)(this, done);
                        })
                        .await?;
                    let ok = owned.into_empty()?;
                    WireValue::from_typed(&ok)
                        .map_err(|e| RpcError::new(status::INTERNAL, e.to_string()))
                }
                method::PLUGIN_STOP => {
                    let owned = self
                        .dispatch_inbound(id, None, |vt, this, done| unsafe {
                            (vt.stop)(this, done);
                        })
                        .await?;
                    let ok = owned.into_empty()?;
                    WireValue::from_typed(&ok)
                        .map_err(|e| RpcError::new(status::INTERNAL, e.to_string()))
                }
                method::PLUGIN_INVOKE => {
                    let p: InvokeParams = params.into_typed().map_err(|e| {
                        RpcError::new(
                            status::INVALID_ARGUMENT,
                            format!("plugin/invoke 参数错误: {e}"),
                        )
                    })?;
                    let call_id = p.call_id;
                    let zcall = invoke_params_to_zcall(p);
                    let owned = self
                        .dispatch_inbound(id, Some(call_id), move |vt, this, done| unsafe {
                            (vt.invoke)(this, zcall, done);
                        })
                        .await?;
                    let reply = owned.into_invoke_result()?;
                    WireValue::from_typed(&reply)
                        .map_err(|e| RpcError::new(status::INTERNAL, e.to_string()))
                }
                method::STREAM_OPEN => {
                    let p: StreamOpenParams = params.into_typed().map_err(|e| {
                        RpcError::new(
                            status::INVALID_ARGUMENT,
                            format!("stream/open 参数错误: {e}"),
                        )
                    })?;
                    let def_credit = self.default_credit();
                    let def_max_frame = self.default_max_frame();
                    let stream_params = ZStreamParams {
                        initial_credit: p.initial_credit.unwrap_or(def_credit),
                        max_frame_size: p.max_frame_size.unwrap_or(def_max_frame),
                    };
                    let sid = p.sid;
                    let call_id = p.call_id;
                    let zcall = stream_open_params_to_zcall(&p);
                    let owned = self
                        .dispatch_inbound(id, Some(call_id), move |vt, this, done| unsafe {
                            (vt.stream_open)(this, zcall, sid, stream_params, done);
                        })
                        .await?;
                    let res = owned.into_stream_open_result(def_credit, def_max_frame)?;
                    WireValue::from_typed(&res)
                        .map_err(|e| RpcError::new(status::INTERNAL, e.to_string()))
                }
                method::PLUGIN_EXPORT_STATE => {
                    let zcall = invoke_params_to_zcall(InvokeParams {
                        call_id: id,
                        object_id: 0,
                        method: "$export_state".to_string(),
                        payload: zpf_zpp::ZppBytes::default(),
                        codec: zpf_abi::codec::RAW,
                        handles: Vec::new(),
                        meta: Default::default(),
                    });
                    let owned = self
                        .dispatch_inbound(id, Some(id), move |vt, this, done| unsafe {
                            (vt.invoke)(this, zcall, done);
                        })
                        .await?;
                    let reply = owned.into_invoke_result()?;
                    let out = zpf_zpp::messages::ExportStateResult {
                        state: reply.payload,
                    };
                    WireValue::from_typed(&out)
                        .map_err(|e| RpcError::new(status::INTERNAL, e.to_string()))
                }
                method::PLUGIN_IMPORT_STATE => {
                    let p: zpf_zpp::messages::ImportStateParams =
                        params.into_typed().map_err(|e| {
                            RpcError::new(
                                status::INVALID_ARGUMENT,
                                format!("plugin/importState 参数错误: {e}"),
                            )
                        })?;
                    let zcall = invoke_params_to_zcall(InvokeParams {
                        call_id: id,
                        object_id: 0,
                        method: "$import_state".to_string(),
                        payload: p.state,
                        codec: zpf_abi::codec::RAW,
                        handles: Vec::new(),
                        meta: Default::default(),
                    });
                    let owned = self
                        .dispatch_inbound(id, Some(id), move |vt, this, done| unsafe {
                            (vt.invoke)(this, zcall, done);
                        })
                        .await?;
                    let _ = owned.into_invoke_result()?;
                    WireValue::from_typed(&EmptyObject {})
                        .map_err(|e| RpcError::new(status::INTERNAL, e.to_string()))
                }
                other => Err(RpcError::new(
                    status::NOT_FOUND,
                    format!("未知的 ZPP 请求方法: {other}"),
                )),
            }
        })
    }

    fn on_notification(&self, method_name: String, params: WireValue) {
        match method_name.as_str() {
            method::ZPP_SHUTDOWN => {
                let _ = self.shutdown_tx.send(true);
            }
            method::CANCEL => {
                if let Ok(p) = params.into_typed::<CancelParams>() {
                    let cid = p
                        .call_id
                        .or_else(|| lock(&self.inbound_calls).get(&p.id).copied());
                    if let Some(call_id) = cid {
                        if let Some(access) = self.plugin_gate.acquire() {
                            let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
                                (access.vtable().cancel)(access.this(), call_id);
                            }));
                        }
                    }
                }
            }
            method::STREAM_FRAME => {
                if let Ok(p) = params.into_typed::<StreamFrameParams>() {
                    let sid = p.sid;
                    let mut zframe = params_to_zframe(p);
                    if let Some(access) = self.plugin_gate.acquire() {
                        let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
                            (access.vtable().stream_frame)(access.this(), sid, zframe);
                        }));
                    } else {
                        unsafe { zframe.data.release() };
                    }
                }
            }
            method::STREAM_GRANT => {
                if let Ok(p) = params.into_typed::<StreamGrantParams>() {
                    if let Some(access) = self.plugin_gate.acquire() {
                        let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
                            (access.vtable().stream_grant)(access.this(), p.sid, p.credit);
                        }));
                    }
                }
            }
            method::STREAM_CANCEL => {
                if let Ok(p) = params.into_typed::<StreamCancelParams>() {
                    let reason = p.reason.unwrap_or_else(|| "对端取消了流".to_string());
                    let mut zframe = ZFrame {
                        kind: frame_kind::ERROR,
                        code: status::CANCELLED,
                        retryable: 0,
                        _pad: [0; 7],
                        data: owned_string(&reason),
                    };
                    if let Some(access) = self.plugin_gate.acquire() {
                        let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
                            (access.vtable().stream_frame)(access.this(), p.sid, zframe);
                        }));
                    } else {
                        unsafe { zframe.data.release() };
                    }
                }
            }
            _ => {}
        }
    }

    fn on_closed(&self, _reason: &str) {
        self.close_gate_and_cancel_outbound();
    }
}

// ---------------------------------------------------------------------------
// ZHostApi C ABI 反向函数表实现（插件 -> 子进程宿主 -> ZPP）
// ---------------------------------------------------------------------------

unsafe fn bridge_ref<'a>(host: *mut c_void) -> &'a Bridge {
    unsafe { &*host.cast::<Bridge>() }
}

unsafe fn bridge_arc(host: *mut c_void) -> Arc<Bridge> {
    let raw = host.cast::<Bridge>().cast_const();
    unsafe {
        Arc::increment_strong_count(raw);
        Arc::from_raw(raw)
    }
}

fn guard_sync(name: &str, f: impl FnOnce() -> Result<ZResult, RpcError>) -> ZResult {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(res)) => res,
        Ok(Err(err)) => rpc_err_to_zresult(&err),
        Err(_) => zresult_err(
            status::INTERNAL,
            false,
            &format!("代理 ZHostApi.{name} 发生内部 panic"),
        ),
    }
}

fn borrow_utf8<'a>(bytes: &'a ZBytes, what: &str) -> Result<&'a str, RpcError> {
    let slice = unsafe { bytes.as_slice() };
    std::str::from_utf8(slice)
        .map_err(|_| RpcError::new(status::INVALID_ARGUMENT, format!("{what} 不是有效 UTF-8")))
}

unsafe extern "C" fn host_register(host: *mut c_void, interface: ZBytes, attrs: ZBytes) -> ZResult {
    guard_sync("register", || {
        let bridge = unsafe { bridge_ref(host) };
        let iface = borrow_utf8(&interface, "interface")?.to_owned();
        let attributes = decode_kv_list(unsafe { attrs.as_slice() }, "attrs")?;
        Ok(bridge.block_on_rpc::<_, RegisterResult>(
            method::HOST_REGISTER,
            RegisterParams {
                interface: iface,
                attributes,
            },
        ))
    })
}

unsafe extern "C" fn host_register_anonymous(host: *mut c_void, token: u64) -> ZResult {
    guard_sync("register_anonymous", || {
        let bridge = unsafe { bridge_ref(host) };
        Ok(bridge.block_on_rpc::<_, HandleResult>(
            method::HOST_REGISTER_ANONYMOUS,
            RegisterAnonymousParams { token },
        ))
    })
}

unsafe extern "C" fn host_unregister(host: *mut c_void, registration: u64) -> ZResult {
    guard_sync("unregister", || {
        let bridge = unsafe { bridge_ref(host) };
        Ok(bridge.block_on_rpc::<_, EmptyObject>(
            method::HOST_UNREGISTER,
            UnregisterParams { registration },
        ))
    })
}

unsafe extern "C" fn host_lookup_one(
    host: *mut c_void,
    req: ZBytes,
    selector: ZBytes,
    mode: u8,
) -> ZResult {
    guard_sync("lookup_one", || {
        let bridge = unsafe { bridge_ref(host) };
        if mode > 1 {
            return Err(RpcError::new(
                status::INVALID_ARGUMENT,
                format!("未知的绑定模式 {mode}"),
            ));
        }
        let interface_req = borrow_utf8(&req, "req")?.to_owned();
        let sel_str = borrow_utf8(&selector, "selector")?;
        let selector_opt = (!sel_str.is_empty()).then(|| sel_str.to_owned());
        Ok(bridge.block_on_rpc::<_, HandleResult>(
            method::HOST_LOOKUP_ONE,
            LookupOneParams {
                interface_req,
                selector: selector_opt,
                mode,
            },
        ))
    })
}

unsafe extern "C" fn host_lookup_all(host: *mut c_void, req: ZBytes, selector: ZBytes) -> ZResult {
    guard_sync("lookup_all", || {
        let bridge = unsafe { bridge_ref(host) };
        let interface_req = borrow_utf8(&req, "req")?.to_owned();
        let sel_str = borrow_utf8(&selector, "selector")?;
        let selector_opt = (!sel_str.is_empty()).then(|| sel_str.to_owned());
        Ok(bridge.block_on_rpc::<_, HandlesResult>(
            method::HOST_LOOKUP_ALL,
            LookupAllParams {
                interface_req,
                selector: selector_opt,
            },
        ))
    })
}

unsafe extern "C" fn host_release_handle(host: *mut c_void, handle: u64) -> ZResult {
    guard_sync("release_handle", || {
        let bridge = unsafe { bridge_ref(host) };
        Ok(bridge.block_on_rpc::<_, EmptyObject>(method::HOST_RELEASE, ReleaseParams { handle }))
    })
}

unsafe extern "C" fn host_register_loader(
    _host: *mut c_void,
    _kind: ZBytes,
    _this: *mut c_void,
    _vtable: *const ZLoaderVTable,
) -> ZResult {
    // ADR-012：加载器必须是进程内 native 插件，进程外插件禁止注册加载器。
    zresult_err(
        status::PERMISSION_DENIED,
        false,
        "进程外插件不允许注册运行时加载器",
    )
}

unsafe extern "C" fn host_invoke(host: *mut c_void, handle: u64, call: ZCall, done: ZCompletion) {
    let raw_call = RawOutboundCall(call);
    let cell = OutboundDoneCell::new(done);
    let bridge = unsafe { bridge_arc(host) };
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let conn = bridge.connection()?;
        let params = raw_call.to_host_invoke(handle)?;
        let call_id = params.call_id;
        let rpc_id = conn.allocate_id();
        {
            let mut map = lock(&bridge.outbound_calls);
            if bridge.is_closed() {
                return Err(RpcError::new(status::UNAVAILABLE, "插件实例已关闭"));
            }
            if map.contains_key(&call_id) {
                return Err(RpcError::new(
                    status::INVALID_ARGUMENT,
                    format!("重复的在途出站 call_id {call_id}"),
                ));
            }
            map.insert(
                call_id,
                OutboundCallEntry {
                    rpc_id,
                    cell: Arc::clone(&cell),
                },
            );
        }

        let task_bridge = Arc::clone(&bridge);
        let task_cell = Arc::clone(&cell);
        bridge.rt_handle.spawn(async move {
            let res = conn
                .request_with_id::<_, InvokeResult>(rpc_id, method::HOST_INVOKE, &params)
                .await;
            remove_outbound_if_same(&task_bridge, call_id, &task_cell);
            match res {
                Ok(reply) => {
                    let reply_handles = reply.handles.clone();
                    let delivered = task_cell.complete_with(&task_bridge.plugin_gate, || {
                        invoke_result_to_zresult(reply)
                    });
                    if !delivered {
                        // 若调用已被插件取消或实例已关闭，回收宿主刚转入本实例名下的孤儿句柄
                        for h in reply_handles {
                            let _ = task_bridge.notice_tx.send(OutboundNotice::ReleaseHandle(h));
                        }
                    }
                }
                Err(err) => {
                    task_cell.complete_with(&task_bridge.plugin_gate, || conn_err_to_zresult(err));
                }
            }
        });
        Ok(())
    }));

    match outcome {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            cell.complete_with(&bridge.plugin_gate, || rpc_err_to_zresult(&err));
        }
        Err(_) => {
            cell.complete_with(&bridge.plugin_gate, || {
                zresult_err(status::INTERNAL, false, "代理 host_invoke 发生内部 panic")
            });
        }
    }
}

unsafe extern "C" fn host_open_stream(
    host: *mut c_void,
    handle: u64,
    call: ZCall,
    sid: u64,
    done: ZCompletion,
) {
    let raw_call = RawOutboundCall(call);
    let cell = OutboundDoneCell::new(done);
    let bridge = unsafe { bridge_arc(host) };
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        if sid.is_multiple_of(2) {
            return Err(RpcError::new(
                status::INVALID_ARGUMENT,
                format!("插件发起的流 sid 必须是奇数，收到 {sid}"),
            ));
        }
        let conn = bridge.connection()?;
        let params = raw_call.to_stream_open(
            handle,
            sid,
            bridge.default_credit(),
            bridge.default_max_frame(),
        )?;
        let call_id = params.call_id;
        let rpc_id = conn.allocate_id();
        {
            let mut map = lock(&bridge.outbound_calls);
            if bridge.is_closed() {
                return Err(RpcError::new(status::UNAVAILABLE, "插件实例已关闭"));
            }
            if map.contains_key(&call_id) {
                return Err(RpcError::new(
                    status::INVALID_ARGUMENT,
                    format!("重复的在途出站 call_id {call_id}"),
                ));
            }
            map.insert(
                call_id,
                OutboundCallEntry {
                    rpc_id,
                    cell: Arc::clone(&cell),
                },
            );
        }

        let task_bridge = Arc::clone(&bridge);
        let task_cell = Arc::clone(&cell);
        bridge.rt_handle.spawn(async move {
            let res = conn
                .request_with_id::<_, StreamOpenResult>(rpc_id, method::STREAM_OPEN, &params)
                .await;
            remove_outbound_if_same(&task_bridge, call_id, &task_cell);
            match res {
                Ok(open_res) => {
                    task_cell.complete_with(&task_bridge.plugin_gate, || {
                        stream_open_result_to_zresult(open_res)
                    });
                }
                Err(err) => {
                    task_cell.complete_with(&task_bridge.plugin_gate, || conn_err_to_zresult(err));
                }
            }
        });
        Ok(())
    }));

    match outcome {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            cell.complete_with(&bridge.plugin_gate, || rpc_err_to_zresult(&err));
        }
        Err(_) => {
            cell.complete_with(&bridge.plugin_gate, || {
                zresult_err(
                    status::INTERNAL,
                    false,
                    "代理 host_open_stream 发生内部 panic",
                )
            });
        }
    }
}

fn remove_outbound_if_same(bridge: &Bridge, call_id: u64, cell: &Arc<OutboundDoneCell>) {
    let mut map = lock(&bridge.outbound_calls);
    if map
        .get(&call_id)
        .is_some_and(|entry| Arc::ptr_eq(&entry.cell, cell))
    {
        map.remove(&call_id);
    }
}

unsafe extern "C" fn host_cancel(host: *mut c_void, call_id: u64) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let bridge = unsafe { bridge_ref(host) };
        let entry = lock(&bridge.outbound_calls).remove(&call_id);
        if let Some(entry) = entry {
            let _ = bridge.notice_tx.send(OutboundNotice::Cancel(CancelParams {
                id: entry.rpc_id,
                call_id: Some(call_id),
            }));
            if entry.cell.is_pending() {
                entry.cell.complete_with(&bridge.plugin_gate, || {
                    zresult_err(status::CANCELLED, false, "调用已被插件取消")
                });
            }
        }
    }));
}

unsafe extern "C" fn host_stream_frame(host: *mut c_void, sid: u64, frame: ZFrame) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let bridge = unsafe { bridge_ref(host) };
        if bridge.is_closed() {
            let mut f = frame;
            unsafe { f.data.release() };
            return;
        }
        if let Ok(params) = zframe_to_params(sid, frame) {
            let _ = bridge.notice_tx.send(OutboundNotice::StreamFrame(params));
        }
    }));
}

unsafe extern "C" fn host_stream_grant(host: *mut c_void, sid: u64, credit: u32) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let bridge = unsafe { bridge_ref(host) };
        if !bridge.is_closed() {
            let _ = bridge
                .notice_tx
                .send(OutboundNotice::StreamGrant(StreamGrantParams {
                    sid,
                    credit,
                }));
        }
    }));
}

unsafe extern "C" fn host_log(host: *mut c_void, level: u32, message: ZBytes) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let bridge = unsafe { bridge_ref(host) };
        if !bridge.is_closed() {
            let msg = String::from_utf8_lossy(unsafe { message.as_slice() }).into_owned();
            let _ = bridge.notice_tx.send(OutboundNotice::Log(HostLogParams {
                level,
                message: msg,
            }));
        }
    }));
}

fn build_host_api(host: *mut c_void, plugin_id: &str, worker_threads: u32) -> ZHostApi {
    ZHostApi {
        size: std::mem::size_of::<ZHostApi>(),
        host,
        plugin_id: ZBytes::borrowed(plugin_id.as_bytes()),
        worker_threads,
        _pad: 0,
        register: host_register,
        register_anonymous: host_register_anonymous,
        lookup_one: host_lookup_one,
        lookup_all: host_lookup_all,
        invoke: host_invoke,
        cancel: host_cancel,
        open_stream: host_open_stream,
        stream_frame: host_stream_frame,
        stream_grant: host_stream_grant,
        release_handle: host_release_handle,
        log: host_log,
        register_loader: host_register_loader,
        unregister: host_unregister,
    }
}
