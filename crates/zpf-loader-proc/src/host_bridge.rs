//! 内核 `ZHostApi` 安全访问封装、`origin` 在途调用链校验与子进程出站请求桥接。

use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::{offset_of, size_of};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use bytes::Bytes;
use tokio::sync::oneshot;
use zpf_abi::{
    codec, frame_kind, handle, status, HandleList, ZBytes, ZCall, ZCompletion, ZFrame, ZHostApi,
    ZResult, ZStreamParams,
};
use zpf_zpp::messages::{
    EmptyObject, HandleResult, HandlesResult, HostInvokeParams, InvokeResult, LookupAllParams,
    LookupOneParams, RegisterAnonymousParams, RegisterParams, RegisterResult, ReleaseParams,
    StreamFrameKind, StreamFrameParams, StreamOpenParams, StreamOpenResult, UnregisterParams,
    ZppMeta,
};
use zpf_zpp::{RpcError, ZppBytes};

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// 将 `Bytes` 包装为带所有权的 `ZBytes` 交给内核。
pub(crate) fn owned_bytes(bytes: Bytes) -> ZBytes {
    if bytes.is_empty() {
        return ZBytes::EMPTY;
    }
    let boxed = Box::new(bytes);
    ZBytes {
        ptr: boxed.as_ptr(),
        len: boxed.len(),
        owner: Box::into_raw(boxed).cast::<c_void>(),
        release: Some(release_owned_bytes),
    }
}

pub(crate) fn owned_string(text: &str) -> ZBytes {
    owned_bytes(Bytes::copy_from_slice(text.as_bytes()))
}

unsafe extern "C" fn release_owned_bytes(owner: *mut c_void) {
    drop(unsafe { Box::from_raw(owner.cast::<Bytes>()) });
}

pub(crate) fn copy_zbytes(bytes: &ZBytes) -> Vec<u8> {
    if bytes.len == 0 || bytes.ptr.is_null() {
        Vec::new()
    } else {
        unsafe { std::slice::from_raw_parts(bytes.ptr, bytes.len).to_vec() }
    }
}

pub(crate) fn encode_str_list<'a>(items: impl IntoIterator<Item = &'a [u8]>) -> Bytes {
    let mut out = Vec::new();
    for item in items {
        out.extend_from_slice(&(item.len() as u32).to_le_bytes());
        out.extend_from_slice(item);
    }
    Bytes::from(out)
}

pub(crate) fn encode_handles(handles: &[u64]) -> Bytes {
    let mut out = Vec::with_capacity(handles.len() * 8);
    for &h in handles {
        out.extend_from_slice(&h.to_le_bytes());
    }
    Bytes::from(out)
}

pub(crate) fn lenient_own_handles(raw: &[u8]) -> Vec<u64> {
    HandleList::new(raw)
        .filter_map(|item| match item {
            Ok((id, false)) => Some(id),
            _ => None,
        })
        .collect()
}

// ---------------------------------------------------------------------------
// 在途入站调用 origin 引用计数表（防不可信子进程伪造调用链）
// ---------------------------------------------------------------------------

/// 维护当前子进程在途入站调用（尚未应答的 `plugin/invoke` 与尚未结束的入站流）的 `origin` 多重集合。
#[derive(Default)]
pub(crate) struct ActiveOrigins {
    counts: Mutex<HashMap<Vec<String>, usize>>,
}

impl ActiveOrigins {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// 登记一条在途入站调用的 `origin`，返回析构时自动归还计数的租约。
    pub fn enter(self: &Arc<Self>, origin: Vec<String>) -> OriginLease {
        if origin.is_empty() {
            return OriginLease {
                table: None,
                origin: Vec::new(),
            };
        }
        let mut map = lock(&self.counts);
        *map.entry(origin.clone()).or_insert(0) += 1;
        OriginLease {
            table: Some(Arc::clone(self)),
            origin,
        }
    }

    /// 校验子进程发起的出站调用 `meta.origin`：必须为空或等于某条当前在途入站调用的 `origin`。
    pub fn validate(&self, origin: &[String]) -> Result<(), RpcError> {
        if origin.is_empty() {
            return Ok(());
        }
        let active = lock(&self.counts).get(origin).copied().unwrap_or(0) > 0;
        if active {
            Ok(())
        } else {
            Err(RpcError::new(
                status::PERMISSION_DENIED,
                "出站调用的 origin 与在途入站调用不符，拒绝伪造调用链",
            ))
        }
    }
}

/// 在途入站 `origin` 租约（幂等释放）。
pub(crate) struct OriginLease {
    table: Option<Arc<ActiveOrigins>>,
    origin: Vec<String>,
}

impl OriginLease {
    pub fn release(&mut self) {
        if let Some(table) = self.table.take() {
            let mut map = lock(&table.counts);
            if let Some(cnt) = map.get_mut(&self.origin) {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    map.remove(&self.origin);
                }
            }
        }
    }
}

impl Drop for OriginLease {
    fn drop(&mut self) {
        self.release();
    }
}

// ---------------------------------------------------------------------------
// 内核异步完成表（ZHostApi.invoke / open_stream 回调给加载器）
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub(crate) struct KernelResult {
    pub code: u32,
    pub retryable: bool,
    pub codec: u8,
    pub pad0: u8,
    pub payload: Vec<u8>,
    pub details: Vec<u8>,
    pub handles: Vec<u8>,
}

impl KernelResult {
    fn from_raw(mut raw: ZResult) -> Self {
        let val = Self {
            code: raw.code,
            retryable: raw.retryable != 0,
            codec: raw.codec,
            pad0: raw._pad[0],
            payload: copy_zbytes(&raw.payload),
            details: copy_zbytes(&raw.details),
            handles: copy_zbytes(&raw.handles),
        };
        unsafe {
            raw.payload.release();
            raw.details.release();
            raw.handles.release();
        }
        val
    }

    pub fn into_rpc_err(self) -> RpcError {
        let code = if (1..=10).contains(&self.code) {
            self.code
        } else {
            status::INTERNAL
        };
        let msg = String::from_utf8_lossy(&self.payload).into_owned();
        let details = (!self.details.is_empty()).then(|| ZppBytes::from(self.details));
        let fatal = if code == status::PLUGIN_FAULT {
            Some(self.pad0 != 1)
        } else {
            None
        };
        RpcError::new(code, msg).with_data(self.retryable, details, fatal)
    }
}

type KernelCompHandler = Box<dyn FnOnce(KernelResult) + Send>;

fn kernel_comp_table() -> &'static Mutex<HashMap<usize, KernelCompHandler>> {
    static TABLE: OnceLock<Mutex<HashMap<usize, KernelCompHandler>>> = OnceLock::new();
    TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

static NEXT_KERNEL_KEY: AtomicUsize = AtomicUsize::new(1);

fn register_kernel_comp(handler: KernelCompHandler) -> (usize, ZCompletion) {
    let mut table = lock(kernel_comp_table());
    let key = loop {
        let k = NEXT_KERNEL_KEY.fetch_add(1, Ordering::Relaxed);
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
            complete: kernel_complete_entry,
        },
    )
}

fn unregister_kernel_comp(key: usize) {
    let _ = lock(kernel_comp_table()).remove(&key);
}

unsafe extern "C" fn kernel_complete_entry(ctx: *mut c_void, raw: ZResult) {
    let res = KernelResult::from_raw(raw);
    let _ = catch_unwind(AssertUnwindSafe(move || {
        let key = ctx as usize;
        if let Some(handler) = lock(kernel_comp_table()).remove(&key) {
            handler(res);
        }
    }));
}

struct KernelCompGuard {
    key: usize,
    armed: bool,
}

impl Drop for KernelCompGuard {
    fn drop(&mut self) {
        if self.armed {
            unregister_kernel_comp(self.key);
        }
    }
}

// ---------------------------------------------------------------------------
// HostSlot：按 `size` 安全读取字段的 `*const ZHostApi` 包装
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
pub struct HostSlot(*const ZHostApi);

unsafe impl Send for HostSlot {}
unsafe impl Sync for HostSlot {}

type RegisterFn = unsafe extern "C" fn(*mut c_void, ZBytes, ZBytes) -> ZResult;
type RegisterAnonFn = unsafe extern "C" fn(*mut c_void, u64) -> ZResult;
type UnregisterFn = unsafe extern "C" fn(*mut c_void, u64) -> ZResult;
type LookupOneFn = unsafe extern "C" fn(*mut c_void, ZBytes, ZBytes, u8) -> ZResult;
type LookupAllFn = unsafe extern "C" fn(*mut c_void, ZBytes, ZBytes) -> ZResult;
type ReleaseFn = unsafe extern "C" fn(*mut c_void, u64) -> ZResult;
type InvokeFn = unsafe extern "C" fn(*mut c_void, u64, ZCall, ZCompletion);
type CancelFn = unsafe extern "C" fn(*mut c_void, u64);
type OpenStreamFn = unsafe extern "C" fn(*mut c_void, u64, ZCall, u64, ZCompletion);
type StreamFrameFn = unsafe extern "C" fn(*mut c_void, u64, ZFrame);
type StreamGrantFn = unsafe extern "C" fn(*mut c_void, u64, u32);
type LogFn = unsafe extern "C" fn(*mut c_void, u32, ZBytes);

impl HostSlot {
    pub fn new(ptr: *const ZHostApi) -> Self {
        Self(ptr)
    }

    fn open(&self) -> Result<(*const ZHostApi, usize, *mut c_void), RpcError> {
        if self.0.is_null() {
            return Err(RpcError::new(status::INTERNAL, "内核 ZHostApi 指针为空"));
        }
        let size = unsafe { self.0.cast::<usize>().read() };
        let host = self.read_field::<*mut c_void>(size, offset_of!(ZHostApi, host))?;
        Ok((self.0, size, host))
    }

    fn read_field<T: Copy>(&self, size: usize, offset: usize) -> Result<T, RpcError> {
        if size < offset + size_of::<T>() {
            return Err(RpcError::new(
                status::INCOMPATIBLE,
                "内核 ZHostApi.size 过旧",
            ));
        }
        Ok(unsafe { self.0.byte_add(offset).cast::<T>().read() })
    }

    /// 读取插件标识与建议工作线程数（若 `ZHostApi` 为空或过短则回退默认值）。
    pub fn plugin_identity_and_threads(&self) -> (String, u32) {
        let Ok((_, size, _)) = self.open() else {
            return ("unknown.proc@0.0.0#00000000".to_string(), 0);
        };
        let plugin_id = if size >= offset_of!(ZHostApi, plugin_id) + size_of::<ZBytes>() {
            let zb_ref = unsafe {
                &*self
                    .0
                    .byte_add(offset_of!(ZHostApi, plugin_id))
                    .cast::<ZBytes>()
            };
            String::from_utf8_lossy(&copy_zbytes(zb_ref)).into_owned()
        } else {
            String::new()
        };
        let plugin_id = if plugin_id.is_empty() {
            "unknown.proc@0.0.0#00000000".to_string()
        } else {
            plugin_id
        };
        let threads = self
            .read_field::<u32>(size, offset_of!(ZHostApi, worker_threads))
            .unwrap_or(0);
        (plugin_id, threads)
    }

    /// 输出日志到内核 `ZHostApi.log`（静默忽略未接线情况）。
    pub fn log(&self, level: u32, message: &str) {
        let Ok((_, size, host)) = self.open() else {
            return;
        };
        if let Ok(func) = self.read_field::<LogFn>(size, offset_of!(ZHostApi, log)) {
            let msg = ZBytes::borrowed(message.as_bytes());
            let _ = catch_unwind(AssertUnwindSafe(|| unsafe { func(host, level, msg) }));
        }
    }

    /// 释放一个句柄（忽略错误，供故障/取消清理路径使用）。
    pub fn release_handle_quiet(&self, handle_id: u64) {
        let _ = self.release(ReleaseParams { handle: handle_id });
    }

    pub fn release_handles_quiet(&self, handles: &[u64]) {
        for &h in handles {
            // 只释放不带 borrow 标志的句柄或临时句柄（去掉高位）
            self.release_handle_quiet(h & !handle::BORROW_FLAG);
        }
    }

    pub fn register(&self, params: RegisterParams) -> Result<RegisterResult, RpcError> {
        let (_, size, host) = self.open()?;
        let func = self.read_field::<RegisterFn>(size, offset_of!(ZHostApi, register))?;
        let attrs = encode_str_list(
            params
                .attributes
                .iter()
                .flat_map(|(k, v)| [k.as_bytes(), v.as_bytes()]),
        );
        let res = KernelResult::from_raw(unsafe {
            func(
                host,
                ZBytes::borrowed(params.interface.as_bytes()),
                ZBytes::borrowed(&attrs),
            )
        });
        expect_u64(res).map(|registration| RegisterResult { registration })
    }

    pub fn register_anonymous(
        &self,
        params: RegisterAnonymousParams,
    ) -> Result<HandleResult, RpcError> {
        let (_, size, host) = self.open()?;
        let func =
            self.read_field::<RegisterAnonFn>(size, offset_of!(ZHostApi, register_anonymous))?;
        let res = KernelResult::from_raw(unsafe { func(host, params.token) });
        expect_u64(res).map(|h| HandleResult { handle: h })
    }

    pub fn unregister(&self, params: UnregisterParams) -> Result<EmptyObject, RpcError> {
        let (_, size, host) = self.open()?;
        let func = self.read_field::<UnregisterFn>(size, offset_of!(ZHostApi, unregister))?;
        let res = KernelResult::from_raw(unsafe { func(host, params.registration) });
        if res.code == status::OK {
            Ok(EmptyObject {})
        } else {
            Err(res.into_rpc_err())
        }
    }

    pub fn lookup_one(&self, params: LookupOneParams) -> Result<HandleResult, RpcError> {
        let (_, size, host) = self.open()?;
        let func = self.read_field::<LookupOneFn>(size, offset_of!(ZHostApi, lookup_one))?;
        let sel = params.selector.unwrap_or_default();
        let res = KernelResult::from_raw(unsafe {
            func(
                host,
                ZBytes::borrowed(params.interface_req.as_bytes()),
                ZBytes::borrowed(sel.as_bytes()),
                params.mode,
            )
        });
        expect_u64(res).map(|h| HandleResult { handle: h })
    }

    pub fn lookup_all(&self, params: LookupAllParams) -> Result<HandlesResult, RpcError> {
        let (_, size, host) = self.open()?;
        let func = self.read_field::<LookupAllFn>(size, offset_of!(ZHostApi, lookup_all))?;
        let sel = params.selector.unwrap_or_default();
        let res = KernelResult::from_raw(unsafe {
            func(
                host,
                ZBytes::borrowed(params.interface_req.as_bytes()),
                ZBytes::borrowed(sel.as_bytes()),
            )
        });
        if res.code != status::OK {
            return Err(res.into_rpc_err());
        }
        if !res.payload.len().is_multiple_of(8) {
            return Err(RpcError::new(
                status::INTERNAL,
                "内核 lookup_all 返回字节数不是 8 的倍数",
            ));
        }
        let handles = res
            .payload
            .chunks_exact(8)
            .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
            .collect();
        Ok(HandlesResult { handles })
    }

    pub fn release(&self, params: ReleaseParams) -> Result<EmptyObject, RpcError> {
        let (_, size, host) = self.open()?;
        let func = self.read_field::<ReleaseFn>(size, offset_of!(ZHostApi, release_handle))?;
        let res = KernelResult::from_raw(unsafe { func(host, params.handle) });
        if res.code == status::OK {
            Ok(EmptyObject {})
        } else {
            Err(res.into_rpc_err())
        }
    }

    pub fn cancel(&self, call_id: u64) {
        let Ok((_, size, host)) = self.open() else {
            return;
        };
        if let Ok(func) = self.read_field::<CancelFn>(size, offset_of!(ZHostApi, cancel)) {
            let _ = catch_unwind(AssertUnwindSafe(|| unsafe { func(host, call_id) }));
        }
    }

    pub fn stream_frame(&self, params: StreamFrameParams) {
        let Ok((_, size, host)) = self.open() else {
            return;
        };
        let Ok(func) = self.read_field::<StreamFrameFn>(size, offset_of!(ZHostApi, stream_frame))
        else {
            return;
        };
        let zframe = match params.kind {
            StreamFrameKind::Data => ZFrame {
                kind: frame_kind::DATA,
                code: 0,
                retryable: 0,
                _pad: [0; 7],
                data: owned_bytes(params.data.map(|b| b.0).unwrap_or_default()),
            },
            StreamFrameKind::End => ZFrame {
                kind: frame_kind::END,
                code: 0,
                retryable: 0,
                _pad: [0; 7],
                data: ZBytes::EMPTY,
            },
            StreamFrameKind::Failed => {
                let (code, retryable, non_fatal, msg) = match params.error {
                    Some(err) => {
                        let norm = err.normalized_code();
                        let nf = norm == status::PLUGIN_FAULT && !err.is_fatal();
                        (norm, u8::from(err.is_retryable()), nf, err.message)
                    }
                    None => (status::INTERNAL, 0, false, "子进程流错误终止".to_string()),
                };
                let mut pad = [0u8; 7];
                if non_fatal {
                    pad[0] = 1;
                }
                ZFrame {
                    kind: frame_kind::ERROR,
                    code,
                    retryable,
                    _pad: pad,
                    data: owned_string(&msg),
                }
            }
        };
        let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
            func(host, params.sid, zframe);
        }));
    }

    pub fn stream_fault_error(&self, sid: u64, reason: &str) {
        let Ok((_, size, host)) = self.open() else {
            return;
        };
        let Ok(func) = self.read_field::<StreamFrameFn>(size, offset_of!(ZHostApi, stream_frame))
        else {
            return;
        };
        let zframe = ZFrame {
            kind: frame_kind::ERROR,
            code: status::PLUGIN_FAULT,
            retryable: 0,
            _pad: [0; 7],
            data: owned_string(reason),
        };
        let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
            func(host, sid, zframe);
        }));
    }

    pub fn stream_grant(&self, sid: u64, credit: u32) {
        let Ok((_, size, host)) = self.open() else {
            return;
        };
        if let Ok(func) = self.read_field::<StreamGrantFn>(size, offset_of!(ZHostApi, stream_grant))
        {
            let _ = catch_unwind(AssertUnwindSafe(|| unsafe { func(host, sid, credit) }));
        }
    }

    /// 异步调用内核 `ZHostApi.invoke`，返回原始 `KernelResult` 以便调用方在连接已断时回收孤儿句柄。
    pub(crate) async fn invoke_raw(
        &self,
        params: &HostInvokeParams,
    ) -> Result<KernelResult, RpcError> {
        let (_, size, host) = self.open()?;
        let func = self.read_field::<InvokeFn>(size, offset_of!(ZHostApi, invoke))?;
        let zcall = build_outbound_zcall(
            params.call_id,
            &params.method,
            params.payload.0.clone(),
            params.codec,
            &params.handles,
            &params.meta,
        );

        let (tx, rx) = oneshot::channel();
        let (key, done) = register_kernel_comp(Box::new(move |res| {
            let _ = tx.send(res);
        }));
        let mut guard = KernelCompGuard { key, armed: true };
        unsafe { func(host, params.target, zcall, done) };

        let res = rx
            .await
            .map_err(|_| RpcError::new(status::UNAVAILABLE, "内核放弃了出站调用回调"))?;
        guard.armed = false;
        Ok(res)
    }

    /// 异步调用内核 `ZHostApi.open_stream`。
    pub async fn open_stream(
        &self,
        params: &StreamOpenParams,
    ) -> Result<StreamOpenResult, RpcError> {
        let target = params.target.ok_or_else(|| {
            RpcError::new(
                status::INVALID_ARGUMENT,
                "子进程发起 stream/open 缺少 target",
            )
        })?;
        let (_, size, host) = self.open()?;
        let func = self.read_field::<OpenStreamFn>(size, offset_of!(ZHostApi, open_stream))?;
        let zcall = build_outbound_zcall(
            params.call_id,
            &params.method,
            params.payload.0.clone(),
            params.codec,
            &params.handles,
            &params.meta,
        );

        let (tx, rx) = oneshot::channel();
        let (key, done) = register_kernel_comp(Box::new(move |res| {
            let _ = tx.send(res);
        }));
        let mut guard = KernelCompGuard { key, armed: true };
        unsafe { func(host, target, zcall, params.sid, done) };

        let res = rx
            .await
            .map_err(|_| RpcError::new(status::UNAVAILABLE, "内核放弃了流打开回调"))?;
        guard.armed = false;

        if res.code != status::OK {
            return Err(res.into_rpc_err());
        }
        let Some(sp) = ZStreamParams::from_le_bytes(&res.payload) else {
            return Err(RpcError::new(
                status::INTERNAL,
                "内核 open_stream 返回的流参数不是 8 字节",
            ));
        };
        Ok(StreamOpenResult {
            initial_credit: sp.initial_credit,
            max_frame_size: sp.max_frame_size,
        })
    }
}

pub(crate) fn kernel_result_to_invoke_reply(
    res: KernelResult,
    host: HostSlot,
) -> Result<(InvokeResult, Vec<u64>), RpcError> {
    if res.code != status::OK {
        let orphans = lenient_own_handles(&res.handles);
        host.release_handles_quiet(&orphans);
        return Err(res.into_rpc_err());
    }
    let mut handles = Vec::with_capacity(res.handles.len() / 8);
    for item in HandleList::new(&res.handles) {
        match item {
            Ok((id, false)) => handles.push(id),
            _ => {
                let orphans = lenient_own_handles(&res.handles);
                host.release_handles_quiet(&orphans);
                return Err(RpcError::new(
                    status::INTERNAL,
                    "内核应答句柄数组包含非法条目",
                ));
            }
        }
    }
    let cloned = handles.clone();
    Ok((
        InvokeResult {
            payload: ZppBytes::from(res.payload),
            codec: res.codec,
            handles,
        },
        cloned,
    ))
}

fn expect_u64(res: KernelResult) -> Result<u64, RpcError> {
    if res.code != status::OK {
        return Err(res.into_rpc_err());
    }
    let arr: [u8; 8] = res
        .payload
        .as_slice()
        .try_into()
        .map_err(|_| RpcError::new(status::INTERNAL, "内核返回的编号载荷不是 8 字节"))?;
    Ok(u64::from_le_bytes(arr))
}

fn build_outbound_zcall(
    call_id: u64,
    method_name: &str,
    payload: Bytes,
    codec_id: u8,
    handles: &[u64],
    meta: &ZppMeta,
) -> ZCall {
    let origin = encode_str_list(meta.origin.iter().map(|s| s.as_bytes()));
    let headers = encode_str_list(
        meta.headers
            .iter()
            .flat_map(|(k, v)| [k.as_bytes(), v.as_bytes()]),
    );
    ZCall {
        call_id,
        method: owned_string(method_name),
        payload: owned_bytes(payload),
        codec: codec_id,
        _pad: [0; 7],
        caller: ZBytes::EMPTY,
        origin: owned_bytes(origin),
        traceparent: owned_string(meta.traceparent.as_deref().unwrap_or("")),
        headers: owned_bytes(headers),
        handles: owned_bytes(encode_handles(handles)),
        deadline_ms: meta.deadline_ms.unwrap_or(0),
        object_id: 0,
    }
}

pub(crate) fn ok_empty_zresult() -> ZResult {
    ZResult::ok(ZBytes::EMPTY, codec::RAW)
}

pub(crate) fn err_zresult(code: u32, retryable: bool, fatal: bool, message: &str) -> ZResult {
    let mut r = ZResult::err(code, retryable, owned_string(message));
    if code == status::PLUGIN_FAULT && !fatal {
        r._pad[0] = 1;
    }
    r
}
