//! “假内核”：只用 `zpf-abi` 的类型手写 `ZHostApi` 与完成回调，驱动 SDK 包装出来的插件。
//!
//! 与内核的真实行为保持一致的几点（以 `zpf-kernel/src/native` 为准）：
//!
//! - 完成回调的 `ctx` 对内核是不透明的，假内核里是指向 [`Probe`] 的指针，由 [`Harness`] 保证活到最后；
//!   `Probe` 记录每一次完成，所以“恰好一次”可以直接断言；
//! - 内核收到的 `ZCall`/`ZFrame` 都是借用的缓冲：返回前复制；
//! - 内核交给插件的 `ZCall` 是带所有者的缓冲，插件必须 `release`：用计数器验证没有泄漏；
//! - `ZHostApi.invoke`/`open_stream` 的 `done` 可以在函数返回前就被调用（默认就是这样做的）；
//! - 句柄：`register_anonymous` 分配从 1000 起的编号（对 [`KernelState::anonymous_fail`] 里的 token
//!   返回 `UNAVAILABLE`）；`release_handle` 记录每次释放，
//!   对 [`KernelState::release_fail`] 里的编号返回 `NOT_FOUND`（模拟已被内核删除的 borrow 临时条目）；
//! - `register_loader` 记录 `(kind, vtable_size)`。`kind` 是借用的，假内核不 `release` 它；
//! - `unregister` 把注册号记入已撤回集合。`register` 记下的接口若其注册号都已撤回，`lookup_one` 返回 `NOT_FOUND`。

use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::mem::size_of;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use zpf_abi::{
    codec, frame_kind, status, HandleList, StrList, ZBytes, ZCall, ZCompletion, ZFrame, ZHostApi,
    ZInstance, ZInstanceVTable, ZLoaderVTable, ZResult, ZStreamParams,
};

use crate::entry::create;
use crate::wire::lock;

use super::fixture::TestPlugin;

pub(crate) const WAIT: Duration = Duration::from_secs(10);

/// 轮询等待条件成立，超时则 panic。
pub(crate) fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    let start = Instant::now();
    while !cond() {
        assert!(start.elapsed() < WAIT, "等待超时: {what}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

// ---------------------------------------------------------------------------
// 带所有者的缓冲（内核 -> 插件）
// ---------------------------------------------------------------------------

struct Owned {
    _data: Vec<u8>,
    released: Arc<AtomicUsize>,
}

unsafe extern "C" fn release_owned(owner: *mut c_void) {
    // SAFETY: `owner` 只可能来自 `owned_counted` 里的 `Box::into_raw(Box<Owned>)`，
    // `ZBytes::release` 保证每个所有权只释放一次。
    let owned = unsafe { Box::from_raw(owner.cast::<Owned>()) };
    owned.released.fetch_add(1, Ordering::SeqCst);
}

/// 带所有者的缓冲，释放时给计数器加一。
pub(crate) fn owned_counted(data: Vec<u8>, released: &Arc<AtomicUsize>) -> ZBytes {
    if data.is_empty() {
        return ZBytes::EMPTY;
    }
    let ptr = data.as_ptr();
    let len = data.len();
    // `Vec` 的堆缓冲在移动 `Vec` 结构体时不会动，所以先取指针再装箱是安全的
    let owner = Box::into_raw(Box::new(Owned {
        _data: data,
        released: released.clone(),
    }));
    ZBytes {
        ptr,
        len,
        owner: owner.cast::<c_void>(),
        release: Some(release_owned),
    }
}

/// 假内核返回给插件的缓冲（插件会 `take_result` 复制并 `release`）。
fn owned_plain(data: Vec<u8>) -> ZBytes {
    owned_counted(data, &Arc::new(AtomicUsize::new(0)))
}

pub(crate) fn encode(items: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for item in items {
        out.extend_from_slice(&(item.len() as u32).to_le_bytes());
        out.extend_from_slice(item);
    }
    out
}

fn decode(bytes: &ZBytes) -> Vec<String> {
    // SAFETY: 调用方保证缓冲有效（借用，仍在函数调用期间）。
    StrList::new(unsafe { bytes.as_slice() })
        .map(|i| String::from_utf8(i.expect("列表编码正确").to_vec()).expect("UTF-8"))
        .collect()
}

/// 句柄数组的编码：`u64` 小端数组，原样保留最高位。
pub(crate) fn encode_handles(handles: &[u64]) -> Vec<u8> {
    handles.iter().flat_map(|h| h.to_le_bytes()).collect()
}

/// 解码句柄数组，**保留** borrow 标志位（测试据此断言 own/borrow 的编码）。
fn decode_handles(bytes: &[u8]) -> Vec<u64> {
    HandleList::new(bytes)
        .map(|item| {
            let (id, borrow) = item.expect("句柄数组长度是 8 的倍数");
            if borrow {
                id | zpf_abi::handle::BORROW_FLAG
            } else {
                id
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// 完成记录
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Outcome {
    pub code: u32,
    pub retryable: bool,
    pub codec: u8,
    pub payload: Vec<u8>,
    /// 结果携带的句柄（插件的应答交给内核的）
    pub handles: Vec<u64>,
}

impl Outcome {
    pub(crate) fn text(&self) -> String {
        String::from_utf8_lossy(&self.payload).into_owned()
    }
}

/// 记录一个 `ZCompletion` 被调用的全部结果。
pub(crate) struct Probe {
    results: Mutex<Vec<Outcome>>,
}

impl Probe {
    pub(crate) fn new() -> Arc<Probe> {
        Arc::new(Probe {
            results: Mutex::new(Vec::new()),
        })
    }

    /// 交给插件的完成回调。`ctx` 指向本 `Probe`，调用方保证它活得足够久。
    pub(crate) fn completion(self: &Arc<Self>) -> ZCompletion {
        ZCompletion {
            ctx: Arc::as_ptr(self).cast_mut().cast::<c_void>(),
            complete: probe_complete,
        }
    }

    pub(crate) fn count(&self) -> usize {
        lock(&self.results).len()
    }

    /// 等到至少一次完成，返回第一次的结果。
    pub(crate) fn wait(&self) -> Outcome {
        wait_until("完成回调被调用", || self.count() >= 1);
        lock(&self.results)[0].clone()
    }
}

unsafe extern "C" fn probe_complete(ctx: *mut c_void, mut result: ZResult) {
    // SAFETY: `ctx` 来自 `Probe::completion`，`Harness` 保证 `Probe` 活到实例销毁之后。
    let probe = unsafe { &*(ctx as *const Probe) };
    // SAFETY: 缓冲按值转移给我们，复制后释放。
    let (payload, _details, handles) = unsafe {
        let p = result.payload.as_slice().to_vec();
        let d = result.details.as_slice().to_vec();
        let h = decode_handles(result.handles.as_slice());
        result.payload.release();
        result.details.release();
        result.handles.release();
        (p, d, h)
    };
    lock(&probe.results).push(Outcome {
        code: result.code,
        retryable: result.retryable != 0,
        codec: result.codec,
        payload,
        handles,
    });
}

/// 内核手里的一个 `done`，可以带到别的线程去完成。
pub(crate) struct Completer(pub ZCompletion);

impl Completer {
    pub(crate) fn ok(&self, payload: &[u8], codec: u8) {
        self.ok_with_handles(payload, codec, &[]);
    }

    /// 成功完成，应答携带句柄（内核分配的缓冲，插件负责释放）。
    pub(crate) fn ok_with_handles(&self, payload: &[u8], codec: u8, handles: &[u64]) {
        let mut result = ZResult::ok(owned_plain(payload.to_vec()), codec);
        result.handles = owned_plain(encode_handles(handles));
        // SAFETY: `done` 来自插件，按 ABI 约定可以在任意线程调用一次。
        unsafe { (self.0.complete)(self.0.ctx, result) }
    }

    pub(crate) fn err(&self, code: u32, message: &str) {
        let result = ZResult::err(
            code,
            matches!(code, status::UNAVAILABLE | status::PLUGIN_FAULT),
            owned_plain(message.as_bytes().to_vec()),
        );
        // SAFETY: 同 `ok`。
        unsafe { (self.0.complete)(self.0.ctx, result) }
    }
}

// ---------------------------------------------------------------------------
// 假内核的状态
// ---------------------------------------------------------------------------

/// 假内核收到的一次出站调用（`ZHostApi.invoke` / `open_stream`）。
#[derive(Debug, Clone, Default)]
pub(crate) struct OutCall {
    pub call_id: u64,
    pub handle: u64,
    pub sid: u64,
    pub method: String,
    pub payload: Vec<u8>,
    pub codec: u8,
    pub caller: String,
    pub origin: Vec<String>,
    pub traceparent: String,
    pub headers: Vec<String>,
    pub deadline_ms: u64,
    /// 请求携带的句柄，保留 borrow 标志位
    pub handles: Vec<u64>,
    pub object_id: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FrameRec {
    pub kind: u32,
    pub code: u32,
    pub data: Vec<u8>,
}

type InvokeHook = Arc<dyn Fn(&KernelState, &OutCall, Completer) + Send + Sync>;

/// 假内核记下的一次 `register_loader`。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LoaderRec {
    pub kind: String,
    pub vtable_size: usize,
    /// `kind` 的 `release` 是否为 `None`（借用，不需要释放）。
    pub kind_borrowed: bool,
}

/// `register` 固定返回的注册号。测试据此撤回。
const FAKE_REGISTRATION: u64 = 7;

#[derive(Default)]
pub(crate) struct KernelState {
    /// `destroy` 已经返回。之后任何对假内核的调用（含完成回调）都算违规。
    destroyed: AtomicBool,
    pub late_calls: AtomicUsize,
    pub outbound: Mutex<Vec<OutCall>>,
    invoke_hook: Mutex<Option<InvokeHook>>,
    pub held: Mutex<HashMap<u64, Completer>>,
    pub cancels: Mutex<Vec<u64>>,
    pub logs: Mutex<Vec<(u32, String)>>,
    pub registers: Mutex<Vec<(String, Vec<String>)>>,
    pub lookups: Mutex<Vec<(String, String, u8)>>,
    pub released: Mutex<Vec<u64>>,
    pub frames: Mutex<Vec<(u64, FrameRec)>>,
    pub grants: Mutex<Vec<(u64, u32)>>,
    /// `open_stream` 返回给插件的流参数
    pub params: Mutex<Option<ZStreamParams>>,
    /// 设置后 `open_stream` 以该错误失败
    pub open_error: Mutex<Option<(u32, String)>>,
    /// 每条流上插件已发出但还没被内核“消费”（还没有 `grant_to_plugin`）的数据帧数
    outstanding: Mutex<HashMap<u64, u32>>,
    /// 插件超出额度发送的次数（必须为 0）
    pub credit_violations: AtomicUsize,
    pub max_outstanding: AtomicUsize,
    /// `register_anonymous` 的记录：（token，分配的句柄）
    pub anonymous: Mutex<Vec<(u64, u64)>>,
    next_anonymous: AtomicU64,
    /// 对这些 token 的 `register_anonymous` 返回 `UNAVAILABLE`（模拟登记失败）
    pub anonymous_fail: Mutex<HashSet<u64>>,
    /// 对这些编号的 `release_handle` 返回 `NOT_FOUND`（仍然记进 `released`）
    pub release_fail: Mutex<HashSet<u64>>,
    /// 设置后 `cancel` 只记录、不完成挂起的调用，测试自己决定何时（以何结果）完成
    pub quiet_cancel: AtomicBool,
    /// `register_loader` 收到的记录。`kind` 只复制，不 `release`。
    pub loaders: Mutex<Vec<LoaderRec>>,
    /// `register` 记下的（注册号，接口名），供 `lookup_one` 识别已撤回的接口。
    registrations: Mutex<Vec<(u64, String)>>,
    /// `unregister` 记入的注册号。
    pub withdrawn: Mutex<HashSet<u64>>,
}

impl KernelState {
    fn touch(&self) {
        if self.destroyed.load(Ordering::SeqCst) {
            self.late_calls.fetch_add(1, Ordering::SeqCst);
        }
    }

    pub(crate) fn set_invoke_hook(
        &self,
        hook: impl Fn(&KernelState, &OutCall, Completer) + Send + Sync + 'static,
    ) {
        *lock(&self.invoke_hook) = Some(Arc::new(hook));
    }

    /// 让出站 `invoke` 一直挂起，直到 `cancel` 或测试自己完成。
    pub(crate) fn hold_invokes(&self) {
        self.set_invoke_hook(|st, call, done| {
            lock(&st.held).insert(call.call_id, done);
        });
    }

    pub(crate) fn outbound_calls(&self) -> Vec<OutCall> {
        lock(&self.outbound).clone()
    }

    pub(crate) fn frames_of(&self, sid: u64) -> Vec<FrameRec> {
        lock(&self.frames)
            .iter()
            .filter(|(s, _)| *s == sid)
            .map(|(_, f)| f.clone())
            .collect()
    }

    pub(crate) fn data_of(&self, sid: u64) -> Vec<Vec<u8>> {
        self.frames_of(sid)
            .into_iter()
            .filter(|f| f.kind == frame_kind::DATA)
            .map(|f| f.data)
            .collect()
    }

    pub(crate) fn kinds_of(&self, sid: u64) -> Vec<u32> {
        self.frames_of(sid).iter().map(|f| f.kind).collect()
    }

    pub(crate) fn grants_of(&self, sid: u64) -> u32 {
        lock(&self.grants)
            .iter()
            .filter(|(s, _)| *s == sid)
            .map(|(_, n)| *n)
            .sum()
    }

    pub(crate) fn log_texts(&self) -> Vec<String> {
        lock(&self.logs).iter().map(|(_, m)| m.clone()).collect()
    }

    /// `handle` 被释放的次数。
    pub(crate) fn release_count(&self, handle: u64) -> usize {
        lock(&self.released)
            .iter()
            .filter(|h| **h == handle)
            .count()
    }

    /// 该接口有过登记，且每一条登记的注册号都已撤回。
    fn interface_withdrawn(&self, interface: &str) -> bool {
        let ids: Vec<u64> = lock(&self.registrations)
            .iter()
            .filter(|(_, name)| name == interface)
            .map(|(id, _)| *id)
            .collect();
        if ids.is_empty() {
            return false;
        }
        let withdrawn = lock(&self.withdrawn);
        ids.iter().all(|id| withdrawn.contains(id))
    }
}

fn state<'a>(host: *mut c_void) -> &'a KernelState {
    // SAFETY: `host` 来自 `Harness::new` 里的 `Arc::into_raw`，`Harness` 销毁前一直有效。
    unsafe { &*(host as *const KernelState) }
}

/// 复制并释放一个借用的 `ZCall`。
fn take_out_call(mut call: ZCall) -> OutCall {
    // SAFETY: 插件交来的是借用缓冲（`release == None`），在本次调用期间有效；这里只复制。
    unsafe {
        let out = OutCall {
            call_id: call.call_id,
            method: String::from_utf8(call.method.as_slice().to_vec()).unwrap(),
            payload: call.payload.as_slice().to_vec(),
            codec: call.codec,
            caller: String::from_utf8(call.caller.as_slice().to_vec()).unwrap(),
            origin: decode(&call.origin),
            traceparent: String::from_utf8(call.traceparent.as_slice().to_vec()).unwrap(),
            headers: decode(&call.headers),
            deadline_ms: call.deadline_ms,
            handles: decode_handles(call.handles.as_slice()),
            object_id: call.object_id,
            ..Default::default()
        };
        call.method.release();
        call.payload.release();
        call.caller.release();
        call.origin.release();
        call.traceparent.release();
        call.headers.release();
        call.handles.release();
        out
    }
}

fn ok_result(payload: Vec<u8>) -> ZResult {
    ZResult::ok(owned_plain(payload), codec::RAW)
}

unsafe extern "C" fn k_register(host: *mut c_void, interface: ZBytes, attrs: ZBytes) -> ZResult {
    let st = state(host);
    st.touch();
    // SAFETY: 借用缓冲，调用期间有效。
    let interface = String::from_utf8(unsafe { interface.as_slice() }.to_vec()).unwrap();
    lock(&st.registrations).push((FAKE_REGISTRATION, interface.clone()));
    lock(&st.registers).push((interface, decode(&attrs)));
    ok_result(FAKE_REGISTRATION.to_le_bytes().to_vec())
}

unsafe extern "C" fn k_register_anonymous(host: *mut c_void, token: u64) -> ZResult {
    let st = state(host);
    st.touch();
    if token == 0 {
        return ZResult::err(
            status::INVALID_ARGUMENT,
            false,
            owned_plain("匿名服务的 token 不能为 0".as_bytes().to_vec()),
        );
    }
    if lock(&st.anonymous_fail).contains(&token) {
        return ZResult::err(
            status::UNAVAILABLE,
            true,
            owned_plain(format!("登记匿名服务 {token} 失败（测试注入）").into_bytes()),
        );
    }
    let handle = 1000 + st.next_anonymous.fetch_add(1, Ordering::SeqCst);
    lock(&st.anonymous).push((token, handle));
    ok_result(handle.to_le_bytes().to_vec())
}

unsafe extern "C" fn k_lookup_one(
    host: *mut c_void,
    req: ZBytes,
    selector: ZBytes,
    mode: u8,
) -> ZResult {
    let st = state(host);
    st.touch();
    // SAFETY: 借用缓冲，调用期间有效。
    let (req, selector) = unsafe {
        (
            String::from_utf8(req.as_slice().to_vec()).unwrap(),
            String::from_utf8(selector.as_slice().to_vec()).unwrap(),
        )
    };
    if req.contains("missing") || st.interface_withdrawn(&req) {
        return ZResult::err(
            status::NOT_FOUND,
            false,
            owned_plain("没有提供者".as_bytes().to_vec()),
        );
    }
    lock(&st.lookups).push((req, selector, mode));
    ok_result(42u64.to_le_bytes().to_vec())
}

unsafe extern "C" fn k_lookup_all(host: *mut c_void, _req: ZBytes, _selector: ZBytes) -> ZResult {
    state(host).touch();
    let mut payload = Vec::new();
    payload.extend_from_slice(&1u64.to_le_bytes());
    payload.extend_from_slice(&2u64.to_le_bytes());
    ok_result(payload)
}

unsafe extern "C" fn k_release_handle(host: *mut c_void, handle: u64) -> ZResult {
    let st = state(host);
    st.touch();
    lock(&st.released).push(handle);
    if lock(&st.release_fail).contains(&handle) {
        return ZResult::err(
            status::NOT_FOUND,
            false,
            owned_plain(format!("无效的句柄 {handle}").into_bytes()),
        );
    }
    ZResult::ok(ZBytes::EMPTY, codec::RAW)
}

unsafe extern "C" fn k_register_loader(
    host: *mut c_void,
    kind: ZBytes,
    _this: *mut c_void,
    vtable: *const ZLoaderVTable,
) -> ZResult {
    let st = state(host);
    st.touch();
    // `kind` 是借用（`release == None`）。只复制，不 `release`。
    let kind_borrowed = kind.release.is_none();
    // SAFETY: 借用缓冲在本次调用期间有效。
    let kind = String::from_utf8(unsafe { kind.as_slice() }.to_vec()).unwrap();
    // SAFETY: SDK 在调用前已经排除空指针并检查过 `size`；这里只读取它。
    let vtable_size = unsafe { (*vtable).size };
    lock(&st.loaders).push(LoaderRec {
        kind,
        vtable_size,
        kind_borrowed,
    });
    // 空载荷：SDK 成功时忽略 payload。
    ZResult::ok(ZBytes::EMPTY, codec::RAW)
}

unsafe extern "C" fn k_unregister(host: *mut c_void, registration: u64) -> ZResult {
    let st = state(host);
    st.touch();
    lock(&st.withdrawn).insert(registration);
    ZResult::ok(ZBytes::EMPTY, codec::RAW)
}

unsafe extern "C" fn k_log(host: *mut c_void, level: u32, message: ZBytes) {
    let st = state(host);
    st.touch();
    // SAFETY: 借用缓冲，调用期间有效。
    let text = String::from_utf8_lossy(unsafe { message.as_slice() }).into_owned();
    lock(&st.logs).push((level, text));
}

unsafe extern "C" fn k_invoke(host: *mut c_void, handle: u64, call: ZCall, done: ZCompletion) {
    let st = state(host);
    st.touch();
    let mut out = take_out_call(call);
    out.handle = handle;
    lock(&st.outbound).push(out.clone());
    let hook = lock(&st.invoke_hook).clone();
    let completer = Completer(done);
    match hook {
        Some(hook) => hook(st, &out, completer),
        // 默认：在返回之前同步回显（ABI 允许 `done` 在函数返回前被调用）
        None => {
            let mut reply = b"k:".to_vec();
            reply.extend_from_slice(&out.payload);
            completer.ok(&reply, out.codec);
        }
    }
}

unsafe extern "C" fn k_cancel(host: *mut c_void, call_id: u64) {
    let st = state(host);
    st.touch();
    lock(&st.cancels).push(call_id);
    if st.quiet_cancel.load(Ordering::SeqCst) {
        return;
    }
    let held = lock(&st.held).remove(&call_id);
    if let Some(done) = held {
        done.err(status::CANCELLED, "调用被取消");
    }
}

unsafe extern "C" fn k_open_stream(
    host: *mut c_void,
    handle: u64,
    call: ZCall,
    sid: u64,
    done: ZCompletion,
) {
    let st = state(host);
    st.touch();
    let mut out = take_out_call(call);
    out.handle = handle;
    out.sid = sid;
    lock(&st.outbound).push(out);
    let completer = Completer(done);
    if let Some((code, message)) = lock(&st.open_error).clone() {
        completer.err(code, &message);
        return;
    }
    let params = (*lock(&st.params)).unwrap_or(ZStreamParams {
        initial_credit: 4,
        max_frame_size: 1024,
    });
    lock(&st.outstanding).insert(sid, 0);
    completer.ok(&params.to_le_bytes(), codec::RAW);
}

unsafe extern "C" fn k_stream_frame(host: *mut c_void, sid: u64, mut frame: ZFrame) {
    let st = state(host);
    st.touch();
    // SAFETY: 借用缓冲，调用期间有效。
    let data = unsafe { frame.data.as_slice().to_vec() };
    // SAFETY: 借用缓冲的 `release` 是空操作，保持与真内核一致地调用它。
    unsafe { frame.data.release() };
    if frame.kind == frame_kind::DATA {
        let credit = lock(&st.params).map_or(4, |p| p.initial_credit);
        let mut outstanding = lock(&st.outstanding);
        let n = outstanding.entry(sid).or_insert(0);
        *n += 1;
        st.max_outstanding.fetch_max(*n as usize, Ordering::SeqCst);
        if *n > credit {
            st.credit_violations.fetch_add(1, Ordering::SeqCst);
        }
    }
    lock(&st.frames).push((
        sid,
        FrameRec {
            kind: frame.kind,
            code: frame.code,
            data,
        },
    ));
}

unsafe extern "C" fn k_stream_grant(host: *mut c_void, sid: u64, credit: u32) {
    let st = state(host);
    st.touch();
    lock(&st.grants).push((sid, credit));
}

// ---------------------------------------------------------------------------
// 测试线束
// ---------------------------------------------------------------------------

/// 入站调用的描述（内核 -> 插件）。
#[derive(Clone, Default)]
pub(crate) struct CallSpec {
    pub call_id: u64,
    pub method: String,
    pub payload: Vec<u8>,
    pub codec: u8,
    pub caller: String,
    pub origin: Vec<(String, String, String)>,
    /// 设置后直接作为 `origin` 的原始编码（用来构造非法输入）
    pub origin_raw: Option<Vec<u8>>,
    pub traceparent: String,
    pub headers: Vec<(String, String)>,
    pub deadline_ms: u64,
    /// 随请求交给插件的句柄（被调用方名下的编号）
    pub handles: Vec<u64>,
    /// 设置后直接作为 `handles` 的原始编码（用来构造非法输入）
    pub handles_raw: Option<Vec<u8>>,
    pub object_id: u64,
}

impl CallSpec {
    pub(crate) fn new(call_id: u64, method: &str, payload: &[u8]) -> Self {
        Self {
            call_id,
            method: method.to_string(),
            payload: payload.to_vec(),
            codec: codec::RAW,
            ..Default::default()
        }
    }

    /// 转成带所有者的 `ZCall`。七个缓冲里非空的每个都会在插件释放时给计数器加一。
    pub(crate) fn to_z(&self, released: &Arc<AtomicUsize>) -> ZCall {
        let origin: Vec<&[u8]> = self
            .origin
            .iter()
            .flat_map(|(n, v, p)| [n.as_bytes(), v.as_bytes(), p.as_bytes()])
            .collect();
        let headers: Vec<&[u8]> = self
            .headers
            .iter()
            .flat_map(|(k, v)| [k.as_bytes(), v.as_bytes()])
            .collect();
        ZCall {
            call_id: self.call_id,
            method: owned_counted(self.method.clone().into_bytes(), released),
            payload: owned_counted(self.payload.clone(), released),
            codec: self.codec,
            _pad: [0; 7],
            caller: owned_counted(self.caller.clone().into_bytes(), released),
            origin: owned_counted(
                self.origin_raw.clone().unwrap_or_else(|| encode(&origin)),
                released,
            ),
            traceparent: owned_counted(self.traceparent.clone().into_bytes(), released),
            headers: owned_counted(encode(&headers), released),
            handles: owned_counted(
                self.handles_raw
                    .clone()
                    .unwrap_or_else(|| encode_handles(&self.handles)),
                released,
            ),
            deadline_ms: self.deadline_ms,
            object_id: self.object_id,
        }
    }

    /// 这次调用里非空缓冲的个数（`to_z` 之后插件应当释放的次数）。
    pub(crate) fn buffer_count(&self) -> usize {
        usize::from(!self.method.is_empty())
            + usize::from(!self.payload.is_empty())
            + usize::from(!self.caller.is_empty())
            + usize::from(!self.origin.is_empty() || self.origin_raw.is_some())
            + usize::from(!self.traceparent.is_empty())
            + usize::from(!self.headers.is_empty())
            + usize::from(
                self.handles_raw
                    .as_ref()
                    .map_or(!self.handles.is_empty(), |raw| !raw.is_empty()),
            )
    }
}

/// 驱动一个 `TestPlugin` 实例的假内核线束。
pub(crate) struct Harness {
    pub kernel: Arc<KernelState>,
    /// `ZHostApi` 借用的插件标识，必须活得比 `api` 久
    _plugin_id: Box<str>,
    api: Box<ZHostApi>,
    instance: Option<ZInstance>,
    probes: Mutex<Vec<Arc<Probe>>>,
    pub released: Arc<AtomicUsize>,
    kernel_raw: *const KernelState,
}

// SAFETY: 线束只在测试里使用；裸指针指向 `Arc<KernelState>`（Send + Sync）和插件实例（可并发使用）。
unsafe impl Send for Harness {}
unsafe impl Sync for Harness {}

impl Harness {
    /// 创建实例。在当前线程调用：没有 tokio 运行时上下文就会自建运行时。
    pub(crate) fn new(plugin_id: &str, worker_threads: u32) -> Self {
        Self::with_create(plugin_id, worker_threads, create::<TestPlugin>)
    }

    /// 用指定的 `create` 函数创建实例（测试 `static_plugin` 的入口）。
    pub(crate) fn with_create(
        plugin_id: &str,
        worker_threads: u32,
        create_fn: unsafe extern "C" fn(*const ZHostApi, *mut ZInstance) -> u32,
    ) -> Self {
        let kernel = Arc::new(KernelState::default());
        let kernel_raw = Arc::into_raw(kernel.clone());
        let plugin_id: Box<str> = plugin_id.into();
        let api = Box::new(ZHostApi {
            size: size_of::<ZHostApi>(),
            host: kernel_raw.cast_mut().cast::<c_void>(),
            plugin_id: ZBytes::borrowed(plugin_id.as_bytes()),
            worker_threads,
            _pad: 0,
            register: k_register,
            register_anonymous: k_register_anonymous,
            lookup_one: k_lookup_one,
            lookup_all: k_lookup_all,
            invoke: k_invoke,
            cancel: k_cancel,
            open_stream: k_open_stream,
            stream_frame: k_stream_frame,
            stream_grant: k_stream_grant,
            release_handle: k_release_handle,
            log: k_log,
            register_loader: k_register_loader,
            unregister: k_unregister,
        });
        let mut out = std::mem::MaybeUninit::<ZInstance>::uninit();
        // SAFETY: `api` 在整个实例生命期内有效（`Harness` 持有，`destroy` 之后才释放）；`out` 可写。
        let rc = unsafe { create_fn(&*api, out.as_mut_ptr()) };
        assert_eq!(rc, status::OK);
        Self {
            kernel,
            _plugin_id: plugin_id,
            api,
            // SAFETY: `create` 返回 OK 时已经写入 `out`。
            instance: Some(unsafe { out.assume_init() }),
            probes: Mutex::new(Vec::new()),
            released: Arc::new(AtomicUsize::new(0)),
            kernel_raw,
        }
    }

    pub(crate) fn this(&self) -> *mut c_void {
        self.instance.as_ref().expect("实例已销毁").this
    }

    fn vt(&self) -> &ZInstanceVTable {
        // SAFETY: 函数表是 `'static` 的常量（`Vtable::TABLE` 的提升），实例未销毁。
        unsafe { &*self.instance.as_ref().expect("实例已销毁").vtable }
    }

    pub(crate) fn probe(&self) -> Arc<Probe> {
        let probe = Probe::new();
        lock(&self.probes).push(probe.clone());
        probe
    }

    fn owned(&self, data: &[u8]) -> ZBytes {
        owned_counted(data.to_vec(), &self.released)
    }

    pub(crate) fn init(&self, config: &[u8]) -> Outcome {
        let probe = self.probe();
        // SAFETY: `this` 来自 `create`，实例未销毁；`config` 与 `done` 的所有权转移给插件。
        unsafe { (self.vt().init)(self.this(), self.owned(config), probe.completion()) };
        probe.wait()
    }

    /// 调用 `start` 但不等结果。
    pub(crate) fn start_nowait(&self) -> Arc<Probe> {
        let probe = self.probe();
        // SAFETY: 同 `init`。
        unsafe { (self.vt().start)(self.this(), probe.completion()) };
        probe
    }

    pub(crate) fn start(&self) -> Outcome {
        self.start_nowait().wait()
    }

    pub(crate) fn stop(&self) -> Outcome {
        let probe = self.probe();
        // SAFETY: 同 `init`。
        unsafe { (self.vt().stop)(self.this(), probe.completion()) };
        probe.wait()
    }

    /// 发起调用，不等结果。
    pub(crate) fn invoke(&self, spec: &CallSpec) -> Arc<Probe> {
        let probe = self.probe();
        // SAFETY: 同 `init`；`ZCall` 的缓冲带所有者，插件负责释放。
        unsafe { (self.vt().invoke)(self.this(), spec.to_z(&self.released), probe.completion()) };
        probe
    }

    /// 发起调用并等待结果。
    pub(crate) fn call(&self, call_id: u64, method: &str, payload: &[u8]) -> Outcome {
        self.invoke(&CallSpec::new(call_id, method, payload)).wait()
    }

    pub(crate) fn cancel(&self, call_id: u64) {
        // SAFETY: 同 `init`。
        unsafe { (self.vt().cancel)(self.this(), call_id) };
    }

    pub(crate) fn stream_open(
        &self,
        spec: &CallSpec,
        sid: u64,
        initial_credit: u32,
        max_frame_size: u32,
    ) -> Arc<Probe> {
        let probe = self.probe();
        // SAFETY: 同 `invoke`。
        unsafe {
            (self.vt().stream_open)(
                self.this(),
                spec.to_z(&self.released),
                sid,
                ZStreamParams {
                    initial_credit,
                    max_frame_size,
                },
                probe.completion(),
            )
        };
        probe
    }

    /// 内核向插件发一帧。
    pub(crate) fn stream_frame(&self, sid: u64, kind: u32, code: u32, data: &[u8]) {
        let frame = ZFrame {
            kind,
            code,
            retryable: 0,
            _pad: [0; 7],
            data: self.owned(data),
        };
        // SAFETY: 同 `init`；帧的缓冲带所有者，插件负责释放。
        unsafe { (self.vt().stream_frame)(self.this(), sid, frame) };
    }

    pub(crate) fn send_data(&self, sid: u64, data: &[u8]) {
        self.stream_frame(sid, frame_kind::DATA, 0, data);
    }

    pub(crate) fn send_end(&self, sid: u64) {
        self.stream_frame(sid, frame_kind::END, 0, b"");
    }

    /// 内核向插件归还发送额度，同时在假内核的记账里扣掉已消费的帧。
    pub(crate) fn grant_to_plugin(&self, sid: u64, credit: u32) {
        {
            let mut outstanding = lock(&self.kernel.outstanding);
            if let Some(n) = outstanding.get_mut(&sid) {
                *n = n.saturating_sub(credit);
            }
        }
        // SAFETY: 同 `init`。
        unsafe { (self.vt().stream_grant)(self.this(), sid, credit) };
    }

    /// 销毁实例，之后任何对假内核的调用都计为违规。
    pub(crate) fn destroy(&mut self) {
        if let Some(instance) = self.instance.take() {
            // SAFETY: `this` 来自 `create`，只销毁一次；之后不再使用。
            unsafe { ((*instance.vtable).destroy)(instance.this) };
            self.kernel.destroyed.store(true, Ordering::SeqCst);
        }
    }

    /// 销毁之后插件对假内核发起的调用次数。
    pub(crate) fn late_calls(&self) -> usize {
        self.kernel.late_calls.load(Ordering::SeqCst)
    }

    pub(crate) fn api(&self) -> &ZHostApi {
        &self.api
    }

    /// 缩小 `ZHostApi.size`，模拟旧宿主的函数表还没有末尾的新字段。
    /// 实际分配仍是完整结构，SDK 只能按 `size` 判断字段在不在。
    pub(crate) fn set_api_size(&mut self, size: usize) {
        self.api.size = size;
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.destroy();
        // SAFETY: 回收 `new` 里 `Arc::into_raw` 的那一份引用；`destroy` 之后插件不会再使用它。
        drop(unsafe { Arc::from_raw(self.kernel_raw) });
    }
}
