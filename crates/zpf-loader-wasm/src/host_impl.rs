//! 把 guest 的宿主导入接到 `ZHostApi`。
//!
//! 会挂起 fiber 的有 `invoke`、`stream-open`、`stream-read`、`stream-write`：
//! 在 wasmtime 的 async 宿主函数里 `.await`，同时看着这次调用的取消标记。
//! 不要 `block_on` 当前运行时。空队列和额度不足都要等，不能当成错误返回。

use std::ffi::c_void;
use std::mem::offset_of;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::oneshot;
use zpf_abi::{handle, status, ZBytes, ZCall, ZCompletion, ZHostApi, ZResult, ZStreamParams};

use crate::bindings::zpf::guest::host::Host;
use crate::bindings::zpf::guest::types::{Codec, Error, Frame, Metadata, Reply};
use crate::state::{HostSlot, InboundScope, OutboundCallIdGuard, PoolRegistrations, State};
use crate::streams::{InFrame, StreamSlot};
use crate::wire::{codec_from_u8, codec_to_u8, encode_handles};

fn host_error(code: u32, message: impl Into<String>, retryable: bool) -> Error {
    Error {
        code,
        message: message.into(),
        details: None,
        retryable,
    }
}

fn not_wired() -> Error {
    host_error(status::INTERNAL, "宿主函数尚未接通", false)
}

/// 内核上下文指针。裸指针不是 `Send`，包一层才能跨过 `.await`。
#[derive(Clone, Copy)]
struct HostCtx(*mut c_void);

// SAFETY: 指针在实例存活期间有效，内核允许在任意线程调用宿主函数。
unsafe impl Send for HostCtx {}
// SAFETY: 同上。`ZHostApi` 本身是 `Sync`，这个指针只是把它的 `host` 字段带过 `.await`。
unsafe impl Sync for HostCtx {}

fn abi_too_old() -> Error {
    host_error(status::INCOMPATIBLE, "宿主 ABI 过旧", false)
}

type ReleaseFn = unsafe extern "C" fn(*mut c_void, u64) -> ZResult;
type InvokeFn = unsafe extern "C" fn(*mut c_void, u64, ZCall, ZCompletion);
type CancelFn = unsafe extern "C" fn(*mut c_void, u64);
type OpenStreamFn = unsafe extern "C" fn(*mut c_void, u64, ZCall, u64, ZCompletion);

/// 只读过 `size` 的宿主表。不形成 `&ZHostApi`，短表也不会被当成完整结构。
struct HostView {
    ptr: *const ZHostApi,
    size: usize,
    host: HostCtx,
}

/// 非空表的第一个字段是 `size: usize`。先只读这一个字，再按它复制后面的字段。
fn open_table_ptr(ptr: *const ZHostApi) -> Result<HostView, Error> {
    if ptr.is_null() {
        return Err(not_wired());
    }
    // SAFETY: 调用方保证非空指针至少指向开头的 `size: usize`。
    // 这里不读其它字段，表比 `ZHostApi` 短时也不会越界。
    let size = unsafe { ptr.cast::<usize>().read() };
    let host = read_field::<*mut c_void>(ptr, size, offset_of!(ZHostApi, host))?;
    Ok(HostView {
        ptr,
        size,
        host: HostCtx(host),
    })
}

fn open_table(state: &State) -> Result<HostView, Error> {
    open_table_ptr(state.host_api())
}

/// `size` 盖住 `offset` 处的 `T` 时，只复制这一段。
fn read_field<T: Copy>(ptr: *const ZHostApi, size: usize, offset: usize) -> Result<T, Error> {
    let width = std::mem::size_of::<T>();
    if size < offset + width {
        return Err(abi_too_old());
    }
    // SAFETY: `size` 已经盖住这段字节。只复制字段，不把短表变成 `&ZHostApi`。
    // `offset` 来自 `offset_of!`，对齐与该字段一致。
    Ok(unsafe { ptr.byte_add(offset).cast::<T>().read() })
}

fn call_host<T: Copy>(
    state: &State,
    offset: usize,
    call: impl FnOnce(*mut c_void, T) -> ZResult,
) -> Result<HostValue, Error> {
    let table = open_table(state)?;
    let func = read_field::<T>(table.ptr, table.size, offset)?;
    Ok(take_result(call(table.host.0, func)))
}

struct HostValue {
    code: u32,
    retryable: bool,
    codec: u8,
    payload: Vec<u8>,
    details: Vec<u8>,
    handles: Vec<u8>,
}

fn copy_zbytes(bytes: &ZBytes) -> Vec<u8> {
    if bytes.len == 0 {
        Vec::new()
    } else {
        // SAFETY: len > 0 时 ptr 在 release 之前指向 len 字节。
        unsafe { std::slice::from_raw_parts(bytes.ptr, bytes.len).to_vec() }
    }
}

fn take_result(mut result: ZResult) -> HostValue {
    let value = HostValue {
        code: result.code,
        retryable: result.retryable != 0,
        codec: result.codec,
        payload: copy_zbytes(&result.payload),
        details: copy_zbytes(&result.details),
        handles: copy_zbytes(&result.handles),
    };
    unsafe {
        result.payload.release();
        result.details.release();
        result.handles.release();
    }
    value
}

fn into_error(value: HostValue) -> Error {
    Error {
        code: value.code,
        message: String::from_utf8_lossy(&value.payload).into_owned(),
        details: (!value.details.is_empty()).then_some(value.details),
        retryable: value.retryable,
    }
}

fn expect_u64(value: HostValue) -> Result<u64, Error> {
    if value.code != status::OK {
        return Err(into_error(value));
    }
    let bytes: [u8; 8] = value
        .payload
        .as_slice()
        .try_into()
        .map_err(|_| host_error(status::INTERNAL, "宿主返回的编号不是 8 字节", false))?;
    Ok(u64::from_le_bytes(bytes))
}

fn decode_u64s(bytes: &[u8]) -> Result<Vec<u64>, Error> {
    if !bytes.len().is_multiple_of(8) {
        return Err(host_error(
            status::INTERNAL,
            "句柄列表长度不是 8 的倍数",
            false,
        ));
    }
    Ok(bytes
        .chunks_exact(8)
        .map(|chunk| u64::from_le_bytes(chunk.try_into().expect("8 字节")))
        .collect())
}

/// 内核的字符串列表：每项 4 字节小端长度加字节。
fn encode_list<'a>(items: impl IntoIterator<Item = &'a [u8]>) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    for item in items {
        let len = u32::try_from(item.len())
            .map_err(|_| host_error(status::INVALID_ARGUMENT, "字符串超过 4GB", false))?;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(item);
    }
    Ok(out)
}

fn call_is_stopped(shutdown: &AtomicBool, call_stop: &AtomicBool) -> bool {
    shutdown.load(Ordering::SeqCst) || call_stop.load(Ordering::SeqCst)
}

/// 取消标记已经置位时立刻结束，否则每隔几毫秒再看一次。
///
/// 睡眠期间标记可能已经置位，但这次 `sleep` 结束前 future 仍是 `Pending`。
/// 完成回调会先唤醒 `rx`。取应答的一边必须再看一次标记，不能靠缩短睡眠。
pub(crate) async fn until_stopped(shutdown: Arc<AtomicBool>, call_stop: Arc<AtomicBool>) {
    loop {
        if call_is_stopped(&shutdown, &call_stop) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// 剩余 deadline 换算成毫秒；已到期或不足 1ms 时向上取 1，不能变成 0（无期限）。
pub(crate) fn remaining_deadline_ms(deadline: tokio::time::Instant) -> u64 {
    let remaining = deadline
        .saturating_duration_since(tokio::time::Instant::now())
        .as_millis();
    u64::try_from(remaining).unwrap_or(u64::MAX).max(1)
}

struct OutboundMeta {
    origin: Vec<u8>,
    traceparent: String,
    headers: Vec<u8>,
    deadline_ms: u64,
}

/// 合并当前入站调用上下文与 guest 显式传入的 `Metadata`（对齐 `zpf-sdk` 的 `OutMeta`）。
fn build_outbound_meta(
    scope: &InboundScope,
    meta: Option<&Metadata>,
) -> Result<OutboundMeta, Error> {
    let origin = scope.origin_raw.clone();
    let traceparent = meta
        .and_then(|item| item.traceparent.clone())
        .or_else(|| scope.traceparent.clone())
        .unwrap_or_default();
    let scope_ms = scope.deadline.map(remaining_deadline_ms);
    let guest_ms = meta.and_then(|item| item.deadline_ms).filter(|&ms| ms != 0);
    let deadline_ms = match (scope_ms, guest_ms) {
        (Some(a), Some(b)) => a.min(b),
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => 0,
    };
    let headers = encode_list(meta.iter().flat_map(|item| {
        item.headers
            .iter()
            .flat_map(|(key, value)| [key.as_bytes(), value.as_bytes()])
    }))?;
    Ok(OutboundMeta {
        origin,
        traceparent,
        headers,
        deadline_ms,
    })
}

fn cancelled() -> Error {
    host_error(status::CANCELLED, "调用被取消", false)
}

fn deadline_exceeded() -> Error {
    host_error(status::DEADLINE_EXCEEDED, "调用超过 deadline", false)
}

fn inbound_deadline_reached(deadline: Option<tokio::time::Instant>) -> bool {
    deadline.is_some_and(|dl| tokio::time::Instant::now() >= dl)
}

async fn wait_opt_deadline(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(dl) => tokio::time::sleep_until(dl).await,
        None => std::future::pending().await,
    }
}

enum OpenWait {
    Stopped,
    DeadlineExpired,
    Done(Result<(), oneshot::error::RecvError>),
}

/// 只查看完成码，不把应答从票里拿走。取消时句柄必须留到 `Drop`。
fn ticket_has_ok(ticket: &InvokeTicket) -> bool {
    lock_ticket(&ticket.inner)
        .value
        .as_ref()
        .is_some_and(|value| value.code == status::OK)
}

/// 标记已置位时把应答留在票里，交给 `Drop` 去 `release_handle`。
fn take_or_cancel(
    ticket: &InvokeTicket,
    shutdown: &AtomicBool,
    call_stop: &AtomicBool,
) -> Result<Reply, Error> {
    take_value_or_cancel(ticket, shutdown, call_stop).and_then(invoke_reply)
}

fn take_value_or_cancel(
    ticket: &InvokeTicket,
    shutdown: &AtomicBool,
    call_stop: &AtomicBool,
) -> Result<HostValue, Error> {
    if call_is_stopped(shutdown, call_stop) {
        return Err(cancelled());
    }
    match lock_ticket(&ticket.inner).value.take() {
        Some(value) => Ok(value),
        None => Err(host_error(status::INTERNAL, "完成回调没有交出应答", false)),
    }
}

/// 出站 `invoke` 的应答。完成回调把结果放进 `value`，唤醒等待方。
/// 等待方不要时（取消，或 future 被丢），最后一份 `Arc` 释放应答里的句柄并归还内核侧 `call_id` 占位。
struct InvokeTicket {
    inner: Mutex<TicketInner>,
    host: HostCtx,
    release_handle: ReleaseFn,
    _call_id_guard: Option<OutboundCallIdGuard>,
}

struct TicketInner {
    value: Option<HostValue>,
    wake: Option<oneshot::Sender<()>>,
}

impl Drop for InvokeTicket {
    fn drop(&mut self) {
        let value = lock_ticket(&self.inner).value.take();
        // 句柄已经交给 guest 时，这里是 `None`，不再 `release_handle`。
        if let Some(value) = value {
            release_reply_handles(self.host, self.release_handle, &value.handles);
        }
    }
}

fn lock_ticket(inner: &Mutex<TicketInner>) -> std::sync::MutexGuard<'_, TicketInner> {
    inner.lock().unwrap_or_else(|err| err.into_inner())
}

fn deliver(ticket: &InvokeTicket, value: HostValue) {
    let wake = {
        let mut inner = lock_ticket(&ticket.inner);
        inner.value = Some(value);
        inner.wake.take()
    };
    if let Some(wake) = wake {
        let _ = wake.send(());
    }
}

/// 不经过 `Store` 锁，直接通过 `HostSlot` 按宿主表 `size` 检查并输出一条日志。
pub(crate) fn log_via_slot(slot: HostSlot, level: u32, message: &str) {
    let Ok(table) = open_table_ptr(slot.get()) else {
        return;
    };
    let Ok(log_fn) = read_field::<unsafe extern "C" fn(*mut c_void, u32, ZBytes)>(
        table.ptr,
        table.size,
        offset_of!(ZHostApi, log),
    ) else {
        return;
    };
    let bytes = ZBytes::borrowed(message.as_bytes());
    // SAFETY: `table` 已校验非空且 `size` 覆盖 `log` 字段；`bytes` 借用的 `message` 在本次同步调用期间有效。
    unsafe { log_fn(table.host.0, level, bytes) };
}

/// 不经过 `Store` 锁，直接通过 `HostSlot` 释放本实例名下未置位借用位的句柄。
pub(crate) fn release_handles_via_slot(slot: HostSlot, ids: &[u64]) {
    if ids.is_empty() {
        return;
    }
    let Ok(table) = open_table_ptr(slot.get()) else {
        return;
    };
    let Ok(release) =
        read_field::<ReleaseFn>(table.ptr, table.size, offset_of!(ZHostApi, release_handle))
    else {
        return;
    };
    for id in ids {
        if *id & handle::BORROW_FLAG == 0 {
            // SAFETY: `table` 已校验覆盖 `release_handle`，`table.host.0` 在实例存活期间有效且支持并发调用。
            let result = unsafe { release(table.host.0, *id) };
            let _ = take_result(result);
        }
    }
}

/// 应答里的每个句柄都已经转到本实例名下。不交给 guest 时必须逐个还回去。
fn release_reply_handles(host: HostCtx, release_handle: ReleaseFn, handles: &[u8]) {
    let Ok(ids) = decode_u64s(handles) else {
        return;
    };
    for id in ids {
        let result = unsafe { release_handle(host.0, id) };
        let _ = take_result(result);
    }
}

unsafe extern "C" fn complete_invoke(ctx: *mut c_void, result: ZResult) {
    // SAFETY: `ctx` 是 `Arc::into_raw` 得到的 `InvokeTicket`，完成回调只触发一次。
    // `take_result` 只释放 `ZBytes`。句柄留在票里，等交给 guest，或在票丢掉时释放。
    let ticket = unsafe { Arc::from_raw(ctx.cast::<InvokeTicket>()) };
    deliver(&ticket, take_result(result));
}

impl Host for State {
    async fn register(
        &mut self,
        interface: String,
        attributes: Vec<(String, String)>,
    ) -> Result<u64, Error> {
        let slot_index = self.slot_index();
        let key = PoolRegistrations::canonical_key(&interface, &attributes);
        if let Some(existing) = self.registrations().try_reuse_for_slot(slot_index, &key) {
            return Ok(existing);
        }
        let attrs = encode_list(
            attributes
                .iter()
                .flat_map(|(key, value)| [key.as_bytes(), value.as_bytes()]),
        )?;
        let value = call_host(
            self,
            offset_of!(ZHostApi, register),
            |host, register: unsafe extern "C" fn(*mut c_void, ZBytes, ZBytes) -> ZResult| unsafe {
                register(
                    host,
                    ZBytes::borrowed(interface.as_bytes()),
                    ZBytes::borrowed(&attrs),
                )
            },
        )?;
        let id = expect_u64(value)?;
        self.registrations()
            .record_new_for_slot(slot_index, key, id);
        Ok(id)
    }

    async fn register_anonymous(&mut self, token: u64) -> Result<u64, Error> {
        let value = call_host(
            self,
            offset_of!(ZHostApi, register_anonymous),
            |host, register_anonymous: unsafe extern "C" fn(*mut c_void, u64) -> ZResult| unsafe {
                register_anonymous(host, token)
            },
        )?;
        expect_u64(value)
    }

    async fn unregister(&mut self, h: u64) -> Result<(), Error> {
        let (host, unregister_fn) = {
            let table = open_table(self)?;
            let func = read_field::<unsafe extern "C" fn(*mut c_void, u64) -> ZResult>(
                table.ptr,
                table.size,
                offset_of!(ZHostApi, unregister),
            )?;
            (table.host.0, func)
        };
        let slot_index = self.slot_index();
        self.registrations().unregister_with(
            slot_index,
            h,
            || {
                host_error(
                    status::NOT_FOUND,
                    format!("注册号 {h} 不存在或已撤回"),
                    false,
                )
            },
            |reg_id| {
                // SAFETY: `open_table` 与 `read_field` 已验证 `unregister_fn` 与 `host` 有效；宿主 `unregister` 为同步无重入调用。
                let value = take_result(unsafe { unregister_fn(host, reg_id) });
                if value.code == status::OK {
                    Ok(())
                } else {
                    Err(into_error(value))
                }
            },
        )
    }

    async fn lookup_one(
        &mut self,
        interface_req: String,
        selector: Option<String>,
    ) -> Result<u64, Error> {
        let selector = selector.unwrap_or_default();
        let value = call_host(
            self,
            offset_of!(ZHostApi, lookup_one),
            |host, lookup_one: unsafe extern "C" fn(*mut c_void, ZBytes, ZBytes, u8) -> ZResult| unsafe {
                lookup_one(
                    host,
                    ZBytes::borrowed(interface_req.as_bytes()),
                    ZBytes::borrowed(selector.as_bytes()),
                    0,
                )
            },
        )?;
        expect_u64(value)
    }

    async fn lookup_all(
        &mut self,
        interface_req: String,
        selector: Option<String>,
    ) -> Result<Vec<u64>, Error> {
        let selector = selector.unwrap_or_default();
        let value = call_host(
            self,
            offset_of!(ZHostApi, lookup_all),
            |host, lookup_all: unsafe extern "C" fn(*mut c_void, ZBytes, ZBytes) -> ZResult| unsafe {
                lookup_all(
                    host,
                    ZBytes::borrowed(interface_req.as_bytes()),
                    ZBytes::borrowed(selector.as_bytes()),
                )
            },
        )?;
        if value.code != status::OK {
            return Err(into_error(value));
        }
        decode_u64s(&value.payload)
    }

    async fn release(&mut self, h: u64) {
        self.mark_inbound_handle_released(h);
        let Ok(table) = open_table(self) else {
            return;
        };
        let Ok(release) =
            read_field::<ReleaseFn>(table.ptr, table.size, offset_of!(ZHostApi, release_handle))
        else {
            return;
        };
        let result = unsafe { release(table.host.0, h) };
        let _ = take_result(result);
    }

    async fn invoke(
        &mut self,
        target: u64,
        id: u64,
        method: String,
        payload: Vec<u8>,
        codec: Codec,
        handles: Vec<u64>,
        meta: Option<Metadata>,
    ) -> Result<Reply, Error> {
        let (invoke_fn, cancel_fn, host, release_handle) = {
            let table = open_table(self)?;
            let invoke_fn =
                read_field::<InvokeFn>(table.ptr, table.size, offset_of!(ZHostApi, invoke))?;
            let cancel_fn =
                read_field::<CancelFn>(table.ptr, table.size, offset_of!(ZHostApi, cancel))?;
            let release_handle = read_field::<ReleaseFn>(
                table.ptr,
                table.size,
                offset_of!(ZHostApi, release_handle),
            )?;
            (invoke_fn, cancel_fn, table.host, release_handle)
        };
        let shutdown = self.shutdown_flag();
        let call_stop = self.call_stop_flag();
        let inbound_deadline = self.inbound_scope().deadline;
        if call_is_stopped(&shutdown, &call_stop) {
            self.maybe_grant_outbound_unwind_grace();
            return Err(cancelled());
        }
        if self.is_deadline_expired() || inbound_deadline_reached(inbound_deadline) {
            self.mark_inbound_deadline_expired();
            self.maybe_grant_outbound_unwind_grace();
            return Err(deadline_exceeded());
        }
        let out_meta = build_outbound_meta(self.inbound_scope(), meta.as_ref())?;
        let handle_bytes = encode_handles(&handles);
        let call_id_guard = self.alloc_outbound_call_id(id);
        let host_call_id = call_id_guard.host_id();
        let call = ZCall {
            call_id: host_call_id,
            method: ZBytes::borrowed(method.as_bytes()),
            payload: ZBytes::borrowed(&payload),
            codec: codec_to_u8(codec),
            _pad: [0; 7],
            // caller 留空由内核填写；origin 传播当前入站调用链的原始字节。
            caller: ZBytes::EMPTY,
            origin: ZBytes::borrowed(&out_meta.origin),
            traceparent: ZBytes::borrowed(out_meta.traceparent.as_bytes()),
            headers: ZBytes::borrowed(&out_meta.headers),
            handles: ZBytes::borrowed(&handle_bytes),
            deadline_ms: out_meta.deadline_ms,
            object_id: 0,
        };
        let (tx, rx) = oneshot::channel();
        let ticket = Arc::new(InvokeTicket {
            inner: Mutex::new(TicketInner {
                value: None,
                wake: Some(tx),
            }),
            host,
            release_handle,
            _call_id_guard: Some(call_id_guard),
        });
        let done = ZCompletion {
            ctx: Arc::into_raw(Arc::clone(&ticket)).cast_mut().cast(),
            complete: complete_invoke,
        };
        let _outbound = self.enter_outbound();
        // 在调用宿主 `invoke_fn` 前扣除本次作为 own 传出的句柄：即使下游返回业务错误，
        // 内核 `pass_handles` 也可能已完成转移并允许下游将该编号转回本插件其它槽位。
        self.mark_outbound_own_handles_transferred(&handles);
        // 内核在这次调用返回前复制借用的缓冲。完成发生在之后，用 oneshot 等。
        unsafe { invoke_fn(host.0, target, call, done) };

        let replied = tokio::select! {
            biased;
            () = until_stopped(Arc::clone(&shutdown), Arc::clone(&call_stop)) => {
                unsafe { cancel_fn(host.0, host_call_id) };
                Err(cancelled())
            }
            () = wait_opt_deadline(inbound_deadline) => {
                self.mark_inbound_deadline_expired();
                unsafe { cancel_fn(host.0, host_call_id) };
                Err(deadline_exceeded())
            }
            outcome = rx => match outcome {
                Ok(()) => {
                    if call_is_stopped(&shutdown, &call_stop) {
                        Err(cancelled())
                    } else if self.is_deadline_expired() || inbound_deadline_reached(inbound_deadline) {
                        // 超时时同样把应答留在票里，交给 `Drop` 释放句柄。
                        self.mark_inbound_deadline_expired();
                        Err(deadline_exceeded())
                    } else {
                        take_or_cancel(&ticket, &shutdown, &call_stop)
                    }
                }
                Err(_) => Err(host_error(
                    status::INTERNAL,
                    "完成回调在交出结果之前被丢弃",
                    false,
                )),
            },
        };
        // 取消或入站超时时不取走应答。这份 `Arc` 若是最后一份，`Drop` 会释放还在票里的句柄。
        // 完成回调若还没到，等它结束丢掉最后一份时再释放，句柄不交给 guest。
        drop(ticket);
        if replied.is_err() {
            self.maybe_grant_outbound_unwind_grace();
        }
        replied
    }

    async fn cancel(&mut self, id: u64) {
        let Some(host_call_id) = self.resolve_outbound_call_id(id) else {
            return;
        };
        let Ok(table) = open_table(self) else {
            return;
        };
        let Ok(cancel) =
            read_field::<CancelFn>(table.ptr, table.size, offset_of!(ZHostApi, cancel))
        else {
            return;
        };
        // SAFETY: `table` 已校验覆盖 `cancel` 字段；`host_call_id` 为本槽位已登记的在途出站调用编号。
        unsafe { cancel(table.host.0, host_call_id) };
    }

    async fn stream_open(
        &mut self,
        target: u64,
        id: u64,
        method: String,
        payload: Vec<u8>,
        codec: Codec,
        meta: Option<Metadata>,
    ) -> Result<u64, Error> {
        let (open_fn, cancel_fn, host, release_handle) = {
            let table = open_table(self)?;
            let open_fn = read_field::<OpenStreamFn>(
                table.ptr,
                table.size,
                offset_of!(ZHostApi, open_stream),
            )?;
            let cancel_fn =
                read_field::<CancelFn>(table.ptr, table.size, offset_of!(ZHostApi, cancel))?;
            let release_handle = read_field::<ReleaseFn>(
                table.ptr,
                table.size,
                offset_of!(ZHostApi, release_handle),
            )?;
            (open_fn, cancel_fn, table.host, release_handle)
        };
        let hub = self.stream_hub();
        let sid = hub.alloc_sid();
        let slot = StreamSlot::from_guest();
        if !hub.try_insert(sid, Arc::clone(&slot)) {
            return Err(host_error(status::INTERNAL, "流编号冲突", false));
        }
        let shutdown = self.shutdown_flag();
        let call_stop = self.call_stop_flag();
        let inbound_deadline = self.inbound_scope().deadline;
        if call_is_stopped(&shutdown, &call_stop) {
            hub.remove(sid);
            self.maybe_grant_outbound_unwind_grace();
            return Err(cancelled());
        }
        if self.is_deadline_expired() || inbound_deadline_reached(inbound_deadline) {
            hub.remove(sid);
            self.mark_inbound_deadline_expired();
            self.maybe_grant_outbound_unwind_grace();
            return Err(deadline_exceeded());
        }
        let out_meta = match build_outbound_meta(self.inbound_scope(), meta.as_ref()) {
            Ok(meta) => meta,
            Err(err) => {
                hub.remove(sid);
                return Err(err);
            }
        };
        let call_id_guard = self.alloc_outbound_call_id(id);
        let host_call_id = call_id_guard.host_id();
        let call = ZCall {
            call_id: host_call_id,
            method: ZBytes::borrowed(method.as_bytes()),
            payload: ZBytes::borrowed(&payload),
            codec: codec_to_u8(codec),
            _pad: [0; 7],
            caller: ZBytes::EMPTY,
            origin: ZBytes::borrowed(&out_meta.origin),
            traceparent: ZBytes::borrowed(out_meta.traceparent.as_bytes()),
            headers: ZBytes::borrowed(&out_meta.headers),
            handles: ZBytes::EMPTY,
            deadline_ms: out_meta.deadline_ms,
            object_id: 0,
        };
        let (tx, mut rx) = oneshot::channel();
        let ticket = Arc::new(InvokeTicket {
            inner: Mutex::new(TicketInner {
                value: None,
                wake: Some(tx),
            }),
            host,
            release_handle,
            _call_id_guard: Some(call_id_guard),
        });
        let done = ZCompletion {
            ctx: Arc::into_raw(Arc::clone(&ticket)).cast_mut().cast(),
            complete: complete_invoke,
        };
        let _outbound = self.enter_outbound();
        unsafe { open_fn(host.0, target, call, sid, done) };
        // 内核的打开在另一个运行时上。取消或超时标记先到时，它的 `select` 可能已经选中成功，
        // 但 `finish` 还没把结果写进票。这时不能摘 sid，要等这次完成回调落地。
        let decision = tokio::select! {
            biased;
            () = until_stopped(Arc::clone(&shutdown), Arc::clone(&call_stop)) => OpenWait::Stopped,
            () = wait_opt_deadline(inbound_deadline) => OpenWait::DeadlineExpired,
            outcome = &mut rx => OpenWait::Done(outcome),
        };
        let replied = match decision {
            OpenWait::Stopped => {
                unsafe { cancel_fn(host.0, host_call_id) };
                match rx.await {
                    Ok(()) => Err(cancelled()),
                    Err(_) => Err(host_error(
                        status::INTERNAL,
                        "完成回调在交出结果之前被丢弃",
                        false,
                    )),
                }
            }
            OpenWait::DeadlineExpired => {
                self.mark_inbound_deadline_expired();
                unsafe { cancel_fn(host.0, host_call_id) };
                match rx.await {
                    Ok(()) => Err(deadline_exceeded()),
                    Err(_) => Err(host_error(
                        status::INTERNAL,
                        "完成回调在交出结果之前被丢弃",
                        false,
                    )),
                }
            }
            OpenWait::Done(Ok(())) => {
                if call_is_stopped(&shutdown, &call_stop) {
                    Err(cancelled())
                } else if self.is_deadline_expired() || inbound_deadline_reached(inbound_deadline) {
                    self.mark_inbound_deadline_expired();
                    Err(deadline_exceeded())
                } else {
                    take_value_or_cancel(&ticket, &shutdown, &call_stop)
                }
            }
            OpenWait::Done(Err(_)) => Err(host_error(
                status::INTERNAL,
                "完成回调在交出结果之前被丢弃",
                false,
            )),
        };
        // 先看内核有没有已经以成功完成，再丢掉票。取消或超时时句柄留在票里，由 Drop 释放。
        let kernel_accepted = replied.is_err() && ticket_has_ok(&ticket);
        drop(ticket);
        let value = match replied {
            Ok(value) => value,
            Err(err) => {
                if kernel_accepted {
                    hub.abandon_after_accept(sid, err.code, &err.message);
                } else {
                    hub.remove(sid);
                }
                self.maybe_grant_outbound_unwind_grace();
                return Err(err);
            }
        };
        release_reply_handles(host, release_handle, &value.handles);
        if value.code != status::OK {
            hub.remove(sid);
            self.maybe_grant_outbound_unwind_grace();
            return Err(into_error(HostValue {
                handles: Vec::new(),
                ..value
            }));
        }
        let Some(params) = ZStreamParams::from_le_bytes(&value.payload) else {
            hub.abandon_after_accept(sid, status::INTERNAL, "内核返回的流参数长度不是 8 字节");
            return Err(host_error(
                status::INTERNAL,
                "内核返回的流参数长度不是 8 字节",
                false,
            ));
        };
        slot.set_params(params);
        Ok(sid)
    }

    async fn stream_read(&mut self, sid: u64) -> Result<Frame, Error> {
        let slot = lookup_slot(self, sid)?;
        slot.accept_ok();
        let shutdown = self.shutdown_flag();
        let call_stop = self.call_stop_flag();
        let inbound_deadline = self.inbound_scope().deadline;
        let res = loop {
            if call_is_stopped(&shutdown, &call_stop) {
                break Err(cancelled());
            }
            if self.is_deadline_expired() || inbound_deadline_reached(inbound_deadline) {
                self.mark_inbound_deadline_expired();
                break Err(deadline_exceeded());
            }
            if let Some(frame) = slot.pop() {
                if call_is_stopped(&shutdown, &call_stop) {
                    if slot.unpop(frame) {
                        self.stream_hub().grant_peer(sid, 1);
                    }
                    break Err(cancelled());
                }
                if self.is_deadline_expired() || inbound_deadline_reached(inbound_deadline) {
                    self.mark_inbound_deadline_expired();
                    if slot.unpop(frame) {
                        self.stream_hub().grant_peer(sid, 1);
                    }
                    break Err(deadline_exceeded());
                }
                break deliver_frame(self, sid, frame);
            }
            tokio::select! {
                biased;
                () = until_stopped(Arc::clone(&shutdown), Arc::clone(&call_stop)) => {
                    break Err(cancelled());
                }
                () = wait_opt_deadline(inbound_deadline) => {
                    self.mark_inbound_deadline_expired();
                    break Err(deadline_exceeded());
                }
                () = slot.wait_readable() => {}
            }
        };
        match &res {
            Ok(Frame::Failed(err)) | Err(err) => {
                self.maybe_grant_stream_unwind_grace(
                    sid,
                    matches!(err.code, status::CANCELLED | status::DEADLINE_EXCEEDED),
                );
            }
            _ => {}
        }
        res
    }

    async fn stream_write(&mut self, sid: u64, frame: Frame) -> Result<(), Error> {
        let slot = lookup_slot(self, sid)?;
        slot.accept_ok();
        let shutdown = self.shutdown_flag();
        let call_stop = self.call_stop_flag();
        let inbound_deadline = self.inbound_scope().deadline;
        if call_is_stopped(&shutdown, &call_stop) {
            self.maybe_grant_stream_unwind_grace(sid, false);
            return Err(cancelled());
        }
        if self.is_deadline_expired() || inbound_deadline_reached(inbound_deadline) {
            self.mark_inbound_deadline_expired();
            self.maybe_grant_stream_unwind_grace(sid, false);
            return Err(deadline_exceeded());
        }
        let res = match frame {
            Frame::Data(data) => {
                write_data(
                    self,
                    &slot,
                    sid,
                    &data,
                    &shutdown,
                    &call_stop,
                    inbound_deadline,
                )
                .await
            }
            Frame::End => write_end(self, &slot, sid, &shutdown, &call_stop),
            Frame::Failed(err) => write_failed(self, &slot, sid, &err, &shutdown, &call_stop),
        };
        if let Err(err) = &res {
            self.maybe_grant_stream_unwind_grace(
                sid,
                matches!(err.code, status::CANCELLED | status::DEADLINE_EXCEEDED),
            );
        }
        res
    }

    async fn stream_cancel(&mut self, sid: u64) {
        // 调用级 `cancel` 仍返回 code 7。这里是 guest 主动取消一条流，
        // 与 SDK 的 `StreamSender::fail` 一样通知内核。
        self.stream_hub().guest_cancel(sid);
    }

    async fn log(&mut self, level: u8, message: String) {
        if let Ok(table) = open_table(self) {
            if let Ok(log) = read_field::<unsafe extern "C" fn(*mut c_void, u32, ZBytes)>(
                table.ptr,
                table.size,
                offset_of!(ZHostApi, log),
            ) {
                let bytes = ZBytes::borrowed(message.as_bytes());
                unsafe { log(table.host.0, u32::from(level), bytes) };
            }
        }
        self.block_if_hold(&message).await;
    }
}

fn lookup_slot(state: &State, sid: u64) -> Result<Arc<StreamSlot>, Error> {
    state
        .stream_hub()
        .get(sid)
        .ok_or_else(|| host_error(status::NOT_FOUND, "流不存在", false))
}

fn deliver_frame(state: &State, sid: u64, frame: InFrame) -> Result<Frame, Error> {
    match frame {
        InFrame::Data(data) => {
            state.stream_hub().grant_peer(sid, 1);
            Ok(Frame::Data(data))
        }
        InFrame::End => Ok(Frame::End),
        InFrame::Failed {
            code,
            retryable,
            message,
        } => Ok(Frame::Failed(Error {
            code,
            message,
            details: None,
            retryable,
        })),
    }
}

fn emit_error(err: crate::streams::EmitFail) -> Error {
    match err {
        crate::streams::EmitFail::Missing => not_wired(),
        crate::streams::EmitFail::TooOld => abi_too_old(),
    }
}

fn fault_error(fault: crate::streams::StreamFault) -> Error {
    host_error(fault.code, fault.message, fault.retryable)
}

async fn write_data(
    state: &mut State,
    slot: &StreamSlot,
    sid: u64,
    data: &[u8],
    shutdown: &Arc<AtomicBool>,
    call_stop: &Arc<AtomicBool>,
    inbound_deadline: Option<tokio::time::Instant>,
) -> Result<(), Error> {
    let max = slot.max_frame();
    if data.len() > max {
        return Err(host_error(
            status::INVALID_ARGUMENT,
            format!("帧大小 {} 字节超过上限 {max} 字节", data.len()),
            false,
        ));
    }
    loop {
        if call_is_stopped(shutdown, call_stop) {
            return Err(cancelled());
        }
        if state.is_deadline_expired() || inbound_deadline_reached(inbound_deadline) {
            state.mark_inbound_deadline_expired();
            return Err(deadline_exceeded());
        }
        if let Some(fault) = slot.writer_fault() {
            return Err(fault_error(fault));
        }
        tokio::select! {
            biased;
            () = until_stopped(Arc::clone(shutdown), Arc::clone(call_stop)) => {
                return Err(cancelled());
            }
            () = wait_opt_deadline(inbound_deadline) => {
                state.mark_inbound_deadline_expired();
                return Err(deadline_exceeded());
            }
            () = slot.wait_failed() => {
                if let Some(fault) = slot.writer_fault() {
                    return Err(fault_error(fault));
                }
            }
            permit = slot.credit().acquire() => {
                let permit = permit.map_err(|_| host_error(status::CANCELLED, "流已经关闭", false))?;
                if call_is_stopped(shutdown, call_stop) {
                    drop(permit);
                    return Err(cancelled());
                }
                if state.is_deadline_expired() || inbound_deadline_reached(inbound_deadline) {
                    drop(permit);
                    state.mark_inbound_deadline_expired();
                    return Err(deadline_exceeded());
                }
                if let Some(fault) = slot.writer_fault() {
                    drop(permit);
                    return Err(fault_error(fault));
                }
                permit.forget();
                if call_is_stopped(shutdown, call_stop) {
                    slot.add_credit(1);
                    return Err(cancelled());
                }
                if state.is_deadline_expired() || inbound_deadline_reached(inbound_deadline) {
                    slot.add_credit(1);
                    state.mark_inbound_deadline_expired();
                    return Err(deadline_exceeded());
                }
                // 内核没收到这帧，窗口不能少 1。
                return match state.stream_hub().send_data(sid, data) {
                    Ok(()) => Ok(()),
                    Err(err) => {
                        slot.add_credit(1);
                        Err(emit_error(err))
                    }
                };
            }
        }
    }
}

fn write_end(
    state: &State,
    slot: &StreamSlot,
    sid: u64,
    shutdown: &AtomicBool,
    call_stop: &AtomicBool,
) -> Result<(), Error> {
    if call_is_stopped(shutdown, call_stop) {
        return Err(cancelled());
    }
    if !slot.begin_terminal() {
        return Err(host_error(
            status::INVALID_ARGUMENT,
            "这个方向已经发送过终止帧",
            false,
        ));
    }
    state.stream_hub().send_end(sid);
    Ok(())
}

fn write_failed(
    state: &State,
    slot: &StreamSlot,
    sid: u64,
    err: &Error,
    shutdown: &AtomicBool,
    call_stop: &AtomicBool,
) -> Result<(), Error> {
    if call_is_stopped(shutdown, call_stop) {
        return Err(cancelled());
    }
    if !slot.begin_terminal() {
        return Err(host_error(
            status::INVALID_ARGUMENT,
            "这个方向已经发送过终止帧",
            false,
        ));
    }
    state.stream_hub().send_error(
        sid,
        err.code,
        err.retryable,
        err.code == status::PLUGIN_FAULT,
        &err.message,
    );
    slot.fail_writers(err.code, err.retryable, err.message.clone());
    Ok(())
}

fn invoke_reply(value: HostValue) -> Result<Reply, Error> {
    if value.code != status::OK {
        return Err(into_error(value));
    }
    let handles = decode_u64s(&value.handles)?;
    Ok(Reply {
        payload: value.payload,
        codec: codec_from_u8(value.codec),
        handles,
    })
}

#[cfg(test)]
mod tests {
    use zpf_abi::codec;

    use super::*;

    struct Rec(Mutex<Vec<u64>>);

    unsafe extern "C" fn record(host: *mut c_void, id: u64) -> ZResult {
        let rec = unsafe { &*host.cast::<Rec>() };
        rec.0.lock().unwrap_or_else(|err| err.into_inner()).push(id);
        ZResult::ok(ZBytes::EMPTY, codec::RAW)
    }

    /// 完成回调已经把应答放进票里，相当于 `rx` 先于取消分支就绪。
    fn arrived(host: *mut c_void) -> Arc<InvokeTicket> {
        let (tx, _rx) = oneshot::channel::<()>();
        let ticket = Arc::new(InvokeTicket {
            inner: Mutex::new(TicketInner {
                value: None,
                wake: Some(tx),
            }),
            host: HostCtx(host),
            release_handle: record,
            _call_id_guard: None,
        });
        deliver(
            &ticket,
            HostValue {
                code: status::OK,
                retryable: false,
                codec: codec::RAW,
                payload: b"pong".to_vec(),
                details: Vec::new(),
                handles: 77u64.to_le_bytes().to_vec(),
            },
        );
        ticket
    }

    fn recorded(rec: &Rec) -> Vec<u64> {
        rec.0.lock().unwrap_or_else(|err| err.into_inner()).clone()
    }

    #[test]
    fn 标记已置位时已到达的应答句柄留在票里() {
        let rec = Rec(Mutex::new(Vec::new()));
        let ticket = arrived(std::ptr::from_ref(&rec).cast_mut().cast());
        let shutdown = AtomicBool::new(false);
        let call_stop = AtomicBool::new(true);

        let err = take_or_cancel(&ticket, &shutdown, &call_stop).expect_err("应该取消");
        assert_eq!(err.code, status::CANCELLED);
        assert!(
            lock_ticket(&ticket.inner).value.is_some(),
            "句柄必须留在票里，不能交给 guest"
        );
        drop(ticket);
        assert_eq!(recorded(&rec), vec![77]);
    }

    #[test]
    fn 标记未置位时把已到达的应答句柄交给_guest() {
        let rec = Rec(Mutex::new(Vec::new()));
        let ticket = arrived(std::ptr::from_ref(&rec).cast_mut().cast());
        let shutdown = AtomicBool::new(false);
        let call_stop = AtomicBool::new(false);

        let reply = take_or_cancel(&ticket, &shutdown, &call_stop).expect("应该成功");
        assert_eq!(reply.handles, vec![77]);
        drop(ticket);
        assert!(
            recorded(&rec).is_empty(),
            "交给 guest 的句柄不能再 release_handle"
        );
    }
}
