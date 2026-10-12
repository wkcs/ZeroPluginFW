//! 把 guest 的宿主导入接到 `ZHostApi`。
//!
//! 会挂起 fiber 的只有 `invoke`：在 wasmtime 的 async 宿主函数里 `.await`
//! `oneshot`，同时看着这次调用的取消标记。不要 `block_on` 当前运行时。
//! 流相关的导入留到下一步。

use std::ffi::c_void;
use std::mem::offset_of;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::oneshot;
use zpf_abi::{codec, status, ZBytes, ZCall, ZCompletion, ZHostApi, ZResult};

use crate::bindings::zpf::guest::host::Host;
use crate::bindings::zpf::guest::types::{Codec, Error, Frame, Metadata, Reply};
use crate::state::State;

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
struct HostCtx(*mut c_void);

// SAFETY: 指针在实例存活期间有效，内核允许在任意线程调用宿主函数。
unsafe impl Send for HostCtx {}

fn abi_too_old() -> Error {
    host_error(status::INCOMPATIBLE, "宿主 ABI 过旧", false)
}

fn covers(api: &ZHostApi, offset: usize) -> bool {
    api.size >= offset + std::mem::size_of::<usize>()
}

/// 非空且实例还活着时返回函数表。调用方只在这次同步借用里读函数指针。
fn api<'a>(state: &State) -> Result<&'a ZHostApi, Error> {
    let ptr = state.host_api();
    if ptr.is_null() {
        return Err(not_wired());
    }
    // SAFETY: 装入时保存的非空指针指向完整的 `ZHostApi`，实例存活期间有效。
    Ok(unsafe { &*ptr })
}

fn require<'a>(state: &State, offset: usize) -> Result<&'a ZHostApi, Error> {
    let table = api(state)?;
    if !covers(table, offset) {
        return Err(abi_too_old());
    }
    Ok(table)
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

fn encode_handles(ids: &[u64]) -> Vec<u8> {
    ids.iter().copied().flat_map(u64::to_le_bytes).collect()
}

fn codec_byte(value: Codec) -> u8 {
    match value {
        Codec::Cbor => codec::CBOR,
        Codec::Json => codec::JSON,
        Codec::Raw => codec::RAW,
    }
}

fn codec_from_byte(value: u8) -> Codec {
    match value {
        codec::CBOR => Codec::Cbor,
        codec::JSON => Codec::Json,
        _ => Codec::Raw,
    }
}

fn call_sync(
    state: &State,
    offset: usize,
    call: impl FnOnce(&ZHostApi) -> ZResult,
) -> Result<HostValue, Error> {
    let table = require(state, offset)?;
    Ok(take_result(call(table)))
}

/// 取消标记已经置位时立刻结束，否则每隔几毫秒再看一次。
async fn until_stopped(shutdown: Arc<AtomicBool>, call_stop: Arc<AtomicBool>) {
    loop {
        if shutdown.load(Ordering::SeqCst) || call_stop.load(Ordering::SeqCst) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

unsafe extern "C" fn complete_invoke(ctx: *mut c_void, result: ZResult) {
    // SAFETY: `ctx` 是下面 `Box<oneshot::Sender<_>>`，完成回调只触发一次。
    // 接收端已经丢掉时发送失败，缓冲仍然在 `take_result` 里释放。
    let tx = unsafe { Box::from_raw(ctx.cast::<oneshot::Sender<HostValue>>()) };
    let _ = tx.send(take_result(result));
}

impl Host for State {
    async fn register(
        &mut self,
        interface: String,
        attributes: Vec<(String, String)>,
    ) -> Result<u64, Error> {
        let attrs = encode_list(
            attributes
                .iter()
                .flat_map(|(key, value)| [key.as_bytes(), value.as_bytes()]),
        )?;
        let value = call_sync(self, offset_of!(ZHostApi, register), |api| unsafe {
            (api.register)(
                api.host,
                ZBytes::borrowed(interface.as_bytes()),
                ZBytes::borrowed(&attrs),
            )
        })?;
        expect_u64(value)
    }

    async fn register_anonymous(&mut self, token: u64) -> Result<u64, Error> {
        let value = call_sync(
            self,
            offset_of!(ZHostApi, register_anonymous),
            |api| unsafe { (api.register_anonymous)(api.host, token) },
        )?;
        expect_u64(value)
    }

    async fn unregister(&mut self, h: u64) -> Result<(), Error> {
        let value = call_sync(self, offset_of!(ZHostApi, unregister), |api| unsafe {
            (api.unregister)(api.host, h)
        })?;
        if value.code == status::OK {
            Ok(())
        } else {
            Err(into_error(value))
        }
    }

    async fn lookup_one(
        &mut self,
        interface_req: String,
        selector: Option<String>,
    ) -> Result<u64, Error> {
        let selector = selector.unwrap_or_default();
        let value = call_sync(self, offset_of!(ZHostApi, lookup_one), |api| unsafe {
            (api.lookup_one)(
                api.host,
                ZBytes::borrowed(interface_req.as_bytes()),
                ZBytes::borrowed(selector.as_bytes()),
                0,
            )
        })?;
        expect_u64(value)
    }

    async fn lookup_all(
        &mut self,
        interface_req: String,
        selector: Option<String>,
    ) -> Result<Vec<u64>, Error> {
        let selector = selector.unwrap_or_default();
        let value = call_sync(self, offset_of!(ZHostApi, lookup_all), |api| unsafe {
            (api.lookup_all)(
                api.host,
                ZBytes::borrowed(interface_req.as_bytes()),
                ZBytes::borrowed(selector.as_bytes()),
            )
        })?;
        if value.code != status::OK {
            return Err(into_error(value));
        }
        decode_u64s(&value.payload)
    }

    async fn release(&mut self, h: u64) {
        let Ok(table) = require(self, offset_of!(ZHostApi, release_handle)) else {
            return;
        };
        let release = table.release_handle;
        let host = table.host;
        let result = unsafe { release(host, h) };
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
        let (invoke_fn, cancel_fn, host) = {
            let table = require(self, offset_of!(ZHostApi, invoke))?;
            if !covers(table, offset_of!(ZHostApi, cancel)) {
                return Err(abi_too_old());
            }
            (table.invoke, table.cancel, HostCtx(table.host))
        };
        let shutdown = self.shutdown_flag();
        let call_stop = self.call_stop_flag();

        let (tx, rx) = oneshot::channel();
        let done = ZCompletion {
            ctx: Box::into_raw(Box::new(tx)).cast(),
            complete: complete_invoke,
        };
        let trace = meta
            .as_ref()
            .and_then(|item| item.traceparent.clone())
            .unwrap_or_default();
        let deadline_ms = meta.as_ref().and_then(|item| item.deadline_ms).unwrap_or(0);
        let header_bytes = encode_list(meta.iter().flat_map(|item| {
            item.headers
                .iter()
                .flat_map(|(key, value)| [key.as_bytes(), value.as_bytes()])
        }))?;
        let handle_bytes = encode_handles(&handles);
        let call = ZCall {
            call_id: id,
            method: ZBytes::borrowed(method.as_bytes()),
            payload: ZBytes::borrowed(&payload),
            codec: codec_byte(codec),
            _pad: [0; 7],
            // caller 与 origin 留空，由内核填写。
            caller: ZBytes::EMPTY,
            origin: ZBytes::EMPTY,
            traceparent: ZBytes::borrowed(trace.as_bytes()),
            headers: ZBytes::borrowed(&header_bytes),
            handles: ZBytes::borrowed(&handle_bytes),
            deadline_ms,
            object_id: 0,
        };
        // 内核在这次调用返回前复制借用的缓冲。完成发生在之后，用 oneshot 等。
        unsafe { invoke_fn(host.0, target, call, done) };

        tokio::select! {
            biased;
            () = until_stopped(Arc::clone(&shutdown), Arc::clone(&call_stop)) => {
                unsafe { cancel_fn(host.0, id) };
                Err(host_error(status::CANCELLED, "调用被取消", false))
            }
            outcome = rx => match outcome {
                Ok(value) => invoke_reply(value),
                Err(_) => Err(host_error(
                    status::INTERNAL,
                    "完成回调在交出结果之前被丢弃",
                    false,
                )),
            },
        }
    }

    async fn cancel(&mut self, id: u64) {
        let Ok(table) = require(self, offset_of!(ZHostApi, cancel)) else {
            return;
        };
        let cancel = table.cancel;
        let host = table.host;
        unsafe { cancel(host, id) };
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
        let _ = (target, id, method, payload, codec, meta);
        Err(not_wired())
    }

    async fn stream_read(&mut self, sid: u64) -> Result<Frame, Error> {
        let _ = sid;
        Err(not_wired())
    }

    async fn stream_write(&mut self, sid: u64, frame: Frame) -> Result<(), Error> {
        let _ = (sid, frame);
        Err(not_wired())
    }

    async fn stream_cancel(&mut self, sid: u64) {
        let _ = sid;
    }

    async fn log(&mut self, level: u8, message: String) {
        if let Ok(table) = require(self, offset_of!(ZHostApi, log)) {
            let log = table.log;
            let host = table.host;
            let bytes = ZBytes::borrowed(message.as_bytes());
            unsafe { log(host, u32::from(level), bytes) };
        }
        self.block_if_hold(&message).await;
    }
}

fn invoke_reply(value: HostValue) -> Result<Reply, Error> {
    if value.code != status::OK {
        return Err(into_error(value));
    }
    let handles = decode_u64s(&value.handles)?;
    Ok(Reply {
        payload: value.payload,
        codec: codec_from_byte(value.codec),
        handles,
    })
}
