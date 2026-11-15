//! C ABI（`ZCall` / `ZResult` / `ZHostApi`）与 `zpf:guest@1` 类型之间的编解码及校验。

use std::mem::offset_of;

use zpf_abi::{codec, handle, status, HandleList, StrList, ZBytes, ZCall, ZHostApi, ZResult};

use crate::bindings::zpf::guest::types::{self, Call, Codec, Metadata};
use crate::state::{HostSlot, InboundScope};

/// 装入 wasm 组件失败时的结构化错误。
#[doc(hidden)]
pub struct OpenError {
    pub status: u32,
    pub message: String,
}

impl OpenError {
    pub(crate) fn new(status: u32, message: impl Into<String>) -> Self {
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

impl std::fmt::Debug for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

pub(crate) struct GuestOk {
    pub(crate) payload: Vec<u8>,
    pub(crate) codec: u8,
    pub(crate) handles: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestFail {
    pub code: u32,
    pub retryable: bool,
    pub fatal: bool,
    pub message: String,
    pub details: Option<Vec<u8>>,
}

impl std::fmt::Display for GuestFail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "GuestFail(code={}, retryable={}, fatal={}): {}",
            self.code, self.retryable, self.fatal, self.message
        )
    }
}

impl std::error::Error for GuestFail {}

impl GuestFail {
    pub(crate) fn new(code: u32, retryable: bool, message: impl Into<String>) -> Self {
        Self {
            code,
            retryable,
            fatal: code == status::PLUGIN_FAULT,
            message: message.into(),
            details: None,
        }
    }

    pub(crate) fn from_guest_error(err: types::Error) -> Self {
        Self {
            code: err.code,
            retryable: err.retryable,
            fatal: err.code == status::PLUGIN_FAULT,
            message: err.message,
            details: err.details,
        }
    }

    /// 仅用于已经成功换好实例的普通 guest trap（置 `ZResult._pad[0] = 1`）。
    pub(crate) fn non_fatal_plugin_fault(message: impl Into<String>) -> Self {
        Self {
            code: status::PLUGIN_FAULT,
            retryable: true,
            fatal: false,
            message: message.into(),
            details: None,
        }
    }

    pub(crate) fn to_zresult(&self) -> ZResult {
        let mut result = ZResult::err(
            self.code,
            self.retryable,
            ZBytes::borrowed(self.message.as_bytes()),
        );
        if let Some(details) = self.details.as_deref().filter(|d| !d.is_empty()) {
            result.details = ZBytes::borrowed(details);
        }
        if self.code == status::PLUGIN_FAULT && !self.fatal {
            result._pad[0] = 1;
        }
        result
    }
}

/// 测试看到的一次 guest 调用结果。失败时 `payload` 是错误消息。
#[doc(hidden)]
pub struct GuestOutcome {
    pub code: u32,
    pub retryable: bool,
    pub fatal: bool,
    pub codec: u8,
    pub payload: Vec<u8>,
    pub details: Option<Vec<u8>>,
    pub handles: Vec<u64>,
}

impl GuestOutcome {
    pub(crate) fn success(payload: Vec<u8>, codec: u8, handles: Vec<u64>) -> Self {
        Self {
            code: status::OK,
            retryable: false,
            fatal: false,
            codec,
            payload,
            details: None,
            handles,
        }
    }

    pub(crate) fn from_fail(err: GuestFail) -> Self {
        Self {
            code: err.code,
            retryable: err.retryable,
            fatal: err.code == status::PLUGIN_FAULT && err.fatal,
            codec: codec::RAW,
            payload: err.message.into_bytes(),
            details: err.details.filter(|d| !d.is_empty()),
            handles: Vec::new(),
        }
    }
}

/// 测试直接填进 `ZCall` 的入站字段。字节串按 ABI 编码，不在这里再解释。
#[doc(hidden)]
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

pub(crate) struct OwnedCall {
    pub(crate) id: u64,
    pub(crate) object_id: u64,
    pub(crate) method: String,
    pub(crate) payload: Vec<u8>,
    pub(crate) codec: u8,
    pub(crate) caller: String,
    pub(crate) origin_raw: Vec<u8>,
    pub(crate) origin: Vec<String>,
    pub(crate) traceparent: Option<String>,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) handles: Vec<u64>,
    pub(crate) deadline_ms: u64,
    pub(crate) deadline: Option<tokio::time::Instant>,
}

/// 应答句柄必须全是 own。出现借用位就当成插件故障，释放同批未置借用位的合法 own 句柄，并且不把这张表交回内核。
pub(crate) fn classify_reply(reply: types::Reply, host: HostSlot) -> Result<GuestOk, GuestFail> {
    if reply
        .handles
        .iter()
        .any(|item| item & handle::BORROW_FLAG != 0)
    {
        crate::host_impl::release_handles_via_slot(host, &reply.handles);
        return Err(GuestFail::new(
            status::PLUGIN_FAULT,
            true,
            "应答句柄不允许置位借用标志",
        ));
    }
    Ok(GuestOk {
        payload: reply.payload,
        codec: codec_to_u8(reply.codec),
        handles: reply.handles,
    })
}

pub(crate) fn map_empty(
    result: wasmtime::Result<Result<(), types::Error>>,
) -> Result<(), GuestFail> {
    match result {
        Ok(Ok(())) => Ok(()),
        Ok(Err(err)) => Err(GuestFail::from_guest_error(err)),
        Err(err) => Err(GuestFail::new(
            status::PLUGIN_FAULT,
            true,
            format!("组件陷阱: {err}"),
        )),
    }
}

pub(crate) fn guest_zresult(code: u32, retryable: bool, message: &str) -> ZResult {
    ZResult::err(code, retryable, ZBytes::borrowed(message.as_bytes()))
}

pub(crate) fn inbound_call(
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

pub(crate) fn codec_from_u8(value: u8) -> Codec {
    match value {
        codec::CBOR => Codec::Cbor,
        codec::JSON => Codec::Json,
        _ => Codec::Raw,
    }
}

pub(crate) fn codec_to_u8(value: Codec) -> u8 {
    match value {
        Codec::Cbor => codec::CBOR,
        Codec::Json => codec::JSON,
        Codec::Raw => codec::RAW,
    }
}

pub(crate) fn short_fingerprint(fingerprint: &str) -> &str {
    let key = fingerprint.strip_prefix("ed25519:").unwrap_or(fingerprint);
    key.get(..8).unwrap_or(key)
}

/// 从 `ZHostApi.plugin_id`（格式 `名称@版本#短指纹`）读取本实例三元组。
pub(crate) fn read_plugin_ident(slot: HostSlot) -> Option<(String, String, String)> {
    let ptr = slot.get();
    if ptr.is_null() {
        return None;
    }
    // SAFETY: 非空宿主函数表由宿主保证在实例存活期间有效，且开头至少包含 `size: usize`。
    let size = unsafe { ptr.cast::<usize>().read() };
    let offset = offset_of!(ZHostApi, plugin_id);
    if size < offset + std::mem::size_of::<ZBytes>() {
        return None;
    }
    // SAFETY: `size` 已覆盖 `plugin_id` 字段；该 `ZBytes` 由宿主借用并在实例存活期间有效，不能调用 `release`。
    let raw = unsafe { ptr.byte_add(offset).cast::<ZBytes>().read() };
    if raw.len == 0 || raw.ptr.is_null() {
        return None;
    }
    // SAFETY: `raw.ptr` 非空，且在函数表存活期间指向 `raw.len` 字节的有效只读内存。
    let slice = unsafe { std::slice::from_raw_parts(raw.ptr, raw.len) };
    let text = std::str::from_utf8(slice).ok()?;
    let (head, short_fp) = text.rsplit_once('#')?;
    let (name, version) = head.split_once('@')?;
    if name.is_empty() || version.is_empty() || short_fp.is_empty() {
        return None;
    }
    Some((name.to_string(), version.to_string(), short_fp.to_string()))
}

pub(crate) fn take_inbound(call: &mut ZCall, host: HostSlot) -> Result<OwnedCall, String> {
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
        if !origin.len().is_multiple_of(3) {
            return Err("origin 的项数必须是 3 的倍数".into());
        }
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

pub(crate) fn guest_call_and_scope(owned: OwnedCall) -> (Call, InboundScope) {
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

pub(crate) fn encode_handles(ids: &[u64]) -> Vec<u8> {
    ids.iter().copied().flat_map(u64::to_le_bytes).collect()
}

pub(crate) fn release_zcall(call: &mut ZCall) {
    // SAFETY: 调用方已将 `ZCall` 内各缓冲的所有权交给此处释放。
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

pub(crate) fn copy_bytes(bytes: &ZBytes) -> Vec<u8> {
    if bytes.len == 0 || bytes.ptr.is_null() {
        Vec::new()
    } else {
        // SAFETY: len > 0 且 ptr 非空时，在 release 之前指向 len 字节有效内存。
        unsafe { std::slice::from_raw_parts(bytes.ptr, bytes.len).to_vec() }
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::c_void;
    use std::mem::size_of;

    use zpf_abi::{
        codec, status, ZBytes, ZCall, ZCompletion, ZFrame, ZHostApi, ZLoaderVTable, ZResult,
    };

    use super::*;

    unsafe extern "C" fn stub_reg(_: *mut c_void, mut a: ZBytes, mut b: ZBytes) -> ZResult {
        unsafe {
            a.release();
            b.release();
        }
        ZResult::err(status::INTERNAL, false, ZBytes::EMPTY)
    }
    unsafe extern "C" fn stub_u64(_: *mut c_void, _: u64) -> ZResult {
        ZResult::err(status::INTERNAL, false, ZBytes::EMPTY)
    }
    unsafe extern "C" fn stub_lookup(
        _: *mut c_void,
        mut a: ZBytes,
        mut b: ZBytes,
        _: u8,
    ) -> ZResult {
        unsafe {
            a.release();
            b.release();
        }
        ZResult::err(status::INTERNAL, false, ZBytes::EMPTY)
    }
    unsafe extern "C" fn stub_invoke(_: *mut c_void, _: u64, mut call: ZCall, done: ZCompletion) {
        release_zcall(&mut call);
        unsafe {
            (done.complete)(done.ctx, ZResult::ok(ZBytes::EMPTY, codec::RAW));
        }
    }
    unsafe extern "C" fn stub_cancel(_: *mut c_void, _: u64) {}
    unsafe extern "C" fn stub_open(
        _: *mut c_void,
        _: u64,
        mut call: ZCall,
        _: u64,
        done: ZCompletion,
    ) {
        release_zcall(&mut call);
        unsafe {
            (done.complete)(done.ctx, ZResult::ok(ZBytes::EMPTY, codec::RAW));
        }
    }
    unsafe extern "C" fn stub_frame(_: *mut c_void, _: u64, mut frame: ZFrame) {
        unsafe { frame.data.release() };
    }
    unsafe extern "C" fn stub_grant(_: *mut c_void, _: u64, _: u32) {}
    unsafe extern "C" fn stub_log(_: *mut c_void, _: u32, mut msg: ZBytes) {
        unsafe { msg.release() };
    }
    unsafe extern "C" fn stub_loader(
        _: *mut c_void,
        mut kind: ZBytes,
        _: *mut c_void,
        _: *const ZLoaderVTable,
    ) -> ZResult {
        unsafe { kind.release() };
        ZResult::ok(ZBytes::EMPTY, codec::RAW)
    }

    #[test]
    fn read_plugin_ident_defends_against_null_ptr_with_nonzero_len() {
        let api = ZHostApi {
            size: size_of::<ZHostApi>(),
            host: std::ptr::null_mut(),
            plugin_id: ZBytes {
                ptr: std::ptr::null(),
                len: 16,
                owner: std::ptr::null_mut(),
                release: None,
            },
            worker_threads: 0,
            _pad: 0,
            register: stub_reg,
            register_anonymous: stub_u64,
            lookup_one: stub_lookup,
            lookup_all: stub_reg,
            invoke: stub_invoke,
            cancel: stub_cancel,
            open_stream: stub_open,
            stream_frame: stub_frame,
            stream_grant: stub_grant,
            release_handle: stub_u64,
            log: stub_log,
            register_loader: stub_loader,
            unregister: stub_u64,
        };
        assert_eq!(read_plugin_ident(HostSlot::new(&api)), None);
    }

    #[test]
    fn guest_fail_preserves_error_details_and_borrows_nonempty_slice_in_zresult() {
        let fail_with_details = GuestFail::from_guest_error(types::Error {
            code: status::INVALID_ARGUMENT,
            message: "参数校验失败".into(),
            details: Some(vec![0xca, 0xfe, 0xba, 0xbe]),
            retryable: false,
        });
        assert_eq!(
            fail_with_details.details.as_deref(),
            Some(&[0xca, 0xfe, 0xba, 0xbe][..])
        );
        let mut zres = fail_with_details.to_zresult();
        assert_eq!(zres.code, status::INVALID_ARGUMENT);
        assert_eq!(copy_bytes(&zres.details), vec![0xca, 0xfe, 0xba, 0xbe]);
        assert!(
            zres.details.release.is_none(),
            "非空 details 应使用 ZBytes::borrowed"
        );
        unsafe {
            zres.payload.release();
            zres.details.release();
            zres.handles.release();
        }

        // map_empty 同样保留 guest 返回的 details
        let mapped_err = map_empty(Ok(Err(types::Error {
            code: status::PERMISSION_DENIED,
            message: "拒绝".into(),
            details: Some(b"extra-ctx".to_vec()),
            retryable: false,
        })))
        .expect_err("应映射为 GuestFail");
        assert_eq!(mapped_err.details.as_deref(), Some(&b"extra-ctx"[..]));

        // details 为空切片或 None 时，ZResult.details 保持 ZBytes::EMPTY
        for empty_case in [Some(Vec::new()), None] {
            let fail_empty = GuestFail::from_guest_error(types::Error {
                code: status::INTERNAL,
                message: "无详情".into(),
                details: empty_case.clone(),
                retryable: false,
            });
            assert_eq!(fail_empty.details, empty_case);
            let zempty = fail_empty.to_zresult();
            assert!(zempty.details.ptr.is_null() && zempty.details.len == 0);
        }
    }
}
