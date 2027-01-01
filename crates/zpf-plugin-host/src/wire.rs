//! C ABI（`ZBytes`、`ZCall`、`ZResult`、`ZFrame`）与 ZPP 消息结构体的无损双向转换。

use std::ffi::c_void;
use std::sync::{Mutex, MutexGuard, PoisonError};

use bytes::Bytes;
use zpf_abi::{
    codec, frame_kind, handle, status, HandleList, StrList, ZBytes, ZCall, ZFrame, ZResult,
    ZStreamParams,
};
use zpf_zpp::messages::{
    EmptyObject, HostInvokeParams, InvokeParams, InvokeResult, StreamFrameKind, StreamFrameParams,
    StreamOpenParams, StreamOpenResult, ZppMeta,
};
use zpf_zpp::{ConnectionError, ProtocolError, RpcError, RpcErrorData, ZppBytes};

/// 忽略锁中毒获取互斥锁（仅保护轻量级内部表，不在持锁期间运行插件代码）。
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// 将 `Bytes` 包装为带所有权的 `ZBytes`，转移给插件后由 `release_owned` 释放。
pub(crate) fn owned_bytes(bytes: Bytes) -> ZBytes {
    if bytes.is_empty() {
        return ZBytes::EMPTY;
    }
    let boxed = Box::new(bytes);
    ZBytes {
        ptr: boxed.as_ptr(),
        len: boxed.len(),
        owner: Box::into_raw(boxed).cast::<c_void>(),
        release: Some(release_owned),
    }
}

/// 将字符串复制为带所有权的 `ZBytes`。
pub(crate) fn owned_string(text: &str) -> ZBytes {
    owned_bytes(Bytes::copy_from_slice(text.as_bytes()))
}

unsafe extern "C" fn release_owned(owner: *mut c_void) {
    // SAFETY: `owner` 来自 `owned_bytes` 中的 `Box::into_raw(Box<Bytes>)`，且 `ZBytes::release` 保证幂等单次释放。
    drop(unsafe { Box::from_raw(owner.cast::<Bytes>()) });
}

/// 复制借用或带所有权的 `ZBytes` 内容（不释放）。
///
/// # Safety
///
/// 调用方保证 `bytes` 在本次读取期间有效。
pub(crate) unsafe fn copy_zbytes(bytes: &ZBytes) -> Bytes {
    Bytes::copy_from_slice(unsafe { bytes.as_slice() })
}

/// 编码字符串列表（4 字节小端长度前缀拼接，与 `StrList` 配对）。
pub(crate) fn encode_str_list<'a>(items: impl IntoIterator<Item = &'a [u8]>) -> Bytes {
    let mut out = Vec::new();
    for item in items {
        out.extend_from_slice(&(item.len() as u32).to_le_bytes());
        out.extend_from_slice(item);
    }
    Bytes::from(out)
}

/// 解码字符串列表为 UTF-8 字符串数组。
pub(crate) fn decode_str_list(bytes: &[u8], what: &str) -> Result<Vec<String>, RpcError> {
    StrList::new(bytes)
        .map(|item| {
            let raw = item.map_err(|e| {
                RpcError::new(
                    status::INVALID_ARGUMENT,
                    format!("{what} 字符串列表编码损坏: {e:?}"),
                )
            })?;
            std::str::from_utf8(raw).map(str::to_owned).map_err(|_| {
                RpcError::new(status::INVALID_ARGUMENT, format!("{what} 非有效 UTF-8"))
            })
        })
        .collect()
}

/// 解码键值成对字符串列表（如 `attrs`、`headers`）。
pub(crate) fn decode_kv_list(bytes: &[u8], what: &str) -> Result<Vec<(String, String)>, RpcError> {
    let items = decode_str_list(bytes, what)?;
    if !items.len().is_multiple_of(2) {
        return Err(RpcError::new(
            status::INVALID_ARGUMENT,
            format!("{what} 项数必须为偶数（键值成对）"),
        ));
    }
    let mut out = Vec::with_capacity(items.len() / 2);
    let mut iter = items.into_iter();
    while let (Some(k), Some(v)) = (iter.next(), iter.next()) {
        out.push((k, v));
    }
    Ok(out)
}

/// 编码 `u64` 句柄数组（小端 8 字节序列，原样保留最高位 `BORROW_FLAG`）。
pub(crate) fn encode_handles(handles: &[u64]) -> Bytes {
    let mut out = Vec::with_capacity(handles.len() * 8);
    for &h in handles {
        out.extend_from_slice(&h.to_le_bytes());
    }
    Bytes::from(out)
}

/// 解码请求句柄数组（保留 `BORROW_FLAG` 原样返回 `u64`）。
pub(crate) fn decode_request_handles(bytes: &[u8]) -> Result<Vec<u64>, RpcError> {
    HandleList::new(bytes)
        .map(|item| match item {
            Ok((id, true)) => Ok(id | handle::BORROW_FLAG),
            Ok((id, false)) => Ok(id),
            Err(_) => Err(RpcError::new(
                status::INVALID_ARGUMENT,
                "handles 字节长度不是 8 的倍数",
            )),
        })
        .collect()
}

/// 解码应答句柄数组（全部必须是 `own`，出现 `BORROW_FLAG` 或截断视为 `PLUGIN_FAULT`）。
pub(crate) fn decode_reply_handles(bytes: &[u8]) -> Result<Vec<u64>, RpcError> {
    HandleList::new(bytes)
        .map(|item| match item {
            Ok((id, false)) => Ok(id),
            Ok((id, true)) => Err(RpcError::new(
                status::PLUGIN_FAULT,
                format!("插件应答句柄 {id} 非法置位了 borrow 标志"),
            )
            .with_data(false, None, Some(true))),
            Err(_) => Err(RpcError::new(
                status::PLUGIN_FAULT,
                "插件应答 handles 字节长度不是 8 的倍数",
            )
            .with_data(false, None, Some(true))),
        })
        .collect()
}

/// 已接管并释放了底层 `ZBytes` 的安全 `ZResult` 副本。
#[derive(Debug, Clone)]
pub(crate) struct OwnedZResult {
    pub code: u32,
    pub retryable: bool,
    pub codec: u8,
    pub pad0: u8,
    pub payload: Bytes,
    pub details: Bytes,
    pub handles: Bytes,
}

impl OwnedZResult {
    /// 从按值交来的 `ZResult` 复制全部缓冲并立即释放原 `ZBytes`。
    pub fn from_raw(mut raw: ZResult) -> Self {
        let (payload, details, handles) = unsafe {
            let p = copy_zbytes(&raw.payload);
            let d = copy_zbytes(&raw.details);
            let h = copy_zbytes(&raw.handles);
            raw.payload.release();
            raw.details.release();
            raw.handles.release();
            (p, d, h)
        };
        Self {
            code: raw.code,
            retryable: raw.retryable != 0,
            codec: raw.codec,
            pad0: raw._pad[0],
            payload,
            details,
            handles,
        }
    }

    fn into_rpc_err(self) -> RpcError {
        let raw_code = self.code;
        let code = if (1..=10).contains(&raw_code) {
            raw_code
        } else {
            status::INTERNAL
        };
        let message = if (1..=10).contains(&raw_code) {
            String::from_utf8_lossy(&self.payload).into_owned()
        } else {
            format!(
                "插件返回未知状态码 {raw_code}: {}",
                String::from_utf8_lossy(&self.payload)
            )
        };
        let details = (!self.details.is_empty()).then_some(ZppBytes(self.details));
        let fatal = if code == status::PLUGIN_FAULT {
            Some(self.pad0 != 1)
        } else {
            None
        };
        RpcError {
            code,
            message,
            data: Some(RpcErrorData {
                retryable: self.retryable,
                details,
                fatal,
            }),
        }
    }

    /// 转换为生命周期操作（`init`/`start`/`stop`）的空成功对象或 `RpcError`。
    pub fn into_empty(self) -> Result<EmptyObject, RpcError> {
        if self.code == status::OK {
            Ok(EmptyObject {})
        } else {
            Err(self.into_rpc_err())
        }
    }

    /// 转换为 `plugin/invoke` 应答。
    pub fn into_invoke_result(self) -> Result<InvokeResult, RpcError> {
        if self.code != status::OK {
            return Err(self.into_rpc_err());
        }
        let handles = decode_reply_handles(&self.handles)?;
        Ok(InvokeResult {
            payload: ZppBytes(self.payload),
            codec: self.codec,
            handles,
        })
    }

    /// 转换为入站 `stream/open` 应答（若插件像 `zpf-sdk` 那样返回空 payload，使用默认协商参数）。
    pub fn into_stream_open_result(
        self,
        default_credit: u32,
        default_max_frame: u32,
    ) -> Result<StreamOpenResult, RpcError> {
        if self.code != status::OK {
            return Err(self.into_rpc_err());
        }
        if self.payload.is_empty() {
            return Ok(StreamOpenResult {
                initial_credit: default_credit,
                max_frame_size: default_max_frame,
            });
        }
        let Some(p) = ZStreamParams::from_le_bytes(&self.payload) else {
            return Err(RpcError::new(
                status::PLUGIN_FAULT,
                format!(
                    "插件 stream_open 返回了非法长度 {} 的参数字节",
                    self.payload.len()
                ),
            )
            .with_data(false, None, Some(true)));
        };
        Ok(StreamOpenResult {
            initial_credit: p.initial_credit,
            max_frame_size: p.max_frame_size,
        })
    }
}

/// 将 `RpcError` 转换为交还插件的 `ZResult`。
pub(crate) fn rpc_err_to_zresult(err: &RpcError) -> ZResult {
    let code = if (1..=10).contains(&err.code) {
        err.code
    } else {
        status::INTERNAL
    };
    let retryable = err.data.as_ref().is_some_and(|d| d.retryable);
    let mut res = ZResult::err(code, retryable, owned_string(&err.message));
    if code == status::PLUGIN_FAULT && err.data.as_ref().and_then(|d| d.fatal) == Some(false) {
        res._pad[0] = 1;
    }
    if let Some(details) = err.data.as_ref().and_then(|d| d.details.as_ref()) {
        res.details = owned_bytes(details.0.clone());
    }
    res
}

/// 将 `ConnectionError` 转换为交还插件的 `ZResult`：
/// - 远端 `RpcError` 按原始状态码还原；
/// - `ProtocolError::FrameTooLarge` 映射为 `RESOURCE_EXHAUSTED`（与内核 `Router` 载荷上限对齐）；
/// - 其余协议故障与断连统一映射为 `UNAVAILABLE`。
pub(crate) fn conn_err_to_zresult(err: ConnectionError) -> ZResult {
    match err {
        ConnectionError::Rpc(rpc) => rpc_err_to_zresult(&rpc),
        ConnectionError::Protocol(ProtocolError::FrameTooLarge { size, max }) => zresult_err(
            status::RESOURCE_EXHAUSTED,
            false,
            &format!("ZPP 帧长度 {size} 字节超过上限 {max} 字节"),
        ),
        other => zresult_err(status::UNAVAILABLE, false, &other.to_string()),
    }
}

/// 构造错误 `ZResult`。
pub(crate) fn zresult_err(code: u32, retryable: bool, message: &str) -> ZResult {
    ZResult::err(code, retryable, owned_string(message))
}

/// 构造载荷为单个 `u64` 小端的成功 `ZResult`。
pub(crate) fn zresult_u64(val: u64) -> ZResult {
    ZResult::ok(
        owned_bytes(Bytes::copy_from_slice(&val.to_le_bytes())),
        codec::RAW,
    )
}

/// 构造载荷为句柄列表的成功 `ZResult`。
pub(crate) fn zresult_handles(handles: &[u64]) -> ZResult {
    ZResult::ok(owned_bytes(encode_handles(handles)), codec::RAW)
}

/// 将出站 `InvokeResult` 转为交给插件的 `ZResult`。
pub(crate) fn invoke_result_to_zresult(res: InvokeResult) -> ZResult {
    let mut out = ZResult::ok(owned_bytes(res.payload.0), res.codec);
    out.handles = owned_bytes(encode_handles(&res.handles));
    out
}

/// 将出站 `StreamOpenResult` 转为交给插件的 8 字节 `ZStreamParams` `ZResult`。
pub(crate) fn stream_open_result_to_zresult(res: StreamOpenResult) -> ZResult {
    let params = ZStreamParams {
        initial_credit: res.initial_credit,
        max_frame_size: res.max_frame_size,
    };
    ZResult::ok(
        owned_bytes(Bytes::copy_from_slice(&params.to_le_bytes())),
        codec::RAW,
    )
}

/// 将入站 `InvokeParams` 组装为交给插件所有权的 `ZCall`。
pub(crate) fn invoke_params_to_zcall(params: InvokeParams) -> ZCall {
    build_inbound_zcall(
        params.call_id,
        &params.method,
        params.payload.0,
        params.codec,
        &params.handles,
        params.object_id,
        &params.meta,
    )
}

/// 将入站 `StreamOpenParams` 组装为交给插件所有权的 `ZCall`。
pub(crate) fn stream_open_params_to_zcall(params: &StreamOpenParams) -> ZCall {
    build_inbound_zcall(
        params.call_id,
        &params.method,
        params.payload.0.clone(),
        params.codec,
        &params.handles,
        params.object_id,
        &params.meta,
    )
}

fn build_inbound_zcall(
    call_id: u64,
    method: &str,
    payload: Bytes,
    codec_id: u8,
    handles: &[u64],
    object_id: u64,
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
        method: owned_string(method),
        payload: owned_bytes(payload),
        codec: codec_id,
        _pad: [0; 7],
        caller: owned_string(&meta.caller),
        origin: owned_bytes(origin),
        traceparent: owned_string(meta.traceparent.as_deref().unwrap_or("")),
        headers: owned_bytes(headers),
        handles: owned_bytes(encode_handles(handles)),
        deadline_ms: meta.deadline_ms.unwrap_or(0),
        object_id,
    }
}

/// 接管插件出站按值交来的 `ZCall`（析构自动释放全部缓冲）并解析为 ZPP 参数。
pub(crate) struct RawOutboundCall(pub ZCall);

impl Drop for RawOutboundCall {
    fn drop(&mut self) {
        unsafe {
            self.0.method.release();
            self.0.payload.release();
            self.0.caller.release();
            self.0.origin.release();
            self.0.traceparent.release();
            self.0.headers.release();
            self.0.handles.release();
        }
    }
}

impl RawOutboundCall {
    /// 解析为 `HostInvokeParams`（`caller` 留空由宿主内核按真实身份填入）。
    pub fn to_host_invoke(&self, target: u64) -> Result<HostInvokeParams, RpcError> {
        let (call_id, method, payload, codec_id, handles, meta) = self.extract_parts()?;
        Ok(HostInvokeParams {
            target,
            call_id,
            method,
            payload: ZppBytes(payload),
            codec: codec_id,
            handles,
            meta,
        })
    }

    /// 解析为子进程发起的 `StreamOpenParams`。
    pub fn to_stream_open(
        &self,
        target: u64,
        sid: u64,
        initial_credit: u32,
        max_frame_size: u32,
    ) -> Result<StreamOpenParams, RpcError> {
        let (call_id, method, payload, codec_id, handles, meta) = self.extract_parts()?;
        Ok(StreamOpenParams {
            target: Some(target),
            call_id,
            sid,
            object_id: 0,
            method,
            payload: ZppBytes(payload),
            codec: codec_id,
            handles,
            meta,
            initial_credit: Some(initial_credit),
            max_frame_size: Some(max_frame_size),
        })
    }

    #[allow(clippy::type_complexity)]
    fn extract_parts(&self) -> Result<(u64, String, Bytes, u8, Vec<u64>, ZppMeta), RpcError> {
        let c = &self.0;
        let (method_raw, payload, origin_raw, trace_raw, headers_raw, handles_raw) = unsafe {
            (
                c.method.as_slice(),
                copy_zbytes(&c.payload),
                c.origin.as_slice(),
                c.traceparent.as_slice(),
                c.headers.as_slice(),
                c.handles.as_slice(),
            )
        };
        let handles = decode_request_handles(handles_raw)?;
        let method = std::str::from_utf8(method_raw)
            .map(str::to_owned)
            .map_err(|_| RpcError::new(status::INVALID_ARGUMENT, "出站方法名不是有效 UTF-8"))?;
        let traceparent = if trace_raw.is_empty() {
            None
        } else {
            Some(
                std::str::from_utf8(trace_raw)
                    .map(str::to_owned)
                    .map_err(|_| {
                        RpcError::new(status::INVALID_ARGUMENT, "traceparent 不是有效 UTF-8")
                    })?,
            )
        };
        let origin = decode_str_list(origin_raw, "origin")?;
        let headers = decode_kv_list(headers_raw, "headers")?;
        let deadline_ms = (c.deadline_ms != 0).then_some(c.deadline_ms);
        let meta = ZppMeta {
            caller: String::new(),
            origin,
            traceparent,
            deadline_ms,
            headers,
        };
        Ok((c.call_id, method, payload, c.codec, handles, meta))
    }
}

/// 接管插件按值传出的 `ZFrame` 并转换为 ZPP `StreamFrameParams`。
pub(crate) fn zframe_to_params(sid: u64, mut frame: ZFrame) -> Result<StreamFrameParams, String> {
    let data = unsafe {
        let d = copy_zbytes(&frame.data);
        frame.data.release();
        d
    };
    match frame.kind {
        frame_kind::DATA => Ok(StreamFrameParams {
            sid,
            kind: StreamFrameKind::Data,
            data: Some(ZppBytes(data)),
            error: None,
        }),
        frame_kind::END => Ok(StreamFrameParams {
            sid,
            kind: StreamFrameKind::End,
            data: None,
            error: None,
        }),
        frame_kind::ERROR => {
            let code = if (1..=10).contains(&frame.code) {
                frame.code
            } else {
                status::INTERNAL
            };
            let msg = String::from_utf8_lossy(&data).into_owned();
            let fatal = (code == status::PLUGIN_FAULT).then_some(frame._pad[0] != 1);
            let err = RpcError::new(code, msg).with_data(frame.retryable != 0, None, fatal);
            Ok(StreamFrameParams {
                sid,
                kind: StreamFrameKind::Failed,
                data: None,
                error: Some(err),
            })
        }
        other => Err(format!("插件发出未知流帧类型 {other}")),
    }
}

/// 将入站 `StreamFrameParams` 转换为交给插件所有权的 `ZFrame`。
pub(crate) fn params_to_zframe(params: StreamFrameParams) -> ZFrame {
    match params.kind {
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
                    let c = if (1..=10).contains(&err.code) {
                        err.code
                    } else {
                        status::INTERNAL
                    };
                    let r = err.data.as_ref().is_some_and(|d| d.retryable);
                    let nf = c == status::PLUGIN_FAULT && !err.is_fatal();
                    (c, u8::from(r), nf, err.message)
                }
                None => (status::INTERNAL, 0, false, "流对端错误终止".to_string()),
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zpf_zpp::ProtocolError;

    #[test]
    fn conn_err_frame_too_large_maps_to_resource_exhausted() {
        let raw = conn_err_to_zresult(ConnectionError::Protocol(ProtocolError::FrameTooLarge {
            size: 4096,
            max: 1024,
        }));
        let owned = OwnedZResult::from_raw(raw);
        assert_eq!(owned.code, status::RESOURCE_EXHAUSTED);
        assert!(!owned.retryable);
        let msg = String::from_utf8_lossy(&owned.payload);
        assert!(msg.contains("4096") && msg.contains("1024"), "msg={msg}");

        // 其他断连与协议错误仍映射为 UNAVAILABLE
        let closed = OwnedZResult::from_raw(conn_err_to_zresult(ConnectionError::Closed(
            "对端关闭".into(),
        )));
        assert_eq!(closed.code, status::UNAVAILABLE);
        assert!(!closed.retryable);

        let eof = OwnedZResult::from_raw(conn_err_to_zresult(ConnectionError::Protocol(
            ProtocolError::UnexpectedEof,
        )));
        assert_eq!(eof.code, status::UNAVAILABLE);

        // 远端 RPC 错误保持原状态码与可重试标记
        let rpc = OwnedZResult::from_raw(conn_err_to_zresult(ConnectionError::Rpc(
            RpcError::new(status::PERMISSION_DENIED, "禁止访问").with_data(true, None, None),
        )));
        assert_eq!(rpc.code, status::PERMISSION_DENIED);
        assert!(rpc.retryable);
    }
}
