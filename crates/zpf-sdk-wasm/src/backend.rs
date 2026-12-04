//! `zpf:guest@1` 底层宿主调用适配层。
//!
//! - `wasm32` 目标下直接对接 `wit_bindgen` 生成的 `zpf::guest::host` 导入；
//! - 非 `wasm32` 目标下提供可注入的内存桩后端，供工作区宿主单测验证 SDK 语义。

use bytes::Bytes;

use crate::error::Result;
use crate::types::{Codec, Frame, LogLevel};

/// 出站调用传给宿主的元数据。
#[derive(Debug, Clone, Default)]
pub struct WireOutMeta {
    pub caller: String,
    pub origin: Vec<String>,
    pub traceparent: Option<String>,
    pub deadline_ms: Option<u64>,
    pub headers: Vec<(String, String)>,
}

/// 宿主返回的原始应答。
#[derive(Debug)]
pub struct WireReply {
    pub payload: Bytes,
    pub codec: Codec,
    pub handles: Vec<u64>,
}

/// 底层宿主导入抽象（供非 wasm32 单测注入模拟宿主）。
pub trait GuestBackend: Send + Sync + 'static {
    fn register(&self, interface: &str, attrs: &[(&str, &str)]) -> Result<u64>;
    fn register_anonymous(&self, token: u64) -> Result<u64>;
    fn unregister(&self, h: u64) -> Result<()>;
    fn lookup_one(&self, interface_req: &str, selector: Option<&str>) -> Result<u64>;
    fn lookup_all(&self, interface_req: &str, selector: Option<&str>) -> Result<Vec<u64>>;
    fn release(&self, h: u64);
    #[allow(clippy::too_many_arguments)]
    fn invoke(
        &self,
        target: u64,
        call_id: u64,
        method: &str,
        payload: &[u8],
        codec: Codec,
        handles: &[u64],
        meta: Option<&WireOutMeta>,
    ) -> Result<WireReply>;
    fn cancel(&self, call_id: u64);
    fn stream_open(
        &self,
        target: u64,
        call_id: u64,
        method: &str,
        payload: &[u8],
        codec: Codec,
        meta: Option<&WireOutMeta>,
    ) -> Result<u64>;
    fn stream_read(&self, sid: u64) -> Result<Frame>;
    fn stream_write(&self, sid: u64, frame: &Frame) -> Result<()>;
    fn stream_cancel(&self, sid: u64);
    fn log(&self, level: LogLevel, message: &str);
}

#[cfg(target_arch = "wasm32")]
pub(crate) mod wasm_imp {
    use bytes::Bytes;

    use super::{GuestBackend, WireOutMeta, WireReply};
    use crate::error::{Error, Result};
    use crate::guest::wit::zpf::guest::host;
    use crate::guest::wit::zpf::guest::types as wtypes;
    use crate::types::{Codec, Frame, LogLevel};

    pub(crate) struct WasmHostBackend;

    pub(crate) fn to_wit_codec(c: Codec) -> wtypes::Codec {
        match c {
            Codec::Cbor => wtypes::Codec::Cbor,
            Codec::Json => wtypes::Codec::Json,
            Codec::Raw => wtypes::Codec::Raw,
        }
    }

    pub(crate) fn from_wit_codec(c: wtypes::Codec) -> Codec {
        match c {
            wtypes::Codec::Cbor => Codec::Cbor,
            wtypes::Codec::Json => Codec::Json,
            wtypes::Codec::Raw => Codec::Raw,
        }
    }

    pub(crate) fn from_wit_error(e: wtypes::Error) -> Error {
        Error::from_wire(e.code, e.retryable, e.message, e.details.map(Bytes::from))
    }

    pub(crate) fn to_wit_error(e: &Error) -> wtypes::Error {
        wtypes::Error {
            code: e.code.as_u32(),
            message: e.message.clone(),
            details: e.details.as_ref().map(|b| b.to_vec()),
            retryable: e.retryable,
        }
    }

    fn to_wit_meta(m: &WireOutMeta) -> wtypes::Metadata {
        wtypes::Metadata {
            caller: m.caller.clone(),
            origin: m.origin.clone(),
            traceparent: m.traceparent.clone(),
            deadline_ms: m.deadline_ms,
            headers: m.headers.clone(),
        }
    }

    impl GuestBackend for WasmHostBackend {
        fn register(&self, interface: &str, attrs: &[(&str, &str)]) -> Result<u64> {
            let owned: Vec<(String, String)> = attrs
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect();
            host::register(interface, &owned).map_err(from_wit_error)
        }

        fn register_anonymous(&self, token: u64) -> Result<u64> {
            host::register_anonymous(token).map_err(from_wit_error)
        }

        fn unregister(&self, h: u64) -> Result<()> {
            host::unregister(h).map_err(from_wit_error)
        }

        fn lookup_one(&self, interface_req: &str, selector: Option<&str>) -> Result<u64> {
            host::lookup_one(interface_req, selector).map_err(from_wit_error)
        }

        fn lookup_all(&self, interface_req: &str, selector: Option<&str>) -> Result<Vec<u64>> {
            host::lookup_all(interface_req, selector).map_err(from_wit_error)
        }

        fn release(&self, h: u64) {
            host::release(h);
        }

        fn invoke(
            &self,
            target: u64,
            call_id: u64,
            method: &str,
            payload: &[u8],
            codec: Codec,
            handles: &[u64],
            meta: Option<&WireOutMeta>,
        ) -> Result<WireReply> {
            let wmeta = meta.map(to_wit_meta);
            let rep = host::invoke(
                target,
                call_id,
                method,
                payload,
                to_wit_codec(codec),
                handles,
                wmeta.as_ref(),
            )
            .map_err(from_wit_error)?;
            Ok(WireReply {
                payload: Bytes::from(rep.payload),
                codec: from_wit_codec(rep.codec),
                handles: rep.handles,
            })
        }

        fn cancel(&self, call_id: u64) {
            host::cancel(call_id);
        }

        fn stream_open(
            &self,
            target: u64,
            call_id: u64,
            method: &str,
            payload: &[u8],
            codec: Codec,
            meta: Option<&WireOutMeta>,
        ) -> Result<u64> {
            let wmeta = meta.map(to_wit_meta);
            host::stream_open(
                target,
                call_id,
                method,
                payload,
                to_wit_codec(codec),
                wmeta.as_ref(),
            )
            .map_err(from_wit_error)
        }

        fn stream_read(&self, sid: u64) -> Result<Frame> {
            let f = host::stream_read(sid).map_err(from_wit_error)?;
            Ok(match f {
                wtypes::Frame::Data(d) => Frame::Data(Bytes::from(d)),
                wtypes::Frame::End => Frame::End,
                wtypes::Frame::Failed(err) => Frame::Error(from_wit_error(err)),
            })
        }

        fn stream_write(&self, sid: u64, frame: &Frame) -> Result<()> {
            let wf = match frame {
                Frame::Data(d) => wtypes::Frame::Data(d.to_vec()),
                Frame::End => wtypes::Frame::End,
                Frame::Error(err) => wtypes::Frame::Failed(to_wit_error(err)),
            };
            host::stream_write(sid, &wf).map_err(from_wit_error)
        }

        fn stream_cancel(&self, sid: u64) {
            host::stream_cancel(sid);
        }

        fn log(&self, level: LogLevel, message: &str) {
            host::log(level as u8, message);
        }
    }
}
