//! ABI 与 Rust 类型之间的转换：缓冲所有权、字符串列表、调用、帧与结果。
//!
//! # 所有权约定
//!
//! - **收到的** `ZBytes`（内核按值转移给我们）：先复制再 `release`，用 [`RawCall`]、[`RawFrame`]
//!   这样的 RAII 包装保证任何路径（解析失败、panic）都会释放；
//! - **交出的** `ZBytes`：一律用借用形式（`release == None`）。ABI 规定借用只在本次函数调用期间有效，
//!   而内核的 `ZHostApi` 各函数和 `ZCompletion.complete` 都在返回前就复制了内容，所以不需要额外的释放函数。

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use bytes::Bytes;
use tokio::time::Instant;
use zpf_abi::{frame_kind, status, HandleList, StrList, ZBytes, ZCall, ZFrame, ZResult};

use crate::error::{Error, ErrorCode, Result};
use crate::host::HostInner;
use crate::types::{Codec, Frame, Handle, OriginEntry};

/// 加锁并忽略中毒。本 crate 的锁只保护简单的表，持锁期间不执行用户代码；
/// 某处 panic 留下的中毒标记不应该把故障扩散到别的调用上。
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// 接管一个收到的 `ZBytes`：复制内容并释放原缓冲。
pub(crate) fn take_bytes(bytes: &mut ZBytes) -> Bytes {
    // SAFETY: 内核按值转移了所有权，缓冲在 `release` 之前有效；先复制再释放，之后不再触碰原指针。
    // `release` 幂等，重复调用无害。
    unsafe {
        let copy = Bytes::copy_from_slice(bytes.as_slice());
        bytes.release();
        copy
    }
}

/// 字符串列表编码：每项 4 字节小端长度加字节（与 `zpf_abi::StrList` 配对）。
pub(crate) fn encode_list<'a>(items: impl IntoIterator<Item = &'a [u8]>) -> Vec<u8> {
    let mut out = Vec::new();
    for item in items {
        out.extend_from_slice(&(item.len() as u32).to_le_bytes());
        out.extend_from_slice(item);
    }
    out
}

/// 解码字符串列表为 UTF-8 字符串切片。
pub(crate) fn decode_list<'a>(bytes: &'a [u8], what: &str) -> Result<Vec<&'a str>> {
    StrList::new(bytes)
        .map(|item| {
            let item = item.map_err(|e| {
                Error::invalid_argument(format!("{what} 的字符串列表编码错误: {e:?}"))
            })?;
            std::str::from_utf8(item)
                .map_err(|_| Error::invalid_argument(format!("{what} 含有非 UTF-8 的项")))
        })
        .collect()
}

/// 句柄数组编码：每个编号 8 字节小端（与 `zpf_abi::HandleList` 配对）。
pub(crate) fn encode_handles(ids: impl IntoIterator<Item = u64>) -> Vec<u8> {
    ids.into_iter().flat_map(u64::to_le_bytes).collect()
}

/// 解码内核交来的句柄数组，返回其中合法的编号与（如果有）格式错误。
///
/// `allow_borrow` 为 `true`（入站请求）时最高位被去掉、照常收下：SDK 不区分 `own` 与 `borrow`。
/// 为 `false`（应答）时置位最高位的条目不属于我们，跳过并报告错误。
/// 长度不是 8 的倍数时，前面完整的编号照常返回，以便调用方收养后释放。
pub(crate) fn decode_handles(bytes: &[u8], allow_borrow: bool) -> (Vec<u64>, Option<Error>) {
    let mut ids = Vec::with_capacity(bytes.len() / 8);
    let mut problem = None;
    for item in HandleList::new(bytes) {
        match item {
            Ok((id, borrow)) if allow_borrow || !borrow => ids.push(id),
            Ok((id, _)) => {
                problem.get_or_insert_with(|| format!("句柄 {id} 置位了 borrow 标志"));
            }
            Err(_) => {
                problem.get_or_insert_with(|| "handles 的长度不是 8 的倍数".to_string());
            }
        }
    }
    (ids, problem.map(Error::invalid_argument))
}

// ---------------------------------------------------------------------------
// 入站调用
// ---------------------------------------------------------------------------

/// 持有内核交来的 `ZCall` 并在丢弃时释放它的全部缓冲，
/// 这样解析失败、提前返回甚至 panic 都不会泄漏。
pub(crate) struct RawCall(pub(crate) ZCall);

impl Drop for RawCall {
    fn drop(&mut self) {
        // SAFETY: `ZCall` 的所有权已经转移给我们，各缓冲恰好释放一次（`release` 幂等）。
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

/// 解析后的入站调用。
pub(crate) struct ParsedCall {
    pub(crate) call_id: u64,
    pub(crate) method: String,
    pub(crate) payload: Bytes,
    pub(crate) codec: Codec,
    pub(crate) caller: Option<String>,
    /// 原样保存的 `origin` 编码：出站调用要逐字节回传
    pub(crate) origin_raw: Bytes,
    pub(crate) origin: Vec<OriginEntry>,
    pub(crate) traceparent: Option<String>,
    pub(crate) headers: std::collections::BTreeMap<String, String>,
    pub(crate) deadline: Option<Instant>,
    pub(crate) handles: Vec<Handle>,
    pub(crate) object_id: u64,
}

fn utf8(bytes: &[u8], what: &str) -> Result<String> {
    std::str::from_utf8(bytes)
        .map(str::to_string)
        .map_err(|_| Error::invalid_argument(format!("{what} 不是 UTF-8")))
}

impl RawCall {
    /// 解析入站调用。任何字段不合法都返回 `InvalidArgument`，由调用方以此完成 `done`。
    ///
    /// 句柄最先收养：它们从 `ZCall` 交给插件起就归插件所有，之后任何字段解析失败，
    /// 已收养的 [`Handle`] 随返回的错误一起被丢弃，从而被释放。
    pub(crate) fn parse(&self, host: &Arc<HostInner>) -> Result<ParsedCall> {
        let call = &self.0;
        // SAFETY: 缓冲在 `RawCall` 存活期间有效（释放发生在 Drop 里），这里只读取。
        let (ids, problem) = decode_handles(unsafe { call.handles.as_slice() }, true);
        let handles: Vec<Handle> = ids
            .into_iter()
            .map(|id| Handle::adopt(host.clone(), id))
            .collect();
        if let Some(err) = problem {
            return Err(err);
        }
        // SAFETY: 缓冲在 `RawCall` 存活期间有效（释放发生在 Drop 里），这里只读取并复制。
        let (method, payload, caller, origin, traceparent, headers) = unsafe {
            (
                call.method.as_slice(),
                Bytes::copy_from_slice(call.payload.as_slice()),
                call.caller.as_slice(),
                call.origin.as_slice(),
                call.traceparent.as_slice(),
                call.headers.as_slice(),
            )
        };
        let method = utf8(method, "方法名")?;
        let codec = Codec::from_u8(call.codec)?;
        let caller = (!caller.is_empty())
            .then(|| utf8(caller, "caller"))
            .transpose()?;
        let traceparent = (!traceparent.is_empty())
            .then(|| utf8(traceparent, "traceparent"))
            .transpose()?;

        let origin_items = decode_list(origin, "origin")?;
        if origin_items.len() % 3 != 0 {
            return Err(Error::invalid_argument(
                "origin 的项数必须是 3 的倍数（名称、版本、发布者）",
            ));
        }
        let origin_entries = origin_items
            .chunks_exact(3)
            .map(|t| OriginEntry {
                name: t[0].to_string(),
                version: t[1].to_string(),
                publisher: t[2].to_string(),
            })
            .collect();

        let header_items = decode_list(headers, "headers")?;
        if header_items.len() % 2 != 0 {
            return Err(Error::invalid_argument(
                "headers 的项数必须是偶数（键值成对）",
            ));
        }
        let headers = header_items
            .chunks_exact(2)
            .map(|kv| (kv[0].to_string(), kv[1].to_string()))
            .collect();

        let deadline = match call.deadline_ms {
            0 => None,
            ms => Some(
                Instant::now()
                    .checked_add(std::time::Duration::from_millis(ms))
                    .ok_or_else(|| Error::invalid_argument("deadline_ms 过大"))?,
            ),
        };

        Ok(ParsedCall {
            call_id: call.call_id,
            method,
            payload,
            codec,
            caller,
            origin_raw: Bytes::copy_from_slice(origin),
            origin: origin_entries,
            traceparent,
            headers,
            deadline,
            handles,
            object_id: call.object_id,
        })
    }
}

// ---------------------------------------------------------------------------
// 流帧
// ---------------------------------------------------------------------------

/// 持有内核交来的 `ZFrame`，丢弃时释放数据缓冲。
pub(crate) struct RawFrame(pub(crate) ZFrame);

impl Drop for RawFrame {
    fn drop(&mut self) {
        // SAFETY: 帧的所有权已转移给我们，`release` 幂等。
        unsafe { self.0.data.release() };
    }
}

impl RawFrame {
    pub(crate) fn to_frame(&self) -> Result<Frame> {
        // SAFETY: 数据缓冲在 `RawFrame` 存活期间有效，这里立即复制。
        let data = Bytes::copy_from_slice(unsafe { self.0.data.as_slice() });
        match self.0.kind {
            frame_kind::DATA => Ok(Frame::Data(data)),
            frame_kind::END => Ok(Frame::End),
            frame_kind::ERROR => Ok(Frame::Error(Error::from_wire(
                self.0.code,
                self.0.retryable != 0,
                String::from_utf8_lossy(&data).into_owned(),
                None,
            ))),
            other => Err(Error::invalid_argument(format!("未知的帧类型 {other}"))),
        }
    }
}

/// 把 [`Frame`] 变成交给内核的 `ZFrame`。缓冲是借用 `frame` 的，调用方保证 `frame` 活过这次调用。
pub(crate) fn frame_to_z(frame: &Frame) -> ZFrame {
    match frame {
        Frame::Data(data) => ZFrame {
            kind: frame_kind::DATA,
            code: 0,
            retryable: 0,
            _pad: [0; 7],
            data: ZBytes::borrowed(data),
        },
        Frame::End => ZFrame {
            kind: frame_kind::END,
            code: 0,
            retryable: 0,
            _pad: [0; 7],
            data: ZBytes::EMPTY,
        },
        Frame::Error(err) => ZFrame {
            kind: frame_kind::ERROR,
            code: err.code.as_u32(),
            retryable: u8::from(err.retryable),
            _pad: [0; 7],
            data: ZBytes::borrowed(err.message.as_bytes()),
        },
    }
}

// ---------------------------------------------------------------------------
// 结果
// ---------------------------------------------------------------------------

/// 接管内核交来的 `ZResult`：复制载荷与详情并释放原缓冲。
/// 成功返回（载荷，编码），失败转成 [`Error`]（错误码原样保留，不做任何改写）。
///
/// 用于同步的 `ZHostApi` 函数：它们的结果不携带句柄，句柄数组的缓冲（如果有）只是被释放。
/// 出站调用的结果用 [`take_reply`]。
pub(crate) fn take_result(raw: ZResult) -> Result<(Bytes, u8)> {
    take_reply(raw).0
}

/// 接管出站调用的 `ZResult`，另外返回应答携带的句柄编号（调用方负责收养）。
///
/// 无论成功与否都返回能解析出的编号：失败结果里的句柄同样归我们，收养后丢弃即可释放。
/// 句柄数组格式错误时，原本成功的结果变成 `Internal`。
pub(crate) fn take_reply(mut raw: ZResult) -> (Result<(Bytes, u8)>, Vec<u64>) {
    let payload = take_bytes(&mut raw.payload);
    let details = take_bytes(&mut raw.details);
    let handles = take_bytes(&mut raw.handles);
    let (ids, problem) = decode_handles(&handles, false);
    let outcome = if raw.code == status::OK {
        match problem {
            None => Ok((payload, raw.codec)),
            Some(e) => Err(Error::internal(format!("内核应答无效: {}", e.message))),
        }
    } else {
        Err(Error::from_wire(
            raw.code,
            raw.retryable != 0,
            String::from_utf8_lossy(&payload).into_owned(),
            (!details.is_empty()).then_some(details),
        ))
    };
    (outcome, ids)
}

/// 从内核返回的 8 字节小端整数。
pub(crate) fn le_u64(payload: &[u8], what: &str) -> Result<u64> {
    let bytes: [u8; 8] = payload
        .try_into()
        .map_err(|_| Error::internal(format!("内核返回的{what}长度不是 8 字节")))?;
    Ok(u64::from_le_bytes(bytes))
}

/// 把 panic 的载荷变成可读文本。
pub(crate) fn panic_text(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "未知的 panic 载荷".to_string()
    }
}

/// panic 对应的错误：`PLUGIN_FAULT`，消息带上 panic 文本。
pub(crate) fn panic_error(payload: &(dyn std::any::Any + Send)) -> Error {
    Error::new(
        ErrorCode::PluginFault,
        format!("插件 panic: {}", panic_text(payload)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn 字符串列表往返() {
        let items: [&[u8]; 4] = [b"k", b"", b"value", "中文".as_bytes()];
        let enc = encode_list(items);
        let got = decode_list(&enc, "t").unwrap();
        assert_eq!(got, vec!["k", "", "value", "中文"]);
        assert!(decode_list(&[], "t").unwrap().is_empty());
    }

    #[test]
    fn 字符串列表截断与非_utf8_被拒绝() {
        assert!(decode_list(&[1, 0], "t").is_err());
        let mut bad = encode_list([&b"ab"[..]]);
        bad.truncate(5);
        assert!(decode_list(&bad, "t").is_err());
        let non_utf8 = encode_list([&[0xff, 0xfe][..]]);
        assert!(decode_list(&non_utf8, "t").is_err());
    }

    unsafe extern "C" fn count_release(owner: *mut c_void) {
        let counter = &*(owner as *const AtomicUsize);
        counter.fetch_add(1, Ordering::SeqCst);
    }

    #[test]
    fn take_bytes_复制并释放() {
        let counter = AtomicUsize::new(0);
        let data = b"payload";
        let mut z = ZBytes {
            ptr: data.as_ptr(),
            len: data.len(),
            owner: &counter as *const AtomicUsize as *mut c_void,
            release: Some(count_release),
        };
        let copy = take_bytes(&mut z);
        assert_eq!(&copy[..], b"payload");
        assert_eq!(counter.load(Ordering::SeqCst), 1);
        // 再次接管空缓冲不会重复释放
        assert!(take_bytes(&mut z).is_empty());
        assert_eq!(counter.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn take_result_成功与失败() {
        let ok = take_result(ZResult::ok(ZBytes::borrowed(b"hi"), zpf_abi::codec::JSON)).unwrap();
        assert_eq!((&ok.0[..], ok.1), (&b"hi"[..], zpf_abi::codec::JSON));
        let err = take_result(ZResult::err(
            status::NOT_FOUND,
            false,
            ZBytes::borrowed("没有".as_bytes()),
        ))
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::NotFound);
        assert_eq!(err.message, "没有");
        assert!(!err.retryable);
    }

    #[test]
    fn 句柄数组往返与非法输入() {
        use zpf_abi::handle::BORROW_FLAG;

        let enc = encode_handles([1, 2 | BORROW_FLAG]);
        assert_eq!(enc.len(), 16);
        // 入站请求：去掉 borrow 标志照常收下
        assert_eq!(decode_handles(&enc, true), (vec![1, 2], None));
        // 应答：置位最高位的条目不属于我们
        let (ids, problem) = decode_handles(&enc, false);
        assert_eq!(ids, [1]);
        assert!(problem.unwrap().message.contains("borrow"));
        // 长度不是 8 的倍数：完整的编号照常返回
        let mut bad = encode_handles([7]);
        bad.push(0);
        let (ids, problem) = decode_handles(&bad, true);
        assert_eq!(ids, [7]);
        assert_eq!(problem.unwrap().code, ErrorCode::InvalidArgument);
        assert_eq!(decode_handles(&[], false), (vec![], None));
    }

    #[test]
    fn take_reply_返回句柄且格式错误时成功变成_internal() {
        let enc = encode_handles([5, 6]);
        let mut ok = ZResult::ok(ZBytes::borrowed(b"x"), zpf_abi::codec::RAW);
        ok.handles = ZBytes::borrowed(&enc);
        let (outcome, ids) = take_reply(ok);
        assert_eq!(&outcome.unwrap().0[..], b"x");
        assert_eq!(ids, [5, 6]);

        // 失败结果里的句柄同样返回，由调用方收养后释放
        let mut err = ZResult::err(status::NOT_FOUND, false, ZBytes::EMPTY);
        err.handles = ZBytes::borrowed(&enc);
        let (outcome, ids) = take_reply(err);
        assert_eq!(outcome.unwrap_err().code, ErrorCode::NotFound);
        assert_eq!(ids, [5, 6]);

        let bad = [1u8, 2, 3];
        let mut ok = ZResult::ok(ZBytes::EMPTY, zpf_abi::codec::RAW);
        ok.handles = ZBytes::borrowed(&bad);
        let (outcome, ids) = take_reply(ok);
        assert_eq!(outcome.unwrap_err().code, ErrorCode::Internal);
        assert!(ids.is_empty());
    }

    #[test]
    fn 下游的_plugin_fault_原样保留() {
        // 内核已经把下游的 PLUGIN_FAULT 转成 UNAVAILABLE；SDK 不做任何二次改写，
        // 收到什么就是什么，插件自己的 PLUGIN_FAULT 只会来自本地的 panic 边界。
        let err = take_result(ZResult::err(
            status::UNAVAILABLE,
            true,
            ZBytes::borrowed("下游插件故障: x".as_bytes()),
        ))
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::Unavailable);
        assert!(err.retryable);
        let err = take_result(ZResult::err(status::PLUGIN_FAULT, true, ZBytes::EMPTY)).unwrap_err();
        assert_eq!(err.code, ErrorCode::PluginFault);
    }

    #[test]
    fn 帧往返() {
        // `frame_to_z` 借用 `frame`，所以 `frame` 必须绑定到变量上活过后面的读取
        let frame = Frame::Data(Bytes::from_static(b"abc"));
        let raw = RawFrame(frame_to_z(&frame));
        match raw.to_frame().unwrap() {
            Frame::Data(d) => assert_eq!(&d[..], b"abc"),
            other => panic!("{other:?}"),
        }
        let frame = Frame::Error(Error::cancelled("停"));
        match RawFrame(frame_to_z(&frame)).to_frame().unwrap() {
            Frame::Error(e) => {
                assert_eq!(e.code, ErrorCode::Cancelled);
                assert_eq!(e.message, "停");
            }
            other => panic!("{other:?}"),
        }
        let bad = RawFrame(ZFrame {
            kind: 77,
            code: 0,
            retryable: 0,
            _pad: [0; 7],
            data: ZBytes::EMPTY,
        });
        assert!(bad.to_frame().is_err());
    }

    #[test]
    fn panic_文本提取() {
        let boxed: Box<dyn std::any::Any + Send> = Box::new("静态文本");
        assert_eq!(panic_text(&*boxed), "静态文本");
        let boxed: Box<dyn std::any::Any + Send> = Box::new(String::from("动态文本"));
        assert_eq!(panic_text(&*boxed), "动态文本");
        let boxed: Box<dyn std::any::Any + Send> = Box::new(42u8);
        assert!(panic_text(&*boxed).contains("未知"));
        let err = panic_error(&*Box::new("boom") as &(dyn std::any::Any + Send));
        assert_eq!(err.code, ErrorCode::PluginFault);
        assert!(err.message.contains("boom"));
    }
}
