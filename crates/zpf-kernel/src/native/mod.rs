//! native 加载器的内核一侧：把 C ABI 插件（[`zpf_abi`]）适配成内核核心认识的 [`Instance`]。
//!
//! C ABI 类型只出现在本模块里，内核核心模块（注册表、路由、槽位……）不依赖 `zpf_abi`。
//!
//! 模块划分：
//!
//! - [`factory`]：[`NativeFactory`]，调用插件入口创建实例；
//! - [`instance`]：[`NativeInstance`]，内核 -> 插件方向（生命周期、调用、流），以及销毁顺序；
//! - [`host_api`]：`ZHostApi` 里的 `extern "C"` 函数，插件 -> 内核方向；
//! - [`completion`]：全局完成表。`ZCompletion.ctx` 是表里的键而不是指针，插件重复完成不会造成释放后使用；
//! - [`stream_bridge`]：在内核的 [`crate::stream::StreamEnd`] 与 ABI 的 `sid` 帧之间搬运帧。
//!
//! 本文件放两边共用的转换函数：字节缓冲的所有权、字符串列表、调用与帧的编解码。
//!
//! # 所有权约定
//!
//! `ZBytes` 按值传递即转移所有权。收到的 `ZBytes` 一律先复制再 `release`；
//! 交给插件的 `ZBytes` 用 [`owned_bytes`] 生成，把 `Bytes` 装进 `Box` 当 `owner`，
//! 载荷不需要再复制一次，释放函数在插件调用 `release` 时回收。

mod completion;
mod factory;
mod host_api;
mod instance;
mod stream_bridge;

#[cfg(test)]
mod testing;
#[cfg(test)]
mod tests;

pub use factory::NativeFactory;
pub use instance::NativeInstance;

pub(crate) use factory::{adopt_instance, prepare_guest, reclaim_guest};

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use tokio::time::Instant;
use zpf_abi::{codec, frame_kind, HandleList, StrList, ZBytes, ZCall, ZFrame, ZResult};

use crate::error::{ErrorCode, Result, ZpfError};
use crate::ids::{validate_plugin_name, validate_publisher, PluginId};
use crate::instance::{Call, Codec, Reply};
use crate::router::{HandleArg, InvokeOpts};
use crate::stream::Frame;

/// 加锁并忽略中毒。本模块的锁只保护简单的表，持锁期间不会执行用户代码；
/// 即使某处 panic 留下了中毒标记，也不应该把故障扩散到别的插件调用上。
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

// ---------------------------------------------------------------------------
// 字节缓冲
// ---------------------------------------------------------------------------

/// 把 `Bytes` 变成可以交给插件的、带所有权的 `ZBytes`（零拷贝）。
pub(crate) fn owned_bytes(bytes: Bytes) -> ZBytes {
    if bytes.is_empty() {
        return ZBytes::EMPTY;
    }
    // `Bytes` 的数据指针指向它自己的后备存储，把 `Bytes` 结构体装进 Box 并不会移动数据，
    // 所以先取指针再转移 Box 是安全的。
    let boxed = Box::new(bytes);
    ZBytes {
        ptr: boxed.as_ptr(),
        len: boxed.len(),
        owner: Box::into_raw(boxed).cast::<c_void>(),
        release: Some(release_owned),
    }
}

pub(crate) fn owned_string(text: &str) -> ZBytes {
    owned_bytes(Bytes::copy_from_slice(text.as_bytes()))
}

unsafe extern "C" fn release_owned(owner: *mut c_void) {
    // SAFETY: `owner` 只可能来自 `owned_bytes` 里的 `Box::into_raw(Box<Bytes>)`，
    // `ZBytes::release` 保证每个所有权只会释放一次（调用后把自己置空）。
    drop(unsafe { Box::from_raw(owner.cast::<Bytes>()) });
}

/// 复制 `ZBytes` 的内容。
///
/// # Safety
///
/// `bytes` 必须按 ABI 约定有效：`len > 0` 时 `ptr` 指向 `len` 字节，且尚未 `release`。
unsafe fn copy_of(bytes: &ZBytes) -> Bytes {
    Bytes::copy_from_slice(unsafe { bytes.as_slice() })
}

/// 字符串列表编码：每项 4 字节小端长度加字节（与 `zpf_abi::StrList` 配对）。
pub(crate) fn encode_list<'a>(items: impl IntoIterator<Item = &'a [u8]>) -> Bytes {
    let mut out = Vec::new();
    for item in items {
        out.extend_from_slice(&(item.len() as u32).to_le_bytes());
        out.extend_from_slice(item);
    }
    Bytes::from(out)
}

/// 解码字符串列表为 UTF-8 字符串切片。
pub(crate) fn decode_list<'a>(bytes: &'a [u8], what: &str) -> Result<Vec<&'a str>> {
    StrList::new(bytes)
        .map(|item| {
            let item = item.map_err(|e| invalid(format!("{what} 的字符串列表编码错误: {e:?}")))?;
            std::str::from_utf8(item).map_err(|_| invalid(format!("{what} 含有非 UTF-8 的项")))
        })
        .collect()
}

pub(crate) fn invalid(message: impl Into<String>) -> ZpfError {
    ZpfError::new(ErrorCode::InvalidArgument, message)
}

// ---------------------------------------------------------------------------
// 编码与状态码
// ---------------------------------------------------------------------------

pub(crate) fn codec_to_u8(codec: Codec) -> u8 {
    match codec {
        Codec::Cbor => codec::CBOR,
        Codec::Json => codec::JSON,
        Codec::Raw => codec::RAW,
    }
}

pub(crate) fn codec_from_u8(value: u8) -> Result<Codec> {
    match value {
        codec::CBOR => Ok(Codec::Cbor),
        codec::JSON => Ok(Codec::Json),
        codec::RAW => Ok(Codec::Raw),
        other => Err(invalid(format!("未知的载荷编码 {other}"))),
    }
}

// ---------------------------------------------------------------------------
// 结果
// ---------------------------------------------------------------------------

/// 已经复制到内核内存里的 `ZResult`：原始缓冲已经释放，可以随意跨线程、跨 await 持有。
pub(crate) struct NativeResult {
    pub(crate) code: u32,
    pub(crate) retryable: bool,
    pub(crate) codec: u8,
    pub(crate) pad0: u8,
    pub(crate) payload: Bytes,
    pub(crate) details: Bytes,
    /// 应答携带的句柄数组原样（8 字节小端的 `u64` 序列），解析在使用处完成
    pub(crate) handles: Bytes,
}

impl NativeResult {
    /// 接管一个插件交来的 `ZResult`：复制载荷与详情，然后释放原缓冲。
    pub(crate) fn from_raw(mut raw: ZResult) -> Self {
        // SAFETY: `raw` 是按值转移给我们的，缓冲在 `release` 之前有效；
        // 先复制再释放，之后不再触碰原指针。`release` 幂等，重复调用无害。
        let (payload, details, handles) = unsafe {
            let payload = copy_of(&raw.payload);
            let details = copy_of(&raw.details);
            let handles = copy_of(&raw.handles);
            raw.payload.release();
            raw.details.release();
            raw.handles.release();
            (payload, details, handles)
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

    /// 成功返回（载荷，编码）；失败转换成 [`ZpfError`]。
    pub(crate) fn into_result(self) -> Result<(Bytes, u8)> {
        if self.code == zpf_abi::status::OK {
            return Ok((self.payload, self.codec));
        }
        let message = String::from_utf8_lossy(&self.payload).into_owned();
        Err(match ErrorCode::from_u32(self.code) {
            Some(code) => {
                let err = ZpfError {
                    code,
                    message,
                    details: (!self.details.is_empty()).then_some(self.details),
                    retryable: self.retryable,
                    // `PluginFault` 默认致命；仅当 `_pad[0] == 1` 时还原为 non-fatal，其余值按 0 处理。
                    fatal: code == ErrorCode::PluginFault,
                };
                if code == ErrorCode::PluginFault && self.pad0 == 1 {
                    err.non_fatal()
                } else {
                    err
                }
            }
            // 未知状态码说明两边版本不一致或插件有 bug，不让它冒充任何已知的错误
            None => ZpfError::new(
                ErrorCode::Internal,
                format!("插件返回了未知的状态码 {}: {message}", self.code),
            ),
        })
    }
}

/// 成功结果，载荷所有权转移给插件。
pub(crate) fn zresult_ok(payload: Bytes, codec: u8) -> ZResult {
    ZResult::ok(owned_bytes(payload), codec)
}

/// 把内核的 [`Reply`] 变成交给插件的成功结果：载荷与句柄数组都由内核分配，所有权转移给插件。
pub(crate) fn zresult_reply(reply: Reply) -> ZResult {
    let mut result = zresult_ok(reply.payload, codec_to_u8(reply.codec));
    result.handles = owned_bytes(encode_handles(&reply.handles));
    result
}

/// 把 [`ZpfError`] 变成交给插件的失败结果。
pub(crate) fn zresult_err(err: &ZpfError) -> ZResult {
    let mut result = ZResult::err(err.code.as_u32(), err.retryable, owned_string(&err.message));
    if err.code == ErrorCode::PluginFault && !err.fatal {
        result._pad[0] = 1;
    }
    if let Some(details) = &err.details {
        result.details = owned_bytes(details.clone());
    }
    result
}

pub(crate) fn zresult_internal(message: &str) -> ZResult {
    zresult_err(&ZpfError::new(ErrorCode::Internal, message))
}

// ---------------------------------------------------------------------------
// 句柄数组
// ---------------------------------------------------------------------------

/// 编码内核名下的句柄编号：`u64` 小端数组。编号最高位永远空闲，所以不会被当成 `borrow`。
pub(crate) fn encode_handles(handles: &[u64]) -> Bytes {
    let mut out = Vec::with_capacity(handles.len() * 8);
    for handle in handles {
        out.extend_from_slice(&handle.to_le_bytes());
    }
    Bytes::from(out)
}

/// 解码插件**请求**里的句柄：最高位置位是 `borrow`，否则是 `own`。长度不是 8 的倍数 → `InvalidArgument`。
pub(crate) fn decode_request_handles(bytes: &[u8]) -> Result<Vec<HandleArg>> {
    HandleList::new(bytes)
        .map(|item| match item {
            Ok((id, true)) => Ok(HandleArg::Borrow(id)),
            Ok((id, false)) => Ok(HandleArg::Own(id)),
            Err(_) => Err(invalid("handles 的长度不是 8 的倍数")),
        })
        .collect()
}

/// 解码插件**应答**里的句柄：全部是 `own`，不允许置位最高位，长度必须是 8 的倍数。
/// 返回的错误消息由调用方包装成 `PluginFault`。
pub(crate) fn decode_reply_handles(bytes: &[u8]) -> std::result::Result<Vec<u64>, String> {
    HandleList::new(bytes)
        .map(|item| match item {
            Ok((id, false)) => Ok(id),
            Ok((id, true)) => Err(format!("应答里的句柄 {id} 置位了 borrow 标志")),
            Err(_) => Err("应答里的 handles 长度不是 8 的倍数".to_string()),
        })
        .collect()
}

/// 尽力取出应答 `handles` 里**合法的** `own` 编号（跳过 borrow 标志与残缺的尾部），
/// 用来在应答被丢弃时把这些句柄从提供者名下回收。
pub(crate) fn lenient_reply_handles(bytes: &[u8]) -> Vec<u64> {
    HandleList::new(bytes)
        .filter_map(|item| match item {
            Ok((id, false)) => Some(id),
            _ => None,
        })
        .collect()
}

// ---------------------------------------------------------------------------
// 调用
// ---------------------------------------------------------------------------

/// 持有插件交来的 `ZCall` 并在丢弃时释放它的全部缓冲，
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

/// 解析后的调用请求（插件 -> 内核）。
pub(crate) struct ParsedCall {
    pub(crate) call_id: u64,
    pub(crate) method: String,
    pub(crate) payload: Bytes,
    pub(crate) codec: Codec,
    pub(crate) opts: InvokeOpts,
}

impl RawCall {
    /// 解析插件发起的调用。`caller` 被忽略（由内核按实例身份填写）；
    /// `origin` 是入口调用链，每个插件占连续三项：名称、版本、发布者完整指纹。
    pub(crate) fn parse(&self) -> Result<ParsedCall> {
        let call = &self.0;
        // SAFETY: 缓冲在 `RawCall` 存活期间有效（释放发生在 Drop 里），这里只读取并复制。
        let (method, payload, origin, traceparent, headers, handles) = unsafe {
            (
                call.method.as_slice(),
                copy_of(&call.payload),
                call.origin.as_slice(),
                call.traceparent.as_slice(),
                call.headers.as_slice(),
                call.handles.as_slice(),
            )
        };
        // `call.object_id` 被忽略：插件发起调用时目标由句柄决定，`object_id` 由内核按目标填写
        let handles = decode_request_handles(handles)?;
        let method = std::str::from_utf8(method)
            .map_err(|_| invalid("方法名不是 UTF-8"))?
            .to_string();
        let codec = codec_from_u8(call.codec)?;

        let traceparent = if traceparent.is_empty() {
            None
        } else {
            Some(
                std::str::from_utf8(traceparent)
                    .map_err(|_| invalid("traceparent 不是 UTF-8"))?
                    .to_string(),
            )
        };

        let items = decode_list(headers, "headers")?;
        if items.len() % 2 != 0 {
            return Err(invalid("headers 的项数必须是偶数（键值成对）"));
        }
        let headers: BTreeMap<String, String> = items
            .chunks_exact(2)
            .map(|kv| (kv[0].to_string(), kv[1].to_string()))
            .collect();

        let (deadline, no_deadline) = match call.deadline_ms {
            0 => (None, false),
            zpf_abi::DEADLINE_NONE => (None, true),
            ms => (
                Some(
                    Instant::now()
                        .checked_add(Duration::from_millis(ms))
                        .ok_or_else(|| invalid("deadline_ms 过大"))?,
                ),
                false,
            ),
        };

        Ok(ParsedCall {
            call_id: call.call_id,
            method,
            payload,
            codec,
            opts: InvokeOpts {
                deadline,
                no_deadline,
                headers,
                traceparent,
                origin: parse_origin(origin)?,
                handles,
            },
        })
    }
}

/// 解析 `origin`：三项一组（名称、版本、发布者完整指纹）。
/// 内核之后会把它们当作 `PluginId` 使用，所以格式必须合法，不合法的整个调用被拒绝。
fn parse_origin(bytes: &[u8]) -> Result<Vec<PluginId>> {
    let items = decode_list(bytes, "origin")?;
    if items.len() % 3 != 0 {
        return Err(invalid(
            "origin 的项数必须是 3 的倍数（名称、版本、发布者）",
        ));
    }
    items
        .chunks_exact(3)
        .map(|triple| {
            validate_plugin_name(triple[0]).map_err(|e| invalid(format!("origin: {e}")))?;
            if !(triple[2].is_empty() && matches!(triple[0], "host" | "zpf.kernel")) {
                validate_publisher(triple[2]).map_err(|e| invalid(format!("origin: {e}")))?;
            }
            let version = semver::Version::parse(triple[1])
                .map_err(|e| invalid(format!("origin 中的版本 `{}` 无效: {e}", triple[1])))?;
            Ok(PluginId {
                name: triple[0].to_string(),
                version,
                publisher: triple[2].to_string(),
            })
        })
        .collect()
}

/// 把内核的 [`Call`] 变成交给插件的 `ZCall`（所有缓冲的所有权转移给插件）。
pub(crate) fn build_zcall(call_id: u64, call: Call) -> ZCall {
    let Call {
        method,
        payload,
        codec,
        meta,
        handles,
        object_id,
    } = call;
    let caller = meta
        .caller
        .as_ref()
        .map(|p| p.to_string())
        .unwrap_or_default();
    let mut origin_items: Vec<String> = Vec::with_capacity(meta.origin.len() * 3);
    for id in &meta.origin {
        origin_items.push(id.name.clone());
        origin_items.push(id.version.to_string());
        origin_items.push(id.publisher.clone());
    }
    let origin = encode_list(origin_items.iter().map(|s| s.as_bytes()));
    let headers = encode_list(
        meta.headers
            .iter()
            .flat_map(|(k, v)| [k.as_bytes(), v.as_bytes()]),
    );
    // 0 表示没有 deadline，DEADLINE_NONE 保留给显式无超时，因此有效毫秒数限制在 [1, DEADLINE_NONE - 1]
    let deadline_ms = meta.deadline.map_or(0, |d| {
        let remaining = d.saturating_duration_since(Instant::now()).as_millis();
        u64::try_from(remaining)
            .unwrap_or(zpf_abi::DEADLINE_NONE - 1)
            .clamp(1, zpf_abi::DEADLINE_NONE - 1)
    });
    ZCall {
        call_id,
        method: owned_string(&method),
        payload: owned_bytes(payload),
        codec: codec_to_u8(codec),
        _pad: [0; 7],
        caller: owned_string(&caller),
        origin: owned_bytes(origin),
        traceparent: owned_string(meta.traceparent.as_deref().unwrap_or("")),
        headers: owned_bytes(headers),
        handles: owned_bytes(encode_handles(&handles)),
        deadline_ms,
        object_id,
    }
}

// ---------------------------------------------------------------------------
// 流帧
// ---------------------------------------------------------------------------

/// 持有插件交来的 `ZFrame`，丢弃时释放数据缓冲。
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
        let data = unsafe { copy_of(&self.0.data) };
        match self.0.kind {
            frame_kind::DATA => Ok(Frame::Data(data)),
            frame_kind::END => Ok(Frame::End),
            frame_kind::ERROR => {
                let message = String::from_utf8_lossy(&data).into_owned();
                Ok(Frame::Error(match ErrorCode::from_u32(self.0.code) {
                    Some(code) => ZpfError {
                        code,
                        message,
                        details: None,
                        retryable: self.0.retryable != 0,
                        fatal: code == ErrorCode::PluginFault && self.0._pad[0] != 1,
                    },
                    None => ZpfError::new(
                        ErrorCode::Internal,
                        format!("插件的错误帧带有未知的状态码 {}: {message}", self.0.code),
                    ),
                }))
            }
            other => Err(invalid(format!("未知的帧类型 {other}"))),
        }
    }
}

/// 把内核的 [`Frame`] 变成交给插件的 `ZFrame`。
pub(crate) fn frame_to_z(frame: Frame) -> ZFrame {
    match frame {
        Frame::Data(data) => ZFrame {
            kind: frame_kind::DATA,
            code: 0,
            retryable: 0,
            _pad: [0; 7],
            data: owned_bytes(data),
        },
        Frame::End => ZFrame {
            kind: frame_kind::END,
            code: 0,
            retryable: 0,
            _pad: [0; 7],
            data: ZBytes::EMPTY,
        },
        Frame::Error(err) => {
            let mut pad = [0u8; 7];
            if err.code == ErrorCode::PluginFault && !err.fatal {
                pad[0] = 1;
            }
            ZFrame {
                kind: frame_kind::ERROR,
                code: err.code.as_u32(),
                retryable: u8::from(err.retryable),
                _pad: pad,
                data: owned_string(&err.message),
            }
        }
    }
}
