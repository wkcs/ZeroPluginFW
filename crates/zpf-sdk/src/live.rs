//! 插件侧活集合（[`LiveServiceSet`]）与句柄失效通知（`M-13`）高层封装。
//!
//! 底层通过内核内置元契约 `zpf.kernel/registry@1.0.0` 通信，完全基于既有 C ABI 原语，
//! 且自带零依赖最小确定性 CBOR 编解码器，不引入任何额外外部 crate 依赖。

use std::collections::BTreeMap;

use bytes::Bytes;
use zpf_abi::handle::BORROW_FLAG;

use crate::error::{Error, ErrorCode, Result};
use crate::host::HostContext;
use crate::stream::StreamEnd;
use crate::types::{Codec, Frame, Handle, InvokeOpts, ServiceRef};
use crate::wire::encode_handles;

const REGISTRY_INTERFACE_REQ: &str = "zpf.kernel/registry@^1";

/// 已发布能力的只读元数据（对应 `zpf:kernel/types.capability-info`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityInfo {
    pub interface_id: String,
    pub provider: String,
    pub attributes: BTreeMap<String, String>,
}

/// 活集合快照中的单个成员：同时持有其能力信息与已绑定到该具体实例的 `Sticky` [`Handle`]。
#[derive(Debug)]
pub struct LiveMember {
    pub info: CapabilityInfo,
    pub handle: Handle,
}

/// 能力增删事件（对应 `zpf:kernel/types.capability-event`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapabilityEvent {
    Added(CapabilityInfo),
    Removed(CapabilityInfo),
}

/// 动态活集合（01 章第 4.3 节）：支持无撕裂读取 `(version, members)` 快照并订阅成员增删流。
///
/// 丢弃 [`LiveServiceSet`] 时，其底层匿名对象句柄自动向内核发送 `$release` 回收资源。
#[derive(Debug)]
pub struct LiveServiceSet {
    ctx: HostContext,
    handle: Handle,
}

impl LiveServiceSet {
    pub(crate) async fn lookup(ctx: &HostContext, req: &str, selector: &str) -> Result<Self> {
        let reg_ref = ctx.lookup_one(
            REGISTRY_INTERFACE_REQ,
            "",
            crate::types::BindMode::Rebindable,
        )?;
        let payload = encode_lookup_args(req, selector);
        let call_res = ctx
            .invoke(
                reg_ref,
                "lookup-all",
                payload,
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await;
        let _ = ctx.release(reg_ref);
        let reply = call_res?;
        let handle_id = decode_u64_result(&reply.payload)?;
        Ok(Self {
            ctx: ctx.clone(),
            handle: ctx.adopt_raw_handle(handle_id),
        })
    }

    /// 底层 `ServiceSet` 匿名对象的句柄引用。
    pub fn service_ref(&self) -> ServiceRef {
        self.handle.service()
    }

    /// 查询当前注册表快照的单调递增版本号。
    pub async fn version(&self) -> Result<u64> {
        let reply = self
            .ctx
            .invoke(
                self.handle.service(),
                "version",
                Bytes::from_static(&[0xa0]),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await?;
        decode_u64(&reply.payload)
    }

    /// 原子取得当前 `(version, members)` 快照，每个成员附带一个独立的 `Sticky` [`Handle`]。
    pub async fn snapshot(&self) -> Result<(u64, Vec<LiveMember>)> {
        let reply = self
            .ctx
            .invoke(
                self.handle.service(),
                "snapshot",
                Bytes::from_static(&[0xa0]),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await?;
        let (version, infos) = decode_snapshot(&reply.payload)?;
        if infos.len() != reply.handles.len() {
            return Err(Error::internal(format!(
                "ServiceSet.snapshot 元数据条数 ({}) 与句柄数 ({}) 不一致",
                infos.len(),
                reply.handles.len()
            )));
        }
        let members = infos
            .into_iter()
            .zip(reply.handles)
            .map(|(info, handle)| LiveMember { info, handle })
            .collect();
        Ok((version, members))
    }

    /// 打开成员变更事件流（默认豁免超时 `@timeout(none)`）。
    pub async fn watch(&self) -> Result<LiveServiceWatch> {
        let opts = InvokeOpts {
            no_deadline: true,
            ..InvokeOpts::default()
        };
        let end = self
            .ctx
            .open_stream(
                self.handle.service(),
                "watch",
                Bytes::from_static(&[0xa0]),
                Codec::Cbor,
                opts,
            )
            .await?;
        Ok(LiveServiceWatch { end })
    }
}

/// [`LiveServiceSet::watch`] 返回的事件流读取器。
pub struct LiveServiceWatch {
    end: StreamEnd,
}

impl LiveServiceWatch {
    /// 等待下一条匹配的成员加入或离开事件；流正常结束返回 `Ok(None)`。
    pub async fn next(&mut self) -> Result<Option<CapabilityEvent>> {
        match self.end.rx.recv().await {
            None | Some(Frame::End) => Ok(None),
            Some(Frame::Error(err)) => Err(err),
            Some(Frame::Data(bytes)) => decode_capability_event(&bytes).map(Some),
        }
    }
}

pub(crate) async fn wait_handle_invalidated(ctx: &HostContext, target: ServiceRef) -> Result<()> {
    let reg_ref = ctx.lookup_one(
        REGISTRY_INTERFACE_REQ,
        "",
        crate::types::BindMode::Rebindable,
    )?;
    let opts = InvokeOpts {
        no_deadline: true,
        ..InvokeOpts::default()
    };
    let wire_handles = encode_handles(std::iter::once(target.0 | BORROW_FLAG));
    let opened = ctx
        .open_stream_raw_handles(
            reg_ref,
            "watch-handle",
            Bytes::from_static(&[0xa0]),
            Codec::Cbor,
            opts,
            &wire_handles,
        )
        .await;
    let _ = ctx.release(reg_ref);
    let mut end = opened?;
    match end.rx.recv().await {
        Some(Frame::Data(_)) | Some(Frame::End) => Ok(()),
        Some(Frame::Error(err)) => Err(err),
        None => Err(Error::cancelled("句柄失效监听流提前关闭")),
    }
}

/// ADR-011 结构化日志发送：优先路由到 `zpf.log/sink@^1`；当未安装或未声明 `zpf.log` 时自动通过 `ZHostApi.log` 回退。
pub(crate) async fn emit_structured_log(
    ctx: &HostContext,
    level: crate::types::LogLevel,
    target: &str,
    message: &str,
    fields: &[(&str, &str)],
) {
    if let Ok(sink) = ctx.lookup_one("zpf.log/sink@^1", "", crate::types::BindMode::Rebindable) {
        let payload = encode_log_emit_args(level, target, message, fields);
        let res = ctx
            .invoke(sink, "emit", payload, Codec::Cbor, InvokeOpts::default())
            .await;
        let _ = ctx.release(sink);
        if res.is_ok() {
            return;
        }
    }
    if fields.is_empty() {
        ctx.log(level, &format!("[{target}] {message}"));
    } else {
        let kvs: Vec<String> = fields.iter().map(|(k, v)| format!("{k}={v}")).collect();
        ctx.log(level, &format!("[{target}] {message} ({})", kvs.join(", ")));
    }
}

fn encode_log_emit_args(
    level: crate::types::LogLevel,
    target: &str,
    message: &str,
    fields: &[(&str, &str)],
) -> Bytes {
    let ts_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    let level_str = match level {
        crate::types::LogLevel::Trace => "trace",
        crate::types::LogLevel::Debug => "debug",
        crate::types::LogLevel::Info => "info",
        crate::types::LogLevel::Warn => "warn",
        crate::types::LogLevel::Error => "error",
    };
    let mut ts_bytes = Vec::with_capacity(9);
    write_head(&mut ts_bytes, 0, ts_ms);

    let mut fields_arr = Vec::new();
    write_head(&mut fields_arr, 4, fields.len() as u64);
    for (k, v) in fields {
        let mut kv = vec![
            (cbor_text("key"), cbor_text(k)),
            (cbor_text("value"), cbor_text(v)),
        ];
        kv.sort_by(|a, b| a.0.cmp(&b.0));
        write_head(&mut fields_arr, 5, 2);
        for (ek, ev) in kv {
            fields_arr.extend_from_slice(&ek);
            fields_arr.extend_from_slice(&ev);
        }
    }

    let mut rec_entries = vec![
        (cbor_text("timestamp-ms"), ts_bytes),
        (cbor_text("plugin"), cbor_text("")),
        (cbor_text("level"), cbor_text(level_str)),
        (cbor_text("target"), cbor_text(target)),
        (cbor_text("message"), cbor_text(message)),
        (cbor_text("fields"), fields_arr),
    ];
    rec_entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut rec = Vec::new();
    write_head(&mut rec, 5, rec_entries.len() as u64);
    for (k, v) in rec_entries {
        rec.extend_from_slice(&k);
        rec.extend_from_slice(&v);
    }

    let mut outer = Vec::new();
    write_head(&mut outer, 5, 1);
    outer.extend_from_slice(&cbor_text("entry"));
    outer.extend_from_slice(&rec);
    Bytes::from(outer)
}

// ---------------------------------------------------------------------------
// 零依赖最小确定性 CBOR 编解码（RFC 8949）
// ---------------------------------------------------------------------------

fn write_head(out: &mut Vec<u8>, major: u8, arg: u64) {
    let m = major << 5;
    if arg < 24 {
        out.push(m | arg as u8);
    } else if arg <= u64::from(u8::MAX) {
        out.push(m | 24);
        out.push(arg as u8);
    } else if arg <= u64::from(u16::MAX) {
        out.push(m | 25);
        out.extend_from_slice(&(arg as u16).to_be_bytes());
    } else if arg <= u64::from(u32::MAX) {
        out.push(m | 26);
        out.extend_from_slice(&(arg as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&arg.to_be_bytes());
    }
}

fn cbor_text(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() + 2);
    write_head(&mut out, 3, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
    out
}

fn encode_lookup_args(req: &str, selector: &str) -> Bytes {
    let mut entries = vec![
        (cbor_text("interface-req"), cbor_text(req)),
        (
            cbor_text("selector"),
            if selector.is_empty() {
                vec![0xf6]
            } else {
                cbor_text(selector)
            },
        ),
    ];
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out = Vec::new();
    write_head(&mut out, 5, entries.len() as u64);
    for (k, v) in entries {
        out.extend_from_slice(&k);
        out.extend_from_slice(&v);
    }
    Bytes::from(out)
}

#[derive(Debug, Clone)]
enum CVal {
    Uint(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<CVal>),
    Map(Vec<(String, CVal)>),
    Bool(bool),
    Null,
}

fn read_head(input: &[u8], pos: &mut usize) -> Result<(u8, u64)> {
    if *pos >= input.len() {
        return Err(Error::internal("CBOR 意外截断"));
    }
    let b = input[*pos];
    *pos += 1;
    let major = b >> 5;
    let info = b & 0x1f;
    let arg = match info {
        0..=23 => u64::from(info),
        24 => {
            if *pos >= input.len() {
                return Err(Error::internal("CBOR u8 长度截断"));
            }
            let v = input[*pos];
            *pos += 1;
            u64::from(v)
        }
        25 => {
            if *pos + 2 > input.len() {
                return Err(Error::internal("CBOR u16 长度截断"));
            }
            let v = u16::from_be_bytes([input[*pos], input[*pos + 1]]);
            *pos += 2;
            u64::from(v)
        }
        26 => {
            if *pos + 4 > input.len() {
                return Err(Error::internal("CBOR u32 长度截断"));
            }
            let v = u32::from_be_bytes([
                input[*pos],
                input[*pos + 1],
                input[*pos + 2],
                input[*pos + 3],
            ]);
            *pos += 4;
            u64::from(v)
        }
        27 => {
            if *pos + 8 > input.len() {
                return Err(Error::internal("CBOR u64 长度截断"));
            }
            let mut arr = [0u8; 8];
            arr.copy_from_slice(&input[*pos..*pos + 8]);
            *pos += 8;
            u64::from_be_bytes(arr)
        }
        _ => return Err(Error::internal("不支持不定长或保留 CBOR 头")),
    };
    Ok((major, arg))
}

fn read_val(input: &[u8], pos: &mut usize) -> Result<CVal> {
    let (major, arg) = read_head(input, pos)?;
    match major {
        0 => Ok(CVal::Uint(arg)),
        2 => {
            let len = usize::try_from(arg).map_err(|_| Error::internal("CBOR 字节串过长"))?;
            if *pos + len > input.len() {
                return Err(Error::internal("CBOR 字节串内容截断"));
            }
            let out = input[*pos..*pos + len].to_vec();
            *pos += len;
            Ok(CVal::Bytes(out))
        }
        3 => {
            let len = usize::try_from(arg).map_err(|_| Error::internal("CBOR 字符串过长"))?;
            if *pos + len > input.len() {
                return Err(Error::internal("CBOR 字符串内容截断"));
            }
            let s = std::str::from_utf8(&input[*pos..*pos + len])
                .map_err(|_| Error::internal("CBOR 字符串非合法 UTF-8"))?
                .to_string();
            *pos += len;
            Ok(CVal::Text(s))
        }
        4 => {
            let len = usize::try_from(arg).map_err(|_| Error::internal("CBOR 数组过长"))?;
            let mut items = Vec::with_capacity(len.min(256));
            for _ in 0..len {
                items.push(read_val(input, pos)?);
            }
            Ok(CVal::Array(items))
        }
        5 => {
            let len = usize::try_from(arg).map_err(|_| Error::internal("CBOR Map 过长"))?;
            let mut entries = Vec::with_capacity(len.min(64));
            for _ in 0..len {
                let k = match read_val(input, pos)? {
                    CVal::Text(s) => s,
                    _ => return Err(Error::internal("CBOR Map 键必须为字符串")),
                };
                let v = read_val(input, pos)?;
                entries.push((k, v));
            }
            Ok(CVal::Map(entries))
        }
        7 => match arg {
            20 => Ok(CVal::Bool(false)),
            21 => Ok(CVal::Bool(true)),
            22 => Ok(CVal::Null),
            _ => Err(Error::internal("未知的 CBOR simple 值")),
        },
        _ => Err(Error::internal("不支持的 CBOR 主类型")),
    }
}

fn parse_full(bytes: &[u8]) -> Result<CVal> {
    let mut pos = 0;
    let val = read_val(bytes, &mut pos)?;
    if pos != bytes.len() {
        return Err(Error::internal("CBOR 载荷存在尾随多余字节"));
    }
    Ok(val)
}

fn map_get<'a>(entries: &'a [(String, CVal)], key: &str) -> Option<&'a CVal> {
    entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn decode_u64(bytes: &[u8]) -> Result<u64> {
    match parse_full(bytes)? {
        CVal::Uint(v) => Ok(v),
        _ => Err(Error::internal("期望无符号整数 u64")),
    }
}

fn decode_kernel_error(val: &CVal) -> Result<Error> {
    let CVal::Map(entries) = val else {
        return Err(Error::internal("kernel-error 必须是 Map"));
    };
    let code_u32 = match map_get(entries, "code") {
        Some(CVal::Uint(c)) => u32::try_from(*c).unwrap_or(10),
        _ => 10,
    };
    let message = match map_get(entries, "message") {
        Some(CVal::Text(s)) => s.clone(),
        _ => "未知错误".to_string(),
    };
    let retryable = matches!(map_get(entries, "retryable"), Some(CVal::Bool(true)));
    let details = match map_get(entries, "details") {
        Some(CVal::Bytes(b)) => Some(Bytes::from(b.clone())),
        _ => None,
    };
    let code = ErrorCode::from_u32(code_u32).unwrap_or(ErrorCode::Internal);
    let mut err = Error::new(code, message).with_retryable(retryable);
    if let Some(d) = details {
        err = err.with_details(d);
    }
    Ok(err)
}

fn decode_u64_result(bytes: &[u8]) -> Result<u64> {
    let CVal::Map(entries) = parse_full(bytes)? else {
        return Err(Error::internal("result 必须是单键 Map"));
    };
    if let Some(CVal::Uint(v)) = map_get(&entries, "ok") {
        return Ok(*v);
    }
    if let Some(err_val) = map_get(&entries, "err") {
        return Err(decode_kernel_error(err_val)?);
    }
    Err(Error::internal("result Map 缺少 ok/err 分支"))
}

fn decode_cap_info(val: &CVal) -> Result<CapabilityInfo> {
    let CVal::Map(entries) = val else {
        return Err(Error::internal("capability-info 必须是 Map"));
    };
    let interface_id = match map_get(entries, "interface-id") {
        Some(CVal::Text(s)) => s.clone(),
        _ => return Err(Error::internal("capability-info 缺少 interface-id")),
    };
    let provider = match map_get(entries, "provider") {
        Some(CVal::Text(s)) => s.clone(),
        _ => return Err(Error::internal("capability-info 缺少 provider")),
    };
    let mut attributes = BTreeMap::new();
    if let Some(CVal::Array(items)) = map_get(entries, "attributes") {
        for item in items {
            let CVal::Map(kv) = item else {
                return Err(Error::internal("attribute 必须是 Map"));
            };
            if let (Some(CVal::Text(k)), Some(CVal::Text(v))) =
                (map_get(kv, "key"), map_get(kv, "value"))
            {
                attributes.insert(k.clone(), v.clone());
            }
        }
    }
    Ok(CapabilityInfo {
        interface_id,
        provider,
        attributes,
    })
}

fn decode_snapshot(bytes: &[u8]) -> Result<(u64, Vec<CapabilityInfo>)> {
    let CVal::Map(entries) = parse_full(bytes)? else {
        return Err(Error::internal("snapshot 应答必须是 Map"));
    };
    let version = match map_get(&entries, "version") {
        Some(CVal::Uint(v)) => *v,
        _ => return Err(Error::internal("snapshot 缺少 version")),
    };
    let CVal::Array(raw_members) =
        map_get(&entries, "members").ok_or_else(|| Error::internal("snapshot 缺少 members"))?
    else {
        return Err(Error::internal("snapshot.members 必须是数组"));
    };
    let mut infos = Vec::with_capacity(raw_members.len());
    for item in raw_members {
        infos.push(decode_cap_info(item)?);
    }
    Ok((version, infos))
}

fn decode_capability_event(bytes: &[u8]) -> Result<CapabilityEvent> {
    let CVal::Map(entries) = parse_full(bytes)? else {
        return Err(Error::internal("capability-event 必须是单键 Map"));
    };
    if let Some(added) = map_get(&entries, "added") {
        return Ok(CapabilityEvent::Added(decode_cap_info(added)?));
    }
    if let Some(removed) = map_get(&entries, "removed") {
        return Ok(CapabilityEvent::Removed(decode_cap_info(removed)?));
    }
    Err(Error::internal("未知的 capability-event 分支"))
}
