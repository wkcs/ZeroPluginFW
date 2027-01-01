//! 内置元契约（`zpf:kernel@1.0.0` / `@2.0.0`）的确定性 CBOR 编解码（RFC 8949 第 4.2 节）。
//!
//! 编码规则与 `zpf-codec` 严格保持逐字节一致：
//! - 整数与长度采用最短编码，不使用不定长；
//! - `record` 与多参数请求编码为按已编码键字节序（先短后长、同长字典序）排列的 Map；
//! - `option<T>`：`None` 为 `null`（`0xf6`），`Some(v)` 直接编码 `v`；
//! - `list<u8>` 编码为 CBOR 字节串（major 2），解码同时兼容字节串与 `u8` 数组；
//! - `enum` 编码为 kebab-case 文本；带载荷 `variant` 与 `result<T, E>` 编码为单键 Map。

use std::time::UNIX_EPOCH;

use bytes::Bytes;
use ciborium::value::Value as CValue;

use crate::error::{ErrorCode, Result, ZpfError};
use crate::kernel::{AuditEvent, GrantOutcome, PluginStatus, UnloadPolicy};
use crate::registry::{Entry, RegistryEvent};
use crate::state::{LifecycleEvent, PluginState};

pub(crate) fn write_head(out: &mut Vec<u8>, major: u8, arg: u64) {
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

pub(crate) fn text_bytes(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() + 2);
    write_head(&mut out, 3, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
    out
}

pub(crate) fn u64_bytes(v: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(9);
    write_head(&mut out, 0, v);
    out
}

pub(crate) fn bool_bytes(v: bool) -> Vec<u8> {
    vec![if v { 0xf5 } else { 0xf4 }]
}

pub(crate) fn null_bytes() -> Vec<u8> {
    vec![0xf6]
}

/// 句柄槽位 CBOR 标签号（ADR-006，与 `zpf_codec::serde_support::HANDLE_TAG` 一致）。
pub(crate) const HANDLE_TAG: u64 = 40101;

/// 将有符号 64 位整数编码为确定性 CBOR（负数走 major 1）。
#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn i64_bytes(v: i64) -> Vec<u8> {
    let mut out = Vec::with_capacity(9);
    if v >= 0 {
        write_head(&mut out, 0, v as u64);
    } else {
        write_head(&mut out, 1, (-1 - i128::from(v)) as u64);
    }
    out
}

/// 将有符号 32 位整数编码为确定性 CBOR（负数走 major 1）。
#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn i32_bytes(v: i32) -> Vec<u8> {
    i64_bytes(i64::from(v))
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn opt_u64_bytes(opt: Option<u64>) -> Vec<u8> {
    match opt {
        Some(v) => u64_bytes(v),
        None => null_bytes(),
    }
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn opt_bytes_val(opt: Option<&[u8]>) -> Vec<u8> {
    match opt {
        Some(b) => byte_string_bytes(b),
        None => null_bytes(),
    }
}

/// 将句柄下标编码为 CBOR Tag `40101` 包裹的 `u32`（`index == 0` 时为 `d9 9c a5 00`）。
pub(crate) fn handle_slot_bytes(index: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(8);
    write_head(&mut out, 6, HANDLE_TAG);
    write_head(&mut out, 0, u64::from(index));
    out
}

pub(crate) fn encode_handle_slot(index: u32) -> Bytes {
    Bytes::from(handle_slot_bytes(index))
}

pub(crate) fn encode_text_val(s: &str) -> Bytes {
    Bytes::from(text_bytes(s))
}

/// 将 `serde_json::Value` 递归按键 UTF-8 字典序规范化并编码为紧凑 JSON 字节（无多余空白）。
#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn encode_json_value_canonical(value: &serde_json::Value) -> Vec<u8> {
    fn write_val(v: &serde_json::Value, out: &mut Vec<u8>) {
        match v {
            serde_json::Value::Null => out.extend_from_slice(b"null"),
            serde_json::Value::Bool(b) => {
                out.extend_from_slice(if *b { b"true" } else { b"false" });
            }
            serde_json::Value::Number(n) => {
                serde_json::to_writer(&mut *out, n).expect("serde_json::Number 序列化不会失败");
            }
            serde_json::Value::String(s) => {
                serde_json::to_writer(&mut *out, s).expect("字符串序列化为 JSON 不会失败");
            }
            serde_json::Value::Array(items) => {
                out.push(b'[');
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        out.push(b',');
                    }
                    write_val(item, out);
                }
                out.push(b']');
            }
            serde_json::Value::Object(map) => {
                // 显式按 UTF-8 字节字典序排序，确保即使上游启用 preserve_order 也能输出确定性字节
                let mut entries: Vec<(&String, &serde_json::Value)> = map.iter().collect();
                entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
                out.push(b'{');
                for (idx, (k, val)) in entries.into_iter().enumerate() {
                    if idx > 0 {
                        out.push(b',');
                    }
                    serde_json::to_writer(&mut *out, k).expect("键序列化为 JSON 不会失败");
                    out.push(b':');
                    write_val(val, out);
                }
                out.push(b'}');
            }
        }
    }

    let mut out = Vec::new();
    write_val(value, &mut out);
    out
}

pub(crate) fn byte_string_bytes(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len() + 5);
    write_head(&mut out, 2, b.len() as u64);
    out.extend_from_slice(b);
    out
}

pub(crate) fn opt_text_bytes(opt: Option<&str>) -> Vec<u8> {
    match opt {
        Some(s) => text_bytes(s),
        None => null_bytes(),
    }
}

pub(crate) fn sorted_map_bytes(mut entries: Vec<(Vec<u8>, Vec<u8>)>) -> Vec<u8> {
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out = Vec::new();
    write_head(&mut out, 5, entries.len() as u64);
    for (k, v) in entries {
        out.extend_from_slice(&k);
        out.extend_from_slice(&v);
    }
    out
}

pub(crate) fn plugin_state_str(state: PluginState) -> &'static str {
    match state {
        PluginState::Discovered => "discovered",
        PluginState::Resolved => "resolved",
        PluginState::Loaded => "loaded",
        PluginState::Initialized => "initialized",
        PluginState::Active => "active",
        PluginState::Stopping => "stopping",
        PluginState::Stopped => "stopped",
        PluginState::Unloaded => "unloaded",
        PluginState::Failed => "failed",
    }
}

pub(crate) fn encode_plugin_status_list(list: &[PluginStatus]) -> Bytes {
    let mut out = Vec::new();
    write_head(&mut out, 4, list.len() as u64);
    for item in list {
        let rec = sorted_map_bytes(vec![
            (text_bytes("name"), text_bytes(&item.name)),
            (
                text_bytes("state"),
                text_bytes(plugin_state_str(item.state)),
            ),
            (text_bytes("reason"), opt_text_bytes(item.reason.as_deref())),
        ]);
        out.extend_from_slice(&rec);
    }
    Bytes::from(out)
}

pub(crate) fn encode_lifecycle_event(ev: &LifecycleEvent) -> Bytes {
    let ts_ms = ev
        .at
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    let rec = sorted_map_bytes(vec![
        (text_bytes("plugin"), text_bytes(&ev.plugin)),
        (
            text_bytes("from-state"),
            text_bytes(plugin_state_str(ev.from)),
        ),
        (text_bytes("to-state"), text_bytes(plugin_state_str(ev.to))),
        (text_bytes("reason"), opt_text_bytes(ev.reason.as_deref())),
        (text_bytes("timestamp-ms"), u64_bytes(ts_ms)),
    ]);
    Bytes::from(rec)
}

pub(crate) fn encode_audit_event(ev: &AuditEvent) -> Bytes {
    let (case, msg) = match ev {
        AuditEvent::TrustDecision(s) => ("trust-decision", s.as_str()),
        AuditEvent::EffectivePermissions(s) => ("effective-permissions", s.as_str()),
        AuditEvent::AclDenied(s) => ("acl-denied", s.as_str()),
        AuditEvent::ManagementOp(s) => ("management-op", s.as_str()),
        AuditEvent::GrantsUpdated(s) => ("grants-updated", s.as_str()),
        AuditEvent::HandleTransferred(s) => ("handle-transferred", s.as_str()),
        AuditEvent::DangerousOption(s) => ("dangerous-option", s.as_str()),
    };
    Bytes::from(sorted_map_bytes(vec![(text_bytes(case), text_bytes(msg))]))
}

pub(crate) fn encode_kernel_error_bytes(err: &ZpfError) -> Vec<u8> {
    let details = match &err.details {
        Some(b) => byte_string_bytes(b),
        None => null_bytes(),
    };
    sorted_map_bytes(vec![
        (text_bytes("code"), u64_bytes(u64::from(err.code.as_u32()))),
        (text_bytes("message"), text_bytes(&err.message)),
        (text_bytes("details"), details),
        (text_bytes("retryable"), bool_bytes(err.retryable)),
    ])
}

pub(crate) fn encode_unit_result(res: &Result<()>) -> Bytes {
    let map = match res {
        Ok(()) => sorted_map_bytes(vec![(text_bytes("ok"), null_bytes())]),
        Err(e) => sorted_map_bytes(vec![(text_bytes("err"), encode_kernel_error_bytes(e))]),
    };
    Bytes::from(map)
}

pub(crate) fn encode_grant_outcome_result(res: &Result<GrantOutcome>) -> Bytes {
    let map = match res {
        Ok(outcome) => {
            let s = match outcome {
                GrantOutcome::Applied => "applied",
                GrantOutcome::RestartRequired => "restart-required",
            };
            sorted_map_bytes(vec![(text_bytes("ok"), text_bytes(s))])
        }
        Err(e) => sorted_map_bytes(vec![(text_bytes("err"), encode_kernel_error_bytes(e))]),
    };
    Bytes::from(map)
}

pub(crate) fn parse_cbor_map(bytes: &[u8]) -> Result<Vec<(String, CValue)>> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let mut rest = bytes;
    let cv: CValue = ciborium::de::from_reader(&mut rest).map_err(|e| {
        ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("CBOR 请求载荷解码失败: {e}"),
        )
    })?;
    if !rest.is_empty() {
        return Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("CBOR 请求载荷末尾存在 {} 个多余字节", rest.len()),
        ));
    }
    let CValue::Map(entries) = cv else {
        return Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            "请求参数必须是 CBOR Map",
        ));
    };
    let mut out = Vec::with_capacity(entries.len());
    for (k, v) in entries {
        if let CValue::Text(key) = k {
            out.push((key, v));
        }
    }
    Ok(out)
}

pub(crate) fn require_str_field(fields: &[(String, CValue)], name: &str) -> Result<String> {
    let Some((_, val)) = fields.iter().find(|(k, _)| k == name) else {
        return Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("缺少必需参数 `{name}`"),
        ));
    };
    match val {
        CValue::Text(s) => Ok(s.clone()),
        _ => Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("参数 `{name}` 必须是字符串"),
        )),
    }
}

pub(crate) fn decode_bytes_value(val: &CValue, name: &str) -> Result<Bytes> {
    match val {
        CValue::Bytes(b) => Ok(Bytes::copy_from_slice(b)),
        CValue::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                let CValue::Integer(int) = item else {
                    return Err(ZpfError::new(
                        ErrorCode::InvalidArgument,
                        format!("参数 `{name}[{idx}]` 必须是 u8 整数"),
                    ));
                };
                let raw = i128::from(*int);
                let byte = u8::try_from(raw).map_err(|_| {
                    ZpfError::new(
                        ErrorCode::InvalidArgument,
                        format!("参数 `{name}[{idx}]` 超出 u8 范围: {raw}"),
                    )
                })?;
                out.push(byte);
            }
            Ok(Bytes::from(out))
        }
        _ => Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("参数 `{name}` 必须是字节串或 u8 数组"),
        )),
    }
}

pub(crate) fn require_bytes_field(fields: &[(String, CValue)], name: &str) -> Result<Bytes> {
    let Some((_, val)) = fields.iter().find(|(k, _)| k == name) else {
        return Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("缺少必需参数 `{name}`"),
        ));
    };
    decode_bytes_value(val, name)
}

pub(crate) fn decode_empty_args(bytes: &[u8]) -> Result<()> {
    let _ = parse_cbor_map(bytes)?;
    Ok(())
}

pub(crate) fn decode_install_args(bytes: &[u8]) -> Result<String> {
    let fields = parse_cbor_map(bytes)?;
    require_str_field(&fields, "spec")
}

pub(crate) fn decode_unload_args(bytes: &[u8]) -> Result<(String, UnloadPolicy)> {
    let fields = parse_cbor_map(bytes)?;
    let plugin = require_str_field(&fields, "plugin")?;
    let policy_raw = require_str_field(&fields, "policy")?;
    let policy = match policy_raw.as_str() {
        "block" => UnloadPolicy::Block,
        "cascade" => UnloadPolicy::Cascade,
        "detach" => UnloadPolicy::Detach,
        other => {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                format!("未知的 unload-policy `{other}`（支持 block、cascade、detach）"),
            ))
        }
    };
    Ok((plugin, policy))
}

pub(crate) fn decode_upgrade_args(bytes: &[u8]) -> Result<(String, String)> {
    let fields = parse_cbor_map(bytes)?;
    let plugin = require_str_field(&fields, "plugin")?;
    let spec = require_str_field(&fields, "spec")?;
    Ok((plugin, spec))
}

pub(crate) fn decode_restart_args(bytes: &[u8]) -> Result<String> {
    let fields = parse_cbor_map(bytes)?;
    require_str_field(&fields, "plugin")
}

pub(crate) fn decode_update_grants_args(bytes: &[u8]) -> Result<(String, Bytes)> {
    let fields = parse_cbor_map(bytes)?;
    let plugin = require_str_field(&fields, "plugin")?;
    let grants = require_bytes_field(&fields, "grants")?;
    Ok((plugin, grants))
}

pub(crate) fn encode_capability_info_bytes(entry: &Entry) -> Vec<u8> {
    let mut attrs_out = Vec::new();
    write_head(&mut attrs_out, 4, entry.attrs.len() as u64);
    for (k, v) in &entry.attrs {
        let item = sorted_map_bytes(vec![
            (text_bytes("key"), text_bytes(k)),
            (text_bytes("value"), text_bytes(v)),
        ]);
        attrs_out.extend_from_slice(&item);
    }
    let provider = format!("{}@{}", entry.plugin.name, entry.plugin.version);
    sorted_map_bytes(vec![
        (
            text_bytes("interface-id"),
            text_bytes(&entry.interface.to_string()),
        ),
        (text_bytes("provider"), text_bytes(&provider)),
        (text_bytes("attributes"), attrs_out),
    ])
}

pub(crate) fn encode_capability_info_list(entries: &[std::sync::Arc<Entry>]) -> Bytes {
    let mut out = Vec::new();
    write_head(&mut out, 4, entries.len() as u64);
    for entry in entries {
        out.extend_from_slice(&encode_capability_info_bytes(entry));
    }
    Bytes::from(out)
}

pub(crate) fn encode_capability_event(ev: &RegistryEvent) -> Bytes {
    let map = match ev {
        RegistryEvent::Added(entry) => sorted_map_bytes(vec![(
            text_bytes("added"),
            encode_capability_info_bytes(entry),
        )]),
        RegistryEvent::Removed(entry) => sorted_map_bytes(vec![(
            text_bytes("removed"),
            encode_capability_info_bytes(entry),
        )]),
    };
    Bytes::from(map)
}

pub(crate) fn encode_u64_result(res: &Result<u64>) -> Bytes {
    let map = match res {
        Ok(v) => sorted_map_bytes(vec![(text_bytes("ok"), u64_bytes(*v))]),
        Err(e) => sorted_map_bytes(vec![(text_bytes("err"), encode_kernel_error_bytes(e))]),
    };
    Bytes::from(map)
}

pub(crate) fn encode_u64_val(v: u64) -> Bytes {
    Bytes::from(u64_bytes(v))
}

pub(crate) fn encode_serviceset_snapshot(version: u64, entries: &[std::sync::Arc<Entry>]) -> Bytes {
    let members = encode_capability_info_list(entries);
    Bytes::from(sorted_map_bytes(vec![
        (text_bytes("version"), u64_bytes(version)),
        (text_bytes("members"), members.to_vec()),
    ]))
}

pub(crate) fn encode_handle_invalidated() -> Bytes {
    Bytes::from(sorted_map_bytes(vec![(
        text_bytes("invalidated"),
        bool_bytes(true),
    )]))
}

pub(crate) fn decode_register_args(bytes: &[u8]) -> Result<(String, Vec<(String, String)>)> {
    let fields = parse_cbor_map(bytes)?;
    let iface = if fields.iter().any(|(k, _)| k == "interface-id") {
        require_str_field(&fields, "interface-id")?
    } else {
        require_str_field(&fields, "interface")?
    };
    let mut attrs = Vec::new();
    if let Some((_, val)) = fields.iter().find(|(k, _)| k == "attributes") {
        match val {
            CValue::Null => {}
            CValue::Array(items) => {
                for (idx, item) in items.iter().enumerate() {
                    let CValue::Map(entries) = item else {
                        return Err(ZpfError::new(
                            ErrorCode::InvalidArgument,
                            format!("`attributes[{idx}]` 必须是包含 key/value 的 Map"),
                        ));
                    };
                    let mut pair_fields = Vec::with_capacity(entries.len());
                    for (k, v) in entries {
                        if let CValue::Text(key) = k {
                            pair_fields.push((key.clone(), v.clone()));
                        }
                    }
                    let k = require_str_field(&pair_fields, "key")?;
                    let v = require_str_field(&pair_fields, "value")?;
                    attrs.push((k, v));
                }
            }
            CValue::Map(entries) => {
                for (k, v) in entries {
                    let (CValue::Text(ks), CValue::Text(vs)) = (k, v) else {
                        return Err(ZpfError::new(
                            ErrorCode::InvalidArgument,
                            "`attributes` Map 的键值必须全部是字符串",
                        ));
                    };
                    attrs.push((ks.clone(), vs.clone()));
                }
            }
            _ => {
                return Err(ZpfError::new(
                    ErrorCode::InvalidArgument,
                    "参数 `attributes` 必须是属性列表或键值 Map",
                ));
            }
        }
    }
    Ok((iface, attrs))
}

pub(crate) fn decode_unregister_args(bytes: &[u8]) -> Result<u64> {
    let fields = parse_cbor_map(bytes)?;
    let Some((_, val)) = fields.iter().find(|(k, _)| k == "registration") else {
        return Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            "缺少必需参数 `registration`",
        ));
    };
    let CValue::Integer(int) = val else {
        return Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            "参数 `registration` 必须是无符号整数",
        ));
    };
    u64::try_from(i128::from(*int)).map_err(|_| {
        ZpfError::new(
            ErrorCode::InvalidArgument,
            "参数 `registration` 超出 u64 范围",
        )
    })
}

pub(crate) fn decode_lookup_args(bytes: &[u8]) -> Result<(String, Option<String>, Option<String>)> {
    let fields = parse_cbor_map(bytes)?;
    let req = require_str_field(&fields, "interface-req")?;
    let selector = match fields.iter().find(|(k, _)| k == "selector") {
        None | Some((_, CValue::Null)) => None,
        Some((_, CValue::Text(s))) => Some(s.clone()),
        Some(_) => {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                "参数 `selector` 必须是字符串或 null",
            ))
        }
    };
    let mode = match fields.iter().find(|(k, _)| k == "mode") {
        None | Some((_, CValue::Null)) => None,
        Some((_, CValue::Text(s))) => Some(s.clone()),
        Some(_) => {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                "参数 `mode` 必须是字符串或 null",
            ))
        }
    };
    Ok((req, selector, mode))
}

pub(crate) fn decode_interface_req_args(bytes: &[u8]) -> Result<String> {
    if bytes.is_empty() {
        return Ok(String::new());
    }
    let fields = parse_cbor_map(bytes)?;
    match fields.iter().find(|(k, _)| k == "interface-req") {
        None | Some((_, CValue::Null)) => Ok(String::new()),
        Some((_, CValue::Text(s))) => Ok(s.clone()),
        Some(_) => Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            "参数 `interface-req` 必须是字符串或 null",
        )),
    }
}

// ---------------------------------------------------------------------------
// 通用字段解码辅助与 zpf:kernel@2.0.0（scope / ext / hook-handler）确定性 CBOR 编解码
// ---------------------------------------------------------------------------

pub(crate) fn opt_str_field(fields: &[(String, CValue)], name: &str) -> Result<Option<String>> {
    match fields.iter().find(|(k, _)| k == name) {
        None | Some((_, CValue::Null)) => Ok(None),
        Some((_, CValue::Text(s))) => Ok(Some(s.clone())),
        Some(_) => Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("参数 `{name}` 必须是字符串或 null"),
        )),
    }
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn opt_bytes_field(fields: &[(String, CValue)], name: &str) -> Result<Option<Bytes>> {
    match fields.iter().find(|(k, _)| k == name) {
        None | Some((_, CValue::Null)) => Ok(None),
        Some((_, val)) => Ok(Some(decode_bytes_value(val, name)?)),
    }
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn opt_u64_field(fields: &[(String, CValue)], name: &str) -> Result<Option<u64>> {
    match fields.iter().find(|(k, _)| k == name) {
        None | Some((_, CValue::Null)) => Ok(None),
        Some((_, CValue::Integer(int))) => {
            u64::try_from(i128::from(*int)).map(Some).map_err(|_| {
                ZpfError::new(
                    ErrorCode::InvalidArgument,
                    format!("参数 `{name}` 超出 u64 范围"),
                )
            })
        }
        Some(_) => Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("参数 `{name}` 必须是无符号整数或 null"),
        )),
    }
}

pub(crate) fn require_u64_field(fields: &[(String, CValue)], name: &str) -> Result<u64> {
    let Some((_, val)) = fields.iter().find(|(k, _)| k == name) else {
        return Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("缺少必需参数 `{name}`"),
        ));
    };
    let CValue::Integer(int) = val else {
        return Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("参数 `{name}` 必须是无符号整数"),
        ));
    };
    u64::try_from(i128::from(*int)).map_err(|_| {
        ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("参数 `{name}` 超出 u64 范围"),
        )
    })
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn require_u32_field(fields: &[(String, CValue)], name: &str) -> Result<u32> {
    let raw = require_u64_field(fields, name)?;
    u32::try_from(raw).map_err(|_| {
        ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("参数 `{name}` 超出 u32 范围: {raw}"),
        )
    })
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn require_i32_field(fields: &[(String, CValue)], name: &str) -> Result<i32> {
    let Some((_, val)) = fields.iter().find(|(k, _)| k == name) else {
        return Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("缺少必需参数 `{name}`"),
        ));
    };
    let CValue::Integer(int) = val else {
        return Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("参数 `{name}` 必须是 s32 整数"),
        ));
    };
    i32::try_from(i128::from(*int)).map_err(|_| {
        ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("参数 `{name}` 超出 i32 范围: {}", i128::from(*int)),
        )
    })
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn require_bool_field(fields: &[(String, CValue)], name: &str) -> Result<bool> {
    let Some((_, val)) = fields.iter().find(|(k, _)| k == name) else {
        return Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("缺少必需参数 `{name}`"),
        ));
    };
    match val {
        CValue::Bool(b) => Ok(*b),
        _ => Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("参数 `{name}` 必须是布尔值"),
        )),
    }
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn parse_cbor_sub_map(val: &CValue, name: &str) -> Result<Vec<(String, CValue)>> {
    let CValue::Map(entries) = val else {
        return Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("参数 `{name}` 必须是 CBOR Map"),
        ));
    };
    let mut out = Vec::with_capacity(entries.len());
    for (k, v) in entries {
        let CValue::Text(key) = k else {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                format!("参数 `{name}` 的 Map 键必须是字符串"),
            ));
        };
        out.push((key.clone(), v.clone()));
    }
    Ok(out)
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn decode_handle_slot_value(val: &CValue, name: &str) -> Result<u32> {
    match val {
        CValue::Tag(tag, inner) if *tag == HANDLE_TAG => match inner.as_ref() {
            CValue::Integer(int) => u32::try_from(i128::from(*int)).map_err(|_| {
                ZpfError::new(
                    ErrorCode::InvalidArgument,
                    format!("句柄参数 `{name}` 的槽位下标超出 u32 范围"),
                )
            }),
            _ => Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                format!("句柄参数 `{name}` 的标签载荷必须是 u32 整数"),
            )),
        },
        CValue::Tag(tag, _) => Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("句柄参数 `{name}` 的标签号必须是 {HANDLE_TAG}，实际是 {tag}"),
        )),
        _ => Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("句柄参数 `{name}` 必须带 CBOR 标签 {HANDLE_TAG}"),
        )),
    }
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn decode_opt_handle_slot(
    fields: &[(String, CValue)],
    name: &str,
) -> Result<Option<u32>> {
    match fields.iter().find(|(k, _)| k == name) {
        None | Some((_, CValue::Null)) => Ok(None),
        Some((_, val)) => Ok(Some(decode_handle_slot_value(val, name)?)),
    }
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn decode_string_list_field(
    fields: &[(String, CValue)],
    name: &str,
) -> Result<Vec<String>> {
    let Some((_, val)) = fields.iter().find(|(k, _)| k == name) else {
        return Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("缺少必需参数 `{name}`"),
        ));
    };
    let CValue::Array(items) = val else {
        return Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("参数 `{name}` 必须是字符串数组"),
        ));
    };
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let CValue::Text(s) = item else {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                format!("参数 `{name}[{idx}]` 必须是字符串"),
            ));
        };
        out.push(s.clone());
    }
    Ok(out)
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn decode_kv_list_field(
    fields: &[(String, CValue)],
    name: &str,
) -> Result<Vec<(String, String)>> {
    let Some((_, val)) = fields.iter().find(|(k, _)| k == name) else {
        return Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("缺少必需参数 `{name}`"),
        ));
    };
    let CValue::Array(items) = val else {
        return Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("参数 `{name}` 必须是 key-value 数组"),
        ));
    };
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let pair = parse_cbor_sub_map(item, &format!("{name}[{idx}]"))?;
        let k = require_str_field(&pair, "key")?;
        let v = require_str_field(&pair, "value")?;
        out.push((k, v));
    }
    Ok(out)
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn decode_bytes_list_field(
    fields: &[(String, CValue)],
    name: &str,
) -> Result<Vec<Bytes>> {
    let Some((_, val)) = fields.iter().find(|(k, _)| k == name) else {
        return Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("缺少必需参数 `{name}`"),
        ));
    };
    let CValue::Array(items) = val else {
        return Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("参数 `{name}` 必须是字节串数组"),
        ));
    };
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        out.push(decode_bytes_value(item, &format!("{name}[{idx}]"))?);
    }
    Ok(out)
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn encode_string_list_bytes(items: &[String]) -> Vec<u8> {
    let mut out = Vec::new();
    write_head(&mut out, 4, items.len() as u64);
    for item in items {
        out.extend_from_slice(&text_bytes(item));
    }
    out
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn encode_kv_list_bytes(items: &[(String, String)]) -> Vec<u8> {
    let mut out = Vec::new();
    write_head(&mut out, 4, items.len() as u64);
    for (k, v) in items {
        let rec = sorted_map_bytes(vec![
            (text_bytes("key"), text_bytes(k)),
            (text_bytes("value"), text_bytes(v)),
        ]);
        out.extend_from_slice(&rec);
    }
    out
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn encode_bytes_list_bytes(items: &[Bytes]) -> Vec<u8> {
    let mut out = Vec::new();
    write_head(&mut out, 4, items.len() as u64);
    for item in items {
        out.extend_from_slice(&byte_string_bytes(item));
    }
    out
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn decode_kernel_error_value(val: &CValue) -> Result<ZpfError> {
    let fields = parse_cbor_sub_map(val, "kernel-error")?;
    let code_num = require_u32_field(&fields, "code")?;
    let code = ErrorCode::from_u32(code_num).unwrap_or(ErrorCode::Internal);
    let message = require_str_field(&fields, "message")?;
    let details = opt_bytes_field(&fields, "details")?;
    let retryable = require_bool_field(&fields, "retryable")?;
    let mut err = ZpfError::new(code, message).with_retryable(retryable);
    if let Some(d) = details {
        err = err.with_details(d);
    }
    Ok(err)
}

// --- zpf:kernel/scope@2.0.0 ---

pub(crate) fn decode_scope_root_args(bytes: &[u8]) -> Result<Option<String>> {
    if bytes.is_empty() {
        return Ok(None);
    }
    let fields = parse_cbor_map(bytes)?;
    opt_str_field(&fields, "label")
}

pub(crate) fn decode_scope_child_args(bytes: &[u8]) -> Result<String> {
    let fields = parse_cbor_map(bytes)?;
    require_str_field(&fields, "label")
}

pub(crate) fn decode_scope_bind_registration_args(bytes: &[u8]) -> Result<u64> {
    let fields = parse_cbor_map(bytes)?;
    require_u64_field(&fields, "registration")
}

// --- zpf:kernel/ext@2.0.0 与 zpf:kernel/hook-handler@2.0.0 ---

/// 对应 `zpf:kernel/ext@2.0.0.hook-mode`。
#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WireHookMode {
    Observe,
    Transform,
    Gate,
    Collect,
}

/// 对应 `zpf:kernel/ext@2.0.0.fail-policy`。
#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WireFailPolicy {
    Open,
    Closed,
}

/// 对应 `zpf:kernel/ext@2.0.0.hook-point`。
#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WireHookPoint {
    pub(crate) id: String,
    pub(crate) mode: WireHookMode,
    pub(crate) payload_type: String,
    pub(crate) matcher_field: Option<String>,
    pub(crate) timeout_ms: Option<u64>,
    pub(crate) fail: WireFailPolicy,
    pub(crate) aliases: Vec<String>,
    pub(crate) doc: String,
}

/// 对应 `zpf:kernel/ext@2.0.0.subscription`。
#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WireSubscription {
    pub(crate) point: String,
    pub(crate) handler: String,
    pub(crate) matcher: Option<String>,
    pub(crate) filter: Vec<(String, String)>,
    pub(crate) priority: i32,
    pub(crate) timeout_ms: Option<u64>,
}

/// 对应 `zpf:kernel/ext@2.0.0.subscription-info`。
#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WireSubscriptionInfo {
    pub(crate) id: u64,
    pub(crate) subscriber: String,
    pub(crate) sub: WireSubscription,
    pub(crate) dormant: bool,
}

/// 对应 `zpf:kernel/ext@2.0.0.contribution-info`。
#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WireContributionInfo {
    pub(crate) id: u64,
    pub(crate) owner: String,
    pub(crate) point: String,
    pub(crate) descriptor: Bytes,
}

/// 对应 `zpf:kernel/ext@2.0.0.fire-context`。
#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WireFireContext {
    pub(crate) attrs: Vec<(String, String)>,
    pub(crate) await_observers: bool,
}

/// 对应 `zpf:kernel/ext@2.0.0.decision`。
#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WireDecision {
    Allow,
    Ask,
    Defer,
    Deny,
}

/// 对应 `zpf:kernel/ext@2.0.0.decision-outcome`。
#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WireDecisionOutcome {
    pub(crate) kind: WireDecision,
    pub(crate) reason: Option<String>,
}

/// 对应 `zpf:kernel/ext@2.0.0.hook-outcome`。
#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WireHookOutcome {
    pub(crate) decision: Option<WireDecisionOutcome>,
    pub(crate) replace: Option<Bytes>,
    pub(crate) patch: Option<String>,
    pub(crate) updated_input: Option<Bytes>,
    pub(crate) context: Vec<Bytes>,
    pub(crate) halt: Option<String>,
    pub(crate) message: Option<String>,
}

/// 对应 `zpf:kernel/ext@2.0.0.ext-event`。
#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WireExtEvent {
    PointDeclared(WireHookPoint),
    PointRemoved(String),
    Subscribed(u64, String),
    Unsubscribed(u64),
    Contributed(u64, String),
    Withdrawn(u64),
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn encode_hook_mode_str(mode: WireHookMode) -> &'static str {
    match mode {
        WireHookMode::Observe => "observe",
        WireHookMode::Transform => "transform",
        WireHookMode::Gate => "gate",
        WireHookMode::Collect => "collect",
    }
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn decode_hook_mode_str(raw: &str) -> Result<WireHookMode> {
    match raw {
        "observe" => Ok(WireHookMode::Observe),
        "transform" => Ok(WireHookMode::Transform),
        "gate" => Ok(WireHookMode::Gate),
        "collect" => Ok(WireHookMode::Collect),
        other => Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("未知的 hook-mode `{other}`（支持 observe、transform、gate、collect）"),
        )),
    }
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn encode_fail_policy_str(fail: WireFailPolicy) -> &'static str {
    match fail {
        WireFailPolicy::Open => "open",
        WireFailPolicy::Closed => "closed",
    }
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn decode_fail_policy_str(raw: &str) -> Result<WireFailPolicy> {
    match raw {
        "open" => Ok(WireFailPolicy::Open),
        "closed" => Ok(WireFailPolicy::Closed),
        other => Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("未知的 fail-policy `{other}`（支持 open、closed）"),
        )),
    }
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn encode_decision_str(d: WireDecision) -> &'static str {
    match d {
        WireDecision::Allow => "allow",
        WireDecision::Ask => "ask",
        WireDecision::Defer => "defer",
        WireDecision::Deny => "deny",
    }
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn decode_decision_str(raw: &str) -> Result<WireDecision> {
    match raw {
        "allow" => Ok(WireDecision::Allow),
        "ask" => Ok(WireDecision::Ask),
        "defer" => Ok(WireDecision::Defer),
        "deny" => Ok(WireDecision::Deny),
        other => Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("未知的 decision `{other}`（支持 allow、ask、defer、deny）"),
        )),
    }
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn encode_hook_point_bytes(p: &WireHookPoint) -> Vec<u8> {
    sorted_map_bytes(vec![
        (text_bytes("id"), text_bytes(&p.id)),
        (text_bytes("mode"), text_bytes(encode_hook_mode_str(p.mode))),
        (text_bytes("payload-type"), text_bytes(&p.payload_type)),
        (
            text_bytes("matcher-field"),
            opt_text_bytes(p.matcher_field.as_deref()),
        ),
        (text_bytes("timeout-ms"), opt_u64_bytes(p.timeout_ms)),
        (
            text_bytes("fail"),
            text_bytes(encode_fail_policy_str(p.fail)),
        ),
        (text_bytes("aliases"), encode_string_list_bytes(&p.aliases)),
        (text_bytes("doc"), text_bytes(&p.doc)),
    ])
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn decode_hook_point_value(val: &CValue) -> Result<WireHookPoint> {
    let fields = parse_cbor_sub_map(val, "hook-point")?;
    let id = require_str_field(&fields, "id")?;
    let mode = decode_hook_mode_str(&require_str_field(&fields, "mode")?)?;
    let payload_type = require_str_field(&fields, "payload-type")?;
    let matcher_field = opt_str_field(&fields, "matcher-field")?;
    let timeout_ms = opt_u64_field(&fields, "timeout-ms")?;
    let fail = decode_fail_policy_str(&require_str_field(&fields, "fail")?)?;
    let aliases = decode_string_list_field(&fields, "aliases")?;
    let doc = require_str_field(&fields, "doc")?;
    Ok(WireHookPoint {
        id,
        mode,
        payload_type,
        matcher_field,
        timeout_ms,
        fail,
        aliases,
        doc,
    })
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn encode_subscription_bytes(sub: &WireSubscription) -> Vec<u8> {
    sorted_map_bytes(vec![
        (text_bytes("point"), text_bytes(&sub.point)),
        (text_bytes("handler"), text_bytes(&sub.handler)),
        (
            text_bytes("matcher"),
            opt_text_bytes(sub.matcher.as_deref()),
        ),
        (text_bytes("filter"), encode_kv_list_bytes(&sub.filter)),
        (text_bytes("priority"), i32_bytes(sub.priority)),
        (text_bytes("timeout-ms"), opt_u64_bytes(sub.timeout_ms)),
    ])
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn decode_subscription_value(val: &CValue) -> Result<WireSubscription> {
    let fields = parse_cbor_sub_map(val, "subscription")?;
    let point = require_str_field(&fields, "point")?;
    let handler = require_str_field(&fields, "handler")?;
    let matcher = opt_str_field(&fields, "matcher")?;
    let filter = decode_kv_list_field(&fields, "filter")?;
    let priority = require_i32_field(&fields, "priority")?;
    let timeout_ms = opt_u64_field(&fields, "timeout-ms")?;
    Ok(WireSubscription {
        point,
        handler,
        matcher,
        filter,
        priority,
        timeout_ms,
    })
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn encode_subscription_info_bytes(info: &WireSubscriptionInfo) -> Vec<u8> {
    sorted_map_bytes(vec![
        (text_bytes("id"), u64_bytes(info.id)),
        (text_bytes("subscriber"), text_bytes(&info.subscriber)),
        (text_bytes("sub"), encode_subscription_bytes(&info.sub)),
        (text_bytes("dormant"), bool_bytes(info.dormant)),
    ])
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn encode_subscription_info_list(list: &[WireSubscriptionInfo]) -> Bytes {
    let mut out = Vec::new();
    write_head(&mut out, 4, list.len() as u64);
    for item in list {
        out.extend_from_slice(&encode_subscription_info_bytes(item));
    }
    Bytes::from(out)
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn encode_contribution_info_bytes(info: &WireContributionInfo) -> Vec<u8> {
    sorted_map_bytes(vec![
        (text_bytes("id"), u64_bytes(info.id)),
        (text_bytes("owner"), text_bytes(&info.owner)),
        (text_bytes("point"), text_bytes(&info.point)),
        (
            text_bytes("descriptor"),
            byte_string_bytes(&info.descriptor),
        ),
    ])
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn encode_contribution_info_list(list: &[WireContributionInfo]) -> Bytes {
    let mut out = Vec::new();
    write_head(&mut out, 4, list.len() as u64);
    for item in list {
        out.extend_from_slice(&encode_contribution_info_bytes(item));
    }
    Bytes::from(out)
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn encode_fire_context_bytes(ctx: &WireFireContext) -> Vec<u8> {
    sorted_map_bytes(vec![
        (text_bytes("attrs"), encode_kv_list_bytes(&ctx.attrs)),
        (
            text_bytes("await-observers"),
            bool_bytes(ctx.await_observers),
        ),
    ])
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn decode_fire_context_value(val: &CValue) -> Result<WireFireContext> {
    let fields = parse_cbor_sub_map(val, "fire-context")?;
    let attrs = decode_kv_list_field(&fields, "attrs")?;
    let await_observers = require_bool_field(&fields, "await-observers")?;
    Ok(WireFireContext {
        attrs,
        await_observers,
    })
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn encode_decision_outcome_bytes(d: &WireDecisionOutcome) -> Vec<u8> {
    sorted_map_bytes(vec![
        (text_bytes("kind"), text_bytes(encode_decision_str(d.kind))),
        (text_bytes("reason"), opt_text_bytes(d.reason.as_deref())),
    ])
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn decode_decision_outcome_value(val: &CValue) -> Result<WireDecisionOutcome> {
    let fields = parse_cbor_sub_map(val, "decision-outcome")?;
    let kind = decode_decision_str(&require_str_field(&fields, "kind")?)?;
    let reason = opt_str_field(&fields, "reason")?;
    Ok(WireDecisionOutcome { kind, reason })
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn encode_hook_outcome_bytes(outcome: &WireHookOutcome) -> Vec<u8> {
    let decision = match &outcome.decision {
        Some(d) => encode_decision_outcome_bytes(d),
        None => null_bytes(),
    };
    sorted_map_bytes(vec![
        (text_bytes("decision"), decision),
        (
            text_bytes("replace"),
            opt_bytes_val(outcome.replace.as_deref()),
        ),
        (
            text_bytes("patch"),
            opt_text_bytes(outcome.patch.as_deref()),
        ),
        (
            text_bytes("updated-input"),
            opt_bytes_val(outcome.updated_input.as_deref()),
        ),
        (
            text_bytes("context"),
            encode_bytes_list_bytes(&outcome.context),
        ),
        (text_bytes("halt"), opt_text_bytes(outcome.halt.as_deref())),
        (
            text_bytes("message"),
            opt_text_bytes(outcome.message.as_deref()),
        ),
    ])
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn decode_hook_outcome_value(val: &CValue) -> Result<WireHookOutcome> {
    let fields = parse_cbor_sub_map(val, "hook-outcome")?;
    let decision = match fields.iter().find(|(k, _)| k == "decision") {
        None | Some((_, CValue::Null)) => None,
        Some((_, dval)) => Some(decode_decision_outcome_value(dval)?),
    };
    let replace = opt_bytes_field(&fields, "replace")?;
    let patch = opt_str_field(&fields, "patch")?;
    let updated_input = opt_bytes_field(&fields, "updated-input")?;
    let context = decode_bytes_list_field(&fields, "context")?;
    let halt = opt_str_field(&fields, "halt")?;
    let message = opt_str_field(&fields, "message")?;
    Ok(WireHookOutcome {
        decision,
        replace,
        patch,
        updated_input,
        context,
        halt,
        message,
    })
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn encode_hook_outcome_result(res: &Result<WireHookOutcome>) -> Bytes {
    let map = match res {
        Ok(outcome) => {
            sorted_map_bytes(vec![(text_bytes("ok"), encode_hook_outcome_bytes(outcome))])
        }
        Err(e) => sorted_map_bytes(vec![(text_bytes("err"), encode_kernel_error_bytes(e))]),
    };
    Bytes::from(map)
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn decode_hook_outcome_result(bytes: &[u8]) -> Result<Result<WireHookOutcome>> {
    let fields = parse_cbor_map(bytes)?;
    if fields.len() != 1 {
        return Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!(
                "result<hook-outcome, kernel-error> 必须恰好包含 1 个键，实际 {} 个",
                fields.len()
            ),
        ));
    }
    match fields[0].0.as_str() {
        "ok" => Ok(Ok(decode_hook_outcome_value(&fields[0].1)?)),
        "err" => Ok(Err(decode_kernel_error_value(&fields[0].1)?)),
        other => Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("result 键必须是 ok 或 err，实际是 `{other}`"),
        )),
    }
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn encode_hook_point_list(list: &[WireHookPoint]) -> Bytes {
    let mut out = Vec::new();
    write_head(&mut out, 4, list.len() as u64);
    for item in list {
        out.extend_from_slice(&encode_hook_point_bytes(item));
    }
    Bytes::from(out)
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn encode_ext_event(ev: &WireExtEvent) -> Bytes {
    let map = match ev {
        WireExtEvent::PointDeclared(p) => sorted_map_bytes(vec![(
            text_bytes("point-declared"),
            encode_hook_point_bytes(p),
        )]),
        WireExtEvent::PointRemoved(id) => {
            sorted_map_bytes(vec![(text_bytes("point-removed"), text_bytes(id))])
        }
        WireExtEvent::Subscribed(id, subscriber) => {
            let mut tuple = Vec::new();
            write_head(&mut tuple, 4, 2);
            tuple.extend_from_slice(&u64_bytes(*id));
            tuple.extend_from_slice(&text_bytes(subscriber));
            sorted_map_bytes(vec![(text_bytes("subscribed"), tuple)])
        }
        WireExtEvent::Unsubscribed(id) => {
            sorted_map_bytes(vec![(text_bytes("unsubscribed"), u64_bytes(*id))])
        }
        WireExtEvent::Contributed(id, point) => {
            let mut tuple = Vec::new();
            write_head(&mut tuple, 4, 2);
            tuple.extend_from_slice(&u64_bytes(*id));
            tuple.extend_from_slice(&text_bytes(point));
            sorted_map_bytes(vec![(text_bytes("contributed"), tuple)])
        }
        WireExtEvent::Withdrawn(id) => {
            sorted_map_bytes(vec![(text_bytes("withdrawn"), u64_bytes(*id))])
        }
    };
    Bytes::from(map)
}

fn opt_handle_slot_bytes(slot: Option<u32>) -> Vec<u8> {
    match slot {
        Some(idx) => handle_slot_bytes(idx),
        None => null_bytes(),
    }
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn encode_declare_point_args(p: &WireHookPoint, scope_slot: Option<u32>) -> Bytes {
    Bytes::from(sorted_map_bytes(vec![
        (text_bytes("p"), encode_hook_point_bytes(p)),
        (text_bytes("s"), opt_handle_slot_bytes(scope_slot)),
    ]))
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn decode_declare_point_args(bytes: &[u8]) -> Result<(WireHookPoint, Option<u32>)> {
    let fields = parse_cbor_map(bytes)?;
    let Some((_, pval)) = fields.iter().find(|(k, _)| k == "p") else {
        return Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            "缺少必需参数 `p`",
        ));
    };
    let point = decode_hook_point_value(pval)?;
    let scope_slot = decode_opt_handle_slot(&fields, "s")?;
    Ok((point, scope_slot))
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn encode_subscribe_args(sub: &WireSubscription, scope_slot: Option<u32>) -> Bytes {
    Bytes::from(sorted_map_bytes(vec![
        (text_bytes("sub"), encode_subscription_bytes(sub)),
        (text_bytes("s"), opt_handle_slot_bytes(scope_slot)),
    ]))
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn decode_subscribe_args(bytes: &[u8]) -> Result<(WireSubscription, Option<u32>)> {
    let fields = parse_cbor_map(bytes)?;
    let Some((_, sval)) = fields.iter().find(|(k, _)| k == "sub") else {
        return Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            "缺少必需参数 `sub`",
        ));
    };
    let sub = decode_subscription_value(sval)?;
    let scope_slot = decode_opt_handle_slot(&fields, "s")?;
    Ok((sub, scope_slot))
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn encode_id_args(id: u64) -> Bytes {
    Bytes::from(sorted_map_bytes(vec![(text_bytes("id"), u64_bytes(id))]))
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn decode_id_args(bytes: &[u8]) -> Result<u64> {
    let fields = parse_cbor_map(bytes)?;
    require_u64_field(&fields, "id")
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn encode_fire_args(point: &str, payload: &[u8], ctx: &WireFireContext) -> Bytes {
    Bytes::from(sorted_map_bytes(vec![
        (text_bytes("point"), text_bytes(point)),
        (text_bytes("payload"), byte_string_bytes(payload)),
        (text_bytes("ctx"), encode_fire_context_bytes(ctx)),
    ]))
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn decode_fire_args(bytes: &[u8]) -> Result<(String, Bytes, WireFireContext)> {
    let fields = parse_cbor_map(bytes)?;
    let point = require_str_field(&fields, "point")?;
    let payload = require_bytes_field(&fields, "payload")?;
    let Some((_, cval)) = fields.iter().find(|(k, _)| k == "ctx") else {
        return Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            "缺少必需参数 `ctx`",
        ));
    };
    let ctx = decode_fire_context_value(cval)?;
    Ok((point, payload, ctx))
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn encode_declare_extension_point_args(
    id: &str,
    schema: Option<&str>,
    doc: &str,
    scope_slot: Option<u32>,
) -> Bytes {
    Bytes::from(sorted_map_bytes(vec![
        (text_bytes("id"), text_bytes(id)),
        (text_bytes("schema"), opt_text_bytes(schema)),
        (text_bytes("doc"), text_bytes(doc)),
        (text_bytes("s"), opt_handle_slot_bytes(scope_slot)),
    ]))
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn decode_declare_extension_point_args(
    bytes: &[u8],
) -> Result<(String, Option<String>, String, Option<u32>)> {
    let fields = parse_cbor_map(bytes)?;
    let id = require_str_field(&fields, "id")?;
    let schema = opt_str_field(&fields, "schema")?;
    let doc = require_str_field(&fields, "doc")?;
    let scope_slot = decode_opt_handle_slot(&fields, "s")?;
    Ok((id, schema, doc, scope_slot))
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn encode_contribute_args(
    point: &str,
    descriptor: &[u8],
    scope_slot: Option<u32>,
) -> Bytes {
    Bytes::from(sorted_map_bytes(vec![
        (text_bytes("point"), text_bytes(point)),
        (text_bytes("descriptor"), byte_string_bytes(descriptor)),
        (text_bytes("s"), opt_handle_slot_bytes(scope_slot)),
    ]))
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn decode_contribute_args(bytes: &[u8]) -> Result<(String, Bytes, Option<u32>)> {
    let fields = parse_cbor_map(bytes)?;
    let point = require_str_field(&fields, "point")?;
    let descriptor = require_bytes_field(&fields, "descriptor")?;
    let scope_slot = decode_opt_handle_slot(&fields, "s")?;
    Ok((point, descriptor, scope_slot))
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn encode_opt_prefix_args(prefix: Option<&str>) -> Bytes {
    Bytes::from(sorted_map_bytes(vec![(
        text_bytes("prefix"),
        opt_text_bytes(prefix),
    )]))
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn decode_opt_prefix_args(bytes: &[u8]) -> Result<Option<String>> {
    if bytes.is_empty() {
        return Ok(None);
    }
    let fields = parse_cbor_map(bytes)?;
    opt_str_field(&fields, "prefix")
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn encode_point_args(point: &str) -> Bytes {
    Bytes::from(sorted_map_bytes(vec![(
        text_bytes("point"),
        text_bytes(point),
    )]))
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn decode_point_args(bytes: &[u8]) -> Result<String> {
    let fields = parse_cbor_map(bytes)?;
    require_str_field(&fields, "point")
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn encode_hook_handle_args(
    point: &str,
    handler: &str,
    payload: &[u8],
    ctx: &WireFireContext,
) -> Bytes {
    Bytes::from(sorted_map_bytes(vec![
        (text_bytes("point"), text_bytes(point)),
        (text_bytes("handler"), text_bytes(handler)),
        (text_bytes("payload"), byte_string_bytes(payload)),
        (text_bytes("ctx"), encode_fire_context_bytes(ctx)),
    ]))
}

#[allow(dead_code)] // 供后续 Task 6 ext_svc 使用
pub(crate) fn decode_hook_handle_args(
    bytes: &[u8],
) -> Result<(String, String, Bytes, WireFireContext)> {
    let fields = parse_cbor_map(bytes)?;
    let point = require_str_field(&fields, "point")?;
    let handler = require_str_field(&fields, "handler")?;
    let payload = require_bytes_field(&fields, "payload")?;
    let Some((_, cval)) = fields.iter().find(|(k, _)| k == "ctx") else {
        return Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            "缺少必需参数 `ctx`",
        ));
    };
    let ctx = decode_fire_context_value(cval)?;
    Ok((point, handler, payload, ctx))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_cval(bytes: &[u8]) -> CValue {
        let mut rest = bytes;
        let cv: CValue = ciborium::de::from_reader(&mut rest).unwrap();
        assert!(rest.is_empty(), "存在多余字节: {}", rest.len());
        cv
    }

    fn key_order(bytes: &[u8]) -> Vec<String> {
        let CValue::Map(entries) = decode_cval(bytes) else {
            panic!("预期 CBOR Map");
        };
        entries
            .into_iter()
            .map(|(k, _)| match k {
                CValue::Text(s) => s,
                other => panic!("预期文本键，实际 {other:?}"),
            })
            .collect()
    }

    #[test]
    fn handle_slot_and_signed_ints_match_rfc8949_and_ciborium() {
        assert_eq!(encode_handle_slot(0).as_ref(), &[0xd9, 0x9c, 0xa5, 0x00]);
        assert_eq!(encode_handle_slot(3).as_ref(), &[0xd9, 0x9c, 0xa5, 0x03]);

        // 与 ciborium::tag::Required::<u32, 40101> 逐字节一致
        for idx in [0u32, 23, 24, 255, 256, 65536] {
            let mut cib = Vec::new();
            ciborium::ser::into_writer(&ciborium::tag::Required::<u32, HANDLE_TAG>(idx), &mut cib)
                .unwrap();
            assert_eq!(handle_slot_bytes(idx), cib);
            assert_eq!(
                decode_handle_slot_value(&decode_cval(&cib), "s").unwrap(),
                idx
            );
        }

        // 错误标签号与非标签值必须拒绝
        let mut wrong_tag = Vec::new();
        write_head(&mut wrong_tag, 6, 40102);
        write_head(&mut wrong_tag, 0, 0);
        assert!(decode_handle_slot_value(&decode_cval(&wrong_tag), "s").is_err());
        assert!(decode_handle_slot_value(&decode_cval(&u64_bytes(0)), "s").is_err());

        // s32 负数走 CBOR major 1，逐字节比对 ciborium
        for v in [
            0i32,
            1,
            23,
            24,
            1000,
            -1,
            -24,
            -25,
            -100,
            i32::MIN,
            i32::MAX,
        ] {
            let mut cib = Vec::new();
            ciborium::ser::into_writer(&v, &mut cib).unwrap();
            assert_eq!(i32_bytes(v), cib, "i32={v}");
        }
        assert_eq!(i32_bytes(-1), vec![0x20]);
        assert_eq!(i32_bytes(-100), vec![0x38, 0x63]);
        assert_eq!(
            i64_bytes(i64::MIN),
            vec![0x3b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]
        );
    }

    #[test]
    fn canonical_json_sorts_object_keys_recursively_without_whitespace() {
        let v = serde_json::json!({
            "z": 1,
            "a": { "d": [true, null, "x"], "b": -2 },
            "m": "hi"
        });
        assert_eq!(
            String::from_utf8(encode_json_value_canonical(&v)).unwrap(),
            r#"{"a":{"b":-2,"d":[true,null,"x"]},"m":"hi","z":1}"#
        );
    }

    #[test]
    fn scope_v2_arg_codecs_round_trip() {
        assert_eq!(decode_scope_root_args(&[]).unwrap(), None);
        let root_none = sorted_map_bytes(vec![(text_bytes("label"), null_bytes())]);
        assert_eq!(decode_scope_root_args(&root_none).unwrap(), None);
        let root_some = sorted_map_bytes(vec![(text_bytes("label"), text_bytes("sess"))]);
        assert_eq!(
            decode_scope_root_args(&root_some).unwrap(),
            Some("sess".into())
        );
        let root_bad = sorted_map_bytes(vec![(text_bytes("label"), u64_bytes(1))]);
        assert!(decode_scope_root_args(&root_bad).is_err());

        let child = sorted_map_bytes(vec![(text_bytes("label"), text_bytes("sub"))]);
        assert_eq!(decode_scope_child_args(&child).unwrap(), "sub");
        assert!(decode_scope_child_args(&[]).is_err());

        let bind = sorted_map_bytes(vec![(text_bytes("registration"), u64_bytes(42))]);
        assert_eq!(decode_scope_bind_registration_args(&bind).unwrap(), 42);
        assert!(decode_scope_bind_registration_args(&[]).is_err());
    }

    #[test]
    fn ext_and_hook_handler_v2_codecs_round_trip_and_sort_keys_canonically() {
        let point = WireHookPoint {
            id: "tool.before".into(),
            mode: WireHookMode::Gate,
            payload_type: "tool-call".into(),
            matcher_field: Some("tool".into()),
            timeout_ms: Some(1500),
            fail: WireFailPolicy::Closed,
            aliases: vec!["pre-tool".into()],
            doc: "工具执行前闸门".into(),
        };
        let point_bytes = encode_hook_point_bytes(&point);
        assert_eq!(
            key_order(&point_bytes),
            vec![
                "id",
                "doc",
                "fail",
                "mode",
                "aliases",
                "timeout-ms",
                "payload-type",
                "matcher-field"
            ]
        );
        assert_eq!(
            decode_hook_point_value(&decode_cval(&point_bytes)).unwrap(),
            point
        );

        let (dec_p, dec_s) =
            decode_declare_point_args(&encode_declare_point_args(&point, Some(0))).unwrap();
        assert_eq!(dec_p, point);
        assert_eq!(dec_s, Some(0));
        let (_, dec_s_none) =
            decode_declare_point_args(&encode_declare_point_args(&point, None)).unwrap();
        assert_eq!(dec_s_none, None);

        let sub = WireSubscription {
            point: "tool.*".into(),
            handler: "guard".into(),
            matcher: Some("bash".into()),
            filter: vec![("env".into(), "prod".into())],
            priority: -50,
            timeout_ms: Some(800),
        };
        let sub_bytes = encode_subscription_bytes(&sub);
        assert_eq!(
            key_order(&sub_bytes),
            vec![
                "point",
                "filter",
                "handler",
                "matcher",
                "priority",
                "timeout-ms"
            ]
        );
        assert_eq!(
            decode_subscription_value(&decode_cval(&sub_bytes)).unwrap(),
            sub
        );
        let (dec_sub, dec_sub_s) =
            decode_subscribe_args(&encode_subscribe_args(&sub, Some(1))).unwrap();
        assert_eq!(dec_sub, sub);
        assert_eq!(dec_sub_s, Some(1));

        // 兼容 u8 数组形式解码 list<u8>
        let ctx = WireFireContext {
            attrs: vec![("session".into(), "s1".into())],
            await_observers: true,
        };
        let fire_bytes = encode_fire_args("tool.before", &[1, 2, 255], &ctx);
        assert_eq!(key_order(&fire_bytes), vec!["ctx", "point", "payload"]);
        let (fp, fpayload, fctx) = decode_fire_args(&fire_bytes).unwrap();
        assert_eq!(fp, "tool.before");
        assert_eq!(fpayload.as_ref(), &[1, 2, 255]);
        assert_eq!(fctx, ctx);

        let fire_with_u8_array = sorted_map_bytes(vec![
            (text_bytes("point"), text_bytes("p")),
            (text_bytes("payload"), vec![0x83, 0x01, 0x02, 0x18, 0xff]),
            (text_bytes("ctx"), encode_fire_context_bytes(&ctx)),
        ]);
        let (_, arr_payload, _) = decode_fire_args(&fire_with_u8_array).unwrap();
        assert_eq!(arr_payload.as_ref(), &[1, 2, 255]);

        let outcome = WireHookOutcome {
            decision: Some(WireDecisionOutcome {
                kind: WireDecision::Ask,
                reason: Some("需确认".into()),
            }),
            replace: Some(Bytes::from_static(b"replaced")),
            patch: Some(r#"[{"op":"add"}]"#.into()),
            updated_input: Some(Bytes::from_static(b"{}")),
            context: vec![Bytes::from_static(b"ctx-1"), Bytes::from_static(b"ctx-2")],
            halt: Some("stopped".into()),
            message: Some("note".into()),
        };
        let outcome_bytes = encode_hook_outcome_bytes(&outcome);
        assert_eq!(
            key_order(&outcome_bytes),
            vec![
                "halt",
                "patch",
                "context",
                "message",
                "replace",
                "decision",
                "updated-input"
            ]
        );
        assert_eq!(
            decode_hook_outcome_value(&decode_cval(&outcome_bytes)).unwrap(),
            outcome
        );
        assert_eq!(
            decode_hook_outcome_result(&encode_hook_outcome_result(&Ok(outcome.clone()))).unwrap(),
            Ok(outcome)
        );
        let kerr = ZpfError::new(ErrorCode::PermissionDenied, "无权限")
            .with_details(Bytes::from_static(b"d"))
            .with_retryable(false);
        assert_eq!(
            decode_hook_outcome_result(&encode_hook_outcome_result(&Err(kerr.clone()))).unwrap(),
            Err(kerr)
        );

        let (hp, hh, hpayload, hctx) =
            decode_hook_handle_args(&encode_hook_handle_args("p", "h", b"bin", &ctx)).unwrap();
        assert_eq!(
            (hp.as_str(), hh.as_str(), hpayload.as_ref(), &hctx),
            ("p", "h", b"bin".as_slice(), &ctx)
        );

        let (eid, eschema, edoc, eslot) = decode_declare_extension_point_args(
            &encode_declare_extension_point_args("tools", Some("{}"), "工具", Some(2)),
        )
        .unwrap();
        assert_eq!(
            (eid.as_str(), eschema.as_deref(), edoc.as_str(), eslot),
            ("tools", Some("{}"), "工具", Some(2))
        );

        let (cp, cd, cs) =
            decode_contribute_args(&encode_contribute_args("tools", b"desc", None)).unwrap();
        assert_eq!(
            (cp.as_str(), cd.as_ref(), cs),
            ("tools", b"desc".as_slice(), None)
        );

        assert_eq!(decode_id_args(&encode_id_args(77)).unwrap(), 77);
        assert_eq!(
            decode_point_args(&encode_point_args("tools")).unwrap(),
            "tools"
        );
        assert_eq!(
            decode_opt_prefix_args(&encode_opt_prefix_args(Some("tool."))).unwrap(),
            Some("tool.".into())
        );
        assert_eq!(
            decode_opt_prefix_args(&encode_opt_prefix_args(None)).unwrap(),
            None
        );

        // list 与 ext-event 验证（含 tuple 2 元数组与 kebab-case 分支名）
        let sub_infos = encode_subscription_info_list(&[WireSubscriptionInfo {
            id: 1,
            subscriber: "plug-a".into(),
            sub: sub.clone(),
            dormant: true,
        }]);
        let CValue::Array(arr) = decode_cval(&sub_infos) else {
            panic!("预期数组");
        };
        assert_eq!(arr.len(), 1);

        let contrib_infos = encode_contribution_info_list(&[WireContributionInfo {
            id: 2,
            owner: "plug-a".into(),
            point: "tools".into(),
            descriptor: Bytes::from_static(b"d"),
        }]);
        let CValue::Array(arr) = decode_cval(&contrib_infos) else {
            panic!("预期数组");
        };
        assert_eq!(arr.len(), 1);

        let points_list = encode_hook_point_list(std::slice::from_ref(&point));
        let CValue::Array(arr) = decode_cval(&points_list) else {
            panic!("预期数组");
        };
        assert_eq!(decode_hook_point_value(&arr[0]).unwrap(), point);

        let events = [
            (WireExtEvent::PointDeclared(point), "point-declared"),
            (WireExtEvent::PointRemoved("p".into()), "point-removed"),
            (WireExtEvent::Subscribed(9, "a".into()), "subscribed"),
            (WireExtEvent::Unsubscribed(9), "unsubscribed"),
            (WireExtEvent::Contributed(10, "ext".into()), "contributed"),
            (WireExtEvent::Withdrawn(10), "withdrawn"),
        ];
        for (ev, key) in events {
            let enc = encode_ext_event(&ev);
            assert_eq!(key_order(&enc), vec![key]);
            if matches!(
                ev,
                WireExtEvent::Subscribed(..) | WireExtEvent::Contributed(..)
            ) {
                let CValue::Map(entries) = decode_cval(&enc) else {
                    panic!("预期单键 Map");
                };
                let CValue::Array(tuple) = &entries[0].1 else {
                    panic!("tuple 必须是 CBOR Array");
                };
                assert_eq!(tuple.len(), 2);
            }
        }
    }

    #[test]
    fn decode_opt_handle_slot_boundary_cases() {
        // 1. 字段缺失时返回 Ok(None)
        assert_eq!(decode_opt_handle_slot(&[], "s").unwrap(), None);

        // 2. 字段显式为 null 时返回 Ok(None)
        let with_null = vec![("s".to_string(), CValue::Null)];
        assert_eq!(decode_opt_handle_slot(&with_null, "s").unwrap(), None);

        // 3. 合法 Tag(40101) 返回 Ok(Some(idx))
        for idx in [0u32, 7, 256] {
            let val = decode_cval(&handle_slot_bytes(idx));
            let fields = vec![("s".to_string(), val)];
            assert_eq!(decode_opt_handle_slot(&fields, "s").unwrap(), Some(idx));
        }

        // 4. 错误标签号必须拒绝
        let mut wrong_tag = Vec::new();
        write_head(&mut wrong_tag, 6, 40102);
        write_head(&mut wrong_tag, 0, 0);
        let with_wrong_tag = vec![("s".to_string(), decode_cval(&wrong_tag))];
        assert!(decode_opt_handle_slot(&with_wrong_tag, "s").is_err());

        // 5. 非标签值（裸整数、字符串等）必须拒绝
        let with_bare_int = vec![("s".to_string(), decode_cval(&u64_bytes(0)))];
        assert!(decode_opt_handle_slot(&with_bare_int, "s").is_err());
        let with_text = vec![("s".to_string(), decode_cval(&text_bytes("0")))];
        assert!(decode_opt_handle_slot(&with_text, "s").is_err());
    }

    #[test]
    fn byte_for_byte_equivalence_with_zpf_codec_for_kernel_v2() {
        use zpf_codec::handle_scope::{self, Scoped};
        use zpf_codec::serde::{Deserialize, Serialize};
        use zpf_codec::serde_support::{serde_bytes, to_vec};
        use zpf_codec::{HandleIndex, WitResult};

        // 按 zpf-bindgen 规则声明的等价 serde 类型（字段按编码键字节序排列）
        #[derive(Serialize, Deserialize)]
        #[serde(crate = "::zpf_codec::serde")]
        struct CodecKernelError {
            #[serde(rename = "code")]
            code: u32,
            #[serde(rename = "details")]
            details: Option<serde_bytes::ByteBuf>,
            #[serde(rename = "message")]
            message: String,
            #[serde(rename = "retryable")]
            retryable: bool,
        }

        #[derive(Serialize, Deserialize)]
        #[serde(crate = "::zpf_codec::serde")]
        struct CodecKeyValue {
            #[serde(rename = "key")]
            key: String,
            #[serde(rename = "value")]
            value: String,
        }

        #[derive(Serialize, Deserialize)]
        #[serde(crate = "::zpf_codec::serde")]
        struct CodecRootArgs {
            #[serde(rename = "label")]
            label: Option<String>,
        }

        #[derive(Serialize, Deserialize)]
        #[serde(crate = "::zpf_codec::serde")]
        struct CodecChildArgs {
            #[serde(rename = "label")]
            label: String,
        }

        #[derive(Serialize, Deserialize)]
        #[serde(crate = "::zpf_codec::serde")]
        struct CodecBindRegistrationArgs {
            #[serde(rename = "registration")]
            registration: u64,
        }

        #[derive(Serialize, Deserialize)]
        #[serde(crate = "::zpf_codec::serde")]
        enum CodecHookMode {
            #[serde(rename = "observe")]
            Observe,
            #[serde(rename = "transform")]
            Transform,
            #[serde(rename = "gate")]
            Gate,
            #[serde(rename = "collect")]
            Collect,
        }

        #[derive(Serialize, Deserialize)]
        #[serde(crate = "::zpf_codec::serde")]
        enum CodecFailPolicy {
            #[serde(rename = "open")]
            Open,
            #[serde(rename = "closed")]
            Closed,
        }

        #[derive(Serialize, Deserialize)]
        #[serde(crate = "::zpf_codec::serde")]
        enum CodecDecision {
            #[serde(rename = "allow")]
            Allow,
            #[serde(rename = "ask")]
            Ask,
            #[serde(rename = "defer")]
            Defer,
            #[serde(rename = "deny")]
            Deny,
        }

        #[derive(Serialize, Deserialize)]
        #[serde(crate = "::zpf_codec::serde")]
        struct CodecHookPoint {
            #[serde(rename = "id")]
            id: String,
            #[serde(rename = "doc")]
            doc: String,
            #[serde(rename = "fail")]
            fail: CodecFailPolicy,
            #[serde(rename = "mode")]
            mode: CodecHookMode,
            #[serde(rename = "aliases")]
            aliases: Vec<String>,
            #[serde(rename = "timeout-ms")]
            timeout_ms: Option<u64>,
            #[serde(rename = "payload-type")]
            payload_type: String,
            #[serde(rename = "matcher-field")]
            matcher_field: Option<String>,
        }

        #[derive(Serialize, Deserialize)]
        #[serde(crate = "::zpf_codec::serde")]
        struct CodecSubscription {
            #[serde(rename = "point")]
            point: String,
            #[serde(rename = "filter")]
            filter: Vec<CodecKeyValue>,
            #[serde(rename = "handler")]
            handler: String,
            #[serde(rename = "matcher")]
            matcher: Option<String>,
            #[serde(rename = "priority")]
            priority: i32,
            #[serde(rename = "timeout-ms")]
            timeout_ms: Option<u64>,
        }

        #[derive(Serialize, Deserialize)]
        #[serde(crate = "::zpf_codec::serde")]
        struct CodecSubscriptionInfo {
            #[serde(rename = "id")]
            id: u64,
            #[serde(rename = "sub")]
            sub: CodecSubscription,
            #[serde(rename = "dormant")]
            dormant: bool,
            #[serde(rename = "subscriber")]
            subscriber: String,
        }

        #[derive(Serialize, Deserialize)]
        #[serde(crate = "::zpf_codec::serde")]
        struct CodecContributionInfo {
            #[serde(rename = "id")]
            id: u64,
            #[serde(rename = "owner")]
            owner: String,
            #[serde(rename = "point")]
            point: String,
            #[serde(rename = "descriptor", with = "serde_bytes")]
            descriptor: Vec<u8>,
        }

        #[derive(Serialize, Deserialize)]
        #[serde(crate = "::zpf_codec::serde")]
        struct CodecFireContext {
            #[serde(rename = "attrs")]
            attrs: Vec<CodecKeyValue>,
            #[serde(rename = "await-observers")]
            await_observers: bool,
        }

        #[derive(Serialize, Deserialize)]
        #[serde(crate = "::zpf_codec::serde")]
        struct CodecDecisionOutcome {
            #[serde(rename = "kind")]
            kind: CodecDecision,
            #[serde(rename = "reason")]
            reason: Option<String>,
        }

        #[derive(Serialize, Deserialize)]
        #[serde(crate = "::zpf_codec::serde")]
        struct CodecHookOutcome {
            #[serde(rename = "halt")]
            halt: Option<String>,
            #[serde(rename = "patch")]
            patch: Option<String>,
            #[serde(rename = "context")]
            context: Vec<serde_bytes::ByteBuf>,
            #[serde(rename = "message")]
            message: Option<String>,
            #[serde(rename = "replace")]
            replace: Option<serde_bytes::ByteBuf>,
            #[serde(rename = "decision")]
            decision: Option<CodecDecisionOutcome>,
            #[serde(rename = "updated-input")]
            updated_input: Option<serde_bytes::ByteBuf>,
        }

        #[derive(Serialize)]
        #[serde(crate = "::zpf_codec::serde")]
        enum CodecExtEvent {
            #[serde(rename = "point-declared")]
            PointDeclared(CodecHookPoint),
            #[serde(rename = "point-removed")]
            PointRemoved(String),
            #[serde(rename = "subscribed")]
            Subscribed((u64, String)),
            #[serde(rename = "unsubscribed")]
            Unsubscribed(u64),
            #[serde(rename = "contributed")]
            Contributed((u64, String)),
            #[serde(rename = "withdrawn")]
            Withdrawn(u64),
        }

        #[derive(Serialize)]
        #[serde(crate = "::zpf_codec::serde")]
        struct CodecDeclarePointArgs {
            #[serde(rename = "p")]
            p: CodecHookPoint,
            #[serde(rename = "s")]
            s: Option<Scoped<String>>,
        }

        #[derive(Serialize)]
        #[serde(crate = "::zpf_codec::serde")]
        struct CodecSubscribeArgs {
            #[serde(rename = "s")]
            s: Option<Scoped<String>>,
            #[serde(rename = "sub")]
            sub: CodecSubscription,
        }

        #[derive(Serialize)]
        #[serde(crate = "::zpf_codec::serde")]
        struct CodecDeclareExtensionPointArgs {
            #[serde(rename = "s")]
            s: Option<Scoped<String>>,
            #[serde(rename = "id")]
            id: String,
            #[serde(rename = "doc")]
            doc: String,
            #[serde(rename = "schema")]
            schema: Option<String>,
        }

        #[derive(Serialize)]
        #[serde(crate = "::zpf_codec::serde")]
        struct CodecContributeArgs {
            #[serde(rename = "s")]
            s: Option<Scoped<String>>,
            #[serde(rename = "point")]
            point: String,
            #[serde(rename = "descriptor", with = "serde_bytes")]
            descriptor: Vec<u8>,
        }

        #[derive(Serialize)]
        #[serde(crate = "::zpf_codec::serde")]
        struct CodecFireArgs {
            #[serde(rename = "ctx")]
            ctx: CodecFireContext,
            #[serde(rename = "point")]
            point: String,
            #[serde(rename = "payload", with = "serde_bytes")]
            payload: Vec<u8>,
        }

        #[derive(Serialize)]
        #[serde(crate = "::zpf_codec::serde")]
        struct CodecHookHandleArgs {
            #[serde(rename = "ctx")]
            ctx: CodecFireContext,
            #[serde(rename = "point")]
            point: String,
            #[serde(rename = "handler")]
            handler: String,
            #[serde(rename = "payload", with = "serde_bytes")]
            payload: Vec<u8>,
        }

        // 1. scope@2.0.0：Tag(40101) 句柄、handle_scope 收集与解码、root/child/bind-registration
        for idx in [0u32, 1, 24, 300] {
            let codec_bytes = to_vec(&HandleIndex(idx)).unwrap();
            assert_eq!(encode_handle_slot(idx).as_ref(), codec_bytes.as_slice());
            assert_eq!(
                decode_handle_slot_value(&decode_cval(&codec_bytes), "s").unwrap(),
                idx
            );
        }

        let ((scoped_res, collected), (none_res, collected_empty)) = (
            handle_scope::with_encode(|| to_vec(&Scoped("scope-a".to_string()))).unwrap(),
            handle_scope::with_encode(|| to_vec(&Option::<Scoped<String>>::None)).unwrap(),
        );
        let scoped_bytes = scoped_res.unwrap();
        assert_eq!(collected.len(), 1);
        assert_eq!(scoped_bytes, handle_slot_bytes(0));
        assert_eq!(none_res.unwrap(), null_bytes());
        assert!(collected_empty.is_empty());

        let root_none_bytes = to_vec(&CodecRootArgs { label: None }).unwrap();
        assert_eq!(decode_scope_root_args(&root_none_bytes).unwrap(), None);
        let root_some_bytes = to_vec(&CodecRootArgs {
            label: Some("session-1".into()),
        })
        .unwrap();
        assert_eq!(
            decode_scope_root_args(&root_some_bytes).unwrap(),
            Some("session-1".into())
        );

        let child_bytes = to_vec(&CodecChildArgs {
            label: "child-1".into(),
        })
        .unwrap();
        assert_eq!(decode_scope_child_args(&child_bytes).unwrap(), "child-1");

        let bind_bytes = to_vec(&CodecBindRegistrationArgs { registration: 99 }).unwrap();
        assert_eq!(
            decode_scope_bind_registration_args(&bind_bytes).unwrap(),
            99
        );

        let unit_ok_bytes = to_vec(&WitResult::<(), CodecKernelError>::Ok(())).unwrap();
        assert_eq!(
            encode_unit_result(&Ok(())).as_ref(),
            unit_ok_bytes.as_slice()
        );

        let sample_err = ZpfError::new(ErrorCode::PermissionDenied, "越权访问")
            .with_details(Bytes::from_static(b"extra"))
            .with_retryable(true);
        let codec_err = CodecKernelError {
            code: sample_err.code.as_u32(),
            details: Some(serde_bytes::ByteBuf::from(b"extra".to_vec())),
            message: "越权访问".into(),
            retryable: true,
        };
        assert_eq!(
            encode_kernel_error_bytes(&sample_err),
            to_vec(&codec_err).unwrap()
        );
        let unit_err_bytes = to_vec(&WitResult::<(), CodecKernelError>::Err(codec_err)).unwrap();
        assert_eq!(
            encode_unit_result(&Err(sample_err.clone())).as_ref(),
            unit_err_bytes.as_slice()
        );

        // 2. ext@2.0.0：枚举、记录、参数（含 handle_scope）与事件逐字节比对
        for (wire, codec) in [
            (WireHookMode::Observe, CodecHookMode::Observe),
            (WireHookMode::Transform, CodecHookMode::Transform),
            (WireHookMode::Gate, CodecHookMode::Gate),
            (WireHookMode::Collect, CodecHookMode::Collect),
        ] {
            let codec_bytes = to_vec(&codec).unwrap();
            assert_eq!(text_bytes(encode_hook_mode_str(wire)), codec_bytes);
            assert_eq!(
                decode_hook_mode_str(std::str::from_utf8(&codec_bytes[1..]).unwrap()).unwrap(),
                wire
            );
        }

        for (wire, codec) in [
            (WireFailPolicy::Open, CodecFailPolicy::Open),
            (WireFailPolicy::Closed, CodecFailPolicy::Closed),
        ] {
            let codec_bytes = to_vec(&codec).unwrap();
            assert_eq!(text_bytes(encode_fail_policy_str(wire)), codec_bytes);
            assert_eq!(
                decode_fail_policy_str(std::str::from_utf8(&codec_bytes[1..]).unwrap()).unwrap(),
                wire
            );
        }

        for (wire, codec) in [
            (WireDecision::Allow, CodecDecision::Allow),
            (WireDecision::Ask, CodecDecision::Ask),
            (WireDecision::Defer, CodecDecision::Defer),
            (WireDecision::Deny, CodecDecision::Deny),
        ] {
            let codec_bytes = to_vec(&codec).unwrap();
            assert_eq!(text_bytes(encode_decision_str(wire)), codec_bytes);
            assert_eq!(
                decode_decision_str(std::str::from_utf8(&codec_bytes[1..]).unwrap()).unwrap(),
                wire
            );
        }

        let wire_point = WireHookPoint {
            id: "tool.before".into(),
            mode: WireHookMode::Gate,
            payload_type: "tool-call".into(),
            matcher_field: Some("tool".into()),
            timeout_ms: Some(1500),
            fail: WireFailPolicy::Closed,
            aliases: vec!["pre-tool".into(), "before-tool".into()],
            doc: "工具执行前闸门".into(),
        };
        let codec_point = || CodecHookPoint {
            id: "tool.before".into(),
            doc: "工具执行前闸门".into(),
            fail: CodecFailPolicy::Closed,
            mode: CodecHookMode::Gate,
            aliases: vec!["pre-tool".into(), "before-tool".into()],
            timeout_ms: Some(1500),
            payload_type: "tool-call".into(),
            matcher_field: Some("tool".into()),
        };
        let codec_point_bytes = to_vec(&codec_point()).unwrap();
        assert_eq!(encode_hook_point_bytes(&wire_point), codec_point_bytes);
        assert_eq!(
            decode_hook_point_value(&decode_cval(&codec_point_bytes)).unwrap(),
            wire_point
        );
        assert_eq!(
            encode_hook_point_list(std::slice::from_ref(&wire_point)).as_ref(),
            to_vec(&vec![codec_point()]).unwrap().as_slice()
        );

        let (declare_some_res, declare_handles) = handle_scope::with_encode(|| {
            to_vec(&CodecDeclarePointArgs {
                p: codec_point(),
                s: Some(Scoped("s0".into())),
            })
        })
        .unwrap();
        let declare_some_bytes = declare_some_res.unwrap();
        assert_eq!(declare_handles.len(), 1);
        assert_eq!(
            encode_declare_point_args(&wire_point, Some(0)).as_ref(),
            declare_some_bytes.as_slice()
        );
        assert_eq!(
            decode_declare_point_args(&declare_some_bytes).unwrap(),
            (wire_point.clone(), Some(0))
        );
        let declare_none_bytes = to_vec(&CodecDeclarePointArgs {
            p: codec_point(),
            s: None,
        })
        .unwrap();
        assert_eq!(
            encode_declare_point_args(&wire_point, None).as_ref(),
            declare_none_bytes.as_slice()
        );

        let wire_sub = WireSubscription {
            point: "tool.*".into(),
            handler: "guard".into(),
            matcher: Some("bash".into()),
            filter: vec![("env".into(), "prod".into())],
            priority: -50,
            timeout_ms: Some(800),
        };
        let codec_sub = || CodecSubscription {
            point: "tool.*".into(),
            filter: vec![CodecKeyValue {
                key: "env".into(),
                value: "prod".into(),
            }],
            handler: "guard".into(),
            matcher: Some("bash".into()),
            priority: -50,
            timeout_ms: Some(800),
        };
        let codec_sub_bytes = to_vec(&codec_sub()).unwrap();
        assert_eq!(encode_subscription_bytes(&wire_sub), codec_sub_bytes);
        assert_eq!(
            decode_subscription_value(&decode_cval(&codec_sub_bytes)).unwrap(),
            wire_sub
        );

        let (sub_args_res, _) = handle_scope::with_encode(|| {
            to_vec(&CodecSubscribeArgs {
                s: Some(Scoped("s0".into())),
                sub: codec_sub(),
            })
        })
        .unwrap();
        let sub_args_bytes = sub_args_res.unwrap();
        assert_eq!(
            encode_subscribe_args(&wire_sub, Some(0)).as_ref(),
            sub_args_bytes.as_slice()
        );
        assert_eq!(
            decode_subscribe_args(&sub_args_bytes).unwrap(),
            (wire_sub.clone(), Some(0))
        );

        let wire_sub_info = WireSubscriptionInfo {
            id: 11,
            subscriber: "plug-a".into(),
            sub: wire_sub.clone(),
            dormant: false,
        };
        let codec_sub_info = CodecSubscriptionInfo {
            id: 11,
            sub: codec_sub(),
            dormant: false,
            subscriber: "plug-a".into(),
        };
        assert_eq!(
            encode_subscription_info_list(&[wire_sub_info]).as_ref(),
            to_vec(&vec![codec_sub_info]).unwrap().as_slice()
        );

        let wire_contrib_info = WireContributionInfo {
            id: 22,
            owner: "plug-b".into(),
            point: "tools".into(),
            descriptor: Bytes::from_static(b"\x01\x02desc"),
        };
        let codec_contrib_info = CodecContributionInfo {
            id: 22,
            owner: "plug-b".into(),
            point: "tools".into(),
            descriptor: b"\x01\x02desc".to_vec(),
        };
        assert_eq!(
            encode_contribution_info_list(&[wire_contrib_info]).as_ref(),
            to_vec(&vec![codec_contrib_info]).unwrap().as_slice()
        );

        let (decl_ext_res, _) = handle_scope::with_encode(|| {
            to_vec(&CodecDeclareExtensionPointArgs {
                s: Some(Scoped("s0".into())),
                id: "tools".into(),
                doc: "工具扩展点".into(),
                schema: Some("{}".into()),
            })
        })
        .unwrap();
        let decl_ext_bytes = decl_ext_res.unwrap();
        assert_eq!(
            encode_declare_extension_point_args("tools", Some("{}"), "工具扩展点", Some(0))
                .as_ref(),
            decl_ext_bytes.as_slice()
        );
        assert_eq!(
            decode_declare_extension_point_args(&decl_ext_bytes).unwrap(),
            (
                "tools".into(),
                Some("{}".into()),
                "工具扩展点".into(),
                Some(0)
            )
        );

        let (contrib_res, _) = handle_scope::with_encode(|| {
            to_vec(&CodecContributeArgs {
                s: Some(Scoped("s0".into())),
                point: "tools".into(),
                descriptor: b"cfg".to_vec(),
            })
        })
        .unwrap();
        let contrib_bytes = contrib_res.unwrap();
        assert_eq!(
            encode_contribute_args("tools", b"cfg", Some(0)).as_ref(),
            contrib_bytes.as_slice()
        );
        assert_eq!(
            decode_contribute_args(&contrib_bytes).unwrap(),
            ("tools".into(), Bytes::from_static(b"cfg"), Some(0))
        );

        let wire_ctx = WireFireContext {
            attrs: vec![
                ("session".into(), "s1".into()),
                ("user".into(), "u1".into()),
            ],
            await_observers: true,
        };
        let codec_ctx = || CodecFireContext {
            attrs: vec![
                CodecKeyValue {
                    key: "session".into(),
                    value: "s1".into(),
                },
                CodecKeyValue {
                    key: "user".into(),
                    value: "u1".into(),
                },
            ],
            await_observers: true,
        };
        let codec_ctx_bytes = to_vec(&codec_ctx()).unwrap();
        assert_eq!(encode_fire_context_bytes(&wire_ctx), codec_ctx_bytes);
        assert_eq!(
            decode_fire_context_value(&decode_cval(&codec_ctx_bytes)).unwrap(),
            wire_ctx
        );

        let codec_fire_bytes = to_vec(&CodecFireArgs {
            ctx: codec_ctx(),
            point: "tool.before".into(),
            payload: vec![1, 2, 255],
        })
        .unwrap();
        assert_eq!(
            encode_fire_args("tool.before", &[1, 2, 255], &wire_ctx).as_ref(),
            codec_fire_bytes.as_slice()
        );
        assert_eq!(
            decode_fire_args(&codec_fire_bytes).unwrap(),
            (
                "tool.before".into(),
                Bytes::from_static(&[1, 2, 255]),
                wire_ctx.clone()
            )
        );

        let wire_outcome = WireHookOutcome {
            decision: Some(WireDecisionOutcome {
                kind: WireDecision::Ask,
                reason: Some("需确认".into()),
            }),
            replace: Some(Bytes::from_static(b"replaced")),
            patch: Some(r#"[{"op":"add"}]"#.into()),
            updated_input: Some(Bytes::from_static(b"{}")),
            context: vec![Bytes::from_static(b"ctx-1"), Bytes::from_static(b"ctx-2")],
            halt: Some("stopped".into()),
            message: Some("note".into()),
        };
        let codec_outcome = || CodecHookOutcome {
            halt: Some("stopped".into()),
            patch: Some(r#"[{"op":"add"}]"#.into()),
            context: vec![
                serde_bytes::ByteBuf::from(b"ctx-1".to_vec()),
                serde_bytes::ByteBuf::from(b"ctx-2".to_vec()),
            ],
            message: Some("note".into()),
            replace: Some(serde_bytes::ByteBuf::from(b"replaced".to_vec())),
            decision: Some(CodecDecisionOutcome {
                kind: CodecDecision::Ask,
                reason: Some("需确认".into()),
            }),
            updated_input: Some(serde_bytes::ByteBuf::from(b"{}".to_vec())),
        };
        let codec_outcome_bytes = to_vec(&codec_outcome()).unwrap();
        assert_eq!(
            encode_hook_outcome_bytes(&wire_outcome),
            codec_outcome_bytes
        );
        assert_eq!(
            decode_hook_outcome_value(&decode_cval(&codec_outcome_bytes)).unwrap(),
            wire_outcome
        );

        // 也检查全空选项的 HookOutcome 逐字节一致
        let empty_wire_outcome = WireHookOutcome {
            decision: None,
            replace: None,
            patch: None,
            updated_input: None,
            context: Vec::new(),
            halt: None,
            message: None,
        };
        let empty_codec_outcome = CodecHookOutcome {
            halt: None,
            patch: None,
            context: Vec::new(),
            message: None,
            replace: None,
            decision: None,
            updated_input: None,
        };
        assert_eq!(
            encode_hook_outcome_bytes(&empty_wire_outcome),
            to_vec(&empty_codec_outcome).unwrap()
        );

        // ExtEventWire 全部分支逐字节比对
        let event_pairs = [
            (
                WireExtEvent::PointDeclared(wire_point.clone()),
                CodecExtEvent::PointDeclared(codec_point()),
            ),
            (
                WireExtEvent::PointRemoved("p".into()),
                CodecExtEvent::PointRemoved("p".into()),
            ),
            (
                WireExtEvent::Subscribed(9, "plug-a".into()),
                CodecExtEvent::Subscribed((9, "plug-a".into())),
            ),
            (
                WireExtEvent::Unsubscribed(9),
                CodecExtEvent::Unsubscribed(9),
            ),
            (
                WireExtEvent::Contributed(10, "ext".into()),
                CodecExtEvent::Contributed((10, "ext".into())),
            ),
            (WireExtEvent::Withdrawn(10), CodecExtEvent::Withdrawn(10)),
        ];
        for (wire_ev, codec_ev) in event_pairs {
            assert_eq!(
                encode_ext_event(&wire_ev).as_ref(),
                to_vec(&codec_ev).unwrap().as_slice()
            );
        }

        // 3. hook-handler@2.0.0：zpf-hook-handle 参数与 result<hook-outcome, kernel-error>
        let codec_hook_args = to_vec(&CodecHookHandleArgs {
            ctx: codec_ctx(),
            point: "tool.before".into(),
            handler: "guard".into(),
            payload: b"bin-payload".to_vec(),
        })
        .unwrap();
        assert_eq!(
            encode_hook_handle_args("tool.before", "guard", b"bin-payload", &wire_ctx).as_ref(),
            codec_hook_args.as_slice()
        );
        assert_eq!(
            decode_hook_handle_args(&codec_hook_args).unwrap(),
            (
                "tool.before".into(),
                "guard".into(),
                Bytes::from_static(b"bin-payload"),
                wire_ctx
            )
        );

        let res_ok_codec = to_vec(&WitResult::<CodecHookOutcome, CodecKernelError>::Ok(
            codec_outcome(),
        ))
        .unwrap();
        assert_eq!(
            encode_hook_outcome_result(&Ok(wire_outcome.clone())).as_ref(),
            res_ok_codec.as_slice()
        );
        assert_eq!(
            decode_hook_outcome_result(&res_ok_codec).unwrap(),
            Ok(wire_outcome)
        );

        let res_err_codec = to_vec(&WitResult::<CodecHookOutcome, CodecKernelError>::Err(
            CodecKernelError {
                code: sample_err.code.as_u32(),
                details: Some(serde_bytes::ByteBuf::from(b"extra".to_vec())),
                message: "越权访问".into(),
                retryable: true,
            },
        ))
        .unwrap();
        assert_eq!(
            encode_hook_outcome_result(&Err(sample_err.clone())).as_ref(),
            res_err_codec.as_slice()
        );
        assert_eq!(
            decode_hook_outcome_result(&res_err_codec).unwrap(),
            Err(sample_err)
        );
    }
}
