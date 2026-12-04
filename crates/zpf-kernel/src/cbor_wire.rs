//! 内置元契约（`zpf:kernel@1.0.0`）的确定性 CBOR 编解码（RFC 8949 第 4.2 节）。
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

pub(crate) fn require_bytes_field(fields: &[(String, CValue)], name: &str) -> Result<Bytes> {
    let Some((_, val)) = fields.iter().find(|(k, _)| k == name) else {
        return Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("缺少必需参数 `{name}`"),
        ));
    };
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
