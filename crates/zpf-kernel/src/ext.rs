//! 跨运行时异步 HookBus 与扩展点注册表（`zpf:kernel/ext@2.0.0`，ADR-022）。
//!
//! 职责与核心约束：
//! - 统一承载宿主原生异步回调（`NativeHookHandler`）与跨运行时插件槽位回调（`zpf-hook-handle`）；
//! - 全部注册项（Hook 点、订阅、扩展点、贡献）绑定到层级 `ScopeId`，作用域销毁时按 LIFO 原子回收；
//! - `fire` 仅在锁内拍下点与订阅者快照后立刻释锁，锁外执行 matcher/filter 下推、二次 ACL 核验与跨运行时异步调用；
//! - 内置零额外依赖的 CBOR 路径字段提取与 RFC 6902 JSON Patch 原子应用器；
//! - `PayloadValidator` 通过 trait 注入，保持 `zpf-kernel` 最小依赖闭包（不引入 `zpf-dynamic`）。

use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use bytes::Bytes;
use ciborium::value::Value as CValue;
use regex::Regex;
use tokio::sync::broadcast;
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::acl;
use crate::cbor_wire::{
    self, WireDecision, WireDecisionOutcome, WireExtEvent, WireFailPolicy, WireFireContext,
    WireHookMode, WireHookOutcome, WireHookPoint, WireSubscription,
};
use crate::error::{ErrorCode, Result, ZpfError};
use crate::grants::{hook_pattern_matches, KernelPermissions};
use crate::ids::PluginId;
use crate::instance::Codec;
use crate::kernel::AuditEvent;
use crate::router::{Caller, InvokeOpts, Router};
use crate::scope::{ScopeId, ScopeTree};
use crate::slot::{InstanceId, InstanceSlot};

/// `zpf:kernel/hook-handler@2.0.0` 约定的固定回调方法名。
pub const HOOK_HANDLE_METHOD: &str = "zpf-hook-handle";

const EXT_EVENT_CAPACITY: usize = 1024;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// 审计事件上报回调类型。
pub type AuditCallback = Arc<dyn Fn(AuditEvent) + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookMode {
    Observe,
    Transform,
    Gate,
    Collect,
}

impl HookMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::Transform => "transform",
            Self::Gate => "gate",
            Self::Collect => "collect",
        }
    }

    pub(crate) fn to_wire(self) -> WireHookMode {
        match self {
            Self::Observe => WireHookMode::Observe,
            Self::Transform => WireHookMode::Transform,
            Self::Gate => WireHookMode::Gate,
            Self::Collect => WireHookMode::Collect,
        }
    }

    pub(crate) fn from_wire(w: WireHookMode) -> Self {
        match w {
            WireHookMode::Observe => Self::Observe,
            WireHookMode::Transform => Self::Transform,
            WireHookMode::Gate => Self::Gate,
            WireHookMode::Collect => Self::Collect,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum FailPolicy {
    #[default]
    Open,
    Closed,
}

impl FailPolicy {
    pub(crate) fn to_wire(self) -> WireFailPolicy {
        match self {
            Self::Open => WireFailPolicy::Open,
            Self::Closed => WireFailPolicy::Closed,
        }
    }

    pub(crate) fn from_wire(w: WireFailPolicy) -> Self {
        match w {
            WireFailPolicy::Open => Self::Open,
            WireFailPolicy::Closed => Self::Closed,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Decision {
    Allow = 0,
    Defer = 1,
    Ask = 2,
    Deny = 3,
}

impl Decision {
    pub(crate) fn to_wire(self) -> WireDecision {
        match self {
            Self::Allow => WireDecision::Allow,
            Self::Ask => WireDecision::Ask,
            Self::Defer => WireDecision::Defer,
            Self::Deny => WireDecision::Deny,
        }
    }

    pub(crate) fn from_wire(w: WireDecision) -> Self {
        match w {
            WireDecision::Allow => Self::Allow,
            WireDecision::Ask => Self::Ask,
            WireDecision::Defer => Self::Defer,
            WireDecision::Deny => Self::Deny,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionOutcome {
    pub kind: Decision,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HookOutcome {
    pub decision: Option<DecisionOutcome>,
    pub replace: Option<Vec<u8>>,
    pub patch: Option<String>,
    pub updated_input: Option<Vec<u8>>,
    pub context: Vec<Vec<u8>>,
    pub halt: Option<String>,
    pub message: Option<String>,
}

impl HookOutcome {
    pub(crate) fn to_wire(&self) -> WireHookOutcome {
        WireHookOutcome {
            decision: self.decision.as_ref().map(|d| WireDecisionOutcome {
                kind: d.kind.to_wire(),
                reason: d.reason.clone(),
            }),
            replace: self.replace.clone().map(Bytes::from),
            patch: self.patch.clone(),
            updated_input: self.updated_input.clone().map(Bytes::from),
            context: self.context.iter().cloned().map(Bytes::from).collect(),
            halt: self.halt.clone(),
            message: self.message.clone(),
        }
    }

    pub(crate) fn from_wire(w: WireHookOutcome) -> Self {
        Self {
            decision: w.decision.map(|d| DecisionOutcome {
                kind: Decision::from_wire(d.kind),
                reason: d.reason,
            }),
            replace: w.replace.map(|b| b.to_vec()),
            patch: w.patch,
            updated_input: w.updated_input.map(|b| b.to_vec()),
            context: w.context.into_iter().map(|b| b.to_vec()).collect(),
            halt: w.halt,
            message: w.message,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookPointSpec {
    pub id: String,
    pub mode: HookMode,
    pub payload_type: String,
    pub matcher_field: Option<String>,
    pub timeout_ms: Option<u64>,
    pub fail: FailPolicy,
    pub aliases: Vec<String>,
    pub doc: String,
}

impl HookPointSpec {
    pub(crate) fn to_wire(&self) -> WireHookPoint {
        WireHookPoint {
            id: self.id.clone(),
            mode: self.mode.to_wire(),
            payload_type: self.payload_type.clone(),
            matcher_field: self.matcher_field.clone(),
            timeout_ms: self.timeout_ms,
            fail: self.fail.to_wire(),
            aliases: self.aliases.clone(),
            doc: self.doc.clone(),
        }
    }

    pub(crate) fn from_wire(w: WireHookPoint) -> Self {
        Self {
            id: w.id,
            mode: HookMode::from_wire(w.mode),
            payload_type: w.payload_type,
            matcher_field: w.matcher_field,
            timeout_ms: w.timeout_ms,
            fail: FailPolicy::from_wire(w.fail),
            aliases: w.aliases,
            doc: w.doc,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionSpec {
    pub point: String,
    pub handler: String,
    pub matcher: Option<String>,
    pub filter: Vec<(String, String)>,
    pub priority: i32,
    pub timeout_ms: Option<u64>,
}

impl SubscriptionSpec {
    pub(crate) fn to_wire(&self) -> WireSubscription {
        WireSubscription {
            point: self.point.clone(),
            handler: self.handler.clone(),
            matcher: self.matcher.clone(),
            filter: self.filter.clone(),
            priority: self.priority,
            timeout_ms: self.timeout_ms,
        }
    }

    pub(crate) fn from_wire(w: WireSubscription) -> Self {
        Self {
            point: w.point,
            handler: w.handler,
            matcher: w.matcher,
            filter: w.filter,
            priority: w.priority,
            timeout_ms: w.timeout_ms,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionInfo {
    pub id: u64,
    pub subscriber: String,
    pub sub: SubscriptionSpec,
    pub dormant: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContributionInfo {
    pub id: u64,
    pub owner: String,
    pub point: String,
    pub descriptor: Vec<u8>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FireContext {
    pub attrs: Vec<(String, String)>,
    pub await_observers: bool,
}

impl FireContext {
    pub(crate) fn to_wire(&self) -> WireFireContext {
        WireFireContext {
            attrs: self.attrs.clone(),
            await_observers: self.await_observers,
        }
    }

    pub(crate) fn from_wire(w: WireFireContext) -> Self {
        Self {
            attrs: w.attrs,
            await_observers: w.await_observers,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtEvent {
    PointDeclared(HookPointSpec),
    PointRemoved(String),
    Subscribed(u64, String),
    Unsubscribed(u64),
    Contributed(u64, String),
    Withdrawn(u64),
}

impl ExtEvent {
    pub(crate) fn to_wire(&self) -> WireExtEvent {
        match self {
            Self::PointDeclared(p) => WireExtEvent::PointDeclared(p.to_wire()),
            Self::PointRemoved(id) => WireExtEvent::PointRemoved(id.clone()),
            Self::Subscribed(id, sub) => WireExtEvent::Subscribed(*id, sub.clone()),
            Self::Unsubscribed(id) => WireExtEvent::Unsubscribed(*id),
            Self::Contributed(id, point) => WireExtEvent::Contributed(*id, point.clone()),
            Self::Withdrawn(id) => WireExtEvent::Withdrawn(*id),
        }
    }
}

/// 宿主/Core 原生异步回调输入。
#[derive(Debug, Clone)]
pub struct HookInvocation {
    pub point: String,
    pub handler: String,
    pub payload: Vec<u8>,
    pub ctx: FireContext,
}

/// 宿主/Core 异步闭包快速路径签名。
pub type NativeHookHandler =
    Arc<dyn Fn(HookInvocation) -> BoxFuture<'static, Result<HookOutcome>> + Send + Sync>;

/// 可插拔载荷校验器（由宿主或 `zpf-dynamic` 侧注入，保持微内核依赖闭包极简）。
pub trait PayloadValidator: Send + Sync {
    fn validate(&self, payload_type: &str, cbor_payload: &[u8]) -> Result<()>;
}

// ---------------------------------------------------------------------------
// 零额外依赖辅助：CBOR 字段提取器与 RFC 6902 JSON Patch 应用器
// ---------------------------------------------------------------------------

/// 从 CBOR Map 载荷中按 `.` 分段路径提取字符串字段值（非 Map、路径缺失、畸形输入或非文本均返回 `None`）。
pub fn extract_cbor_string_field(cbor: &[u8], field: &str) -> Option<String> {
    if cbor.is_empty() || field.is_empty() {
        return None;
    }
    let mut rest = cbor;
    let cv: CValue = ciborium::de::from_reader(&mut rest).ok()?;
    if !rest.is_empty() {
        return None;
    }
    let mut cur = &cv;
    for seg in field.split('.') {
        if seg.is_empty() {
            return None;
        }
        let CValue::Map(entries) = cur else {
            return None;
        };
        let (_, next) = entries
            .iter()
            .find(|(k, _)| matches!(k, CValue::Text(ks) if ks == seg))?;
        cur = next;
    }
    match cur {
        CValue::Text(s) => Some(s.clone()),
        _ => None,
    }
}

/// 在 CBOR 载荷副本上原子应用 RFC 6902 JSON Patch，并将结果编码回确定性 CBOR。
pub fn apply_json_patch_to_cbor(cbor: &[u8], patch_json: &str) -> Result<Vec<u8>> {
    if cbor.is_empty() {
        return Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            "无法对空 CBOR 载荷应用 JSON Patch",
        ));
    }
    let mut rest = cbor;
    let cv: CValue = ciborium::de::from_reader(&mut rest).map_err(|e| {
        ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("待修补的 CBOR 载荷解码失败: {e}"),
        )
    })?;
    if !rest.is_empty() {
        return Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("待修补的 CBOR 载荷末尾存在 {} 个多余字节", rest.len()),
        ));
    }
    let orig = cbor_value_to_json(&cv)?;
    let patch_val: serde_json::Value = serde_json::from_str(patch_json).map_err(|e| {
        ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("RFC 6902 Patch JSON 解析失败: {e}"),
        )
    })?;
    let serde_json::Value::Array(ops) = patch_val else {
        return Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            "RFC 6902 Patch 顶层必须是操作数组",
        ));
    };

    // 在克隆副本上原子应用全部操作，任一步骤失败均不会污染原值
    let mut doc = orig;
    for (idx, op_val) in ops.iter().enumerate() {
        apply_single_patch_op(&mut doc, op_val).map_err(|e| {
            ZpfError::new(
                ErrorCode::InvalidArgument,
                format!("RFC 6902 Patch 第 {idx} 步失败: {}", e.message),
            )
        })?;
    }
    Ok(cbor_wire::encode_json_value_canonical(&doc))
}

fn cbor_value_to_json(cv: &CValue) -> Result<serde_json::Value> {
    match cv {
        CValue::Null => Ok(serde_json::Value::Null),
        CValue::Bool(b) => Ok(serde_json::Value::Bool(*b)),
        CValue::Integer(int) => {
            let raw = i128::from(*int);
            if let Ok(u) = u64::try_from(raw) {
                Ok(serde_json::Value::Number(u.into()))
            } else if let Ok(i) = i64::try_from(raw) {
                Ok(serde_json::Value::Number(i.into()))
            } else {
                Err(ZpfError::new(
                    ErrorCode::InvalidArgument,
                    format!("CBOR 整数 {raw} 超出 JSON 数值表示范围"),
                ))
            }
        }
        CValue::Float(f) => serde_json::Number::from_f64(*f)
            .map(serde_json::Value::Number)
            .ok_or_else(|| {
                ZpfError::new(
                    ErrorCode::InvalidArgument,
                    format!("CBOR 非有限浮点数 {f} 无法表示为 JSON 数值"),
                )
            }),
        CValue::Text(s) => Ok(serde_json::Value::String(s.clone())),
        CValue::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(cbor_value_to_json(item)?);
            }
            Ok(serde_json::Value::Array(out))
        }
        CValue::Map(entries) => {
            let mut map = serde_json::Map::with_capacity(entries.len());
            for (k, v) in entries {
                let CValue::Text(key) = k else {
                    return Err(ZpfError::new(
                        ErrorCode::InvalidArgument,
                        "JSON Patch 仅支持字符串键的 CBOR Map",
                    ));
                };
                map.insert(key.clone(), cbor_value_to_json(v)?);
            }
            Ok(serde_json::Value::Object(map))
        }
        CValue::Bytes(_) => Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            "JSON Patch 不支持无损转换 CBOR 原始字节串",
        )),
        CValue::Tag(tag, _) => Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("JSON Patch 不支持带标签（Tag {tag}）的 CBOR 值"),
        )),
        _ => Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            "JSON Patch 遇到不支持的 CBOR 值类型",
        )),
    }
}

/// 按 RFC 6901 解析 JSON Pointer，严格校验 `~` 转义（仅允许 `~0` 与 `~1`）。
fn parse_json_pointer(ptr: &str) -> Result<Vec<String>> {
    if ptr.is_empty() {
        return Ok(Vec::new());
    }
    let Some(rest) = ptr.strip_prefix('/') else {
        return Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("非法 JSON Pointer `{ptr}`（非空指针必须以 `/` 开头）"),
        ));
    };
    let mut tokens = Vec::new();
    for raw_seg in rest.split('/') {
        let mut decoded = String::with_capacity(raw_seg.len());
        let mut chars = raw_seg.chars();
        while let Some(ch) = chars.next() {
            if ch == '~' {
                match chars.next() {
                    Some('0') => decoded.push('~'),
                    Some('1') => decoded.push('/'),
                    other => {
                        return Err(ZpfError::new(
                            ErrorCode::InvalidArgument,
                            format!(
                                "JSON Pointer `{ptr}` 含非法转义 `~{}`（仅允许 `~0` 与 `~1`）",
                                other.map_or_else(String::new, |c| c.to_string())
                            ),
                        ));
                    }
                }
            } else {
                decoded.push(ch);
            }
        }
        tokens.push(decoded);
    }
    Ok(tokens)
}

/// 按 RFC 6901 §4 严格解析数组下标（只允许 `"0"` 或不带前导零的十进制非负整数）。
fn parse_array_index(token: &str) -> Result<usize> {
    if token == "0" {
        return Ok(0);
    }
    if token.is_empty()
        || !token.starts_with(|c: char| ('1'..='9').contains(&c))
        || !token.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("非法 RFC 6901 数组索引 `{token}`"),
        ));
    }
    token.parse::<usize>().map_err(|_| {
        ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("数组索引 `{token}` 溢出"),
        )
    })
}

fn pointer_get<'a>(doc: &'a serde_json::Value, tokens: &[String]) -> Result<&'a serde_json::Value> {
    let mut cur = doc;
    for tok in tokens {
        match cur {
            serde_json::Value::Object(map) => {
                cur = map.get(tok).ok_or_else(|| {
                    ZpfError::new(ErrorCode::InvalidArgument, format!("路径键 `{tok}` 不存在"))
                })?;
            }
            serde_json::Value::Array(arr) => {
                let idx = parse_array_index(tok)?;
                cur = arr.get(idx).ok_or_else(|| {
                    ZpfError::new(
                        ErrorCode::InvalidArgument,
                        format!("数组索引 {idx} 越界（长度 {}）", arr.len()),
                    )
                })?;
            }
            _ => {
                return Err(ZpfError::new(
                    ErrorCode::InvalidArgument,
                    format!("无法在标量节点上继续定位 `{tok}`"),
                ));
            }
        }
    }
    Ok(cur)
}

fn pointer_parent_mut<'a, 'b>(
    doc: &'a mut serde_json::Value,
    tokens: &'b [String],
) -> Result<(&'a mut serde_json::Value, &'b str)> {
    let Some((last, parent_tokens)) = tokens.split_last() else {
        return Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            "操作不允许以文档根路径作为父节点",
        ));
    };
    let mut cur = doc;
    for tok in parent_tokens {
        match cur {
            serde_json::Value::Object(map) => {
                cur = map.get_mut(tok).ok_or_else(|| {
                    ZpfError::new(
                        ErrorCode::InvalidArgument,
                        format!("父路径键 `{tok}` 不存在"),
                    )
                })?;
            }
            serde_json::Value::Array(arr) => {
                let idx = parse_array_index(tok)?;
                let len = arr.len();
                cur = arr.get_mut(idx).ok_or_else(|| {
                    ZpfError::new(
                        ErrorCode::InvalidArgument,
                        format!("父路径数组索引 {idx} 越界（长度 {len}）"),
                    )
                })?;
            }
            _ => {
                return Err(ZpfError::new(
                    ErrorCode::InvalidArgument,
                    format!("父路径节点不是对象或数组，无法定位 `{tok}`"),
                ));
            }
        }
    }
    Ok((cur, last.as_str()))
}

fn patch_add(
    doc: &mut serde_json::Value,
    tokens: &[String],
    value: serde_json::Value,
) -> Result<()> {
    if tokens.is_empty() {
        *doc = value;
        return Ok(());
    }
    let (parent, key) = pointer_parent_mut(doc, tokens)?;
    match parent {
        serde_json::Value::Object(map) => {
            map.insert(key.to_string(), value);
            Ok(())
        }
        serde_json::Value::Array(arr) => {
            if key == "-" {
                arr.push(value);
                return Ok(());
            }
            let idx = parse_array_index(key)?;
            if idx > arr.len() {
                return Err(ZpfError::new(
                    ErrorCode::InvalidArgument,
                    format!("add 数组索引 {idx} 超出长度 {}", arr.len()),
                ));
            }
            arr.insert(idx, value);
            Ok(())
        }
        _ => Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            "add 的目标父节点必须是对象或数组",
        )),
    }
}

fn patch_remove(doc: &mut serde_json::Value, tokens: &[String]) -> Result<serde_json::Value> {
    if tokens.is_empty() {
        return Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            "remove 不允许删除整个文档根",
        ));
    }
    let (parent, key) = pointer_parent_mut(doc, tokens)?;
    match parent {
        serde_json::Value::Object(map) => map.remove(key).ok_or_else(|| {
            ZpfError::new(
                ErrorCode::InvalidArgument,
                format!("remove 目标键 `{key}` 不存在"),
            )
        }),
        serde_json::Value::Array(arr) => {
            let idx = parse_array_index(key)?;
            if idx >= arr.len() {
                return Err(ZpfError::new(
                    ErrorCode::InvalidArgument,
                    format!("remove 数组索引 {idx} 越界（长度 {}）", arr.len()),
                ));
            }
            Ok(arr.remove(idx))
        }
        _ => Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            "remove 的目标父节点必须是对象或数组",
        )),
    }
}

fn patch_replace(
    doc: &mut serde_json::Value,
    tokens: &[String],
    value: serde_json::Value,
) -> Result<()> {
    if tokens.is_empty() {
        *doc = value;
        return Ok(());
    }
    let (parent, key) = pointer_parent_mut(doc, tokens)?;
    match parent {
        serde_json::Value::Object(map) => {
            let Some(slot) = map.get_mut(key) else {
                return Err(ZpfError::new(
                    ErrorCode::InvalidArgument,
                    format!("replace 目标键 `{key}` 不存在"),
                ));
            };
            *slot = value;
            Ok(())
        }
        serde_json::Value::Array(arr) => {
            let idx = parse_array_index(key)?;
            let len = arr.len();
            let Some(slot) = arr.get_mut(idx) else {
                return Err(ZpfError::new(
                    ErrorCode::InvalidArgument,
                    format!("replace 数组索引 {idx} 越界（长度 {len}）"),
                ));
            };
            *slot = value;
            Ok(())
        }
        _ => Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            "replace 的目标父节点必须是对象或数组",
        )),
    }
}

/// 按 RFC 6902 §4.6 语义比较两个 JSON 值（数值按数学值比较，如 `1` 等于 `1.0`）。
fn json_equal(a: &serde_json::Value, b: &serde_json::Value) -> bool {
    match (a, b) {
        (serde_json::Value::Null, serde_json::Value::Null) => true,
        (serde_json::Value::Bool(x), serde_json::Value::Bool(y)) => x == y,
        (serde_json::Value::String(x), serde_json::Value::String(y)) => x == y,
        (serde_json::Value::Number(x), serde_json::Value::Number(y)) => json_number_equal(x, y),
        (serde_json::Value::Array(x), serde_json::Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y.iter()).all(|(l, r)| json_equal(l, r))
        }
        (serde_json::Value::Object(x), serde_json::Value::Object(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(k, lv)| y.get(k).is_some_and(|rv| json_equal(lv, rv)))
        }
        _ => false,
    }
}

fn json_number_equal(a: &serde_json::Number, b: &serde_json::Number) -> bool {
    if a == b {
        return true;
    }
    if let (Some(x), Some(y)) = (a.as_i64(), b.as_i64()) {
        return x == y;
    }
    if let (Some(x), Some(y)) = (a.as_u64(), b.as_u64()) {
        return x == y;
    }
    if let (Some(x), Some(y)) = (a.as_f64(), b.as_f64()) {
        // 避免 u64/i64 超出 2^53 精度损失，以及强转 f64 as i64/u64 时在边界发生饱和截断误判
        let eq_i64 = |f: f64, i: i64| {
            f.fract() == 0.0
                && f >= -(2.0_f64).powi(63)
                && f < (2.0_f64).powi(63)
                && (i as f64) == f
                && (f as i64) == i
        };
        let eq_u64 = |f: f64, u: u64| {
            f.fract() == 0.0
                && f >= 0.0
                && f < (2.0_f64).powi(64)
                && (u as f64) == f
                && (f as u64) == u
        };
        if let Some(ai) = a.as_i64() {
            return eq_i64(y, ai);
        }
        if let Some(au) = a.as_u64() {
            return eq_u64(y, au);
        }
        if let Some(bi) = b.as_i64() {
            return eq_i64(x, bi);
        }
        if let Some(bu) = b.as_u64() {
            return eq_u64(x, bu);
        }
        return x == y;
    }
    false
}

fn apply_single_patch_op(doc: &mut serde_json::Value, op_val: &serde_json::Value) -> Result<()> {
    let serde_json::Value::Object(obj) = op_val else {
        return Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            "每条 Patch 操作必须是 JSON 对象",
        ));
    };
    let op = obj.get("op").and_then(|v| v.as_str()).ok_or_else(|| {
        ZpfError::new(ErrorCode::InvalidArgument, "Patch 操作缺少字符串字段 `op`")
    })?;
    let path_str = obj.get("path").and_then(|v| v.as_str()).ok_or_else(|| {
        ZpfError::new(
            ErrorCode::InvalidArgument,
            "Patch 操作缺少字符串字段 `path`",
        )
    })?;
    let path_tokens = parse_json_pointer(path_str)?;

    match op {
        "add" => {
            let val = obj
                .get("value")
                .cloned()
                .ok_or_else(|| ZpfError::new(ErrorCode::InvalidArgument, "add 缺少 `value`"))?;
            patch_add(doc, &path_tokens, val)
        }
        "remove" => {
            let _ = patch_remove(doc, &path_tokens)?;
            Ok(())
        }
        "replace" => {
            let val = obj
                .get("value")
                .cloned()
                .ok_or_else(|| ZpfError::new(ErrorCode::InvalidArgument, "replace 缺少 `value`"))?;
            patch_replace(doc, &path_tokens, val)
        }
        "move" => {
            let from_str = obj.get("from").and_then(|v| v.as_str()).ok_or_else(|| {
                ZpfError::new(ErrorCode::InvalidArgument, "move 缺少字符串字段 `from`")
            })?;
            let from_tokens = parse_json_pointer(from_str)?;
            // RFC 6902 §4.4：`from` 不得为 `path` 的真前缀
            if from_tokens.len() < path_tokens.len() && path_tokens.starts_with(&from_tokens) {
                return Err(ZpfError::new(
                    ErrorCode::InvalidArgument,
                    format!("move 不允许将 `{from_str}` 移动到其自身子路径 `{path_str}`"),
                ));
            }
            if from_tokens == path_tokens {
                let _ = pointer_get(doc, &from_tokens)?;
                return Ok(());
            }
            let val = patch_remove(doc, &from_tokens)?;
            patch_add(doc, &path_tokens, val)
        }
        "copy" => {
            let from_str = obj.get("from").and_then(|v| v.as_str()).ok_or_else(|| {
                ZpfError::new(ErrorCode::InvalidArgument, "copy 缺少字符串字段 `from`")
            })?;
            let from_tokens = parse_json_pointer(from_str)?;
            let val = pointer_get(doc, &from_tokens)?.clone();
            patch_add(doc, &path_tokens, val)
        }
        "test" => {
            let expected = obj
                .get("value")
                .ok_or_else(|| ZpfError::new(ErrorCode::InvalidArgument, "test 缺少 `value`"))?;
            let actual = pointer_get(doc, &path_tokens)?;
            if json_equal(actual, expected) {
                Ok(())
            } else {
                Err(ZpfError::new(
                    ErrorCode::InvalidArgument,
                    format!("test 校验失败：路径 `{path_str}` 的值与预期不相等"),
                ))
            }
        }
        other => Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("未知的 RFC 6902 操作 `{other}`"),
        )),
    }
}

// ---------------------------------------------------------------------------
// ExtRegistry v2 内部状态与核心调度
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct BroadcastExtEvent {
    point: Option<String>,
    event: ExtEvent,
}

/// 扩展点与 Hook 变更事件监听流（按点 ID 前缀过滤）。
pub struct ExtWatch {
    rx: broadcast::Receiver<BroadcastExtEvent>,
    prefix: Option<String>,
}

impl ExtWatch {
    /// 等待下一条匹配前缀的变更事件；广播通道关闭时返回 `None`。
    pub async fn next(&mut self) -> Option<ExtEvent> {
        loop {
            match self.rx.recv().await {
                Ok(item) => {
                    if matches_prefix(item.point.as_deref(), self.prefix.as_deref()) {
                        return Some(item.event);
                    }
                }
                Err(broadcast::error::RecvError::Lagged(missed)) => {
                    tracing::warn!("ext.watch 订阅滞后，跳过 {missed} 条事件");
                }
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    }
}

fn matches_prefix(point: Option<&str>, prefix: Option<&str>) -> bool {
    let Some(p) = prefix else {
        return true;
    };
    if p.is_empty() {
        return true;
    }
    point.is_some_and(|pt| pt.starts_with(p))
}

struct RegisteredPoint {
    decl_id: u64,
    owner: InstanceId,
    spec: HookPointSpec,
}

#[derive(Clone)]
enum SubscriberTarget {
    Native(NativeHookHandler),
    PluginSlot(Arc<InstanceSlot>),
}

struct SubscriptionRecord {
    id: u64,
    owner: InstanceId,
    subscriber: String,
    sub: SubscriptionSpec,
    compiled_matcher: Option<Regex>,
    target: SubscriberTarget,
    perms: KernelPermissions,
    is_kernel_internal: bool,
    dormant: bool,
}

#[derive(Clone)]
struct SubscriberSnapshot {
    id: u64,
    subscriber: String,
    sub: SubscriptionSpec,
    compiled_matcher: Option<Regex>,
    target: SubscriberTarget,
    perms: KernelPermissions,
    is_kernel_internal: bool,
}

struct RegisteredExtensionPoint {
    decl_id: u64,
    #[allow(dead_code)] // 保留元数据供未来自省扩展使用
    owner: InstanceId,
    #[allow(dead_code)]
    schema: Option<String>,
    #[allow(dead_code)]
    doc: String,
}

struct ContributionRecord {
    id: u64,
    owner: InstanceId,
    owner_name: String,
    point: String,
    descriptor: Vec<u8>,
}

#[derive(Default)]
struct ExtState {
    points: BTreeMap<String, RegisteredPoint>,
    /// 别名 -> 规范点 ID
    aliases: HashMap<String, String>,
    subscriptions: BTreeMap<u64, SubscriptionRecord>,
    extension_points: BTreeMap<String, RegisteredExtensionPoint>,
    contributions: BTreeMap<u64, ContributionRecord>,
}

struct ValidatorConfig {
    validator: Arc<dyn PayloadValidator>,
    sample_every: u64,
}

struct ExtInner {
    next_id: AtomicU64,
    validation_counter: AtomicU64,
    state: Mutex<ExtState>,
    validator: RwLock<Option<ValidatorConfig>>,
    router: Arc<Router>,
    scopes: Arc<ScopeTree>,
    audit: Option<AuditCallback>,
    events_tx: broadcast::Sender<BroadcastExtEvent>,
}

impl ExtInner {
    fn alloc_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    fn emit_audit(&self, ev: AuditEvent) {
        if let Some(cb) = &self.audit {
            cb(ev);
        }
    }

    fn emit_event(&self, point: Option<String>, event: ExtEvent) {
        let _ = self.events_tx.send(BroadcastExtEvent { point, event });
    }

    fn remove_point_if_matches(&self, point_id: &str, decl_id: u64) {
        let removed = {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let matched = st
                .points
                .get(point_id)
                .is_some_and(|p| p.decl_id == decl_id);
            if !matched {
                false
            } else {
                if let Some(pt) = st.points.remove(point_id) {
                    for alias in &pt.spec.aliases {
                        st.aliases.remove(alias);
                    }
                }
                refresh_all_dormant(&mut st);
                true
            }
        };
        if removed {
            self.emit_event(
                Some(point_id.to_string()),
                ExtEvent::PointRemoved(point_id.to_string()),
            );
        }
    }

    fn remove_subscription_by_id(&self, id: u64) {
        let removed_point = {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            st.subscriptions.remove(&id).map(|rec| {
                st.aliases
                    .get(&rec.sub.point)
                    .cloned()
                    .unwrap_or(rec.sub.point)
            })
        };
        if let Some(pt) = removed_point {
            self.emit_event(Some(pt), ExtEvent::Unsubscribed(id));
        }
    }

    fn remove_extension_point_if_matches(&self, ext_id: &str, decl_id: u64) {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if st
            .extension_points
            .get(ext_id)
            .is_some_and(|ep| ep.decl_id == decl_id)
        {
            st.extension_points.remove(ext_id);
        }
    }

    fn remove_contribution_by_id(&self, id: u64) {
        let removed_point = {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            st.contributions.remove(&id).map(|rec| rec.point)
        };
        if let Some(pt) = removed_point {
            self.emit_event(Some(pt), ExtEvent::Withdrawn(id));
        }
    }
}

/// 跨运行时异步 HookBus 与扩展点注册表。
pub struct ExtRegistry {
    inner: Arc<ExtInner>,
}

impl ExtRegistry {
    pub fn new(router: Arc<Router>, scopes: Arc<ScopeTree>, audit: Option<AuditCallback>) -> Self {
        let (events_tx, _) = broadcast::channel(EXT_EVENT_CAPACITY);
        Self {
            inner: Arc::new(ExtInner {
                next_id: AtomicU64::new(1),
                validation_counter: AtomicU64::new(0),
                state: Mutex::new(ExtState::default()),
                validator: RwLock::new(None),
                router,
                scopes,
                audit,
                events_tx,
            }),
        }
    }

    /// 注入载荷校验器与抽样频率（`1` 表示全量校验，供 `strict`/`dev`；`16` 表示每 16 次抽样，供 `permissive`）。
    pub fn set_payload_validator(&self, validator: Arc<dyn PayloadValidator>, sample_every: u64) {
        let effective_sample = sample_every.max(1);
        *self
            .inner
            .validator
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(ValidatorConfig {
            validator,
            sample_every: effective_sample,
        });
        self.inner.validation_counter.store(0, Ordering::Relaxed);
    }

    /// 声明一个 Hook 点及其别名，绑定到指定 `scope`，作用域销毁时自动撤回。
    pub fn declare_point(
        &self,
        owner: &Caller,
        scope: ScopeId,
        spec: HookPointSpec,
        is_kernel_internal: bool,
        perms: &KernelPermissions,
    ) -> Result<()> {
        validate_hook_point_spec(&spec)?;
        if let Err(err) =
            acl::check_hook_declare(&owner.plugin.name, perms, is_kernel_internal, &spec.id)
        {
            self.inner
                .emit_audit(AuditEvent::AclDenied(err.message.clone()));
            return Err(err);
        }
        for alias in &spec.aliases {
            if let Err(err) =
                acl::check_hook_declare(&owner.plugin.name, perms, is_kernel_internal, alias)
            {
                self.inner
                    .emit_audit(AuditEvent::AclDenied(err.message.clone()));
                return Err(err);
            }
        }
        self.inner.scopes.verify_owner(scope, owner.instance)?;

        let decl_id = self.inner.alloc_id();
        let point_id = spec.id.clone();
        {
            let mut st = self
                .inner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if st.points.contains_key(&spec.id) || st.aliases.contains_key(&spec.id) {
                return Err(ZpfError::new(
                    ErrorCode::InvalidArgument,
                    format!("Hook 点 `{}` 已存在或与既有别名冲突", spec.id),
                ));
            }
            for alias in &spec.aliases {
                if st.points.contains_key(alias) || st.aliases.contains_key(alias) {
                    return Err(ZpfError::new(
                        ErrorCode::InvalidArgument,
                        format!("Hook 点别名 `{alias}` 已被占用"),
                    ));
                }
            }
            for alias in &spec.aliases {
                st.aliases.insert(alias.clone(), spec.id.clone());
            }
            st.points.insert(
                spec.id.clone(),
                RegisteredPoint {
                    decl_id,
                    owner: owner.instance,
                    spec: spec.clone(),
                },
            );
            refresh_all_dormant(&mut st);
        }

        let weak = Arc::downgrade(&self.inner);
        let cleanup_point_id = point_id.clone();
        if let Err(err) = self.inner.scopes.register_cleanup(
            scope,
            owner.instance,
            Box::new(move || {
                if let Some(inner) = weak.upgrade() {
                    inner.remove_point_if_matches(&cleanup_point_id, decl_id);
                }
            }),
        ) {
            // 作用域在并发期间被销毁，回滚刚插入的点记录
            let mut st = self
                .inner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if st
                .points
                .get(&point_id)
                .is_some_and(|p| p.decl_id == decl_id)
            {
                if let Some(pt) = st.points.remove(&point_id) {
                    for alias in &pt.spec.aliases {
                        st.aliases.remove(alias);
                    }
                }
                refresh_all_dormant(&mut st);
            }
            return Err(err);
        }

        self.inner
            .emit_event(Some(point_id), ExtEvent::PointDeclared(spec));
        Ok(())
    }

    /// 跨运行时插件订阅 Hook 点（通过 `Router::invoke_slot` 回调 `zpf-hook-handle`）。
    pub fn subscribe_slot(
        &self,
        owner: &Caller,
        scope: ScopeId,
        slot: Arc<InstanceSlot>,
        sub: SubscriptionSpec,
        is_kernel_internal: bool,
        perms: &KernelPermissions,
    ) -> Result<u64> {
        self.subscribe_inner(
            owner,
            scope,
            sub,
            SubscriberTarget::PluginSlot(slot),
            is_kernel_internal,
            perms,
        )
    }

    /// 宿主/Core 异步闭包快速路径订阅 Hook 点。
    pub fn subscribe_native(
        &self,
        owner: &Caller,
        scope: ScopeId,
        sub: SubscriptionSpec,
        handler: NativeHookHandler,
    ) -> Result<u64> {
        let full = KernelPermissions::full_host();
        self.subscribe_inner(
            owner,
            scope,
            sub,
            SubscriberTarget::Native(handler),
            true,
            &full,
        )
    }

    fn subscribe_inner(
        &self,
        owner: &Caller,
        scope: ScopeId,
        sub: SubscriptionSpec,
        target: SubscriberTarget,
        is_kernel_internal: bool,
        perms: &KernelPermissions,
    ) -> Result<u64> {
        if sub.point.trim().is_empty() {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                "Hook 订阅目标点不能为空",
            ));
        }
        if sub.handler.trim().is_empty() {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                "Hook 订阅处理器标识不能为空",
            ));
        }
        let compiled_matcher = match &sub.matcher {
            Some(pat) => Some(Regex::new(pat).map_err(|e| {
                ZpfError::new(
                    ErrorCode::InvalidArgument,
                    format!("Hook 订阅 matcher 正则 `{pat}` 非法: {e}"),
                )
            })?),
            None => None,
        };
        self.inner.scopes.verify_owner(scope, owner.instance)?;

        let is_wildcard = is_wildcard_pattern(&sub.point);
        let id = self.inner.alloc_id();
        let subscriber_name = owner.plugin.name.clone();
        let event_point: String;

        {
            let mut st = self
                .inner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let dormant = if !is_wildcard {
                let canonical = st
                    .aliases
                    .get(&sub.point)
                    .cloned()
                    .unwrap_or_else(|| sub.point.clone());
                if let Some(pt) = st.points.get(&canonical) {
                    if let Err(err) = acl::check_hook_subscribe_kind(
                        &owner.plugin.name,
                        perms,
                        is_kernel_internal,
                        pt.spec.mode.as_str(),
                        &pt.spec.id,
                    ) {
                        drop(st);
                        self.inner
                            .emit_audit(AuditEvent::AclDenied(err.message.clone()));
                        return Err(err);
                    }
                    event_point = pt.spec.id.clone();
                    false
                } else {
                    // 目标点暂未声明：允许登记 dormant 订阅，但须至少具备任一 Hook 订阅维度权限，
                    // 实际触发时将按点声明后的真实模式与规范 ID 执行二次 ACL 核验。
                    if !is_kernel_internal && !has_any_subscribe_perm(perms) {
                        let err = ZpfError::new(
                            ErrorCode::PermissionDenied,
                            format!(
                                "插件 `{}` 缺少任何 `hooks.*` 订阅权限，不能订阅 `{}`",
                                owner.plugin.name, sub.point
                            ),
                        );
                        drop(st);
                        self.inner
                            .emit_audit(AuditEvent::AclDenied(err.message.clone()));
                        return Err(err);
                    }
                    event_point = sub.point.clone();
                    true
                }
            } else {
                // 通配模式仅允许匹配 Observe 点；若无任何 hooks.observe 权限则直接拒绝
                if !is_kernel_internal && perms.hooks.observe.is_empty() {
                    let err = ZpfError::new(
                        ErrorCode::PermissionDenied,
                        format!(
                            "插件 `{}` 缺少 `hooks.observe` 权限，不能进行通配订阅 `{}`",
                            owner.plugin.name, sub.point
                        ),
                    );
                    drop(st);
                    self.inner
                        .emit_audit(AuditEvent::AclDenied(err.message.clone()));
                    return Err(err);
                }
                event_point = sub.point.clone();
                !st.points
                    .values()
                    .any(|p| subscription_matches_point(&sub.point, p))
            };

            st.subscriptions.insert(
                id,
                SubscriptionRecord {
                    id,
                    owner: owner.instance,
                    subscriber: subscriber_name.clone(),
                    sub,
                    compiled_matcher,
                    target,
                    perms: perms.clone(),
                    is_kernel_internal,
                    dormant,
                },
            );
        }

        let weak = Arc::downgrade(&self.inner);
        if let Err(err) = self.inner.scopes.register_cleanup(
            scope,
            owner.instance,
            Box::new(move || {
                if let Some(inner) = weak.upgrade() {
                    inner.remove_subscription_by_id(id);
                }
            }),
        ) {
            let mut st = self
                .inner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            st.subscriptions.remove(&id);
            return Err(err);
        }

        self.inner
            .emit_event(Some(event_point), ExtEvent::Subscribed(id, subscriber_name));
        Ok(id)
    }

    /// 显式退订指定订阅（校验归属）。
    pub fn unsubscribe(&self, owner: InstanceId, id: u64) -> Result<()> {
        let removed_point = {
            let mut st = self
                .inner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let Some(rec) = st.subscriptions.get(&id) else {
                return Err(ZpfError::new(
                    ErrorCode::NotFound,
                    format!("Hook 订阅 #{id} 不存在或已取消"),
                ));
            };
            if rec.owner != owner {
                return Err(ZpfError::new(
                    ErrorCode::PermissionDenied,
                    format!("Hook 订阅 #{id} 不属于当前插件实例"),
                ));
            }
            let rec = st.subscriptions.remove(&id).unwrap();
            st.aliases
                .get(&rec.sub.point)
                .cloned()
                .unwrap_or(rec.sub.point)
        };
        self.inner
            .emit_event(Some(removed_point), ExtEvent::Unsubscribed(id));
        Ok(())
    }

    /// 触发指定 Hook 点，按其声明模式调度全部匹配订阅者并合并结果。
    #[allow(clippy::too_many_arguments)]
    pub async fn fire(
        &self,
        caller: &Caller,
        caller_perms: &KernelPermissions,
        is_kernel_internal: bool,
        point: &str,
        payload: Vec<u8>,
        ctx: FireContext,
        origin: Vec<PluginId>,
        traceparent: Option<String>,
        deadline: Option<Instant>,
    ) -> Result<HookOutcome> {
        // 1. 在锁内完成别名归一化、点查找与订阅者快照收集后立刻释锁
        let (point_spec, point_owner, snapshot) = {
            let st = self
                .inner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let canonical_id = st
                .aliases
                .get(point)
                .cloned()
                .unwrap_or_else(|| point.to_string());
            let Some(registered) = st.points.get(&canonical_id) else {
                return Err(ZpfError::new(
                    ErrorCode::NotFound,
                    format!("Hook 点 `{point}` 未声明"),
                ));
            };
            let mut matched: Vec<SubscriberSnapshot> = st
                .subscriptions
                .values()
                .filter(|s| subscription_matches_point(&s.sub.point, registered))
                .map(|s| SubscriberSnapshot {
                    id: s.id,
                    subscriber: s.subscriber.clone(),
                    sub: s.sub.clone(),
                    compiled_matcher: s.compiled_matcher.clone(),
                    target: s.target.clone(),
                    perms: s.perms.clone(),
                    is_kernel_internal: s.is_kernel_internal,
                })
                .collect();
            matched.sort_by_key(|s| (s.sub.priority, s.id));
            (registered.spec.clone(), registered.owner, matched)
        };

        // 2. 校验触发权 ACL（仅点声明者、持 hooks.fire 或内核内部上下文允许触发）
        if let Err(err) = acl::check_hook_fire(
            &caller.plugin.name,
            caller.instance,
            point_owner,
            caller_perms,
            is_kernel_internal,
            &point_spec.id,
        ) {
            self.inner
                .emit_audit(AuditEvent::AclDenied(err.message.clone()));
            return Err(err);
        }

        // 防止通过 Hook 链绕过调用深度上限
        acl::check_depth(origin.len())?;

        // 3. 可插拔载荷校验（支持全量与按频率抽样）
        self.maybe_validate_payload(&point_spec.payload_type, &payload)?;

        // 4. 在锁外、跨运行时调用前执行 filter / matcher 下推过滤与二次 ACL 核验
        let extracted_matcher_value = point_spec
            .matcher_field
            .as_deref()
            .and_then(|field| extract_cbor_string_field(&payload, field));

        let mut eligible = Vec::with_capacity(snapshot.len());
        for s in snapshot {
            if !filter_matches(&s.sub.filter, &ctx.attrs) {
                continue;
            }
            if let (Some(_field), Some(regex)) = (&point_spec.matcher_field, &s.compiled_matcher) {
                if !extracted_matcher_value
                    .as_deref()
                    .is_some_and(|val| regex.is_match(val))
                {
                    continue;
                }
            }
            if let Err(err) = acl::check_hook_subscribe_kind(
                &s.subscriber,
                &s.perms,
                s.is_kernel_internal,
                point_spec.mode.as_str(),
                &point_spec.id,
            ) {
                tracing::warn!(
                    point = %point_spec.id,
                    subscriber = %s.subscriber,
                    handler = %s.sub.handler,
                    "Hook 二次 ACL 核验拒绝，已跳过订阅者: {err}"
                );
                self.inner
                    .emit_audit(AuditEvent::AclDenied(err.message.clone()));
                continue;
            }
            eligible.push(s);
        }

        // 5. 按四种模式调度与合并结果
        match point_spec.mode {
            HookMode::Observe => {
                self.dispatch_observe(
                    caller,
                    &point_spec,
                    eligible,
                    payload,
                    ctx,
                    origin,
                    traceparent,
                    deadline,
                )
                .await
            }
            HookMode::Transform => {
                self.dispatch_transform(
                    caller,
                    &point_spec,
                    eligible,
                    payload,
                    ctx,
                    origin,
                    traceparent,
                    deadline,
                )
                .await
            }
            HookMode::Gate => {
                self.dispatch_gate(
                    caller,
                    &point_spec,
                    eligible,
                    payload,
                    ctx,
                    origin,
                    traceparent,
                    deadline,
                )
                .await
            }
            HookMode::Collect => {
                self.dispatch_collect(
                    caller,
                    &point_spec,
                    eligible,
                    payload,
                    ctx,
                    origin,
                    traceparent,
                    deadline,
                )
                .await
            }
        }
    }

    fn maybe_validate_payload(&self, payload_type: &str, payload: &[u8]) -> Result<()> {
        let cfg = {
            let guard = self
                .inner
                .validator
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            guard
                .as_ref()
                .map(|c| (c.validator.clone(), c.sample_every))
        };
        let Some((validator, sample_every)) = cfg else {
            return Ok(());
        };
        let seq = self
            .inner
            .validation_counter
            .fetch_add(1, Ordering::Relaxed);
        if seq.is_multiple_of(sample_every) {
            validator.validate(payload_type, payload).map_err(|e| {
                if e.code == ErrorCode::InvalidArgument {
                    e
                } else {
                    ZpfError::new(ErrorCode::InvalidArgument, e.message)
                }
            })?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_observe(
        &self,
        caller: &Caller,
        point_spec: &HookPointSpec,
        subscribers: Vec<SubscriberSnapshot>,
        payload: Vec<u8>,
        ctx: FireContext,
        origin: Vec<PluginId>,
        traceparent: Option<String>,
        deadline: Option<Instant>,
    ) -> Result<HookOutcome> {
        if !ctx.await_observers {
            // 后台并发派发：脱离本次 fire 的 traceparent / parent_cancel / fire_deadline，
            // 但完整保留 origin 链以维持 MAX_CALL_DEPTH = 32 环路熔断；
            // 仅受 min(point.timeout_ms, sub.timeout_ms) 与目标 slot.cancel_token() 约束。
            for s in subscribers {
                let inner = self.inner.clone();
                let caller = caller.clone();
                let point_id = point_spec.id.clone();
                let point_timeout = point_spec.timeout_ms;
                let payload = payload.clone();
                let ctx = ctx.clone();
                let origin = origin.clone();
                tokio::spawn(async move {
                    let eff_deadline = effective_timeout_ms(point_timeout, s.sub.timeout_ms)
                        .map(|ms| Instant::now() + Duration::from_millis(ms));
                    let res = invoke_subscriber(
                        &inner.router,
                        &caller,
                        &point_id,
                        &s,
                        payload,
                        ctx,
                        origin,
                        None,
                        eff_deadline,
                        true,
                    )
                    .await;
                    if let Err(err) = res {
                        record_hook_failure(
                            &inner,
                            &point_id,
                            HookMode::Observe,
                            FailPolicy::Open,
                            &s,
                            &err,
                        );
                    }
                });
            }
            return Ok(HookOutcome::default());
        }

        let mut set = JoinSet::new();
        for s in subscribers {
            let inner = self.inner.clone();
            let caller = caller.clone();
            let point_id = point_spec.id.clone();
            let point_timeout = point_spec.timeout_ms;
            let payload = payload.clone();
            let ctx = ctx.clone();
            let origin = origin.clone();
            let traceparent = traceparent.clone();
            set.spawn(async move {
                let eff_deadline = compute_call_deadline(point_timeout, s.sub.timeout_ms, deadline);
                let res = invoke_subscriber(
                    &inner.router,
                    &caller,
                    &point_id,
                    &s,
                    payload,
                    ctx,
                    origin,
                    traceparent,
                    eff_deadline,
                    false,
                )
                .await;
                (s, res)
            });
        }
        while let Some(joined) = set.join_next().await {
            match joined {
                Ok((s, Err(err))) => {
                    record_hook_failure(
                        &self.inner,
                        &point_spec.id,
                        HookMode::Observe,
                        FailPolicy::Open,
                        &s,
                        &err,
                    );
                }
                Ok((_, Ok(_))) => {}
                Err(join_err) => {
                    let msg = format!(
                        "hook-error point={} mode=observe task-join-error={join_err}",
                        point_spec.id
                    );
                    tracing::warn!("{msg}");
                    self.inner.emit_audit(AuditEvent::ManagementOp(msg));
                }
            }
        }
        Ok(HookOutcome::default())
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_transform(
        &self,
        caller: &Caller,
        point_spec: &HookPointSpec,
        subscribers: Vec<SubscriberSnapshot>,
        payload: Vec<u8>,
        ctx: FireContext,
        origin: Vec<PluginId>,
        traceparent: Option<String>,
        deadline: Option<Instant>,
    ) -> Result<HookOutcome> {
        let mut current_payload = payload;
        let mut merged_contexts: Vec<Vec<u8>> = Vec::new();
        let mut last_message: Option<String> = None;

        for s in subscribers {
            let eff_deadline =
                compute_call_deadline(point_spec.timeout_ms, s.sub.timeout_ms, deadline);
            let res = invoke_subscriber(
                &self.inner.router,
                caller,
                &point_spec.id,
                &s,
                current_payload.clone(),
                ctx.clone(),
                origin.clone(),
                traceparent.clone(),
                eff_deadline,
                false,
            )
            .await;

            match res {
                Err(err) => {
                    record_hook_failure(
                        &self.inner,
                        &point_spec.id,
                        HookMode::Transform,
                        point_spec.fail,
                        &s,
                        &err,
                    );
                    if point_spec.fail == FailPolicy::Closed {
                        return Err(err);
                    }
                }
                Ok(out) => {
                    let mut next_payload = current_payload.clone();
                    if let Some(rep) = out.replace {
                        next_payload = rep;
                    }
                    if let Some(patch_json) = out.patch {
                        match apply_json_patch_to_cbor(&next_payload, &patch_json) {
                            Ok(patched) => next_payload = patched,
                            Err(err) => {
                                record_hook_failure(
                                    &self.inner,
                                    &point_spec.id,
                                    HookMode::Transform,
                                    point_spec.fail,
                                    &s,
                                    &err,
                                );
                                if point_spec.fail == FailPolicy::Closed {
                                    return Err(err);
                                }
                                continue;
                            }
                        }
                    }
                    current_payload = next_payload;
                    merged_contexts.extend(out.context);
                    if out.message.is_some() {
                        last_message = out.message;
                    }
                    if let Some(halt) = out.halt {
                        return Ok(HookOutcome {
                            replace: Some(current_payload),
                            context: merged_contexts,
                            halt: Some(halt),
                            message: last_message,
                            ..HookOutcome::default()
                        });
                    }
                }
            }
        }

        Ok(HookOutcome {
            replace: Some(current_payload),
            context: merged_contexts,
            message: last_message,
            ..HookOutcome::default()
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_gate(
        &self,
        caller: &Caller,
        point_spec: &HookPointSpec,
        subscribers: Vec<SubscriberSnapshot>,
        payload: Vec<u8>,
        ctx: FireContext,
        origin: Vec<PluginId>,
        traceparent: Option<String>,
        deadline: Option<Instant>,
    ) -> Result<HookOutcome> {
        let mut current_payload = payload;
        let mut final_decision: Option<DecisionOutcome> = None;
        let mut first_updated_input: Option<Vec<u8>> = None;
        let mut merged_contexts: Vec<Vec<u8>> = Vec::new();
        let mut messages: Vec<String> = Vec::new();

        for s in subscribers {
            let eff_deadline =
                compute_call_deadline(point_spec.timeout_ms, s.sub.timeout_ms, deadline);
            let res = invoke_subscriber(
                &self.inner.router,
                caller,
                &point_spec.id,
                &s,
                current_payload.clone(),
                ctx.clone(),
                origin.clone(),
                traceparent.clone(),
                eff_deadline,
                false,
            )
            .await;

            match res {
                Err(err) => {
                    record_hook_failure(
                        &self.inner,
                        &point_spec.id,
                        HookMode::Gate,
                        point_spec.fail,
                        &s,
                        &err,
                    );
                    if point_spec.fail == FailPolicy::Closed {
                        let reason = format!(
                            "Hook 门禁处理器 `{}`（{}）执行失败（fail-closed）: {err}",
                            s.sub.handler, s.subscriber
                        );
                        return Ok(HookOutcome {
                            decision: Some(DecisionOutcome {
                                kind: Decision::Deny,
                                reason: Some(reason),
                            }),
                            updated_input: first_updated_input,
                            context: merged_contexts,
                            message: join_non_empty_messages(&messages),
                            ..HookOutcome::default()
                        });
                    }
                }
                Ok(out) => {
                    merged_contexts.extend(out.context);
                    if let Some(m) = out.message {
                        if !m.is_empty() {
                            messages.push(m);
                        }
                    }
                    if let Some(new_input) = out.updated_input {
                        // 仅采纳最高优先级的首次改写，并将该生效改写传给后续低优先级 gate 复核，
                        // 确保审查载荷与最终返回执行的 updated_input 完全一致。
                        if first_updated_input.is_none() {
                            current_payload = new_input.clone();
                            first_updated_input = Some(new_input);
                        }
                    }
                    if let Some(d) = out.decision {
                        let is_deny = d.kind == Decision::Deny;
                        match &final_decision {
                            None => final_decision = Some(d),
                            Some(cur) if d.kind > cur.kind => final_decision = Some(d),
                            _ => {}
                        }
                        if is_deny {
                            return Ok(HookOutcome {
                                decision: final_decision,
                                updated_input: first_updated_input,
                                context: merged_contexts,
                                halt: out.halt,
                                message: join_non_empty_messages(&messages),
                                ..HookOutcome::default()
                            });
                        }
                    }
                    if let Some(halt) = out.halt {
                        return Ok(HookOutcome {
                            decision: final_decision,
                            updated_input: first_updated_input,
                            context: merged_contexts,
                            halt: Some(halt),
                            message: join_non_empty_messages(&messages),
                            ..HookOutcome::default()
                        });
                    }
                }
            }
        }

        Ok(HookOutcome {
            decision: final_decision,
            updated_input: first_updated_input,
            context: merged_contexts,
            message: join_non_empty_messages(&messages),
            ..HookOutcome::default()
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_collect(
        &self,
        caller: &Caller,
        point_spec: &HookPointSpec,
        subscribers: Vec<SubscriberSnapshot>,
        payload: Vec<u8>,
        ctx: FireContext,
        origin: Vec<PluginId>,
        traceparent: Option<String>,
        deadline: Option<Instant>,
    ) -> Result<HookOutcome> {
        let count = subscribers.len();
        let mut set = JoinSet::new();
        for (idx, s) in subscribers.into_iter().enumerate() {
            let inner = self.inner.clone();
            let caller = caller.clone();
            let point_id = point_spec.id.clone();
            let point_timeout = point_spec.timeout_ms;
            let payload = payload.clone();
            let ctx = ctx.clone();
            let origin = origin.clone();
            let traceparent = traceparent.clone();
            set.spawn(async move {
                let eff_deadline = compute_call_deadline(point_timeout, s.sub.timeout_ms, deadline);
                let res = invoke_subscriber(
                    &inner.router,
                    &caller,
                    &point_id,
                    &s,
                    payload,
                    ctx,
                    origin,
                    traceparent,
                    eff_deadline,
                    false,
                )
                .await;
                (idx, s, res)
            });
        }

        let mut ordered: Vec<Option<(SubscriberSnapshot, Result<HookOutcome>)>> =
            (0..count).map(|_| None).collect();
        while let Some(joined) = set.join_next().await {
            match joined {
                Ok((idx, s, res)) => ordered[idx] = Some((s, res)),
                Err(join_err) => {
                    let err = ZpfError::new(
                        ErrorCode::PluginFault,
                        format!("Collect 处理器任务异常: {join_err}"),
                    );
                    let msg = format!(
                        "hook-error point={} mode=collect fail={:?} err={err}",
                        point_spec.id, point_spec.fail
                    );
                    tracing::warn!("{msg}");
                    self.inner.emit_audit(AuditEvent::ManagementOp(msg));
                    if point_spec.fail == FailPolicy::Closed {
                        return Err(err);
                    }
                }
            }
        }

        let mut merged_contexts: Vec<Vec<u8>> = Vec::new();
        let mut first_halt: Option<String> = None;
        let mut first_message: Option<String> = None;
        for (s, res) in ordered.into_iter().flatten() {
            match res {
                Err(err) => {
                    record_hook_failure(
                        &self.inner,
                        &point_spec.id,
                        HookMode::Collect,
                        point_spec.fail,
                        &s,
                        &err,
                    );
                    if point_spec.fail == FailPolicy::Closed {
                        return Err(err);
                    }
                }
                Ok(out) => {
                    merged_contexts.extend(out.context);
                    if first_halt.is_none() && out.halt.is_some() {
                        first_halt = out.halt;
                    }
                    if first_message.is_none() {
                        if let Some(m) = out.message.filter(|m| !m.is_empty()) {
                            first_message = Some(m);
                        }
                    }
                }
            }
        }

        Ok(HookOutcome {
            context: merged_contexts,
            halt: first_halt,
            message: first_message,
            ..HookOutcome::default()
        })
    }

    /// 声明一个扩展点，绑定到指定 `scope`。
    #[allow(clippy::too_many_arguments)]
    pub fn declare_extension_point(
        &self,
        owner: &Caller,
        scope: ScopeId,
        id: String,
        schema: Option<String>,
        doc: String,
        is_kernel_internal: bool,
        perms: &KernelPermissions,
    ) -> Result<()> {
        if id.trim().is_empty() {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                "扩展点 ID 不能为空",
            ));
        }
        if let Err(err) =
            acl::check_hook_declare(&owner.plugin.name, perms, is_kernel_internal, &id)
        {
            self.inner
                .emit_audit(AuditEvent::AclDenied(err.message.clone()));
            return Err(err);
        }
        self.inner.scopes.verify_owner(scope, owner.instance)?;

        let decl_id = self.inner.alloc_id();
        {
            let mut st = self
                .inner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if st.extension_points.contains_key(&id) {
                return Err(ZpfError::new(
                    ErrorCode::InvalidArgument,
                    format!("扩展点 `{id}` 已存在"),
                ));
            }
            st.extension_points.insert(
                id.clone(),
                RegisteredExtensionPoint {
                    decl_id,
                    owner: owner.instance,
                    schema,
                    doc,
                },
            );
        }

        let weak = Arc::downgrade(&self.inner);
        let cleanup_id = id.clone();
        if let Err(err) = self.inner.scopes.register_cleanup(
            scope,
            owner.instance,
            Box::new(move || {
                if let Some(inner) = weak.upgrade() {
                    inner.remove_extension_point_if_matches(&cleanup_id, decl_id);
                }
            }),
        ) {
            let mut st = self
                .inner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if st
                .extension_points
                .get(&id)
                .is_some_and(|ep| ep.decl_id == decl_id)
            {
                st.extension_points.remove(&id);
            }
            return Err(err);
        }
        Ok(())
    }

    /// 向已声明的扩展点贡献描述项，绑定到指定 `scope`。
    pub fn contribute(
        &self,
        owner: &Caller,
        scope: ScopeId,
        point: &str,
        descriptor: Vec<u8>,
    ) -> Result<u64> {
        self.inner.scopes.verify_owner(scope, owner.instance)?;
        let id = self.inner.alloc_id();
        {
            let mut st = self
                .inner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if !st.extension_points.contains_key(point) {
                return Err(ZpfError::new(
                    ErrorCode::NotFound,
                    format!("扩展点 `{point}` 未声明"),
                ));
            }
            st.contributions.insert(
                id,
                ContributionRecord {
                    id,
                    owner: owner.instance,
                    owner_name: owner.plugin.name.clone(),
                    point: point.to_string(),
                    descriptor,
                },
            );
        }

        let weak = Arc::downgrade(&self.inner);
        if let Err(err) = self.inner.scopes.register_cleanup(
            scope,
            owner.instance,
            Box::new(move || {
                if let Some(inner) = weak.upgrade() {
                    inner.remove_contribution_by_id(id);
                }
            }),
        ) {
            let mut st = self
                .inner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            st.contributions.remove(&id);
            return Err(err);
        }

        self.inner.emit_event(
            Some(point.to_string()),
            ExtEvent::Contributed(id, point.to_string()),
        );
        Ok(id)
    }

    /// 显式撤回指定扩展点贡献（校验归属）。
    pub fn withdraw(&self, owner: InstanceId, id: u64) -> Result<()> {
        let removed_point = {
            let mut st = self
                .inner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let Some(rec) = st.contributions.get(&id) else {
                return Err(ZpfError::new(
                    ErrorCode::NotFound,
                    format!("扩展点贡献 #{id} 不存在或已撤回"),
                ));
            };
            if rec.owner != owner {
                return Err(ZpfError::new(
                    ErrorCode::PermissionDenied,
                    format!("扩展点贡献 #{id} 不属于当前插件实例"),
                ));
            }
            st.contributions.remove(&id).unwrap().point
        };
        self.inner
            .emit_event(Some(removed_point), ExtEvent::Withdrawn(id));
        Ok(())
    }

    /// 列出已声明的 Hook 点（可按前缀过滤，按点 ID 升序返回）。
    pub fn list_points(&self, prefix: Option<&str>) -> Vec<HookPointSpec> {
        let st = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        st.points
            .values()
            .filter(|p| matches_prefix(Some(&p.spec.id), prefix))
            .map(|p| p.spec.clone())
            .collect()
    }

    /// 列出匹配指定 Hook 点（支持传入别名；点未声明时亦返回精确命中的 dormant 订阅）的全部订阅。
    pub fn list_subscriptions(&self, point: &str) -> Vec<SubscriptionInfo> {
        let st = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let canonical = st
            .aliases
            .get(point)
            .cloned()
            .unwrap_or_else(|| point.to_string());
        let mut out: Vec<SubscriptionInfo> = match st.points.get(&canonical) {
            Some(registered) => st
                .subscriptions
                .values()
                .filter(|s| subscription_matches_point(&s.sub.point, registered))
                .map(|s| SubscriptionInfo {
                    id: s.id,
                    subscriber: s.subscriber.clone(),
                    sub: s.sub.clone(),
                    dormant: s.dormant,
                })
                .collect(),
            None => st
                .subscriptions
                .values()
                .filter(|s| s.sub.point == point)
                .map(|s| SubscriptionInfo {
                    id: s.id,
                    subscriber: s.subscriber.clone(),
                    sub: s.sub.clone(),
                    dormant: s.dormant,
                })
                .collect(),
        };
        out.sort_by_key(|s| (s.sub.priority, s.id));
        out
    }

    /// 列出指定扩展点的全部活跃贡献（按 ID 升序返回）。
    pub fn list_contributions(&self, point: &str) -> Vec<ContributionInfo> {
        let st = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        st.contributions
            .values()
            .filter(|c| c.point == point)
            .map(|c| ContributionInfo {
                id: c.id,
                owner: c.owner_name.clone(),
                point: c.point.clone(),
                descriptor: c.descriptor.clone(),
            })
            .collect()
    }

    /// 订阅 HookBus 与扩展点变更事件流（支持按点 ID 前缀过滤）。
    pub fn watch(&self, prefix: Option<String>) -> ExtWatch {
        ExtWatch {
            rx: self.inner.events_tx.subscribe(),
            prefix,
        }
    }
}

// ---------------------------------------------------------------------------
// 内部辅助函数
// ---------------------------------------------------------------------------

fn validate_hook_point_spec(spec: &HookPointSpec) -> Result<()> {
    if spec.id.is_empty()
        || spec.id.starts_with('.')
        || spec.id.ends_with('.')
        || spec.id.contains("..")
        || !spec.id.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-')
        })
    {
        return Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!(
                "Hook 点 ID `{}` 非法（仅允许小写字母、数字、`_`、`-` 与非空 `.` 分段，禁止通配符）",
                spec.id
            ),
        ));
    }
    let mut seen_aliases = HashSet::with_capacity(spec.aliases.len());
    for alias in &spec.aliases {
        if alias.trim().is_empty() {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                "Hook 点别名不能为空",
            ));
        }
        if is_wildcard_pattern(alias) {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                format!("Hook 点别名 `{alias}` 不得包含通配符（`*`、`>`、`#`）"),
            ));
        }
        if alias == &spec.id {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                format!("Hook 点别名 `{alias}` 不得与规范 ID 相同"),
            ));
        }
        if !seen_aliases.insert(alias.as_str()) {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                format!("Hook 点别名列表包含重复项 `{alias}`"),
            ));
        }
    }
    Ok(())
}

fn is_wildcard_pattern(point: &str) -> bool {
    point.contains('*') || point.contains('>') || point.contains('#')
}

fn has_any_subscribe_perm(perms: &KernelPermissions) -> bool {
    !perms.hooks.observe.is_empty()
        || !perms.hooks.transform.is_empty()
        || !perms.hooks.gate.is_empty()
        || !perms.hooks.collect.is_empty()
}

fn subscription_matches_point(sub_point: &str, registered: &RegisteredPoint) -> bool {
    if sub_point == registered.spec.id {
        return true;
    }
    if registered.spec.aliases.iter().any(|a| a == sub_point) {
        return true;
    }
    registered.spec.mode == HookMode::Observe
        && is_wildcard_pattern(sub_point)
        && hook_pattern_matches(sub_point, &registered.spec.id)
}

fn refresh_all_dormant(st: &mut ExtState) {
    for rec in st.subscriptions.values_mut() {
        rec.dormant = !st
            .points
            .values()
            .any(|p| subscription_matches_point(&rec.sub.point, p));
    }
}

fn filter_matches(filter: &[(String, String)], attrs: &[(String, String)]) -> bool {
    filter
        .iter()
        .all(|(fk, fv)| attrs.iter().any(|(ak, av)| ak == fk && av == fv))
}

fn effective_timeout_ms(point_ms: Option<u64>, sub_ms: Option<u64>) -> Option<u64> {
    match (point_ms, sub_ms) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

fn compute_call_deadline(
    point_ms: Option<u64>,
    sub_ms: Option<u64>,
    inbound_deadline: Option<Instant>,
) -> Option<Instant> {
    let sub_dl =
        effective_timeout_ms(point_ms, sub_ms).map(|ms| Instant::now() + Duration::from_millis(ms));
    match (sub_dl, inbound_deadline) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

#[allow(clippy::too_many_arguments)]
async fn invoke_subscriber(
    router: &Router,
    caller: &Caller,
    canonical_point: &str,
    sub: &SubscriberSnapshot,
    payload: Vec<u8>,
    ctx: FireContext,
    origin: Vec<PluginId>,
    traceparent: Option<String>,
    call_deadline: Option<Instant>,
    detach_parent_cancel: bool,
) -> Result<HookOutcome> {
    match &sub.target {
        SubscriberTarget::Native(handler) => {
            if call_deadline.is_some_and(|dl| dl <= Instant::now()) {
                return Err(ZpfError::new(
                    ErrorCode::DeadlineExceeded,
                    format!(
                        "原生 Hook 处理器 `{}`（{}）在点 `{canonical_point}` 调用前已超过 deadline",
                        sub.sub.handler, sub.subscriber
                    ),
                ));
            }
            let inv = HookInvocation {
                point: canonical_point.to_string(),
                handler: sub.sub.handler.clone(),
                payload,
                ctx,
            };
            let fut = (handler)(inv);
            match call_deadline {
                Some(dl) => match tokio::time::timeout_at(dl, fut).await {
                    Ok(res) => res,
                    Err(_) => Err(ZpfError::new(
                        ErrorCode::DeadlineExceeded,
                        format!(
                            "原生 Hook 处理器 `{}`（{}）在点 `{canonical_point}` 超时",
                            sub.sub.handler, sub.subscriber
                        ),
                    )),
                },
                None => fut.await,
            }
        }
        SubscriberTarget::PluginSlot(slot) => {
            let wire_ctx = ctx.to_wire();
            let args = cbor_wire::encode_hook_handle_args(
                canonical_point,
                &sub.sub.handler,
                &payload,
                &wire_ctx,
            );
            let opts = InvokeOpts {
                deadline: call_deadline,
                no_deadline: call_deadline.is_none(),
                traceparent,
                origin,
                ..InvokeOpts::default()
            };
            let reply = if detach_parent_cancel {
                router
                    .invoke_slot_detached(caller, slot, HOOK_HANDLE_METHOD, args, Codec::Cbor, opts)
                    .await?
            } else {
                router
                    .invoke_slot(caller, slot, HOOK_HANDLE_METHOD, args, Codec::Cbor, opts)
                    .await?
            };
            let decoded = cbor_wire::decode_hook_outcome_result(&reply.payload)?;
            decoded.map(HookOutcome::from_wire)
        }
    }
}

fn record_hook_failure(
    inner: &ExtInner,
    point_id: &str,
    mode: HookMode,
    fail: FailPolicy,
    sub: &SubscriberSnapshot,
    err: &ZpfError,
) {
    let msg = format!(
        "hook-error point={point_id} mode={} fail={fail:?} subscriber={} handler={} err={err}",
        mode.as_str(),
        sub.subscriber,
        sub.sub.handler
    );
    tracing::warn!("{msg}");
    inner.emit_audit(AuditEvent::ManagementOp(msg));
}

fn join_non_empty_messages(messages: &[String]) -> Option<String> {
    if messages.is_empty() {
        None
    } else {
        Some(messages.join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use std::time::Duration;

    use async_trait::async_trait;
    use bytes::Bytes;
    use tokio::sync::{mpsc, Notify};

    use super::*;
    use crate::cbor_wire;
    use crate::grants::HookPermissions;
    use crate::instance::{Call, Codec, Instance, Reply};
    use crate::registry::Registry;
    use crate::router::InvokeOpts;
    use crate::slot::PluginLimits;
    use crate::stream::{StreamEnd, StreamLimits};
    use crate::testutil::plugin_id;

    struct TestEnv {
        ext: Arc<ExtRegistry>,
        scopes: Arc<ScopeTree>,
        router: Arc<Router>,
        audits: Arc<Mutex<Vec<AuditEvent>>>,
        _faults: mpsc::UnboundedReceiver<InstanceId>,
    }

    fn setup_env() -> TestEnv {
        let registry = Arc::new(Registry::new());
        let scopes = Arc::new(ScopeTree::new(registry.clone()));
        let (tx, faults) = mpsc::unbounded_channel();
        let router = Arc::new(Router::new(registry, StreamLimits::default(), tx));
        let audits = Arc::new(Mutex::new(Vec::new()));
        let audits_cb = audits.clone();
        let ext = Arc::new(ExtRegistry::new(
            router.clone(),
            scopes.clone(),
            Some(Arc::new(move |ev| {
                audits_cb.lock().unwrap().push(ev);
            })),
        ));
        TestEnv {
            ext,
            scopes,
            router,
            audits,
            _faults: faults,
        }
    }

    fn make_caller(name: &str) -> Caller {
        Caller {
            plugin: plugin_id(name),
            instance: InstanceId::next(),
        }
    }

    fn cbor_json(val: serde_json::Value) -> Vec<u8> {
        cbor_wire::encode_json_value_canonical(&val)
    }

    fn decode_cbor_json(bytes: &[u8]) -> serde_json::Value {
        ciborium::de::from_reader(bytes).unwrap()
    }

    fn point_spec(id: &str, mode: HookMode) -> HookPointSpec {
        HookPointSpec {
            id: id.into(),
            mode,
            payload_type: "test.payload".into(),
            matcher_field: None,
            timeout_ms: None,
            fail: FailPolicy::Open,
            aliases: Vec::new(),
            doc: "测试 Hook 点".into(),
        }
    }

    fn sub_spec(point: &str, handler: &str, priority: i32) -> SubscriptionSpec {
        SubscriptionSpec {
            point: point.into(),
            handler: handler.into(),
            matcher: None,
            filter: Vec::new(),
            priority,
            timeout_ms: None,
        }
    }

    type SlotHandlerFn = Arc<dyn Fn(Call) -> BoxFuture<'static, Result<Reply>> + Send + Sync>;

    struct ScriptedHookInstance {
        calls: Arc<AtomicUsize>,
        on_invoke: SlotHandlerFn,
    }

    #[async_trait]
    impl Instance for ScriptedHookInstance {
        async fn init(&self, _config: Bytes) -> Result<()> {
            Ok(())
        }
        async fn start(&self) -> Result<()> {
            Ok(())
        }
        async fn stop(&self) -> Result<()> {
            Ok(())
        }
        async fn invoke(&self, call: Call) -> Result<Reply> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            (self.on_invoke)(call).await
        }
        async fn open_stream(&self, _call: Call, _end: StreamEnd) -> Result<()> {
            Err(ZpfError::new(ErrorCode::InvalidArgument, "不支持流"))
        }
    }

    fn make_slot_plugin(
        router: &Router,
        name: &str,
        on_invoke: SlotHandlerFn,
    ) -> (Caller, Arc<InstanceSlot>, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let inst = Arc::new(ScriptedHookInstance {
            calls: calls.clone(),
            on_invoke,
        });
        let pid = plugin_id(name);
        let inst_id = InstanceId::next();
        let slot = InstanceSlot::with_limits(
            inst_id,
            pid.clone(),
            inst,
            PluginLimits {
                default_deadline: None,
                ..PluginLimits::default()
            },
        );
        router.attach_slot(&slot);
        let caller = Caller {
            plugin: pid,
            instance: inst_id,
        };
        (caller, slot, calls)
    }

    fn encode_ok_outcome(out: cbor_wire::WireHookOutcome) -> Reply {
        Reply {
            payload: cbor_wire::encode_hook_outcome_result(&Ok(out)),
            codec: Codec::Cbor,
            handles: Vec::new(),
        }
    }

    #[test]
    fn extract_cbor_string_field_nested_and_edge_cases() {
        let payload = cbor_json(serde_json::json!({
            "tool": "bash",
            "meta": {
                "nested": {
                    "target": "prod"
                },
                "count": 42
            }
        }));
        assert_eq!(
            extract_cbor_string_field(&payload, "tool").as_deref(),
            Some("bash")
        );
        assert_eq!(
            extract_cbor_string_field(&payload, "meta.nested.target").as_deref(),
            Some("prod")
        );
        assert_eq!(extract_cbor_string_field(&payload, "meta.count"), None);
        assert_eq!(extract_cbor_string_field(&payload, "meta.missing"), None);
        assert_eq!(extract_cbor_string_field(&payload, ""), None);
        assert_eq!(extract_cbor_string_field(&[], "tool"), None);

        // 末尾多余字节返回 None
        let mut bad = payload.clone();
        bad.push(0x00);
        assert_eq!(extract_cbor_string_field(&bad, "tool"), None);
    }

    #[test]
    fn apply_json_patch_rfc6902_all_ops_rfc6901_escapes_and_atomicity() {
        let orig = cbor_json(serde_json::json!({
            "a/b": "slash",
            "m~n": "tilde",
            "~1": "literal-tilde-one",
            "arr": [1, 2],
            "keep": 1,
            "old": "val"
        }));

        // 覆盖 add / remove / replace / move / copy / test 与 RFC 6901 ~1 / ~0 / ~01 转义
        let patch = serde_json::json!([
            { "op": "test", "path": "/keep", "value": 1.0 },
            { "op": "test", "path": "/a~1b", "value": "slash" },
            { "op": "test", "path": "/m~0n", "value": "tilde" },
            { "op": "test", "path": "/~01", "value": "literal-tilde-one" },
            { "op": "replace", "path": "/a~1b", "value": "updated" },
            { "op": "add", "path": "/arr/-", "value": 3 },
            { "op": "add", "path": "/arr/1", "value": 99 },
            { "op": "copy", "from": "/m~0n", "path": "/copied" },
            { "op": "move", "from": "/old", "path": "/moved" },
            { "op": "remove", "path": "/arr/0" }
        ])
        .to_string();

        let patched_cbor = apply_json_patch_to_cbor(&orig, &patch).unwrap();
        let patched = decode_cbor_json(&patched_cbor);
        assert_eq!(patched["a/b"], "updated");
        assert_eq!(patched["arr"], serde_json::json!([99, 2, 3]));
        assert_eq!(patched["copied"], "tilde");
        assert_eq!(patched["moved"], "val");
        assert!(patched.get("old").is_none());

        // 验证输出是合法确定性 CBOR，可直接再次链式应用 patch
        let patch2 = r#"[{"op":"add","path":"/chained","value":true}]"#;
        let patched2 = decode_cbor_json(&apply_json_patch_to_cbor(&patched_cbor, patch2).unwrap());
        assert_eq!(patched2["chained"], true);

        // 原子性：后一步 test 失败时整体返回 InvalidArgument
        let atomic_fail = r#"[
            {"op":"replace","path":"/keep","value":999},
            {"op":"test","path":"/keep","value":1}
        ]"#;
        assert_eq!(
            apply_json_patch_to_cbor(&orig, atomic_fail)
                .unwrap_err()
                .code,
            ErrorCode::InvalidArgument
        );

        // 非法移动（移动到自身子路径）、前导零数组索引、非法 ~ 转义均返回 InvalidArgument
        for bad_patch in [
            r#"[{"op":"move","from":"/arr","path":"/arr/0"}]"#,
            r#"[{"op":"add","path":"/arr/01","value":5}]"#,
            r#"[{"op":"remove","path":""}]"#,
            r#"[{"op":"test","path":"/bad~2key","value":1}]"#,
        ] {
            assert_eq!(
                apply_json_patch_to_cbor(&orig, bad_patch).unwrap_err().code,
                ErrorCode::InvalidArgument,
                "bad_patch={bad_patch}"
            );
        }
    }

    #[tokio::test]
    async fn observe_mode_await_and_fire_and_forget_isolation() {
        let env = setup_env();
        let host = make_caller("demo");
        let host_root = env.scopes.root_of(host.instance);
        let perms = KernelPermissions::full_host();

        env.ext
            .declare_point(
                &host,
                host_root,
                point_spec("demo.ev.login", HookMode::Observe),
                true,
                &perms,
            )
            .unwrap();

        // 1. await_observers = true：并发等待全部观察者，含通配订阅 `demo.>`；单观察者报错不阻断并写审计
        let hits = Arc::new(AtomicUsize::new(0));
        let h1 = hits.clone();
        env.ext
            .subscribe_native(
                &host,
                host_root,
                sub_spec("demo.>", "obs-ok", 10),
                Arc::new(move |_| {
                    let h = h1.clone();
                    Box::pin(async move {
                        h.fetch_add(1, Ordering::SeqCst);
                        Ok(HookOutcome::default())
                    })
                }),
            )
            .unwrap();
        env.ext
            .subscribe_native(
                &host,
                host_root,
                sub_spec("demo.ev.*", "obs-err", 20),
                Arc::new(move |_| {
                    Box::pin(async move {
                        Err(ZpfError::new(ErrorCode::PluginFault, "观察者异常"))
                    })
                }),
            )
            .unwrap();

        let out = env
            .ext
            .fire(
                &host,
                &perms,
                true,
                "demo.ev.login",
                cbor_json(serde_json::json!({"user": "u1"})),
                FireContext {
                    attrs: Vec::new(),
                    await_observers: true,
                },
                Vec::new(),
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(out, HookOutcome::default());
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert!(
            !env.audits.lock().unwrap().is_empty(),
            "观察者失败应记录审计事件"
        );

        // 2. await_observers = false：后台派发插件槽位不继承父调用 traceparent / parent_cancel
        let done = Arc::new(Notify::new());
        let done_in = done.clone();
        let captured_tp = Arc::new(Mutex::new(None::<String>));
        let tp_in = captured_tp.clone();

        let (obs_caller, obs_slot, obs_calls) = make_slot_plugin(
            &env.router,
            "obs.plugin",
            Arc::new(move |call| {
                let done_in = done_in.clone();
                let tp_in = tp_in.clone();
                Box::pin(async move {
                    *tp_in.lock().unwrap() = call.meta.traceparent.clone();
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    done_in.notify_one();
                    Ok(encode_ok_outcome(cbor_wire::WireHookOutcome {
                        decision: None,
                        replace: None,
                        patch: None,
                        updated_input: None,
                        context: Vec::new(),
                        halt: None,
                        message: None,
                    }))
                })
            }),
        );
        let obs_root = env.scopes.root_of(obs_caller.instance);
        let obs_perms = KernelPermissions {
            hooks: HookPermissions {
                observe: vec!["demo.>".into()],
                ..Default::default()
            },
            ..Default::default()
        };
        env.ext
            .subscribe_slot(
                &obs_caller,
                obs_root,
                obs_slot,
                sub_spec("demo.ev.bg", "bg-obs", 10),
                false,
                &obs_perms,
            )
            .unwrap();
        env.ext
            .declare_point(
                &host,
                host_root,
                point_spec("demo.ev.bg", HookMode::Observe),
                true,
                &perms,
            )
            .unwrap();

        // 模拟在一个入站调用（带有父 traceparent）里触发 fire(await_observers=false)，随即取消父调用
        let parent_tp = "00-11111111111111111111111111111111-2222222222222222-01".to_string();
        let ext_for_parent = env.ext.clone();
        let host_for_parent = host.clone();
        let perms_for_parent = perms.clone();
        let (_p_caller, parent_slot, _) = make_slot_plugin(
            &env.router,
            "parent.caller",
            Arc::new(move |call| {
                let ext = ext_for_parent.clone();
                let caller = Caller {
                    plugin: call
                        .meta
                        .caller
                        .clone()
                        .unwrap_or_else(|| host_for_parent.plugin.clone()),
                    instance: host_for_parent.instance,
                };
                let perms = perms_for_parent.clone();
                Box::pin(async move {
                    ext.fire(
                        &caller,
                        &perms,
                        true,
                        "demo.ev.bg",
                        cbor_json(serde_json::json!({"ok": true})),
                        FireContext {
                            attrs: Vec::new(),
                            await_observers: false,
                        },
                        call.meta.origin,
                        call.meta.traceparent,
                        Some(Instant::now() + Duration::from_millis(5)),
                    )
                    .await?;
                    Ok(Reply {
                        payload: Bytes::new(),
                        codec: Codec::Raw,
                        handles: Vec::new(),
                    })
                })
            }),
        );
        env.router
            .invoke_slot(
                &host,
                &parent_slot,
                "trigger",
                Bytes::new(),
                Codec::Raw,
                InvokeOpts {
                    traceparent: Some(parent_tp.clone()),
                    ..InvokeOpts::default()
                },
            )
            .await
            .unwrap();

        tokio::time::timeout(Duration::from_secs(2), done.notified())
            .await
            .expect("后台观察者应在父调用返回且原 deadline 过后仍正常完成");
        assert_eq!(obs_calls.load(Ordering::SeqCst), 1);
        assert_ne!(
            captured_tp.lock().unwrap().as_deref(),
            Some(parent_tp.as_str()),
            "后台观察者不得继承 fire 的 traceparent"
        );
    }

    #[tokio::test]
    async fn transform_mode_priority_replace_patch_halt_and_fail_policy() {
        let env = setup_env();
        let host = make_caller("demo");
        let root = env.scopes.root_of(host.instance);
        let perms = KernelPermissions::full_host();

        // 1. 串联：replace -> RFC 6902 patch -> fail-open 超时跳过 -> halt 短路
        let mut p_open = point_spec("demo.tx.open", HookMode::Transform);
        p_open.timeout_ms = Some(30);
        p_open.fail = FailPolicy::Open;
        env.ext
            .declare_point(&host, root, p_open, true, &perms)
            .unwrap();

        // priority 10: replace
        env.ext
            .subscribe_native(
                &host,
                root,
                sub_spec("demo.tx.open", "step-1", 10),
                Arc::new(|inv| {
                    Box::pin(async move {
                        let mut v = decode_cbor_json(&inv.payload);
                        v["text"] = serde_json::json!(format!("{}+1", v["text"].as_str().unwrap()));
                        Ok(HookOutcome {
                            replace: Some(cbor_json(v)),
                            context: vec![b"ctx-1".to_vec()],
                            message: Some("m1".into()),
                            ..HookOutcome::default()
                        })
                    })
                }),
            )
            .unwrap();

        // priority 20: timeout (fail=open 应跳过并记审计)
        env.ext
            .subscribe_native(
                &host,
                root,
                sub_spec("demo.tx.open", "step-slow", 20),
                Arc::new(|_| {
                    Box::pin(async move {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        Ok(HookOutcome::default())
                    })
                }),
            )
            .unwrap();

        // priority 30: RFC 6902 patch + halt
        env.ext
            .subscribe_native(
                &host,
                root,
                sub_spec("demo.tx.open", "step-patch-halt", 30),
                Arc::new(|_| {
                    Box::pin(async move {
                        Ok(HookOutcome {
                            patch: Some(r#"[{"op":"add","path":"/patched","value":true}]"#.into()),
                            context: vec![b"ctx-3".to_vec()],
                            halt: Some("stop-here".into()),
                            message: Some("m3".into()),
                            ..HookOutcome::default()
                        })
                    })
                }),
            )
            .unwrap();

        // priority 40: 不应被调用（已被 halt 短路）
        let after_halt = Arc::new(AtomicUsize::new(0));
        let ah = after_halt.clone();
        env.ext
            .subscribe_native(
                &host,
                root,
                sub_spec("demo.tx.open", "step-never", 40),
                Arc::new(move |_| {
                    let ah = ah.clone();
                    Box::pin(async move {
                        ah.fetch_add(1, Ordering::SeqCst);
                        Ok(HookOutcome::default())
                    })
                }),
            )
            .unwrap();

        let out = env
            .ext
            .fire(
                &host,
                &perms,
                true,
                "demo.tx.open",
                cbor_json(serde_json::json!({"text": "init"})),
                FireContext::default(),
                Vec::new(),
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(after_halt.load(Ordering::SeqCst), 0);
        let final_json = decode_cbor_json(out.replace.as_deref().unwrap());
        assert_eq!(
            final_json,
            serde_json::json!({"text": "init+1", "patched": true})
        );
        assert_eq!(out.context, vec![b"ctx-1".to_vec(), b"ctx-3".to_vec()]);
        assert_eq!(out.halt.as_deref(), Some("stop-here"));
        assert_eq!(out.message.as_deref(), Some("m3"));

        // 2. fail=closed 失败立即返回 Err
        let mut p_closed = point_spec("demo.tx.closed", HookMode::Transform);
        p_closed.fail = FailPolicy::Closed;
        env.ext
            .declare_point(&host, root, p_closed, true, &perms)
            .unwrap();
        env.ext
            .subscribe_native(
                &host,
                root,
                sub_spec("demo.tx.closed", "fail-fn", 10),
                Arc::new(|_| {
                    Box::pin(async move { Err(ZpfError::new(ErrorCode::PluginFault, "转换失败")) })
                }),
            )
            .unwrap();
        let err = env
            .ext
            .fire(
                &host,
                &perms,
                true,
                "demo.tx.closed",
                cbor_json(serde_json::json!({})),
                FireContext::default(),
                Vec::new(),
                None,
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::PluginFault);
    }

    #[tokio::test]
    async fn gate_mode_decision_lattice_short_circuit_updated_input_and_fail_closed() {
        let env = setup_env();
        let host = make_caller("demo");
        let root = env.scopes.root_of(host.instance);
        let perms = KernelPermissions::full_host();

        // 1. 决策格 + updated_input 下传复核 + 保留最高优先级改写
        env.ext
            .declare_point(
                &host,
                root,
                point_spec("demo.gate.lattice", HookMode::Gate),
                true,
                &perms,
            )
            .unwrap();

        let p2_seen = Arc::new(Mutex::new(Vec::new()));
        let p2_seen_in = p2_seen.clone();
        let p3_seen = Arc::new(Mutex::new(Vec::new()));
        let p3_seen_in = p3_seen.clone();

        // P1: Allow + updated_input = v1
        env.ext
            .subscribe_native(
                &host,
                root,
                sub_spec("demo.gate.lattice", "g1", 10),
                Arc::new(|_| {
                    Box::pin(async move {
                        Ok(HookOutcome {
                            decision: Some(DecisionOutcome {
                                kind: Decision::Allow,
                                reason: None,
                            }),
                            updated_input: Some(cbor_json(serde_json::json!({"cmd": "v1"}))),
                            context: vec![b"g1".to_vec()],
                            message: Some("m1".into()),
                            ..HookOutcome::default()
                        })
                    })
                }),
            )
            .unwrap();

        // P2: 看到 v1，返回 Ask + updated_input = v2
        env.ext
            .subscribe_native(
                &host,
                root,
                sub_spec("demo.gate.lattice", "g2", 20),
                Arc::new(move |inv| {
                    let p2_seen_in = p2_seen_in.clone();
                    Box::pin(async move {
                        *p2_seen_in.lock().unwrap() = inv.payload;
                        Ok(HookOutcome {
                            decision: Some(DecisionOutcome {
                                kind: Decision::Ask,
                                reason: Some("需审批".into()),
                            }),
                            updated_input: Some(cbor_json(serde_json::json!({"cmd": "v2"}))),
                            context: vec![b"g2".to_vec()],
                            message: Some("m2".into()),
                            ..HookOutcome::default()
                        })
                    })
                }),
            )
            .unwrap();

        // P3: 看到生效的首次改写 v1（而非 P2 被忽略的 v2），返回 Defer（优先级低于 Ask，不覆盖 Ask）
        env.ext
            .subscribe_native(
                &host,
                root,
                sub_spec("demo.gate.lattice", "g3", 30),
                Arc::new(move |inv| {
                    let p3_seen_in = p3_seen_in.clone();
                    Box::pin(async move {
                        *p3_seen_in.lock().unwrap() = inv.payload;
                        Ok(HookOutcome {
                            decision: Some(DecisionOutcome {
                                kind: Decision::Defer,
                                reason: Some("延后".into()),
                            }),
                            ..HookOutcome::default()
                        })
                    })
                }),
            )
            .unwrap();

        let out = env
            .ext
            .fire(
                &host,
                &perms,
                true,
                "demo.gate.lattice",
                cbor_json(serde_json::json!({"cmd": "orig"})),
                FireContext::default(),
                Vec::new(),
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            out.decision,
            Some(DecisionOutcome {
                kind: Decision::Ask,
                reason: Some("需审批".into()),
            })
        );
        assert_eq!(
            decode_cbor_json(&p2_seen.lock().unwrap()),
            serde_json::json!({"cmd": "v1"}),
            "P2 必须看到 P1 改写后的输入"
        );
        assert_eq!(
            decode_cbor_json(&p3_seen.lock().unwrap()),
            serde_json::json!({"cmd": "v1"}),
            "P3 必须看到生效的首次改写 v1，不得看到被忽略的 P2 改写 v2"
        );
        assert_eq!(
            decode_cbor_json(out.updated_input.as_deref().unwrap()),
            serde_json::json!({"cmd": "v1"}),
            "最终 updated_input 保留最高优先级改写"
        );
        assert_eq!(out.context, vec![b"g1".to_vec(), b"g2".to_vec()]);
        assert!(out.message.as_deref().unwrap().contains("m1"));
        assert!(out.message.as_deref().unwrap().contains("m2"));

        // 2. Deny 立即短路，不调低优先级处理器
        let low_calls = Arc::new(AtomicUsize::new(0));
        let lc = low_calls.clone();
        env.ext
            .declare_point(
                &host,
                root,
                point_spec("demo.gate.deny", HookMode::Gate),
                true,
                &perms,
            )
            .unwrap();
        env.ext
            .subscribe_native(
                &host,
                root,
                sub_spec("demo.gate.deny", "deny-fn", 10),
                Arc::new(|_| {
                    Box::pin(async move {
                        Ok(HookOutcome {
                            decision: Some(DecisionOutcome {
                                kind: Decision::Deny,
                                reason: Some("禁止执行".into()),
                            }),
                            ..HookOutcome::default()
                        })
                    })
                }),
            )
            .unwrap();
        env.ext
            .subscribe_native(
                &host,
                root,
                sub_spec("demo.gate.deny", "never-fn", 20),
                Arc::new(move |_| {
                    let lc = lc.clone();
                    Box::pin(async move {
                        lc.fetch_add(1, Ordering::SeqCst);
                        Ok(HookOutcome::default())
                    })
                }),
            )
            .unwrap();
        let deny_out = env
            .ext
            .fire(
                &host,
                &perms,
                true,
                "demo.gate.deny",
                cbor_json(serde_json::json!({})),
                FireContext::default(),
                Vec::new(),
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            deny_out.decision.as_ref().map(|d| d.kind),
            Some(Decision::Deny)
        );
        assert_eq!(low_calls.load(Ordering::SeqCst), 0);

        // 3. fail = Closed 下超时视同 Deny 立即短路并触发审计
        let mut p_fc = point_spec("demo.gate.closed", HookMode::Gate);
        p_fc.fail = FailPolicy::Closed;
        p_fc.timeout_ms = Some(25);
        env.ext
            .declare_point(&host, root, p_fc, true, &perms)
            .unwrap();
        let after_fc = Arc::new(AtomicUsize::new(0));
        let afc = after_fc.clone();
        env.ext
            .subscribe_native(
                &host,
                root,
                sub_spec("demo.gate.closed", "timeout-gate", 10),
                Arc::new(|_| {
                    Box::pin(async move {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        Ok(HookOutcome::default())
                    })
                }),
            )
            .unwrap();
        env.ext
            .subscribe_native(
                &host,
                root,
                sub_spec("demo.gate.closed", "never-after-fc", 20),
                Arc::new(move |_| {
                    let afc = afc.clone();
                    Box::pin(async move {
                        afc.fetch_add(1, Ordering::SeqCst);
                        Ok(HookOutcome::default())
                    })
                }),
            )
            .unwrap();
        env.audits.lock().unwrap().clear();
        let fc_out = env
            .ext
            .fire(
                &host,
                &perms,
                true,
                "demo.gate.closed",
                cbor_json(serde_json::json!({})),
                FireContext::default(),
                Vec::new(),
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            fc_out.decision.as_ref().map(|d| d.kind),
            Some(Decision::Deny)
        );
        assert_eq!(after_fc.load(Ordering::SeqCst), 0);
        assert!(
            !env.audits.lock().unwrap().is_empty(),
            "Gate fail-closed 超时必须写入审计回调"
        );
    }

    #[tokio::test]
    async fn collect_mode_concurrent_ordered_concat_and_fail_policy() {
        let env = setup_env();
        let host = make_caller("demo");
        let root = env.scopes.root_of(host.instance);
        let perms = KernelPermissions::full_host();

        env.ext
            .declare_point(
                &host,
                root,
                point_spec("demo.collect", HookMode::Collect),
                true,
                &perms,
            )
            .unwrap();

        // 优先级 5 返回空字符串 message，应被 Collect 过滤掉
        env.ext
            .subscribe_native(
                &host,
                root,
                sub_spec("demo.collect", "c-empty-msg", 5),
                Arc::new(|_| {
                    Box::pin(async move {
                        Ok(HookOutcome {
                            message: Some(String::new()),
                            ..HookOutcome::default()
                        })
                    })
                }),
            )
            .unwrap();

        // priority 10 故意比 priority 20 慢，验证并发返回后仍严格按 (priority, id) 升序拼接
        env.ext
            .subscribe_native(
                &host,
                root,
                sub_spec("demo.collect", "c-high", 10),
                Arc::new(|_| {
                    Box::pin(async move {
                        tokio::time::sleep(Duration::from_millis(30)).await;
                        Ok(HookOutcome {
                            context: vec![b"first-a".to_vec(), b"first-b".to_vec()],
                            message: Some("msg-1".into()),
                            ..HookOutcome::default()
                        })
                    })
                }),
            )
            .unwrap();
        env.ext
            .subscribe_native(
                &host,
                root,
                sub_spec("demo.collect", "c-low", 20),
                Arc::new(|_| {
                    Box::pin(async move {
                        Ok(HookOutcome {
                            context: vec![b"second".to_vec()],
                            halt: Some("halt-2".into()),
                            message: Some("msg-2".into()),
                            ..HookOutcome::default()
                        })
                    })
                }),
            )
            .unwrap();
        env.ext
            .subscribe_native(
                &host,
                root,
                sub_spec("demo.collect", "c-err", 30),
                Arc::new(|_| {
                    Box::pin(async move { Err(ZpfError::new(ErrorCode::PluginFault, "open 忽略")) })
                }),
            )
            .unwrap();

        let out = env
            .ext
            .fire(
                &host,
                &perms,
                true,
                "demo.collect",
                cbor_json(serde_json::json!({})),
                FireContext::default(),
                Vec::new(),
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            out.context,
            vec![b"first-a".to_vec(), b"first-b".to_vec(), b"second".to_vec()]
        );
        assert_eq!(out.halt.as_deref(), Some("halt-2"));
        assert_eq!(out.message.as_deref(), Some("msg-1"));

        // fail=closed 时单个失败返回 Err
        let mut p_closed = point_spec("demo.collect.closed", HookMode::Collect);
        p_closed.fail = FailPolicy::Closed;
        env.ext
            .declare_point(&host, root, p_closed, true, &perms)
            .unwrap();
        env.ext
            .subscribe_native(
                &host,
                root,
                sub_spec("demo.collect.closed", "c-fail", 10),
                Arc::new(|_| {
                    Box::pin(async move { Err(ZpfError::new(ErrorCode::Unavailable, "不可用")) })
                }),
            )
            .unwrap();
        assert_eq!(
            env.ext
                .fire(
                    &host,
                    &perms,
                    true,
                    "demo.collect.closed",
                    cbor_json(serde_json::json!({})),
                    FireContext::default(),
                    Vec::new(),
                    None,
                    None,
                )
                .await
                .unwrap_err()
                .code,
            ErrorCode::Unavailable
        );
    }

    #[tokio::test]
    async fn aliases_conflict_and_dormant_activation_with_secondary_acl() {
        let env = setup_env();
        let host = make_caller("demo");
        let host_root = env.scopes.root_of(host.instance);
        let full = KernelPermissions::full_host();

        // 在点尚未声明前先通过别名注册合法与越权两个 dormant 订阅
        let (ok_caller, ok_slot, ok_calls) = make_slot_plugin(
            &env.router,
            "plug.ok",
            Arc::new(|_| {
                Box::pin(async move {
                    Ok(encode_ok_outcome(cbor_wire::WireHookOutcome {
                        decision: Some(cbor_wire::WireDecisionOutcome {
                            kind: cbor_wire::WireDecision::Ask,
                            reason: Some("alias-hit".into()),
                        }),
                        replace: None,
                        patch: None,
                        updated_input: None,
                        context: Vec::new(),
                        halt: None,
                        message: None,
                    }))
                })
            }),
        );
        let ok_root = env.scopes.root_of(ok_caller.instance);
        let ok_perms = KernelPermissions {
            hooks: HookPermissions {
                gate: vec!["demo.guard.pre".into()],
                ..Default::default()
            },
            ..Default::default()
        };

        // 仅持有 observe 权限的插件提前订阅尚未声明的别名
        let (obs_only_caller, obs_only_slot, obs_only_calls) = make_slot_plugin(
            &env.router,
            "plug.obs-only",
            Arc::new(|_| {
                Box::pin(async move {
                    Ok(encode_ok_outcome(cbor_wire::WireHookOutcome {
                        decision: Some(cbor_wire::WireDecisionOutcome {
                            kind: cbor_wire::WireDecision::Deny,
                            reason: Some("不该执行".into()),
                        }),
                        replace: None,
                        patch: None,
                        updated_input: None,
                        context: Vec::new(),
                        halt: None,
                        message: None,
                    }))
                })
            }),
        );
        let obs_only_root = env.scopes.root_of(obs_only_caller.instance);
        let obs_only_perms = KernelPermissions {
            hooks: HookPermissions {
                observe: vec!["*".into()],
                ..Default::default()
            },
            ..Default::default()
        };

        env.ext
            .subscribe_slot(
                &ok_caller,
                ok_root,
                ok_slot,
                sub_spec("legacy:PreTool", "h-ok", 10),
                false,
                &ok_perms,
            )
            .unwrap();
        env.ext
            .subscribe_slot(
                &obs_only_caller,
                obs_only_root,
                obs_only_slot,
                sub_spec("demo.guard.pre", "h-unpriv", 5),
                false,
                &obs_only_perms,
            )
            .unwrap();

        // 点未声明前均为 dormant
        let before = env.ext.list_subscriptions("legacy:PreTool");
        assert_eq!(before.len(), 1);
        assert!(before[0].dormant);

        // 在子作用域声明带别名的 Gate 点
        let point_scope = env
            .scopes
            .create_child(host.instance, host_root, "pt".into())
            .unwrap();
        let mut spec = point_spec("demo.guard.pre", HookMode::Gate);
        spec.aliases = vec!["legacy:PreTool".into()];
        env.ext
            .declare_point(&host, point_scope, spec.clone(), true, &full)
            .unwrap();

        // 冲突检测：重复规范 ID 或占用既有别名均拒绝
        assert_eq!(
            env.ext
                .declare_point(&host, point_scope, spec, true, &full)
                .unwrap_err()
                .code,
            ErrorCode::InvalidArgument
        );
        let mut alias_clash = point_spec("demo.other", HookMode::Gate);
        alias_clash.aliases = vec!["legacy:PreTool".into()];
        assert_eq!(
            env.ext
                .declare_point(&host, point_scope, alias_clash, true, &full)
                .unwrap_err()
                .code,
            ErrorCode::InvalidArgument
        );

        // 点声明后两个订阅均已激活（dormant == false）
        let subs = env.ext.list_subscriptions("legacy:PreTool");
        assert_eq!(subs.len(), 2);
        assert!(subs.iter().all(|s| !s.dormant));

        // 通过别名触发：ok 订阅执行；obs-only 订阅被二次 ACL 拦下并记 AuditEvent::AclDenied
        env.audits.lock().unwrap().clear();
        let out = env
            .ext
            .fire(
                &host,
                &full,
                true,
                "legacy:PreTool",
                cbor_json(serde_json::json!({})),
                FireContext::default(),
                Vec::new(),
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(out.decision.as_ref().map(|d| d.kind), Some(Decision::Ask));
        assert_eq!(ok_calls.load(Ordering::SeqCst), 1);
        assert_eq!(obs_only_calls.load(Ordering::SeqCst), 0);
        assert!(
            env.audits
                .lock()
                .unwrap()
                .iter()
                .any(|a| matches!(a, AuditEvent::AclDenied(_))),
            "越权 dormant 订阅在 fire 二次核验时必须写 AclDenied 审计"
        );

        // 销毁点作用域后，点与别名被移除，订阅回退 dormant
        env.scopes.dispose_scope(point_scope);
        assert!(env.ext.list_points(None).is_empty());
        let after = env.ext.list_subscriptions("legacy:PreTool");
        assert_eq!(after.len(), 1);
        assert!(after[0].dormant);
    }

    #[tokio::test]
    async fn matcher_and_filter_pushdown_zero_cross_process_calls() {
        let env = setup_env();
        let host = make_caller("demo");
        let host_root = env.scopes.root_of(host.instance);
        let full = KernelPermissions::full_host();

        let mut pt = point_spec("demo.tool.before", HookMode::Gate);
        pt.matcher_field = Some("tool.name".into());
        env.ext
            .declare_point(&host, host_root, pt, true, &full)
            .unwrap();

        let seen_handler = Arc::new(Mutex::new(String::new()));
        let seen_in = seen_handler.clone();
        let (sub_caller, sub_slot, calls) = make_slot_plugin(
            &env.router,
            "plug.matcher",
            Arc::new(move |call| {
                let seen_in = seen_in.clone();
                Box::pin(async move {
                    assert_eq!(call.method, "zpf-hook-handle");
                    let (point, handler, _payload, _ctx) =
                        cbor_wire::decode_hook_handle_args(&call.payload)?;
                    assert_eq!(point, "demo.tool.before");
                    *seen_in.lock().unwrap() = handler;
                    Ok(encode_ok_outcome(cbor_wire::WireHookOutcome {
                        decision: Some(cbor_wire::WireDecisionOutcome {
                            kind: cbor_wire::WireDecision::Deny,
                            reason: Some("matched".into()),
                        }),
                        replace: None,
                        patch: None,
                        updated_input: None,
                        context: Vec::new(),
                        halt: None,
                        message: None,
                    }))
                })
            }),
        );
        let sub_root = env.scopes.root_of(sub_caller.instance);
        env.ext
            .subscribe_slot(
                &sub_caller,
                sub_root,
                sub_slot,
                SubscriptionSpec {
                    point: "demo.tool.before".into(),
                    handler: "bash-guard".into(),
                    matcher: Some("^bash$".into()),
                    filter: vec![("env".into(), "prod".into())],
                    priority: 10,
                    timeout_ms: None,
                },
                true,
                &full,
            )
            .unwrap();

        // 1. matcher 不匹配 -> 零调用
        let out1 = env
            .ext
            .fire(
                &host,
                &full,
                true,
                "demo.tool.before",
                cbor_json(serde_json::json!({"tool": {"name": "read_file"}})),
                FireContext {
                    attrs: vec![("env".into(), "prod".into())],
                    await_observers: false,
                },
                Vec::new(),
                None,
                None,
            )
            .await
            .unwrap();
        assert!(out1.decision.is_none());
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // 2. filter 不匹配 -> 零调用
        let out2 = env
            .ext
            .fire(
                &host,
                &full,
                true,
                "demo.tool.before",
                cbor_json(serde_json::json!({"tool": {"name": "bash"}})),
                FireContext {
                    attrs: vec![("env".into(), "dev".into())],
                    await_observers: false,
                },
                Vec::new(),
                None,
                None,
            )
            .await
            .unwrap();
        assert!(out2.decision.is_none());
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // 3. 均匹配 -> 准确命中且调用 zpf-hook-handle
        let out3 = env
            .ext
            .fire(
                &host,
                &full,
                true,
                "demo.tool.before",
                cbor_json(serde_json::json!({"tool": {"name": "bash"}})),
                FireContext {
                    attrs: vec![("env".into(), "prod".into())],
                    await_observers: false,
                },
                Vec::new(),
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(out3.decision.as_ref().map(|d| d.kind), Some(Decision::Deny));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(*seen_handler.lock().unwrap(), "bash-guard");
    }

    #[tokio::test]
    async fn acl_declare_subscribe_fire_and_payload_validator_sampling() {
        let env = setup_env();
        let plug_a = make_caller("alpha");
        let plug_b = make_caller("beta");
        let root_a = env.scopes.root_of(plug_a.instance);
        let root_b = env.scopes.root_of(plug_b.instance);
        let empty = KernelPermissions::default();

        // 自身命名空间默认允许声明；外部命名空间无 hooks.declare 拒绝
        env.ext
            .declare_point(
                &plug_a,
                root_a,
                point_spec("alpha.ev", HookMode::Observe),
                false,
                &empty,
            )
            .unwrap();
        assert_eq!(
            env.ext
                .declare_point(
                    &plug_a,
                    root_a,
                    point_spec("other.ev", HookMode::Observe),
                    false,
                    &empty,
                )
                .unwrap_err()
                .code,
            ErrorCode::PermissionDenied
        );

        // 非声明者且无 hooks.fire 禁止触发；声明者自身允许触发
        assert_eq!(
            env.ext
                .fire(
                    &plug_b,
                    &empty,
                    false,
                    "alpha.ev",
                    cbor_json(serde_json::json!({})),
                    FireContext::default(),
                    Vec::new(),
                    None,
                    None,
                )
                .await
                .unwrap_err()
                .code,
            ErrorCode::PermissionDenied
        );
        env.ext
            .fire(
                &plug_a,
                &empty,
                false,
                "alpha.ev",
                cbor_json(serde_json::json!({})),
                FireContext::default(),
                Vec::new(),
                None,
                None,
            )
            .await
            .unwrap();

        // 无 hooks.observe 订阅已声明点立刻拒绝
        let (_bc, slot_b, _) = make_slot_plugin(
            &env.router,
            "beta.sub",
            Arc::new(|_| {
                Box::pin(async move {
                    Ok(encode_ok_outcome(cbor_wire::WireHookOutcome {
                        decision: None,
                        replace: None,
                        patch: None,
                        updated_input: None,
                        context: Vec::new(),
                        halt: None,
                        message: None,
                    }))
                })
            }),
        );
        assert_eq!(
            env.ext
                .subscribe_slot(
                    &plug_b,
                    root_b,
                    slot_b,
                    sub_spec("alpha.ev", "h", 10),
                    false,
                    &empty,
                )
                .unwrap_err()
                .code,
            ErrorCode::PermissionDenied
        );

        // PayloadValidator：sample_every = 1 全量校验，失败返回 InvalidArgument
        struct CountingValidator {
            calls: Arc<AtomicUsize>,
            reject_empty_map: bool,
        }
        impl PayloadValidator for CountingValidator {
            fn validate(&self, payload_type: &str, cbor_payload: &[u8]) -> Result<()> {
                assert_eq!(payload_type, "test.payload");
                self.calls.fetch_add(1, Ordering::SeqCst);
                if self.reject_empty_map && cbor_payload == cbor_json(serde_json::json!({})) {
                    return Err(ZpfError::new(
                        ErrorCode::InvalidArgument,
                        "载荷缺少必需字段",
                    ));
                }
                Ok(())
            }
        }

        let strict_hits = Arc::new(AtomicUsize::new(0));
        env.ext.set_payload_validator(
            Arc::new(CountingValidator {
                calls: strict_hits.clone(),
                reject_empty_map: true,
            }),
            1,
        );
        assert_eq!(
            env.ext
                .fire(
                    &plug_a,
                    &empty,
                    false,
                    "alpha.ev",
                    cbor_json(serde_json::json!({})),
                    FireContext::default(),
                    Vec::new(),
                    None,
                    None,
                )
                .await
                .unwrap_err()
                .code,
            ErrorCode::InvalidArgument
        );
        assert_eq!(strict_hits.load(Ordering::SeqCst), 1);

        // sample_every = 16（permissive 抽样）：连续 33 次 fire 精确校验 3 次（0、16、32）
        let sample_hits = Arc::new(AtomicUsize::new(0));
        env.ext.set_payload_validator(
            Arc::new(CountingValidator {
                calls: sample_hits.clone(),
                reject_empty_map: false,
            }),
            16,
        );
        for _ in 0..33 {
            env.ext
                .fire(
                    &plug_a,
                    &empty,
                    false,
                    "alpha.ev",
                    cbor_json(serde_json::json!({"ok": 1})),
                    FireContext::default(),
                    Vec::new(),
                    None,
                    None,
                )
                .await
                .unwrap();
        }
        assert_eq!(sample_hits.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn extension_points_contributions_watch_and_concurrent_fire_scope_dispose_no_deadlock() {
        let env = setup_env();
        let host = make_caller("demo");
        let other = make_caller("other");
        let host_root = env.scopes.root_of(host.instance);
        let child_scope = env
            .scopes
            .create_child(host.instance, host_root, "ephemeral".into())
            .unwrap();
        let full = KernelPermissions::full_host();

        let mut watch_demo = env.ext.watch(Some("demo.".into()));

        // 扩展点与贡献 + 跨实例 withdraw 拒绝
        env.ext
            .declare_extension_point(
                &host,
                host_root,
                "demo.tools".into(),
                Some(r#"{"type":"object"}"#.into()),
                "工具扩展点".into(),
                true,
                &full,
            )
            .unwrap();
        env.ext
            .declare_extension_point(
                &host,
                host_root,
                "other.tools".into(),
                None,
                "不匹配前缀的扩展点".into(),
                true,
                &full,
            )
            .unwrap();

        let cid = env
            .ext
            .contribute(&host, child_scope, "demo.tools", b"tool-a".to_vec())
            .unwrap();
        let _other_cid = env
            .ext
            .contribute(&host, host_root, "other.tools", b"tool-b".to_vec())
            .unwrap();
        assert_eq!(env.ext.list_contributions("demo.tools").len(), 1);
        assert_eq!(
            env.ext.withdraw(other.instance, cid).unwrap_err().code,
            ErrorCode::PermissionDenied
        );

        // 声明 Hook 点并订阅一个阻塞中的异步处理器，验证 fire 期间并发销毁作用域无死锁
        env.ext
            .declare_point(
                &host,
                child_scope,
                point_spec("demo.conc", HookMode::Transform),
                true,
                &full,
            )
            .unwrap();
        let entered = Arc::new(Notify::new());
        let entered_in = entered.clone();
        let release = Arc::new(Notify::new());
        let release_in = release.clone();
        let sub_id = env
            .ext
            .subscribe_native(
                &host,
                child_scope,
                sub_spec("demo.conc", "slow", 10),
                Arc::new(move |inv| {
                    let entered_in = entered_in.clone();
                    let release_in = release_in.clone();
                    Box::pin(async move {
                        entered_in.notify_one();
                        release_in.notified().await;
                        Ok(HookOutcome {
                            replace: Some(inv.payload),
                            ..HookOutcome::default()
                        })
                    })
                }),
            )
            .unwrap();

        let ext_fire = env.ext.clone();
        let host_fire = host.clone();
        let full_fire = full.clone();
        let fire_task = tokio::spawn(async move {
            ext_fire
                .fire(
                    &host_fire,
                    &full_fire,
                    true,
                    "demo.conc",
                    cbor_json(serde_json::json!({"k": "v"})),
                    FireContext::default(),
                    Vec::new(),
                    None,
                    None,
                )
                .await
        });

        entered.notified().await;
        // fire 仍在执行中，立刻销毁作用域：不应死锁且同步清理贡献/订阅/点
        env.scopes.dispose_scope(child_scope);
        assert!(env.ext.list_contributions("demo.tools").is_empty());
        assert!(env.ext.list_points(Some("demo.")).is_empty());
        release.notify_one();
        let fire_res = tokio::time::timeout(Duration::from_secs(2), fire_task)
            .await
            .expect("并发 fire + dispose_scope 不得死锁")
            .unwrap()
            .unwrap();
        assert!(fire_res.replace.is_some());

        // watch("demo.") 应精准收到 demo.* 全部事件且过滤掉 other.tools
        let mut events = Vec::new();
        for _ in 0..6 {
            let ev = tokio::time::timeout(Duration::from_secs(1), watch_demo.next())
                .await
                .unwrap()
                .unwrap();
            events.push(ev);
        }
        assert!(
            matches!(events[0], ExtEvent::Contributed(id, ref p) if id == cid && p == "demo.tools")
        );
        assert!(matches!(events[1], ExtEvent::PointDeclared(ref p) if p.id == "demo.conc"));
        assert!(matches!(events[2], ExtEvent::Subscribed(id, _) if id == sub_id));
        // LIFO 销毁：先退订 sub_id -> 再删点 demo.conc -> 再撤回贡献 cid
        assert_eq!(events[3], ExtEvent::Unsubscribed(sub_id));
        assert_eq!(events[4], ExtEvent::PointRemoved("demo.conc".into()));
        assert_eq!(events[5], ExtEvent::Withdrawn(cid));
    }

    #[test]
    fn json_number_equal_prevents_f64_saturation_false_positive() {
        let i64_max = serde_json::Number::from(i64::MAX);
        let two_pow_63 = serde_json::Number::from_f64((2.0_f64).powi(63)).unwrap();
        assert!(!json_number_equal(&i64_max, &two_pow_63));
        assert!(!json_number_equal(&two_pow_63, &i64_max));

        let i64_min = serde_json::Number::from(i64::MIN);
        let neg_two_pow_63 = serde_json::Number::from_f64(-(2.0_f64).powi(63)).unwrap();
        assert!(json_number_equal(&i64_min, &neg_two_pow_63));
        assert!(json_number_equal(&neg_two_pow_63, &i64_min));

        let u64_max = serde_json::Number::from(u64::MAX);
        let two_pow_64 = serde_json::Number::from_f64((2.0_f64).powi(64)).unwrap();
        assert!(!json_number_equal(&u64_max, &two_pow_64));
        assert!(!json_number_equal(&two_pow_64, &u64_max));

        let one_int = serde_json::Number::from(1);
        let one_flt = serde_json::Number::from_f64(1.0).unwrap();
        assert!(json_number_equal(&one_int, &one_flt));
    }

    #[tokio::test]
    async fn declare_point_alias_wildcard_and_namespace_acl() {
        let env = setup_env();
        let plug_a = make_caller("alpha");
        let root_a = env.scopes.root_of(plug_a.instance);
        let empty = KernelPermissions::default();
        let declare_all = KernelPermissions {
            hooks: HookPermissions {
                declare: vec!["*".into()],
                ..Default::default()
            },
            ..Default::default()
        };

        // 1. 含通配符（*、>、#）的 alias 必须被拒绝
        for bad_alias in ["legacy:*", "legacy.>", "legacy.#"] {
            let mut spec = point_spec("alpha.bad-alias", HookMode::Observe);
            spec.aliases = vec![bad_alias.into()];
            assert_eq!(
                env.ext
                    .declare_point(&plug_a, root_a, spec, false, &declare_all)
                    .unwrap_err()
                    .code,
                ErrorCode::InvalidArgument,
                "alias={bad_alias}"
            );
        }

        // 2. 无权插件试图通过 aliases 抢占他人命名空间点，必须拒绝并写 AclDenied 审计
        env.audits.lock().unwrap().clear();
        let mut hijack = point_spec("alpha.ev", HookMode::Observe);
        hijack.aliases = vec!["beta.secret".into()];
        assert_eq!(
            env.ext
                .declare_point(&plug_a, root_a, hijack, false, &empty)
                .unwrap_err()
                .code,
            ErrorCode::PermissionDenied
        );
        assert!(
            env.audits
                .lock()
                .unwrap()
                .iter()
                .any(|a| matches!(a, AuditEvent::AclDenied(_))),
            "别名命名空间越权必须产出 AclDenied 审计"
        );
        assert!(env.ext.list_points(None).is_empty());

        // 3. 持有 hooks.declare = ["*"] 的插件仍可声明外部别名（如 legacy:PreTool）
        let mut ok_spec = point_spec("alpha.ok", HookMode::Observe);
        ok_spec.aliases = vec!["legacy:PreTool".into()];
        env.ext
            .declare_point(&plug_a, root_a, ok_spec, false, &declare_all)
            .unwrap();
        assert_eq!(env.ext.list_points(Some("alpha.ok")).len(), 1);
    }

    #[tokio::test]
    async fn declare_extension_point_enforces_namespace_acl() {
        let env = setup_env();
        let plug_a = make_caller("alpha");
        let root_a = env.scopes.root_of(plug_a.instance);
        let empty = KernelPermissions::default();
        let declare_beta = KernelPermissions {
            hooks: HookPermissions {
                declare: vec!["beta.>".into()],
                ..Default::default()
            },
            ..Default::default()
        };

        // 自身命名空间默认放行
        env.ext
            .declare_extension_point(
                &plug_a,
                root_a,
                "alpha.tools".into(),
                None,
                "自身扩展点".into(),
                false,
                &empty,
            )
            .unwrap();

        // 普通插件试图抢占他人扩展点被拒并产出审计
        env.audits.lock().unwrap().clear();
        assert_eq!(
            env.ext
                .declare_extension_point(
                    &plug_a,
                    root_a,
                    "beta.tools".into(),
                    None,
                    "越权扩展点".into(),
                    false,
                    &empty,
                )
                .unwrap_err()
                .code,
            ErrorCode::PermissionDenied
        );
        assert!(
            env.audits
                .lock()
                .unwrap()
                .iter()
                .any(|a| matches!(a, AuditEvent::AclDenied(_))),
            "扩展点命名空间越权必须产出 AclDenied 审计"
        );

        // 持有 hooks.declare 授权时允许声明对应外部扩展点
        env.ext
            .declare_extension_point(
                &plug_a,
                root_a,
                "beta.tools".into(),
                None,
                "授权扩展点".into(),
                false,
                &declare_beta,
            )
            .unwrap();
    }

    #[tokio::test]
    async fn observe_background_preserves_origin_and_breaks_recursive_fire_cycle() {
        let env = setup_env();
        let host = make_caller("demo");
        let host_root = env.scopes.root_of(host.instance);
        let full = KernelPermissions::full_host();

        env.ext
            .declare_point(
                &host,
                host_root,
                point_spec("demo.ev.loop", HookMode::Observe),
                true,
                &full,
            )
            .unwrap();

        let depths = Arc::new(Mutex::new(Vec::<usize>::new()));
        let terminal_err = Arc::new(Mutex::new(None::<ErrorCode>));
        let finished = Arc::new(Notify::new());

        let ext_cell: Arc<std::sync::OnceLock<Arc<ExtRegistry>>> =
            Arc::new(std::sync::OnceLock::new());
        let _ = ext_cell.set(env.ext.clone());

        let depths_in = depths.clone();
        let err_in = terminal_err.clone();
        let done_in = finished.clone();
        let ext_in = ext_cell.clone();
        let full_in = full.clone();
        let (loop_caller, loop_slot, _) = make_slot_plugin(
            &env.router,
            "obs.loop",
            Arc::new(move |call| {
                let depths_in = depths_in.clone();
                let err_in = err_in.clone();
                let done_in = done_in.clone();
                let ext = ext_in.get().unwrap().clone();
                let full_in = full_in.clone();
                Box::pin(async move {
                    depths_in.lock().unwrap().push(call.meta.origin.len());
                    let next_caller = Caller {
                        plugin: plugin_id("obs.loop"),
                        instance: InstanceId::next(),
                    };
                    if let Err(err) = ext
                        .fire(
                            &next_caller,
                            &full_in,
                            true,
                            "demo.ev.loop",
                            cbor_json(serde_json::json!({"hop": 1})),
                            FireContext {
                                attrs: Vec::new(),
                                await_observers: false,
                            },
                            call.meta.origin,
                            call.meta.traceparent,
                            None,
                        )
                        .await
                    {
                        *err_in.lock().unwrap() = Some(err.code);
                        done_in.notify_one();
                    }
                    Ok(encode_ok_outcome(cbor_wire::WireHookOutcome {
                        decision: None,
                        replace: None,
                        patch: None,
                        updated_input: None,
                        context: Vec::new(),
                        halt: None,
                        message: None,
                    }))
                })
            }),
        );
        let loop_root = env.scopes.root_of(loop_caller.instance);
        env.ext
            .subscribe_slot(
                &loop_caller,
                loop_root,
                loop_slot,
                sub_spec("demo.ev.loop", "self-loop", 10),
                true,
                &full,
            )
            .unwrap();

        env.ext
            .fire(
                &host,
                &full,
                true,
                "demo.ev.loop",
                cbor_json(serde_json::json!({"hop": 0})),
                FireContext {
                    attrs: Vec::new(),
                    await_observers: false,
                },
                vec![plugin_id("root.entry")],
                None,
                None,
            )
            .await
            .unwrap();

        tokio::time::timeout(Duration::from_secs(2), finished.notified())
            .await
            .expect("后台观察者递归 fire 必须在达到 MAX_CALL_DEPTH 时熔断");
        assert_eq!(
            *terminal_err.lock().unwrap(),
            Some(ErrorCode::PermissionDenied)
        );
        let recorded = depths.lock().unwrap().clone();
        let expected: Vec<usize> = (2..=acl::MAX_CALL_DEPTH).collect();
        assert_eq!(
            recorded, expected,
            "后台派发必须完整保留并累加 origin 链长度"
        );
    }

    #[tokio::test]
    async fn native_subscriber_skips_closure_when_deadline_already_expired() {
        let env = setup_env();
        let host = make_caller("demo");
        let root = env.scopes.root_of(host.instance);
        let perms = KernelPermissions::full_host();

        let mut expired_spec = point_spec("demo.native.expired", HookMode::Transform);
        expired_spec.fail = FailPolicy::Closed;
        env.ext
            .declare_point(&host, root, expired_spec, true, &perms)
            .unwrap();
        let entered = Arc::new(AtomicUsize::new(0));
        let entered_in = entered.clone();
        env.ext
            .subscribe_native(
                &host,
                root,
                sub_spec("demo.native.expired", "should-skip", 10),
                Arc::new(move |_| {
                    let entered_in = entered_in.clone();
                    Box::pin(async move {
                        entered_in.fetch_add(1, Ordering::SeqCst);
                        Ok(HookOutcome::default())
                    })
                }),
            )
            .unwrap();

        let err = env
            .ext
            .fire(
                &host,
                &perms,
                true,
                "demo.native.expired",
                cbor_json(serde_json::json!({})),
                FireContext::default(),
                Vec::new(),
                None,
                Some(Instant::now() - Duration::from_millis(1)),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::DeadlineExceeded);
        assert_eq!(
            entered.load(Ordering::SeqCst),
            0,
            "deadline 已过时不得进入原生闭包"
        );
    }
}
