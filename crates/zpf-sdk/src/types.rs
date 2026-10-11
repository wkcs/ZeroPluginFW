//! 插件代码打交道的数据类型：调用、应答、元数据、编码、句柄与调用选项。

use std::collections::BTreeMap;
use std::time::Duration;

use bytes::Bytes;
use tokio::time::Instant;
use zpf_abi::codec;

use crate::error::{Error, Result};

/// 载荷编码标记。载荷对内核是不透明字节，编码只是给两端看的标签。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Codec {
    /// CBOR（默认）
    #[default]
    Cbor,
    /// JSON
    Json,
    /// 原始字节
    Raw,
}

impl Codec {
    pub(crate) fn to_u8(self) -> u8 {
        match self {
            Codec::Cbor => codec::CBOR,
            Codec::Json => codec::JSON,
            Codec::Raw => codec::RAW,
        }
    }

    pub(crate) fn from_u8(value: u8) -> Result<Self> {
        match value {
            codec::CBOR => Ok(Codec::Cbor),
            codec::JSON => Ok(Codec::Json),
            codec::RAW => Ok(Codec::Raw),
            other => Err(Error::invalid_argument(format!("未知的载荷编码 {other}"))),
        }
    }
}

/// 入口调用链中的一个插件。ABI 里每个插件占连续三项（名称、版本、发布者完整指纹）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OriginEntry {
    /// 插件名称
    pub name: String,
    /// 版本（semver 文本）
    pub version: String,
    /// 发布者完整指纹
    pub publisher: String,
}

/// 入站调用的元数据。
#[derive(Debug, Clone, Default)]
pub struct Metadata {
    /// 直接调用方（`PluginId` 的 Display 形式）；没有则为 `None`
    pub caller: Option<String>,
    /// 入口调用链（不含自己）
    pub origin: Vec<OriginEntry>,
    /// W3C traceparent
    pub traceparent: Option<String>,
    /// 绝对 deadline（按收到调用的时刻加剩余毫秒数换算）；没有则为 `None`
    pub deadline: Option<Instant>,
    /// 请求头
    pub headers: BTreeMap<String, String>,
}

/// 入站的一元调用或流打开请求。
#[derive(Debug, Clone)]
pub struct Call {
    /// 方法名
    pub method: String,
    /// 请求载荷
    pub payload: Bytes,
    /// 载荷编码
    pub codec: Codec,
    /// 元数据
    pub meta: Metadata,
}

/// 一元调用的应答。
#[derive(Debug, Clone)]
pub struct Reply {
    /// 应答载荷
    pub payload: Bytes,
    /// 载荷编码
    pub codec: Codec,
}

impl Reply {
    /// 构造应答。
    pub fn new(payload: impl Into<Bytes>, codec: Codec) -> Self {
        Self {
            payload: payload.into(),
            codec,
        }
    }
}

/// 内核发放的服务句柄，编号只在创建它的插件实例内有意义。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ServiceRef(pub u64);

/// 查找时的绑定模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindMode {
    /// 绑定到“满足查询条件的某个提供者”，提供者离开时按原查询重新挑选
    Rebindable,
    /// 绑定到某个具体的提供者实例，该实例离开后句柄永久失效
    Sticky,
}

impl BindMode {
    pub(crate) fn to_u8(self) -> u8 {
        match self {
            BindMode::Rebindable => 0,
            BindMode::Sticky => 1,
        }
    }
}

/// 出站调用选项。
///
/// `origin` 不在这里：它由 SDK 从入站调用自动带上，插件代码无法伪造或遗漏。
#[derive(Debug, Clone, Default)]
pub struct InvokeOpts {
    /// 本次调用自己的 deadline。实际发出的 deadline 是它与入站剩余时间中较早的一个。
    pub deadline: Option<Instant>,
    /// 请求头
    pub headers: BTreeMap<String, String>,
    /// 显式指定 traceparent；缺省时沿用入站调用的，入站也没有则由内核生成
    pub traceparent: Option<String>,
}

impl InvokeOpts {
    /// 以“从现在起的超时”设置 deadline。
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.deadline = Instant::now().checked_add(timeout);
        self
    }

    /// 设置绝对 deadline。
    pub fn with_deadline(mut self, deadline: Instant) -> Self {
        self.deadline = Some(deadline);
        self
    }

    /// 追加一个请求头。
    pub fn with_header(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.insert(key.into(), value.into());
        self
    }
}

/// 流帧。
#[derive(Debug, Clone)]
pub enum Frame {
    /// 数据帧
    Data(Bytes),
    /// 正常结束，该方向不再有帧
    End,
    /// 错误终止整条流
    Error(Error),
}

/// 日志级别，对应 `ZHostApi.log` 的 `level`。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    /// trace
    Trace = 0,
    /// debug
    Debug = 1,
    /// info
    Info = 2,
    /// warn
    Warn = 3,
    /// error
    Error = 4,
}
