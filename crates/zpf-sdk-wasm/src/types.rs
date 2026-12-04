//! 插件代码打交道的数据类型（与 `zpf-sdk` 保持同名同签名）。

use std::collections::BTreeMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use zpf_abi::codec;

use crate::error::{Error, Result};
use crate::host::HostInner;

/// 载荷编码标记。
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
    pub fn to_u8(self) -> u8 {
        match self {
            Codec::Cbor => codec::CBOR,
            Codec::Json => codec::JSON,
            Codec::Raw => codec::RAW,
        }
    }

    pub fn from_u8(value: u8) -> Result<Self> {
        match value {
            codec::CBOR => Ok(Codec::Cbor),
            codec::JSON => Ok(Codec::Json),
            codec::RAW => Ok(Codec::Raw),
            other => Err(Error::invalid_argument(format!("未知的载荷编码 {other}"))),
        }
    }
}

/// 入口调用链中的一个插件。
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
    /// 直接调用方；没有则为 `None`
    pub caller: Option<String>,
    /// 入口调用链（不含自己）
    pub origin: Vec<OriginEntry>,
    /// W3C traceparent
    pub traceparent: Option<String>,
    /// 绝对 deadline；没有则为 `None`
    pub deadline: Option<Instant>,
    /// 请求头
    pub headers: BTreeMap<String, String>,
}

/// 入站的一元调用或流打开请求。
#[derive(Debug)]
pub struct Call {
    /// 方法名
    pub method: String,
    /// 请求载荷
    pub payload: Bytes,
    /// 载荷编码
    pub codec: Codec,
    /// 元数据
    pub meta: Metadata,
    /// 随请求传来的句柄，已由 SDK 收养
    pub handles: Vec<Handle>,
    /// 0 表示调用接口本身；非 0 表示调用匿名能力对象的 token
    pub object_id: u64,
}

/// 一元调用的应答。
#[derive(Debug)]
pub struct Reply {
    /// 应答载荷
    pub payload: Bytes,
    /// 载荷编码
    pub codec: Codec,
    /// 随应答转移给调用方的句柄
    pub handles: Vec<Handle>,
}

impl Reply {
    /// 构造应答。
    pub fn new(payload: impl Into<Bytes>, codec: Codec) -> Self {
        Self::with_handles(payload, codec, Vec::new())
    }

    /// 构造携带句柄的应答。
    pub fn with_handles(payload: impl Into<Bytes>, codec: Codec, handles: Vec<Handle>) -> Self {
        Self {
            payload: payload.into(),
            codec,
            handles,
        }
    }
}

/// 内核发放的服务句柄。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ServiceRef(pub u64);

/// 一个被插件持有的内核句柄，`Drop` 时自动释放。
pub struct Handle {
    host: Arc<HostInner>,
    id: u64,
    armed: bool,
}

impl Handle {
    pub(crate) fn adopt(host: Arc<HostInner>, id: u64) -> Self {
        Self {
            host,
            id,
            armed: true,
        }
    }

    /// 用它发起 `invoke` / `open_stream`。
    pub fn service(&self) -> ServiceRef {
        ServiceRef(self.id)
    }

    /// 内核里的句柄编号。
    pub fn id(&self) -> u64 {
        self.id
    }

    /// 解除 `Drop` 时的释放（所有权转移给宿主），返回编号。
    pub(crate) fn into_wire(mut self) -> u64 {
        self.armed = false;
        self.id
    }

    #[cfg(feature = "contract")]
    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }

    #[cfg(feature = "contract")]
    pub(crate) fn alias(&self) -> Handle {
        Handle::adopt(self.host.clone(), self.id)
    }

    #[cfg(feature = "contract")]
    pub(crate) fn view(&self) -> Handle {
        Handle {
            host: self.host.clone(),
            id: self.id,
            armed: false,
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        if self.armed {
            let _ = catch_unwind(AssertUnwindSafe(|| self.host.release_quietly(self.id)));
        }
    }
}

impl std::fmt::Debug for Handle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Handle").field(&self.id).finish()
    }
}

/// 出站调用参数里的一个句柄。
#[derive(Debug)]
pub enum Arg<'a> {
    /// 转移所有权
    Own(Handle),
    /// 借出
    Borrow(&'a Handle),
}

/// 查找时的绑定模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindMode {
    /// 提供者离开时按原查询重新挑选
    Rebindable,
    /// 绑定到某个具体的提供者实例
    Sticky,
}

/// 出站调用选项。
#[derive(Debug, Clone, Default)]
pub struct InvokeOpts {
    /// 本次调用自己的 deadline
    pub deadline: Option<Instant>,
    /// 显式豁免内核默认 deadline
    pub no_deadline: bool,
    /// 请求头
    pub headers: BTreeMap<String, String>,
    /// 显式指定 traceparent
    pub traceparent: Option<String>,
}

impl InvokeOpts {
    /// 以“从现在起的超时”设置 deadline。
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.deadline = Instant::now().checked_add(timeout);
        self.no_deadline = false;
        self
    }

    /// 设置绝对 deadline。
    pub fn with_deadline(mut self, deadline: Instant) -> Self {
        self.deadline = Some(deadline);
        self.no_deadline = false;
        self
    }

    /// 显式声明无 deadline，豁免内核默认超时。
    pub fn no_deadline(mut self) -> Self {
        self.deadline = None;
        self.no_deadline = true;
        self
    }

    /// 由 `zpf-bindgen` 生成代码调用：应用契约方法默认超时（毫秒）。
    pub fn with_default_timeout_ms(mut self, ms: u64) -> Self {
        if self.deadline.is_none() && !self.no_deadline {
            self.deadline = Instant::now().checked_add(Duration::from_millis(ms));
        }
        self
    }

    /// 由 `zpf-bindgen` 生成代码调用：应用 `@timeout(none)`。
    pub fn with_no_default_timeout(mut self) -> Self {
        if self.deadline.is_none() {
            self.no_deadline = true;
        }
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
    /// 正常结束
    End,
    /// 错误终止整条流
    Error(Error),
}

/// 日志级别。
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
