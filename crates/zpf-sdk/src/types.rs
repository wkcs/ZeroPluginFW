//! 插件代码打交道的数据类型：调用、应答、元数据、编码、句柄与调用选项。

use std::collections::BTreeMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::time::Instant;
use zpf_abi::codec;

use crate::error::{Error, Result};
use crate::host::HostInner;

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
///
/// 不能 `Clone`：`handles` 里的每个 [`Handle`] 都代表一份内核里的所有权，复制会导致重复释放。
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
    /// 随请求传来的句柄，顺序与调用方给出的一致，已经由 SDK 收养：没有被取走的在 `Call` 丢弃时释放。
    ///
    /// SDK 不区分 `own` 与 `borrow`：`borrow` 是内核在本次调用期间借出的临时编号，调用结束后由内核删除
    /// （之后再用会失败，释放它时内核的错误被忽略）。是否可以转移由契约决定（bindgen 生成的代码负责）。
    pub handles: Vec<Handle>,
    /// 0 表示调用接口本身；非 0 表示调用匿名服务，值是本插件 [`HostContext::register_anonymous`] 时给出的 token。
    ///
    /// 匿名服务的最后一份引用消失时，内核以方法名 `$release` 发来一次一元调用（`object_id` 是 token、
    /// 载荷为空），SDK 不做特殊处理，照常交给 [`Plugin::invoke`](crate::Plugin::invoke)。
    ///
    /// [`HostContext::register_anonymous`]: crate::HostContext::register_anonymous
    pub object_id: u64,
}

/// 一元调用的应答。
///
/// 不能 `Clone`，理由同 [`Call`]。
#[derive(Debug)]
pub struct Reply {
    /// 应答载荷
    pub payload: Bytes,
    /// 载荷编码
    pub codec: Codec,
    /// 随应答转移给调用方的句柄。
    ///
    /// 处理函数返回的应答：应答交给内核时句柄的所有权随之转移；没能交出（调用已被取消）时在这里释放。
    /// 出站调用得到的应答：已经由 SDK 收养，丢弃时释放。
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

/// 内核发放的服务句柄，编号只在创建它的插件实例内有意义。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ServiceRef(pub u64);

/// 一个被插件持有的内核句柄（匿名服务或普通 [`ServiceRef`] 都可以）。`Drop` 时释放。
///
/// 来源：[`HostContext::register_anonymous`](crate::HostContext::register_anonymous)、
/// 入站调用的 [`Call::handles`]、出站调用应答的 [`Reply::handles`]。
/// 交出所有权的方式：放进应答（[`Reply::with_handles`]），或作为 [`Arg::Own`] 参数随出站调用转移。
///
/// 释放是尽力而为的：实例已经关闭时什么也不做（内核在卸载时回收），内核返回的错误
/// （例如 borrow 临时条目已经被删除）被忽略；`Drop` 不会 panic，也不会阻塞。
pub struct Handle {
    host: Arc<HostInner>,
    id: u64,
    armed: bool,
}

impl Handle {
    /// 收养一个内核交来的编号：之后由这个 `Handle` 负责释放。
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

    /// 解除 `Drop` 时的释放（所有权转移给内核），返回编号。用于 `own` 参数与应答。
    pub(crate) fn into_wire(mut self) -> u64 {
        self.armed = false;
        self.id
    }

    /// 解除 `Drop` 时的释放（不消耗自身）。用于所有权已经经由 [`Handle::alias`] 交出的那一份。
    #[cfg(feature = "contract")]
    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }

    /// 同一编号的另一份 `Handle`，由它负责释放。调用方必须保证原来那份随后被 [`Handle::disarm`]，
    /// 否则会重复释放。
    #[cfg(feature = "contract")]
    pub(crate) fn alias(&self) -> Handle {
        Handle::adopt(self.host.clone(), self.id)
    }

    /// 同一编号的观察句柄：丢弃时不释放。调用方的那一份仍负责释放。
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
    /// 转移所有权：调用发出后句柄归被调用方。即使调用失败也不归还（内核可能已经完成转移）。
    Own(Handle),
    /// 借出：被调用方只在本次调用期间能使用它，调用方的句柄不受影响。
    Borrow(&'a Handle),
}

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
    /// 显式豁免内核默认 deadline（对应 `@timeout(none)` 或 [`InvokeOpts::no_deadline`]）。
    /// 注意：若当前处于带有剩余期限的入站调用链中，入站期限仍然生效。
    pub no_deadline: bool,
    /// 请求头
    pub headers: BTreeMap<String, String>,
    /// 显式指定 traceparent；缺省时沿用入站调用的，入站也没有则由内核生成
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

    /// 由 `zpf-bindgen` 生成代码调用：仅当调用方既未设置 `deadline` 也未声明 `no_deadline` 时，
    /// 应用契约方法标注的默认超时（毫秒）。
    pub fn with_default_timeout_ms(mut self, ms: u64) -> Self {
        if self.deadline.is_none() && !self.no_deadline {
            self.deadline = Instant::now().checked_add(Duration::from_millis(ms));
        }
        self
    }

    /// 由 `zpf-bindgen` 生成代码调用：仅当调用方未显式设置 `deadline` 时，应用契约标注的 `@timeout(none)`。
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
