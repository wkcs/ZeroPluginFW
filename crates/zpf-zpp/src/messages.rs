//! ZPP 对称 JSON-RPC 2.0 方法名常量与请求/应答/通知载荷结构体。

use serde::{Deserialize, Serialize};

use crate::codec::{RpcError, ZppBytes, ZppCodec};

/// ZPP 协议方法名常量表。
pub mod method {
    /// 子进程向宿主发起握手。
    pub const ZPP_HELLO: &str = "zpp/hello";
    /// 宿主通知子进程优雅关闭并退出。
    pub const ZPP_SHUTDOWN: &str = "zpp/shutdown";

    /// 宿主调用插件 `init`。
    pub const PLUGIN_INIT: &str = "plugin/init";
    /// 宿主调用插件 `start`。
    pub const PLUGIN_START: &str = "plugin/start";
    /// 宿主调用插件 `stop`。
    pub const PLUGIN_STOP: &str = "plugin/stop";
    /// 宿主向插件发起一元调用（含 `$release`）。
    pub const PLUGIN_INVOKE: &str = "plugin/invoke";
    /// 宿主导出插件有状态升级快照。
    pub const PLUGIN_EXPORT_STATE: &str = "plugin/exportState";
    /// 宿主导入插件有状态升级快照。
    pub const PLUGIN_IMPORT_STATE: &str = "plugin/importState";

    /// 子进程向宿主注册命名能力接口。
    pub const HOST_REGISTER: &str = "host/register";
    /// 子进程向宿主登记匿名能力对象。
    pub const HOST_REGISTER_ANONYMOUS: &str = "host/registerAnonymous";
    /// 子进程向宿主注销已注册能力。
    pub const HOST_UNREGISTER: &str = "host/unregister";
    /// 子进程查找单个能力服务。
    pub const HOST_LOOKUP_ONE: &str = "host/lookupOne";
    /// 子进程查找全部匹配的能力服务。
    pub const HOST_LOOKUP_ALL: &str = "host/lookupAll";
    /// 子进程释放持有的能力句柄。
    pub const HOST_RELEASE: &str = "host/release";
    /// 子进程通过宿主路由发起出站一元调用。
    pub const HOST_INVOKE: &str = "host/invoke";
    /// 子进程向宿主发送日志通知。
    pub const HOST_LOG: &str = "host/log";

    /// 双向打开流（偶数 `sid` 由宿主发起，奇数 `sid` 由子进程发起）。
    pub const STREAM_OPEN: &str = "stream/open";
    /// 双向发送流帧（数据、正常结束或错误终止）。
    pub const STREAM_FRAME: &str = "stream/frame";
    /// 双向授予流接收额度。
    pub const STREAM_GRANT: &str = "stream/grant";
    /// 双向取消流。
    pub const STREAM_CANCEL: &str = "stream/cancel";

    /// 双向取消在途调用或尚未接受的 `stream/open`。
    pub const CANCEL: &str = "$/cancel";
    /// 宿主向子进程发送存活心跳探测。
    pub const PING: &str = "$/ping";
}

/// 空参数或空应答对象 `{}`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmptyObject {}

/// 与 `ZCall` 元数据字段一一对应的调用上下文。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZppMeta {
    /// 调用方标识（宿主 → 子进程填写；子进程 → 宿主留空由内核注入）。
    #[serde(default)]
    pub caller: String,
    /// 展平的三元组调用链 `[name, version, full_publisher, ...]`。
    #[serde(default)]
    pub origin: Vec<String>,
    /// W3C traceparent。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traceparent: Option<String>,
    /// 剩余超时时间（毫秒）；`None` 表示无 deadline。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline_ms: Option<u64>,
    /// 自定义请求头键值对。
    #[serde(default)]
    pub headers: Vec<(String, String)>,
}

/// `zpp/hello` 请求参数（子进程 → 宿主）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloParams {
    /// 协议版本（当前为 `1`）。
    pub protocol_version: u32,
    /// 子进程宿主或 SDK 版本字符串。
    pub sdk_version: String,
    /// 插件完整标识。
    pub plugin_id: String,
    /// 若子进程装入动态库或校验 ABI 失败，携带精确错误并在应答后退出。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_error: Option<RpcError>,
}

/// `zpp/hello` 应答结果（宿主 → 子进程）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloResult {
    /// 协商后的协议版本。
    pub protocol_version: u32,
    /// 确认当前通道使用的编码。
    pub codec: ZppCodec,
    /// 协商后的单帧最大字节数。
    pub max_frame_size: u32,
    /// 默认初始流额度。
    pub initial_credit: u32,
    /// 宿主确认的插件标识。
    pub plugin_id: String,
    /// 建议的工作线程数。
    pub worker_threads: u32,
}

/// `plugin/init` 参数。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitParams {
    /// 插件配置字节（TOML / JSON 等原始字节）。
    pub config: ZppBytes,
}

/// `plugin/invoke` 参数（宿主 → 子进程）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvokeParams {
    /// 发起方分配的调用号（用于 `$/cancel`）。
    pub call_id: u64,
    /// 目标匿名能力对象 token（接口级调用为 `0`）。
    #[serde(default)]
    pub object_id: u64,
    /// 方法名。
    pub method: String,
    /// 载荷字节。
    pub payload: ZppBytes,
    /// 载荷编码标识（`0 = CBOR, 1 = JSON, 2 = RAW`）。
    pub codec: u8,
    /// 随调用传递的句柄数组（最高位 bit 63 置位为 `borrow`，否则为 `own`）。
    #[serde(default)]
    pub handles: Vec<u64>,
    /// 调用元数据。
    #[serde(default)]
    pub meta: ZppMeta,
}

/// `plugin/invoke` 与 `host/invoke` 共用的应答结果。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvokeResult {
    /// 应答载荷。
    pub payload: ZppBytes,
    /// 应答编码标识。
    pub codec: u8,
    /// 应答携带的 `own` 句柄列表。
    #[serde(default)]
    pub handles: Vec<u64>,
}

/// `plugin/exportState` 应答结果。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportStateResult {
    /// 导出的状态字节。
    pub state: ZppBytes,
}

/// `plugin/importState` 请求参数。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportStateParams {
    /// 待导入的状态字节。
    pub state: ZppBytes,
}

/// `host/register` 请求参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterParams {
    /// 接口标识（如 `test.echo/echo@1.0.0`）。
    pub interface: String,
    /// 接口属性键值对。
    #[serde(default)]
    pub attributes: Vec<(String, String)>,
}

/// `host/register` 应答结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterResult {
    /// 注册令牌（供 `host/unregister` 使用）。
    pub registration: u64,
}

/// `host/registerAnonymous` 请求参数。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterAnonymousParams {
    /// 插件本地对象表 token（非 0）。
    pub token: u64,
}

/// 返回单个句柄的通用应答（`host/registerAnonymous`、`host/lookupOne`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandleResult {
    /// 分配给该插件的能力句柄。
    pub handle: u64,
}

/// `host/unregister` 请求参数。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnregisterParams {
    /// 注册令牌。
    pub registration: u64,
}

/// `host/lookupOne` 请求参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LookupOneParams {
    /// 接口版本要求（如 `test.echo/echo@^1`）。
    pub interface_req: String,
    /// 可选属性筛选器。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
    /// 绑定模式：`0 = Rebindable`（默认），`1 = Sticky`。
    #[serde(default)]
    pub mode: u8,
}

/// `host/lookupAll` 请求参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LookupAllParams {
    /// 接口版本要求。
    pub interface_req: String,
    /// 可选属性筛选器。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
}

/// `host/lookupAll` 应答结果。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandlesResult {
    /// 匹配的全部句柄列表。
    pub handles: Vec<u64>,
}

/// `host/release` 请求参数。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseParams {
    /// 待释放的句柄。
    pub handle: u64,
}

/// `host/invoke` 请求参数（子进程 → 宿主）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostInvokeParams {
    /// 目标服务句柄。
    pub target: u64,
    /// 子进程侧调用号（用于 `$/cancel`）。
    pub call_id: u64,
    /// 方法名。
    pub method: String,
    /// 请求载荷。
    pub payload: ZppBytes,
    /// 载荷编码标识。
    pub codec: u8,
    /// 随请求传递的句柄数组（bit 63 置位表示 `borrow`）。
    #[serde(default)]
    pub handles: Vec<u64>,
    /// 调用元数据（`origin` 受宿主侧在途入站调用校验约束）。
    #[serde(default)]
    pub meta: ZppMeta,
}

/// `host/log` 通知参数（子进程 → 宿主）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostLogParams {
    /// 日志级别（对应 `ZHostApi.log`）。
    pub level: u32,
    /// 日志文本。
    pub message: String,
}

/// 双向 `stream/open` 请求参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamOpenParams {
    /// 子进程 → 宿主方向必填目标句柄；宿主 → 子进程方向为 `None`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<u64>,
    /// 关联的调用号（用于打开阶段的 `$/cancel`）。
    pub call_id: u64,
    /// 流编号（宿主发起用偶数，子进程发起用奇数）。
    pub sid: u64,
    /// 入站匿名对象 token（宿主 → 子进程使用；出站填 `0`）。
    #[serde(default)]
    pub object_id: u64,
    /// 流方法名。
    pub method: String,
    /// 打开请求载荷。
    pub payload: ZppBytes,
    /// 载荷编码标识。
    pub codec: u8,
    /// 随打开请求传递的句柄列表。
    #[serde(default)]
    pub handles: Vec<u64>,
    /// 调用元数据。
    #[serde(default)]
    pub meta: ZppMeta,
    /// 发起方给对端发送方向的初始额度。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_credit: Option<u32>,
    /// 发起方接受的最大流数据帧字节数。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_frame_size: Option<u32>,
}

/// `stream/open` 应答结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamOpenResult {
    /// 接收方给发起方发送方向的初始额度。
    pub initial_credit: u32,
    /// 接收方接受的最大流数据帧字节数。
    pub max_frame_size: u32,
}

/// 流帧种类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StreamFrameKind {
    /// 数据帧。
    Data,
    /// 正常结束帧。
    End,
    /// 错误终止帧。
    Failed,
}

/// 双向 `stream/frame` 通知参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamFrameParams {
    /// 流编号。
    pub sid: u64,
    /// 帧种类。
    pub kind: StreamFrameKind,
    /// `kind == Data` 时的帧字节。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<ZppBytes>,
    /// `kind == Failed` 时的流终止错误。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

/// 双向 `stream/grant` 通知参数。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamGrantParams {
    /// 流编号。
    pub sid: u64,
    /// 新增授予的帧额度。
    pub credit: u32,
}

/// 双向 `stream/cancel` 通知参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamCancelParams {
    /// 流编号。
    pub sid: u64,
    /// 可选取消原因说明。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// 双向 `$/cancel` 通知参数。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CancelParams {
    /// 被取消的 JSON-RPC 请求 `id`（若仅按 `call_id` 取消可填 `0`）。
    #[serde(default)]
    pub id: u64,
    /// 被取消的业务 `call_id`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_id: Option<u64>,
}

/// `$/ping` 请求参数。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PingParams {
    /// 递增心跳序号。
    pub seq: u64,
}

/// `$/ping` 应答结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PingResult {
    /// 回显的心跳序号。
    pub seq: u64,
}
