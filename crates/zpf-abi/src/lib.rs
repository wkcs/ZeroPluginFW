//! zpf 插件 C ABI 定义。
//!
//! 本 crate 是内核（`zpf-kernel`）与插件 SDK（`zpf-sdk`）之间的唯一公共契约：
//! 只包含 `repr(C)` 类型、常量与少量不分配堆内存的辅助函数，
//! 是 `#![no_std]` 的，且不依赖任何外部 crate（只用 `core`）。
//!
//! 约定概览：
//!
//! - 跨边界的字节缓冲 [`ZBytes`] 按值传递即转移所有权，接收方须调用 [`ZBytes::release`] 恰好一次；
//!   `release == None` 表示借用，只在本次函数调用期间有效。
//! - 异步操作通过 [`ZCompletion`] 完成，回调必须恰好调用一次。
//! - 动态库只导出一个符号 [`ENTRY_SYMBOL`]，其签名为 [`EntryFn`]。
//! - 字符串列表（`origin`、`headers`、`attrs`）的编码由 kernel 和 SDK 各自实现（需要堆分配），
//!   本 crate 只提供无堆分配的遍历器 [`StrList`]。
//! - 能力对象句柄通过 [`ZCall::handles`] 与 [`ZResult::handles`] 传递，编码是 `u64` 小端数组；
//!   请求里最高位（[`handle::BORROW_FLAG`]）置位表示 `borrow`，否则为 `own`；应答里的句柄一律是 `own`。
//!   本 crate 只提供无堆分配的遍历器 [`HandleList`]。
//! - ABI 次版本 1 起 [`ZCall`]、[`ZResult`] 增加了 `handles` 等字段、`register_anonymous` 多了 `token` 参数，
//!   与次版本 0 的结构布局不兼容，所以内核会拒绝 `abi_minor < 1` 的动态库（需要重新构建插件）。
//! - ABI 次版本 2 只在 [`ZHostApi`] 末尾追加 `register_loader` 与 `unregister`（并新增 [`ZLoaderVTable`]、[`ZLoadRequest`]），
//!   不改既有结构布局；内核仍拒绝 `abi_minor < 1`。
//! - [`ZResult::_pad`] 的 `_pad[0]` 在 `code == status::PLUGIN_FAULT` 时传递非致命标记：`0` 为默认致命（既有 native 插件填 `0`，行为不变），
//!   `1` 表示加载器已成功换好实例的 guest trap（`fatal = false`），其余值按 `0` 处理。

#![no_std]

use core::ffi::c_void;

/// ABI 主版本号。主版本不一致时拒绝加载。
pub const ABI_MAJOR: u16 = 1;
/// ABI 次版本号。新增字段只升次版本，靠各结构体的 `size` 字段兼容。
///
/// 次版本 1：`ZCall` 增加 `handles`、`object_id`，`ZResult` 增加 `handles`，
/// `ZHostApi.register_anonymous` 增加 `token` 参数。这些改动改变了既有结构的布局，
/// 因此内核拒绝 `abi_minor < 1` 的动态库。
///
/// 次版本 2：在 [`ZHostApi`] 末尾追加 `register_loader` 与 `unregister`（仅追加，与次版本 1 兼容）。
///
/// 次版本 3：在 [`ZInstanceVTable`] 末尾追加可选的 `update_grants`（ADR-016，仅追加，通过 [`ZInstanceVTable::read_compat`] 与次版本 1、2 兼容）。
pub const ABI_MINOR: u16 = 3;
/// 动态库必须导出的唯一符号（以 NUL 结尾，便于传给 `dlsym`）。
pub const ENTRY_SYMBOL: &[u8] = b"zpf_plugin_entry_v1\0";

/// 运行期授权调整（[`ZInstanceVTable::update_grants`]）的返回状态常量（ADR-016）。
pub mod grant_outcome {
    /// 新授权已对之后发起的操作在线生效。
    pub const APPLIED: u32 = 0;
    /// 当前运行时无法在线放宽授权，需要重启实例后才能生效。
    pub const RESTART_REQUIRED: u32 = 1;
}

/// 状态码，与 `zpf-kernel` 的 `ErrorCode` 数值一致；0 表示成功。
pub mod status {
    /// 成功。
    pub const OK: u32 = 0;
    /// 目标不存在。
    pub const NOT_FOUND: u32 = 1;
    /// 目标暂时不可用（通常可重试）。
    pub const UNAVAILABLE: u32 = 2;
    /// 权限被拒绝。
    pub const PERMISSION_DENIED: u32 = 3;
    /// 参数无效。
    pub const INVALID_ARGUMENT: u32 = 4;
    /// 版本或协议不兼容。
    pub const INCOMPATIBLE: u32 = 5;
    /// 超过 deadline。
    pub const DEADLINE_EXCEEDED: u32 = 6;
    /// 调用被取消。
    pub const CANCELLED: u32 = 7;
    /// 资源耗尽（例如额度、队列已满）。
    pub const RESOURCE_EXHAUSTED: u32 = 8;
    /// 插件故障（panic、漏调完成回调等）。
    pub const PLUGIN_FAULT: u32 = 9;
    /// 内部错误。
    pub const INTERNAL: u32 = 10;
}

/// 载荷编码，对应 [`ZCall::codec`] 与 [`ZResult::codec`]。
pub mod codec {
    /// CBOR 编码。
    pub const CBOR: u8 = 0;
    /// JSON 编码。
    pub const JSON: u8 = 1;
    /// 原始字节，不做解释。
    pub const RAW: u8 = 2;
}

/// 流帧类型，对应 [`ZFrame::kind`]。
pub mod frame_kind {
    /// 数据帧。
    pub const DATA: u32 = 0;
    /// 正常结束帧。
    pub const END: u32 = 1;
    /// 错误帧：`ZFrame.code`、`retryable` 与 `data`（UTF-8 消息）描述错误；错误帧终止整条流。
    pub const ERROR: u32 = 2;
}

/// 跨边界字节缓冲。
///
/// **按值传递即转移所有权**：接收方用完后必须调用 [`ZBytes::release`]（如果有）恰好一次。
/// `release == None` 表示借用，只在本次函数调用期间有效，接收方需要保留就必须复制。
#[repr(C)]
pub struct ZBytes {
    /// 数据起始地址；`len == 0` 时可以为空指针。
    pub ptr: *const u8,
    /// 数据字节数。
    pub len: usize,
    /// 所有者上下文，原样传给 `release`。
    pub owner: *mut c_void,
    /// 释放函数；`None` 表示借用（无需释放）。
    pub release: Option<unsafe extern "C" fn(owner: *mut c_void)>,
}

// 所有权转移语义保证同一时刻只有一个持有者，可以跨线程移动。
unsafe impl Send for ZBytes {}

impl ZBytes {
    /// 空缓冲：无数据、无所有者、无需释放。
    pub const EMPTY: ZBytes = ZBytes {
        ptr: core::ptr::null(),
        len: 0,
        owner: core::ptr::null_mut(),
        release: None,
    };

    /// 借用一段字节（`release = None`）。
    ///
    /// 调用方保证切片在被调用函数返回前有效。
    pub fn borrowed(s: &[u8]) -> ZBytes {
        ZBytes {
            ptr: s.as_ptr(),
            len: s.len(),
            owner: core::ptr::null_mut(),
            release: None,
        }
    }

    /// 视为切片。`len == 0` 时返回空切片（即使 `ptr` 为空）。
    ///
    /// # Safety
    ///
    /// 当 `len > 0` 时，`ptr` 必须指向至少 `len` 字节的有效内存，
    /// 且在返回的切片（生命周期 `'a` 由调用方选择）使用期间保持有效、不被修改；
    /// 在 [`ZBytes::release`] 之后不得再使用返回的切片。
    pub unsafe fn as_slice<'a>(&self) -> &'a [u8] {
        if self.len == 0 {
            &[]
        } else {
            unsafe { core::slice::from_raw_parts(self.ptr, self.len) }
        }
    }

    /// 调用 `release`（如果有）并把自己置空；重复调用无害（幂等）。
    ///
    /// # Safety
    ///
    /// `release` 与 `owner` 必须是匹配的、对方提供的有效组合；
    /// 调用之后此前通过 [`ZBytes::as_slice`] 取得的切片不再有效。
    pub unsafe fn release(&mut self) {
        let release = self.release.take();
        let owner = self.owner;
        // 先置空再回调，即使回调重入或 panic 也不会二次释放。
        *self = ZBytes::EMPTY;
        if let Some(f) = release {
            unsafe { f(owner) };
        }
    }
}

/// 一次调用的结果，用于所有同步返回和 [`ZCompletion`]。`code == 0` 成功。
#[repr(C)]
pub struct ZResult {
    /// 状态码，见 [`status`]；0 表示成功。
    pub code: u32,
    /// 失败时是否可以重试（0 / 1）。
    pub retryable: u8,
    /// `payload` 的编码，见 [`codec`]。
    pub codec: u8,
    /// 对齐填充。
    ///
    /// - `_pad[0]`：当 `code == status::PLUGIN_FAULT` 时，`0` 表示按默认致命处理（`fatal = true`，既有 native 插件填 `0`，行为不变）；
    ///   `1` 表示该故障非致命（`fatal = false`，仅限加载器已经成功换好实例的 guest trap 置 `1`）；
    ///   其它值（`2..=255`）一律按 `0` 处理。`code != status::PLUGIN_FAULT` 时应为 `0`。
    /// - `_pad[1]`：必须为 `0`。
    pub _pad: [u8; 2],
    /// 成功：应答载荷（或各函数约定的返回值）；失败：UTF-8 错误消息。
    pub payload: ZBytes,
    /// 失败时可选的附加信息（M2 之前总是空）。
    pub details: ZBytes,
    /// 应答携带的句柄：`u64` 小端数组（见 [`HandleList`]），空表示没有；
    /// 应答里的句柄都是 `own`，不允许置位 [`handle::BORROW_FLAG`]。
    pub handles: ZBytes,
}

impl ZResult {
    /// 构造成功结果：`code = OK`，`payload` 为应答载荷，`details` 与 `handles` 为空。
    pub fn ok(payload: ZBytes, codec: u8) -> ZResult {
        ZResult {
            code: status::OK,
            retryable: 0,
            codec,
            _pad: [0; 2],
            payload,
            details: ZBytes::EMPTY,
            handles: ZBytes::EMPTY,
        }
    }

    /// 构造失败结果：`message` 为 UTF-8 错误消息，`details` 与 `handles` 为空，`codec` 为 [`codec::RAW`]。
    pub fn err(code: u32, retryable: bool, message: ZBytes) -> ZResult {
        ZResult {
            code,
            retryable: retryable as u8,
            codec: codec::RAW,
            _pad: [0; 2],
            payload: message,
            details: ZBytes::EMPTY,
            handles: ZBytes::EMPTY,
        }
    }
}

/// 异步完成回调：**必须恰好调用一次**，可以在任意线程调用，调用时转移 `ctx` 的所有权。
#[repr(C)]
pub struct ZCompletion {
    /// 回调上下文，原样传给 `complete`。
    pub ctx: *mut c_void,
    /// 完成函数，接收 `result` 的所有权。
    pub complete: unsafe extern "C" fn(ctx: *mut c_void, result: ZResult),
}

// 完成回调可以在任意线程调用，`ctx` 的所有权随回调转移。
unsafe impl Send for ZCompletion {}

/// 调用请求。
///
/// 内核 -> 插件（`invoke`、`stream_open`）与插件 -> 内核（`ZHostApi.invoke`、`open_stream`）共用。
/// 插件发起时 `caller` 被内核忽略，`origin` 填入口调用的链（SDK 自动处理）。
/// `origin` 是字符串列表，每个插件占连续三项：名称、版本、发布者完整指纹。
#[repr(C)]
pub struct ZCall {
    /// 在发起方范围内唯一，用于 `cancel`。
    pub call_id: u64,
    /// 方法名，UTF-8。
    pub method: ZBytes,
    /// 请求载荷。
    pub payload: ZBytes,
    /// `payload` 的编码，见 [`codec`]。
    pub codec: u8,
    /// 对齐填充，必须为 0。
    pub _pad: [u8; 7],
    /// 调用方标识，UTF-8，`PluginId` 的 Display 形式；没有则为空。
    pub caller: ZBytes,
    /// 入口调用链，字符串列表（见 [`StrList`]）。
    pub origin: ZBytes,
    /// W3C traceparent，UTF-8；为空表示没有（发起时由内核生成）。
    pub traceparent: ZBytes,
    /// 请求头，字符串列表：k1, v1, k2, v2, ...
    pub headers: ZBytes,
    /// 请求携带的句柄：`u64` 小端数组（见 [`HandleList`]），空表示没有；
    /// 最高位（[`handle::BORROW_FLAG`]）置位表示 `borrow`，否则为 `own`。
    /// 载荷里标签 40101 包裹的整数是本数组的下标。
    pub handles: ZBytes,
    /// 剩余毫秒数：`0` 表示调用方未显式指定（由内核按配置应用默认 deadline）；
    /// [`DEADLINE_NONE`]（`u64::MAX`）表示显式无 deadline（如契约标注 `@timeout(none)`）。
    pub deadline_ms: u64,
    /// 调用目标对象：0 表示调用接口本身；非 0 表示调用匿名服务，
    /// 值是提供者 `register_anonymous` 时传入的 token（提供者自己的编号空间，内核不解释）。
    pub object_id: u64,
}

/// 出站 `ZCall.deadline_ms` 的特殊值：显式声明无 deadline，豁免内核默认超时。
pub const DEADLINE_NONE: u64 = u64::MAX;

/// 流帧，两个方向相同。按值传递并转移 `data` 的所有权。
#[repr(C)]
pub struct ZFrame {
    /// 帧类型，见 [`frame_kind`]。
    pub kind: u32,
    /// 错误码，仅 [`frame_kind::ERROR`] 使用。
    pub code: u32,
    /// 错误是否可重试（0 / 1），仅 [`frame_kind::ERROR`] 使用。
    pub retryable: u8,
    /// 对齐填充，必须为 0。
    pub _pad: [u8; 7],
    /// 帧数据；错误帧时是 UTF-8 消息。
    pub data: ZBytes,
}

/// 流参数，两个方向相同。
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZStreamParams {
    /// 对端的初始发送额度（帧数）。
    pub initial_credit: u32,
    /// 单帧数据的最大字节数。
    pub max_frame_size: u32,
}

impl ZStreamParams {
    /// 编码后的字节数。
    pub const ENCODED_LEN: usize = 8;

    /// 编码为 8 字节小端：`initial_credit` 在前，`max_frame_size` 在后。
    ///
    /// 用于 `open_stream` 完成结果的 payload。
    pub fn to_le_bytes(&self) -> [u8; 8] {
        let mut out = [0u8; 8];
        out[..4].copy_from_slice(&self.initial_credit.to_le_bytes());
        out[4..].copy_from_slice(&self.max_frame_size.to_le_bytes());
        out
    }

    /// 从 8 字节小端解码；长度不是 8 时返回 `None`。
    pub fn from_le_bytes(bytes: &[u8]) -> Option<ZStreamParams> {
        let bytes: &[u8; 8] = bytes.try_into().ok()?;
        Some(ZStreamParams {
            initial_credit: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            max_frame_size: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        })
    }
}

/// 插件实例的函数表（内核 -> 插件）。
///
/// 生命周期回调（`init`、`start`、`stop`）由内核串行调用，`invoke` 等可并发。
#[repr(C)]
#[derive(Copy, Clone)]
pub struct ZInstanceVTable {
    /// 本结构的字节数；读取新增字段前先检查。
    pub size: usize,
    /// 初始化，`config` 是该插件的配置（TOML 文本）。
    pub init: unsafe extern "C" fn(this: *mut c_void, config: ZBytes, done: ZCompletion),
    /// 启动。
    pub start: unsafe extern "C" fn(this: *mut c_void, done: ZCompletion),
    /// 停止。
    pub stop: unsafe extern "C" fn(this: *mut c_void, done: ZCompletion),
    /// 一元调用。
    pub invoke: unsafe extern "C" fn(this: *mut c_void, call: ZCall, done: ZCompletion),
    /// 取消一个进行中的 `invoke`。被取消的调用仍然必须调用 `done`（以 `CANCELLED` 完成）。
    pub cancel: unsafe extern "C" fn(this: *mut c_void, call_id: u64),
    /// 插件作为提供者收到一条新流；`done` 成功表示插件接受了这条流。
    pub stream_open: unsafe extern "C" fn(
        this: *mut c_void,
        call: ZCall,
        sid: u64,
        params: ZStreamParams,
        done: ZCompletion,
    ),
    /// 收到对端的一帧。
    pub stream_frame: unsafe extern "C" fn(this: *mut c_void, sid: u64, frame: ZFrame),
    /// 对端归还发送额度。
    pub stream_grant: unsafe extern "C" fn(this: *mut c_void, sid: u64, credit: u32),
    /// 销毁实例，之后 `this` 不再被使用。
    pub destroy: unsafe extern "C" fn(this: *mut c_void),
    /// 运行期调整生效授权（ABI 1.3 新增，ADR-016）。
    ///
    /// `grants` 按值转移所有权（接收方须调用 [`ZBytes::release`]），返回 [`grant_outcome::APPLIED`] 或 [`grant_outcome::RESTART_REQUIRED`]。
    /// `None` 表示实例未提供在线调整入口：进程内 native 视为 `APPLIED`，外部加载器实例视为 `RESTART_REQUIRED`。
    pub update_grants: Option<unsafe extern "C" fn(this: *mut c_void, grants: ZBytes) -> u32>,
}

impl ZInstanceVTable {
    /// 最小合法函数表大小（ABI 1.1 / 1.2：`size` 至 `destroy` 共 10 个槽位，64 位下为 80 字节）。
    pub const MIN_SIZE: usize = core::mem::offset_of!(Self, update_grants);

    /// 按 `size` 字段安全读取函数表，对 ABI 1.1 / 1.2 构建的旧函数表自动补齐 `update_grants: None`；
    /// 当 `size < Self::MIN_SIZE` 时返回 `Err(size)`。
    ///
    /// # Safety
    ///
    /// 调用方须保证 `ptr` 非空、对齐合法，且至少可读首字段 `size: usize`；
    /// 当 `size >= Self::MIN_SIZE` 时，`ptr` 指向的内存至少包含 `size.min(core::mem::size_of::<Self>())` 字节的有效初始化字段。
    pub unsafe fn read_compat(ptr: *const Self) -> Result<Self, usize> {
        unsafe {
            let size = core::ptr::addr_of!((*ptr).size).read();
            if size < Self::MIN_SIZE {
                return Err(size);
            }
            let update_grants = if size >= core::mem::size_of::<Self>() {
                core::ptr::addr_of!((*ptr).update_grants).read()
            } else {
                None
            };
            Ok(Self {
                size,
                init: core::ptr::addr_of!((*ptr).init).read(),
                start: core::ptr::addr_of!((*ptr).start).read(),
                stop: core::ptr::addr_of!((*ptr).stop).read(),
                invoke: core::ptr::addr_of!((*ptr).invoke).read(),
                cancel: core::ptr::addr_of!((*ptr).cancel).read(),
                stream_open: core::ptr::addr_of!((*ptr).stream_open).read(),
                stream_frame: core::ptr::addr_of!((*ptr).stream_frame).read(),
                stream_grant: core::ptr::addr_of!((*ptr).stream_grant).read(),
                destroy: core::ptr::addr_of!((*ptr).destroy).read(),
                update_grants,
            })
        }
    }
}

/// 插件实例：不透明的 `this` 指针加函数表。
#[repr(C)]
pub struct ZInstance {
    /// 实例指针，原样传给函数表里的各函数。
    pub this: *mut c_void,
    /// 函数表，在实例存活期间必须保持有效。
    pub vtable: *const ZInstanceVTable,
}

unsafe impl Send for ZInstance {}
unsafe impl Sync for ZInstance {}

/// 加载器插件的函数表（加载器 -> 被装插件）。
#[repr(C)]
pub struct ZLoaderVTable {
    /// 本结构的字节数；读取新增字段前先检查。
    pub size: usize,
    /// 按 [`ZLoadRequest`] 装入一个插件实例。
    pub load: unsafe extern "C" fn(
        this: *mut c_void,
        req: *const ZLoadRequest,
        out: *mut ZInstance,
    ) -> u32,
}

/// 加载器 `load` 的入参：路径、配置与生命周期选项。
#[repr(C)]
pub struct ZLoadRequest {
    /// 本结构的字节数；读取新增字段前先检查。
    pub size: usize,
    /// 被装插件将使用的 [`ZHostApi`]（调用者身份是该插件，不是加载器）。
    pub host: *const ZHostApi,
    /// 被装插件产物路径（UTF-8 等，由加载器解释）。
    pub path: ZBytes,
    /// 被装插件配置（TOML 文本等）。
    pub config: ZBytes,
    /// 权限描述（编码由内核与加载器约定）。
    pub permissions: ZBytes,
    /// 加载器专用选项。
    pub options: ZBytes,
    /// 升级模式：0 = stateless，1 = stateful。
    pub upgrade: u8,
    /// 重启策略：0 = never，1 = on-failure，2 = always。
    pub restart: u8,
    /// 对齐填充，必须为 0。
    pub _pad: [u8; 2],
    /// `restart` 非 never 时的最大重启次数。
    pub max_restarts: u32,
}

/// 内核提供给插件的反向函数表，每个实例一份，实例身份绑在 `host` 里。
///
/// 同步函数返回 [`ZResult`]；异步函数通过 `done` 完成。**字符串参数是借用的**（`release == None`）。
#[repr(C)]
pub struct ZHostApi {
    /// 本结构的字节数；读取新增字段前先检查。
    pub size: usize,
    /// 不透明的宿主上下文，原样传给下面的各函数。
    pub host: *mut c_void,
    /// 插件标识，UTF-8，借用，在函数表存活期间有效。
    pub plugin_id: ZBytes,
    /// `[runtime.native] worker_threads`，0 表示用 SDK 默认值。
    pub worker_threads: u32,
    /// 对齐填充，必须为 0。
    pub _pad: u32,
    /// 注册能力。`attrs` 是字符串列表 k1, v1, ...；成功时 payload 是 8 字节小端的注册号。
    pub register:
        unsafe extern "C" fn(host: *mut c_void, interface: ZBytes, attrs: ZBytes) -> ZResult,
    /// 注册一个匿名服务（能力对象）。`token` 是提供者自己的编号，之后对该对象的调用会通过
    /// [`ZCall::object_id`] 原样带回，内核不解释它。成功时 `payload` 是 8 字节小端的句柄编号。
    pub register_anonymous: unsafe extern "C" fn(host: *mut c_void, token: u64) -> ZResult,
    /// 查找一个提供者。`mode`：0 = rebindable，1 = sticky。成功时 payload 是 8 字节小端的句柄。
    pub lookup_one:
        unsafe extern "C" fn(host: *mut c_void, req: ZBytes, selector: ZBytes, mode: u8) -> ZResult,
    /// M1：返回当前成员的 sticky 句柄快照，payload 是若干个 8 字节小端句柄；不支持 watch（M5）。
    pub lookup_all:
        unsafe extern "C" fn(host: *mut c_void, req: ZBytes, selector: ZBytes) -> ZResult,
    /// 通过句柄发起一元调用，结果经 `done` 返回（即使同步拒绝也通过 `done`）。
    pub invoke:
        unsafe extern "C" fn(host: *mut c_void, handle: u64, call: ZCall, done: ZCompletion),
    /// 取消一个插件发起的、尚未完成的 `invoke` / `open_stream`（按 `call_id`）。
    pub cancel: unsafe extern "C" fn(host: *mut c_void, call_id: u64),
    /// 打开一条流。`sid` 由插件分配（奇数）。`done` 成功时 payload 是 [`ZStreamParams`] 的 8 字节小端形式。
    pub open_stream: unsafe extern "C" fn(
        host: *mut c_void,
        handle: u64,
        call: ZCall,
        sid: u64,
        done: ZCompletion,
    ),
    /// 向对端发送一帧。
    pub stream_frame: unsafe extern "C" fn(host: *mut c_void, sid: u64, frame: ZFrame),
    /// 归还对端的发送额度。
    pub stream_grant: unsafe extern "C" fn(host: *mut c_void, sid: u64, credit: u32),
    /// 释放一个句柄。
    pub release_handle: unsafe extern "C" fn(host: *mut c_void, handle: u64) -> ZResult,
    /// 输出日志。`level`：0 trace、1 debug、2 info、3 warn、4 error；`message` 借用。
    pub log: unsafe extern "C" fn(host: *mut c_void, level: u32, message: ZBytes),
    /// 登记一种加载器（`kind` 借用，`release == None`；成功时 payload 是 8 字节小端的注册号）。
    pub register_loader: unsafe extern "C" fn(
        host: *mut c_void,
        kind: ZBytes,
        this: *mut c_void,
        vtable: *const ZLoaderVTable,
    ) -> ZResult,
    /// 撤回一条 `register` 或 `register_loader` 返回的注册号。
    pub unregister: unsafe extern "C" fn(host: *mut c_void, registration: u64) -> ZResult,
}

unsafe impl Send for ZHostApi {}
unsafe impl Sync for ZHostApi {}

/// 插件入口描述，由动态库（或静态插件）填写。
#[repr(C)]
pub struct ZPluginEntry {
    /// 本结构的字节数，应填 `core::mem::size_of::<ZPluginEntry>()`。
    pub size: usize,
    /// 插件构建时使用的 ABI 主版本。
    pub abi_major: u16,
    /// 插件构建时使用的 ABI 次版本。
    pub abi_minor: u16,
    /// 对齐填充，必须为 0。
    pub _pad: u32,
    /// 创建实例。`host` 指向的函数表在实例存活期间必须保持有效；返回 [`status`] 码。
    pub create: unsafe extern "C" fn(host: *const ZHostApi, out: *mut ZInstance) -> u32,
}

/// 动态库导出的函数签名（符号名见 [`ENTRY_SYMBOL`]）：`out` 由库填写，返回 [`status`] 码。
pub type EntryFn = unsafe extern "C" fn(out: *mut ZPluginEntry) -> u32;

/// 静态插件的描述（普通 Rust 结构，不是 `repr(C)`）：清单文本加入口。
pub struct StaticPlugin {
    /// 插件清单（`zpf.toml`）的文本内容。
    pub manifest: &'static str,
    /// 插件入口。
    pub entry: ZPluginEntry,
}

/// 字符串列表解码错误。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StrListError {
    /// 列表在 4 字节长度头处被截断。
    Truncated,
    /// 某项声明的长度超过剩余字节数。
    LengthOutOfBounds,
}

/// 字符串列表的无堆分配遍历器。
///
/// 编码格式：每项是 4 字节小端长度加对应字节，依次拼接，空列表为空字节串。
/// 本 crate 不提供编码函数（编码需要堆分配，由 kernel 和 SDK 各自实现）。
///
/// 遇到截断或长度越界时返回一次 `Err`，之后迭代终止。
#[derive(Clone, Debug)]
pub struct StrList<'a> {
    rest: &'a [u8],
}

impl<'a> StrList<'a> {
    /// 从编码后的字节创建遍历器。
    pub fn new(bytes: &'a [u8]) -> Self {
        StrList { rest: bytes }
    }
}

impl<'a> Iterator for StrList<'a> {
    type Item = Result<&'a [u8], StrListError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let Some((head, body)) = self.rest.split_first_chunk::<4>() else {
            self.rest = &[];
            return Some(Err(StrListError::Truncated));
        };
        let len = u32::from_le_bytes(*head) as usize;
        if len > body.len() {
            self.rest = &[];
            return Some(Err(StrListError::LengthOutOfBounds));
        }
        let (item, rest) = body.split_at(len);
        self.rest = rest;
        Some(Ok(item))
    }
}

/// 能力对象句柄的约定，对应 [`ZCall::handles`] 与 [`ZResult::handles`]。
pub mod handle {
    /// 请求里句柄的最高位：置位表示 `borrow`（调用期间借用），否则为 `own`（转移所有权）。
    ///
    /// 句柄编号从 1 递增，最高位永远空闲；应答里的句柄都是 `own`，不允许置位。
    pub const BORROW_FLAG: u64 = 1 << 63;
}

/// 句柄列表解码错误。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandleListError {
    /// 字节数不是 8 的倍数，末尾有不足一个句柄的残余字节。
    Truncated,
}

/// 句柄列表的无堆分配遍历器。
///
/// 编码格式：`u64` 小端数组，每个句柄 8 字节，空列表为空字节串。
/// 条目是 `(编号, 是否 borrow)`：编号已去掉 [`handle::BORROW_FLAG`]，`borrow` 即该位是否置位。
///
/// 字节数不是 8 的倍数时，先正常产出所有完整条目，再返回一次 `Err`，之后迭代终止。
#[derive(Clone, Debug)]
pub struct HandleList<'a> {
    rest: &'a [u8],
}

impl<'a> HandleList<'a> {
    /// 从编码后的字节创建遍历器。
    pub fn new(bytes: &'a [u8]) -> Self {
        HandleList { rest: bytes }
    }

    /// 剩余的完整条目数（不含末尾不足 8 字节的残余）。
    pub fn len(&self) -> usize {
        self.rest.len() / 8
    }

    /// 是否没有剩余的完整条目。
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl<'a> Iterator for HandleList<'a> {
    type Item = Result<(u64, bool), HandleListError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let Some((head, rest)) = self.rest.split_first_chunk::<8>() else {
            self.rest = &[];
            return Some(Err(HandleListError::Truncated));
        };
        self.rest = rest;
        let raw = u64::from_le_bytes(*head);
        Some(Ok((
            raw & !handle::BORROW_FLAG,
            raw & handle::BORROW_FLAG != 0,
        )))
    }
}

/// 版本协商：返回 `Ok(())` 或应当以其拒绝加载的错误消息。
///
/// 检查 `abi_major == ABI_MAJOR` 且 `size >= size_of::<ZPluginEntry>()`。
pub fn check_entry(entry: &ZPluginEntry) -> Result<(), &'static str> {
    if entry.abi_major != ABI_MAJOR {
        return Err("插件 ABI 主版本与内核不一致");
    }
    if entry.size < core::mem::size_of::<ZPluginEntry>() {
        return Err("插件入口结构 ZPluginEntry 的 size 过小");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use core::mem::{align_of, offset_of, size_of};
    use core::sync::atomic::{AtomicUsize, Ordering};
    use std::vec::Vec;

    /// 测试用的计数释放函数：`owner` 指向一个 `AtomicUsize`。
    unsafe extern "C" fn count_release(owner: *mut c_void) {
        let counter = &*(owner as *const AtomicUsize);
        counter.fetch_add(1, Ordering::SeqCst);
    }

    /// 测试用编码 helper：每项 4 字节小端长度加字节。
    fn encode_list(items: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        for item in items {
            out.extend_from_slice(&(item.len() as u32).to_le_bytes());
            out.extend_from_slice(item);
        }
        out
    }

    unsafe extern "C" fn dummy_create(_host: *const ZHostApi, _out: *mut ZInstance) -> u32 {
        status::OK
    }

    fn entry(abi_major: u16, size: usize) -> ZPluginEntry {
        ZPluginEntry {
            size,
            abi_major,
            abi_minor: ABI_MINOR,
            _pad: 0,
            create: dummy_create,
        }
    }

    #[test]
    fn zbytes_空缓冲() {
        let b = ZBytes::EMPTY;
        assert!(b.ptr.is_null());
        assert_eq!(b.len, 0);
        assert!(b.release.is_none());
        assert_eq!(unsafe { b.as_slice() }, b"");
    }

    #[test]
    fn zbytes_借用() {
        let data = b"hello";
        let b = ZBytes::borrowed(data);
        assert_eq!(b.len, 5);
        assert!(b.release.is_none());
        assert!(b.owner.is_null());
        assert_eq!(unsafe { b.as_slice() }, data);

        // 借用空切片同样得到空切片
        let e = ZBytes::borrowed(&[]);
        assert_eq!(unsafe { e.as_slice() }, b"");
    }

    #[test]
    fn zbytes_长度为零时忽略空指针() {
        let b = ZBytes {
            ptr: core::ptr::null(),
            len: 0,
            owner: core::ptr::null_mut(),
            release: None,
        };
        assert_eq!(unsafe { b.as_slice() }, b"");
    }

    #[test]
    fn zbytes_release_幂等只调用一次() {
        let counter = AtomicUsize::new(0);
        let data = b"payload";
        let mut b = ZBytes {
            ptr: data.as_ptr(),
            len: data.len(),
            owner: &counter as *const AtomicUsize as *mut c_void,
            release: Some(count_release),
        };
        unsafe {
            b.release();
            assert_eq!(counter.load(Ordering::SeqCst), 1);
            // 已置空
            assert!(b.ptr.is_null());
            assert_eq!(b.len, 0);
            assert!(b.owner.is_null());
            assert!(b.release.is_none());
            // 重复调用无害
            b.release();
            b.release();
        }
        assert_eq!(counter.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn zbytes_借用时_release_无操作() {
        let data = b"abc";
        let mut b = ZBytes::borrowed(data);
        unsafe { b.release() };
        assert!(b.ptr.is_null());
        assert_eq!(b.len, 0);
    }

    #[test]
    fn strlist_往返() {
        let items: [&[u8]; 4] = [b"k1", b"", b"value-2", "中文".as_bytes()];
        let enc = encode_list(&items);
        let got: Vec<&[u8]> = StrList::new(&enc).map(|r| r.unwrap()).collect();
        assert_eq!(got, items);
    }

    #[test]
    fn strlist_空列表() {
        assert_eq!(StrList::new(&[]).count(), 0);
    }

    #[test]
    fn strlist_头部截断() {
        let mut enc = encode_list(&[b"ab"]);
        enc.extend_from_slice(&[1, 0]); // 第二项只有 2 字节长度头
        let mut it = StrList::new(&enc);
        assert_eq!(it.next(), Some(Ok(&b"ab"[..])));
        assert_eq!(it.next(), Some(Err(StrListError::Truncated)));
        assert_eq!(it.next(), None);
        assert_eq!(it.next(), None);
    }

    #[test]
    fn strlist_长度越界() {
        let mut enc = encode_list(&[b"ab"]);
        enc.extend_from_slice(&10u32.to_le_bytes());
        enc.extend_from_slice(b"xyz"); // 声明 10 字节，只有 3 字节
        let mut it = StrList::new(&enc);
        assert_eq!(it.next(), Some(Ok(&b"ab"[..])));
        assert_eq!(it.next(), Some(Err(StrListError::LengthOutOfBounds)));
        assert_eq!(it.next(), None);

        // 极大的长度值也不会溢出或 panic
        let huge = u32::MAX.to_le_bytes();
        let mut it = StrList::new(&huge);
        assert_eq!(it.next(), Some(Err(StrListError::LengthOutOfBounds)));
        assert_eq!(it.next(), None);
    }

    #[test]
    fn strlist_恰好用尽的末项长度() {
        let enc = encode_list(&[b"abc"]);
        let mut it = StrList::new(&enc);
        assert_eq!(it.next(), Some(Ok(&b"abc"[..])));
        assert_eq!(it.next(), None);
    }

    #[test]
    fn stream_params_往返() {
        let p = ZStreamParams {
            initial_credit: 0x0102_0304,
            max_frame_size: 0x0A0B_0C0D,
        };
        let b = p.to_le_bytes();
        assert_eq!(b, [4, 3, 2, 1, 0x0D, 0x0C, 0x0B, 0x0A]);
        assert_eq!(ZStreamParams::from_le_bytes(&b), Some(p));
    }

    #[test]
    fn stream_params_长度不对返回_none() {
        assert_eq!(ZStreamParams::from_le_bytes(&[]), None);
        assert_eq!(ZStreamParams::from_le_bytes(&[0; 7]), None);
        assert_eq!(ZStreamParams::from_le_bytes(&[0; 9]), None);
    }

    #[test]
    fn zresult_ok() {
        let data = b"reply";
        let r = ZResult::ok(ZBytes::borrowed(data), codec::JSON);
        assert_eq!(r.code, status::OK);
        assert_eq!(r.retryable, 0);
        assert_eq!(r.codec, codec::JSON);
        assert_eq!(r._pad, [0; 2]);
        assert_eq!(unsafe { r.payload.as_slice() }, data);
        assert_eq!(r.details.len, 0);
        assert!(r.details.release.is_none());
        assert_eq!(r.handles.len, 0);
        assert!(r.handles.release.is_none());
    }

    #[test]
    fn zresult_err() {
        let msg = "出错了".as_bytes();
        let r = ZResult::err(status::UNAVAILABLE, true, ZBytes::borrowed(msg));
        assert_eq!(r.code, status::UNAVAILABLE);
        assert_eq!(r.retryable, 1);
        assert_eq!(r.codec, codec::RAW);
        assert_eq!(unsafe { r.payload.as_slice() }, msg);
        assert_eq!(r.details.len, 0);
        assert_eq!(r.handles.len, 0);

        let r = ZResult::err(status::INTERNAL, false, ZBytes::EMPTY);
        assert_eq!(r.retryable, 0);
    }

    #[test]
    fn check_entry_接受合法入口() {
        assert_eq!(
            check_entry(&entry(ABI_MAJOR, size_of::<ZPluginEntry>())),
            Ok(())
        );
        // size 更大（未来次版本追加字段）也接受
        assert_eq!(
            check_entry(&entry(ABI_MAJOR, size_of::<ZPluginEntry>() + 16)),
            Ok(())
        );
    }

    #[test]
    fn check_entry_拒绝主版本不一致() {
        let e = entry(ABI_MAJOR + 1, size_of::<ZPluginEntry>());
        assert!(check_entry(&e).unwrap_err().contains("主版本"));
        let e = entry(0, size_of::<ZPluginEntry>());
        assert!(check_entry(&e).is_err());
    }

    #[test]
    fn check_entry_拒绝_size_过小() {
        let e = entry(ABI_MAJOR, size_of::<ZPluginEntry>() - 1);
        assert!(check_entry(&e).unwrap_err().contains("size"));
        let e = entry(ABI_MAJOR, 0);
        assert!(check_entry(&e).is_err());
    }

    #[test]
    fn 常量与符号名() {
        assert_eq!(ENTRY_SYMBOL, b"zpf_plugin_entry_v1\0");
        assert_eq!(status::OK, 0);
        assert_eq!(status::INTERNAL, 10);
        assert_eq!(grant_outcome::APPLIED, 0);
        assert_eq!(grant_outcome::RESTART_REQUIRED, 1);
        assert_eq!(codec::RAW, 2);
        assert_eq!(frame_kind::ERROR, 2);
        assert_eq!(ABI_MAJOR, 1);
        assert_eq!(ABI_MINOR, 3);
        assert_eq!(handle::BORROW_FLAG, 1 << 63);
    }

    /// 编码 helper：每个句柄 8 字节小端。
    fn encode_handles(items: &[u64]) -> Vec<u8> {
        items.iter().flat_map(|h| h.to_le_bytes()).collect()
    }

    #[test]
    fn handlelist_往返并区分_own_与_borrow() {
        let items = [1u64, 7 | handle::BORROW_FLAG, 42, handle::BORROW_FLAG | 1];
        let enc = encode_handles(&items);
        let got: Vec<(u64, bool)> = HandleList::new(&enc).map(|r| r.unwrap()).collect();
        assert_eq!(got, [(1, false), (7, true), (42, false), (1, true)]);
        assert_eq!(HandleList::new(&enc).len(), 4);
    }

    #[test]
    fn handlelist_空列表() {
        assert_eq!(HandleList::new(&[]).count(), 0);
        assert_eq!(HandleList::new(&[]).len(), 0);
    }

    #[test]
    fn handlelist_长度不是_8_的倍数时报一次错后终止() {
        let mut enc = encode_handles(&[5, 6]);
        enc.extend_from_slice(&[1, 2, 3]);
        let mut it = HandleList::new(&enc);
        assert_eq!(it.next(), Some(Ok((5, false))));
        assert_eq!(it.next(), Some(Ok((6, false))));
        assert_eq!(it.next(), Some(Err(HandleListError::Truncated)));
        assert_eq!(it.next(), None);
        assert_eq!(it.next(), None);

        // 整体不足 8 字节
        let mut it = HandleList::new(&[1, 2, 3]);
        assert_eq!(it.next(), Some(Err(HandleListError::Truncated)));
        assert_eq!(it.next(), None);
    }

    /// 锁定 64 位平台上每个 `repr(C)` 结构体的布局，防止无意改动 ABI。
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn 布局锁定_64位() {
        // ZBytes: ptr + len + owner + release
        assert_eq!(size_of::<ZBytes>(), 32);
        assert_eq!(align_of::<ZBytes>(), 8);
        assert_eq!(offset_of!(ZBytes, ptr), 0);
        assert_eq!(offset_of!(ZBytes, len), 8);
        assert_eq!(offset_of!(ZBytes, owner), 16);
        assert_eq!(offset_of!(ZBytes, release), 24);

        // ZResult: code(4) retryable(1) codec(1) pad(2) payload(32) details(32) handles(32)
        assert_eq!(size_of::<ZResult>(), 104);
        assert_eq!(align_of::<ZResult>(), 8);
        assert_eq!(offset_of!(ZResult, code), 0);
        assert_eq!(offset_of!(ZResult, retryable), 4);
        assert_eq!(offset_of!(ZResult, codec), 5);
        assert_eq!(offset_of!(ZResult, _pad), 6);
        assert_eq!(offset_of!(ZResult, payload), 8);
        assert_eq!(offset_of!(ZResult, details), 40);
        assert_eq!(offset_of!(ZResult, handles), 72);

        // ZCompletion: ctx + complete
        assert_eq!(size_of::<ZCompletion>(), 16);
        assert_eq!(align_of::<ZCompletion>(), 8);

        // ZCall
        assert_eq!(size_of::<ZCall>(), 256);
        assert_eq!(align_of::<ZCall>(), 8);
        assert_eq!(offset_of!(ZCall, call_id), 0);
        assert_eq!(offset_of!(ZCall, method), 8);
        assert_eq!(offset_of!(ZCall, payload), 40);
        assert_eq!(offset_of!(ZCall, codec), 72);
        assert_eq!(offset_of!(ZCall, caller), 80);
        assert_eq!(offset_of!(ZCall, origin), 112);
        assert_eq!(offset_of!(ZCall, traceparent), 144);
        assert_eq!(offset_of!(ZCall, headers), 176);
        assert_eq!(offset_of!(ZCall, handles), 208);
        assert_eq!(offset_of!(ZCall, deadline_ms), 240);
        assert_eq!(offset_of!(ZCall, object_id), 248);

        // ZFrame: kind(4) code(4) retryable(1) pad(7) data(32)
        assert_eq!(size_of::<ZFrame>(), 48);
        assert_eq!(align_of::<ZFrame>(), 8);
        assert_eq!(offset_of!(ZFrame, kind), 0);
        assert_eq!(offset_of!(ZFrame, code), 4);
        assert_eq!(offset_of!(ZFrame, retryable), 8);
        assert_eq!(offset_of!(ZFrame, data), 16);

        // ZStreamParams
        assert_eq!(size_of::<ZStreamParams>(), 8);
        assert_eq!(align_of::<ZStreamParams>(), 4);

        // ZInstanceVTable: size + 9 个必填函数指针 + update_grants 可选函数指针（ABI 1.3）
        assert_eq!(ZInstanceVTable::MIN_SIZE, 80);
        assert_eq!(size_of::<ZInstanceVTable>(), 88);
        assert_eq!(align_of::<ZInstanceVTable>(), 8);
        assert_eq!(offset_of!(ZInstanceVTable, size), 0);
        assert_eq!(offset_of!(ZInstanceVTable, init), 8);
        assert_eq!(offset_of!(ZInstanceVTable, destroy), 72);
        assert_eq!(offset_of!(ZInstanceVTable, update_grants), 80);

        // ZInstance: this + vtable
        assert_eq!(size_of::<ZInstance>(), 16);
        assert_eq!(align_of::<ZInstance>(), 8);

        // ZLoaderVTable: size + load
        assert_eq!(size_of::<ZLoaderVTable>(), 16);
        assert_eq!(align_of::<ZLoaderVTable>(), 8);
        assert_eq!(offset_of!(ZLoaderVTable, size), 0);
        assert_eq!(offset_of!(ZLoaderVTable, load), 8);

        // ZLoadRequest: size + host + 4×ZBytes + upgrade/restart/pad + max_restarts
        assert_eq!(size_of::<ZLoadRequest>(), 152);
        assert_eq!(align_of::<ZLoadRequest>(), 8);
        assert_eq!(offset_of!(ZLoadRequest, size), 0);
        assert_eq!(offset_of!(ZLoadRequest, host), 8);
        assert_eq!(offset_of!(ZLoadRequest, path), 16);
        assert_eq!(offset_of!(ZLoadRequest, config), 48);
        assert_eq!(offset_of!(ZLoadRequest, permissions), 80);
        assert_eq!(offset_of!(ZLoadRequest, options), 112);
        assert_eq!(offset_of!(ZLoadRequest, upgrade), 144);
        assert_eq!(offset_of!(ZLoadRequest, restart), 145);
        assert_eq!(offset_of!(ZLoadRequest, _pad), 146);
        assert_eq!(offset_of!(ZLoadRequest, max_restarts), 148);

        // ZHostApi: size + host + plugin_id(32) + worker_threads(4) + pad(4) + 13 个函数指针
        assert_eq!(size_of::<ZHostApi>(), 160);
        assert_eq!(align_of::<ZHostApi>(), 8);
        assert_eq!(offset_of!(ZHostApi, host), 8);
        assert_eq!(offset_of!(ZHostApi, plugin_id), 16);
        assert_eq!(offset_of!(ZHostApi, worker_threads), 48);
        assert_eq!(offset_of!(ZHostApi, register), 56);
        assert_eq!(offset_of!(ZHostApi, register_anonymous), 64);
        assert_eq!(offset_of!(ZHostApi, log), 136);
        assert_eq!(ABI_MINOR, 3);
        assert_eq!(
            offset_of!(ZHostApi, register_loader),
            offset_of!(ZHostApi, log) + size_of::<usize>()
        );
        assert_eq!(
            offset_of!(ZHostApi, unregister),
            offset_of!(ZHostApi, log) + 2 * size_of::<usize>()
        );

        // ZPluginEntry: size + major(2) minor(2) pad(4) + create
        assert_eq!(size_of::<ZPluginEntry>(), 24);
        assert_eq!(align_of::<ZPluginEntry>(), 8);
        assert_eq!(offset_of!(ZPluginEntry, abi_major), 8);
        assert_eq!(offset_of!(ZPluginEntry, abi_minor), 10);
        assert_eq!(offset_of!(ZPluginEntry, create), 16);
    }

    #[test]
    fn vtable_read_compat_兼容旧版_80字节与新版_88字节() {
        unsafe extern "C" fn stub_init(_: *mut c_void, mut c: ZBytes, done: ZCompletion) {
            c.release();
            (done.complete)(done.ctx, ZResult::ok(ZBytes::EMPTY, codec::RAW));
        }
        unsafe extern "C" fn stub_step(_: *mut c_void, done: ZCompletion) {
            (done.complete)(done.ctx, ZResult::ok(ZBytes::EMPTY, codec::RAW));
        }
        unsafe extern "C" fn stub_invoke(_: *mut c_void, _: ZCall, done: ZCompletion) {
            (done.complete)(done.ctx, ZResult::ok(ZBytes::EMPTY, codec::RAW));
        }
        unsafe extern "C" fn stub_cancel(_: *mut c_void, _: u64) {}
        unsafe extern "C" fn stub_open(
            _: *mut c_void,
            _: ZCall,
            _: u64,
            _: ZStreamParams,
            done: ZCompletion,
        ) {
            (done.complete)(done.ctx, ZResult::ok(ZBytes::EMPTY, codec::RAW));
        }
        unsafe extern "C" fn stub_frame(_: *mut c_void, _: u64, mut f: ZFrame) {
            f.data.release();
        }
        unsafe extern "C" fn stub_grant(_: *mut c_void, _: u64, _: u32) {}
        unsafe extern "C" fn stub_destroy(_: *mut c_void) {}
        unsafe extern "C" fn stub_update_grants(_: *mut c_void, mut g: ZBytes) -> u32 {
            g.release();
            grant_outcome::RESTART_REQUIRED
        }

        // 模拟 ABI 1.1 / 1.2 编译的仅 80 字节结构体（不含 update_grants 内存）
        #[repr(C)]
        struct LegacyVTableV1_2 {
            size: usize,
            init: unsafe extern "C" fn(*mut c_void, ZBytes, ZCompletion),
            start: unsafe extern "C" fn(*mut c_void, ZCompletion),
            stop: unsafe extern "C" fn(*mut c_void, ZCompletion),
            invoke: unsafe extern "C" fn(*mut c_void, ZCall, ZCompletion),
            cancel: unsafe extern "C" fn(*mut c_void, u64),
            stream_open: unsafe extern "C" fn(*mut c_void, ZCall, u64, ZStreamParams, ZCompletion),
            stream_frame: unsafe extern "C" fn(*mut c_void, u64, ZFrame),
            stream_grant: unsafe extern "C" fn(*mut c_void, u64, u32),
            destroy: unsafe extern "C" fn(*mut c_void),
        }

        let legacy = LegacyVTableV1_2 {
            size: size_of::<LegacyVTableV1_2>(),
            init: stub_init,
            start: stub_step,
            stop: stub_step,
            invoke: stub_invoke,
            cancel: stub_cancel,
            stream_open: stub_open,
            stream_frame: stub_frame,
            stream_grant: stub_grant,
            destroy: stub_destroy,
        };
        assert_eq!(size_of::<LegacyVTableV1_2>(), ZInstanceVTable::MIN_SIZE);
        let compat =
            unsafe { ZInstanceVTable::read_compat((&legacy as *const LegacyVTableV1_2).cast()) }
                .expect("应兼容 ABI 1.2 的 80 字节函数表");
        assert!(compat.update_grants.is_none());

        let too_small = LegacyVTableV1_2 {
            size: ZInstanceVTable::MIN_SIZE - 1,
            ..legacy
        };
        assert_eq!(
            unsafe {
                ZInstanceVTable::read_compat((&too_small as *const LegacyVTableV1_2).cast()).err()
            },
            Some(ZInstanceVTable::MIN_SIZE - 1)
        );

        let full = ZInstanceVTable {
            size: size_of::<ZInstanceVTable>(),
            init: stub_init,
            start: stub_step,
            stop: stub_step,
            invoke: stub_invoke,
            cancel: stub_cancel,
            stream_open: stub_open,
            stream_frame: stub_frame,
            stream_grant: stub_grant,
            destroy: stub_destroy,
            update_grants: Some(stub_update_grants),
        };
        let loaded = unsafe { ZInstanceVTable::read_compat(&full) }.unwrap();
        assert!(loaded.update_grants.is_some());
    }
}
