# M1 计划 C：ABI、SDK、native 加载与 CLI

对应 spec：`docs/superpowers/specs/2026-10-11-m1-内核最小闭环-design.md` 第 3、5、6、7、9 节。
前置：计划 A、B 已完成（分支 `feat/m1-kernel`）。遗留事项见 `2026-10-11-m1-遗留事项.md`。

## 0. 约定（所有任务通用）

- commit message、文档、注释一律使用中文。
- 每个任务结束前必须通过：`cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`。
- 依赖只从 crates.io 拉取。不得引入联网、监听端口的代码。
- 先写失败的测试，再实现。每个任务独立提交（可以多个提交），不要改动与任务无关的文件。
- `zpf-kernel` 内核核心（`registry`、`router`、`slot`、`kernel` 等）不得依赖 `zpf-abi` 的类型；C ABI 类型只出现在 `native`、`boot` 两个新模块里。
- 插件侧（`zpf-sdk`）**不依赖** `zpf-kernel`。两边靠 `zpf-abi` 通信，各自有自己的 `ErrorCode`、`Codec` 等类型，数值与 `zpf-kernel` 的 `ErrorCode` 一致。

## 1. ABI 定义（`zpf-abi`，`#![no_std]`，只依赖 `core`）

与 03 章 2.2 节的示意相比有四处调整，C7 任务会把它们同步回设计文档：

1. 调用、帧按**值**传递并转移所有权（异步完成后插件仍然要用载荷，借用指针不安全）；
2. 流使用统一的 `sid`，内核分配偶数，插件分配奇数，两个方向都走同一组 `stream_frame` / `stream_grant`；
3. `ZHostApi.invoke` / `open_stream` 一律通过 `ZCompletion` 完成，即使是同步拒绝也通过 `done` 返回错误（可能在函数返回前就被调用）；
4. 去掉 `export_state` / `import_state`（M5 再追加，靠 `size` 字段兼容）。

```rust
#![no_std]
use core::ffi::c_void;

pub const ABI_MAJOR: u16 = 1;
pub const ABI_MINOR: u16 = 0;
/// 动态库必须导出的唯一符号（以 NUL 结尾，便于传给 dlsym）
pub const ENTRY_SYMBOL: &[u8] = b"zpf_plugin_entry_v1\0";

/// 状态码，与 `zpf-kernel` 的 `ErrorCode` 数值一致；0 表示成功。
pub mod status {
    pub const OK: u32 = 0;
    pub const NOT_FOUND: u32 = 1;
    pub const UNAVAILABLE: u32 = 2;
    pub const PERMISSION_DENIED: u32 = 3;
    pub const INVALID_ARGUMENT: u32 = 4;
    pub const INCOMPATIBLE: u32 = 5;
    pub const DEADLINE_EXCEEDED: u32 = 6;
    pub const CANCELLED: u32 = 7;
    pub const RESOURCE_EXHAUSTED: u32 = 8;
    pub const PLUGIN_FAULT: u32 = 9;
    pub const INTERNAL: u32 = 10;
}

pub mod codec {
    pub const CBOR: u8 = 0;
    pub const JSON: u8 = 1;
    pub const RAW: u8 = 2;
}

pub mod frame_kind {
    pub const DATA: u32 = 0;
    pub const END: u32 = 1;
    /// `ZFrame.code`、`retryable` 与 `data`（UTF-8 消息）描述错误；错误帧终止整条流
    pub const ERROR: u32 = 2;
}

/// 跨边界字节缓冲。**按值传递即转移所有权**：接收方用完后必须调用 `release`（如果有）恰好一次。
/// `release == None` 表示借用，只在本次函数调用期间有效，接收方需要保留就必须复制。
#[repr(C)]
pub struct ZBytes {
    pub ptr: *const u8,
    pub len: usize,
    pub owner: *mut c_void,
    pub release: Option<unsafe extern "C" fn(owner: *mut c_void)>,
}
// 所有权转移语义保证只有一个持有者，可以跨线程移动
unsafe impl Send for ZBytes {}

impl ZBytes {
    pub const EMPTY: ZBytes = ZBytes { ptr: core::ptr::null(), len: 0, owner: core::ptr::null_mut(), release: None };
    /// 借用一段字节（`release = None`）。调用方保证切片在被调用函数返回前有效。
    pub fn borrowed(s: &[u8]) -> ZBytes;
    /// 视为切片。`len == 0` 时返回空切片（即使 `ptr` 为空）。
    pub unsafe fn as_slice<'a>(&self) -> &'a [u8];
    /// 调用 `release`（如果有）并把自己置空；重复调用无害。
    pub unsafe fn release(&mut self);
}

/// 一次调用的结果，用于所有同步返回和 `ZCompletion`。`code == 0` 成功。
#[repr(C)]
pub struct ZResult {
    pub code: u32,
    pub retryable: u8,
    pub codec: u8,
    pub _pad: [u8; 2],
    /// 成功：应答载荷（或各函数约定的返回值）；失败：UTF-8 错误消息
    pub payload: ZBytes,
    /// 失败时可选的附加信息（M2 之前总是空）
    pub details: ZBytes,
}
// 提供 ZResult::ok(payload, codec) / ZResult::err(code, retryable, message: ZBytes)

/// 异步完成回调：**必须恰好调用一次**，可以在任意线程调用，调用时转移 `ctx` 的所有权。
#[repr(C)]
pub struct ZCompletion {
    pub ctx: *mut c_void,
    pub complete: unsafe extern "C" fn(ctx: *mut c_void, result: ZResult),
}
unsafe impl Send for ZCompletion {}

/// 调用请求。内核 -> 插件（`invoke`、`stream_open`）与插件 -> 内核（`ZHostApi.invoke`、`open_stream`）共用。
/// 插件发起时 `caller` 被内核忽略，`origin` 填入口调用的链（SDK 自动处理）。
#[repr(C)]
pub struct ZCall {
    /// 在发起方范围内唯一，用于 `cancel`
    pub call_id: u64,
    pub method: ZBytes,       // UTF-8
    pub payload: ZBytes,
    pub codec: u8,
    pub _pad: [u8; 7],
    pub caller: ZBytes,       // UTF-8，`PluginId` 的 Display 形式；没有则为空
    pub origin: ZBytes,       // 字符串列表；每个插件占连续三项：名称、版本、发布者完整指纹（Display 形式只有短指纹，无法还原）
    pub traceparent: ZBytes,  // UTF-8；为空表示没有（发起时由内核生成）
    pub headers: ZBytes,      // 字符串列表：k1, v1, k2, v2, ...
    /// 剩余毫秒数；0 表示没有 deadline
    pub deadline_ms: u64,
}

#[repr(C)]
pub struct ZFrame {
    pub kind: u32,            // frame_kind::*
    pub code: u32,            // 仅 ERROR 使用
    pub retryable: u8,
    pub _pad: [u8; 7],
    pub data: ZBytes,
}

/// 流参数，两个方向相同。
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZStreamParams {
    pub initial_credit: u32,
    pub max_frame_size: u32,
}
// 提供 to_le_bytes() -> [u8; 8] 与 from_le_bytes(&[u8]) -> Option<Self>，用于 `open_stream` 的完成结果

#[repr(C)]
pub struct ZInstanceVTable {
    /// 本结构的字节数；读取新增字段前先检查
    pub size: usize,
    pub init: unsafe extern "C" fn(this: *mut c_void, config: ZBytes, done: ZCompletion),
    pub start: unsafe extern "C" fn(this: *mut c_void, done: ZCompletion),
    pub stop: unsafe extern "C" fn(this: *mut c_void, done: ZCompletion),
    pub invoke: unsafe extern "C" fn(this: *mut c_void, call: ZCall, done: ZCompletion),
    /// 取消一个进行中的 `invoke`。被取消的调用仍然必须调用 `done`（以 `CANCELLED` 完成）
    pub cancel: unsafe extern "C" fn(this: *mut c_void, call_id: u64),
    /// 插件作为提供者收到一条新流；`done` 成功表示插件接受了这条流
    pub stream_open: unsafe extern "C" fn(this: *mut c_void, call: ZCall, sid: u64, params: ZStreamParams, done: ZCompletion),
    pub stream_frame: unsafe extern "C" fn(this: *mut c_void, sid: u64, frame: ZFrame),
    pub stream_grant: unsafe extern "C" fn(this: *mut c_void, sid: u64, credit: u32),
    pub destroy: unsafe extern "C" fn(this: *mut c_void),
}

#[repr(C)]
pub struct ZInstance {
    pub this: *mut c_void,
    pub vtable: *const ZInstanceVTable,
}
unsafe impl Send for ZInstance {}
unsafe impl Sync for ZInstance {}

/// 内核提供给插件的反向函数表，每个实例一份，实例身份绑在 `host` 里。
/// 同步函数返回 `ZResult`；异步函数通过 `done` 完成。**字符串参数是借用的**（`release == None`）。
#[repr(C)]
pub struct ZHostApi {
    pub size: usize,
    pub host: *mut c_void,
    /// 插件标识，UTF-8，借用，在函数表存活期间有效
    pub plugin_id: ZBytes,
    /// `[runtime.native] worker_threads`，0 表示用 SDK 默认值
    pub worker_threads: u32,
    pub _pad: u32,
    /// 注册能力。`attrs` 是字符串列表 k1, v1, ...；成功时 payload 是 8 字节小端的注册号
    pub register: unsafe extern "C" fn(host: *mut c_void, interface: ZBytes, attrs: ZBytes) -> ZResult,
    /// M1 占位：总是返回 `UNAVAILABLE`
    pub register_anonymous: unsafe extern "C" fn(host: *mut c_void) -> ZResult,
    /// `mode`：0 = rebindable，1 = sticky。成功时 payload 是 8 字节小端的句柄
    pub lookup_one: unsafe extern "C" fn(host: *mut c_void, req: ZBytes, selector: ZBytes, mode: u8) -> ZResult,
    /// M1：返回当前成员的 sticky 句柄快照，payload 是若干个 8 字节小端句柄；不支持 watch（M2）
    pub lookup_all: unsafe extern "C" fn(host: *mut c_void, req: ZBytes, selector: ZBytes) -> ZResult,
    pub invoke: unsafe extern "C" fn(host: *mut c_void, handle: u64, call: ZCall, done: ZCompletion),
    /// 取消一个插件发起的、尚未完成的 `invoke` / `open_stream`（按 `call_id`）
    pub cancel: unsafe extern "C" fn(host: *mut c_void, call_id: u64),
    /// `sid` 由插件分配（奇数）。`done` 成功时 payload 是 `ZStreamParams` 的 8 字节小端形式
    pub open_stream: unsafe extern "C" fn(host: *mut c_void, handle: u64, call: ZCall, sid: u64, done: ZCompletion),
    pub stream_frame: unsafe extern "C" fn(host: *mut c_void, sid: u64, frame: ZFrame),
    pub stream_grant: unsafe extern "C" fn(host: *mut c_void, sid: u64, credit: u32),
    pub release_handle: unsafe extern "C" fn(host: *mut c_void, handle: u64) -> ZResult,
    /// `level`：0 trace、1 debug、2 info、3 warn、4 error；`message` 借用
    pub log: unsafe extern "C" fn(host: *mut c_void, level: u32, message: ZBytes),
}
unsafe impl Send for ZHostApi {}
unsafe impl Sync for ZHostApi {}

#[repr(C)]
pub struct ZPluginEntry {
    pub size: usize,
    pub abi_major: u16,
    pub abi_minor: u16,
    pub _pad: u32,
    /// `host` 指向的函数表在实例存活期间必须保持有效
    pub create: unsafe extern "C" fn(host: *const ZHostApi, out: *mut ZInstance) -> u32,
}

/// 动态库导出的函数签名：`out` 由库填写，返回 `status::*`。
pub type EntryFn = unsafe extern "C" fn(out: *mut ZPluginEntry) -> u32;

/// 静态插件的描述（普通 Rust 结构，不是 repr(C)）：清单文本加入口。
pub struct StaticPlugin {
    pub manifest: &'static str,
    pub entry: ZPluginEntry,
}

/// 字符串列表编码：每项是 4 字节小端长度加字节。无堆分配的遍历器：
pub struct StrList<'a> { /* ... */ }
impl<'a> StrList<'a> {
    pub fn new(bytes: &'a [u8]) -> Self;
}
impl<'a> Iterator for StrList<'a> { type Item = Result<&'a [u8], StrListError>; /* 截断/越界返回 Err 并终止 */ }

/// 版本协商：返回 `Ok(())` 或应当以其拒绝加载的错误消息。
pub fn check_entry(entry: &ZPluginEntry) -> Result<(), &'static str>;
```

`ZPluginEntry` 里的 `size` 应填 `core::mem::size_of::<ZPluginEntry>()`；`check_entry` 检查 `abi_major == ABI_MAJOR` 且 `size >= 本版本最小尺寸`。

## 2. 协议规则

### 2.1 调用与取消

- 内核 -> 插件：`NativeInstance::invoke` 分配 `call_id`，登记完成回调，调用 `vtable.invoke`。丢弃 `invoke` 的 Future 时，若尚未完成，调用 `vtable.cancel(call_id)` 并注销完成回调；之后插件的 `done` 被当作重复完成忽略（`tracing::debug`）。
- 完成回调的 `ctx` **不是指针**，而是内核全局表里的键（`usize`）。回调查表取出发送端，查不到（重复完成、已取消）就忽略并 `tracing::warn!`。这样插件重复调用 `done` 不会造成释放后使用。
- 插件 -> 内核：`ZHostApi.invoke` 在宿主运行时里 spawn 一个任务，`select!` 在 `router.invoke` 与取消令牌之间；`ZHostApi.cancel(call_id)` 触发令牌，任务以 `CANCELLED` 完成 `done`。`done` 总是被恰好调用一次。
- 下游 `PluginFault` 不原样交给调用方插件：`ZHostApi.invoke` / `open_stream` 的完成结果里，错误码 `PLUGIN_FAULT` 转成 `UNAVAILABLE`（可重试），消息前缀“下游插件故障: ”。这是遗留事项 I-4 的落实：只有插件自己的 `catch_unwind` 边界和 `NativeInstance` 观察到的 `done(PLUGIN_FAULT)` 才是权威故障。
- panic 隔离：SDK 里每个 `extern "C"` 入口 `catch_unwind`；异步任务用 `catch_unwind` 包裹；panic 都以 `PLUGIN_FAULT` 完成。

### 2.2 流

- `sid`：内核分配偶数（2、4、6…，从 2 开始），插件分配奇数（1、3、5…），按实例各自计数。
- 内核作为消费者、插件作为提供者：`NativeInstance::open_stream(call, end)` 分配偶数 `sid`，`vtable.stream_open(call, sid, params, done)`，`done` 成功后 `open_stream` 才返回 `Ok`；失败则返回错误（丢弃 `end` 会让对端得到中止）。
- 插件作为消费者：`ZHostApi.open_stream` 调用路由的 `open_stream`，成功后以 `done(payload = params)` 完成，随后双向帧收发。
- **桥接任务**（`bridge_stream`，两种方向共用）：对一个内核侧 `StreamEnd { tx, rx }` 和 `sid` 启动两个任务：
  - A：循环 `rx.recv()`，转成 `ZFrame` 调 `vtable.stream_frame(sid, frame)`；收到 `End` 或 `Error` 帧后转发并结束 A。
  - B：从该流的无界通道取插件通过 `ZHostApi.stream_frame` 送来的帧，`tx.send(frame).await`（可能因消费者额度阻塞），**发送成功后**对数据帧调用 `vtable.stream_grant(sid, 1)`，把额度还给插件。收到 `End` / `Error` 帧转发后结束 B。
  - `ZHostApi.stream_grant(sid, n)` -> 对应 `rx.grant(n)`（需要 `FrameReceiver` 提供可克隆的额度句柄，见 C2）。
  - 插件的初始发送额度等于 `params.initial_credit`，所以内核侧排队的待发送帧最多 `initial_credit` 个。
  - 帧超过 `max_frame_size`：B 以 `INVALID_ARGUMENT` 错误帧终止这条流，并向插件发一个错误帧。
  - 两端都结束后从流表移除。实例销毁时，流表里剩下的流全部以 `CANCELLED` 终止。
- SDK 一侧：`StreamReceiver::recv()` 取出一帧后调用 `host.stream_grant(sid, 1)`；`StreamSender::send` 先在本地信号量上取额度（初始 `params.initial_credit`，`vtable.stream_grant` 增加），再调 `host.stream_frame`。提供者处理函数返回时，若还没有发送 `End`/`Error`，SDK 自动补发（`Ok` -> `End`，`Err(e)` -> `Error(e)`）。

### 2.3 实例、运行时与生命期

- `NativeFactory::create(host: HostCtx)`：构造 `HostState`（含 `HostCtx`、`tokio::runtime::Handle::current()`、出站调用令牌表、流表、`closed` 标志）和 `Box<ZHostApi>`，把 `Arc<HostState>` 用 `Arc::into_raw` 放进 `host` 指针，调用 `entry.create` 得到 `ZInstance`。
- `NativeInstance` 的 `Drop`：先置 `closed`、取消全部出站调用和流，再 `vtable.destroy(this)`，最后回收 `Arc<HostState>` 和 `Box<ZHostApi>`。动态库本身**永不 dlclose**（M1 只做逻辑卸载）。
- SDK 的运行时：`create` 里若 `Handle::try_current()` 成功（静态链接且与宿主共享同一份 tokio），复用宿主运行时；否则按 `ZHostApi.worker_threads`（0 -> 2）创建独立的多线程运行时，`destroy` 时 `shutdown_timeout(2s)`。
- 生命周期回调由内核串行调用，`invoke` 可并发。`init` 之前的 `invoke` 返回 `UNAVAILABLE`。

## 3. 任务

每个任务一个子代理，顺序执行，主线程在每个任务后复核（运行三项检查、浏览 diff）。

### C1：`zpf-abi` crate

- 创建 `crates/zpf-abi`，`#![no_std]`，按第 1 节实现全部类型与辅助函数。加入工作区。
- 测试（`cfg(test)` 下用 `std`）：`ZBytes` 借用/空/`release` 幂等；`StrList` 往返、空列表、截断与越界；`ZStreamParams` 往返；`ZResult::ok/err`；`check_entry` 的主版本不一致、`size` 过小；`size_of`/`align_of` 断言锁定布局（防止无意修改）。
- 验收：`cargo test -p zpf-abi`，`cargo build -p zpf-abi --no-default-features`（确认不依赖 `std`）。

### C2：`zpf-kernel::native`（`NativeInstance` 与 `ZHostApi` 的内核实现）

- `zpf-kernel` 依赖 `zpf-abi`。新增 `src/native/` 模块：`instance.rs`（`NativeInstance`）、`host_api.rs`（`HostState` 与 `extern "C"` 函数）、`completion.rs`（全局完成表）、`stream_bridge.rs`、`factory.rs`（`NativeFactory::new(entry: ZPluginEntry, keepalive: Option<Arc<dyn Any + Send + Sync>>)` 实现 `PluginFactory`）。
- `stream.rs` 增加 `FrameReceiver::credit_handle() -> CreditHandle`（可克隆，`grant(n)` 与 `FrameReceiver::grant` 同样饱和）。
- 严格按第 2 节实现，包括 I-4 的错误码转换。`ZHostApi` 的 `register_anonymous` 返回 `UNAVAILABLE`。
- 测试**不使用 SDK**：在 `zpf-kernel` 的测试里手写一个 `extern "C"` 假插件（`src/native/testing.rs`，`cfg(test)`），用线程模拟异步完成。覆盖：
  1. `init/start/stop` 成功与失败；2. 一元调用往返，载荷与元数据（`caller`、`origin`、`traceparent`、`headers`、`deadline_ms`）正确；
  3. 丢弃 `invoke` 的 Future 后假插件收到 `cancel`；4. 插件重复调用 `done` 被忽略；
  5. `done(PLUGIN_FAULT)` 变成 `ZpfError(PluginFault)`；6. 流：内核为消费者，提供者发 N 帧再 `End`，背压生效（额度用完后假插件的发送被 `stream_grant` 门控）；
  7. 流：插件作为消费者，通过 `ZHostApi.open_stream`；8. `ZHostApi.invoke` 调另一个插件，下游 `PluginFault` 被转成 `UNAVAILABLE`；
  9. `ZHostApi.cancel` 取消出站调用，`done` 以 `CANCELLED` 完成；10. 实例 `Drop` 调用 `destroy` 且不 panic，带未完成流时也如此。
- 验收：以上全部通过，且通过三项检查。

### C3：`zpf-sdk`

- 创建 `crates/zpf-sdk`（依赖 `zpf-abi`、`tokio`、`bytes`、`futures-util`、`tracing` 可选）。**不依赖 `zpf-kernel`**。
- 公开类型：`ErrorCode`、`Error`、`Result`、`Codec`、`Call`、`Reply`、`Metadata`、`ServiceRef`、`BindMode`、`Frame`、`StreamEnd`/`StreamSender`/`StreamReceiver`、`InvokeOpts`、`HostContext`、`trait Plugin`。
- `trait Plugin: Send + Sync + Sized + 'static`：`async fn init(ctx: &HostContext) -> Result<Self>`、`async fn start(&self)`、`async fn stop(&self)`（默认 `Ok`）、`async fn invoke(&self, call: Call) -> Result<Reply>`、`async fn open_stream(&self, call: Call, end: StreamEnd) -> Result<()>`（默认 `InvalidArgument`“方法不存在”）。
- `HostContext`（可克隆）：`plugin_id()`、`config() -> &Bytes`、`register`、`lookup_one`、`lookup_all`、`invoke`、`open_stream`、`release`、`log`。入站调用的 `origin`、`traceparent` 和 `deadline` 通过 `tokio::task_local!` 在处理函数的 Future 里传播，`ctx.invoke` 自动带上（`origin` 是入站链，不含自己）；在处理函数之外调用则没有。
- 导出辅助：`pub fn static_plugin<P: Plugin>(manifest: &'static str) -> StaticPlugin`、`pub unsafe extern "C" fn entry_v1::<P>(out) -> u32`（泛型函数，供宏取地址），以及所有 `extern "C"` 入口（`create`、`init`…`destroy`）的泛型实现，按第 2 节：完成守卫（Drop 以 `INTERNAL` 兜底）、`catch_unwind`、调用表（`call_id` -> `AbortHandle`）、流表。
- 测试：用 `zpf-abi` 手写的“假内核”（`cfg(test)`，在测试里实现 `ZHostApi` 与完成回调）驱动一个测试插件，覆盖：生命周期；一元调用；`cancel` 中止处理函数且 `done` 以 `CANCELLED` 完成；`init` 之前 `invoke` 得到 `UNAVAILABLE`；处理函数 panic -> `PLUGIN_FAULT` 且后续调用仍然可用；漏调完成的兜底；流的双向收发与额度；`ctx.invoke` 带上入站 `origin`；运行时选择（在宿主运行时里创建 -> 复用；在没有运行时的线程里创建 -> 自建）。
- 验收：`cargo test -p zpf-sdk` 与三项检查。

### C4：`zpf-sdk-macros`

- 创建 `crates/zpf-sdk-macros`（`proc-macro = true`，依赖 `syn`、`quote`、`proc-macro2`）。`zpf-sdk` 重新导出 `zpf_plugin`，并加入 `prelude`。
- `#[zpf_plugin]` 或 `#[zpf_plugin(manifest = "path/to/zpf.toml")]`，标注在 `impl Plugin for X` 上：原样保留 `impl`，并生成
  - `pub static PLUGIN: ::zpf_sdk::StaticPlugin = ::zpf_sdk::static_plugin::<X>(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/", <manifest 路径，默认 "zpf.toml">)));`
  - `#[cfg(feature = "zpf_export")] #[no_mangle] pub unsafe extern "C" fn zpf_plugin_entry_v1(out: *mut ZPluginEntry) -> u32 { ::zpf_sdk::entry_v1::<X>(out) }`
- 一个 crate 只能使用一次；标注在不是 `impl Plugin for` 的东西上要给出清晰的编译错误。用 `trybuild` 测试正反例（`trybuild` 来自 crates.io，作为 dev-dependency）。
- 说明：`zpf_export` 特性默认关闭。静态链接多个插件时不会有符号冲突；构建 cdylib 时 `--features zpf_export`。使用宏的 crate 需要在自己的 `Cargo.toml` 里声明 `zpf_export = []`，宏文档里写明。
- 验收：`cargo test -p zpf-sdk-macros` 与三项检查。

### C5：测试插件与静态集成测试（`zpf-conformance`）

- 创建 `crates/zpf-conformance`（只放集成测试与辅助），以及两个插件 crate：`crates/zpf-conformance/plugins/echo-provider`、`.../echo-consumer`。插件 crate 的 `crate-type = ["rlib", "cdylib"]`，声明 `zpf_export` 特性，各带一份 `zpf.toml`。
- `echo-provider`：提供 `test.echo/echo@1.0.0`。方法：`echo`（回显，前缀自己的名字）；`sleep`（载荷是毫秒数）；`panic`；`fail`（载荷是错误码）；`whoami`（返回收到的 `caller` 与 `origin`，用于验证元数据）；流 `count`（载荷 n，发 n 帧再结束）、`echo`（回显收到的帧，直到对端结束）。
- `echo-consumer`：在 `init` 里按 `[[requires]]` 查找 echo；提供方法 `ping`（转调 echo 并返回），用来验证跨插件调用与 `origin` 传播；另提供 `relay-panic`（调用 provider 的 `panic`，返回结果），用于 I-4。它自己也提供一个接口 `test.relay/relay@1.0.0`，供调用链测试（A -> relay -> echo）。
- 静态集成测试（`crates/zpf-conformance/tests/static_native.rs`）：用 `Kernel::builder().plugin(PluginSpec::static_native(&echo_provider::PLUGIN))`。覆盖 spec 9.2 集成测试一行里除“整体停止排空”和 CLI 之外的全部：一元调用、流与背压、取消、deadline、`rebindable` 重新绑定（两份 provider）、`Unavailable`、ACL 拒绝、panic 隔离转 `PluginFault`、`ZCompletion` 兜底（专门的测试插件方法漏调完成）、启停顺序、**I-4：A 调 relay、relay 调 provider、provider panic 时，provider 变成 `Failed`，relay 保持 `Active`**。
- 需要 `PluginSpec::static_native(&'static StaticPlugin) -> Result<PluginSpec>`：解析 `manifest` 文本、构造 `NativeFactory`（放在 `zpf-kernel::boot`，C6 也会用到；C5 先在这里提供最小版本）。
- 验收：测试全部通过。

### C6：引导加载器（dlopen）、`from_profile`、动态集成测试

- `zpf-kernel` 依赖 `libloading`（crates.io）。新增 `boot` 模块：
  - `DynamicFactory`：`Library::new` -> `get(ENTRY_SYMBOL)` -> 调用得到 `ZPluginEntry` -> `check_entry`，失败时返回 `Incompatible` 或 `NotFound` 且消息里带路径。库句柄 `mem::forget`（不 dlclose）。
  - `KernelBuilder` 之外的 `Boot`：`Boot::new().static_plugin(&PLUGIN).profile(path).build() -> Result<Kernel, BootError>`。流程：读取 `zpf.app.toml` -> `plugin_requests` -> 扫描 `sources.catalogs` 中的 `dir:` -> 与静态插件一起 `resolve`（静态插件是根目录为 `None` 的候选，名称与版本相同时静态优先）-> 对每个**动态** native 插件在校验阶段调用 `Manifest::native_artifact(host_target)`（**遗留事项 I-1**，失败的插件用 `KernelBuilder::reject`）-> 构造 `PluginSpec`（配置来自应用配置中该插件的 `config` 表，序列化为 TOML 文本放进 `Bytes`）-> `Kernel`。`[kernel]` 段映射到 `KernelConfig`（`drain_timeout`、`stream_initial_credit`、`max_frame_size`）。`DirSource` 里无效清单继续用 `reject` 报告。
  - 宿主目标三元组：`env!("TARGET")` 由 `build.rs` 传入（`cargo:rustc-env=TARGET=...`）。
  - **遗留事项 M-7**：`DirSource::scan` 不再因为单个 `zpf.toml` 无法读取或不是 UTF-8 而整体失败，改记入 `invalid`；不可读子目录和“同名同版本重复包”各加一条 `tracing::warn!`。
- 动态集成测试（`crates/zpf-conformance/tests/dynamic_native.rs`）：测试辅助函数调用 `cargo build -p echo-provider -p echo-consumer --features zpf_export`（用 `env!("CARGO")`、独立的 `--target-dir` 放在 `target/zpf-conformance-plugins` 下，避免与测试进程互相锁），把产物与 `zpf.toml` 摆进临时目录，用 `Boot` 加载。与 C5 的静态测试**共享同一组测试用例**（写成对“怎样得到 `Kernel`”参数化的函数，静态与动态各跑一遍）。另加：ABI 版本不兼容（用小的手写动态库或在测试里伪造 `entry` 的 `abi_major`）被拒绝；缺少当前目标三元组的清单被拒绝。
- 验收：静态和动态两套测试都通过。

### C7：`zpf-cli`、示例应用与文档同步

- 创建 `crates/zpf-cli`（可执行文件名 `zpf`，`clap` 来自 crates.io）。只有 `zpf run <app.toml>`：`tracing_subscriber`（crates.io）输出到 stderr；构建内核、订阅并打印生命周期事件、启动、等待 Ctrl-C（`tokio::signal::ctrl_c`），然后 `shutdown` 并打印最终状态；有插件进入 `Failed` 时退出码为 1，其余 0。
- 示例应用 `examples/echo-app/`：`zpf.app.toml`、两个插件的 `zpf.toml`（目标三元组由一个小脚本或 `cargo xtask` 风格的命令生成；不要提交二进制）。README 给出构建与运行命令（中文）。
- CLI 端到端测试（`crates/zpf-cli/tests/run.rs`）：构建示例、启动 `zpf run` 子进程、等到事件里出现两个插件 `Active`、发送 SIGINT、断言退出码 0 且停止顺序与启动相反。
- 文档同步：
  - `docs/design/01-内核与能力模型.md` 第 9 节写入 `ErrorCode` 数值（**遗留事项 M-9**）；
  - `docs/design/03-运行时与加载器.md` 2.2 节按第 1 节的四处调整更新 ABI 示意，2.4 节 SDK 选择运行时的方式保持不变；
  - 更新 `2026-10-11-m1-遗留事项.md`：I-1、I-4、M-7、M-9 标为已解决。
- 验收：整个工作区三项检查通过，M1 完成标准的第 1、2、4 条满足（第 3 条在计划 B 中已满足，第 5 条在计划 D）。
