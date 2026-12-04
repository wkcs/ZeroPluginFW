# M3-2 ZPP 协议与 proc 加载器设计

- 日期：2026-11-21
- 对应里程碑：[10 章](../../design/10-工程结构与路线图.md) 的 M3（第二段：进程外协议 ZPP 与 native 进程外加载器 `zpf.loader.proc`）
- 关联设计：[03 章](../../design/03-运行时与加载器.md) 第 4 节（ZPP）与第 6 节（`zpf.loader.proc`）、[07 章](../../design/07-安全与权限.md) 第 3.2 节（`proc` 权限执行强度）、[02 章](../../design/02-插件清单与标识.md) 的 `[runtime]` 与 `[permissions]`
- 关联 ADR：[ADR-007](../../adr/ADR-007-proc加载器操作系统级沙箱.md)（v1 阶段 `env` 强制、OS 级沙箱留 M5/M6）、[ADR-010](../../adr/ADR-010-网络监听权限.md)（禁止监听任何网络端口）、[ADR-012](../../adr/ADR-012-加载器形态约束.md)（加载器必须是进程内 native 插件）
- 前置：M3 第一段（`zpf-loader-wasm`、`LoaderTable`、`DeferredLoaderFactory`、`ABI_MINOR = 2`）已完成并合入 `main`。

---

## 1. 目标与完成标准

目标：建立进程外插件通信协议库 `zpf-zpp`、子进程宿主 `zpf-plugin-host` 与进程内加载器插件 `zpf.loader.proc`，使既有 Rust native 插件**不改一行代码**即可通过 `loader = "proc"` 或 `loader_override = "proc"` 在独立子进程中运行，并与进程内 native 插件互相调用；同时为 M3-3 的 `zpf.loader.js` 复用整套 ZPP 宿主侧协议栈打下基础。

完成标准（全部满足才算本段完成）：

1. `zpf.loader.proc` 既可静态链接（`zpf_loader_proc::PLUGIN`），也可作为动态库（`cdylib` + `zpf_export`）装入；在 `init` 时登记 `kind = proc`；`zpf-kernel` 的正常依赖闭包中**不含** `zpf-zpp` 与 `zpf-loader-proc`（自动化依赖闭包测试锁死）。
2. `zpf-zpp` 支持默认 `stdio` 与备选 Unix Domain Socket（`$DATA/run/`，目录 `0700`、套接字文件 `0600`）两种传输通道，支持默认 MessagePack 与 `ZPF_ZPP_CODEC=json` 两种编码，严格校验 4 字节大端长度前缀与单帧大小上限；绝不监听任何 TCP 端口。
3. 复用现有未修改的 `echo-provider` 与 `echo-consumer` cdylib，通过 `loader_override = "proc"` 在两个方向（`proc` 提供者 + native 消费者、native 提供者 + `proc` 消费者）跑通 `zpf-conformance` 全部 17 项一致性用例（含一元调用、双向流与背压、取消、一元与流 deadline、deadline 向下游传播、元数据 `origin`/`traceparent`、能力对象 `own`/`borrow`/`$release`、rebindable、ACL、panic 隔离、启停顺序、I-4 下游故障隔离与关闭）。
4. 子进程启动时执行 `env_clear()`，仅注入生效权限 `env` 白名单中的宿主环境变量（其余变量不可见），工作目录设为 `$PLUGIN_DATA`；子进程 stderr 按行采集转发至宿主 `ZHostApi.log`。
5. 故障隔离验证通过：子进程被 `kill -9`、意外退出、心跳（`$/ping`）连续 3 次超时或发生 ZPP 协议错误（如超大帧、畸形载荷）时，全部在途调用立即返回 `fatal = true` 的 `PluginFault`，全部在途流以 `PluginFault` 错误帧终止，内核将插件标为 `Failed` 并撤回能力；健康调用方与其他插件不受牵连。
6. 优雅关闭与进程回收验证通过：`destroy` 先发送 `zpp/shutdown`，子进程在宽限期内自行退出；超期后发送 `SIGTERM`，再超期发送 `SIGKILL` 并 `wait` 回收，不遗留僵尸进程，UDS 模式下自动清理套接字文件。
7. ZPP 编解码与分帧属性测试（`proptest`）覆盖 MessagePack 与 JSON 双路径往返、截断帧、超大帧与畸形消息拒绝；`zpf-abi` 布局与 `ABI_MINOR = 2` 保持不变。

---

## 2. 范围

### 2.1 本段要做

| 单元 | 内容 |
| --- | --- |
| `zpf-zpp`（新） | ZPP 协议帧读写、MessagePack / JSON 双编码、`stdio` 与 UDS 双传输、对称 JSON-RPC 2.0 多路复用连接、方法消息结构体与属性测试 |
| `zpf-plugin-host`（新） | 子进程可执行程序：`dlopen` 原生动态库、校验 ABI 版本（`ABI_MAJOR = 1, ABI_MINOR >= 1`）、把 C ABI `ZInstanceVTable` / `ZHostApi` 双向桥接到 ZPP 连接 |
| `zpf-loader-proc`（新） | 进程内 native 加载器插件（`cdylib` + `rlib`，清单名 `zpf.loader.proc`）：发现与启动 `zpf-plugin-host`、环境变量清理、stderr 日志采集、`zpp/hello` 握手、`$/ping` 心跳、`zpp/shutdown` 宽限退出与 `ZInstanceVTable` 适配 |
| `zpf-kernel`（改） | `boot/launch.rs` 中 `LoaderKind::Proc` 产物解析：优先 `runtime.entry`，缺失时回退按 `HOST_TARGET` 读取 `[runtime.native.targets]`；扩展 `tests/dependency_closure.rs` 锁死内核不依赖 `zpf-zpp` / `zpf-loader-proc` |
| `zpf-conformance`（改） | `tests/common/` 扩展 `Runtime::Proc` 与 `zpf-plugin-host` / `zpf-loader-proc` 产物构建，新增 `tests/proc_native.rs` 覆盖双向一致性与进程故障注入 |

### 2.2 本段不做

| 不做 | 原因与去向 |
| --- | --- |
| Windows 命名管道传输 | 本段覆盖 `stdio` 与 Unix Domain Socket；Windows 命名管道留到 M6 跨平台阶段 |
| 进程自动重启与指数退避编排（`Failed -> Restarting -> Active`） | 按 03 章 4.4 节与 10 章路线图，子进程崩溃即进入 `Failed`，自动重启与句柄失效重连由内核在 M5 统一编排 |
| `proc` 的 OS 级沙箱（Linux landlock/seccomp、macOS sandbox-exec、Windows AppContainer） | 按 ADR-007，M5 实现 Linux/macOS 沙箱，M6 实现 Windows 沙箱；本段强制执行 `env`，`net`/`fs.*`/`process.spawn` 保持仅声明 |
| `zpf.loader.js`、`@zpf/plugin-sdk`、TS 绑定 | M3-3（将直接复用本段的 `zpf-zpp`） |
| `zpf-abi` 新增 `export_state` / `import_state` 虚表槽位 | 按 03 章 2.2 节留到 M5；本段 ZPP 协议层定义并测试 `plugin/exportState` 与 `plugin/importState` 消息，`zpf-plugin-host` 对尚无这两槽位的 v1 native 插件明确返回 `Unavailable` |
| 流帧携带句柄 | 与 M2 / M3-1 相同，`ZFrame` 与 `stream/frame` 不带句柄 |

---

## 3. 总体架构与依赖方向

```mermaid
flowchart LR
  Kernel[zpf-kernel<br/>Router / DeferredLoaderFactory] -->|ZLoaderVTable & ZInstanceVTable| Loader[zpf-loader-proc<br/>进程内 native 插件]
  Loader -->|ZPP over stdio / UDS| Host[zpf-plugin-host<br/>子进程可执行程序]
  Host -->|dlopen + ZInstanceVTable / ZHostApi| Plugin[原生插件 cdylib<br/>无需修改]
  ZPP[zpf-zpp<br/>分帧 / 编码 / 对称连接] --> Loader
  ZPP --> Host
  ABI[zpf-abi] --> Kernel
  ABI --> Loader
  ABI --> Host
  ABI --> Plugin
```

依赖约束：

- `zpf-zpp` 仅依赖 `serde`、`serde_bytes`、`rmp-serde`（crates.io）、`serde_json`、`base64`、`bytes`、`tokio`、`thiserror`、`tracing`；**不依赖** `zpf-abi`、`zpf-kernel`、`zpf-sdk`。
- `zpf-plugin-host` 依赖 `zpf-abi`、`zpf-zpp`、`libloading`、`tokio`、`bytes`、`tracing`；**不依赖** `zpf-kernel`。
- `zpf-loader-proc` 依赖 `zpf-sdk`、`zpf-abi`、`zpf-zpp`、`bytes`、`tokio`、`toml`、`humantime-serde`、`tracing`；**不依赖** `zpf-kernel` 与 `wasmtime`。
- `zpf-kernel` **不依赖** `zpf-zpp`、`zpf-loader-proc` 或 `zpf-plugin-host`。

---

## 4. `zpf-zpp` 协议与传输设计

### 4.1 传输与分帧

1. **分帧格式**：每帧由 `4 字节大端无符号整数 len` 紧跟 `len` 字节消息体组成。
   - `len == 0` 视为协议错误（空消息体非法）。
   - `len > max_frame_size` 视为协议错误，读取端**不得**按 `len` 分配内存，直接返回 `ProtocolError::FrameTooLarge` 并关闭连接。
   - 握手完成前的默认帧上限为 `1 MiB`（`1_048_576` 字节），防止未握手阶段的内存放大；握手（`zpp/hello` 应答）完成后更新为双方协商的 `max_frame_size`（至少为内核配置流单帧上限加上协议封装冗余，缺省上限 `16 MiB`，允许配置）。
2. **传输通道**：
   - **默认 `stdio`**：子进程的 `stdin`（宿主写、子进程读）与 `stdout`（子进程写、宿主读）承载 ZPP 字节流；子进程 `stderr` 由宿主单独异步按行读取，经 `ZHostApi.log` 转发为日志（每行截断上限 `16 KiB` 防单行内存膨胀）。
   - **备选 `uds`**（Unix 平台）：
     - 宿主在 `$DATA/run/`（目录权限强制 `0700`）下绑定唯一路径 `zpp-<host_pid>-<seq>.sock`，创建后将套接字文件权限设为 `0600`（`std::os::unix::fs::PermissionsExt`）。
     - 宿主先绑定并开始 `accept`，再启动子进程并通过 CLI 参数 `--uds <path>` 传入路径；子进程连上后，宿主只接受这**唯一一个**连接，立即停止监听并移除 listener（套接字文件在连接建立后或 `destroy` 结束时确保删除，不残留孤儿 `.sock` 文件）。
     - `uds` 模式下子进程 `stdin` 接 `/dev/null`（`Stdio::null()`），`stdout` 与 `stderr` 按行采集转发至 `ZHostApi.log`（或供未来 `host.stdio` 扩展）。
   - **严禁监听 TCP**：代码库中不创建任何 TCP 监听器。

### 4.2 编码与二进制载荷

- **默认编码**：MessagePack（`rmp-serde::to_vec_named` / `rmp-serde::from_slice`，保留 map 键名以确保与 JSON-RPC 2.0 语义及跨语言 JS 互通完全一致）。
- **调试编码**：当环境变量 `ZPF_ZPP_CODEC=json` 时采用 JSON（`serde_json`）。编码选择在进程启动前由宿主确定并通过命令行参数 `--codec msgpack|json` 传给子进程，握手应答再次确认，避免两边猜测不一致。
- **二进制字段映射**（`payload`、`details`、`data`、`config`、`state`）：提供统一的 `ZppBytes(Bytes)` 包装类型：
  - `serializer.is_human_readable() == false`（MessagePack）：序列化为原生 MessagePack `bin`（`serialize_bytes` / `visit_byte_buf`）；
  - `serializer.is_human_readable() == true`（JSON）：序列化为标准 base64 字符串（无换行，`base64::engine::general_purpose::STANDARD`）。

### 4.3 JSON-RPC 2.0 封包与错误格式

所有帧解码为统一封包 `Envelope`，必须包含 `"jsonrpc": "2.0"`：

- **请求**：`{ "jsonrpc": "2.0", "id": <u64>, "method": <string>, "params": <object> }`
- **成功应答**：`{ "jsonrpc": "2.0", "id": <u64>, "result": <value> }`
- **错误应答**：`{ "jsonrpc": "2.0", "id": <u64>, "error": { "code": <u32>, "message": <string>, "data": { "retryable": <bool>, "details"?: <ZppBytes>, "fatal"?: <bool> } } }`
- **通知**（无 `id`）：`{ "jsonrpc": "2.0", "method": <string>, "params": <object> }`

协议层约束：
- 双方各自从 `1` 开始单调递增分配自己的 JSON-RPC 请求 `id`；请求 `id` 仅在发送方向唯一，互不冲突。
- 错误 `code` 直接采用 `zpf_abi::status` 的数值（`1..=10`）。收到未知 `code` 映射为 `Internal`（`10`）。
- 收到无法解析、`jsonrpc != "2.0"`、同时包含 `result` 与 `error`、或缺少必要字段的消息，均视为协议错误，立即断开连接并触发致命故障。

### 4.4 方法表与精确载荷（对齐内核 M2/M3 语义）

| 方向 | 方法 | 类型 | 参数 / 应答关键字段 |
| --- | --- | --- | --- |
| 子进程 → 宿主 | `zpp/hello` | 请求 | params: `{ protocol_version: u32 (当前 1), sdk_version: string, plugin_id: string, load_error?: ZppError }`；result: `{ protocol_version: u32, codec: "msgpack"\|"json", max_frame_size: u32, initial_credit: u32, plugin_id: string, worker_threads: u32 }` |
| 宿主 → 子进程 | `plugin/init` | 请求 | params: `{ config: ZppBytes }`；result: `{}` |
| 宿主 → 子进程 | `plugin/start` | 请求 | params: `{}`；result: `{}` |
| 宿主 → 子进程 | `plugin/stop` | 请求 | params: `{}`；result: `{}` |
| 宿主 → 子进程 | `plugin/invoke` | 请求 | params: `{ call_id: u64, object_id: u64, method: string, payload: ZppBytes, codec: u8, handles: Vec<u64>, meta: ZppMeta }`；result: `{ payload: ZppBytes, codec: u8, handles: Vec<u64> }` |
| 宿主 → 子进程 | `plugin/exportState` | 请求 | params: `{}`；result: `{ state: ZppBytes }` |
| 宿主 → 子进程 | `plugin/importState` | 请求 | params: `{ state: ZppBytes }`；result: `{}` |
| 子进程 → 宿主 | `host/register` | 请求 | params: `{ interface: string, attributes: Vec<(String, String)> }`；result: `{ registration: u64 }` |
| 子进程 → 宿主 | `host/registerAnonymous` | 请求 | params: `{ token: u64 }`；result: `{ handle: u64 }` |
| 子进程 → 宿主 | `host/unregister` | 请求 | params: `{ registration: u64 }`；result: `{}` |
| 子进程 → 宿主 | `host/lookupOne` | 请求 | params: `{ interface_req: string, selector: Option<String>, mode: u8 }`；result: `{ handle: u64 }` |
| 子进程 → 宿主 | `host/lookupAll` | 请求 | params: `{ interface_req: string, selector: Option<String> }`；result: `{ handles: Vec<u64> }` |
| 子进程 → 宿主 | `host/release` | 请求 | params: `{ handle: u64 }`；result: `{}` |
| 子进程 → 宿主 | `host/invoke` | 请求 | params: `{ target: u64, call_id: u64, method: string, payload: ZppBytes, codec: u8, handles: Vec<u64>, meta: ZppMeta }`；result: `{ payload: ZppBytes, codec: u8, handles: Vec<u64> }` |
| 子进程 → 宿主 | `host/log` | 通知 | params: `{ level: u32, message: string }`（透传原生插件调用 `ZHostApi.log`，无需往返等待） |
| 双向 | `stream/open` | 请求 | params: `{ target?: u64, call_id: u64, sid: u64, object_id: u64, method: string, payload: ZppBytes, codec: u8, handles: Vec<u64>, meta: ZppMeta, initial_credit?: u32, max_frame_size?: u32 }`；result: `{ initial_credit: u32, max_frame_size: u32 }` |
| 双向 | `stream/frame` | 通知 | params: `{ sid: u64, kind: "data"\|"end"\|"failed", data?: ZppBytes, error?: ZppError }` |
| 双向 | `stream/grant` | 通知 | params: `{ sid: u64, credit: u32 }` |
| 双向 | `stream/cancel` | 通知 | params: `{ sid: u64, reason?: string }` |
| 双向 | `$/cancel` | 通知 | params: `{ id: u64, call_id?: u64 }`（按请求 `id` 或业务 `call_id` 取消在途 `plugin/invoke`、`host/invoke` 或尚未接受的 `stream/open`） |
| 宿主 → 子进程 | `$/ping` | 请求 | params: `{ seq: u64 }`；result: `{ seq: u64 }` |
| 宿主 → 子进程 | `zpp/shutdown` | 通知 | params: `{}`（要求子进程按序释放并退出） |

`ZppMeta` 字段与 `ZCall` 精确对应：
```rust
pub struct ZppMeta {
    pub caller: String,                 // 宿主 -> 子进程填写；子进程 -> 宿主留空由内核填
    pub origin: Vec<String>,            // 展平的三元组 [name, version, full_publisher, ...]，与 ZCall.origin 一致；
                                        // 子进程 -> 宿主方向受下文“origin 校验”约束
    pub traceparent: Option<String>,
    pub deadline_ms: Option<u64>,       // 剩余毫秒；None 表示无 deadline
    pub headers: Vec<(String, String)>,
}
```

关键语义对齐：
- **origin 校验（07 章第 4.1 节、ADR-017）**：子进程是不可信的边界，`zpf-loader-proc` 不能原样信任子进程填写的 `origin`。子进程 → 宿主方向的 `host/invoke` 与子进程发起的 `stream/open` 中，`meta.origin` 必须满足以下两者之一，否则 `zpf-loader-proc` 直接以 `PermissionDenied`（“origin 与在途入站调用不符”）拒绝，不转发给内核：
  1. 为空：调用链从空开始，内核随后照常追加 caller；
  2. 与该子进程**当前在途**的某个入站调用的 origin 完全相等。“在途入站调用”指已收到、尚未应答的 `plugin/invoke`，以及宿主发起、尚未结束（end、failed 或 cancel）的 `stream/open`。

  校验只做集合查找（按 origin 链的哈希索引），不要求子进程声明“这次出站属于哪个入站”，所以现有的 native 插件经 `zpf-plugin-host` 代理时不需要改动；转调场景（consumer 把入站 origin 原样传给下游）天然满足规则 2。JS 运行时（M3-3）经 ZPP 接入时适用同一规则。
- **句柄位约定**：与 `zpf-abi` 完全一致。请求 `handles` 中 bit 63 置位表示 `borrow`，否则为 `own`；应答 `handles` 一律为 `own`（出现 bit 63 置位视为 `PluginFault` 并回收同批合法 `own` 句柄）。
- **取消与句柄防泄漏**：宿主侧发出的出站 `host/invoke` 或入站 `plugin/invoke` 若在应答抵达前发生取消或断连，宿主侧必须确保已转入本插件名下但无法交付给子进程的应答 `own` 句柄经 `ZHostApi.release_handle` 回收。
- **`host/lookupOne` 的 `mode`**：保留 `mode: u8`（`0 = rebindable`, `1 = sticky`，默认 `0`），从而让子进程内的 native 插件与进程内 native 插件在 `BindMode::Sticky` 行为上 100% 一致（JS 插件后续可省略，缺省为 `0`）。
- **背压与写通道防死锁**：`Connection` 的读循环与写循环运行在独立任务中，所有请求/通知处理均异步派发，**绝不在读循环任务里阻塞等待写队列或同步等待下游 RPC**，避免双方同时发大帧时发生管道写缓冲死锁。

---

## 5. `zpf-plugin-host` 设计

`zpf-plugin-host` 是独立的 Rust 二进制 crate（`crates/zpf-plugin-host`），被 `zpf-loader-proc` 启动，不参与业务路由决策，只做 C ABI ↔ ZPP 的无损透明代理：

### 5.1 命令行接口

```text
zpf-plugin-host \
  --library <动态库绝对路径> \
  --transport stdio|uds \
  [--uds <套接字路径>] \
  --codec msgpack|json \
  --plugin-id <PluginId 显示字符串> \
  [--worker-threads <u32>] \
  [--max-frame-size <u32>]
```

- 仅解析命令行参数与建立 ZPP 通道，**不监听任何网络端口**。
- 严格校验 `--transport uds` 必须同时给出 `--uds`。

### 5.2 启动与握手流程

1. 建立 ZPP 传输连接（`stdio` 直接包装本进程 stdin/stdout；`uds` 连接 `--uds` 路径）。
2. 通过 `libloading::Library::new(&library)` 加载动态库，查找唯一符号 `zpf_plugin_entry_v1`，校验 `entry.size >= size_of::<ZPluginEntry>()`、`entry.abi_major == 1`、`entry.abi_minor >= 1`（与 `crates/zpf-kernel/src/boot/dynamic.rs` 的 `MIN_ABI_MINOR = 1` 规则完全一致）。
3. 构造代理版 `ZHostApi`（表长 `size_of::<ZHostApi>()`，使用命令行传入的 `--plugin-id` 与 `--worker-threads`），调用 `entry.create(host_api, &mut zinstance)` 得到插件的 `ZInstance`。
4. 发送 `zpp/hello` 请求（携带协议版本、`sdk_version`、`plugin_id`，以及当步骤 2–3 失败时填写的 `load_error: Option<ZppError>`）：
   - 若携带 `load_error`：等待宿主应答（或通道关闭）后以非 0 退出码退出；宿主收到 `load_error` 后直接用该精确状态码（如 `Incompatible`、`NotFound`、`PluginFault`）使 `ZLoaderVTable.load` 失败并通过 `ZHostApi.log` 记录错误消息；
   - 若装入成功：等待宿主 `zpp/hello` 应答，应用协商后的 `max_frame_size` 与 `initial_credit`，进入消息主循环。

### 5.3 双向代理规则

- **宿主 → 子进程（`plugin/*` 与入站 `stream/*`）**：
  - `plugin/init` / `start` / `stop` / `invoke`：把 ZPP 参数组装为带所有权 `ZBytes` / `ZCall`，通过 `ZCompletion` 注册异步 oneshot 等待插件回调，再将 `ZResult`（含 `payload`、`codec`、`details`、`handles`、`retryable`、`fatal`）编码为 JSON-RPC 应答返回。
  - `$/cancel`：按 `call_id` 查在途入站调用表并调用 `(vtable.cancel)(this, call_id)`。
  - `stream/open`（宿主侧发起，偶数 `sid`）：组装 `ZCall` 与 `ZStreamParams`，调用 `(vtable.stream_open)(this, zcall, sid, params, done)`；`done` 完成后返回 `{ initial_credit, max_frame_size }` 或错误。
  - `stream/frame` / `stream/grant`：转发给 `(vtable.stream_frame)` / `(vtable.stream_grant)`。
  - `stream/cancel`：向插件发送 `ZFrame(ERROR, CANCELLED)`（等价于对端中止流）。
  - `$/ping`：立即回包 `{ seq }`，不阻塞在任何插件工作线程上（直接在 Tokio IO 任务响应）。
  - `plugin/exportState` / `plugin/importState`：对当前 v1 `ZInstanceVTable` 返回明确错误 `Unavailable`（“v1 native 插件尚未实现状态迁移”）。
  - `zpp/shutdown`：若插件已创建，先关闭代理 `ZHostApi` 闸门（停止新出站调用，完成所有在途出站 `ZCompletion` 为 `CANCELLED`），再在阻塞线程调用 `(vtable.destroy)(this)` 等待插件内部运行时退出，最后关闭 ZPP 通道并以退出码 `0` 正常退出（不执行 `dlclose`，与 M1 约定一致，进程退出即由操作系统彻底回收全部地址空间）。
- **子进程 → 宿主（代理 `ZHostApi`）**：
  - 同步 `ZHostApi` 函数（`register`、`register_anonymous`、`unregister`、`lookup_one`、`lookup_all`、`release_handle`）：native 插件可能在自己的独立 Tokio worker 线程或任意线程上同步调用它们。代理 `ZHostApi` 通过独立桥接通道把请求提交到 `zpf-plugin-host` 自己的 Tokio 运行时（**绝不在宿主运行时线程里 `block_on`**），用 `std::sync::mpsc::Receiver::recv()` 阻塞等待 ZPP 应答后返回 `ZResult`！（注意：由于插件的 Tokio 运行时与 `zpf-plugin-host` 的 Tokio 运行时是两份独立运行时，且 `zpf-plugin-host` 的读写任务跑在自己的运行时上，同步等待 ZPP 应答绝不会卡死 ZPP IO 循环！）。
  - 异步 `ZHostApi` 函数（`invoke`、`open_stream`）：立即复制借用 `ZCall` 并异步发送 `host/invoke` / `stream/open`，收到 ZPP 应答后在任意线程触发插件的 `ZCompletion.complete`。
  - `cancel(call_id)`、`stream_frame`、`stream_grant`、`log`：异步投递对应 ZPP 通知，不阻塞调用线程。
  - `register_loader`：子进程插件不是进程内 native 插件（ADR-012），直接返回 `PermissionDenied`（“进程外插件不能注册加载器”）。

---

## 6. `zpf-loader-proc` 与内核引导改动

### 6.1 内核引导产物解析（`crates/zpf-kernel/src/boot/launch.rs`）

- 现状：`LoaderKind::Wasm | LoaderKind::Js | LoaderKind::Proc` 统一要求 `manifest.runtime.entry` 非空。
- 调整：将 `LoaderKind::Proc` 独立处理产物路径解析：
  1. 若 `manifest.runtime.entry` 存在且非空：使用 `entry`（支持显式写 `loader = "proc"` + `entry = "..."` 的清单）；
  2. 否则：按 `HOST_TARGET` 读取 `manifest.runtime.native.targets`（支持对既有 `loader = "native"` 插件直接设置 `loader_override = "proc"` 而无需改动清单！），若无匹配目标则报与 `native_artifact` 一致的明确错误；
  3. 无论走哪条分支，均走既有的 `artifact_path(root, relative)`（防路径穿越）+ `ensure_artifact_file`（文件存在）+ `std::path::absolute`。
- `Manifest::validate` 与 `native_artifact` 原有对 `loader = "native"` 的校验逻辑保持不变。

### 6.2 `[runtime.proc]` 选项与宿主程序发现

`zpf-loader-proc` 从 `ZLoadRequest.options` 解析 `[runtime.proc]`（开启 `deny_unknown_fields`，非法值返回 `status::INVALID_ARGUMENT` 并通过 `ZHostApi.log` 输出中文诊断原因）：

| 选项 | 类型 / 缺省 | 说明 |
| --- | --- | --- |
| `transport` | `"stdio"`（缺省）\| `"uds"` | 传输通道；非此两值拒绝装入 |
| `host_bin` | 可选路径字符串 | 显式指定 `zpf-plugin-host` 可执行文件路径 |
| `ping_interval` | humantime，缺省 `"5s"` | 心跳发送间隔；`"0s"` 可关闭心跳仅用于诊断，正常要求 `> 0` |
| `ping_timeout` | humantime，缺省 `"5s"` | 单次 `$/ping` 等待超时 |
| `ping_max_misses` | `u32`，缺省 `3` | 连续心跳超时次数阈值（必须 `>= 1`） |
| `shutdown_grace` | humantime，缺省 `"5s"` | `zpp/shutdown` 宽限期，以及 `SIGTERM` 后等待 `SIGKILL` 的宽限期 |
| `handshake_timeout` | humantime，缺省 `"10s"` | 子进程启动后完成 `zpp/hello` 握手的超时 |
| `max_frame_size` | 字节大小，缺省 `"16MiB"` | ZPP 单帧最大字节数（必须 `>= 64KiB` 且 `<= 256MiB`） |

`zpf-plugin-host` 可执行文件按以下优先级发现（不自动下载）：
1. 插件 `[runtime.proc] host_bin`；
2. `zpf.loader.proc` 插件自身 `config` 中的 `host_bin`；
3. 宿主进程环境变量 `ZPF_PLUGIN_HOST`；
4. 与当前宿主可执行文件同目录的 `zpf-plugin-host`（Windows 下加 `.exe`）；
5. 宿主 `PATH` 中查找 `zpf-plugin-host`。

找到的路径必须存在且是普通文件（否则返回 `status::NOT_FOUND` 或 `status::INVALID_ARGUMENT`）。

### 6.3 进程隔离、工作目录与环境清理

- **工作目录**：从 `ZLoadRequest.permissions` 提取 `$PLUGIN_DATA`（与 `zpf-loader-wasm` 相同的末尾项约定，缺失时自动 `create_dir_all`），将其设为子进程 `current_dir`。
- **环境变量清理（07 章 3.2 节强制项）**：
  - 启动子进程前调用 `Command::env_clear()`，**绝不继承**宿主环境变量。
  - 仅按 `ZLoadRequest.permissions` 的 `env` 白名单逐项从宿主 `std::env::var` 读取存在的变量注入子进程。
  - 编码选择（由宿主读取自身环境变量 `ZPF_ZPP_CODEC` 确定）一律通过 `--codec msgpack|json` 命令行参数传给子进程，不向子进程注入额外 `ZPF_*` 环境变量，确保子进程可见的环境变量 100% 严格等于生效白名单。
- **UDS 套接字目录推导**：
  - `transport = "uds"` 时，从 `$PLUGIN_DATA`（`$DATA/plugins/<插件名>`）向上两级取 `$DATA` 并在 `$DATA/run/`（自动创建，权限 `0700`）下创建套接字文件 `zpp-<host_pid>-<seq>.sock`（权限 `0600`）；若单测传入的 `$PLUGIN_DATA` 不符合 `<data>/plugins/<name>` 形态，则回退在 `$PLUGIN_DATA/run/`（同样 `0700`/`0600`）下创建。
- **stderr 采集**：持续异步按行读取子进程 `stderr`，每行转发至 `ZHostApi.log(level = WARN, message)`，子进程关闭时自然退出读循环。

### 6.4 故障判定、心跳与销毁顺序

1. **故障触发条件**（任意一项发生即触发 `fail_process(reason)`）：
   - 子进程意外退出（stdout/UDS EOF 或 `try_wait` 退出）；
   - `$/ping` 连续 `ping_max_misses` 次未在 `ping_timeout` 内响应；
   - ZPP 帧读取/解码/协议违规（超大帧、非法 JSON-RPC、应答携带借用位句柄）。
2. **`fail_process` 行为（幂等）**：
   - 将连接状态原子标为 `Broken(reason)`；
   - 立即以 `fatal = true` 的 `PluginFault`（`_pad[0] = 0`）完成所有尚未完成的入站 `ZCompletion`（`init`、`start`、`stop`、`invoke`、尚未接受的 `stream_open`）；
   - 立即向内核为所有活跃流发送 `ZFrame(ERROR, PLUGIN_FAULT)` 终止流，并释放未交付的出站应答 `own` 句柄；
   - 关闭连接并终止/回收子进程（`SIGTERM` → 宽限 → `SIGKILL` → `wait`），清理 UDS 套接字文件。
3. **正常 `vt_destroy` 顺序**：
   - 取消心跳任务；
   - 发送 `zpp/shutdown` 通知并等待子进程退出（最多 `shutdown_grace`）；
   - 若未退出，Unix 发送 `SIGTERM` 再等待最多 `shutdown_grace`；仍未退出则 `child.kill()`（`SIGKILL`）并 `wait` 回收，绝不留僵尸进程；
   - 等待内部在途 `Flights` 任务归零（与 `zpf-loader-wasm` 相同的独立加载器运行时 + `Flights` 屏障模式，防止在内核运行时线程上同步等待死锁）；
   - 清理 UDS 套接字文件，归还 `Arc<ProcAdapter>`。

---

## 7. 测试策略

| 层次 | 位置 | 覆盖内容 |
| --- | --- | --- |
| `zpf-zpp` 单元与属性测试 | `crates/zpf-zpp/tests/` | MessagePack 与 JSON（含 base64 `ZppBytes`）`proptest` 随机往返；4 字节大端分帧边界（0 长度、精确上限、超上限拒绝且不 OOM、半包拼接、EOF）；stdio 内存双向流与真实 UDS（`0600` 权限校验）对称双向 RPC、流帧、背压、取消与并发多路复用 |
| `zpf-kernel` 单元测试 | `crates/zpf-kernel/src/boot/launch.rs`、`tests/dependency_closure.rs` | `LoaderKind::Proc` 有 `entry` 优先、无 `entry` 回退 `[runtime.native.targets]`、越界与缺目标拒绝；依赖闭包不含 `wasmtime`、`zpf-zpp`、`zpf-loader-proc` |
| `zpf-loader-proc` + `zpf-plugin-host` 集成测试 | `crates/zpf-loader-proc/tests/` | 环境变量 `env_clear` 白名单隔离（仅授权变量可见，其余不可见）；`stdio` 与 `uds` 双通道及 UDS `0600` 权限与退出后文件清理；`ZPF_ZPP_CODEC=json` 调试模式往返；stderr 日志采集；`kill -9` 崩溃后所有在途调用与流立即得 `PluginFault`；心跳连续超时故障；超大帧协议错误；`zpp/shutdown` 宽限退出与忽略 SIGTERM 的子进程强制 `SIGKILL` 回收；`bad-abi` / `no-entry` 装入期拒绝；**伪造 origin 被拒绝**（无在途入站调用时携带非空 origin、携带与在途入站调用都不相等的 origin 均得 `PermissionDenied` 且不到达内核；空 origin 与原样转发入站 origin 正常通过；入站调用应答或流结束后，再用它的 origin 出站被拒绝） |
| `zpf-conformance` 双向一致性 | `crates/zpf-conformance/tests/proc_native.rs` | 复用未修改的 `echo-provider` 与 `echo-consumer` cdylib，经 `loader_override = "proc"` 在 `proc 提供者 + native 消费者` 与 `native 提供者 + proc 消费者` 两个方向跑通全部 17 项共用一致性用例（含 `echo2` 多实例、`obj-*` 能力对象）；`zpf.loader.proc` 静态链接与 `cdylib` 动态装入双验证；UDS 通道端到端往返；真实内核下对 `proc` 子进程发 `kill -9` 验证 `PluginFault` → `Failed` → 能力撤回且其他插件 `Active` |

---

## 8. 同步更新的文档

本段收口时同步检查与更新：
- `docs/design/03-运行时与加载器.md`：第 4.2/4.3 节补充对齐后的 ZPP 字段细节（`object_id`、`handles` 位 63、`host/log`、`host/lookupOne` 的 `mode`），第 6 节补充 `[runtime.proc]` 配置表与宿主程序发现顺序；
- `docs/开发状态与待办清单.md`：勾选 M3-2 完成项并更新 crate 列表。

---

## 9. 风险与缓解

| 风险 | 缓解 |
| --- | --- |
| 双向同时发送大载荷造成 OS 管道缓冲（约 64 KiB）写死锁 | `zpf-zpp` 读写拆分为独立 Tokio 任务，写端使用有界通道但读循环永不直接 `await` 写操作，所有入站请求处理器一律 `tokio::spawn` 异步执行 |
| `zpf-plugin-host` 中 native 插件同步调用 `ZHostApi` 与宿主回调重入死锁 | 插件运行在 `zpf-sdk` 自建的独立 Tokio 运行时，`zpf-plugin-host` 的 ZPP IO 运行在宿主程序自己的 Tokio 运行时，跨运行时通过通道交互，互不阻塞 |
| UDS 路径长度受限于 Unix `sun_path`（macOS 上 104 字节），`TempDir` 路径过长时 `bind` 失败 | UDS 绑定路径若接近上限，在测试中用短前缀目录，且加载器在超过系统限制时返回明确 `InvalidArgument` 错误并指明路径长度原因 |
| 测试中未回收的子进程残留为孤儿/僵尸进程 | `ProcAdapter` 与测试辅助的 `Drop` 均带强杀 + `wait` 兜底，且子进程监测到 ZPP 通道 EOF 时自行立即退出 |
| macOS / Linux 下 `zpf-plugin-host` 的子进程环境清理是否影响动态链接器加载 cdylib | 动态库使用绝对路径传给 `libloading::Library::new`，仅依赖系统库路径；若测试或平台发现极端情况，保持 `env_clear` 纯净且在测试中实测验证 |
