# M3-3 设计规格：JS/TS 运行时闭环、通用 `exec` 加载器与 `zpf dev`

- 日期：2026-12-04
- 状态：实施中
- 关联章节：[03-运行时与加载器](../../design/03-运行时与加载器.md) 第 4–6 节、[08-契约IDL与绑定生成](../../design/08-契约IDL与绑定生成.md)、[ADR-009](../../adr/ADR-009-JS默认引擎.md)、[ADR-010](../../adr/ADR-010-网络监听权限.md)、[ADR-015](../../adr/ADR-015-开放变体.md)

---

## 1. 目标与边界

完成 M3 多运行时阶段的 JS/TS 闭环、通用进程外可执行文件加载器与本地开发热重载命令：

1. **TypeScript 绑定生成（`crates/zpf-bindgen` + `crates/zpf-cli`）**：支持 `--lang ts` 从 WIT 契约生成强类型 TypeScript 定义、运行时类型树 schema、客户端、服务端分发器、资源能力句柄封装、开放变体 `$unknown`（ADR-015）及 `@timeout` 默认超时注入。
2. **`@zpf/plugin-sdk` 与 `zpf-js-host`（`packages/plugin-sdk`）**：零外部 npm 依赖的标准 ESM SDK 与子进程宿主入口，内置与 `zpf-codec` 逐字节对齐的确定性 CBOR（含标签 `40101` 句柄映射与最短浮点编码）、MessagePack / JSON 双编码 ZPP 多路复用运行时，同时兼容 Deno >= 2 与 Node >= 20。
3. **官方 JS 加载器 `crates/zpf-loader-js`（`zpf.loader.js`）**：登记 `kind = js`；按 `["deno>=2", "node>=20"]` 默认顺序发现本地引擎（不联网下载）；支持 `host_group` 同组插件进程共享；映射生效权限（Deno `--allow-*`、Node `--permission` + SDK `fetch` 白名单拦截、`env_clear` 与专属工作目录）；实现 `[debug] inspect = true` 仅限 `127.0.0.1` 且生产环境拒绝（ADR-010）；复用 ZPP 入站 `origin` 防伪造校验。
4. **JS 一致性测试与延迟基准（`crates/zpf-conformance`）**：新增 JS 测试插件跑通双向一致性测试（一元调用、流、背压、取消、deadline、句柄传递、错误码透传、状态迁移及 `kill -9`、心跳超时、超大帧故障注入），并在可用引擎（Node / Deno）上校准 native → JS（stdio ZPP，1 KiB 载荷）延迟基准。
5. **通用 `exec` 加载器**：登记 `kind = exec`，直接启动任意讲 ZPP 协议的可执行程序，完整复用 `zpf-loader-proc` 的进程托管、环境变量清理、心跳检测、宽限回收与 `origin` 防伪造校验。
6. **`zpf dev` 开发模式（`crates/zpf-cli`）**：目录插件免签名加载，监听插件产物与配置变更后按“停止 → 卸载 → 重新装入”自动重载。

---

## 2. TypeScript 绑定生成规范（`--lang ts`）

### 2.1 CLI 与库入口

- `zpf bindgen --contract <path> [--package ns:name] --side client|server|both --out <dir> --lang ts` 输出 `<dir>/bindings.ts`（单文件包含所有选中包，与 Rust 的 `bindings.rs` 对称）。
- `zpf_bindgen` 新增 `Lang` 枚举（`Rust` / `Ts`，`Options` 新增默认 `Rust` 的构造方法或 `generate_ts(&Options)` 函数，保持现有 Rust `Options` 字面量调用 100% 源码兼容）。

### 2.2 WIT → TypeScript 类型与命名映射

字段名与方法名在 TS 代码中使用 `camelCase`（吻合 03 章第 5.5 节示例），线上 CBOR/JSON 键名由生成的运行时类型描述符（`WitTypeDesc`）自动映射回 WIT 原始 `kebab-case`：

| WIT 类型 | TypeScript 类型 | 线上 CBOR / JSON 对齐规则 |
| --- | --- | --- |
| `bool` | `boolean` | bool |
| `u8`/`u16`/`u32`/`s8`/`s16`/`s32` | `number` | 整数，编码/解码时校验整数与位宽上下界 |
| `u64`/`s64` | `bigint` | CBOR 整数；JSON 超出 `2^53 - 1` 时编码为十进制字符串 |
| `f32`/`f64` | `number` | CBOR 最短无损 IEEE-754 浮点（f16/f32/f64）；JSON 非有限值用字符串 |
| `char` / `string` | `string` | UTF-8 文本，`char` 校验单 Unicode 标量值 |
| `list<u8>` | `Uint8Array` | CBOR byte string；JSON base64 |
| `list<T>` | `T[]` | 数组 |
| `tuple<A, B>` | `[A, B]` | 定长数组 |
| `option<T>` | `T \| null`（record 字段可选 `?: T \| null`） | `null` 或内层值（禁止 `option<option<T>>`） |
| `record` | `export interface Foo { ... }` | map，键为 WIT `kebab-case`，未知键忽略，缺失 `option` 视为 `null` |
| `enum`（封闭） | `"a" \| "b"` | 文本 `"case"`，未知分支报 `InvalidArgument` |
| `enum`（`@open`） | `"a" \| "b" \| { readonly $unknown: string }` | 未知分支解码为 `{ $unknown }`，重编码写回原分支名 |
| `variant`（封闭） | `{ tag: "caseA" } \| { tag: "caseB"; val: T }` | 无载荷为文本 `"case"`，有载荷为单键 map `{"case": payload}` |
| `variant`（`@open`） | 已知分支联合 `\| { readonly $unknown: string; readonly payload?: RawCborBytes }` | 未知分支保留原始载荷字节无损重编码；若载荷含标签 `40101` 或 `"$handle"` 立即拒绝（ADR-015） |
| `flags`（封闭） | `FlagName[]` | 按 WIT 声明顺序排列的文本数组 |
| `flags`（`@open`） | `{ flags: FlagName[]; $unknown?: string[] }` | 已知标志按声明顺序在前，`$unknown` 原样追加在后 |
| `result<T, E>` | `WitResult<T, E>`（`{ tag: "ok"; val: T } \| { tag: "err"; val: E }`） | `{"ok": ...}` 或 `{"err": ...}`，空分支编码为 `null` |
| `own<R>` / `borrow<R>` | 生成资源类 `R` | CBOR 标签 `40101(index)`；JSON `{"$handle": index}` |

### 2.3 客户端、服务端与资源句柄

每个包导出模块对象与类型，每个可调用接口导出：
- 常量：`INTERFACE`、`REQUIREMENT`、`FINGERPRINT`、`CONTRACT_TREE` 与 `registerAttributes()`；
- 客户端 `XxxClient`：
  - `static async lookup(ctx: HostContext, selector?: string): Promise<XxxClient>`
  - `static withService(ctx: HostContext, service: ServiceRef): XxxClient`
  - 一元方法返回 `Promise<R>`；流方法返回 `Promise<AsyncIterable<T>>` 或双向流元组；`result<stream<T>, E>` 自动读取并校验首帧 `{"ok": null}` / `{"err": E}`；
  - 若方法在 WIT 中标注 `@timeout(30s)` 或 `@timeout(none)`，自动注入默认 `InvokeOpts`（调用方显式指定时以调用方为准）。
- 服务端 `implementXxx(ctx: HostContext, impl: XxxHandler)` / `serveXxx(ctx: HostContext, impl: XxxHandler)`：
  - 支持 `async fn` 一元处理与 `async *generator` / `TypedSender` 流式处理；
  - 自动管理实例级 `ObjectTable`，处理资源构造返回 `R.local(resourceImpl)`、按 `object_id` 分派资源方法以及在收到 `$release` 时移除对象并回调 `onRelease?.()`。

---

## 3. `@zpf/plugin-sdk` 与 `zpf-js-host`（`packages/plugin-sdk`）

1. **零外部依赖标准 ESM**：代码位于 `packages/plugin-sdk/src/`，直接以标准 ES2022 模块（`.mjs` + `.d.ts`）提供，不引入任何第三方 npm 运行时依赖，彻底消除供应链风险并满足离线可复现运行要求。
2. **协议栈对齐**：
   - 完整实现 ZPP 4 字节大端分帧（受握手协商的 `max_frame_size` 约束）；
   - 默认 MessagePack 编码（原生 `bin` 二进制字段），设置 `ZPF_ZPP_CODEC=json` 时自动切换 JSON（base64 二进制字段）；
   - 实现对称 JSON-RPC 2.0 方法表：`zpp/hello`、`plugin/{init,start,stop,invoke,exportState,importState}`、`host/{register,registerAnonymous,unregister,lookupOne,lookupAll,release,invoke,log}`、双向 `stream/{open,frame,grant,cancel}`（JS 插件发起流分配奇数 `sid`，宿主发起流为偶数 `sid`，严格遵守发送窗口 `credit` 阻塞等待 `stream/grant`）、`$/cancel`（触发入站 `AbortSignal` 并通知宿主取消出站调用）、`$/ping` 与 `zpp/shutdown`。
   - 通过 `AsyncLocalStorage`（Deno 与 Node 20+ 均内置 `node:async_hooks` 兼容层）自动将当前入站调用的 `origin`、`traceparent` 与剩余 `deadline` 传播给出站 `host/invoke` 与 `stream/open`。
3. **双引擎与 `host_group` 托管入口（`zpf-js-host`）**：
   - 兼容 `stdio` 默认传输与 `--socket <uds_path>` UDS 传输；
   - 支持单插件模式与 `--group-control <uds_path>` 进程共享模式：同 `host_group` 进程在专属 `$DATA/run/` 控制套接字上接收宿主加载器下发的“挂载新插件 + 独立数据 UDS 路径”指令，在单进程内隔离运行多个插件实例并各自持有独立 ZPP 通道。

---

## 4. `zpf.loader.js`、通用 `exec` 加载器与 `zpf dev`

1. **`zpf.loader.js`（`crates/zpf-loader-js`）**：
   - 登记 `kind = js`；
   - 引擎发现：解析清单 `[runtime.js] engines`（默认 `["deno>=2", "node>=20"]`），按顺序在加载器 `config`（`deno_bin` / `node_bin`）或宿主 `PATH` 中定位可执行文件并执行 `--version` 校验版本约束；
   - 权限映射：
     - 清理全部环境变量（`env_clear`），仅注入生效权限 `env` 允许列表中的变量，工作目录设为 `$PLUGIN_DATA`；
     - Deno：传入 `--no-prompt`、`--no-Npm` / `--cached-only`（禁止运行时下载），按生效权限精确附加 `--allow-read=<包目录,sdk目录,$PLUGIN_DATA,授权路径>`、`--allow-write=<$PLUGIN_DATA,授权路径>`、`--allow-net=<hosts>`、`--allow-env=<vars>`、`--allow-run=<cmds>`，以及 `[runtime.js] memory_limit` 对应的 `--v8-flags=--max-old-space-size=<MiB>`；
     - Node 20+：传入 `--max-old-space-size=<MiB>`、实验/正式权限标志 `--permission --allow-fs-read=... --allow-fs-write=...`（含 `process.spawn` 时加 `--allow-child-process`），同时通过环境变量将 `net` 允许列表传给 `zpf-js-host` 在进程内包裹 `globalThis.fetch` 实施主机端口白名单检查；
   - 调试安全检查（03 章第 5.4 节 & ADR-010）：
     - 若开启 `[debug] inspect = true`：当应用配置或加载器处于生产环境时直接拒绝加载（`PermissionDenied`）；开发环境下强制附加 `--inspect=127.0.0.1:0`（绝不允许绑定 `0.0.0.0` 或外部网卡）并打印 `WARN` 级安全警示。
2. **通用 `exec` 加载器**：
   - 登记 `kind = exec`；复用 `zpf-loader-proc` 的进程管理底座、UDS/stdio 传输、`env_clear`、心跳超时、`zpp/shutdown` 宽限回收与在途 `origin` 校验，直接执行插件清单 `runtime.entry` 指定的可执行程序（传入 `--socket <uds>` 或默认 `stdio` 及 `ZPF_PLUGIN_ID`、`ZPF_PLUGIN_DATA`）。
3. **`zpf dev <app.toml>`**：
   - 在 `zpf-cli` 中预置注册 `wasm`、`proc`、`exec`、`js` 四类官方加载器，使 `zpf run` 与 `zpf dev` 均开箱支持多运行时应用；
   - `zpf dev` 以开发模式启动目录插件（免签名），后台监控各已加载目录插件的文件修改时间戳与内容哈希；检测到文件变更时，对变更插件执行优雅停止、卸载旧槽位并重新装入激活（开发期简化重载，不要求零丢调用）。
