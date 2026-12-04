# M3-4 设计规格：Wasm Guest SDK（`zpf-sdk-wasm`）与运行期动态调用工具（`zpf-dynamic` + `zpf call`）

- 日期：2026-12-04
- 状态：实施中
- 关联章节：[03-运行时与加载器](../../design/03-运行时与加载器.md) 第 3 节、[08-契约IDL与绑定生成](../../design/08-契约IDL与绑定生成.md) 第 8–9 节、[10-工程结构与路线图](../../design/10-工程结构与路线图.md)

---

## 1. 目标与边界

完成 M3 多运行时里程碑最后两项工具链交付，使 M3 100% 收官：

1. **`crates/zpf-sdk-wasm`**：封装 `zpf:guest@1`（`world zpf-plugin`）客户端/服务端样板与类型化契约运行时辅助，使 Rust 编写的 `wasm32-wasip2` 组件插件能直接配合 `zpf-bindgen` 生成的强类型 Rust 代码开发（覆盖一元调用、五种流形态、资源能力对象 `own`/`borrow`/`$release`、入站 `origin`/`traceparent`/`deadline` 上下文传播与 `export-state`/`import-state`）。
2. **`crates/zpf-dynamic` + `zpf call` CLI 子命令**：运行期加载 WIT 契约，按方法签名校验命令行 JSON 入参、执行 JSON ↔ 确定性 CBOR 无损转换，并通过宿主上下文完成动态一元调用与流式逐帧 JSON 输出（含 `result<stream<T>, E>` 首帧业务错误识别与 `@open` 开放变体透传）。

---

## 2. `crates/zpf-sdk-wasm` 设计

### 2.1 对接 `zpf-bindgen` 生成代码的零改动兼容策略

`zpf-bindgen`（`--lang rust`）生成的代码引用 `::zpf_sdk::HostContext`、`::zpf_sdk::contract::*`、`::zpf_sdk::InvokeOpts` 等路径，并生成 `async fn` 客户端与 `#[zpf_sdk::async_trait]` 服务端 trait。

由于 `zpf:guest@1` 的宿主导入（`host::invoke`、`host::stream-open`、`host::stream-read`、`host::stream-write`）在 guest 线性内存内为同步调用（由宿主侧 Wasmtime async fiber 挂起调度，不阻塞宿主线程）：

1. `zpf-sdk-wasm` 提供与 `zpf-sdk` 100% 同名同签名的公开 API（`HostContext`、`Call`、`Reply`、`Codec`、`Error`、`ErrorCode`、`Handle`、`ServiceRef`、`Arg`、`BindMode`、`InvokeOpts`、`StreamEnd`、`StreamSender`、`StreamReceiver`、`Plugin`、`contract::*` 与 `async_trait` 重导出）。
2. Wasm 组件 crate 在其 `Cargo.toml` 中通过包别名 `zpf-sdk = { package = "zpf-sdk-wasm", path = "..." }` 并调用 `zpf_sdk::export_wasm_plugin!(MyPlugin);` 即可**一字不改**编译 `zpf_bindgen::generate` 产出的 `bindings.rs`。
3. 内置零外部运行时依赖的轻量单线程协作式执行器（`block_on` + `spawn_local`）驱动 `Plugin` trait、`serve_*` 与本地进程内回路流的 `Future`，在单线程 `wasm32-wasip2` 组件内零开销完成异步分发。
4. 同时支持在宿主目标（`not(target_arch = "wasm32")`）上注入内存模拟宿主进行单元测试，因此 `zpf-sdk-wasm` 直接加入根工作区参与 `cargo clippy --workspace` 与 `cargo test --workspace`，并额外编译真实 `wasm32-wasip2` 测试组件通过 `zpf-kernel` + `zpf-loader-wasm` 完成端到端集成测试。

### 2.2 `export_wasm_plugin!` 宏与状态钩子

- `Plugin` trait 在 `zpf-sdk-wasm` 中额外提供可选的 `export_state(&self) -> Result<Vec<u8>>` 与 `import_state(&self, state: &[u8]) -> Result<()>` 默认空实现；
- `export_wasm_plugin!(MyPlugin)` 导出 `zpf:guest/plugin@1.0.0` 七个入口（`init`、`start`、`stop`、`handle-invoke`、`handle-stream`、`export-state`、`import-state`），并通过作用域栈保存当前入站 `Call` 的 `origin`、`traceparent` 与剩余 `deadline_ms`，在出站 `HostContext::invoke` / `open_stream` 时自动合并传播。

---

## 3. `crates/zpf-dynamic` 与 `zpf call` 设计

### 3.1 `crates/zpf-dynamic` 核心接口

依赖 `zpf-contract`、`zpf-codec`（开启 `dynamic` 特性）与 `zpf-kernel`：

- `DynamicCatalog`：从单个 `.wit` 文件或契约目录（含 `deps/`）加载并索引全部 WIT 包与展开接口（自动内置 `zpf:kernel@1.0.0` 元契约）。
- `ResolvedMethod`：按接口请求（如 `demo.calc/api@^1` 或精确 `demo.calc/api@1.0.0`）与方法名（支持 WIT `kebab-case`）定位 `ExpandedFunction`，识别其调用形态：
  - `Unary`
  - `ServerStream`（`-> stream<T>`）
  - `ServerStreamResult`（`-> result<stream<T>, E>`）
  - `ClientStream` / `Duplex` / `DuplexResult`（支持从 JSON 数组喂入客户端流数据帧）
- 参数编解码流水线：
  1. 将用户传入的 JSON 对象（键为参数名，缺省为空对象 `{}`）按除 `stream<I>` 外的参数列表构造 `XType::Record(params)`；
  2. 调用 `zpf_codec::decode(Format::Json, &params_record_ty, json_bytes)` 完成严格的 WIT 类型与数值边界校验，得到 `zpf_codec::Value`；
  3. 调用 `zpf_codec::encode(Format::Cbor, &params_record_ty, &val)` 生成确定性 CBOR 请求载荷；
  4. 收到应答或流数据帧后，调用 `zpf_codec::decode(Format::Cbor, &ret_ty, &cbor_bytes)` 再经 `zpf_codec::encode(Format::Json, &ret_ty, &ret_val)` 转为规范 JSON 输出。

### 3.2 `zpf call` CLI 语法

```text
zpf call --app <app.toml> [--contract <wit路径>] [--selector <选择器>] [--timeout <时长>] [--input-frames <JSON数组>] <接口要求> <方法名> [JSON参数]
```

- 启动应用内核（自动挂载内置 `wasm`/`proc`/`js`/`exec` 加载器与 `contracts/` 目录），注入受限诊断调用驱动插件对目标接口查找并发起动态调用（一元打印单行 JSON，流式逐帧打印一行 NDJSON），完成后优雅关闭内核并返回对应退出码。
