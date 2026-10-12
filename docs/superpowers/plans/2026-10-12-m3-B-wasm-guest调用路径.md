# M3-B wasm guest 调用路径 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `zpf.loader.wasm` 装入实现 `zpf:guest@1` 的组件，native 与 wasm 可以互相做一元调用、流、取消和句柄传递。

**Architecture:** 新 crate `zpf-loader-wasm` 依赖 wasmtime 46，在 `init` 里 `register_loader("wasm")`。`load` 用 `wasmtime::component::bindgen!` 实例化组件，把返回的适配对象填成 `ZInstance`。宿主导入里会进内核的函数是 async 的，用来挂起 fiber。本计划只有 `serial`（池大小固定为 1）。trap 一律是 `fatal` 的 `PluginFault`，不换实例。权限允许名单、实例池、epoch、fuel、换实例属于计划 C。

**Tech Stack:** wasmtime 46、wasmtime-wasi 46、wasmtime-wasi-http 46、wit-bindgen 0.58、target `wasm32-wasip2`。工作区 `rust-version` 提到 `1.94`（wasmtime 46 的最低 rustc）。

## Global Constraints

- 设计依据：`docs/superpowers/specs/2026-10-12-m3-wasm加载器-design.md` 第 3、5 节，以及第 4.3 节的重入（重入的专门测试放在计划 C，本计划只保证池大小为 1 时第二次进入同一插件不会死锁：没有空闲实例就返回 `Unavailable`）。
- 前置：计划 A 已合并。`LoaderTable`、`DeferredLoaderFactory`、`ZLoadRequest` 已存在。
- commit message、文档、注释全部使用中文。不要 push。
- 每个任务结束前：`cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`。wasm guest 不在 workspace members 里，这三条不会编译它们；计划里的一致性测试自己调用 `cargo build --target wasm32-wasip2 --offline`。
- `zpf-kernel` 的依赖树不得出现 wasmtime。只允许 `zpf-loader-wasm` 依赖它。
- guest world 以 spec 第 5 节的 WIT 为准，写到 `crates/zpf-loader-wasm/wit/guest.wit`，不要再改字段名。

## 已核对的 wasmtime 46 API

实现时直接用这些路径，不要换成预览 1 或 `wasmtime_wasi::preview2` 这种旧模块名：

- `wasmtime::Config::new`；`async_support(true)`；组件用 `wasmtime::component::{Component, Linker, ResourceTable}`。
- `wasmtime_wasi::p2::add_to_linker_async(&mut linker)`。状态类型实现 `wasmtime_wasi::p2::WasiView`，内部放 `WasiCtx` 与 `ResourceTable`。
- `wasmtime_wasi::WasiCtx::builder()` 配置环境变量和预打开目录。
- HTTP 出站在 `wasmtime-wasi-http`，用该 crate 46 版文档里的 `add_to_linker`（async 变体）。world 导入了 `wasi:http/outgoing-handler@0.2.0`，不链接它，组件无法实例化。
- 宿主绑定用 `wasmtime::component::bindgen!({ path: "wit/guest.wit", world: "zpf-plugin", async: true })`。

本计划链接真实的 WASI 0.2，并预打开 `$PLUGIN_DATA`（目录不存在就创建）。不检查 `net` / `fs` 允许名单，那是计划 C。

---

### Task B1：crate 脚手架与 rustc 版本

**Files:**
- Create: `crates/zpf-loader-wasm/Cargo.toml`、`src/lib.rs`、`wit/guest.wit`
- Modify: 根 `Cargo.toml` 的 `members` 与 `rust-version`

- [ ] **Step 1：把 `wit/guest.wit` 写成 spec 第 5 节的全文**

包名 `zpf:guest@1.0.0`，world 名 `zpf-plugin`。不要增删接口。

- [ ] **Step 2：Cargo.toml**

```toml
[package]
name = "zpf-loader-wasm"
version.workspace = true
edition.workspace = true
license.workspace = true
rust-version.workspace = true

[lib]
crate-type = ["cdylib", "rlib"]

[dependencies]
zpf-sdk.workspace = true
zpf-abi.workspace = true
tokio.workspace = true
wasmtime = { version = "46", features = ["async", "component-model"] }
wasmtime-wasi = "46"
wasmtime-wasi-http = "46"
```

根 `Cargo.toml`：`rust-version = "1.94"`，`members` 加入 `crates/zpf-loader-wasm`。`[workspace.dependencies]` 增加 `zpf-loader-wasm = { path = "crates/zpf-loader-wasm" }`。如果 `async` 或 `component-model` 在 46 里已经是默认特性，保留这两项显式开启，不要关掉 `default`。

`src/lib.rs` 先只导出一个会失败的 `load` 占位，让 `cargo check -p zpf-loader-wasm` 能编过。插件入口在 B2。

- [ ] **Step 3：确认内核没有带上 wasmtime**

Run: `cargo tree -p zpf-kernel -e normal`
Expected: 输出不含 `wasmtime`。

Run: `cargo check -p zpf-loader-wasm`
Expected: 成功。若 rustc 低于 1.94，停止并说明需要升级 rustc，不要改去钉一个更旧的 wasmtime。

```bash
git commit -m "$(cat <<'EOF'
feat(loader-wasm): 建立 zpf-loader-wasm，工作区 rustc 提到 1.94

EOF
)"
```

---

### Task B2：登记加载器并实例化组件

**Files:**
- Modify: `crates/zpf-loader-wasm/src/lib.rs`
- Create: `crates/zpf-loader-wasm/src/load.rs`、`src/adapter.rs`
- Test: `crates/zpf-loader-wasm/tests/instantiate.rs`

- [ ] **Step 1：写一个最小 guest，并写失败测试**

`crates/zpf-conformance/plugins/echo-provider-wasm/` **不要**加入 workspace `members`。它的 `Cargo.toml` 独立，`crate-type = ["cdylib"]`，依赖 `wit-bindgen = "0.58"`。`src/lib.rs`：

```rust
wit_bindgen::generate!({
    path: "../../../zpf-loader-wasm/wit/guest.wit",
    world: "zpf-plugin",
});

struct Echo;

impl Guest for Echo {
    fn init(_config: Vec<u8>) -> Result<(), Error> { Ok(()) }
    fn start() -> Result<(), Error> { Ok(()) }
    fn stop() -> Result<(), Error> { Ok(()) }
    fn handle_invoke(call: Call) -> Result<Reply, Error> {
        Ok(Reply { payload: call.payload, codec: call.codec, handles: Vec::new() })
    }
    fn handle_stream(_call: Call, _sid: u64) -> Result<(), Error> { Ok(()) }
    fn export_state() -> Result<Vec<u8>, Error> { Ok(Vec::new()) }
    fn import_state(_state: Vec<u8>) -> Result<(), Error> { Ok(()) }
}

export!(Echo);
```

生成宏的 trait 名以 wit-bindgen 0.58 的实际输出为准（可能是 `Guest` 或 `exports::plugin::Guest`）。编译不过时打开 `cargo expand` 或读生成文档，改 impl 的路径，不要改 WIT。

测试 `instantiate.rs` 用 `std::process::Command` 跑：

```text
cargo build --manifest-path crates/zpf-conformance/plugins/echo-provider-wasm/Cargo.toml --target wasm32-wasip2 --offline
```

然后调用 `zpf_loader_wasm::load_component(path)`，再对适配对象的 `invoke` 发载荷 `b"hi"`，期望原样返回。本任务可以先不经过内核，直接测加载器的 Rust API：`pub fn spawn_for_test(path: &Path) -> Arc<dyn Instance>` 不作为最终公共 API 长期保留；内核路径的接入放在 B6。这个测试函数可以是 `#[cfg(test)]` 不可见的集成测试专用 `pub fn load_for_test`。

没有 `wasm32-wasip2` 时，测试失败信息必须包含 `rustup target add wasm32-wasip2`。不要 `return` 跳过。

Run: `cargo test -p zpf-loader-wasm --test instantiate`
Expected: FAIL，函数未实现或组件装入失败。

- [ ] **Step 2：实现装入**

`Engine` 全局一个，`Config::async_support(true)`。`Linker` 调用 `add_to_linker_async`，再链接 HTTP。`bindgen!` 生成的 `ZpfPlugin::instantiate_async` 得到 guest 导出。

`ZLoaderVTable.load`：

- 读 `ZLoadRequest`，`size` 不足则返回 `status::INCOMPATIBLE`。
- 用请求里的 `path` 调 `Component::from_file`。
- 创建 `$PLUGIN_DATA`。权限 TOML 里如果有 `fs.write` 或 `fs.read` 的 `$PLUGIN_DATA` 路径，用那个；解析失败就从进程当前目录下的 `.zpf/plugins/<从路径文件名得不到插件名时用固定测试目录>` 创建。正式路径以权限 TOML 里的 `fs.write` 最后一项中包含 `/plugins/` 的那个为准（计划 A 保证 `$PLUGIN_DATA` 在 `fs.write` 里）。
- 成功则把适配对象写成 `ZInstance`：`this` 指向 `Box<Adapter>`，`vtable` 是静态 `ZInstanceVTable`。
- `destroy` 归还 `Box`。`init` / `start` / `stop` 调用 guest 同名导出，把 `result` 转成 `ZResult`。`invoke` 在本任务调用 `handle-invoke` 并回传 `payload` 与 `codec`。

插件入口：`zpf_sdk` 的 `#[zpf_plugin]` 或手写 `zpf_plugin_entry_v1`。`init` 里调用 `ctx.register_loader("wasm", this, &LOADER_VTABLE)`。清单 `loader = "native"`，`[[provides]]` 为 `zpf.kernel/loader@1.0.0`，属性 `kind = "wasm"`。静态描述 `pub static PLUGIN: StaticPlugin` 同时提供，供 B6 使用。

`invoke` 期间如果 guest 再次调用会进入同一插件的宿主函数，而池里没有第二份实例：宿主函数返回 `error { code: 2, message: "没有空闲实例", retryable: true }`（`Unavailable`），不要往队列里放。

- [ ] **Step 3：测试通过并提交**

产物必须能被 `Component::from_file` 接受。如果 `wasm32-wasip2` 产出的是 core module 而不是组件，在构建命令后加 `wasm-tools component new`，并把这条写进 `echo-provider-wasm` 的构建脚本，测试仍只调用一个构建入口。

```bash
git commit -m "$(cat <<'EOF'
feat(loader-wasm): 装入 zpf:guest@1 组件并完成一元调用

EOF
)"
```

---

### Task B3：入站与出站的一元调用

**Files:**
- Create: `crates/zpf-loader-wasm/src/host_impl.rs`
- Modify: `crates/zpf-loader-wasm/src/adapter.rs`
- Modify: `crates/zpf-conformance/plugins/echo-provider-wasm/src/lib.rs`（方法 `fail`、未知方法）
- Create: `crates/zpf-conformance/plugins/echo-consumer-wasm/`（`handle-invoke` 里对 `ping` 调用 `host.invoke`）

- [ ] **Step 1：扩展 echo，并写失败测试**

提供者：

- `echo`：载荷原样，`codec` 原样。
- `fail`：载荷是十进制错误码，返回对应 `error`，`retryable` 与内核 `ErrorCode::default_retryable` 一致。消息包含「fail 方法按请求失败」。
- 其他方法：`InvalidArgument`（code 4）。

消费者：`init` 里 `lookup-one("test.echo/echo@^1", none)` 并把句柄存起来；`ping` 调用 `host.invoke`，把应答载荷返回。接口名用一致性测试里 native echo 实际注册的那个（读 `crates/zpf-conformance/plugins/echo-provider` 的 `register` 调用，原样复制）。

测试仍走 `load_for_test`：构造一个假的 `ZHostApi`，`invoke` 函数指针把方法名和载荷记下来并完成 `ZResult`。断言 guest 消费者的 `ping` 确实调用了这个函数指针，且 `caller` 传空（由内核填）。假 `ZHostApi` 的 `size` 用 `size_of::<ZHostApi>()`。

- [ ] **Step 2：实现宿主导入**

`bindgen!` 的 host 实现把调用转成 `ZHostApi` 上的函数：

| guest | ZHostApi |
| --- | --- |
| `register` | `register`，属性用内核已有的字符串列表编码（4 字节小端长度 + 字节） |
| `register-anonymous` | `register_anonymous(token)` |
| `unregister` | `unregister(registration)` |
| `lookup-one` | `lookup_one`，mode 固定 0 |
| `lookup-all` | `lookup_all`，把 payload 里的 8 字节小端句柄收成 `list<handle>` |
| `release` | `release_handle` |
| `invoke` | `invoke`。`call_id` 用 guest 传入的 `id`。`caller` 与 `origin` 传空字节。`deadline-ms` 写成 `ZCall.deadline_ms`，`None` 为 0 |
| `cancel` | `cancel(call_id)` |
| `log` | `log` |

`invoke` 是异步完成的。宿主函数里 `tokio::sync::oneshot` 等待 `ZCompletion`，这个等待发生在 wasmtime 的 async 宿主函数里，从而挂起 fiber。不要在宿主函数里 `block_on` 当前 runtime。加载器自己持有一份 `tokio` runtime 仅当测试没有 runtime；从内核进来时 `Instance::invoke` 已经在内核的 runtime 上，直接 `.await`。

入站 `handle-invoke`：把 `ZCall` 填成 guest 的 `call`。`object-id` 用 `ZCall.object_id`。`caller`、`origin`、`traceparent`、`headers`、`deadline_ms` 从 `ZCall` 解码。句柄列表用 `zpf_abi::HandleList`，位 63 原样传递。

应答：`reply.handles` 里任何一项位 63 被置位，向内核返回 `PluginFault`（`fatal = true`），不要把这张表写进 `ZResult`。

- [ ] **Step 3：测试通过并提交**

```bash
git commit -m "$(cat <<'EOF'
feat(loader-wasm): 接通 guest 与内核之间的一元调用

EOF
)"
```

---

### Task B4：流、取消、背压

**Files:**
- Modify: `crates/zpf-loader-wasm/src/adapter.rs`、`src/host_impl.rs`
- Modify: 两个 wasm echo 插件，补上与 native echo 相同的流方法（读 `crates/zpf-conformance/plugins/echo-provider/src/lib.rs` 的流分支，逐个移植）

- [ ] **Step 1：写失败测试**

用假 `ZHostApi.open_stream` / `stream_frame` / `stream_grant`：

- 内核 `open_stream` 进入 guest `handle-stream` 后，guest `stream-read` 在没有帧时不返回；测试推入一帧数据后它返回 `frame::data`。
- guest `stream-write` 在测试把额度设为 0 时不返回；测试 `grant(1)` 后它返回成功，并且假内核收到这一帧。
- 等待期间调用 `ZInstanceVTable.cancel(call_id)`，挂起的 `stream-read` 返回 code 7（`Cancelled`）。

- [ ] **Step 2：实现**

内核 `open_stream` 时，加载器生成 `stream-id`，调用 `handle-stream`。guest 的 `stream-read` 从内核这一端的接收队列取帧，空则等待。`stream-write` 调 `ZHostApi.stream_frame`；若内核的额度不足，等待 `stream_grant` 唤醒，不要返回错误。

guest `stream-open` 使用奇数 sid：从 1 开始，每次加 2，与 `zpf-sdk` 的分配方式一致（读 `crates/zpf-sdk/src/stream.rs` 里现有的下一个 sid，照做）。然后调 `ZHostApi.open_stream`。

`cancel` 取消该 `call_id` 上挂起的宿主等待，guest 得到 `cancelled`。不要把取消映射成 `PluginFault`。

- [ ] **Step 3：测试通过并提交**

```bash
git commit -m "$(cat <<'EOF'
feat(loader-wasm): 接通流、背压与取消

EOF
)"
```

---

### Task B5：句柄往返

**Files:**
- Modify: `crates/zpf-loader-wasm/src/host_impl.rs`、`adapter.rs`
- Modify: wasm echo，使 `object` 方法与 native 一致性用例要求的行为一致（读 `case_object_*` 与 native provider 的实现）

- [ ] **Step 1：写失败测试**

- 入站 `ZCall.handles` 含一个带位 63 的数和一个普通数。guest `handle-invoke` 看到的列表保留这一位。
- guest 应答 `handles: [7]`（位 63 为 0）。内核收到的 `ZResult.handles` 是 8 字节小端 `7`。
- guest 应答 `handles: [1 << 63]`。内核收到 `PluginFault`。
- guest 调用 `register-anonymous(7)`，假内核返回句柄 9。随后入站 `object_id = 7` 能被 guest 读到。

- [ ] **Step 2：实现并提交**

出站 `invoke` 的 `handles` 原样写入 `ZCall.handles`（小端 `u64`，含借用位）。入站同理。不要在加载器里清除位 63。

```bash
git commit -m "$(cat <<'EOF'
feat(loader-wasm): 句柄的借用位与匿名服务 token 原样通过

EOF
)"
```

---

### Task B6：经内核的双向一致性测试

**Files:**
- Modify: `crates/zpf-conformance/tests/common/mod.rs`、`cases.rs`（允许选择提供者或消费者为 wasm）
- Create: `crates/zpf-conformance/tests/wasm_native.rs`
- Modify: `crates/zpf-loader-wasm` 的清单，使 `Boot` 能静态链接 `PLUGIN`

- [ ] **Step 1：写失败测试**

`wasm_native.rs` 用 `Boot` 或 `KernelBuilder`：

- 静态链接 `zpf_loader_wasm::PLUGIN`。
- 方向一：echo 提供者是 wasm 组件（`loader = "wasm"`，`entry` 指向 B2 的产物），消费者仍是现有 native echo-consumer。
- 方向二：提供者是 native，消费者是 wasm。

两个方向都调用现有的：`case_unary_roundtrip`、`case_stream_and_backpressure`、`case_cancel`、`case_deadline_unary`、`case_deadline_stream`、`case_deadline_propagates_downstream`、`case_whoami_metadata`、`case_object_reply_invoke_and_release`、`case_object_borrow`、`case_object_own_transfer`、`case_object_provider_gone`、`case_lifecycle_order`、`case_i4_downstream_fault_is_unavailable`、`case_shutdown`。

`case_panic_isolation` 对 wasm 使用清单 `restart = "never"`。断言改成：错误码 `PluginFault`、插件进入 `Failed`、能力撤回。不要断言 native 那句 panic 文本。wasm 提供者增加方法 `panic`，函数体 `unreachable!()`。

这些 `case_*` 今天自己 `build_env`。给 `Options` 增加 `provider: Runtime::Native | Runtime::Wasm` 与 `consumer` 字段，默认都是 `Native`，现有 native 测试不用改调用。wasm 测试传 `Runtime::Wasm`。

Run: `cargo test -p zpf-conformance --test wasm_native`
Expected: 在实现完成前 FAIL。

- [ ] **Step 2：把加载器接到 Boot**

wasm 插件的清单 `loader = "wasm"`，`entry` 指向组件文件。应用配置把 `zpf.loader.wasm` 和这两个插件都列出来。静态 `PLUGIN` 的清单文本与磁盘上的 `zpf.toml` 一致。

deadline 用例依赖内核把剩余时间写进 `ZCall.deadline_ms`。确认适配对象入站时把这个字段放进 `metadata.deadline-ms`。wasm 消费者向外调用时，如果自己的入站调用带了 deadline，就把它放进出站 `meta`。读 native consumer 怎么做，照做。

- [ ] **Step 3：测试通过并提交**

`cargo test -p zpf-conformance --test static_native --test dynamic_native` 仍全部通过。

```bash
git commit -m "$(cat <<'EOF'
test(conformance): native 与 wasm 双向跑通调用、流、句柄与生命周期

EOF
)"
```
