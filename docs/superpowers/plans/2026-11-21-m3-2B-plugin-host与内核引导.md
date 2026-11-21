# M3-2B `zpf-plugin-host` 子进程宿主与内核 proc 引导 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 实现子进程宿主可执行程序 `zpf-plugin-host`（`dlopen` 既有 native 插件并通过 ZPP 透明双向桥接 `ZInstanceVTable` / `ZHostApi`），同时补齐内核 `boot/launch.rs` 对 `LoaderKind::Proc` 回退读取 `[runtime.native.targets]` 的引导逻辑。

**Architecture:** `zpf-plugin-host` 启动后先通过 `libloading` 加载插件动态库、校验 `ABI_MAJOR = 1, ABI_MINOR >= 1` 并调用 `entry.create`（传入 ZPP 代理版 `ZHostApi`）；随后向宿主发 `zpp/hello`（失败则携带 `load_error` 退出），握手成功后通过 `zpf_zpp::Connection` 把 `plugin/*` 与入站 `stream/*` 转给插件 `ZInstanceVTable`，把插件对 `ZHostApi` 的同步与异步调用转成 `host/*` 与出站 `stream/*`。

**Tech Stack:** Rust 2021、`zpf-abi`、`zpf-zpp`、`libloading`、`tokio`（`full` 中仅开启需要的 `io-std`/`io-util`/`macros`/`net`/`rt-multi-thread`/`sync`/`time`）、`bytes`、`tracing`。

---

## Global Constraints

- 设计依据：`docs/superpowers/specs/2026-11-21-m3-zpp与proc加载器-design.md` 第 5、6.1 节。
- 前置：计划 M3-2A（`zpf-zpp`）已完成。
- `zpf-plugin-host` **不得依赖** `zpf-kernel`；`zpf-kernel` **不得依赖** `zpf-zpp` 或 `zpf-plugin-host`。
- commit message、注释、文档全部使用中文；`git add` 具体文件，不要 `push`。
- 每个任务结束前在工作树根目录通过：`cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`。

---

### Task H1：内核 `boot/launch.rs` 支持 `LoaderKind::Proc` 回退读取 `[runtime.native.targets]`

**Files:**
- Modify: `crates/zpf-kernel/src/boot/launch.rs`
- Modify: `crates/zpf-kernel/tests/dependency_closure.rs`（增加断言 `zpf-kernel` 不依赖 `zpf-zpp`、`zpf-loader-proc`、`zpf-plugin-host`）

- [ ] **Step 1：写失败测试**

在 `crates/zpf-kernel/src/boot/launch.rs` 的 `tests` 模块新增 3 条测试：
1. `native_plugin_overridden_to_proc_resolves_target_artifact`：一份标准 `loader = "native"` 清单（没有 `entry`，只在 `[runtime.native.targets]` 里有当前 `HOST_TARGET` 的相对路径），应用配置写 `loader_override = "proc"`，配合假加载器登记 `kind = "proc"`，断言假加载器 `load` 收到的 `path` 是该目标动态库的绝对路径，插件正常启动为 `Active`；
2. `proc_manifest_with_explicit_entry_prefers_entry`：显式 `loader = "proc"` + `entry = "artifacts/plugin.so"` 清单正常把 `entry` 绝对路径交给 `proc` 加载器；
3. `proc_override_without_entry_or_host_target_fails_cleanly`：既无 `entry` 又无当前 `HOST_TARGET` 时插件在引导校验阶段被拒绝并进入 `Failed`，错误说明缺少目标或 `entry`。

Run: `cargo test -p zpf-kernel --lib native_plugin_overridden_to_proc_resolves_target_artifact`
Expected: FAIL（当前 `launch.rs` 报“清单缺少 `entry`”）。

- [ ] **Step 2：实现 `proc_artifact_relative` 并更新依赖闭包测试**

在 `crates/zpf-kernel/src/boot/launch.rs` 的 `LoaderKind::Proc` 分支：
- 若 `manifest.runtime.entry` 去掉首尾空白后非空，则用 `entry`；
- 否则从 `manifest.runtime.native.targets.get(HOST_TARGET)` 查找（若 `targets` 为空报“缺少 `entry` 且 `[runtime.native.targets]` 为空”，若无 `HOST_TARGET` 报不支持当前目标并列出可用目标）；
- 统一经 `artifact_path(root, relative)`、`ensure_artifact_file(&path)`、`std::path::absolute(&path)` 构造 `DeferredLoaderFactory`。
- 在 `crates/zpf-kernel/tests/dependency_closure.rs` 的 `forbidden` 列表追加 `"zpf-zpp"`、`"zpf-loader-proc"`、`"zpf-plugin-host"`。

- [ ] **Step 3：运行测试、门禁并提交**

Run: `cargo test -p zpf-kernel && cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings`
Expected: PASS

```bash
git add crates/zpf-kernel/src/boot/launch.rs crates/zpf-kernel/tests/dependency_closure.rs
git commit -m "feat(kernel): proc 加载支持优先 entry 并回退读取 native 目标产物"
```

---

### Task H2：`zpf-plugin-host` 脚手架、CLI、动态库装载与握手

**Files:**
- Modify: `Cargo.toml`（加入 `crates/zpf-plugin-host` 到 `members`）
- Create: `crates/zpf-plugin-host/Cargo.toml`
- Create: `crates/zpf-plugin-host/src/main.rs`
- Create: `crates/zpf-plugin-host/src/args.rs`（CLI 解析与校验）
- Create: `crates/zpf-plugin-host/src/library.rs`（`libloading` 加载、符号与 ABI `major == 1 && minor >= 1` 校验、`LoadedPlugin` 封装）
- Create: `crates/zpf-plugin-host/src/wire.rs`（`ZBytes`、`ZCall`、`ZResult`、`ZFrame` 与 `zpf_zpp` 消息类型的无损互转，含 `HandleList` 与 `StrList`）
- Test: `crates/zpf-plugin-host/tests/handshake.rs`

- [ ] **Step 1：写失败测试**

在 `crates/zpf-plugin-host/tests/handshake.rs`（复用 `echo-provider`、`bad-abi`、`no-entry` 三个动态库，经独立 `--target-dir` 构建）测试：
1. 启动 `zpf-plugin-host --library <echo-provider> --transport stdio --codec msgpack --plugin-id test.echo@1.0.0#7q3kx2ab`：宿主端通过 `zpf_zpp::Connection` 收到 `zpp/hello`（`protocol_version == 1`、`load_error == None`），回复 `HelloResult` 后发 `zpp/shutdown`，子进程以退出码 `0` 退出；
2. 分别以 `bad-abi` 和 `no-entry` 启动 `zpf-plugin-host`：宿主端收到 `zpp/hello` 携带 `load_error: Some(err)`，`err.code == zpf_abi::status::INCOMPATIBLE`，随后子进程以非 0 退出码干净退出；
3. 以不存在的路径启动：收到 `load_error` 且 `code == zpf_abi::status::NOT_FOUND`；
4. 用 `--codec json` 与 `--transport uds --uds <sock>` 也能完成握手并正常退出。

Run: `cargo test -p zpf-plugin-host --test handshake`
Expected: FAIL（crate 尚未建立）。

- [ ] **Step 2：实现 `args.rs`、`library.rs`、`wire.rs` 与 `main.rs` 握手骨架**

关键安全与生命周期约定：
- `libloading::Library` 使用 `std::mem::forget` 或活到进程退出（不 `dlclose`，防止插件线程析构竞态，进程退出由 OS 回收）；
- `entry.create` 包在 `catch_unwind` 中，panic 映射为 `status::PLUGIN_FAULT` 的 `load_error`；
- `ZResult._pad[0]` 在 `wire.rs` 中与 `RpcErrorData.fatal` 准确双向映射（`code == PLUGIN_FAULT && _pad[0] == 1` ↔ `fatal: Some(false)`）；
- 同步 `ZHostApi` 代理先在 H2 放齐占位（H3 接入完整回调），确保 `echo-provider` 在 `create` 时可正常初始化 `HostInner`。

- [ ] **Step 3：运行测试、门禁并提交**

Run: `cargo test -p zpf-plugin-host && cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings`
Expected: PASS

```bash
git add Cargo.toml Cargo.lock crates/zpf-plugin-host
git commit -m "feat(plugin-host): 建立 zpf-plugin-host，实现动态库 ABI 校验与 ZPP 握手"
```

---

### Task H3：`zpf-plugin-host` 完整双向 C ABI ↔ ZPP 桥接（生命周期、一元调用、句柄、流与取消）

**Files:**
- Create: `crates/zpf-plugin-host/src/bridge.rs`（代理版 `ZHostApi` + `ZCompletion` 完成表 + 双向 `RpcHandler`）
- Modify: `crates/zpf-plugin-host/src/main.rs`
- Test: `crates/zpf-plugin-host/tests/bridge.rs`

- [ ] **Step 1：写失败测试**

在 `crates/zpf-plugin-host/tests/bridge.rs` 中，启动 `zpf-plugin-host` 分别装载真实的 `echo-provider` 与 `echo-consumer` cdylib，用测试宿主 `zpf_zpp::Connection` 直接测全套方法（覆盖 MessagePack 与 JSON 双编码）：
1. **生命周期与注册**：发 `plugin/init` -> 宿主收到 `host/register("test.echo/echo@1.0.0")` 返回注册号 `1`，`plugin/init` 返回成功；发 `plugin/start` 成功；
2. **一元调用、错误、元数据与 `panic`**：调 `echo`、`fail`、`whoami`（核对 `caller`、`origin` 三元组、`traceparent`）、`panic`（插件 panic 被 `zpf-sdk` 捕获为 `PluginFault`，经 ZPP 返回 `code == 9, fatal == true`）；
3. **取消与 deadline**：调 `sleep("600000")`，等进入后再发 `$/cancel`，插件收到取消并累计 `cancelled_count == 1`；
4. **能力对象与句柄**：调 `obj-new("7")` -> 宿主收到 `host/registerAnonymous(7)` 返回句柄 `9`，应答 `handles == [9]`；随后以 `object_id = 7` 调 `obj-whoami` 返回 `"object=7"`，调 `$release` 累加计数；
5. **双向流与背压**：宿主发 `stream/open`（偶数 `sid = 2`，`initial_credit = 2`）调 `count("10")` 与 `echo`，验证额度为 0 时挂起、发 `stream/grant` 后继续发出，发 `stream/frame(End)` 正常结束；
6. **出站调用与流（`echo-consumer`）**：宿主发 `plugin/init` -> 收到 `host/lookupOne("test.echo/echo@^1", mode=0)` 与 `host/invoke("echo", b"init")`；发 `ping`、发 `obj-stream`（收到子进程分配的奇数 `sid` 的 `stream/open`、`stream/frame`、`stream/grant`）；
7. **心跳、状态迁移与关闭**：发 `$/ping` 立即回 `{ seq }`；发 `plugin/exportState` 返回 `Unavailable`；发 `zpp/shutdown` 后插件 `destroy` 完成且子进程以退出码 `0` 退出；宿主强行断开通道（EOF）时子进程也立即退出不僵死。

Run: `cargo test -p zpf-plugin-host --test bridge`
Expected: FAIL。

- [ ] **Step 2：实现 `bridge.rs`**

关键实现细节（必须严密遵守）：
- **完成表安全**：采用类似 `crates/zpf-kernel/src/native/completion.rs` 的全局单调递增键 `HashMap<usize, Box<dyn FnOnce(ZResult) + Send>>`，防止插件重复完成引发释放后使用；所有 `extern "C"` 回调外层包 `catch_unwind`。
- **同步 `ZHostApi` 桥接防死锁**：`host_register`、`host_register_anonymous`、`host_unregister`、`host_lookup_one`、`host_lookup_all`、`host_release_handle` 由插件自身 Tokio 线程同步调用，向 `zpf-plugin-host` 的 Tokio 运行时 `rt_handle.spawn(async move { ... conn.request(...).await ... })` 并用 `std::sync::mpsc::Receiver::recv()` 同步等待结果；当闸门关闭或连接断开时立即返回 `status::UNAVAILABLE`，绝不永久阻塞！
- **异步 `ZHostApi` 桥接**：`host_invoke` 与 `host_open_stream` 立即复制借用的 `ZCall` 并记下 `(call_id -> rpc_id)` 映射（供 `host_cancel(call_id)` 发出 `$/cancel { id: rpc_id, call_id: Some(call_id) }`），异步 `conn.request` 拿到应答后触发插件 `ZCompletion.complete`；若 `ZHostApi` 闸门关闭则以 `CANCELLED` 完成所有未决 `ZCompletion`。
- **入站流与出站流**：`stream/open`、入站 `stream/frame` / `stream/grant` / `stream/cancel` 分别精确路由到 `(vtable.stream_open/frame/grant)` 与 `host_stream_frame/grant`；子进程侧收到 `$/cancel` 按 `call_id` 查在途入站调用表调 `(vtable.cancel)(this, call_id)`。
- **关闭与清理**：收到 `zpp/shutdown` 或连接 EOF 时，先置闸门关闭并唤醒所有同步/异步出站等待者，再通过 `tokio::task::spawn_blocking` 调用 `(vtable.destroy)(this)`，结束后退出进程。

- [ ] **Step 3：运行全工作区检查并提交**

Run: `cargo test -p zpf-plugin-host && cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings`
Expected: PASS

```bash
git add crates/zpf-plugin-host
git commit -m "feat(plugin-host): 实现完整双向 C ABI 到 ZPP 的调用、流、句柄与关闭桥接"
```
