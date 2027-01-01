# ZeroPluginFW (`zpf`)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.94%2B-orange.svg)](rust-toolchain.toml)

**ZeroPluginFW (`zpf`)** 是一个秉持 **“一切皆插件（Everything is a Plugin）”** 理念的 Rust 微内核插件框架，专为 AI 时代软件的高频迭代、多语言生态融合与严苛安全隔离而设计。

在 `zpf` 中，微内核仅保留能力注册表、句柄所有权表、路由/流控调度、生命周期状态机与权限决策点；加载器、配置中心、结构化日志、包来源乃至核心业务编排全部以对等插件形态接入。

---

## 核心特性

- **极简微内核与零端口面**：`zpf-kernel` 保持最小依赖闭包（不含 Wasm 引擎、HTTP 客户端或求解器），框架与内置通信默认**不监听任何 TCP/UDP 网络端口**（[ADR-010](docs/adr/ADR-010-网络监听权限.md)）；唯一例外是受内核权限、安全策略与宿主审批管控的官方 `zpf.loopback` 一次性回环回调捕获（[ADR-021](docs/adr/ADR-021-一次性回环回调捕获.md)），跨进程通信全部基于本地 Unix Domain Socket 或单实例 Windows Named Pipe。
- **WIT 强类型契约与平滑演进**：以 WebAssembly Interface Types（WIT）定义领域接口，编译期自动生成 Rust 与 TypeScript 双端强类型绑定（含 `own<T>` / `borrow<T>` 资源句柄与五种流式 RPC 形态），原生支持 `@open` 开放变体（[ADR-015](docs/adr/ADR-015-开放变体.md)）与 `@timeout` 方法级超时，确保 AI 供应商协议高频扩展时旧插件无需重编即可向前兼容。
- **五种运行时加载器按需混布**：同一套契约下可透明混用不同语言与隔离强度的插件，消费者对提供者的运行形态完全无感：
  - `native`：进程内 C ABI（`zpf-abi`）零拷贝/微秒级调用，支持静态链接单二进制分发或动态库装入；
  - `wasm`：基于 Wasmtime Component Model（WASI P2）的内存与能力沙箱，支持 `.cwasm` AOT 预编译缓存与 Epoch 抢占中断；
  - `proc`：独立子进程运行原生插件（`zpf-zpp` 协议），崩溃自动隔离重启，叠加三平台操作系统级沙箱；
  - `js`：支持 Deno（默认强权限隔离）与 Node.js 双引擎运行 TypeScript / ESM 插件（`@zpf/plugin-sdk`）；
  - `exec`：将任意语言编写的外部可执行程序桥接为标准插件。
- **纵深防御安全模型**：
  - **防混淆代理（Confused Deputy）**：调用元数据内建不可伪造的 `origin` 完整调用链；
  - **权限能力对象化（[ADR-016](docs/adr/ADR-016-运行期授权调整.md)）**：将目录读写、命令执行等敏感操作封装为带租约的资源句柄 `own<lease>`，用完丢弃即自动触发 `$release` 回收；
  - **三平台 OS 级进程沙箱**：Linux（`Landlock + seccomp-bpf`）、macOS（`sandbox-exec` SBPL）、Windows（`AppContainer + Job Object + 最小权限 DACL`）；
  - **运行期动态授权调整**：支持通过 `zpf.kernel/lifecycle` 的 `update-grants` 在清单声明上限内实时收紧授权并输出 `audit` 审计流。
- **热插拔与无状态/有状态蓝绿升级**：支持运行期动态安装（`install`）、三策略安全卸载（`block` / `cascade` / `detach`）、无状态平滑切流升级以及基于 `export_state` / `import_state` 的有状态蓝绿热升级与失败自动回滚。
- **可复现供应链与分级信任**：确定性 `.zpk` 归档（`tar + zstd + CHECKSUMS.blake3`）、Ed25519 多角色签名（发布者 + 审计方背书）、分级信任库 `TrustStore`（`full` / `isolated` / `sandboxed` / `catalog`）、基于兼容槽位的 PubGrub/CDCL 回溯版本求解器与 `zpf.lock` 锁定校验。

---

## 架构概览

```mermaid
flowchart TB
    subgraph App["宿主应用 / CLI (zpf-cli / 嵌入式 Boot)"]
        Plan["规划层: zpf-plan (PubGrub 求解 / zpf.lock) + zpf-pack (.zpk 验签 / TrustStore / CAS)"]
    end

    subgraph Kernel["微内核 zpf-kernel"]
        Reg["能力注册表 & LiveServiceSet"]
        Router["调用路由 / 流背压控制 / Deadline 级联取消"]
        Handle["全局句柄所有权表 ($release 自动回收)"]
        ACL["ACL 鉴权 / origin 调用链 / Audit 审计流"]
        LC["内置元服务: zpf.kernel/registry & zpf.kernel/lifecycle & zpf.kernel/tty & zpf.kernel/scope & zpf.kernel/ext"]
    end

    subgraph Loaders["多运行时加载器层"]
        LNative["native (进程内 C ABI)"]
        LWasm["zpf.loader.wasm (Wasmtime P2)"]
        LProc["zpf.loader.proc (ZPP + OS 沙箱)"]
        LJs["zpf.loader.js (Deno / Node)"]
        LExec["zpf.loader.exec (通用进程)"]
    end

    subgraph Ecosystem["官方基础插件 & 业务插件生态"]
        CorePlugins["zpf.log / zpf.config / zpf.blob / zpf.source.http / zpf.source.git / zpf.loopback"]
        BizPlugins["领域插件 (如 examples/zero-agent 全插件化 AI Coding Agent)"]
    end

    App --> Kernel
    Kernel --> Loaders
    Loaders --> CorePlugins
    Loaders --> BizPlugins
```

---

## 仓库目录结构

```text
ZeroPluginFW/
├── crates/
│   ├── zpf-abi/               # 稳定 C ABI 头文件级定义（零外部运行时依赖）
│   ├── zpf-kernel/            # 微内核核心（注册表、路由器、状态机、ACL、内置系统服务）
│   ├── zpf-contract/          # WIT 契约解析器、语义指纹计算与兼容性演进分类器
│   ├── zpf-contract-kernel/   # DirContractRegistry 与内置 zpf:kernel@1.0.0 / zpf:kernel@2.0.0 元契约（事件发布/订阅统一归口至 zpf.kernel/ext@2.0.0 的 observe 模式）
│   ├── zpf-codec/             # 确定性 CBOR / MessagePack 编解码与资源句柄作用域
│   ├── zpf-bindgen/           # Rust 与 TypeScript 双语言契约代码生成器
│   ├── zpf-dynamic/           # 免预编译的运行期 WIT 动态 JSON <-> CBOR 桥接调用器
│   ├── zpf-sdk/               # 原生/进程外 Rust 插件开发 SDK 与 #[zpf_plugin] 宏
│   ├── zpf-sdk-wasm/          # Wasm Component (wasm32-wasip2) 插件侧 Guest SDK
│   ├── zpf-zpp/               # ZPP 跨进程多路复用帧协议（UDS / Windows Named Pipe）
│   ├── zpf-plugin-host/       # 原生进程外插件托管宿主可执行程序
│   ├── zpf-loader-wasm/       # Wasmtime 组件加载器（含 .cwasm AOT 缓存与能力收窄）
│   ├── zpf-loader-proc/       # 进程隔离加载器（三平台 OS 沙箱由 zpf-sandbox 提供）
│   ├── zpf-loader-js/         # JavaScript/TypeScript 加载器（Deno 优先，支持 Node）
│   ├── zpf-loader-exec/       # 跨语言通用可执行文件加载器
│   ├── zpf-sandbox/           # 三平台 OS 进程沙箱库（Linux Landlock+Seccomp / macOS sandbox-exec / Windows AppContainer+Job Object）
│   ├── zpf-pack/              # .zpk 确定性打包、防御性解包、Ed25519 签名、TrustStore 与 CAS
│   ├── zpf-plan/              # PubGrub/CDCL 版本求解器、能力环检查、zpf.lock 与分层配置
│   ├── zpf-cli/               # `zpf` 命令行工具（run/dev/bindgen/call/pack/sign/lock/...）
│   └── zpf-conformance/       # 跨加载器行为一致性套件、双 rustc ABI 测试与性能基准
├── packages/
│   └── plugin-sdk/            # `@zpf/plugin-sdk`（零外部依赖 JS/TS SDK 与 zpf-js-host）
├── plugins/                   # 官方基础、存储、包来源与受控回环插件（zpf.log / config / blob / source.http / source.git / loopback）
├── examples/
│   └── zero-agent/            # 独立 Cargo 工作区：全插件化 AI Coding Agent 完整示例（12 个插件/契约包）
└── docs/
    ├── design/                # 00~10 章完整系统架构设计规范
    └── adr/                   # ADR-001 ~ ADR-018 架构决策记录
```

---

## 快速开始

### 1. 环境准备

- **Rust**：`1.94.0` 或更高版本（含 `wasm32-wasip2` target，仓库附带 [`rust-toolchain.toml`](rust-toolchain.toml) 会自动匹配）
- **Node.js >= 20** / **Deno >= 2**（可选，用于运行 JS/TS 插件测试套件）

```bash
rustup target add wasm32-wasip2
```

### 2. 构建与运行测试

```bash
# 运行框架全工作区静态检查与测试
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 运行 @zpf/plugin-sdk JavaScript/TypeScript SDK 测试
npm --prefix packages/plugin-sdk test
```

### 3. 体验全插件化 AI Coding Agent 示例（`examples/zero-agent`）

[`examples/zero-agent`](examples/zero-agent/README.md) 是一个完全建立在 `zpf` 公开 API 之上的独立工作区，将 LLM 多供应商路由、受限命令沙箱租约（`zero.exec`）、文件读写编辑工具、MCP 动态工具桥接、安全审计 Hook、ReAct 会话循环与开发者 SDK 拆分为 12 个解耦插件：

```bash
# 运行示例工作区全部端到端测试（含签名 .zpk 锁文件启动与运行期热插拔/有状态蓝绿升级）
cargo test --manifest-path examples/zero-agent/Cargo.toml

# 单次执行编码指令（嵌入式静态链接模式）
cargo run --manifest-path examples/zero-agent/Cargo.toml -p zero-cli -- \
  --workspace examples/zero-agent --prompt "@read README.md"

# 以 Ed25519 签名 .zpk 包仓库 + TrustStore + zpf.lock (--locked) 纯动态模式启动执行
cargo run --manifest-path examples/zero-agent/Cargo.toml -p zero-cli -- \
  --zpk --workspace examples/zero-agent --prompt "@read README.md"
```

---

## 编写第一个插件（3 步极简示例）

**第 1 步：定义 WIT 契约（`contracts/greeter.wit`）**

```wit
package demo:greeter@1.0.0;

interface api {
  greet: func(name: string) -> string;
}
```

**第 2 步：声明插件清单（`zpf.toml`）**

```toml
schema = 1

[plugin]
name = "demo.greeter"
version = "1.0.0"
publisher = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k"

[runtime]
loader = "native"

[contract]
wit_package = "demo:greeter"

[[provides]]
interface = "demo.greeter/api@1.0.0"
```

**第 3 步：实现插件（`src/lib.rs`）**

```rust
use zpf_sdk::prelude::*;

// build.rs 中调用 zpf_bindgen::generate 生成强类型服务端与客户端绑定
include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
use demo_greeter::api::{self, Api, ApiServer};

struct GreeterImpl;

#[zpf_sdk::async_trait]
impl Api for GreeterImpl {
    async fn greet(&self, name: String) -> Result<String> {
        Ok(format!("你好，{name}！来自 ZeroPluginFW 插件。"))
    }
}

pub struct GreeterPlugin {
    server: ApiServer<GreeterImpl>,
}

#[zpf_plugin]
#[zpf_sdk::async_trait]
impl Plugin for GreeterPlugin {
    async fn init(ctx: &HostContext) -> Result<Self> {
        ctx.register(api::INTERFACE, &api::register_attributes())?;
        Ok(Self {
            server: api::serve_api(ctx, GreeterImpl),
        })
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        self.server.dispatch(call).await
    }
}
```

同一份插件既可以通过 `Boot::new().static_plugin(&demo_greeter_plugin::PLUGIN)` 静态编入单可执行文件，也可以打包签名为 `.zpk` 由 `native` 或 `zpf.loader.proc` 在运行期热装与蓝绿升级。

---

## `zpf` CLI 命令一览

| 命令 | 用途说明 |
| --- | --- |
| `zpf run <app.toml> [--locked]` | 解析并校验应用配置、锁文件与信任策略，按拓扑启动插件图并优雅停机 |
| `zpf dev <app.toml>` | 开发模式：目录插件免签名，监听文件变更自动执行热重载 |
| `zpf bindgen --contract <path> --lang rust\|ts` | 从 WIT 契约生成 Rust（`bindings.rs`）或 TypeScript（`bindings.ts`）强类型绑定 |
| `zpf call <app.toml> <interface> <method> <json>` | 免编译动态读取 WIT 契约，以 JSON 入参直接调试插件一元方法或流式方法 |
| `zpf keygen` | 生成 Argon2id + XChaCha20-Poly1305 加密保护的 Ed25519 发布者密钥文件 |
| `zpf pack` / `zpf sign` / `zpf verify` / `zpf inspect` | `.zpk` 包静态校验、确定性归档、多角色签名（支持 `--signer-cmd`）与解包审查 |
| `zpf catalog` / `zpf trust` | 构建并签署 `catalog.toml` 目录清单；管理 `$ZPF_HOME/trust.toml` 分级信任库与密钥轮换/吊销 |
| `zpf lock` / `zpf bundle` / `zpf gc` | 运行 PubGrub 求解生成 `zpf.lock`；导出全离线分发包目录；回收 CAS 未引用历史包 |

---

## 性能基准（Linux x86_64，`rustc 1.94.0` release）

| 基准场景 | 实测指标 |
| --- | --- |
| 进程内 `native` C ABI + CBOR 一元调用边界 | `min = 15.3 µs`，`p50 = 64.9 µs` |
| `native -> wasm`（Wasmtime P2 组件）一元调用 | `min = 24.4 µs`，`p50 = 106.0 µs` |
| 20 个 Wasm 插件冷启动（命中 `.cwasm` AOT 缓存，全量激活） | **`min = 34.41 ms`，`p50 = 36.40 ms`，`p99 = 39.53 ms`** |
| 20 个 Wasm 插件冷启动（开启 `activation = "lazy"` 按需懒激活） | **`p50 = 2.62 ms`** |

---

## 设计文档索引

完整设计规范位于 [`docs/design/`](docs/design/README.md)，关键架构决策记录位于 [`docs/adr/`](docs/adr/README.md)：

- [00-方案选型](docs/design/00-方案选型.md) · [01-内核与能力模型](docs/design/01-内核与能力模型.md) · [02-插件清单与标识](docs/design/02-插件清单与标识.md)
- [03-运行时与加载器](docs/design/03-运行时与加载器.md) · [04-生命周期与热插拔](docs/design/04-生命周期与热插拔.md) · [05-依赖与版本管理](docs/design/05-依赖与版本管理.md)
- [06-打包分发与信任](docs/design/06-打包分发与信任.md) · [07-安全与权限](docs/design/07-安全与权限.md) · [08-契约IDL与绑定生成](docs/design/08-契约IDL与绑定生成.md)
- [09-场景示例-Agent](docs/design/09-场景示例-Agent.md) · [10-工程结构与路线图](docs/design/10-工程结构与路线图.md)

---

## 开源许可

本项目基于 [MIT License](LICENSE) 开源。
