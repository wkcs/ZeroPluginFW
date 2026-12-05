# Zero Agent（示例 E1 & M6：基于 zpf 构建的全插件化 AI Coding Agent）

> **定位（[ADR-017](../../docs/adr/ADR-017-路线图调整与示例定位.md)）**：本目录是一个**独立的 Cargo 工作区**，仅通过 `zpf` 公开 crate（`zpf-sdk`、`zpf-sdk-macros`、`zpf-bindgen`、`zpf-codec`、`zpf-kernel`、`zpf-contract-kernel`、`zpf-pack`、`zpf-plan`）构建，用于真实检验设计文档 [第 09 章](../../docs/design/09-场景示例-Agent.md) 的静态组装、`.zpk` 签名分发与运行期动态热插拔/热升级能力。框架代码对 `zero.*` 零反向依赖。

## 1. 插件架构一览

| 插件 / 单元 | 角色 | 演示的框架能力 |
| --- | --- | --- |
| `contracts/zero.wit` & `zero-contracts` | 领域契约集与编译期 `zpf-bindgen` 生成 | `@open` 开放变体（ADR-015）、`@timeout(...)` / `@timeout(none)` 方法级超时（M3.5 ⑤）、`zpf:kernel@1.0.0` 元契约强类型客户端绑定 |
| `zero.tool` / `zero.mcp` | 纯契约包（`loader = "none"`） | 契约归属与代码实现解耦，独立打包签名 `.zpk` |
| `zero.llm` | 多供应商 LLM 路由器 | `lookup_all` 服务发现、`vendor=*` 属性选择器路由、故障自动回退（fallback） |
| `zero.llm.mock` | 本地确定性模拟供应商 | 流式 `chat-chunk` 增量传输、无状态蓝绿热升级（`0.1.0 -> 0.1.1`）与新供应商热加载 |
| `zero.llm.openai` | OpenAI 兼容 HTTP 供应商 | **`activation = "lazy"` 插件懒激活（M3.5 ③）**、运行期 `update-grants` 权限收紧 |
| `zero.exec` | 受限执行沙箱签发服务 | **权限能力对象化（ADR-016 第 3 小节）**：签发限定目录/命令白名单/超时的 `own<lease>` 能力句柄，丢弃时自动 `$release` 回收 |
| `zero.tool.fs` | 工作区文件工具集 | 单插件注册 4 项 `zero.tool/tool@1.0.0`（`fs.read`/`fs.write`/`fs.edit`/`fs.grep`）、`Metadata.origin` 防混淆代理鉴权 |
| `zero.tool.shell` | Shell 命令执行工具 | 自身零 `process.spawn` 静态权限，支持运行期 `UnloadPolicy::Detach` 热卸载而不中断会话 |
| `zero.mcp.bridge` | MCP 工具桥接器 | **`Active` 期运行期动态 `register` / `unregister`（M3.5 ①）**：运行中挂载/卸载外部工具立即可见 |
| `zero.hook.audit` | 安全拦截与审计 Hook | `zpf.priority = 100` 优先级排序、`Allow` / `Deny` / `Rewrite` 封闭安全决策、输出脱敏 |
| `zero.agent` | 核心 ReAct 会话循环 | `resource agent-session` 匿名能力对象、**`upgrade = "stateful"` 有状态蓝绿热升级（`export_state` / `import_state`）与 `resume-session` 会话无缝恢复** |
| `zero.sdk.agent` | 面向开发者的简化 SDK | `ask` / `run` / `chat` 命名会话复用、底层能力对象失效后自动 `resume-session` 重连 |
| `zero-cli`（`zero-agent`） | 终端 REPL / 单次问答 / stdio ACP / `--zpk` 分发入口 | 零监听端口（ADR-010），支持静态嵌入式 `Boot` 与签名 `.zpk` + `TrustStore` + `zpf.lock`（`--locked`）纯动态启动 |

## 2. M6 签名 `.zpk` 分发与第 09 章第 6 节动态场景覆盖

`crates/zero-cli/src/zpk_dist.rs` 与 `crates/zero-cli/tests/m6_dynamic_zpk.rs` 端到端验证了：
- **签名 `.zpk` + `catalog.toml.sig` + `TrustStore` + `zpf.lock`（`--locked`）**：全部 12 个契约与业务包打包并由 Ed25519 密钥签署，经 PubGrub 求解写出 `zpf.lock`，零静态业务插件冷启动并拦截配置漂移与包篡改；
- **6.1 运行期热加载新供应商**：不停机 `lifecycle.install("zpk:zero.llm.anthropic-0.2.0.zpk")`，立即可路由 `anthropic/claude-sonnet`，同时拦截未信任密钥签署的恶意 `.zpk`；
- **6.2 无状态热升级供应商**：不停机 `lifecycle.upgrade("zero.llm.mock", "zpk:zero.llm.mock-0.1.1.zpk")` 蓝绿切换；
- **6.3 运行期热卸载工具**：`lifecycle.unload("zero.tool.shell", UnloadPolicy::Detach)`，后续调用优雅返回工具不可用而不崩会话；
- **6.4 有状态热升级核心编排插件**：`lifecycle.upgrade("zero.agent", "zpk:zero.agent-1.1.0.zpk")` 跨版本迁移会话状态，旧能力对象句柄自动失效，`zero.sdk.agent` 通过 `resume-session` 无缝恢复多轮历史；
- **6.5 运行期动态调整授权与安全审计流**：`lifecycle.update_grants` 动态收紧 `zero.llm.openai` 网络授权、拦截超清单提权，并通过 `lifecycle.audit` 流实时观测 `ManagementOp` 与 `GrantsUpdated` 审计事件。

## 3. 快速运行与测试

在本目录（`examples/zero-agent/`）下直接运行标准 Cargo 命令：

```bash
# 静态检查（零警告）与全部端到端集成测试（含 E1 与 M6 .zpk 动态场景）
cargo clippy --all-targets -- -D warnings
cargo test

# 单次指令执行（嵌入式静态模式）
cargo run -p zero-cli -- --prompt "@read README.md"

# 单次指令执行（M6 签名 .zpk + TrustStore + zpf.lock 纯动态模式）
cargo run -p zero-cli -- --zpk --prompt "@read README.md"

# 启动交互式终端 REPL
cargo run -p zero-cli
```
