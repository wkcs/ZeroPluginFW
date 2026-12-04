# Zero Agent（示例 E1：基于 zpf 构建的全插件化 AI Coding Agent MVP）

> **定位（[ADR-017](../../docs/adr/ADR-017-路线图调整与示例定位.md)）**：本目录是一个**独立的 Cargo 工作区**，仅通过 `zpf` 公开 crate（`zpf-sdk`、`zpf-sdk-macros`、`zpf-bindgen`、`zpf-codec`、`zpf-kernel`、`zpf-contract-kernel`）构建，用于真实检验设计文档 [第 09 章](../../docs/design/09-场景示例-Agent.md) 的架构设计。框架代码对 `zero.*` 零反向依赖。

## 1. 插件架构一览

| 插件 / 单元 | 角色 | 演示的框架能力 |
| --- | --- | --- |
| `contracts/zero.wit` & `zero-contracts` | 领域契约集与编译期 `zpf-bindgen` 生成 | `@open` 开放变体（ADR-015）、`@timeout(...)` / `@timeout(none)` 方法级超时（M3.5 ⑤）、跨包 `use` 与 `DirContractRegistry` 结构指纹校验 |
| `zero.tool`（`plugins/zero-tool/`） | 纯契约包（`loader = "none"`） | 契约归属与代码实现解耦 |
| `zero.llm` | 多供应商 LLM 路由器 | `lookup_all` 服务发现、`vendor=*` 属性选择器路由、故障自动回退（fallback） |
| `zero.llm.mock` | 本地确定性模拟供应商 | 流式 `chat-chunk`（`TextDelta` + `ToolCall` + `Done`）增量传输 |
| `zero.llm.openai` | OpenAI 兼容 HTTP 供应商 | **`activation = "lazy"` 插件懒激活（M3.5 ③）**、环境变量间接读取密钥（07 章第 6 节） |
| `zero.exec` | 受限执行沙箱签发服务 | **权限能力对象化（ADR-016 第 3 小节）**：签发限定目录/命令白名单/超时的 `own<lease>` 能力句柄，丢弃时自动 `$release` 回收 |
| `zero.tool.fs` | 工作区文件工具集 | 单插件注册 4 项 `zero.tool/tool@1.0.0`（`fs.read`/`fs.write`/`fs.edit`/`fs.grep`）、`Metadata.origin` 防混淆代理鉴权 |
| `zero.tool.shell` | Shell 命令执行工具 | 自身零 `process.spawn` 静态权限，完全依赖向 `zero.exec` 申请受限 `lease` 能力对象 |
| `zero.mcp.bridge` | MCP 工具桥接器 | **`Active` 期运行期动态 `register` / `unregister`（M3.5 ①）**：运行中挂载/卸载外部工具立即可见 |
| `zero.hook.audit` | 安全拦截与审计 Hook | `zpf.priority = 100` 优先级排序、`Allow` / `Deny` / `Rewrite` 封闭安全决策、输出脱敏 |
| `zero.agent` | 核心 ReAct 会话循环 | `resource session` 匿名能力对象、多轮工具编排、流式 `agent-event` 推送 |
| `zero.sdk.agent` | 面向开发者的简化 SDK | `ask` / `run` / `chat` 命名会话复用与 `presets` 预设 |
| `zero-cli`（`zero-agent`） | 终端 REPL / 单次问答 / stdio ACP 入口 | 零监听端口（ADR-010），嵌入式 `Boot` 启动 |

## 2. 快速运行与测试

在本目录（`examples/zero-agent/`）下直接运行标准 Cargo 命令：

```bash
# 静态检查（零警告）与全部端到端集成测试
cargo clippy --all-targets -- -D warnings
cargo test

# 单次指令执行（例如读取当前目录 README.md）
cargo run -p zero-cli -- --prompt "@read README.md"

# 启动交互式终端 REPL
cargo run -p zero-cli
```
