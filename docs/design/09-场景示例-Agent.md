# 09 场景示例：用插件组装一个 Agent

> **定位（ADR-017）**：本章是框架的**使用示例**，不是框架的组成部分。示例的代码和 `zero:*` 契约放在 `examples/zero-agent/` 下：它是独立的 Cargo 工作区，只通过 zpf 的公开 API（SDK、清单、契约工具链、命令行）使用框架，框架代码不得反向依赖它，它也不进入框架的里程碑。示例暴露出的框架缺口，必须先抽象成与领域无关的需求，再在框架内用中性名称（`test.*`、`demo.*`）的插件编写一致性测试。

本章用一个完整的 Agent 场景来检验前面各章的设计。需要强调的是：**框架本身对“Agent”一无所知**。下面出现的每一个契约、每一项能力，都由插件定义和提供；内核只负责加载这些插件，并在它们之间路由调用。

本章的插件分属两个发布者：

- **`zero.*` 插件**属于后续基于 zpf 开发的 **Zero Agent** 项目，由发布者 `zero` 发布。
- **`zpf.*` 插件**是 zpf 框架的官方插件，例如加载器，由发布者 `zpf` 发布。

## 1. 参与的插件

| 插件 | 运行时 | 拥有的契约 | 提供 | 需要 | 契约依赖 |
| --- | --- | --- | --- | --- | --- |
| `zero.llm` | native | `zero:llm`（types、provider、chat） | `zero.llm/chat@1.2.0` | `zero.llm/provider@^1`，many、lazy | 无 |
| `zero.llm.openai` | wasm | 无 | `zero.llm/provider@1.2.0`，属性 `vendor=openai` | 无 | `zero.llm ^1.2` |
| `zero.llm.anthropic` | js（Deno） | 无 | `zero.llm/provider@1.2.0`，属性 `vendor=anthropic` | 无 | `zero.llm ^1.2` |
| `zero.tool` | none（只有契约） | `zero:tool`（types、tool） | 无 | 无 | 无 |
| `zero.tool.fs` | wasm | 无 | `zero.tool/tool@1.0.0`，注册多次，属性分别为 `name=fs.read`、`name=fs.write` | 无 | `zero.tool ^1` |
| `zero.tool.shell` | proc（native 进程外） | 无 | `zero.tool/tool@1.0.0`，属性 `name=shell.exec` | 无 | `zero.tool ^1` |
| `zero.agent` | native | `zero:agent`（types、session、hook） | `zero.agent/session@1.0.0` | `zero.llm/chat@^1.2`；`zero.tool/tool@^1`，many、lazy；`zero.agent/hook@^1`，many、lazy | `zero.llm ^1.2`、`zero.tool ^1` |
| `zero.hook.audit` | wasm | 无 | `zero.agent/hook@1.0.0`，属性 `zpf.priority=100` | 无 | `zero.agent ^1` |
| `zero.sdk.agent` | native | `zero:sdk-agent`（api） | `zero.sdk.agent/api@1.0.0` | `zero.agent/session@^1` | `zero.agent ^1` |
| `zero.acp` | native | 无 | `zero.agent/hook@1.0.0`，属性 `zpf.priority=10`，用来转发权限请求；另外提供 `zero.tool/tool@1.0.0`，属性 `name=editor.fs.read`，用来读取编辑器缓冲区 | `zero.agent/session@^1` | `zero.agent ^1`、`zero.tool ^1` |
| `zpf.loader.wasm` | native | 无 | `zpf.kernel/loader@1`，属性 `kind=wasm` | 无 | 无 |
| `zpf.loader.js` | native | 无 | `zpf.kernel/loader@1`，属性 `kind=js` | 无 | 无 |
| `zpf.loader.proc` | native | 无 | `zpf.kernel/loader@1`，属性 `kind=proc` | 无 | 无 |

这张表体现了用户要求的几条关系：

- **`zero.llm` 定义公共的大模型接入规范**。供应商插件 `zero.llm.openai` 依赖这份规范来提供能力。框架本身不提供任何 LLM 规范。
- **`zero.agent` 依赖 `zero.llm`**，但它依赖的是 `zero.llm/chat` 这个**接口**，而不是某个具体的供应商。
- **hook、tool、sdk、acp 都是独立的插件**，各自通过契约挂接到 Agent 上。

## 2. 依赖关系

```mermaid
flowchart TB
  subgraph contracts [契约拥有者]
    llm["zero.llm 契约加路由"]
    tool["zero.tool 只有契约"]
    agent["zero.agent 契约加循环"]
  end
  openai["zero.llm.openai wasm"] -->|"provides zero.llm/provider"| llm
  anthropic["zero.llm.anthropic js"] -->|"provides zero.llm/provider"| llm
  fs["zero.tool.fs wasm"] -->|"provides zero.tool/tool"| tool
  shell["zero.tool.shell proc"] -->|"provides zero.tool/tool"| tool
  agent -->|"requires zero.llm/chat"| llm
  agent -->|"requires zero.tool/tool many"| tool
  audit["zero.hook.audit wasm"] -->|"provides zero.agent/hook"| agent
  sdk["zero.sdk.agent"] -->|"requires zero.agent/session"| agent
  acp["zero.acp"] -->|"requires zero.agent/session"| agent
  acp -->|"provides zero.agent/hook"| agent
  acp -->|"provides zero.tool/tool"| tool
```

**启动顺序**按 04 章第 3 节的规则计算。lazy 依赖不产生边，所以 `zero.llm` 与各供应商、`zero.agent` 与各工具和 hook 之间都没有强制顺序，它们可以并行启动：

1. 第 0 层：`zpf.loader.wasm`、`zpf.loader.js`、`zpf.loader.proc`、`zero.llm`
2. 第 1 层：`zero.llm.openai`、`zero.llm.anthropic`、`zero.tool.fs`、`zero.tool.shell`、`zero.hook.audit`。它们只依赖加载器。`zero.agent` 也在这一层，因为它在启动时只需要 `zero.llm/chat`
3. 第 2 层：`zero.sdk.agent`、`zero.acp`

## 3. 关键契约

### 3.1 `zero:llm`

完整定义见 08 章第 2.1 节。`provider` 和 `chat` 两个接口的形状相同，但**角色不同**：

- `provider` 由各个供应商实现。
- `chat` 由 `zero.llm` 路由器实现，供消费者使用。

消费者永远只依赖 `chat`，这样就可以在不改动消费者的前提下，引入路由、回退、限流、缓存等策略。

`zero.llm` 路由器的配置示例：

```toml
[plugins."zero.llm".config]
default_model = "openai/gpt-4.1"

[[plugins."zero.llm".config.routes]]
match = "openai/*"
selector = "vendor=openai"

[[plugins."zero.llm".config.routes]]
match = "anthropic/*"
selector = "vendor=anthropic"

[plugins."zero.llm".config.fallback]
on = ["rate-limited", "unavailable"]
to = ["anthropic/claude-sonnet"]
```

路由器通过 `lookup-all("zero.llm/provider@^1")` 持有一个 ServiceSet，再按 `selector` 从中挑选提供者。供应商插件加入或离开时，路由表会自动更新。

### 3.2 `zero:tool`

```wit
package zero:tool@1.0.0;

interface types {
  record tool-descriptor {
    name: string,
    description: string,
    parameters-schema: string,       // JSON Schema 文本
  }
  record tool-output { content: string, is-error: bool }
  /// @open
  variant tool-error { invalid-arguments(string), denied(string), failed(string) }
}

interface tool {
  use types.{tool-descriptor, tool-output, tool-error};
  describe: func() -> tool-descriptor;
  call: func(arguments-json: string) -> result<tool-output, tool-error>;
}
```

`zero:tool` **刻意不依赖** `zero:llm`。工具是一个通用的概念，不只是 LLM 会用到它，脚本、工作流引擎也会用。把工具描述转换成 LLM 能理解的 `tool-spec`，是 `zero.agent` 的职责。这就是“规范归属于最贴近它的插件”的一个例子。

### 3.3 `zero:agent`

```wit
package zero:agent@1.0.0;

interface types {
  use zero:llm/types@1.2.0.{message, chat-request, chat-response, tool-call, usage};
  use zero:tool/types@1.0.0.{tool-output};

  record session-options {
    system-prompt: option<string>,
    model: option<string>,
    tools: option<list<string>>,       // 允许使用的工具名；为空表示全部
    max-turns: option<u32>,
  }

  /// 会话事件，后续会以 minor 版本新增事件类型（思考块、子任务进度等）
  /// @open
  variant agent-event {
    text-delta(string),
    tool-started(tool-call),
    tool-finished(tuple<string, tool-output>),
    turn-finished(usage),
    completed,
    failed(string),
  }

  record hook-context { session-id: string, turn: u32 }

  /// 刻意保持封闭：这是安全决策，旧版 Agent 不能把自己不认识的决策
  /// 当成 Unknown 放行。新增决策分支属于 major 变更。
  variant tool-decision {
    allow,
    deny(string),
    rewrite(tool-call),
  }
}

interface session {
  use types.{session-options, agent-event};
  use zero:llm/types@1.2.0.{message};

  resource session {
    constructor(options: session-options);
    id: func() -> string;
    history: func() -> list<message>;
    send: func(msg: message) -> stream<agent-event>;
    cancel: func();
  }
}

/// 扩展点：由其他插件实现，zero.agent 按照 zpf.priority 从高到低依次调用
interface hook {
  use types.{hook-context, tool-decision, agent-event};
  use zero:llm/types@1.2.0.{chat-request, chat-response, tool-call};
  use zero:tool/types@1.0.0.{tool-output};

  before-llm: func(ctx: hook-context, req: chat-request) -> chat-request;
  after-llm: func(ctx: hook-context, resp: chat-response);
  before-tool: func(ctx: hook-context, call: tool-call) -> tool-decision;
  after-tool: func(ctx: hook-context, call: tool-call, output: tool-output) -> tool-output;
  on-event: func(ctx: hook-context, ev: agent-event);
}
```

几点说明：

- **hook 点归 `zero.agent` 所有**：这正是 01 章所说的“hook 点归发出它的插件所有”。框架里并没有一个通用的 hook 系统。
- **hook 默认是透传的**：bindgen 为 `hook` 生成的服务端 trait 带有默认实现，即原样返回或者直接放行。hook 插件只需要实现自己关心的方法。
- **避免无谓调用**：hook 提供者可以通过属性 `events=before-tool,after-tool` 声明自己订阅了哪些方法，`zero.agent` 据此跳过没有订阅的 hook。

### 3.4 `zero:sdk-agent`：面向应用开发者的封装

`zero.agent/session` 是一个偏底层的接口：会话是 resource，输出是事件流，hook 与工具需要另外组装。`zero.sdk.agent` 在它之上提供一层**面向任务**的简化接口：

```wit
package zero:sdk-agent@1.0.0;

interface api {
  use zero:agent/types@1.0.0.{session-options, agent-event};

  record ask-result { text: string, turns: u32 }
  record preset { name: string, options: session-options }

  /// 一次性问答：内部创建会话，执行完毕后关闭
  ask: func(prompt: string, preset: option<string>) -> result<ask-result, string>;
  /// 流式执行任务
  run: func(prompt: string, preset: option<string>) -> stream<agent-event>;
  /// 持久化会话：按名称恢复对话，历史数据存放在 $PLUGIN_DATA
  chat: func(conversation: string, prompt: string) -> stream<agent-event>;
  presets: func() -> list<preset>;
}
```

这个插件做的事情：

- **会话管理**：负责会话的创建、复用和关闭。
- **预设**：把系统提示词、模型、工具白名单打包成一个具名预设，通过 `config` 配置。
- **对话持久化**：保存命名对话的历史，下次可以按名称恢复。

除了插件本身，`zero.sdk.agent` 还提供**宿主语言的客户端库**，由 bindgen 根据 `zero:sdk-agent` 生成。一个嵌入了 zpf 的 Rust 业务程序可以这样使用：

```rust
let kernel = Kernel::from_profile("agent-embedded.toml").await?;
let agent = zero_sdk_agent::ApiClient::lookup(&kernel.host_context()).await?;
let answer = agent.ask("总结一下 README".into(), Some("reviewer".into())).await??;
println!("{}", answer.text);
```

`zero.sdk.agent` 只依赖 `zero.agent/session@^1` 这个**接口**，所以把底层的 `zero.agent` 换成 `acme.agent` 之后（见第 7 节），SDK 不需要任何改动。

## 4. Agent 循环

`zero.agent` 中 `session.send` 的核心逻辑如下（伪代码）：

```rust
async fn run_turns(&self, s: &Session, out: &mut EventSink) -> Result<()> {
    for turn in 0..s.max_turns {
        let ctx = HookContext { session_id: s.id.clone(), turn };
        let tools = self.tools.snapshot();                       // ServiceSet 快照
        let mut req = s.build_request(tools.descriptors().await?);
        for h in self.hooks.ordered() { req = h.before_llm(&ctx, req).await?; }

        let mut stream = self.chat.complete_stream(req).await??;
        let resp = collect_and_forward(&mut stream, out).await?;  // 把 text-delta 实时转发出去
        for h in self.hooks.ordered() { h.after_llm(&ctx, &resp).await?; }

        let calls = resp.tool_calls();
        if calls.is_empty() { out.send(AgentEvent::Completed).await?; return Ok(()); }

        for mut call in calls {
            match self.decide(&ctx, &call).await? {               // 依次询问各 hook 的 before-tool
                ToolDecision::Deny(r) => { s.push_tool_result(&call, ToolOutput::denied(r)); continue; }
                ToolDecision::Rewrite(c) => call = c,
                ToolDecision::Allow => {}
            }
            out.send(AgentEvent::ToolStarted(call.clone())).await?;
            let tool = tools.by_name(&call.name)?;                // 按属性 name 选出对应的工具
            let mut output = tool.call(call.arguments_json.clone()).await?.into_output();
            for h in self.hooks.ordered() { output = h.after_tool(&ctx, &call, output).await?; }
            out.send(AgentEvent::ToolFinished((call.id.clone(), output.clone()))).await?;
            s.push_tool_result(&call, output);
        }
    }
    out.send(AgentEvent::Failed("超过最大轮数".into())).await
}
```

**错误处理**：

- `chat` 返回的业务错误 `llm-error`：转换成 `failed` 事件。
- 传输错误（`Unavailable` 或 `PluginFault`）：如果 `zero.llm` 的回退策略也处理不了，同样转换成 `failed` 事件。
- 某个工具发生 `PluginFault`：作为 `is-error = true` 的工具输出交还给模型，由模型决定下一步怎么做，不会中断整个会话。

## 5. 一次请求的完整流转

以“编辑器通过 ACP 发起一次 prompt”为例：

```mermaid
sequenceDiagram
  participant E as 编辑器 ACP 客户端
  participant A as zero.acp
  participant G as zero.agent
  participant H as zero.hook.audit
  participant L as zero.llm 路由
  participant O as zero.llm.openai wasm
  participant T as zero.tool.fs wasm
  E->>A: session/new（stdio JSON-RPC）
  A->>G: session.new(options)
  G-->>A: own session，句柄 3
  E->>A: session/prompt
  A->>G: 在句柄 3 上调用 send(msg)，返回 stream
  G->>H: before-llm
  G->>L: complete-stream(req)
  L->>O: complete-stream(req)，按 vendor=openai 路由
  O-->>L: chat-chunk 流
  L-->>G: chat-chunk 流
  G-->>A: agent-event text-delta
  A-->>E: session/update 通知
  G->>A: before-tool(fs.write)，A 自己也是一个 hook
  A->>E: session/request_permission
  E-->>A: 用户允许
  A-->>G: allow
  G->>T: call(arguments)
  T-->>G: tool-output
  G-->>A: tool-finished，然后 completed
  A-->>E: session/update，prompt 响应 stopReason=end_turn
```

这条链路上有几个值得注意的地方：

- **`zero.acp` 身兼三职**：它既是会话的消费者，又是 hook 的提供者（把权限请求转发给编辑器），还是工具的提供者（读取编辑器缓冲区）。三种角色都只是普通的能力注册，不需要任何特殊机制。
- **全程只在本机通信**：ACP 走宿主进程的 stdio（`zero.acp` 持有 `host.stdio` 权限），wasm 插件在进程内运行，不涉及任何监听端口。只有 `zero.llm.openai` 在获得授权后，向 `api.openai.com:443` 发起出站连接。
- **调用链可追溯**：`zero.tool.fs` 收到的调用中，`origin` 为 `[zero.acp, zero.agent]`。工具可以据此拒绝绕过 Agent 的直接调用（见 07 章第 4.1 节）。

## 6. 动态场景

### 6.1 运行时新增供应商

1. 管理方（例如 `zpf.cli` 的 `zpf plugin add zero.llm.anthropic`）调用 `lifecycle.install`。
2. 内核做增量解析：`zero.llm.anthropic` 对契约的要求是 `zero.llm ^1.2`，与运行中的 `zero.llm 1.2.3` 兼容，解析通过。
3. `zero.llm.anthropic` 启动后进入 Active，路由器的 ServiceSet 收到 `added` 事件，`anthropic/*` 的路由立即生效。
4. 整个过程中，`zero.agent` 和正在进行的会话**都不受影响**。

### 6.2 升级供应商：`zero.llm.openai` 从 0.3 升级到 0.4

`zero.llm.openai` 声明的是 `upgrade = "stateless"`，所以走无状态蓝绿升级（04 章第 6.1 节）：

1. 新实例进入 Active 之后，路由器持有的 `rebindable` 引用切换到新实例。
2. 旧实例上正在进行的流式响应会继续完成，排空之后旧实例被卸载。
3. 用户感知不到这次升级。

### 6.3 卸载一个工具

执行 `lifecycle.unload(zero.tool.shell, detach)`：

1. `zero.agent` 的工具集合移除 `shell.exec`，下一轮请求中不会再出现这个工具。
2. 如果卸载时这个工具正有调用在执行：排空超时之后，调用以 `Cancelled` 结束，Agent 把它作为错误输出交还给模型。

### 6.4 升级 `zero.agent` 本身

`zero.agent` 声明的是 `upgrade = "stateful"`：

1. 旧实例通过 `export_state` 导出所有会话的历史。
2. 新实例通过 `import_state` 重建这些会话。
3. 会话句柄属于能力对象，**会随旧实例一起失效**（04 章第 6.4 节）。
4. `zero.acp` 收到失效事件之后，用 `session-id` 重新获取会话：`zero:agent` 在 minor 版本中可以新增一个 `session.resume(id)` 构造函数。随后 `zero.acp` 向编辑器发送一次状态刷新。

这是契约层面的设计决策，框架只提供完成这件事所需的原语。

> **推荐做法**：把会话历史外置到一个存储插件（例如按 `session-id` 存取的键值存储），`zero.agent` 本身只保留可重建的缓存。这样升级时 `export_state` 只需导出很少的数据，进程崩溃后会话也能恢复。

## 7. 去中心化的体现

- **任何人都可以替换 Agent**：另一个发布者 `acme` 可以发布 `acme.agent`，它实现同一个契约 `zero.agent/session@1`，但采用完全不同的规划算法。应用只需要在 `[plugins]` 中把 `zero.agent` 换成 `acme.agent`，`zero.acp` 和 `zero.sdk.agent` 不需要做任何改动。
- **任何人都可以定义新规范**：如果 `acme` 认为 `zero:agent` 的契约不够用，它可以发布自己的契约包 `acme:agent`，并配套提供一个适配插件来桥接两份契约。两份规范可以并存竞争，框架不做仲裁。
- **框架不认可任何“官方”能力**：无论是 `zero.` 前缀还是 `zpf.` 前缀，都没有任何特权。`zero.llm` 能成为事实标准，只能是因为它被广泛依赖，而不是因为框架内置了它。

## 8. 应用配置

```toml
schema = 1

[app]
name = "zero-agent-acp"
data_dir = "./.zpf"
workspace = "."

[publishers]
zpf  = { key = "ed25519:p7f2m9qa...", trust = "full" }     # zpf 框架官方发布者：加载器等框架插件
zero = { key = "ed25519:7q3kx2ab...", trust = "full" }     # Zero Agent 项目发布者：zero.* 插件

[sources]
catalogs = ["dir:./plugins", "https://zpf-mirror.intra.example/catalog.toml"]

[plugins]
"zpf.loader.wasm"    = { version = "^1", publisher = "zpf" }
"zpf.loader.js"      = { version = "^1", publisher = "zpf", config = { deno = "/usr/local/bin/deno" } }
"zpf.loader.proc"    = { version = "^1", publisher = "zpf" }
"zero.llm"           = { version = "^1.2", publisher = "zero", config = { default_model = "openai/gpt-4.1" } }
"zero.llm.openai"    = { version = "^0.4", publisher = "zero", config = { api_key_env = "OPENAI_API_KEY" } }
"zero.llm.anthropic" = { version = "^0.2", publisher = "zero", config = { api_key_env = "ANTHROPIC_API_KEY" } }
"zero.tool.fs"       = { version = "^1", publisher = "zero" }
"zero.tool.shell"    = { version = "^1", publisher = "zero" }
"zero.agent"         = { version = "^1", publisher = "zero", config = { max_turns = 32 } }
"zero.hook.audit"    = { version = "^1", publisher = "zero" }
"zero.acp"           = { version = "^1", publisher = "zero" }

[grants."zero.llm.openai"]
net = ["api.openai.com:443"]
env = ["OPENAI_API_KEY"]

[grants."zero.llm.anthropic"]
net = ["api.anthropic.com:443"]
env = ["ANTHROPIC_API_KEY"]

[grants."zero.tool.fs"]
"fs.read"  = ["$WORKSPACE"]
"fs.write" = ["$WORKSPACE"]

[grants."zero.tool.shell"]
"process.spawn" = ["git", "cargo"]
"fs.read" = ["$WORKSPACE"]

[grants."zero.acp"]
host = ["stdio"]
```

编辑器把 `zpf run zero-agent-acp.toml` 作为 ACP agent 子进程来启动，就可以使用这个 Agent 了。

这份配置没有包含 `zero.sdk.agent`，因为 ACP 场景用不到它。嵌入式场景（第 3.4 节）的配置 `agent-embedded.toml` 与上面的配置基本相同，只是把 `zero.acp` 换成了 `zero.sdk.agent`，并去掉了 `host.stdio` 授权。

上面的配置定义了两个发布者别名：`zpf` 和 `zero`。所以按照 02 章第 3 节的规则，`[plugins]` 中的每个条目都必须显式写明 `publisher`。框架插件（加载器）来自 `zpf`，Agent 插件来自 `zero`。两者在框架看来地位完全相同。

## 9. 本场景对框架设计的验证

| 需求 | 验证点 | 对应章节 |
| --- | --- | --- |
| 规范由插件拥有 | `zero.llm`、`zero.tool`、`zero.agent` 各自拥有契约，内核没有新增任何东西 | 01、08 |
| 三种语言的插件混合使用 | native（agent）、wasm（openai、fs、audit）、js（anthropic）、proc（shell） | 03 |
| 能力注册与扩展点 | provider、tool、hook 都是 many 型扩展点，并且借助属性来筛选 | 01 |
| 动态加载、卸载、升级 | 6.1 到 6.4 节 | 04 |
| 依赖与版本 | 契约依赖与能力依赖分开；增量解析 | 05 |
| 打包与分发 | 全部插件都以 `.zpk` 形式从内网镜像获取 | 06 |
| 安全 | 网络和文件权限按插件分别授予；hook 审批；`origin` 鉴权；不监听任何端口 | 07 |
