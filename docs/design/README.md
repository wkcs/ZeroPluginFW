# ZeroPluginFW 架构设计

ZeroPluginFW（下文简称 Zero）是一个基于 Rust 的通用插件框架。它的内核只做一件事：**管理插件**。除此之外的所有能力——包括 wasm 运行时、JS 运行时、包来源、日志、配置、事件总线，以及 LLM、Agent 这类领域能力——全部以插件的形式存在。

本目录是 Zero 的架构设计文档集，当前阶段只有设计，没有实现。

## 1. 设计原则

1. **一切皆插件（Everything is a Plugin）**
   内核不内置任何领域接口。一项能力只要能做成插件，就不放进内核。判断标准是：去掉它之后，内核还能不能完成“发现、解析、加载、启停、卸载插件，并在插件之间路由调用”这几件事。能完成，就说明它不属于内核。

2. **去中心化（Decentralized）**，具体体现在四个层面：
   - **规范去中心化**：接口规范由插件定义并拥有。例如 LLM 接入规范由 `zero.llm` 插件定义，供应商插件 `zero.llm.openai` 依照它来实现。内核不做任何领域接口的仲裁者。
   - **运行时去中心化**：wasm、JS 等运行时本身也是插件（加载器插件）。内核只保留一个最小的 native 引导加载器。
   - **分发去中心化**：没有中心仓库，也没有中心命名机构。插件身份由“发布者公钥 + 名称”共同确定；包可以来自本地目录、git、HTTP 等任意来源，来源本身同样是插件。信任依靠签名和内容哈希建立。
   - **通信去中心化**：内核只负责点对点路由，不设中心调度者。事件总线、hook 机制都由插件实现，hook 点归发出它的插件所有。

3. **内核最小（Minimal Kernel）**
   内核暴露的接口只有“元契约”（registry、lifecycle、loader、source 四类），而且这些接口要能长期保持稳定。

4. **语言中立（Language Neutral）**
   Rust 原生插件、wasm 插件、TS/JS 插件三者地位平等，彼此可以互相提供能力、互相调用，调用方不需要知道对方是用什么语言写的。

5. **默认安全（Secure by Default）**
   采用最小权限原则：插件只能访问自己声明过、并且得到授权的能力和资源。整个框架只在本机通信，不监听任何网络端口。

## 2. 文档索引

| 章节 | 内容 |
| --- | --- |
| [00-方案选型](00-方案选型.md) | 三种架构方案的对比与推荐理由 |
| [01-内核与能力模型](01-内核与能力模型.md) | 内核边界、元契约、接口标识、调用与流原语、ServiceRef、能力对象 |
| [02-插件清单与标识](02-插件清单与标识.md) | `zero.toml` 字段规范、插件身份、应用配置 `zero.app.toml` |
| [03-运行时与加载器](03-运行时与加载器.md) | native C ABI、wasm 通用 world、进程外插件协议 ZPP |
| [04-生命周期与热插拔](04-生命周期与热插拔.md) | 状态机、启停顺序、卸载排空、蓝绿升级、native 卸载风险 |
| [05-依赖与版本管理](05-依赖与版本管理.md) | 三类依赖、PubGrub 解析、`zero.lock`、多版本共存 |
| [06-打包分发与信任](06-打包分发与信任.md) | `.zpk` 包结构、签名、内容寻址、来源插件、目录清单 |
| [07-安全与权限](07-安全与权限.md) | 威胁模型、分级信任、权限授予、内核 ACL、资源限额 |
| [08-契约IDL与绑定生成](08-契约IDL与绑定生成.md) | WIT 契约包、CBOR 规范映射、`zero-bindgen`、兼容性检查 |
| [09-场景示例-Agent](09-场景示例-Agent.md) | 用 zero.llm、zero.agent、zero.tool、zero.acp 等插件组装一个 Agent |
| [10-工程结构与路线图](10-工程结构与路线图.md) | crate 划分、里程碑、测试体系、ADR 待决问题 |

推荐阅读顺序：先读 00、01、02 建立整体概念，再读 09 看一个完整场景，最后按需查阅其余章节。

## 3. 总体架构

```mermaid
flowchart TB
  subgraph host [宿主进程 zero]
    subgraph kernel [zero-kernel 微内核]
      Manifest[清单解析]
      Resolver[依赖解析 PubGrub]
      Lifecycle[生命周期状态机]
      Registry[能力注册表]
      Router[调用路由与流]
      Boot[引导 native 加载器]
      LocalSrc[本地文件来源]
    end
    LoaderWasm[zero.loader.wasm]
    LoaderJs[zero.loader.js]
    SourceGit[zero.source.git]
    NativePlugins[Rust 原生插件]
    WasmPlugins[wasm 插件]
  end
  subgraph child [子进程]
    JsPlugins[TS/JS 插件]
  end
  Boot --> LoaderWasm
  Boot --> LoaderJs
  Boot --> SourceGit
  Boot --> NativePlugins
  LoaderWasm --> WasmPlugins
  LoaderJs -->|"ZPP over stdio/UDS"| JsPlugins
  LoaderWasm -.->|实现 loader 扩展点| Registry
  LoaderJs -.->|实现 loader 扩展点| Registry
  SourceGit -.->|实现 source 扩展点| Registry
```

## 4. 术语表

| 术语 | 英文 | 含义 |
| --- | --- | --- |
| 内核 | Kernel | `zero-kernel` crate，只负责插件管理和调用路由 |
| 宿主 | Host | 嵌入内核的进程，例如 `zero` 命令行程序，或业务方自己的 Rust 程序 |
| 插件 | Plugin | 由一个 `.zpk` 包交付、带有 `zero.toml` 清单的独立单元 |
| 插件实例 | Plugin Instance | 插件在某个宿主中被加载后形成的运行实体 |
| 发布者 | Publisher | 用 ed25519 公钥标识的插件作者，是身份与信任的根 |
| 接口 | Interface | 一组具名方法的集合，标识形如 `zero.llm/provider@1.1.0` |
| 契约 | Contract | 用 WIT 编写的接口定义，随拥有它的插件一起分发 |
| 契约包 | Contract Package | 携带契约的插件。可以只有契约，也可以同时带有实现 |
| 能力 | Capability | 某个插件实例对某个接口的一次具体提供（即一次注册） |
| 提供者 / 消费者 | Provider / Consumer | 注册能力的一方 / 查找并调用能力的一方 |
| 扩展点 | Extension Point | 允许多个提供者同时存在的接口，例如 `zero.tool/tool` |
| 元契约 | Meta Contract | 内核自身定义的接口，只有 `zero.kernel/*` 这四类 |
| 加载器 | Loader | 实现 `zero.kernel/loader` 的插件，负责把某类制品运行起来 |
| 来源 | Source | 实现 `zero.kernel/source` 的插件，负责查找和获取包 |
| ServiceRef | Service Reference | 由内核代理的能力句柄，可以在提供者替换后自动重新绑定 |
| 能力对象 | Capability Object | 不可被查找、只能通过句柄传递的匿名服务，例如一个 Agent 会话 |
| ZPP | Zero Plugin Protocol | 进程外插件与内核之间的通信协议 |
| 应用配置 | App Profile | `zero.app.toml`，声明一个应用由哪些插件组成、用什么配置、授予哪些权限 |
| 目录清单 | Catalog | 由任意发布者签名发布的包索引文件，用来替代中心仓库 |

## 5. 约定

- 文中的“必须 / 应当 / 可以”分别对应 RFC 2119 中的 MUST / SHOULD / MAY。
- 代码片段只用于说明设计意图，不代表最终 API 签名，最终以实现阶段的 rustdoc 为准。
- 所有安全相关的默认行为都偏保守。凡是放宽限制的选项，都必须在应用配置里显式开启。
