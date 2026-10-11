# 08 契约 IDL 与绑定生成

## 1. 为什么选择 WIT

- **wasm 原生支持**：WIT 是 WebAssembly Component Model 的标准 IDL，wasm 插件可以直接使用。
- **表达力足够**：record、variant、enum、flags、option、result、resource、`stream<T>` 都有，能覆盖绝大多数服务接口。
- **有现成的解析器**：`wit-parser` 是现成的 Rust 解析器，`zpf-bindgen` 可以在它的基础上构建。
- **语言中立**：zpf 只把 WIT 当作类型描述语言，**不依赖**组件模型的运行时链接（见 00 章），所以 native 和 JS 插件也能使用同一份 WIT。

## 2. 契约包约定

### 2.1 文件组织

```
contracts/
  llm.wit          # 一个插件只拥有一个 WIT package，可以拆成多个文件
```

```wit
/// zero.llm 契约：公共的大模型接入规范
package zero:llm@1.2.0;

interface types {
  enum role { system, user, assistant, tool }

  variant content-part {
    text(string),
    image(image-ref),
  }

  record image-ref { mime: string, data: list<u8> }

  record message {
    role: role,
    content: list<content-part>,
    tool-call-id: option<string>,
    tool-calls: option<list<tool-call>>,
  }

  record tool-call { id: string, name: string, arguments-json: string }
  record tool-spec { name: string, description: string, parameters-schema: string }

  record chat-request {
    model: option<string>,
    messages: list<message>,
    tools: option<list<tool-spec>>,
    temperature: option<f32>,
    max-tokens: option<u32>,
  }

  record usage { input-tokens: u32, output-tokens: u32 }

  variant chat-chunk {
    text-delta(string),
    tool-call(tool-call),
    done(usage),
  }

  record chat-response { message: message, usage: usage }

  variant llm-error {
    rate-limited(u32),            // 建议的重试间隔，单位毫秒
    context-overflow,
    auth-failed,
    provider(string),
  }

  record model-info { id: string, context-window: u32 }
}

/// 由供应商插件实现
interface provider {
  use types.{chat-request, chat-response, chat-chunk, llm-error, model-info};

  models: func() -> list<model-info>;
  complete: func(req: chat-request) -> result<chat-response, llm-error>;
  complete-stream: func(req: chat-request) -> result<stream<chat-chunk>, llm-error>;
}

/// 由 zero.llm 路由器实现，供 agent 等消费者使用
interface chat {
  use types.{chat-request, chat-response, chat-chunk, llm-error, model-info};

  models: func() -> list<model-info>;
  complete: func(req: chat-request) -> result<chat-response, llm-error>;
  complete-stream: func(req: chat-request) -> result<stream<chat-chunk>, llm-error>;
}
```

### 2.2 约定

| 约定 | 说明 |
| --- | --- |
| 版本号 | `package` 必须带版本，这个版本就是契约版本（见 01 章和 05 章） |
| 共享类型 | 放在名为 `types` 的 interface 中。`types` 不是可调用的接口，不能出现在 `[[provides]]` 中 |
| 跨包引用 | 一个契约引用另一个契约的类型时，使用 WIT 的 `use other:pkg/types@1.x.{t}` 语法，并且必须在清单 `[contracts]` 中声明对方 |
| 方法语义标注 | 写在文档注释中，例如 `/// @idempotent`。被标注为幂等的方法，SDK 在遇到 `Unavailable` 时可以自动重试 |
| 禁止嵌套 option | `option<option<T>>` 无法用 CBOR 无歧义地表达，bindgen 遇到它会报错 |

## 3. 方法到内核调用的映射

| WIT 形式 | 内核原语 | 内核的方法字符串 |
| --- | --- | --- |
| `f: func(a: A) -> R` | 一元调用 | `f` |
| `f: func(a: A) -> result<R, E>` | 一元调用。`E` 是业务错误，编码在载荷中 | `f` |
| `f: func(a: A) -> stream<T>` | 流。首个参数作为打开流时的载荷，之后由提供者逐帧发送 `T` | `f` |
| `f: func(a: A) -> result<stream<T>, E>` | 流。打开阶段可能直接以业务错误结束：第一帧为 `{"err": E}`，紧接着是 End | `f` |
| `f: func(input: stream<T>) -> R` | 流。由消费者逐帧发送 `T`，最后一帧由提供者返回 `R` | `f` |
| resource 的方法 `[method]session.send` | 在能力对象上发起的一元调用或流 | `session.send` |
| resource 的构造函数或静态函数 | 在接口上发起调用，返回能力对象的句柄 | `session.new` 等 |

参数按照 WIT 函数的参数列表编码为一个**命名参数 map**，例如 `{"req": {...}}`。按名称而不是按位置编码，是为了让 minor 版本可以追加 option 参数。

## 4. CBOR 规范映射

所有使用 `codec = cbor` 的载荷都遵循下表。`json` 编码的结构与之相同，只在少数几处写法上有差异（见最后一列）。

| WIT 类型 | CBOR 编码 | JSON 中的差异 |
| --- | --- | --- |
| `bool` | bool | 无 |
| `u8`…`u64`、`s8`…`s64` | 整数，解码时检查取值范围 | 超出 2^53 的整数用字符串表示 |
| `f32`、`f64` | float，使用能够保留原值的最短形式 | NaN 和 Infinity 用字符串表示 |
| `char` | 只含一个 Unicode 标量的文本 | 无 |
| `string` | text | 无 |
| `list<u8>` | byte string | base64 字符串 |
| `list<T>` | 数组 | 无 |
| `tuple<A, B>` | 定长数组 | 无 |
| `option<T>` | none 编码为 null；some 直接编码为值本身 | 无 |
| `record` | map，键为 WIT 字段名（kebab-case 文本） | 无 |
| `variant` | 无载荷的分支编码为文本 `"case"`；有载荷的分支编码为单键 map `{"case": payload}` | 无 |
| `enum` | 文本 `"case"` | 无 |
| `flags` | 文本数组，元素按 WIT 中的声明顺序排列 | 无 |
| `result<T, E>` | `{"ok": T}` 或 `{"err": E}`；`T` 或 `E` 为空时值为 null | 无 |
| `own<R>`、`borrow<R>` | 标签 40101 包裹的整数，整数是请求或响应 `handles` 列表中的下标。标签号是固定的，不向 IANA 注册（ADR-006） | `{"$handle": 下标}` |

**兼容性解码规则**，这是 minor 版本兼容的基础：

1. record 中**未知的键会被忽略**。
2. record 中缺失的 `option` 字段视为 none。缺失非 option 字段时，返回 `InvalidArgument`。
3. variant 或 enum 遇到未知分支时，返回 `InvalidArgument`。所以新增分支属于 major 变更（见第 6 节）。

## 5. resource 的映射：能力对象

WIT 的 `resource` 直接映射为 01 章第 7 节中的**能力对象**：

```wit
interface session {
  use zero:llm/types@1.2.0.{message};

  resource session {
    constructor(options: session-options);
    send: func(msg: message) -> stream<agent-event>;
    cancel: func();
  }
}
```

| WIT 元素 | 对应的运行时行为 |
| --- | --- |
| 构造函数 | 提供者用 `register_anonymous` 注册一个匿名服务，把句柄放在响应的 `handles` 中返回。调用方得到 `own<session>`，也就是一个 sticky 的 ServiceRef |
| `own<R>` 作为参数 | 句柄的所有权**转移**给被调用方，调用方这一侧的句柄随即失效 |
| `borrow<R>` 作为参数 | 被调用方得到一个**只在本次调用期间有效**的临时句柄，调用结束后由内核自动回收；调用方的句柄不受影响 |
| resource 被销毁 | 所有 `own` 句柄都释放之后，内核通知提供者销毁这个对象。提供者被卸载时，对象强制失效 |

## 6. 契约演进规则

以下规则与 01 章第 3.3 节一致，这里是完整版：

| 变更 | 版本要求 |
| --- | --- |
| 新增 interface | minor |
| interface 中新增函数，或 resource 中新增方法 | minor |
| record 新增 `option<T>` 字段，或函数末尾追加 `option<T>` 参数 | minor |
| 新增 record、variant、enum 类型（但不改动已有类型） | minor |
| variant、enum、flags 新增分支 | **major** |
| 删除或重命名任何函数、字段、分支、类型 | major |
| 修改字段类型、参数类型、返回类型 | major |
| 把 `option<T>` 改成 `T`，或者把 `T` 改成 `option<T>` | major |
| 只修改文档注释 | patch |

`zpf-pack` 打包契约包时，会拿当前 WIT 与上一个已发布版本做对比。如果发现变更类型与版本号的升级幅度不匹配（例如新增了 variant 分支，却只升了 minor），打包直接失败。

## 7. 结构指纹

```
fingerprint(interface) = BLAKE3(规范化 JSON(interface 的类型树))
```

规范化的要求：

- 把所有 `use` 展开为完整的类型定义；
- 去掉文档注释；
- 字段、参数、分支保持声明顺序；
- 使用名称而不是 WIT 解析器的内部 id。

用途：

1. bindgen 把“构建时使用的契约版本及各接口的指纹”嵌入到插件中。提供者注册能力时，会附带这些信息。
2. 内核对比提供者的指纹与当前应用中契约包的指纹（05 章第 5 节）：
   - **相同**：通过。
   - **不同**：内核调用 `zpf-contract` 库，按第 6 节的规则判断“提供者构建时使用的 WIT”是否是“当前契约”的 minor 兼容子集。兼容则通过；不兼容则返回 `Incompatible`。

## 8. `zpf-bindgen`

### 8.1 输入与输出

```
zpf bindgen --contract <包路径、zpk 或 "名称@范围"> --lang rust|ts --side client|server|both --out <目录>
```

| 目标 | 生成内容 |
| --- | --- |
| Rust（native 与 wasm 共用） | 类型定义（serde 加 CBOR）；每个接口一个异步客户端 `XxxClient`（封装 ServiceRef 或 ServiceSet）；一个服务端 trait `Xxx`，再加上分发函数 `serve_xxx(impl Xxx)`；结构指纹常量 |
| TypeScript | 类型定义；客户端（返回 `Promise` 和 `AsyncIterable`）；`implementXxx({...})` 帮助函数；结构指纹常量 |

wasm guest 使用的 Rust 代码与 native 完全相同，区别只在于 SDK 后端：一个是 `zpf-sdk`，另一个是 `zpf-sdk-wasm`。

### 8.2 生成代码示意（Rust 客户端）

```rust
pub struct ChatClient { inner: ServiceRef }

impl ChatClient {
    pub const INTERFACE: &'static str = "zero.llm/chat@^1.2";

    pub async fn lookup(ctx: &HostContext) -> Result<Self> {
        Ok(Self { inner: ctx.lookup_one(Self::INTERFACE, None).await? })
    }

    pub async fn complete(&self, req: ChatRequest) -> Result<Result<ChatResponse, LlmError>> {
        let payload = cbor::to_vec(&Args { req })?;
        let resp = self.inner.invoke("complete", payload, Codec::Cbor).await?;
        cbor::from_slice(&resp.payload)
    }

    pub async fn complete_stream(&self, req: ChatRequest)
        -> Result<Result<impl Stream<Item = Result<ChatChunk>>, LlmError>> { /* ... */ }
}
```

返回类型 `Result<Result<T, E>>` 是**有意**写成两层的：

- 外层是传输错误 `ZpfError`，比如提供者不可用、超时。
- 内层是契约定义的业务错误，比如 `rate-limited`。

两类错误的处理策略不同，所以不合并。

### 8.3 绑定如何分发

- **`.zpk` 才是事实来源**：绑定始终可以从 `.zpk` 中的 WIT 重新生成。
- **预生成绑定**：契约包可以在 `bindings/` 目录中附带预生成的绑定，方便下游直接使用。
- **内网仓库**：团队可以把生成的绑定发布到内网的 cargo 或 npm 仓库，作为便利手段。但 zpf 本身不依赖这类中心仓库。

## 9. 动态调用

`zpf-dynamic` 库可以在运行时加载 WIT，完成 JSON 与 CBOR 之间的转换，并校验类型。它用于以下场景：

- **命令行调试**：`zpf call 'zero.llm/chat@^1' complete '{"req": {"messages": [...]}}'`。
- **通用桥接插件**：比如需要把任意接口暴露给脚本的插件。
- **一致性测试框架**：用来驱动被测插件。

## 10. 测试策略

| 测试 | 内容 |
| --- | --- |
| 编解码往返 | 用属性测试随机生成 WIT 类型和值，验证 `编码 → 解码` 的结果与原值相同；同时比对 CBOR 和 JSON 的结果 |
| 跨语言一致性 | 用同一份 WIT 生成 Rust 和 TS 绑定，互相编码和解码同一组 golden 值，要求逐字节一致（CBOR 使用确定性编码） |
| 演进规则 | 为第 6 节的每一条规则准备一对新旧 WIT，验证 `zpf-pack` 的判定结果和指纹兼容判定结果都正确 |
| resource 生命周期 | 验证 `own` 的转移、`borrow` 的临时有效性、所有 `own` 释放之后提供者会收到销毁通知 |
