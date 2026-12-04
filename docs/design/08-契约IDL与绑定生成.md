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

  /// 消息内容片段，后续会新增图片以外的多模态类型
  /// @open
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

  /// 流式输出块，供应商新增的输出类型（推理块、引用等）以 minor 版本加入
  /// @open
  variant chat-chunk {
    text-delta(string),
    tool-call(tool-call),
    done(usage),
  }

  record chat-response { message: message, usage: usage }

  /// @open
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
| 方法语义标注 | 写在文档注释中，例如 `/// @idempotent`（生成的绑定将其写为文档注释，遇到 `Unavailable` 不自动重试）与 `/// @timeout(30s)` / `/// @timeout(none)`（生成的客户端在调用方未显式设置 deadline 时自动填充对应默认超时或豁免内核默认超时） |
| 开放类型标注 | variant、enum、flags 的文档注释中以 `@open` 开头的一行，把该类型标为开放：未知分支不报错，新增分支属于 minor（ADR-015）。事件、输出块、业务错误这类开放集合应当标注；决策、权限这类安全敏感的类型应当保持封闭 |
| 禁止嵌套 option | `option<option<T>>` 无法用 CBOR 无歧义地表达，bindgen 遇到它会报错 |

## 3. 方法到内核调用的映射

一个函数的参数里至多一个 `stream`。`stream` 参数不进入打开载荷；其余参数编码成下面的命名 map。

| WIT 形式 | 内核原语 | 内核的方法字符串 |
| --- | --- | --- |
| `f: func(a: A) -> R` | 一元调用 | `f` |
| `f: func(a: A) -> result<R, E>` | 一元调用。`E` 是业务错误，编码在载荷中 | `f` |
| `f: func(a: A) -> stream<T>` | 流。提供者逐帧发送 `T`，方法返回后框架补 `End` | `f` |
| `f: func(a: A) -> result<stream<T>, E>` | 流。第一帧永远是 `result<_, E>`，见下文 | `f` |
| `f: func(a: A, input: stream<I>) -> R` | 客户端流。消费者逐帧发送 `I`；提供者把 `R` 作为唯一的数据帧，框架再补 `End` | `f` |
| `f: func(a: A, input: stream<I>) -> stream<T>` | 双向流。输入方向是 `I` 帧，输出方向是 `T` 帧，方法返回后框架给输出方向补 `End` | `f` |
| `f: func(a: A, input: stream<I>) -> result<stream<T>, E>` | 双向流。输出方向的首帧规则与 `result<stream<T>, E>` 相同 | `f` |
| resource 的方法 `[method]session.send` | 在能力对象上发起的一元调用或流 | `session.send` |
| resource 的构造函数 | 在接口上发起调用，返回能力对象的句柄。内核方法名固定为 `<resource>.new` | `session.new` |
| resource 的静态函数 | 在接口上发起调用。内核方法名是 `<resource>.<函数名>` | `session.<函数名>` |

参数按照 WIT 函数的参数列表编码为一个**命名参数 map**，例如 `{"req": {...}}`。按名称而不是按位置编码，是为了让 minor 版本可以追加 option 参数。

返回 `result<stream<T>, E>` 时，无论是只读流还是双向流的输出方向，第一帧永远是 `result<_, E>`，不是 `T`：

- 成功是 `{"ok": null}`，之后才是 `T` 帧，方法返回后框架补 `End`。
- 失败是 `{"err": E}`，之后是 `End`，没有 `T` 帧。

服务端第一次 `send` 时由框架先补发 `{"ok": null}`。方法在任何数据帧之前返回 `Ok(Err(e))` 时，框架改为发送 `{"err": e}`。已经发送过数据帧再返回业务错误是协议违规，流以 `Internal` 终止。

客户端流 `f(a, input: stream<I>) -> R`：消费者经发送端逐帧写出 `I`，并结束输入方向；提供者把返回值 `R` 编码成唯一的数据帧，框架再补 `End`。没有数据帧就结束，或返回值之后还有数据帧，都是协议违规。

双向流 `f(a, input: stream<I>) -> stream<T>` 的客户端类型是 `Result<(TypedSender<I>, TypedReceiver<T>)>`。输出方向的每一帧是一个 `T`。

双向且返回 `result<stream<T>, E>` 的客户端类型是 `Result<(TypedSender<I>, PendingReceiver<T, E>)>`。调用一返回就交出发送端；调用方再对 `PendingReceiver` 调用 `ready` 读取首帧。提供者可能要先读完输入才决定首帧，因此首帧要在发送端已经交出之后再读。只读的 `-> result<stream<T>, E>` 不同：客户端类型是 `Result<Result<TypedReceiver<T>, E>>`，返回给调用方之前已经读完首帧。

resource 的构造函数占用内核方法名 `<resource>.new`。resource 的方法或静态函数不得命名为 `new`，生成阶段报错。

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
3. **封闭**的 variant、enum、flags 遇到未知分支时，返回 `InvalidArgument`，所以给它们新增分支属于 major 变更（见第 6 节）。
4. **开放**（标注了 `@open`，ADR-015）的类型遇到未知分支时不报错：variant 解码为 `Unknown { case, payload }`，enum 解码为 `Unknown(case)`，flags 把未知标志名收集到 `unknown` 中。重新编码 `Unknown` 时原样写回分支名与原始载荷，转发者因此可以透传自己不认识的分支（开放 flags 按“已知标志在前、未知标志在后”输出）。未知分支的载荷不得含句柄（标签 `40101` 或 `"$handle"`）。已知分支的线上格式与上表完全相同。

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
| **开放**的 variant、enum、flags 新增分支（载荷不含句柄，ADR-015） | minor |
| **开放**的 variant 新增载荷含 `own<R>` / `borrow<R>` 的分支 | **major** |
| **封闭**的 variant、enum、flags 新增分支 | **major** |
| 封闭类型改为开放（同时不新增分支） | minor |
| 开放类型改为封闭 | major |
| 函数增删或修改 `@timeout(...)` 默认超时标注 | minor |
| 删除或重命名任何函数、字段、分支、类型 | major |
| 修改字段类型、参数类型、返回类型 | major |
| 把 `option<T>` 改成 `T`，或者把 `T` 改成 `option<T>` | major |
| 只修改文档注释（不增删 `@idempotent`、`@timeout`、`@open` 这类语义标注） | patch |

`zpf-pack` 打包契约包时，会拿当前 WIT 与上一个已发布版本做对比。如果发现变更类型与版本号的升级幅度不匹配（例如给封闭的 variant 新增了分支，却只升了 minor），打包直接失败。

## 7. 结构指纹

```
fingerprint(interface) = BLAKE3(规范化 JSON(interface 的类型树))
```

规范化的要求：

- 把所有 `use` 展开为完整的类型定义；
- 去掉文档注释，但保留其中的语义标注：函数的 `@idempotent` 记为 `idempotent` 字段；函数的 `@timeout` 记为 `"timeout": <ms>` 或 `"timeout": "none"`（未标注时不输出该字段）；开放类型记为 `"open": true`，**封闭类型不输出这个字段**，因此未标注 `@open` / `@timeout` 的已发布契约指纹保持不变（ADR-015）；
- 字段、参数、分支保持声明顺序；
- 使用名称而不是 WIT 解析器的内部 id。

用途：

1. bindgen 把“构建时使用的契约版本及各接口的指纹”嵌入到插件中。提供者注册能力时，会附带这些信息。
2. 内核对比提供者的指纹与当前应用中契约包的指纹（05 章第 5 节）：
   - **相同**：通过。
   - **不同**：内核调用 `zpf-contract` 库，按第 6 节的规则判断“提供者构建时使用的 WIT”是否是“当前契约”的 minor 兼容子集。兼容则通过；不兼容则返回 `Incompatible`。

## 8. `zpf-bindgen`

支持生成 Rust（`--lang rust`，默认）与 TypeScript（`--lang ts`）强类型绑定。Rust 生成代码依赖 `zpf-sdk` 与 `zpf-codec`（`default-features = false`）；TypeScript 生成代码依赖 `@zpf/plugin-sdk`。命令行：

```
zpf bindgen --contract <目录或 .wit 文件> [--package ns:name] --side client|server|both --out <目录> [--lang rust|ts]
```

输出是 `<目录>/bindings.rs`（Rust）或 `<目录>/bindings.ts`（TypeScript）单个文件。`--package` 形如 `ns:name`，不含版本；省略时生成该路径下的全部包，仍写进同一个文件。Rust 构建脚本里调用 `zpf_bindgen::generate`，把结果写到 `OUT_DIR` 再 `include!`；TypeScript 也可在 Rust 侧调用 `zpf_bindgen::generate_ts`。

每个包一个模块（`zero:llm` → `zero_llm`），其下每个接口一个模块（`chat`）。名为 `types` 的接口只生成类型，不生成下面的常量、客户端与服务端。可调用接口还生成 `INTERFACE`、`REQUIREMENT`、`FINGERPRINT`、`CONTRACT_TREE` 与 `register_attributes()`。`Side::Client` 生成客户端、资源代理与资源 trait；`Side::Server` 生成资源代理、接口 trait、资源 trait 与 `serve_xxx` / `dispatch`；`Side::Both` 两侧都生成。

### 8.1 接口常量与登记

以包 `zero:llm@1.2.0` 的接口 `chat` 为例，常量写在接口模块里，不在客户端结构体上：

```rust
pub const INTERFACE: &str = "zero.llm/chat@1.2.0";
pub const REQUIREMENT: &str = "zero.llm/chat@^1.2";
pub const FINGERPRINT: &str = "…";
pub const CONTRACT_TREE: &str = "…";

pub fn register_attributes() -> [(&'static str, &'static str); 2] {
    [("zpf.fingerprint", FINGERPRINT), ("zpf.contract-tree", CONTRACT_TREE)]
}
```

| 名字 | 实际形状 |
| --- | --- |
| `INTERFACE` | 注册用的精确版本。包名里的 `:` 写成 `.`，版本是契约包版本 |
| `REQUIREMENT` | 查找用的版本要求。主版本 ≥ 1 时是 `^MAJOR.MINOR`；`0.x` 时是 `^0.MINOR`；预发布版本写成完整的 `^版本` |
| `FINGERPRINT` | 第 7 节结构指纹，64 位小写十六进制 |
| `CONTRACT_TREE` | 同一棵规范化契约树的 JSON |
| `register_attributes` | 上面两项组成的定长数组。登记写法是 `ctx.register(INTERFACE, &register_attributes())` |

### 8.2 客户端、资源与服务端

客户端持有 `HostContext` 与 `ServiceRef`。每个方法的最后一个参数是 `InvokeOpts`。一元调用走 `zpf_sdk::contract::call`：参数编成命名结构体，应答在解码作用域里解回 Rust 值。

```rust
pub struct ChatClient {
    ctx: ::zpf_sdk::HostContext,
    svc: ::zpf_sdk::ServiceRef,
}

impl ChatClient {
    pub fn lookup(
        ctx: &::zpf_sdk::HostContext,
        selector: Option<&str>,
    ) -> ::zpf_sdk::Result<Self> { /* lookup_one(REQUIREMENT, …, BindMode::Rebindable) */ }
}
```

客户端方法是 `pub async fn`。下表是这些方法的返回类型（外层 `Result` 是传输错误）。`lookup` 仍是同步的 `pub fn`。

生成的客户端与资源类型还写明两条约定。调用在内核接手前失败（参数非法或准入失败）时，`own` 句柄仍留在调用方名下，不会被回收。句柄作为调用目标或 `release` 参数无效时返回 `NotFound`；作为本次请求的 `handles` 参数无效时返回 `InvalidArgument`。

| WIT | 方法返回类型 |
| --- | --- |
| `-> R` | `Result<R>` |
| `-> result<R, E>` | `Result<Result<R, E>>` |
| `-> stream<T>` | `Result<TypedReceiver<T>>` |
| `-> result<stream<T>, E>` | `Result<Result<TypedReceiver<T>, E>>`，返回前已读首帧 |
| `(input: stream<I>) -> R` | `Result<ClientStream<I, R>>`，`sender()` 发送，`finish()` 取 `R` |
| `(input: stream<I>) -> stream<T>` | `Result<(TypedSender<I>, TypedReceiver<T>)>` |
| `(input: stream<I>) -> result<stream<T>, E>` | `Result<(TypedSender<I>, PendingReceiver<T, E>)>`，先交出发送端，再 `PendingReceiver::ready` |

`Result<Result<T, E>>` 的两层是有意的：外层是传输错误（提供者不可用、超时），内层是契约里的业务错误。两类错误的处理策略不同，所以不合并。

资源类型同时有远端与本地两种形态，内部是 `Resource<dyn XxxResource>`：

```rust
pub struct Session {
    inner: ::zpf_sdk::contract::Resource<dyn SessionResource>,
}
```

- **远端**：反序列化得到的总是 `Remote`（`HostContext` 加句柄槽）。丢弃尚未转移的句柄时释放它。
- **本地**：`Session::local(obj)` 把实现包进 `Arc`，并装上 `on_release`。放进返回值时，框架在编码结束后把它登记成匿名服务，不在 `local` 当时登记。

生成的 `handle()` 与 `service()` 都返回 `Option`。本地对象，或远端句柄已经转移之后，两者都是 `None`，并不返回 `InvalidArgument`。内部的 `RemoteObject::service` / `OwnSlot::service` 在句柄已经转移时才失败。转移之后再次序列化也会失败。

序列化写成 `own`。顶层参数上的 `borrow<R>` 在客户端方法上是 `&R`，只在本次调用期间借出，调用时再包进 `Borrowed<'a, R>`（这个包装只出现在私有参数结构体的字段上）。`list`、`option`、`tuple`、`result` 里的 `borrow<R>` 不走引用参数，公开方法签名上就是 `Borrowed<'a, R>` 或装着它的容器。服务端 trait 收到的是拥有的 `R`。

资源 trait 带默认的 `on_release`。流方法的端点由框架传入，不出现在 WIT 参数列表里：

```rust
#[::zpf_sdk::async_trait]
pub trait SessionResource: Send + Sync + 'static {
    async fn send(&self, msg: String, out: ::zpf_sdk::contract::TypedSender<String>) -> ::zpf_sdk::Result<()>;
    async fn on_release(&self) {}
}
```

构造函数的 Rust 方法名是 `<resource>_new`（内核方法名仍是 `<resource>.new`）。静态函数是 `<resource>_<函数名>`。

服务端是接口 trait、`serve_xxx` 与 `XxxServer<T>`。`serve_xxx` 克隆 `HostContext`，保存实现，并存下 `ctx.object_table()`，然后返回服务器。插件在一元入口调用 `dispatch`、在打开流时调用 `dispatch_stream`。`dispatch_stream` 返回 `Ok` 后，SDK 补发 `End`。

```rust
pub struct ChatServer<T> {
    ctx: ::zpf_sdk::HostContext,
    imp: T,
    objects: ::zpf_sdk::contract::ObjectTable,
}

pub fn serve_chat<T: Chat>(ctx: &::zpf_sdk::HostContext, imp: T) -> ChatServer<T> { /* … */ }

impl<T: Chat> ChatServer<T> {
    pub async fn dispatch(&self, mut call: ::zpf_sdk::Call) -> ::zpf_sdk::Result<::zpf_sdk::Reply> { /* … */ }
    pub async fn dispatch_stream(&self, mut call: ::zpf_sdk::Call, end: ::zpf_sdk::StreamEnd) -> ::zpf_sdk::Result<()> { /* … */ }
}
```

需要解码参数时，`call` 是 `mut`。`object_id == 0` 走接口方法（`self.imp`）；否则按 token 从对象表取出对象，再按 `(资源裸名字, 内核方法名)` 分派。`$release` 只在 `dispatch` 里处理：从表中移除对象，并调用登记时附上的 `on_release`。表里没有这个 token 时记一条 debug 日志，应答仍是 `()`。

同一个 `HostContext`（同一个插件实例）只有一张对象表。`serve_*` 经 `ctx.object_table()` 拿到它，token 从 1 递增，在该实例内唯一。两个 `serve_*` 不会各自从 1 编号。对象按资源的裸名字索引（WIT 原名，不含接口名）。两个接口声明了同名 resource 时，调用若进入另一个接口的同名分支，`downcast` 到那个接口的 trait 对象会失败，返回 `InvalidArgument`，消息是「对象不存在」。

句柄可以出现在参数与返回值的任意嵌套位置。编码和解码期间，`zpf_codec::handle_scope` 用线程局部变量收集和还原下标，因此这两步必须在同步代码里做完，不能跨 `.await`。流的数据帧不建立这个作用域，帧里不能带句柄。线上形式仍是标签 40101 加 `handles` 下标。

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
