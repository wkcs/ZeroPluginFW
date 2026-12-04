//! zpf 契约的 Rust 绑定生成。
//!
//! 输入是 WIT 契约（目录或单个 `.wit` 文件），输出是一段 Rust 源码。命令行是
//! `zpf bindgen`（写出单个 `bindings.rs`）；在构建脚本里则调用 [`generate`]。
//!
//! # `build.rs` 标准用法
//!
//! 生成代码依赖 **`zpf-sdk`** 与 **`zpf-codec`（`default-features = false`）**。
//! `zpf-codec` 关掉默认特性后只有 serde 路径，不会带上 `zpf-contract` 与 `wit-parser`。
//! serde 由 `zpf-codec` 重新导出，使用方不必再依赖它。
//!
//! ```toml
//! [dependencies]
//! zpf-sdk = { path = "../zpf-sdk" }
//! zpf-codec = { path = "../zpf-codec", default-features = false }
//!
//! [build-dependencies]
//! zpf-bindgen = { path = "../zpf-bindgen" }
//! ```
//!
//! ```ignore
//! // build.rs
//! fn main() {
//!     let contract = std::path::PathBuf::from("contracts");
//!     println!("cargo:rerun-if-changed={}", contract.display());
//!     // 依赖包在 contracts/deps/ 下时，目录里的每个 .wit 也要各登记一次。
//!     let src = zpf_bindgen::generate(&zpf_bindgen::Options {
//!         contract,
//!         package: None,
//!         side: zpf_bindgen::Side::Both,
//!     })
//!     .expect("生成绑定");
//!     let out = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("bindings.rs");
//!     std::fs::write(&out, src).expect("写入 OUT_DIR");
//! }
//! ```
//!
//! ```ignore
//! // src/lib.rs
//! include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
//! ```
//!
//! 每个包一个模块（`zero:llm` → `zero_llm`），其下每个接口一个模块（`chat`）。
//! 当前生成：
//!
//! - 接口里声明的类型（record、variant、enum、flags、别名），serde 表示与 `zpf-codec` 的动态路径
//!   逐字节一致；其他接口或其他包的类型以 `pub use` 引入；
//! - 可调用接口（名字不是 `types` 的接口）的 `INTERFACE`、`REQUIREMENT`、`FINGERPRINT`、
//!   `CONTRACT_TREE` 常量与 `register_attributes()`；
//! - [`Side::Client`] 生成客户端、资源代理与资源 trait；[`Side::Server`] 生成资源代理、
//!   接口 trait、资源 trait 与 `serve_xxx` / `dispatch`；[`Side::Both`] 两侧都生成。
//!
//! 生成代码不含 `#![...]` 内部属性，lint 由包模块上的 `#[allow(...)]` 处理。
//! 相同输入产生逐字节相同的输出。
//!
//! # 资源与流
//!
//! 下面以 `interface chat` 里的 `resource session` 为例（名字按契约生成）。
//! 客户端先 `lookup`，构造函数与方法都要带 `zpf_sdk::InvokeOpts`：
//!
//! ```ignore
//! let chat = chat::ChatClient::lookup(&ctx, None)?;
//! let session = chat
//!     .session_new(options, zpf_sdk::InvokeOpts::default())
//!     .await?;
//! // send: func(msg: string) -> stream<string>
//! let mut replies = session
//!     .send("你好".into(), zpf_sdk::InvokeOpts::default())
//!     .await?;
//! while let Some(frame) = replies.recv().await {
//!     let text = frame?;
//!     let _ = text;
//! }
//! ```
//!
//! 服务端实现资源 trait 与接口 trait，在 `init` 里登记，在 `invoke` / `open_stream` 里分发：
//!
//! ```ignore
//! #[zpf_sdk::async_trait]
//! impl chat::SessionResource for Bot {
//!     async fn send(
//!         &self,
//!         msg: String,
//!         out: zpf_sdk::contract::TypedSender<String>,
//!     ) -> zpf_sdk::Result<()> {
//!         out.send(&msg).await?;
//!         out.end()
//!     }
//!     async fn close(&self) -> zpf_sdk::Result<()> {
//!         Ok(())
//!     }
//! }
//!
//! fn init(ctx: &zpf_sdk::HostContext) -> zpf_sdk::Result<()> {
//!     ctx.register(chat::INTERFACE, &chat::register_attributes())?;
//!     // serve_chat 持有实现；一元调用走 dispatch，流打开走 dispatch_stream。
//!     let _server = chat::serve_chat(ctx, Bot);
//!     Ok(())
//! }
//! ```
//!
//! 流的五种形态（参数里至多一个 `stream`）：
//!
//! | WIT | 客户端返回值 |
//! | --- | --- |
//! | `-> stream<T>` | `Result<TypedReceiver<T>>` |
//! | `-> result<stream<T>, E>` | `Result<Result<TypedReceiver<T>, E>>`，先读首帧 `result<_, E>` |
//! | `(input: stream<I>) -> R` | `Result<ClientStream<I, R>>`，`sender()` 发送，`finish()` 取返回值 |
//! | `(input: stream<I>) -> stream<T>` | `Result<(TypedSender<I>, TypedReceiver<T>)>` |
//! | `(input: stream<I>) -> result<stream<T>, E>` | `Result<(TypedSender<I>, PendingReceiver<T, E>)>`。先交出发送端，再 `PendingReceiver::ready` 读首帧 |
//!
//! 返回 `result<stream<T>, E>` 时，第一帧永远是 `result<_, E>`：成功 `{"ok": null}` 后接 `T` 帧；
//! 失败 `{"err": E}` 后接 `End`。`@idempotent` 只写进文档注释，绑定不会自动重试。
//!
//! # M2 的范围取舍
//!
//! | 取舍 | 说明 |
//! | --- | --- |
//! | 句柄支持任意嵌套位置 | `own<R>` / `borrow<R>` 可以出现在参数与返回值的任意嵌套位置。编码和解码期间用线程局部的句柄作用域收集与还原下标，因此这两步必须同步做完。`stream` 的帧里仍不能带句柄 |
//! | 流支持全部 WIT 形态 | 见上表。参数里多个 `stream` 会报错。`result<stream<T>, E>` 的首帧固定为 `result<_, E>`，避免数据帧与错误帧分不清 |
//! | `@idempotent` 只生成文档注释 | 不自动重试 |
//! | 元组解码宽松 | serde 路径（`ciborium`）解码元组时只读声明个数的元素，数组里多出来的元素不报错；动态路径仍然严格。只影响畸形输入 |
//! | 资源方法不能叫 `new` | 构造函数的内核方法名是 `<resource>.new`，与同名方法冲突，生成阶段报错 |
//!
//! 句柄的线上形式是标签 40101 加 `handles` 下标。flags 用位集表示，序列化时按声明顺序只写出置位的名字。

mod client;
mod emit;
mod naming;
mod server;
mod ts;
mod types;
mod writer;

use std::fmt;
use std::path::PathBuf;

/// 目标生成语言。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Lang {
    /// Rust（写出 `bindings.rs`）
    #[default]
    Rust,
    /// TypeScript（写出 `bindings.ts`）
    Ts,
}

/// 生成选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// 契约路径：目录（主包在目录下，依赖包在 `deps/` 里）或单个 `.wit` 文件。
    pub contract: PathBuf,
    /// 只生成这个包（形如 `ns:name`，不含版本）；`None` 表示路径下的全部包。
    pub package: Option<String>,
    /// 生成哪一侧的代码。
    pub side: Side,
}

/// TypeScript 专属附加生成选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TsOptions {
    /// 通用契约与侧别选项。
    pub base: Options,
    /// 运行时 SDK 导入路径，默认 `"@zpf/plugin-sdk"`。
    pub sdk_import: String,
}

impl TsOptions {
    /// 以默认 `"@zpf/plugin-sdk"` 导入路径构造 TypeScript 生成选项。
    pub fn new(base: Options) -> Self {
        Self {
            base,
            sdk_import: "@zpf/plugin-sdk".to_string(),
        }
    }
}

/// 生成哪一侧的代码；类型与常量与它无关，总是生成。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// 客户端（调用方）
    Client,
    /// 服务端（提供者）
    Server,
    /// 两侧都生成
    Both,
}

/// 生成失败：出错的文件、契约里的逻辑路径与原因。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindgenError {
    /// 出错的文件或目录。
    pub file: Option<PathBuf>,
    /// 出错位置的逻辑路径（如 `chat.complete.req`），未知时为空。
    pub path: String,
    /// 原因。
    pub message: String,
}

impl fmt::Display for BindgenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(file) = &self.file {
            write!(f, "{}: ", file.display())?;
        }
        if !self.path.is_empty() {
            write!(f, "{}: ", self.path)?;
        }
        f.write_str(&self.message)
    }
}

impl std::error::Error for BindgenError {}

/// 按 `options` 生成 Rust 源码。
pub fn generate(options: &Options) -> Result<String, BindgenError> {
    emit::generate(options)
}

/// 按 `options` 生成 TypeScript 源码（默认导入 `"@zpf/plugin-sdk"`）。
pub fn generate_ts(options: &Options) -> Result<String, BindgenError> {
    ts::generate(&TsOptions::new(options.clone()))
}

/// 按自定义 [`TsOptions`] 生成 TypeScript 源码（可指定自定义 SDK 导入路径供测试或打包器使用）。
pub fn generate_ts_with(options: &TsOptions) -> Result<String, BindgenError> {
    ts::generate(options)
}

/// 按指定目标语言 [`Lang`] 生成绑定源码。
pub fn generate_for_lang(lang: Lang, options: &Options) -> Result<String, BindgenError> {
    match lang {
        Lang::Rust => generate(options),
        Lang::Ts => generate_ts(options),
    }
}
