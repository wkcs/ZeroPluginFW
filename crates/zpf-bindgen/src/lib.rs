//! zpf 契约的 Rust 绑定生成。
//!
//! 输入是 WIT 契约（目录或单个 `.wit` 文件），输出是一段 Rust 源码，通常由使用者的 `build.rs`
//! 写到 `OUT_DIR` 后 `include!` 进来。当前生成：
//!
//! - 每个包一个模块（`zero:llm` → `zero_llm`），其下每个接口一个模块（`chat`）；
//! - 接口里声明的类型（record、variant、enum、flags、别名），serde 表示与 `zpf-codec` 的动态路径
//!   逐字节一致；其他接口或其他包的类型以 `pub use` 引入；
//! - 可调用接口（名字不是 `types` 的接口）的 `INTERFACE`、`REQUIREMENT`、`FINGERPRINT`、
//!   `CONTRACT_TREE` 常量与 `register_attributes()`；
//! - `Side::Client` 生成客户端、资源代理与资源 trait；`Side::Server` 生成资源代理、
//!   接口 trait、资源 trait 与 `serve_xxx` / `dispatch`；`Side::Both` 两侧都生成。
//!
//! 生成代码引用 `::zpf_codec`（`default-features = false` 即可）；含客户端或服务端时还引用 `::zpf_sdk`。
//! 不含 `#![...]` 内部属性，
//! lint 由包模块上的 `#[allow(...)]` 处理。相同输入产生逐字节相同的输出。

mod client;
mod emit;
mod naming;
mod server;
mod types;
mod writer;

use std::fmt;
use std::path::PathBuf;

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
