//! zpf 插件侧 SDK：用 async Rust 写插件，SDK 负责 C ABI 的全部细节。
//!
//! 只依赖 [`zpf_abi`]，**不依赖 `zpf-kernel`**：两边靠 C ABI 通信，
//! 各自有自己的 `ErrorCode`、`Codec` 等类型，数值与内核一致。
//!
//! # 用法
//!
//! 实现 [`Plugin`]，然后用 [`zpf_plugin`] 属性宏一行生成入口（推荐）：
//!
//! ```ignore
//! use zpf_sdk::prelude::*;
//!
//! struct Echo;
//!
//! #[zpf_plugin] // 默认嵌入 crate 根目录的 zpf.toml；可写 #[zpf_plugin(manifest = "路径")]
//! #[async_trait::async_trait]
//! impl Plugin for Echo {
//!     async fn init(_ctx: &HostContext) -> Result<Self> { Ok(Echo) }
//!     async fn invoke(&self, call: Call) -> Result<Reply> {
//!         Ok(Reply::new(call.payload, call.codec))
//!     }
//! }
//! ```
//!
//! 宏会生成 `pub static PLUGIN: StaticPlugin`（静态链接用），以及在 `zpf_export` 特性开启时导出的
//! `zpf_plugin_entry_v1`（动态库用）。使用宏的 crate 需要在自己的 `Cargo.toml` 里声明 `[features] zpf_export = []`，
//! 详见 [`zpf_plugin`] 的文档。
//!
//! 不用宏时也可以手写，直接使用 [`static_plugin`]（静态链接）或 [`entry_v1`]（动态库导出）：
//!
//! ```ignore
//! pub static PLUGIN: StaticPlugin = static_plugin::<Echo>(include_str!("../zpf.toml"));
//! ```
//!
//! # SDK 保证的行为
//!
//! - **完成守卫**：内核交来的每个 `ZCompletion` 恰好调用一次；任务以任何方式结束而没有完成时，
//!   以 `INTERNAL`（“插件没有完成这次调用”）兜底；
//! - **panic 隔离**：每个 `extern "C"` 入口都 `catch_unwind`，处理函数的 Future 也被 `catch_unwind` 包裹；
//!   panic 以 `PLUGIN_FAULT` 完成该次调用（消息带 panic 文本），其余调用不受影响；
//! - **取消**：内核的 `cancel` 会中止处理函数的 Future，并以 `CANCELLED` 完成；
//! - **origin 传播**：入站调用的 `origin`、`traceparent`、deadline 通过 `tokio::task_local!`
//!   在处理函数的 Future 里传播，`HostContext::invoke` 自动带上；
//! - **运行时**：能复用宿主运行时就复用，否则自建；`destroy` 返回之后不再调用内核
//!   （共享宿主运行时时的限制见 [`entry`] 模块文档）。

mod completion;
#[cfg(feature = "contract")]
pub mod contract;
pub mod entry;
mod error;
pub mod ext;
mod host;
pub mod live;
mod plugin;
mod stream;
mod types;
mod wire;

#[cfg(test)]
mod tests;

pub use entry::{entry_v1, static_plugin};
pub use error::{Error, ErrorCode, Result};
pub use ext::{
    ContributionInfo, Decision, DecisionOutcome, ExtClient, ExtEvent, ExtWatch, FailPolicy,
    FireContext, HookDispatcher, HookMode, HookOutcome, HookPointSpec, HookRequest, ScopeHandle,
    SubscriptionInfo, SubscriptionSpec,
};
pub use host::HostContext;
pub use live::{CapabilityEvent, CapabilityInfo, LiveMember, LiveServiceSet, LiveServiceWatch};
pub use plugin::Plugin;
pub use stream::{StreamEnd, StreamReceiver, StreamSender};
pub use types::{
    Arg, BindMode, Call, Codec, Frame, Handle, InvokeOpts, LogLevel, Metadata, OriginEntry, Reply,
    ServiceRef,
};
pub use zpf_abi::StaticPlugin;
pub use zpf_sdk_macros::zpf_plugin;

/// 重新导出 [`zpf_abi`]，使用 `#[zpf_plugin]` 的 crate 不必直接依赖 `zpf-abi`
/// （宏生成的代码通过 `::zpf_sdk::abi::ZPluginEntry` 引用入口类型）。
pub use zpf_abi as abi;

/// 重新导出 `async_trait`：实现 [`Plugin`] 与 bindgen 生成的服务端 trait 时写
/// `#[zpf_sdk::async_trait]`，不必直接依赖 `async-trait`。
pub use async_trait::async_trait;

/// 常用类型的集合，`use zpf_sdk::prelude::*;` 即可。
pub mod prelude {
    pub use crate::{
        entry_v1, static_plugin, Arg, BindMode, Call, CapabilityEvent, CapabilityInfo, Codec,
        ContributionInfo, Decision, DecisionOutcome, Error, ErrorCode, ExtClient, ExtEvent,
        ExtWatch, FailPolicy, FireContext, Frame, Handle, HookMode, HookOutcome, HookPointSpec,
        HookRequest, HostContext, InvokeOpts, LiveMember, LiveServiceSet, LiveServiceWatch,
        LogLevel, Metadata, OriginEntry, Plugin, Reply, Result, ScopeHandle, ServiceRef,
        StaticPlugin, StreamEnd, StreamReceiver, StreamSender, SubscriptionInfo, SubscriptionSpec,
    };
    pub use zpf_sdk_macros::zpf_plugin;
}
