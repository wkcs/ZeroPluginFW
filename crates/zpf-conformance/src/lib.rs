//! zpf 一致性测试支持库。
//!
//! 本 crate 只放测试要用的东西，不发布：
//!
//! - [`driver`]：纯 Rust 实现的**测试驱动插件**。它不做任何事，只是把内核交给它的 `HostCtx`
//!   保存下来，测试代码通过 [`DriverFactory::host`] 扮演这个插件去查找、调用能力、打开流；
//! - [`manifests`]：驱动插件的清单，以及由 echo-provider 的清单派生第二份（`test.echo2`）的方法；
//! - [`wait`]：带超时的轮询辅助，用来等待异步状态收敛，测试里不靠 `sleep` 猜时间。
//!
//! 集成测试本身在 `tests/` 下：`tests/common` 里是静态与动态加载**共用**的环境与用例，
//! `tests/static_native.rs` 以静态链接的方式逐个运行它们，`tests/dynamic_native.rs` 用 dlopen 加载同样的插件再跑一遍，并补充只有动态加载才有的用例。

pub mod driver;
pub mod manifests;
pub mod wait;

pub use driver::DriverFactory;
