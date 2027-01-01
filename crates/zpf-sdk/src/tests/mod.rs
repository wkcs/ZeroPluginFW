//! SDK 的测试：用 `zpf-abi` 手写的“假内核”驱动测试插件，覆盖计划 C3 列出的全部场景。

pub(crate) mod fake_kernel;
pub(crate) mod fixture;

mod calls;
#[cfg(feature = "contract")]
mod contract;
#[cfg(feature = "contract")]
mod contract_handles;
#[cfg(feature = "contract")]
mod contract_streams;
mod ext;
mod handles;
mod host_api;
mod lifecycle;
mod runtime;
mod streams;
