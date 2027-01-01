//! zpf 微内核。
//!
//! 内核只负责“发现、解析、加载、启停、卸载插件，并在插件之间路由调用”。
//! 本 crate 不依赖任何运行时实现（wasmtime、JS 引擎等）。

pub mod acl;
pub mod boot;
pub(crate) mod cbor_wire;
pub mod contract;
pub mod embedded;
pub mod error;
pub mod ext;
pub(crate) mod ext_svc;
pub mod grants;
pub mod graph;
pub mod host;
pub mod ids;
pub mod instance;
pub mod kernel;
pub(crate) mod lifecycle_svc;
pub mod loader;
pub mod loopback;
pub mod manifest;
pub mod manifest_loader;
pub mod native;
pub mod profile;
pub mod registry;
pub(crate) mod registry_svc;
pub mod resolve;
pub mod router;
pub mod scope;
pub(crate) mod scope_svc;
pub mod security;
pub mod selector;
pub mod slot;
pub mod source;
pub mod state;
pub mod stream;
pub mod tty_svc;

pub use contract::{ContractRegistry, ContractVerdict, NoContracts, ProviderContract};

#[cfg(test)]
mod proptests;
#[cfg(test)]
mod testutil;
