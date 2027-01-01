//! `zpf.loopback`：官方宿主侧一次性回环回调捕获插件（ADR-021）。

pub mod bindings {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

pub mod http;
pub mod service;

/// `zpf:loopback@1.0.0` 官方 WIT 契约原文。
pub const REDIRECT_CONTRACT_WIT: &str = include_str!("../contracts/redirect.wit");

pub use service::{plugin_spec, plugin_spec_with_config, LoopbackConfig, MANIFEST_TOML};
