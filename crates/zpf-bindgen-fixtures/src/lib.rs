//! `zpf-bindgen` 的编译夹具。
//!
//! `build.rs` 对 `contracts/types-only` 与 `contracts/session` 以 `Side::Both` 调用
//! `zpf_bindgen::generate`，把源码写到 `OUT_DIR`，这里 `include!`。
//! 生成代码依赖 `zpf-sdk` 与 `zpf-codec`（`default-features = false`）。

include!(concat!(env!("OUT_DIR"), "/types_only.rs"));
include!(concat!(env!("OUT_DIR"), "/session.rs"));
