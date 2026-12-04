//! `zpf-bindgen` 的编译夹具。
//!
//! `build.rs` 对 `contracts/types-only` 与 `contracts/session` 以 `Side::Both` 调用
//! `zpf_bindgen::generate`，把源码写到 `OUT_DIR`，这里 `include!`。
//! 生成代码依赖 `zpf-sdk` 与 `zpf-codec`（`default-features = false`）。

include!(concat!(env!("OUT_DIR"), "/types_only.rs"));
include!(concat!(env!("OUT_DIR"), "/session.rs"));

/// 开放类型契约 v1（旧消费者/转发者）。
pub mod open_v1 {
    include!(concat!(env!("OUT_DIR"), "/open_v1.rs"));
}

/// 开放类型契约 v2（新提供者/新消费者）。
pub mod open_v2 {
    include!(concat!(env!("OUT_DIR"), "/open_v2.rs"));
}
