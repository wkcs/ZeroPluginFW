//! `zero:*` 领域契约与 `zpf:kernel@1.0.0` 内置元契约的自动生成 Rust 强类型绑定。

include!(concat!(env!("OUT_DIR"), "/bindings.rs"));

/// 内核内置元契约（`zpf.kernel/lifecycle`、`zpf.kernel/registry`）强类型客户端绑定。
pub mod kernel_meta {
    include!(concat!(env!("OUT_DIR"), "/kernel_bindings.rs"));
}

/// 契约文件所在目录路径，供宿主 `DirContractRegistry::open` 或 `.zpk` 打包加载校验。
pub fn contracts_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("examples/zero-agent 根目录")
        .join("contracts")
}
