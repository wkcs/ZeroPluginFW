//! `zero:*` 领域契约的自动生成 Rust 客户端、服务端与类型绑定。

include!(concat!(env!("OUT_DIR"), "/bindings.rs"));

/// 契约文件所在目录路径，供宿主 `DirContractRegistry::open` 加载校验。
pub fn contracts_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("examples/zero-agent 根目录")
        .join("contracts")
}
