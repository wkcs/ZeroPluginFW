//! `zpf.blob`：官方不可变内容寻址 Blob 存储插件（ADR-018 决策 2B）。

pub mod bindings {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

pub mod config;
pub mod store;
