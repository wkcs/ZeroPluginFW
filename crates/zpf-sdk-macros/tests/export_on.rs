//! `zpf_export` 开启时的导出行为：宏生成 `zpf_plugin_entry_v1`，可以直接调用。
//!
//! 运行方式：`cargo test -p zpf-sdk-macros --features zpf_export`。特性关闭时本文件为空。

#![cfg(feature = "zpf_export")]

use std::mem::MaybeUninit;
use zpf_sdk::abi::{check_entry, ZPluginEntry};
use zpf_sdk::prelude::*;

struct Exported;

#[zpf_plugin(manifest = "tests/data/alpha.toml")]
#[async_trait::async_trait]
impl Plugin for Exported {
    async fn init(_ctx: &HostContext) -> Result<Self> {
        Ok(Exported)
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        Ok(Reply::new(call.payload, call.codec))
    }
}

#[test]
fn 导出的入口填写合法的_zplugin_entry() {
    let mut out = MaybeUninit::<ZPluginEntry>::uninit();
    // SAFETY: `out` 指向可写的未初始化内存
    let status = unsafe { zpf_plugin_entry_v1(out.as_mut_ptr()) };
    assert_eq!(status, zpf_sdk::abi::status::OK);
    // SAFETY: 入口返回成功，已完整写入
    let entry = unsafe { out.assume_init() };
    check_entry(&entry).unwrap();
    assert_eq!(entry.abi_major, 1);
    // 与静态描述里的入口是同一个 `create`
    assert_eq!(entry.create as usize, PLUGIN.entry.create as usize);
}

#[test]
fn 导出的入口拒绝空指针() {
    // SAFETY: 入口显式处理空指针
    let status = unsafe { zpf_plugin_entry_v1(std::ptr::null_mut()) };
    assert_eq!(status, zpf_sdk::abi::status::INVALID_ARGUMENT);
}

#[test]
fn 静态描述仍然可用() {
    assert_eq!(PLUGIN.manifest, include_str!("data/alpha.toml"));
}
