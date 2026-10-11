//! 默认清单路径：不写参数时嵌入 crate 根目录的 `zpf.toml`。

use zpf_sdk::abi::{check_entry, ZPluginEntry, ABI_MAJOR};
use zpf_sdk_macros_fixture_default::PLUGIN;

#[test]
fn 默认路径嵌入_crate_根目录的_zpf_toml() {
    assert_eq!(PLUGIN.manifest, include_str!("../zpf.toml"));
    assert!(PLUGIN.manifest.contains("default-manifest"));
}

#[test]
fn 入口是合法的_v1_入口() {
    assert_eq!(PLUGIN.entry.abi_major, 1);
    assert_eq!(PLUGIN.entry.abi_major, ABI_MAJOR);
    assert_eq!(PLUGIN.entry.size, std::mem::size_of::<ZPluginEntry>());
    check_entry(&PLUGIN.entry).expect("静态插件的入口必须通过 check_entry");
}
