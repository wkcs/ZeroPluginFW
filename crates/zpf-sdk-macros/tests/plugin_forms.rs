//! 宏的正向行为：各种 `Plugin` 路径写法、自定义清单路径、`PLUGIN` 不冲突、与另一个带宏的 crate 静态链接。
//!
//! 只在 `zpf_export` 关闭时编译：这个文件里有多个使用宏的模块，开启导出会造成符号重复（预期行为）；
//! 开启导出的场景见 `export_on.rs`。

#![cfg(not(feature = "zpf_export"))]

use std::mem::size_of;
use zpf_sdk::abi::{check_entry, ZPluginEntry};

/// 哨兵：证明下面所有宏展开和夹具 crate 都没有导出 `zpf_plugin_entry_v1`，
/// 否则这里的定义会与它们冲突，整个测试编译不过。
#[no_mangle]
pub extern "C" fn zpf_plugin_entry_v1(_out: *mut ZPluginEntry) -> u32 {
    0xDEAD
}

/// 写法一：prelude 里的短路径，`zpf_plugin` 在 `async_trait` 之前。
mod prelude_form {
    use zpf_sdk::prelude::*;

    pub struct Plug;

    #[zpf_plugin(manifest = "tests/data/alpha.toml")]
    #[async_trait::async_trait]
    impl Plugin for Plug {
        async fn init(_ctx: &HostContext) -> Result<Self> {
            Ok(Plug)
        }

        async fn invoke(&self, call: Call) -> Result<Reply> {
            Ok(Reply::new(call.payload, call.codec))
        }
    }
}

/// 写法二：绝对路径 `::zpf_sdk::Plugin`，宏也用绝对路径，`async_trait` 在 `zpf_plugin` 之前。
mod absolute_form {
    pub struct Plug;

    #[async_trait::async_trait]
    #[::zpf_sdk::zpf_plugin(manifest = "tests/data/beta.toml")]
    impl ::zpf_sdk::Plugin for Plug {
        async fn init(_ctx: &::zpf_sdk::HostContext) -> ::zpf_sdk::Result<Self> {
            Ok(Plug)
        }

        async fn invoke(&self, call: ::zpf_sdk::Call) -> ::zpf_sdk::Result<::zpf_sdk::Reply> {
            Ok(::zpf_sdk::Reply::new(call.payload, call.codec))
        }
    }
}

/// 写法三：`zpf_sdk::prelude::Plugin` 这种带模块的路径，宏通过 `zpf_sdk::zpf_plugin` 引入。
mod prelude_path_form {
    use zpf_sdk::zpf_plugin;

    pub struct Plug;

    #[zpf_plugin(manifest = "tests/data/gamma.toml")]
    #[async_trait::async_trait]
    impl zpf_sdk::prelude::Plugin for Plug {
        async fn init(_ctx: &zpf_sdk::HostContext) -> zpf_sdk::Result<Self> {
            Ok(Plug)
        }

        async fn invoke(&self, call: zpf_sdk::Call) -> zpf_sdk::Result<zpf_sdk::Reply> {
            Ok(zpf_sdk::Reply::new(call.payload, call.codec))
        }
    }
}

/// 写法四：自身类型带路径（`impl Plugin for super::Outer`）。
struct Outer;

mod outer_type_form {
    use zpf_sdk::prelude::*;

    #[zpf_plugin(manifest = "tests/data/delta.toml")]
    #[async_trait::async_trait]
    impl Plugin for super::Outer {
        async fn init(_ctx: &HostContext) -> Result<Self> {
            Ok(super::Outer)
        }

        async fn invoke(&self, call: Call) -> Result<Reply> {
            Ok(Reply::new(call.payload, call.codec))
        }
    }
}

#[test]
fn 各种路径写法都生成_plugin() {
    let plugins = [
        (&prelude_form::PLUGIN, include_str!("data/alpha.toml")),
        (&absolute_form::PLUGIN, include_str!("data/beta.toml")),
        (&prelude_path_form::PLUGIN, include_str!("data/gamma.toml")),
        (&outer_type_form::PLUGIN, include_str!("data/delta.toml")),
    ];
    for (plugin, manifest) in plugins {
        assert_eq!(plugin.manifest, manifest);
        assert_eq!(plugin.entry.abi_major, 1);
        assert_eq!(plugin.entry.size, size_of::<ZPluginEntry>());
        check_entry(&plugin.entry).expect("入口必须通过 check_entry");
    }
}

#[test]
fn 多个模块各用一次宏时_plugin_互不冲突() {
    // 四个模块里各有一个同名的 `PLUGIN`，清单文本各不相同
    let names = [
        prelude_form::PLUGIN.manifest,
        absolute_form::PLUGIN.manifest,
        prelude_path_form::PLUGIN.manifest,
        outer_type_form::PLUGIN.manifest,
    ];
    for (i, a) in names.iter().enumerate() {
        for b in &names[i + 1..] {
            assert_ne!(a, b);
        }
    }
}

#[test]
fn 与另一个带宏的_crate_静态链接不冲突() {
    // 夹具 crate 也使用了 #[zpf_plugin]（默认清单路径）；两者进了同一个可执行文件，
    // 且哨兵符号 `zpf_plugin_entry_v1` 由本文件独占，说明导出被特性门控关闭
    let fixture = &zpf_sdk_macros_fixture_default::PLUGIN;
    assert!(fixture.manifest.contains("default-manifest"));
    assert_ne!(fixture.manifest, prelude_form::PLUGIN.manifest);
    assert_eq!(zpf_plugin_entry_v1(std::ptr::null_mut()), 0xDEAD);
}
