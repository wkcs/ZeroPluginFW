//! `zpf_export` 特性门控。
//!
//! - 特性关闭（默认）：宏不能导出 `zpf_plugin_entry_v1`。这里自己定义一个同名的 `no_mangle` 符号：
//!   如果宏泄漏了导出，两个定义会在编译/链接期冲突，测试根本编不过。
//! - 特性开启（`cargo test -p zpf-sdk-macros-fixture-default --features zpf_export`）：
//!   宏导出的符号可以直接调用，得到合法的入口。

#[cfg(not(feature = "zpf_export"))]
mod off {
    use zpf_sdk::abi::ZPluginEntry;

    /// 哨兵：证明宏在特性关闭时没有导出同名符号。
    #[no_mangle]
    pub extern "C" fn zpf_plugin_entry_v1(_out: *mut ZPluginEntry) -> u32 {
        0xDEAD
    }

    #[test]
    fn 特性关闭时宏不导出入口符号() {
        // 夹具 crate 已经被链接进来（引用了它的 PLUGIN），若它导出了同名符号，这里就链接不过
        assert_eq!(zpf_sdk_macros_fixture_default::PLUGIN.entry.abi_major, 1);
        assert_eq!(zpf_plugin_entry_v1(std::ptr::null_mut()), 0xDEAD);
    }
}

#[cfg(feature = "zpf_export")]
mod on {
    use std::mem::MaybeUninit;
    use zpf_sdk::abi::{check_entry, ZPluginEntry};

    extern "C" {
        fn zpf_plugin_entry_v1(out: *mut ZPluginEntry) -> u32;
    }

    #[test]
    fn 特性开启时导出入口符号() {
        // 夹具的 rlib 里的符号要被链接进来，需要引用它的任意一项
        let _ = &zpf_sdk_macros_fixture_default::PLUGIN;
        let mut out = MaybeUninit::<ZPluginEntry>::uninit();
        // SAFETY: `out` 指向可写的未初始化内存，入口只写不读
        let status = unsafe { zpf_plugin_entry_v1(out.as_mut_ptr()) };
        assert_eq!(status, 0);
        // SAFETY: 入口返回成功，已完整写入
        let entry = unsafe { out.assume_init() };
        check_entry(&entry).unwrap();
        assert_eq!(entry.abi_major, 1);
    }

    #[test]
    fn 空指针被拒绝而不是崩溃() {
        let _ = &zpf_sdk_macros_fixture_default::PLUGIN;
        // SAFETY: 入口显式处理空指针
        let status = unsafe { zpf_plugin_entry_v1(std::ptr::null_mut()) };
        assert_eq!(status, zpf_sdk::abi::status::INVALID_ARGUMENT);
    }
}
