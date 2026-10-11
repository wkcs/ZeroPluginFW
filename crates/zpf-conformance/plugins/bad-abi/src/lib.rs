//! 测试用动态库：导出 `zpf_plugin_entry_v1`，但把 `abi_major` 填成与内核不匹配的值。
//!
//! 加载器在 `dlopen` 并调用入口之后用 `check_entry` 做版本协商，必须以 `Incompatible` 拒绝它；
//! 它的 `create` 永远不应该被调用，万一被调用就返回 `INTERNAL`。

use zpf_abi::{status, ZHostApi, ZInstance, ZPluginEntry, ABI_MAJOR, ABI_MINOR};

unsafe extern "C" fn create(_host: *const ZHostApi, _out: *mut ZInstance) -> u32 {
    status::INTERNAL
}

/// # Safety
///
/// `out` 必须指向一块可写的 `ZPluginEntry`。
#[no_mangle]
pub unsafe extern "C" fn zpf_plugin_entry_v1(out: *mut ZPluginEntry) -> u32 {
    // SAFETY: 调用方保证 `out` 有效且可写
    unsafe {
        out.write(ZPluginEntry {
            size: std::mem::size_of::<ZPluginEntry>(),
            // 与内核的 ABI_MAJOR 不一致
            abi_major: ABI_MAJOR + 1,
            abi_minor: ABI_MINOR,
            _pad: 0,
            create,
        });
    }
    status::OK
}
