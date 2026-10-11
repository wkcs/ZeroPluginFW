//! 测试用动态库：能被 `dlopen`，但没有导出 `zpf_plugin_entry_v1`。
//!
//! 加载器在符号查找时必须以 `Incompatible` 拒绝它，消息里带路径与符号名。

/// 一个普通的导出函数，只是让库里有点内容；它不是插件入口。
#[no_mangle]
pub extern "C" fn zpf_test_not_an_entry() -> u32 {
    0
}
