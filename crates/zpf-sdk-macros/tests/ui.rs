//! 编译失败用例：宏给出的中文错误信息与位置（trybuild，不联网、不起监听）。
//!
//! 期望输出在 `tests/ui/*.stderr`；更新方式：`TRYBUILD=overwrite cargo test -p zpf-sdk-macros --test ui`。
//! 注意 stderr 与 rustc 版本有关，升级工具链后可能需要重新生成。

#[test]
fn 编译失败用例() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/ui/*.rs");
}
