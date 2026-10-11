//! 把编译目标三元组传给 crate 代码：动态插件清单里的 `[runtime.native.targets]` 要和它比对。
//!
//! 用 `ZPF_HOST_TARGET` 而不是 `TARGET`：后者是 Cargo 给构建脚本的环境变量，
//! 用同名的 `cargo:rustc-env` 容易与系统环境变量混淆。

fn main() {
    let target = std::env::var("TARGET").expect("Cargo 总会给构建脚本设置 TARGET");
    println!("cargo:rustc-env=ZPF_HOST_TARGET={target}");
    println!("cargo:rerun-if-changed=build.rs");
}
