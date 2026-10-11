//! ADR-004 预研驱动库：被 `footprint` 可执行文件、`boundary` 基准与集成测试共用。
//!
//! 模块：
//!
//! - [`procstat`]：跨平台（macOS、Linux）读取进程的常驻内存（RSS）与线程数；
//! - [`plugins`]：构建预研插件的 cdylib（独立目标目录，debug 或 release）；
//! - [`app`]：把同一个 cdylib 拷贝成 N 份不同文件、各配一份不同清单，摆成一个应用目录，
//!   并提供启动内核、绑定每个插件的 [`app::Env`]（方案 A 的全链路入口）；
//! - [`boundary`]：绕过内核 `Router`，直接通过 `ZInstanceVTable.invoke` + `ZCompletion` 调用 cdylib（“A 的仅边界原型”）；
//! - [`ffi`]：方案 B 原型的宿主侧：`dlopen` 之后直接 `.await` 插件导出的 `FfiFuture`；
//! - [`stats`]：中位数、最小、最大；
//! - [`sysinfo`]：记录测量环境（机器、OS、`rustc -V`、负载）。
//!
//! 本 crate 不属于内核，也不会被任何生产 crate 依赖。

pub mod app;
pub mod boundary;
pub mod ffi;
pub mod plugins;
pub mod procstat;
pub mod stats;
pub mod sysinfo;
