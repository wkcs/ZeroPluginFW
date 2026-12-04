//! `zpf.loader.proc` 原生进程外加载器插件。
//!
//! 在 `init` 阶段向内核登记 `kind = proc` 加载器，通过独立子进程 `zpf-plugin-host` 与 ZPP 协议
//! 承载未修改的 Rust/C 原生插件动态库，提供进程级崩溃隔离、环境变量白名单强隔离、心跳检测与宽限回收。

pub mod adapter;
pub mod env_policy;
pub mod host_bridge;
pub mod load;
pub mod options;
pub mod process;
pub mod sandbox;

use std::ffi::c_void;

use zpf_abi::{ZInstance, ZLoaderVTable};
use zpf_sdk::prelude::*;

use crate::adapter::ProcAdapter;
use crate::load::{LoaderState, LOADER_VTABLE};
use crate::options::LoaderConfig;
use crate::sandbox::{probe_host_sandbox, SandboxFallbackPolicy};

/// `zpf.loader.proc` 插件实例。
pub struct ProcLoader;

#[zpf_plugin(manifest = "zpf.toml")]
#[zpf_sdk::async_trait]
impl Plugin for ProcLoader {
    async fn init(ctx: &HostContext) -> Result<Self> {
        let cfg = LoaderConfig::parse(ctx.config()).map_err(Error::invalid_argument)?;
        let caps = probe_host_sandbox();
        if !caps.fs_enforced || !caps.process_spawn_enforced {
            if cfg.sandbox_fallback == SandboxFallbackPolicy::Deny {
                return Err(Error::new(
                    ErrorCode::PermissionDenied,
                    format!(
                        "当前平台 `{}` 的 OS 沙箱能力不完整（fs={}, process.spawn={}），已按 sandbox_fallback = \"deny\" 拒绝初始化 zpf.loader.proc",
                        caps.platform, caps.fs_enforced, caps.process_spawn_enforced
                    ),
                ));
            }
            ctx.log(
                LogLevel::Warn,
                &format!(
                    "[audit:dangerous-option] proc-loader-init-sandbox-degraded platform={} fs_enforced={} process_spawn_enforced={} net_port_enforced={}",
                    caps.platform, caps.fs_enforced, caps.process_spawn_enforced, caps.net_port_enforced
                ),
            );
        }
        // `LoaderState` 常驻进程地址空间保证 `ZLoaderVTable.this` 永不悬垂。
        let leaked: &'static LoaderState = Box::leak(Box::new(LoaderState { config: cfg }));
        let this_ptr = std::ptr::from_ref(leaked).cast_mut().cast::<c_void>();
        ctx.register_loader("proc", this_ptr, &LOADER_VTABLE)?;
        Ok(Self)
    }

    async fn invoke(&self, _call: Call) -> Result<Reply> {
        Err(Error::invalid_argument("proc 加载器不直接接受业务调用"))
    }
}

pub use adapter::{child_pid_for_data_dir, child_pid_for_plugin};

/// 测试辅助：获取底层 `ZLoaderVTable`（供不经过内核的加载器集成测试直接调用 `load`）。
#[doc(hidden)]
pub fn loader_vtable_for_test() -> &'static ZLoaderVTable {
    &LOADER_VTABLE
}

/// 测试辅助：从 `ZLoaderVTable.load` 产出的 `ZInstance` 读取托管子进程 PID。
#[doc(hidden)]
pub unsafe fn instance_child_pid(instance: &ZInstance) -> Option<u32> {
    if instance.this.is_null() {
        return None;
    }
    let adapter = unsafe { &*instance.this.cast::<ProcAdapter>() };
    adapter.child_pid()
}
