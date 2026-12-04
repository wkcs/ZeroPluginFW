//! Wasm 组件加载器。
//!
//! `init` 登记 `kind = wasm`。`load` 按 `[runtime.wasm]` 配置编译并实例化实现 `zpf:guest@1`
//! 的组件池（`serial` 池大小固定为 1，`pooled` 缺省池大小为 4），把适配对象填成 `ZInstance`：
//! 空闲时选编号最小的槽位执行；满池时外部调用排队等待，自调用重入立即返回可重试的 `Unavailable`；
//! 单次调用按 `epoch_deadline` / 调用级 `deadline` 与 `fuel` 打断失控计算并原地重建实例槽位；
//! 普通 guest trap 按 `[runtime.lifecycle]` 的 `restart` 与 `max_restarts` 策略原地换实例并返回 non-fatal `PluginFault`；
//! 具体类型提供仅针对健康实例的 `export_state` / `import_state` 状态迁移入口（绝不在 trap 路径调用）。

mod adapter;
mod bindings;
mod cache;
mod epoch;
mod host_impl;
mod load;
mod options;
mod pool;
mod scheduler;
mod state;
mod streams;
mod test_support;
mod wasi_policy;
mod wire;

use std::ffi::c_void;
use std::sync::atomic::AtomicU8;

use zpf_sdk::prelude::*;

use crate::load::LOADER_VTABLE;

struct WasmLoader;

#[zpf_plugin(manifest = "zpf.toml")]
#[zpf_sdk::async_trait]
impl Plugin for WasmLoader {
    async fn init(ctx: &HostContext) -> Result<Self> {
        ctx.register_loader("wasm", loader_this(), &LOADER_VTABLE)?;
        Ok(Self)
    }

    async fn invoke(&self, _call: Call) -> Result<Reply> {
        Err(Error::invalid_argument("wasm 加载器不接受调用"))
    }
}

/// 加载器函数表的 `this`。装入逻辑不读它，引擎是进程内全局的一份。
fn loader_this() -> *mut c_void {
    static MARKER: AtomicU8 = AtomicU8::new(0);
    MARKER.as_ptr().cast()
}

pub use adapter::{Adapter, GuestFail};

#[doc(hidden)]
pub use crate::state::HoldGate;
#[doc(hidden)]
pub use adapter::{CallCanceller, GuestOutcome, OpenError, RawInbound, TestInstance};
#[doc(hidden)]
pub use cache::wasm_cache_stats;
#[doc(hidden)]
pub use load::{load_for_test, LoadedComponent};
