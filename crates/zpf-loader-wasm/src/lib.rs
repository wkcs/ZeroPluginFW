//! Wasm 组件加载器。
//!
//! `init` 登记 `kind = wasm`。`load` 实例化实现 `zpf:guest@1` 的组件，
//! 把适配对象填成 `ZInstance`。池大小固定为 1：外部并发调用排队等待 `Store` 锁，
//! 而宿主函数自调用重入本实例且没有空闲实例时，立即返回可重试的 `Unavailable`。

mod adapter;
mod bindings;
mod host_impl;
mod load;
mod state;
mod streams;
mod wasi_policy;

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

pub use crate::state::HoldGate;
pub use adapter::{CallCanceller, GuestOutcome, RawInbound, TestInstance};
pub use load::{load_for_test, LoadedComponent};
