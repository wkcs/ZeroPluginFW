//! 登记 `kind = wasm` 的加载器，并按 `ZLoadRequest` 装入组件实例池。

use std::ffi::c_void;
use std::future::Future;
use std::mem::size_of;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::sync::{Arc, OnceLock};

use zpf_abi::{status, ZBytes, ZHostApi, ZInstance, ZLoadRequest, ZLoaderVTable};

use crate::adapter::{Adapter, GuestFail, GuestOutcome, INSTANCE_VTABLE};
use crate::pool::LifecyclePolicy;
use crate::state::HostSlot;

/// 集成测试用的装入入口。不是内核 API。
///
/// `host` 在实例存活期间必须一直有效。空指针表示这只组件不会调用宿主。
#[doc(hidden)]
pub async fn load_for_test(
    path: &Path,
    permissions: &[u8],
    host: Option<&ZHostApi>,
) -> Result<LoadedComponent, String> {
    let host = HostSlot::new(host.map(std::ptr::from_ref).unwrap_or(std::ptr::null()));
    let adapter = Adapter::open(path, permissions, host)
        .await
        .map_err(|err| err.message)?;
    Ok(LoadedComponent { adapter })
}

/// `load_for_test` 交回的组件，可以做一元调用。
#[doc(hidden)]
pub struct LoadedComponent {
    adapter: Adapter,
}

impl LoadedComponent {
    pub fn adapter(&self) -> &Adapter {
        &self.adapter
    }

    pub async fn invoke(&self, payload: &[u8]) -> Result<Vec<u8>, String> {
        self.adapter.invoke(payload).await
    }

    pub async fn init(&self, config: &[u8]) -> GuestOutcome {
        self.adapter.init_outcome(config.to_vec()).await
    }

    pub async fn call(&self, method: &str, payload: &[u8], codec: u8) -> GuestOutcome {
        self.adapter.call_method(method, payload, codec).await
    }

    pub async fn export_state(&self) -> Result<Vec<u8>, GuestFail> {
        self.adapter.export_state().await
    }

    pub async fn import_state(&self, state: Vec<u8>) -> Result<(), GuestFail> {
        self.adapter.import_state(state).await
    }

    /// 测试辅助：返回池内全部 `Store` 资源表中残留的 `wasi:http/types.request-options` 条目总数。
    pub async fn http_request_options_count(&self) -> usize {
        self.adapter.http_request_options_count().await
    }
}

pub(crate) static LOADER_VTABLE: ZLoaderVTable = ZLoaderVTable {
    size: size_of::<ZLoaderVTable>(),
    load: load_entry,
};

/// 按插件是否启用 `fuel` 选择对应的全局 `Engine`：
/// - `fuel_enabled == false`（默认）：`consume_fuel(false)`，零指令计步开销；
/// - `fuel_enabled == true`：`consume_fuel(true)`，仅对配置了非零 `fuel` 的插件开启。
pub(crate) fn engine_for(fuel_enabled: bool) -> &'static wasmtime::Engine {
    static ENGINE_NO_FUEL: OnceLock<wasmtime::Engine> = OnceLock::new();
    static ENGINE_WITH_FUEL: OnceLock<wasmtime::Engine> = OnceLock::new();

    if fuel_enabled {
        ENGINE_WITH_FUEL.get_or_init(|| build_engine(true))
    } else {
        ENGINE_NO_FUEL.get_or_init(|| build_engine(false))
    }
}

#[cfg(test)]
pub(crate) fn engine() -> &'static wasmtime::Engine {
    engine_for(false)
}

fn build_engine(consume_fuel: bool) -> wasmtime::Engine {
    // wasmtime 46 里 `async_support` 已无效果。异步由 bindgen 的
    // `imports` / `exports` async 和 `async` feature 决定。
    let mut config = wasmtime::Config::new();
    config.epoch_interruption(true);
    config.consume_fuel(consume_fuel);
    wasmtime::Engine::new(&config).expect("创建 wasm 引擎失败")
}

/// 虚表上的 guest 调用跑在这里，不占用内核或测试自己的运行时。
///
/// `destroy` 要同步等到这些任务结束。若任务跟调用方挤在同一个运行时里，
/// 等待的那条线程就没法再驱动任务。运行时在单独的线程上创建，
/// 这样即使调用方已经在别的运行时里也不会冲突。
pub(crate) fn loader_runtime() -> &'static tokio::runtime::Runtime {
    static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("zpf-loader-wasm-rt".into())
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(4)
                    .enable_all()
                    .thread_name("zpf-loader-wasm")
                    .build()
                    .expect("创建加载器运行时失败");
                let _ = tx.send(runtime);
            })
            .expect("启动加载器运行时线程失败");
        rx.recv().expect("加载器运行时线程在返回前退出")
    })
}

/// 独立驱动 epoch 到期定时器的单工作线程运行时。
///
/// 必须与执行 wasm 字节码的 [`loader_runtime`] 物理隔离：若多个并发纯计算死循环占满
/// `loader_runtime` 的全部工作线程，挂在同一运行时上的定时器将无法被轮询，导致无法调用
/// `Engine::increment_epoch()` 打断它们。
pub(crate) fn epoch_timer_runtime() -> &'static tokio::runtime::Runtime {
    static TIMER_RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    TIMER_RUNTIME.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("zpf-wasm-epoch-init".into())
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(1)
                    .enable_time()
                    .thread_name("zpf-wasm-epoch")
                    .build()
                    .expect("创建 epoch 定时器运行时失败");
                let _ = tx.send(runtime);
            })
            .expect("启动 epoch 定时器线程失败");
        rx.recv().expect("epoch 定时器线程在返回前退出")
    })
}

/// 在独立线程上跑异步装入。内核的 `load` 是同步的，而且往往已经在另一个运行时里。
fn block_off_runtime<T: Send + 'static>(fut: impl Future<Output = T> + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("zpf-loader-wasm-load".into())
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("创建装入运行时失败");
            let _ = tx.send(runtime.block_on(fut));
        })
        .expect("启动装入线程失败");
    rx.recv().expect("装入线程在返回前退出")
}

unsafe extern "C" fn load_entry(
    _this: *mut c_void,
    req: *const ZLoadRequest,
    out: *mut ZInstance,
) -> u32 {
    if req.is_null() {
        return status::INVALID_ARGUMENT;
    }
    // SAFETY: 调用方保证 req 非空，且至少能读 size。
    let request_size = unsafe { (*req).size };
    if request_size < size_of::<ZLoadRequest>() {
        return status::INCOMPATIBLE;
    }
    // SAFETY: size 已经盖住整个 ZLoadRequest。这四段缓冲的所有权交给本次调用，返回前释放。
    let host = HostSlot::new(unsafe { (*req).host });
    let path_bytes = OwnedZBytes(unsafe { std::ptr::read(&(*req).path) });
    let config_bytes = OwnedZBytes(unsafe { std::ptr::read(&(*req).config) });
    let permission_bytes = OwnedZBytes(unsafe { std::ptr::read(&(*req).permissions) });
    let option_bytes = OwnedZBytes(unsafe { std::ptr::read(&(*req).options) });
    let lifecycle = LifecyclePolicy {
        upgrade: unsafe { (*req).upgrade },
        restart: unsafe { (*req).restart },
        max_restarts: unsafe { (*req).max_restarts },
    };
    if out.is_null() {
        return status::INVALID_ARGUMENT;
    }
    let path = match String::from_utf8(path_bytes.copy()) {
        Ok(path) if !path.is_empty() => path,
        _ => return status::INVALID_ARGUMENT,
    };
    let permissions = permission_bytes.copy();
    let options = option_bytes.copy();
    drop(config_bytes);
    drop(option_bytes);

    let opened = catch_unwind(AssertUnwindSafe(move || {
        block_off_runtime(async move {
            Adapter::open_request(
                Path::new(&path),
                &permissions,
                &options,
                lifecycle,
                None,
                host,
            )
            .await
        })
    }));
    // 所有权缓冲在函数返回前由 Drop 释放，包括失败路径。
    drop(path_bytes);
    drop(permission_bytes);

    match opened {
        Ok(Ok(adapter)) => {
            let adapter = Arc::new(adapter);
            // SAFETY: out 非空，指向调用方提供的 ZInstance。
            // `this` 是 `Arc::into_raw`，由 `vt_destroy` 归还；在途任务另持有克隆。
            unsafe {
                (*out).this = Arc::into_raw(adapter).cast_mut().cast();
                (*out).vtable = &INSTANCE_VTABLE;
            }
            status::OK
        }
        Ok(Err(err)) => {
            crate::host_impl::log_via_slot(host, 3, &err.message);
            err.status
        }
        Err(_) => status::PLUGIN_FAULT,
    }
}

/// 接管 `ZLoadRequest` 上的一段所有权缓冲，离开作用域时 `release`。
struct OwnedZBytes(ZBytes);

impl OwnedZBytes {
    fn copy(&self) -> Vec<u8> {
        if self.0.len == 0 || self.0.ptr.is_null() {
            Vec::new()
        } else {
            // SAFETY: len > 0 且 ptr 非空时，在 release 之前指向 len 字节有效内存。
            unsafe { std::slice::from_raw_parts(self.0.ptr, self.0.len).to_vec() }
        }
    }
}

impl Drop for OwnedZBytes {
    fn drop(&mut self) {
        unsafe { self.0.release() };
    }
}
