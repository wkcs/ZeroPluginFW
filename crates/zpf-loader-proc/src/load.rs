//! `ZLoaderVTable` 实现与独立加载器 Tokio 运行时。

use std::ffi::c_void;
use std::future::Future;
use std::mem::size_of;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use zpf_abi::{status, ZBytes, ZInstance, ZLoadRequest, ZLoaderVTable};

use crate::adapter::{ProcAdapter, INSTANCE_VTABLE};
use crate::host_bridge::HostSlot;
use crate::options::{LoaderConfig, ProcLoadError};

/// 加载器插件注册时绑定的不可变配置上下文。
pub(crate) struct LoaderState {
    pub config: LoaderConfig,
}

pub(crate) static LOADER_VTABLE: ZLoaderVTable = ZLoaderVTable {
    size: size_of::<ZLoaderVTable>(),
    load: load_entry,
};

/// 独立的多线程 Tokio 运行时，专门承载进程外加载器（`proc`/`js`/`exec`）的 ZPP 连接、心跳与子进程管理。
///
/// 与内核运行时隔离，确保 `vt_destroy` 在任意内核线程上同步等待任务排空绝不死锁。
pub fn loader_runtime() -> &'static tokio::runtime::Runtime {
    static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("zpf-loader-proc-init".into())
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(4)
                    .enable_all()
                    .thread_name("zpf-loader-proc")
                    .build()
                    .expect("创建 zpf-loader-proc 运行时失败");
                let _ = tx.send(rt);
            })
            .expect("启动 zpf-loader-proc 运行时线程失败");
        rx.recv().expect("zpf-loader-proc 运行时初始化中断")
    })
}

/// 在加载器独立运行时上派发异步任务并同步等待结果（避免在调用方 Tokio 上下文内 `block_on`）。
pub fn run_on_loader_runtime<T: Send + 'static>(
    fut: impl Future<Output = T> + Send + 'static,
) -> T {
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    loader_runtime().spawn(async move {
        let out = fut.await;
        let _ = tx.send(out);
    });
    rx.recv().expect("加载器装入任务异常中断")
}

/// 通用 `ZLoaderVTable.load` 辅助入口：校验并拷贝 `ZLoadRequest`，在独立加载器运行时执行 `open_fn` 并输出 `ZInstance`。
///
/// # Safety
/// 调用方必须保证 `req` 与 `out` 符合 `ZLoaderVTable.load` 的 C ABI 指针约定。
/// 宿主函数表及其上下文须在装入失败返回前或成功实例的 `destroy` 返回前保持有效。
/// 同步宿主回调必须先返回，再销毁调用它的同一实例，避免等待自身退出。
pub unsafe fn custom_load_entry<F, Fut>(
    req: *const ZLoadRequest,
    out: *mut ZInstance,
    open_fn: F,
) -> u32
where
    F: FnOnce(PathBuf, Vec<u8>, Vec<u8>, HostSlot) -> Fut + Send + 'static,
    Fut: Future<Output = Result<ProcAdapter, ProcLoadError>> + Send + 'static,
{
    if req.is_null() || out.is_null() {
        return status::INVALID_ARGUMENT;
    }
    let req_size = unsafe { (*req).size };
    if req_size < size_of::<ZLoadRequest>() {
        return status::INCOMPATIBLE;
    }

    let host = HostSlot::new(unsafe { (*req).host });
    let path_zb = OwnedZBytes(unsafe { std::ptr::read(&(*req).path) });
    let config_zb = OwnedZBytes(unsafe { std::ptr::read(&(*req).config) });
    let perm_zb = OwnedZBytes(unsafe { std::ptr::read(&(*req).permissions) });
    let opt_zb = OwnedZBytes(unsafe { std::ptr::read(&(*req).options) });
    // 插件的 config 由内核在 `ZInstanceVTable.init` 时传入，装入阶段先释放副本。
    drop(config_zb);

    let path_str = match String::from_utf8(path_zb.to_vec()) {
        Ok(s) if !s.is_empty() => s,
        _ => return status::INVALID_ARGUMENT,
    };
    let permissions = perm_zb.to_vec();
    let options = opt_zb.to_vec();
    drop(path_zb);
    drop(perm_zb);
    drop(opt_zb);

    let path_buf = PathBuf::from(path_str);
    let load_host = host.clone();
    let outcome = catch_unwind(AssertUnwindSafe(move || {
        run_on_loader_runtime(
            async move { open_fn(path_buf, permissions, options, load_host).await },
        )
    }));

    match outcome {
        Ok(Ok(adapter)) => {
            let arc = Arc::new(adapter);
            unsafe {
                (*out).this = Arc::into_raw(arc).cast_mut().cast();
                (*out).vtable = &INSTANCE_VTABLE;
            }
            status::OK
        }
        Ok(Err(err)) => {
            host.log(3, &err.message);
            host.close_and_wait();
            err.status
        }
        Err(_) => {
            host.close_and_wait();
            status::PLUGIN_FAULT
        }
    }
}

unsafe extern "C" fn load_entry(
    this: *mut c_void,
    req: *const ZLoadRequest,
    out: *mut ZInstance,
) -> u32 {
    let loader_cfg = if this.is_null() {
        LoaderConfig::default()
    } else {
        unsafe { (&*this.cast::<LoaderState>()).config.clone() }
    };
    unsafe {
        custom_load_entry(
            req,
            out,
            move |path, permissions, options, host| async move {
                ProcAdapter::open(Path::new(&path), &permissions, &options, &loader_cfg, host).await
            },
        )
    }
}

struct OwnedZBytes(ZBytes);

impl OwnedZBytes {
    fn to_vec(&self) -> Vec<u8> {
        if self.0.len == 0 || self.0.ptr.is_null() {
            Vec::new()
        } else {
            unsafe { std::slice::from_raw_parts(self.0.ptr, self.0.len).to_vec() }
        }
    }
}

impl Drop for OwnedZBytes {
    fn drop(&mut self) {
        unsafe { self.0.release() };
    }
}
