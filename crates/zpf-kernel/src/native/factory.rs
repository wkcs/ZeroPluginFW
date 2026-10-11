//! `NativeFactory`：调用插件入口创建 [`NativeInstance`]。

use std::any::Any;
use std::ffi::c_void;
use std::mem::size_of;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

use async_trait::async_trait;
use tokio::runtime::Handle;
use zpf_abi::{check_entry, status, ZInstance, ZInstanceVTable, ZPluginEntry};

use super::host_api::{build_host_api, HostState};
use super::instance::NativeInstance;
use crate::error::{ErrorCode, Result, ZpfError};
use crate::host::{HostCtx, PluginFactory};
use crate::instance::Instance;

/// 静态链接或 dlopen 得到的插件入口的工厂。
pub struct NativeFactory {
    entry: ZPluginEntry,
    /// 必须比实例活得久的东西（例如动态库句柄）。M1 的动态库永不卸载，这里只是留好位置。
    keepalive: Option<Arc<dyn Any + Send + Sync>>,
}

impl NativeFactory {
    pub fn new(entry: ZPluginEntry, keepalive: Option<Arc<dyn Any + Send + Sync>>) -> Self {
        Self { entry, keepalive }
    }

    pub(crate) fn create_instance(&self, host: HostCtx) -> Result<NativeInstance> {
        check_entry(&self.entry).map_err(|e| ZpfError::new(ErrorCode::Incompatible, e))?;

        // 插件线程没有运行时上下文，出站调用与流桥接任务都要 spawn 到创建实例时所在的运行时
        let runtime = Handle::try_current().map_err(|_| {
            ZpfError::new(
                ErrorCode::Internal,
                "NativeFactory::create 必须在 tokio 运行时中调用",
            )
        })?;
        let worker_threads = host.worker_threads();
        let state = Arc::new(HostState::new(host, runtime));
        // 这一份引用计数放进 `ZHostApi.host` 交给插件，由 `NativeInstance::drop` 回收
        let host_raw = Arc::into_raw(state.clone());
        let api = Box::into_raw(Box::new(build_host_api(
            host_raw.cast_mut().cast::<c_void>(),
            &state.plugin_id,
            worker_threads,
        )));

        let reclaim = || {
            // SAFETY: 两个指针刚刚由 `into_raw` 得到，尚未交给任何别的所有者；
            // 创建失败时插件不会保留 `host` 指针（ABI 约定：`create` 失败则不使用函数表）。
            unsafe {
                drop(Arc::from_raw(host_raw));
                drop(Box::from_raw(api));
            }
        };

        let mut out = ZInstance {
            this: std::ptr::null_mut(),
            vtable: std::ptr::null(),
        };
        // SAFETY: `api` 指向一份有效的函数表，在实例存活期间保持有效（由 `NativeInstance` 保证）；
        // `out` 是有效的可写位置。入口函数不应 panic（`extern "C"` 的 panic 会直接中止进程），
        // `catch_unwind` 只兜住 Rust 实现的入口在 `C-unwind` 之外的意外情况。
        let code = catch_unwind(AssertUnwindSafe(|| unsafe {
            (self.entry.create)(api, &mut out)
        }));
        let code = match code {
            Ok(code) => code,
            Err(_) => {
                reclaim();
                return Err(ZpfError::new(
                    ErrorCode::PluginFault,
                    "插件入口 create panic",
                ));
            }
        };
        if code != status::OK {
            reclaim();
            let mapped = ErrorCode::from_u32(code).unwrap_or(ErrorCode::Internal);
            return Err(ZpfError::new(
                mapped,
                format!("插件入口 create 失败，状态码 {code}"),
            ));
        }
        if out.vtable.is_null() {
            reclaim();
            return Err(ZpfError::new(
                ErrorCode::Incompatible,
                "插件入口 create 没有返回函数表",
            ));
        }
        // SAFETY: `vtable` 非空且由插件保证在实例存活期间有效；这里只读 `size` 字段。
        let vtable_size = unsafe { (*out.vtable).size };
        if vtable_size < size_of::<ZInstanceVTable>() {
            // 函数表缺字段，连 `destroy` 都不一定有，无法安全地销毁实例；宁可泄漏也不冒险调用
            reclaim();
            return Err(ZpfError::new(
                ErrorCode::Incompatible,
                format!(
                    "插件的函数表过小（{vtable_size} 字节，至少需要 {} 字节）",
                    size_of::<ZInstanceVTable>()
                ),
            ));
        }

        state.plugin.set(out);
        Ok(NativeInstance::new(
            state,
            host_raw,
            api,
            self.keepalive.clone(),
        ))
    }
}

#[async_trait]
impl PluginFactory for NativeFactory {
    async fn create(&self, host: HostCtx) -> Result<Arc<dyn Instance>> {
        Ok(Arc::new(self.create_instance(host)?))
    }
}
