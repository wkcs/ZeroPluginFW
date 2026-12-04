//! `NativeFactory`：调用插件入口创建 [`NativeInstance`]。

use std::any::Any;
use std::ffi::c_void;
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

/// 已经为客人插件建好的 `HostState` 与 `ZHostApi`。
///
/// 必须交给 [`adopt_instance`] 或 [`reclaim_guest`]：直接丢弃会泄漏放进函数表的那份 `Arc`。
pub(crate) struct GuestSlot {
    state: Arc<HostState>,
    host_raw: *const HostState,
    api: *mut zpf_abi::ZHostApi,
}

impl GuestSlot {
    pub(crate) fn api(&self) -> *const zpf_abi::ZHostApi {
        self.api
    }
}

/// 按 [`NativeFactory::create_instance`] 的方式建立宿主状态和函数表。
pub(crate) fn prepare_guest(host: HostCtx) -> Result<GuestSlot> {
    // 插件线程没有运行时上下文，出站调用与流桥接任务都要 spawn 到创建实例时所在的运行时
    let runtime = Handle::try_current()
        .map_err(|_| ZpfError::new(ErrorCode::Internal, "创建插件实例必须在 tokio 运行时中调用"))?;
    let worker_threads = host.worker_threads();
    let state = Arc::new(HostState::new(host, runtime));
    // 这一份引用计数放进 `ZHostApi.host` 交给插件，由 `NativeInstance::drop` 或 [`reclaim_guest`] 回收
    let host_raw = Arc::into_raw(state.clone());
    let api = Box::into_raw(Box::new(build_host_api(
        host_raw.cast_mut().cast::<c_void>(),
        &state.plugin_id,
        worker_threads,
    )));
    Ok(GuestSlot {
        state,
        host_raw,
        api,
    })
}

/// 创建或 `load` 失败时回收 [`prepare_guest`] 交出去的 `HostState`，避免泄漏。
pub(crate) fn reclaim_guest(slot: GuestSlot) {
    // SAFETY: 两个指针刚刚由 `into_raw` 得到，尚未交给 `NativeInstance`；
    // 失败时插件不会保留 `host` 指针（ABI 约定：`create` / `load` 失败则不使用函数表）。
    unsafe {
        drop(Arc::from_raw(slot.host_raw));
        drop(Box::from_raw(slot.api));
    }
}

/// 校验插件交回的 [`ZInstance`]，挂到 `HostState` 上并包成 [`NativeInstance`]。
///
/// 函数表为空或过小时回收宿主状态，返回 `Incompatible`。`what` 写进错误消息，用来区分入口 `create` 与加载器 `load`。
pub(crate) fn adopt_instance(
    slot: GuestSlot,
    instance: ZInstance,
    keepalive: Option<Arc<dyn Any + Send + Sync>>,
    what: &str,
) -> Result<NativeInstance> {
    if instance.vtable.is_null() {
        reclaim_guest(slot);
        return Err(ZpfError::new(
            ErrorCode::Incompatible,
            format!("{what} 没有返回函数表"),
        ));
    }
    // SAFETY: `vtable` 非空且由插件保证按 `size` 字段提供有效初始化的 `repr(C)` 函数表。
    let vtable = match unsafe { ZInstanceVTable::read_compat(instance.vtable) } {
        Ok(vt) => vt,
        Err(vtable_size) => {
            // 函数表缺必填字段，连 `destroy` 都不一定有，无法安全地销毁实例；宁可泄漏也不冒险调用
            reclaim_guest(slot);
            return Err(ZpfError::new(
                ErrorCode::Incompatible,
                format!(
                    "插件的函数表过小（{vtable_size} 字节，至少需要 {} 字节）",
                    ZInstanceVTable::MIN_SIZE
                ),
            ));
        }
    };
    let GuestSlot {
        state,
        host_raw,
        api,
    } = slot;
    state.plugin.set(instance.this, vtable);
    Ok(NativeInstance::new(state, host_raw, api, keepalive))
}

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
        let slot = prepare_guest(host)?;
        let api = slot.api();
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
                reclaim_guest(slot);
                return Err(ZpfError::new(
                    ErrorCode::PluginFault,
                    "插件入口 create panic",
                ));
            }
        };
        if code != status::OK {
            reclaim_guest(slot);
            let mapped = ErrorCode::from_u32(code).unwrap_or(ErrorCode::Internal);
            return Err(ZpfError::new(
                mapped,
                format!("插件入口 create 失败，状态码 {code}"),
            ));
        }
        adopt_instance(slot, out, self.keepalive.clone(), "插件入口 create")
    }
}

#[async_trait]
impl PluginFactory for NativeFactory {
    async fn create(&self, host: HostCtx) -> Result<Arc<dyn Instance>> {
        Ok(Arc::new(self.create_instance(host)?))
    }
}
