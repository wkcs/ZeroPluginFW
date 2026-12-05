//! 延迟工厂：wasm / js / proc 插件在 `create` 时才调用已登记的加载器。
//!
//! 引导阶段只检查 `entry` 和产物路径。kind 是否已登记要等到加载器插件完成 `init` 之后，
//! 所以查表放在 [`DeferredLoaderFactory::create`]。

use std::mem::size_of;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use zpf_abi::{status, ZInstance, ZLoadRequest};

use crate::error::{ErrorCode, Result, ZpfError};
use crate::host::{HostCtx, PluginFactory};
use crate::instance::Instance;
use crate::manifest::LifecycleOptions;
use crate::native::{adopt_instance, owned_bytes, prepare_guest, reclaim_guest, NativeInstance};

/// 把清单里的 `[runtime.lifecycle]` 与 `[runtime.<kind>]` 交给加载器 `load`。
pub(crate) struct DeferredLoaderFactory {
    kind: &'static str,
    path: PathBuf,
    config: Bytes,
    /// 引导时算好的生效权限 TOML。
    permissions: Bytes,
    /// 清单里的 `[runtime.<kind>]` 透传段 TOML；没有该段时为空。
    options: Bytes,
    lifecycle: LifecycleOptions,
}

impl DeferredLoaderFactory {
    pub(crate) fn new(
        kind: &'static str,
        path: PathBuf,
        config: Bytes,
        permissions: Bytes,
        options: Bytes,
        lifecycle: LifecycleOptions,
    ) -> Self {
        Self {
            kind,
            path,
            config,
            permissions,
            options,
            lifecycle,
        }
    }

    fn load_instance(&self, host: HostCtx) -> Result<NativeInstance> {
        let registration = host.loaders().get(self.kind).ok_or_else(|| {
            ZpfError::new(
                ErrorCode::NotFound,
                format!("找不到 kind = {} 的加载器", self.kind),
            )
        })?;
        let path = self.path.to_str().ok_or_else(|| {
            ZpfError::new(
                ErrorCode::InvalidArgument,
                format!("产物路径 {} 不是 UTF-8", self.path.display()),
            )
        })?;
        let restart = restart_flag(self.lifecycle.restart.as_deref())?;
        let effective_perms = host
            .permissions_override()
            .cloned()
            .unwrap_or_else(|| self.permissions.clone());
        let slot = prepare_guest(host)?;
        // `path`、`config`、`permissions`、`options` 的所有权交给 `load`，由它在返回前 `release`。
        // `permissions` 优先采用运行期 `update-grants` 更新后的生效权限，否则采用引导期生效权限 TOML。
        let request = ZLoadRequest {
            size: size_of::<ZLoadRequest>(),
            host: slot.api(),
            path: owned_bytes(Bytes::from(path.to_string())),
            config: owned_bytes(self.config.clone()),
            permissions: owned_bytes(effective_perms),
            options: owned_bytes(self.options.clone()),
            upgrade: upgrade_flag(self.lifecycle.upgrade.as_deref()),
            restart,
            _pad: [0; 2],
            max_restarts: self.lifecycle.max_restarts.unwrap_or(3),
        };
        let mut out = ZInstance {
            this: std::ptr::null_mut(),
            vtable: std::ptr::null(),
        };
        // SAFETY: 登记时已经检查过函数表的 `size`。加载器保证指针在 `remove_owner` 之前有效，
        // 而依赖图让加载器先进入 `Active`。`request` 在调用期间有效。
        let load = unsafe { (*registration.vtable).load };
        let code = catch_unwind(AssertUnwindSafe(|| unsafe {
            load(registration.this, &request, &mut out)
        }));
        match code {
            Err(_) => {
                reclaim_guest(slot);
                Err(ZpfError::new(ErrorCode::PluginFault, "加载器 load panic"))
            }
            Ok(code) if code != status::OK => {
                reclaim_guest(slot);
                let mapped = ErrorCode::from_u32(code).unwrap_or(ErrorCode::Internal);
                Err(ZpfError::new(
                    mapped,
                    format!("加载器 load 失败，状态码 {code}"),
                ))
            }
            Ok(_) => adopt_instance(slot, out, None, "加载器 load"),
        }
    }
}

/// `upgrade = "stateful"` 为 1，其余（含缺省）为 0。
fn upgrade_flag(upgrade: Option<&str>) -> u8 {
    match upgrade {
        Some("stateful") => 1,
        _ => 0,
    }
}

/// 缺省与 `on-failure` 为 1，`never` 为 0，`always` 为 2。其他字符串是 `InvalidArgument`。
fn restart_flag(restart: Option<&str>) -> Result<u8> {
    match restart {
        None | Some("on-failure") => Ok(1),
        Some("never") => Ok(0),
        Some("always") => Ok(2),
        Some(other) => Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("未知的 restart 策略 \"{other}\""),
        )),
    }
}

#[async_trait]
impl PluginFactory for DeferredLoaderFactory {
    async fn create(&self, host: HostCtx) -> Result<Arc<dyn Instance>> {
        Ok(Arc::new(self.load_instance(host)?))
    }
}
