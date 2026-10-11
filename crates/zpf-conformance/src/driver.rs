//! 测试驱动插件：纯 Rust 实现的 [`PluginFactory`]，返回一个什么也不做的实例，
//! 并把内核交来的 [`HostCtx`] 保存下来。

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bytes::Bytes;
use zpf_kernel::error::{ErrorCode, Result, ZpfError};
use zpf_kernel::host::{HostCtx, PluginFactory};
use zpf_kernel::instance::{Call, Instance, Reply};
use zpf_kernel::kernel::PluginSpec;
use zpf_kernel::manifest::Manifest;
use zpf_kernel::stream::StreamEnd;

use crate::manifests::driver_manifest;

/// 驱动插件的工厂。内核创建驱动实例时记下它的 `HostCtx`，测试之后用 [`DriverFactory::host`]
/// 以“驱动插件”的身份查找能力、发起调用、打开流。
#[derive(Default)]
pub struct DriverFactory {
    host: Mutex<Option<HostCtx>>,
}

impl DriverFactory {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// 驱动插件的 [`PluginSpec`]（清单见 [`driver_manifest`]）。
    pub fn spec(self: &Arc<Self>) -> PluginSpec {
        let manifest = Manifest::parse(&driver_manifest(), "<驱动清单>")
            .unwrap_or_else(|e| panic!("驱动清单无效: {e}"));
        PluginSpec::new(manifest, self.clone())
    }

    /// 驱动实例的宿主上下文。实例尚未创建（内核还没有启动驱动插件）时 panic。
    pub fn host(&self) -> HostCtx {
        self.host
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .expect("驱动插件尚未创建：内核还没有启动")
    }
}

#[async_trait]
impl PluginFactory for DriverFactory {
    async fn create(&self, host: HostCtx) -> Result<Arc<dyn Instance>> {
        *self
            .host
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(host);
        Ok(Arc::new(DriverInstance))
    }
}

/// 空实现的实例：生命周期回调都成功，调用与流一律拒绝（驱动插件不是提供者）。
struct DriverInstance;

#[async_trait]
impl Instance for DriverInstance {
    async fn init(&self, _config: Bytes) -> Result<()> {
        Ok(())
    }

    async fn start(&self) -> Result<()> {
        Ok(())
    }

    async fn stop(&self) -> Result<()> {
        Ok(())
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("驱动插件不提供方法 `{}`", call.method),
        ))
    }

    async fn open_stream(&self, call: Call, _end: StreamEnd) -> Result<()> {
        Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("驱动插件不提供流方法 `{}`", call.method),
        ))
    }
}
