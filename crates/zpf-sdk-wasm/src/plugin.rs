//! Wasm 组件插件需要实现的 [`Plugin`] trait。

use async_trait::async_trait;

use crate::error::{Error, Result};
use crate::host::HostContext;
use crate::stream::StreamEnd;
use crate::types::{Call, Reply};

/// 一个 Wasm 组件插件。签名与 `zpf_sdk::Plugin` 保持一致，并附加可选的 `export_state` / `import_state` 钩子。
#[async_trait]
pub trait Plugin: Send + Sync + Sized + 'static {
    /// 创建插件对象。`ctx` 可以克隆保存，用于之后的出站调用。
    async fn init(ctx: &HostContext) -> Result<Self>;

    /// 启动。默认什么也不做。
    async fn start(&self) -> Result<()> {
        Ok(())
    }

    /// 停止。默认什么也不做。
    async fn stop(&self) -> Result<()> {
        Ok(())
    }

    /// 处理一元调用。
    async fn invoke(&self, call: Call) -> Result<Reply>;

    /// 处理流打开请求。默认拒绝（`InvalidArgument`：方法不存在）。
    async fn open_stream(&self, call: Call, end: StreamEnd) -> Result<()> {
        let _ = end;
        Err(Error::invalid_argument(format!(
            "方法不存在: {}",
            call.method
        )))
    }

    /// 有状态蓝绿热升级：导出插件当前序列化状态。默认返回空字节。
    fn export_state(&self) -> Result<Vec<u8>> {
        Ok(Vec::new())
    }

    /// 有状态蓝绿热升级：导入旧版本导出的序列化状态。默认什么也不做。
    fn import_state(&self, _state: &[u8]) -> Result<()> {
        Ok(())
    }
}
