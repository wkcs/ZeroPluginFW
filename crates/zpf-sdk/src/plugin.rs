//! 插件需要实现的 trait。

use async_trait::async_trait;

use crate::error::{Error, Result};
use crate::host::HostContext;
use crate::stream::StreamEnd;
use crate::types::{Call, Reply};

/// 一个插件。SDK 负责把它包装成 C ABI 的实例（见 [`crate::entry_v1`]、[`crate::static_plugin`]）。
///
/// 用 `async_trait` 而不是原生的 `async fn in trait`：原生写法下返回的 Future 没有 `Send` 保证，
/// 而处理函数要在多线程运行时里 spawn，必须是 `Send` 的。
///
/// # 并发与生命周期
///
/// - `init`、`start`、`stop` 由内核串行调用；`invoke`、`open_stream` 可以并发，多个调用同时在途互不影响。
/// - `init` 成功之前到达的调用得到 `UNAVAILABLE`。
/// - 内核取消调用时，处理函数的 Future 会被丢弃（在下一个 `.await` 处停止），调用以 `CANCELLED` 完成。
///   所以处理函数里不要在没有 `.await` 的地方长时间占用线程。
/// - 处理函数 panic 被隔离：该调用以 `PLUGIN_FAULT` 完成（消息带 panic 文本），其余调用不受影响。
/// - 在处理函数的 Future 里发起的出站调用（[`HostContext::invoke`]）自动带上入站调用的
///   `origin`、`traceparent` 与 deadline。这依赖 `tokio::task_local!`，
///   所以 `tokio::spawn` 出去的子任务不会继承它们。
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
    ///
    /// 这个 Future 的生命周期就是这条流的生命周期：
    ///
    /// - 返回 `Err` 时如果还没有使用过 `end`，对端的打开直接失败；用过之后则以错误帧终止流；
    /// - 返回 `Ok` 时 SDK 补发 `End`（如果还没有发过）。
    ///
    /// 想在使用流之前先拒绝，就在碰 `end` 之前返回 `Err`（或者校验完后调用 [`StreamEnd::accept`]）。
    async fn open_stream(&self, call: Call, end: StreamEnd) -> Result<()> {
        let _ = end;
        Err(Error::invalid_argument(format!(
            "方法不存在: {}",
            call.method
        )))
    }

    /// 有状态蓝绿热升级时导出插件内存状态字节（04 章第 2、6.2 节）。默认返回空字节。
    async fn export_state(&self) -> Result<bytes::Bytes> {
        Ok(bytes::Bytes::new())
    }

    /// 有状态蓝绿热升级时在 `init` 之后、`start` 之前导入旧实例状态字节。默认忽略并返回成功。
    async fn import_state(&self, state: bytes::Bytes) -> Result<()> {
        let _ = state;
        Ok(())
    }
}
