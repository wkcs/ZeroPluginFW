//! 完成守卫：保证内核交来的 `ZCompletion` **恰好调用一次**。
//!
//! 完成权可能被几方争抢：处理函数的任务、内核的 `cancel`、实例销毁、panic 兜底、任务被运行时丢弃。
//! [`CompletionCell`] 用“谁先取走谁调用”的方式保证只有一方真正调用，其余看到空槽位什么也不做；
//! [`CompletionGuard`] 放在任务里，任务以任何方式结束（正常、panic、被中止、被运行时丢弃）
//! 而完成权还没有被取走时，在 `Drop` 里以 `INTERNAL` 兜底完成，内核永远不会无限等待。

use std::sync::{Arc, Mutex};

use zpf_abi::{ZBytes, ZCompletion, ZResult};

use crate::error::{Error, ErrorCode, Result};
use crate::host::HostInner;
use crate::types::{Codec, Handle, Reply};
use crate::wire::{encode_handles, lock};

/// 一个待完成的 `ZCompletion`。
pub(crate) struct CompletionCell {
    done: Mutex<Option<ZCompletion>>,
    host: Arc<HostInner>,
}

impl CompletionCell {
    pub(crate) fn new(done: ZCompletion, host: Arc<HostInner>) -> Arc<Self> {
        Arc::new(Self {
            done: Mutex::new(Some(done)),
            host,
        })
    }

    /// 取走完成权并用 `make` 的结果完成。返回 `false` 表示完成权已被别人取走。
    ///
    /// 调用内核之前先取走（不持锁调用，内核的回调可能同步重入），并且经过闸门：
    /// `destroy` 完成之后不再调用内核（内核在销毁期间已经处理了还在等待的完成）。
    fn complete_with(&self, make: impl FnOnce() -> ZResult) -> bool {
        let Some(done) = lock(&self.done).take() else {
            return false;
        };
        // SAFETY: `done` 由内核按 ABI 约定提供，可以在任意线程调用，调用时转移 `ctx` 的所有权；
        // 上面的 `take` 保证每个 `done` 只会被调用一次；结果里的缓冲是借用的，内核在返回前复制。
        let _ = self
            .host
            .with_gate(|| unsafe { (done.complete)(done.ctx, make()) });
        true
    }

    /// 以成功结果完成。
    pub(crate) fn complete_ok(&self, payload: &[u8], codec: Codec) -> bool {
        self.complete_with(|| ZResult::ok(ZBytes::borrowed(payload), codec.to_u8()))
    }

    /// 以失败结果完成。
    pub(crate) fn complete_err(&self, err: &Error) -> bool {
        self.complete_with(|| {
            let mut result = ZResult::err(
                err.code.as_u32(),
                err.retryable,
                ZBytes::borrowed(err.message.as_bytes()),
            );
            if let Some(details) = &err.details {
                result.details = ZBytes::borrowed(details);
            }
            result
        })
    }

    /// 按处理函数的返回值完成。
    ///
    /// 应答里的句柄：取到完成权就随结果交给内核（解除 `Drop` 释放；闸门已关时由内核在卸载时回收）；
    /// 完成权已被别人取走（调用被取消、实例销毁）时没有人接手，随 `reply` 一起丢弃并释放。
    pub(crate) fn complete_reply(&self, reply: Result<Reply>) -> bool {
        let Reply {
            payload,
            codec,
            handles,
        } = match reply {
            Ok(reply) => reply,
            Err(err) => return self.complete_err(&err),
        };
        let wire = encode_handles(handles.iter().map(Handle::id));
        let taken = self.complete_with(|| {
            let mut result = ZResult::ok(ZBytes::borrowed(&payload), codec.to_u8());
            result.handles = ZBytes::borrowed(&wire);
            result
        });
        if taken {
            for handle in handles {
                handle.into_wire();
            }
        }
        taken
    }
}

/// 任务持有的守卫：丢弃时如果还没有完成，就以 `INTERNAL` 完成。
pub(crate) struct CompletionGuard {
    cell: Arc<CompletionCell>,
}

impl CompletionGuard {
    pub(crate) fn new(cell: Arc<CompletionCell>) -> Self {
        Self { cell }
    }

    pub(crate) fn cell(&self) -> &Arc<CompletionCell> {
        &self.cell
    }
}

impl Drop for CompletionGuard {
    fn drop(&mut self) {
        // 完成权已被取走时是空操作
        self.cell
            .complete_err(&Error::new(ErrorCode::Internal, "插件没有完成这次调用"));
    }
}
