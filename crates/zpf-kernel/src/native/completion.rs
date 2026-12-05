//! 全局完成表。
//!
//! 内核 -> 插件的每次异步操作（`init`、`invoke`、`stream_open`……）都要交给插件一个
//! `ZCompletion`，插件在任意线程、任意时刻调用它，而且**可能调用多次或者在内核放弃等待之后才调用**。
//!
//! 如果把指向内核对象的指针放进 `ctx`，插件重复调用或迟到调用就会造成释放后使用。
//! 所以 `ctx` 只是本表里的一个键（`usize`）：回调查表取出处理器并**移除**，
//! 查不到（重复完成、已被取消注销）就只记日志、丢弃结果。键单调递增，不会复用。

use std::collections::HashMap;
use std::ffi::c_void;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use zpf_abi::{ZCompletion, ZResult};

use super::instance::PluginGate;
use super::{lock, zresult_internal, NativeResult};

/// 收到完成结果时调用一次的处理器。结果已经复制到内核内存里。
pub(crate) type Handler = Box<dyn FnOnce(NativeResult) + Send>;
/// 调用被取消后、提供者迟到完成时的孤儿资源清理回调（收口 M2-1）。
pub(crate) type LateCleanup = Box<dyn FnOnce(NativeResult) + Send>;

enum TableEntry {
    Active {
        counter: Option<Arc<AtomicUsize>>,
        handler: Handler,
        late_cleanup: Option<LateCleanup>,
    },
    Cancelled {
        counter: Option<Arc<AtomicUsize>>,
        late_cleanup: Option<LateCleanup>,
    },
}

fn table() -> &'static Mutex<HashMap<usize, TableEntry>> {
    static TABLE: OnceLock<Mutex<HashMap<usize, TableEntry>>> = OnceLock::new();
    TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

static NEXT_KEY: AtomicUsize = AtomicUsize::new(1);

/// 登记一个带未完成计数与迟到清理回调的处理器，返回（键，交给插件的完成回调）。
pub(crate) fn register_tracked(
    counter: Option<Arc<AtomicUsize>>,
    handler: Handler,
    late_cleanup: Option<LateCleanup>,
) -> (usize, ZCompletion) {
    if let Some(c) = &counter {
        c.fetch_add(1, Ordering::AcqRel);
    }
    let mut tbl = lock(table());
    let key = loop {
        let key = NEXT_KEY.fetch_add(1, Ordering::Relaxed);
        if key != 0 && !tbl.contains_key(&key) {
            break key;
        }
    };
    tbl.insert(
        key,
        TableEntry::Active {
            counter,
            handler,
            late_cleanup,
        },
    );
    drop(tbl);
    (
        key,
        ZCompletion {
            ctx: key as *mut c_void,
            complete: complete_entry,
        },
    )
}

#[cfg(test)]
pub(crate) fn register(handler: Handler) -> (usize, ZCompletion) {
    register_tracked(None, handler, None)
}

/// 将尚未完成的活跃处理器转为已取消等待清理态（不递减未完成 `ZCompletion` 计数，等插件真正调用 `complete` 时递减并清理孤儿句柄）。
/// 返回 `true` 表示本次调用确实截获了尚未完成的操作。
pub(crate) fn cancel_entry(key: usize) -> bool {
    let dropped_handler = {
        let mut tbl = lock(table());
        match tbl.remove(&key) {
            Some(TableEntry::Active {
                counter,
                handler,
                late_cleanup,
            }) => {
                if counter.is_some() || late_cleanup.is_some() {
                    tbl.insert(
                        key,
                        TableEntry::Cancelled {
                            counter,
                            late_cleanup,
                        },
                    );
                }
                Some(handler)
            }
            Some(other) => {
                tbl.insert(key, other);
                None
            }
            None => None,
        }
    };
    let was_active = dropped_handler.is_some();
    drop(dropped_handler);
    was_active
}

#[cfg(test)]
pub(crate) fn unregister(key: usize) -> bool {
    cancel_entry(key)
}

/// 实例销毁后清理表内残留的已取消占位项，防止僵尸插件永不回调导致表项堆积。
pub(crate) fn purge_for_counter(target: &Arc<AtomicUsize>) {
    let mut leftovers = Vec::new();
    {
        let mut tbl = lock(table());
        tbl.retain(|_, entry| {
            let matches = match entry {
                TableEntry::Active {
                    counter: Some(c), ..
                }
                | TableEntry::Cancelled {
                    counter: Some(c), ..
                } => Arc::ptr_eq(c, target),
                _ => false,
            };
            if matches {
                // 抽出闭包在锁外 drop
                let dummy = TableEntry::Cancelled {
                    counter: None,
                    late_cleanup: None,
                };
                leftovers.push(std::mem::replace(entry, dummy));
                false
            } else {
                true
            }
        });
    }
    drop(leftovers);
}

/// 交给插件的 `complete` 函数。
unsafe extern "C" fn complete_entry(ctx: *mut c_void, result: ZResult) {
    // 无论如何都要先接管结果缓冲：复制并释放，这样重复完成、迟到完成也不会泄漏插件的内存
    let result = NativeResult::from_raw(result);
    // panic 不能穿过 FFI 边界回到插件里
    let outcome = catch_unwind(AssertUnwindSafe(move || {
        let key = ctx as usize;
        let entry = lock(table()).remove(&key);
        match entry {
            Some(TableEntry::Active {
                counter, handler, ..
            }) => {
                if let Some(c) = counter {
                    c.fetch_sub(1, Ordering::AcqRel);
                }
                handler(result);
            }
            Some(TableEntry::Cancelled {
                counter,
                late_cleanup,
            }) => {
                if let Some(c) = counter {
                    c.fetch_sub(1, Ordering::AcqRel);
                }
                if let Some(cleanup) = late_cleanup {
                    cleanup(result);
                }
            }
            None => tracing::warn!("忽略一次多余的完成回调（重复完成，或实例已销毁）: ctx={key}"),
        }
    }));
    if outcome.is_err() {
        tracing::error!("完成回调的处理器 panic，已拦截");
    }
}

/// 直接调用插件交给我们的 `ZCompletion`（插件 -> 内核方向的 `done`）。
pub(crate) fn call_completion(done: ZCompletion, result: ZResult) {
    // SAFETY: `done` 由插件按 ABI 约定提供，调用时转移 `ctx` 的所有权；
    // 我们通过 `ZCompletion` 的值语义保证每个 `done` 只会被调用一次。
    unsafe { (done.complete)(done.ctx, result) }
}

/// 插件发起的异步操作的完成句柄：保证 `done` **恰好调用一次**。
///
/// 完成权可能被几方争抢：执行操作的任务、实例销毁时的清理、panic 后的兜底。
/// 谁先取走谁调用，其余的看到空槽位就什么也不做。
pub(crate) struct DoneCell {
    done: Mutex<Option<ZCompletion>>,
}

impl DoneCell {
    pub(crate) fn new(done: ZCompletion) -> Arc<Self> {
        Arc::new(Self {
            done: Mutex::new(Some(done)),
        })
    }

    /// 用 `make` 生成的结果完成。已经完成过则返回 `false`，且不会调用 `make`。
    ///
    /// 调用插件的 `done` 时持有 [`PluginGate`] 的读锁：实例销毁（取写锁）会等这次回调返回，
    /// 之后的完成拿不到读锁，直接放弃——那时 `done.ctx` 可能已经被插件释放了。
    /// 正常的销毁流程会在 `destroy` 之前同步完成全部待办的 `done`，所以放弃的只会是空槽位。
    pub(crate) fn complete_with(&self, gate: &PluginGate, make: impl FnOnce() -> ZResult) -> bool {
        // 先取走再调用：不持锁调用插件的回调，它可能同步重入内核
        let Some(done) = lock(&self.done).take() else {
            return false;
        };
        match gate.acquire() {
            Some(_access) => {
                call_completion(done, make());
                true
            }
            None => {
                tracing::warn!("实例已经销毁，放弃调用插件的完成回调");
                false
            }
        }
    }

    pub(crate) fn is_pending(&self) -> bool {
        lock(&self.done).is_some()
    }
}

impl Drop for DoneCell {
    /// 最后的兜底：所有持有者都放弃了却没有人完成，仍然要让插件得到一个结果。
    fn drop(&mut self) {
        if let Some(done) = lock(&self.done).take() {
            call_completion(done, zresult_internal("宿主放弃了这次操作，未能给出结果"));
        }
    }
}
