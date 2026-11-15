//! 实例槽位调度器：空闲最小编号调度、排队唤醒接力、指定槽位独占租约与损坏槽位永久退役。

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex as StdMutex};
use std::time::Duration;

use tokio::sync::Notify;
use zpf_abi::status;

use crate::wire::GuestFail;

struct SchedulerState {
    /// 池总槽位数。
    pool_size: usize,
    /// 当前空闲实例槽位编号集合。`pop_first()` 天然选出编号最小的空闲实例。
    idle: BTreeSet<usize>,
    /// 已因重建生命周期失败或未恢复陷阱而永久退役的损坏槽位集合，绝不再放回 `idle`。
    retired: BTreeSet<usize>,
    /// 池是否已进入不可恢复故障。
    failed: bool,
    /// 当前正在排队等待空闲槽位的调用数。
    waiting: usize,
}

/// 实例槽位调度器：保证任意 `Store` 锁持有前都先取得唯一对应的 [`SlotLease`]。
pub(crate) struct PoolScheduler {
    sched: StdMutex<SchedulerState>,
    /// 测试观测排队人数达到目标值用的条件变量。
    waiter_cv: Condvar,
    /// 面向任意空闲槽位调用方（`acquire_slot`）的单次唤醒通道。
    idle_notify: Notify,
    /// 面向指定槽位等待方（生命周期循环 `acquire_specific_slot`）的广播通道，
    /// 与 `idle_notify` 分离以避免抢走普通排队调用的 `notify_one()` 许可。
    specific_notify: Notify,
    shutdown: Arc<AtomicBool>,
}

/// 占用一个实例槽位的租约。必须在放下槽位 `Store` 锁之后再析构，保证归还到 `idle` 的槽位立即可锁。
pub(crate) struct SlotLease<'a> {
    scheduler: &'a PoolScheduler,
    index: usize,
    retire_and_fail: bool,
}

impl SlotLease<'_> {
    pub(crate) fn index(&self) -> usize {
        self.index
    }

    /// 标记本槽位已损坏：析构时不归还 `idle`，将其记入 `retired` 并使池进入失败态唤醒等待者。
    pub(crate) fn retire_and_fail_pool(&mut self) {
        self.retire_and_fail = true;
    }
}

impl Drop for SlotLease<'_> {
    fn drop(&mut self) {
        let mut sched = self
            .scheduler
            .sched
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if self.retire_and_fail {
            sched.retired.insert(self.index);
            sched.failed = true;
            drop(sched);
            self.scheduler.specific_notify.notify_waiters();
            self.scheduler.idle_notify.notify_waiters();
            return;
        }
        sched.idle.insert(self.index);
        drop(sched);
        self.scheduler.specific_notify.notify_waiters();
        self.scheduler.idle_notify.notify_one();
    }
}

/// 排队等待者的唤醒接力守卫：一旦进入过等待监听但最终未拿走槽位租约（因取消、`deadline` 到期或 future 被丢弃而提前退出），
/// 若此时池中存在空闲槽位，则接力调用 `notify_one()` 唤醒后面的排队者，防止单次通知被吞导致后续请求永久挂死。
struct AcquireRelay<'a> {
    scheduler: &'a PoolScheduler,
    armed: bool,
}

impl AcquireRelay<'_> {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for AcquireRelay<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let has_idle = !self
            .scheduler
            .sched
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .idle
            .is_empty();
        if has_idle {
            self.scheduler.idle_notify.notify_one();
        }
    }
}

struct WaitCounterGuard<'a>(&'a PoolScheduler);

impl Drop for WaitCounterGuard<'_> {
    fn drop(&mut self) {
        let mut sched = self.0.sched.lock().unwrap_or_else(|err| err.into_inner());
        sched.waiting = sched.waiting.saturating_sub(1);
    }
}

pub(crate) enum SlotAcquire<'a> {
    Ready { lease: SlotLease<'a>, waited: bool },
    SelfReentry,
    Cancelled,
    DeadlineExceeded,
    PoolFailed,
}

impl PoolScheduler {
    pub(crate) fn new(pool_size: usize, shutdown: Arc<AtomicBool>) -> Self {
        Self {
            sched: StdMutex::new(SchedulerState {
                pool_size,
                idle: (0..pool_size).collect(),
                retired: BTreeSet::new(),
                failed: false,
                waiting: 0,
            }),
            waiter_cv: Condvar::new(),
            idle_notify: Notify::new(),
            specific_notify: Notify::new(),
            shutdown,
        }
    }

    pub(crate) fn wait_queued_waiters(&self, target: usize, timeout: Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        let mut guard = self.sched.lock().unwrap_or_else(|err| err.into_inner());
        loop {
            if guard.waiting >= target {
                return true;
            }
            let now = std::time::Instant::now();
            if now >= deadline {
                return false;
            }
            let (next, _) = self
                .waiter_cv
                .wait_timeout(guard, deadline - now)
                .unwrap_or_else(|err| err.into_inner());
            guard = next;
        }
    }

    #[cfg(test)]
    fn queued_waiters(&self) -> usize {
        self.sched
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .waiting
    }

    #[cfg(test)]
    fn is_idle(&self, index: usize) -> bool {
        self.sched
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .idle
            .contains(&index)
    }

    pub(crate) async fn acquire_slot(
        &self,
        stop: &Arc<AtomicBool>,
        deadline: Option<tokio::time::Instant>,
        mut is_self_reentry: impl FnMut() -> bool,
    ) -> SlotAcquire<'_> {
        let mut waited = false;
        let mut relay = AcquireRelay {
            scheduler: self,
            armed: false,
        };
        loop {
            if stop.load(Ordering::SeqCst) || self.shutdown.load(Ordering::SeqCst) {
                return SlotAcquire::Cancelled;
            }
            let notified = self.idle_notify.notified();
            tokio::pin!(notified);
            // 先登记唤醒监听，再进调度锁检查 `idle`，消除解锁到 `.await` 之间的丢唤醒窗口。
            notified.as_mut().enable();
            relay.armed = true;

            let _waiting_guard = {
                let mut sched = self.sched.lock().unwrap_or_else(|err| err.into_inner());
                if stop.load(Ordering::SeqCst) || self.shutdown.load(Ordering::SeqCst) {
                    drop(sched);
                    return SlotAcquire::Cancelled;
                }
                if sched.failed {
                    drop(sched);
                    relay.disarm();
                    return SlotAcquire::PoolFailed;
                }
                if waited {
                    if let Some(dl) = deadline {
                        if tokio::time::Instant::now() >= dl {
                            drop(sched);
                            return SlotAcquire::DeadlineExceeded;
                        }
                    }
                }
                if let Some(index) = sched.idle.pop_first() {
                    drop(sched);
                    relay.disarm();
                    return SlotAcquire::Ready {
                        lease: SlotLease {
                            scheduler: self,
                            index,
                            retire_and_fail: false,
                        },
                        waited,
                    };
                }
                // 全部实例都在忙：若属于本插件自调用重入，立即拒绝而不排入死锁队列。
                if is_self_reentry() {
                    drop(sched);
                    return SlotAcquire::SelfReentry;
                }
                sched.waiting += 1;
                drop(sched);
                self.waiter_cv.notify_all();
                WaitCounterGuard(self)
            };

            if let Some(dl) = deadline {
                if tokio::time::Instant::now() >= dl {
                    return SlotAcquire::DeadlineExceeded;
                }
            }

            tokio::select! {
                biased;
                () = crate::host_impl::until_stopped(Arc::clone(&self.shutdown), Arc::clone(stop)) => {
                    return SlotAcquire::Cancelled;
                }
                () = wait_deadline(deadline) => {
                    return SlotAcquire::DeadlineExceeded;
                }
                () = &mut notified => {
                    waited = true;
                }
            }
        }
    }

    /// 异步等待并获取指定编号槽位的唯一租约，确保锁 `Store` 前该槽位必已从 `idle` 摘除；
    /// 若该槽位已因重建失败永久退役则返回 `Ok(None)`。
    pub(crate) async fn acquire_specific_slot(
        &self,
        index: usize,
    ) -> Result<Option<SlotLease<'_>>, GuestFail> {
        let never_stop = Arc::new(AtomicBool::new(false));
        loop {
            if self.shutdown.load(Ordering::SeqCst) {
                return Err(GuestFail::new(status::CANCELLED, false, "实例已关闭"));
            }
            let notified = self.specific_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            {
                let mut sched = self.sched.lock().unwrap_or_else(|err| err.into_inner());
                if self.shutdown.load(Ordering::SeqCst) {
                    drop(sched);
                    return Err(GuestFail::new(status::CANCELLED, false, "实例已关闭"));
                }
                if sched.retired.contains(&index) {
                    drop(sched);
                    return Ok(None);
                }
                if sched.idle.remove(&index) {
                    drop(sched);
                    return Ok(Some(SlotLease {
                        scheduler: self,
                        index,
                        retire_and_fail: false,
                    }));
                }
            }

            tokio::select! {
                biased;
                () = crate::host_impl::until_stopped(Arc::clone(&self.shutdown), Arc::clone(&never_stop)) => {
                    return Err(GuestFail::new(status::CANCELLED, false, "实例已关闭"));
                }
                () = &mut notified => {}
            }
        }
    }

    /// 为状态迁移（`export_state` / `import_state`）挑选一个健康未退役的槽位并获取独占租约。
    ///
    /// - 仅当全部槽位均已退役（池内已无健康成员）时立即返回包含 `实例已损坏` 的 `PluginFault`，绝不等待也绝不进入 wasm；
    /// - 若仍有未退役的健康槽位正在执行在途调用，通过 `specific_notify` 等待其归还，避免抢走普通调用的 `idle_notify` 单次许可。
    pub(crate) async fn acquire_healthy_slot(
        &self,
        corrupted_message: &str,
    ) -> Result<SlotLease<'_>, GuestFail> {
        let never_stop = Arc::new(AtomicBool::new(false));
        loop {
            if self.shutdown.load(Ordering::SeqCst) {
                return Err(GuestFail::new(status::CANCELLED, false, "实例已关闭"));
            }
            let notified = self.specific_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            {
                let mut sched = self.sched.lock().unwrap_or_else(|err| err.into_inner());
                if self.shutdown.load(Ordering::SeqCst) {
                    drop(sched);
                    return Err(GuestFail::new(status::CANCELLED, false, "实例已关闭"));
                }
                if sched.retired.len() >= sched.pool_size {
                    drop(sched);
                    return Err(GuestFail::new(
                        status::PLUGIN_FAULT,
                        false,
                        corrupted_message,
                    ));
                }
                if let Some(index) = sched.idle.pop_first() {
                    drop(sched);
                    return Ok(SlotLease {
                        scheduler: self,
                        index,
                        retire_and_fail: false,
                    });
                }
            }

            tokio::select! {
                biased;
                () = crate::host_impl::until_stopped(Arc::clone(&self.shutdown), Arc::clone(&never_stop)) => {
                    return Err(GuestFail::new(status::CANCELLED, false, "实例已关闭"));
                }
                () = &mut notified => {}
            }
        }
    }
}

async fn wait_deadline(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(dl) => tokio::time::sleep_until(dl).await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use std::future::{poll_fn, Future};
    use std::pin::Pin;
    use std::task::Poll;

    use super::*;

    async fn poll_once<F: Future + Unpin>(fut: &mut F) -> Poll<F::Output> {
        poll_fn(|cx| Poll::Ready(Pin::new(&mut *fut).poll(cx))).await
    }

    #[tokio::test(start_paused = true)]
    async fn acquire_specific_slot_waits_for_active_lease_and_keeps_slot_out_of_idle() {
        let shutdown = Arc::new(AtomicBool::new(false));
        let scheduler = PoolScheduler::new(2, Arc::clone(&shutdown));
        let stop = Arc::new(AtomicBool::new(false));

        let lease0 = match scheduler.acquire_slot(&stop, None, || false).await {
            SlotAcquire::Ready { lease, .. } => lease,
            _ => panic!("首次获取槽位 0 应成功"),
        };
        assert_eq!(lease0.index(), 0);
        assert!(!scheduler.is_idle(0));
        assert!(scheduler.is_idle(1));

        let spec_fut = scheduler.acquire_specific_slot(0);
        tokio::pin!(spec_fut);
        assert!(poll_once(&mut spec_fut).await.is_pending());
        assert!(!scheduler.is_idle(0));

        let lease1 = match scheduler.acquire_slot(&stop, None, || false).await {
            SlotAcquire::Ready { lease, .. } => lease,
            _ => panic!("槽位 1 空闲时应立即获取成功"),
        };
        assert_eq!(lease1.index(), 1);
        let any_waiter = scheduler.acquire_slot(&stop, None, || false);
        tokio::pin!(any_waiter);
        assert!(poll_once(&mut any_waiter).await.is_pending());

        drop(lease1);
        assert!(
            poll_once(&mut spec_fut).await.is_pending(),
            "槽位 1 归还不应满足 acquire_specific_slot(0)"
        );
        let lease1_reacquired = match poll_once(&mut any_waiter).await {
            Poll::Ready(SlotAcquire::Ready {
                lease,
                waited: true,
            }) => lease,
            _ => panic!("acquire_specific_slot(0) 不得抢走普通等待者的 notify_one 唤醒"),
        };
        assert_eq!(lease1_reacquired.index(), 1);
        drop(lease1_reacquired);

        drop(lease0);
        let spec_lease = match poll_once(&mut spec_fut).await {
            Poll::Ready(Ok(Some(lease))) => lease,
            _ => panic!("槽位 0 归还后 acquire_specific_slot(0) 应立即就绪"),
        };
        assert_eq!(spec_lease.index(), 0);
        assert!(
            !scheduler.is_idle(0),
            "生命周期持有 spec_lease 期间槽位 0 绝不能出现在 sched.idle 中"
        );
        drop(spec_lease);
        assert!(scheduler.is_idle(0));
    }

    #[tokio::test(start_paused = true)]
    async fn retired_slot_wakes_waiters_with_pool_failed_and_never_reenters_idle() {
        let shutdown = Arc::new(AtomicBool::new(false));
        let scheduler = PoolScheduler::new(1, shutdown);
        let stop1 = Arc::new(AtomicBool::new(false));
        let stop2 = Arc::new(AtomicBool::new(false));

        let mut lease = match scheduler.acquire_slot(&stop1, None, || false).await {
            SlotAcquire::Ready { lease, .. } => lease,
            _ => panic!("首次获取租约应成功"),
        };

        let waiter = scheduler.acquire_slot(&stop2, None, || false);
        tokio::pin!(waiter);
        assert!(poll_once(&mut waiter).await.is_pending());

        lease.retire_and_fail_pool();
        drop(lease);
        assert!(!scheduler.is_idle(0), "损坏退役的槽位绝不能回到 idle");
        assert!(matches!(
            poll_once(&mut waiter).await,
            Poll::Ready(SlotAcquire::PoolFailed)
        ));
        assert!(matches!(scheduler.acquire_specific_slot(0).await, Ok(None)));
    }

    #[tokio::test(start_paused = true)]
    async fn paused_clock_single_poll_relays_wakeup_when_head_waiter_cancels() {
        let shutdown = Arc::new(AtomicBool::new(false));
        let scheduler = PoolScheduler::new(1, shutdown);
        let stop1 = Arc::new(AtomicBool::new(false));
        let stop2 = Arc::new(AtomicBool::new(false));
        let stop3 = Arc::new(AtomicBool::new(false));

        let lease1 = match scheduler.acquire_slot(&stop1, None, || false).await {
            SlotAcquire::Ready { lease, .. } => lease,
            _ => panic!("获取 lease1 失败"),
        };

        let w2 = scheduler.acquire_slot(&stop2, None, || false);
        let w3 = scheduler.acquire_slot(&stop3, None, || false);
        tokio::pin!(w2);
        tokio::pin!(w3);
        assert!(poll_once(&mut w2).await.is_pending());
        assert_eq!(scheduler.queued_waiters(), 1);
        assert!(poll_once(&mut w3).await.is_pending());
        assert_eq!(scheduler.queued_waiters(), 2);

        drop(lease1);
        stop2.store(true, Ordering::SeqCst);

        assert!(matches!(
            poll_once(&mut w2).await,
            Poll::Ready(SlotAcquire::Cancelled)
        ));
        assert_eq!(scheduler.queued_waiters(), 1);

        let lease3 = match poll_once(&mut w3).await {
            Poll::Ready(SlotAcquire::Ready {
                lease,
                waited: true,
            }) => lease,
            _ => panic!("w2 取消退出后 w3 必须经 AcquireRelay 接力唤醒立即就绪"),
        };
        assert_eq!(lease3.index(), 0);
        assert_eq!(scheduler.queued_waiters(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn paused_clock_single_poll_relays_wakeup_when_head_waiter_deadline_expired() {
        let shutdown = Arc::new(AtomicBool::new(false));
        let scheduler = PoolScheduler::new(1, shutdown);
        let stop1 = Arc::new(AtomicBool::new(false));
        let stop2 = Arc::new(AtomicBool::new(false));
        let stop3 = Arc::new(AtomicBool::new(false));

        let lease1 = match scheduler.acquire_slot(&stop1, None, || false).await {
            SlotAcquire::Ready { lease, .. } => lease,
            _ => panic!("获取 lease1 失败"),
        };

        let dl2 = tokio::time::Instant::now() + Duration::from_millis(25);
        let w2 = scheduler.acquire_slot(&stop2, Some(dl2), || false);
        let w3 = scheduler.acquire_slot(&stop3, None, || false);
        tokio::pin!(w2);
        tokio::pin!(w3);
        assert!(poll_once(&mut w2).await.is_pending());
        assert!(poll_once(&mut w3).await.is_pending());
        assert_eq!(scheduler.queued_waiters(), 2);

        drop(lease1);
        tokio::time::advance(Duration::from_millis(30)).await;

        assert!(matches!(
            poll_once(&mut w2).await,
            Poll::Ready(SlotAcquire::DeadlineExceeded)
        ));
        assert_eq!(scheduler.queued_waiters(), 1);

        let lease3 = match poll_once(&mut w3).await {
            Poll::Ready(SlotAcquire::Ready {
                lease,
                waited: true,
            }) => lease,
            _ => panic!("w2 超时退出后 w3 必须经 AcquireRelay 接力唤醒立即就绪"),
        };
        assert_eq!(lease3.index(), 0);
        assert_eq!(scheduler.queued_waiters(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn acquire_healthy_slot_waits_for_busy_slot_and_fails_fast_when_retired() {
        let shutdown = Arc::new(AtomicBool::new(false));
        let scheduler = PoolScheduler::new(1, shutdown);
        let stop = Arc::new(AtomicBool::new(false));

        let lease0 = match scheduler.acquire_slot(&stop, None, || false).await {
            SlotAcquire::Ready { lease, .. } => lease,
            _ => panic!("首次获取租约应成功"),
        };

        let state_fut = scheduler.acquire_healthy_slot("组件实例已损坏");
        tokio::pin!(state_fut);
        assert!(poll_once(&mut state_fut).await.is_pending());

        // 正常归还槽位 -> 状态迁移租约立即就绪
        drop(lease0);
        let mut state_lease = match poll_once(&mut state_fut).await {
            Poll::Ready(Ok(lease)) => lease,
            _ => panic!("健康槽位归还后 acquire_healthy_slot 应立即就绪"),
        };
        assert_eq!(state_lease.index(), 0);
        assert!(!scheduler.is_idle(0));

        // 模拟状态迁移或调用期间 trap 导致槽位退役 -> 后续状态迁移立即返回已损坏错误
        let state_fut2 = scheduler.acquire_healthy_slot("组件实例已损坏");
        tokio::pin!(state_fut2);
        assert!(poll_once(&mut state_fut2).await.is_pending());

        state_lease.retire_and_fail_pool();
        drop(state_lease);

        let err = match poll_once(&mut state_fut2).await {
            Poll::Ready(Err(err)) => err,
            _ => panic!("槽位退役后等待中的 acquire_healthy_slot 必须立即返回错误"),
        };
        assert_eq!(err.code, status::PLUGIN_FAULT);
        assert!(err.message.contains("实例已损坏"));

        let err_immediate = match scheduler.acquire_healthy_slot("组件实例已损坏").await {
            Err(err) => err,
            Ok(_) => panic!("池失败后 acquire_healthy_slot 必须立即失败"),
        };
        assert_eq!(err_immediate.code, status::PLUGIN_FAULT);
        assert!(err_immediate.message.contains("实例已损坏"));
    }

    #[tokio::test(start_paused = true)]
    async fn acquire_healthy_slot_picks_surviving_slot_when_peer_retires_in_pooled_mode() {
        let shutdown = Arc::new(AtomicBool::new(false));
        let scheduler = PoolScheduler::new(2, shutdown);
        let stop = Arc::new(AtomicBool::new(false));

        let mut lease0 = match scheduler.acquire_slot(&stop, None, || false).await {
            SlotAcquire::Ready { lease, .. } => lease,
            _ => panic!("获取槽位 0 应成功"),
        };
        let lease1 = match scheduler.acquire_slot(&stop, None, || false).await {
            SlotAcquire::Ready { lease, .. } => lease,
            _ => panic!("获取槽位 1 应成功"),
        };
        assert_eq!(lease0.index(), 0);
        assert_eq!(lease1.index(), 1);

        // 两个槽位都在忙时发起状态迁移租约请求 -> 等待
        let state_fut = scheduler.acquire_healthy_slot("组件实例已损坏");
        tokio::pin!(state_fut);
        assert!(poll_once(&mut state_fut).await.is_pending());

        // 槽位 0 因未恢复 trap 退役（置 sched.failed = true），但槽位 1 仍存活且在忙 -> 继续等待槽位 1 归还，绝不提前报损坏
        lease0.retire_and_fail_pool();
        drop(lease0);
        assert!(
            matches!(
                scheduler.acquire_slot(&stop, None, || false).await,
                SlotAcquire::PoolFailed
            ),
            "普通 RPC 路径在 sched.failed 置位后仍应立即拒绝"
        );
        assert!(
            poll_once(&mut state_fut).await.is_pending(),
            "槽位 1 尚未退役且仍在执行时 acquire_healthy_slot 应等待槽位 1 归还"
        );

        // 槽位 1 正常归还 -> 状态迁移拿到健康的槽位 1
        drop(lease1);
        let mut surviving = match poll_once(&mut state_fut).await {
            Poll::Ready(Ok(lease)) => lease,
            other => panic!(
                "槽位 1 归还后应选出健康槽位 1，实际: {:?}",
                other.is_ready()
            ),
        };
        assert_eq!(surviving.index(), 1);

        // 槽位 1 也退役后 -> 池内已无任何健康成员，立即返回已损坏错误
        surviving.retire_and_fail_pool();
        drop(surviving);
        let err = match scheduler.acquire_healthy_slot("组件实例已损坏").await {
            Err(err) => err,
            Ok(_) => panic!("全部槽位退役后必须返回已损坏错误"),
        };
        assert_eq!(err.code, status::PLUGIN_FAULT);
        assert!(err.message.contains("实例已损坏"));
    }
}
