//! 单次 guest 调用的独立 epoch 期限跟踪器与守卫。
//!
//! 将 `(generation, armed, trap_armed_now)` 打包进单个 [`AtomicUsize`]，通过 CAS 原子完成
//! 代数校验与状态位更新，彻底消除定时线程与宿主唤醒线程之间的跨线程 TOCTOU 竞争。

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

/// 未武装调用级或插件级 epoch 期限时，给 `Store` 设置的宽裕步长。
pub(crate) const UNARMED_EPOCH_STEP: u64 = u64::MAX / 4;

const BIT_ARMED: usize = 1 << 0;
const BIT_TRAP_NOW: usize = 1 << 1;
const GEN_SHIFT: u32 = 2;

#[inline]
const fn pack_state(gen_id: usize, armed: bool, trap_now: bool) -> usize {
    (gen_id << GEN_SHIFT)
        | if armed { BIT_ARMED } else { 0 }
        | if trap_now { BIT_TRAP_NOW } else { 0 }
}

#[inline]
const fn unpack_gen(word: usize) -> usize {
    word >> GEN_SHIFT
}

/// 单次 guest 入口的独立 epoch 期限跟踪器。
///
/// - 每个 `Store` 每次调用拥有独立的 `EpochTracker`，隔离其它 `Store` 的全局 `Engine::increment_epoch()`；
/// - `deadline_expired`（配合墙钟 `deadline_instant`）为**单向不可逆**事实标记：一旦入站生效期限到达，
///   整次调用生命周期内绝不清除，供出口兜底拒绝 guest 吞掉超时返回 `Ok` 的绕过行为；
/// - `(generation, armed, trap_armed_now)` 打包在单个原子字 `state` 中，所有状态跃迁由单次 CAS 完成。
pub(crate) struct EpochTracker {
    engine: Option<wasmtime::Engine>,
    /// 入站生效截止墙钟时刻，保证到达 `dl` 的第一纳秒起 `is_deadline_expired()` 即恒为 `true`。
    deadline_instant: Option<tokio::time::Instant>,
    /// 单字打包状态：`[generation (usize::BITS - 2) | trap_armed_now (bit 1) | armed (bit 0)]`。
    state: AtomicUsize,
    /// 单向不可逆：入站生效期限已到期。
    deadline_expired: AtomicBool,
    grace_granted: AtomicBool,
    timers: StdMutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl EpochTracker {
    // 最低支持的 Rust 1.94 尚未稳定 try_update，仅在此处使用旧名称。
    #[allow(deprecated)]
    fn update_state(&self, update: impl FnMut(usize) -> Option<usize>) -> Result<usize, usize> {
        self.state
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, update)
    }

    pub(crate) fn unarmed() -> Arc<Self> {
        Arc::new(Self {
            engine: None,
            deadline_instant: None,
            state: AtomicUsize::new(pack_state(0, false, false)),
            deadline_expired: AtomicBool::new(false),
            grace_granted: AtomicBool::new(false),
            timers: StdMutex::new(Vec::new()),
        })
    }

    pub(crate) fn armed(
        engine: wasmtime::Engine,
        deadline_instant: Option<tokio::time::Instant>,
    ) -> Arc<Self> {
        Arc::new(Self {
            engine: Some(engine),
            deadline_instant,
            state: AtomicUsize::new(pack_state(0, true, false)),
            deadline_expired: AtomicBool::new(false),
            grace_granted: AtomicBool::new(false),
            timers: StdMutex::new(Vec::new()),
        })
    }

    /// 仅当当前仍处于 `armed == true` 且代数等于 `expected_gen` 时，单次 CAS 原子置位 `BIT_TRAP_NOW`。
    ///
    /// 若另一线程已通过 `grant_unwind_grace` 推进代数或已调用 `cancel_all`，CAS 失败返回 `false`，
    /// 绝不会把新代数刚刚清除的 `trap_armed_now == false` 反向覆盖回 `true`。
    pub(crate) fn try_arm_trap_for_gen(&self, expected_gen: usize) -> bool {
        self.update_state(|cur| {
            if (cur & BIT_ARMED) == 0 || unpack_gen(cur) != expected_gen {
                None
            } else {
                Some(cur | BIT_TRAP_NOW)
            }
        })
        .is_ok()
    }

    /// 仅当当前仍处于 `armed == true` 时，单次 CAS 原子将代数 +1 并清除 `BIT_TRAP_NOW`，返回新代数。
    pub(crate) fn try_advance_gen_clear_trap(&self) -> Option<usize> {
        let mut next_gen = 0;
        self.update_state(|cur| {
            if (cur & BIT_ARMED) == 0 {
                None
            } else {
                next_gen = unpack_gen(cur) + 1;
                Some(pack_state(next_gen, true, false))
            }
        })
        .ok()
        .map(|_| next_gen)
    }

    #[inline]
    fn is_gen_active(&self, expected_gen: usize) -> bool {
        let cur = self.state.load(Ordering::SeqCst);
        (cur & BIT_ARMED) != 0 && unpack_gen(cur) == expected_gen
    }

    pub(crate) fn schedule(self: &Arc<Self>, dur: Duration) {
        let Some(engine) = self.engine.clone() else {
            return;
        };
        let gen_id = unpack_gen(self.state.load(Ordering::SeqCst));
        if dur.is_zero() {
            self.deadline_expired.store(true, Ordering::SeqCst);
            if self.try_arm_trap_for_gen(gen_id) {
                engine.increment_epoch();
            }
        }
        let me = Arc::clone(self);
        let handle = crate::load::epoch_timer_runtime().spawn(async move {
            if !dur.is_zero() {
                tokio::time::sleep(dur).await;
            }
            if !me.is_armed() {
                return;
            }
            // 原定 `dl` 到达时的事实标记始终准点置位，不受任何字节码栈展开宽限推迟。
            me.deadline_expired.store(true, Ordering::SeqCst);
            if !me.try_arm_trap_for_gen(gen_id) {
                return;
            }
            engine.increment_epoch();
            // 消除 `epoch_deadline_callback` 刚读完 `trap_armed_now == false` 准备返回 `Continue(1)` 时
            // 恰好遇上本次 `increment_epoch()` 的纳秒级窗口：只要本代仍活跃，每 2ms 补发一次推进。
            let mut retry = tokio::time::interval(Duration::from_millis(2));
            retry.tick().await;
            while me.is_gen_active(gen_id) {
                retry.tick().await;
                if me.is_gen_active(gen_id) {
                    engine.increment_epoch();
                }
            }
        });
        self.timers
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .push(handle);
    }

    pub(crate) fn mark_deadline_expired(&self) {
        self.deadline_expired.store(true, Ordering::SeqCst);
    }

    /// 仅推迟字节码 `trap_armed_now` 至多一次 `grace` 窗口以允许已终止的入站调用完成栈展开析构；
    /// **绝不取消或推迟**原定在 `dl` 时刻置位 `deadline_expired = true` 的事实判定，也绝不砍短大于 `grace` 的原预算。
    pub(crate) fn grant_unwind_grace(self: &Arc<Self>, grace: Duration, inbound_cancelled: bool) {
        if !self.is_armed() {
            return;
        }
        if !inbound_cancelled {
            if let Some(dl) = self.deadline_instant {
                if dl.saturating_duration_since(tokio::time::Instant::now()) > grace {
                    return;
                }
            }
        }
        if self
            .grace_granted
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        let Some(engine) = self.engine.clone() else {
            return;
        };
        let Some(next_gen) = self.try_advance_gen_clear_trap() else {
            return;
        };
        let me = Arc::clone(self);
        self.timers
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .push(crate::load::epoch_timer_runtime().spawn(async move {
                tokio::time::sleep(grace).await;
                if !inbound_cancelled && me.is_armed() {
                    me.deadline_expired.store(true, Ordering::SeqCst);
                }
                if !me.try_arm_trap_for_gen(next_gen) {
                    return;
                }
                engine.increment_epoch();
                let mut retry = tokio::time::interval(Duration::from_millis(2));
                retry.tick().await;
                while me.is_gen_active(next_gen) {
                    retry.tick().await;
                    if me.is_gen_active(next_gen) {
                        engine.increment_epoch();
                    }
                }
            }));
    }

    pub(crate) fn cancel_all(&self) {
        let _ = self
            .update_state(|cur| Some(pack_state(unpack_gen(cur).wrapping_add(1), false, false)));
        let mut timers = self.timers.lock().unwrap_or_else(|err| err.into_inner());
        for handle in timers.drain(..) {
            handle.abort();
        }
    }

    pub(crate) fn is_armed(&self) -> bool {
        (self.state.load(Ordering::SeqCst) & BIT_ARMED) != 0
    }

    pub(crate) fn is_deadline_expired(&self) -> bool {
        self.deadline_expired.load(Ordering::SeqCst)
            || self
                .deadline_instant
                .is_some_and(|dl| tokio::time::Instant::now() >= dl)
    }

    pub(crate) fn should_trap_now(&self) -> bool {
        let cur = self.state.load(Ordering::SeqCst);
        (cur & (BIT_ARMED | BIT_TRAP_NOW)) == (BIT_ARMED | BIT_TRAP_NOW)
    }
}

/// 单次 guest 调用的 epoch 定时器守卫。离开作用域时立即取消并清理全部关联定时任务。
pub(crate) struct EpochTimerGuard {
    tracker: Arc<EpochTracker>,
    effective_deadline: Option<tokio::time::Instant>,
}

impl EpochTimerGuard {
    pub(crate) fn new(
        tracker: Arc<EpochTracker>,
        effective_deadline: Option<tokio::time::Instant>,
    ) -> Self {
        Self {
            tracker,
            effective_deadline,
        }
    }

    pub(crate) fn is_deadline_expired(&self) -> bool {
        self.tracker.is_deadline_expired()
    }

    pub(crate) fn effective_deadline(&self) -> Option<tokio::time::Instant> {
        self.effective_deadline
    }

    pub(crate) fn should_trap_now(&self) -> bool {
        self.tracker.should_trap_now()
    }
}

impl Drop for EpochTimerGuard {
    fn drop(&mut self) {
        self.tracker.cancel_all();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Barrier;

    use super::*;

    #[test]
    fn stale_generation_cas_never_overwrites_cleared_trap_flag() {
        let tracker = EpochTracker::armed(crate::load::engine().clone(), None);
        assert!(tracker.is_armed());
        assert!(!tracker.should_trap_now());

        // 模拟初始定时任务持有的旧代数 gen = 0 先置位，或准备置位前被抢占：
        // 另一线程调用 try_advance_gen_clear_trap 推进到 gen = 1 并清除 BIT_TRAP_NOW
        assert!(tracker.try_arm_trap_for_gen(0));
        assert!(tracker.should_trap_now());

        let new_gen = tracker
            .try_advance_gen_clear_trap()
            .expect("推进到宽限代数应成功");
        assert_eq!(new_gen, 1);
        assert!(
            !tracker.should_trap_now(),
            "推进代数后 trap_armed_now 必须原子清零"
        );

        // 此时被抢占的旧定时线程（持 stale_gen = 0）恢复并尝试置位 BIT_TRAP_NOW：必须 CAS 失败
        assert!(
            !tracker.try_arm_trap_for_gen(0),
            "旧代数 gen=0 的提交必须被单字 CAS 拒绝"
        );
        assert!(
            !tracker.should_trap_now(),
            "旧代数绝不能把新代数的 trap_armed_now=false 覆盖回 true"
        );

        // 新代数 gen = 1 到期后正常置位成功
        assert!(tracker.try_arm_trap_for_gen(new_gen));
        assert!(tracker.should_trap_now());

        // cancel_all 后任何代数均不可再置位
        tracker.cancel_all();
        assert!(!tracker.is_armed());
        assert!(!tracker.should_trap_now());
        assert!(!tracker.try_arm_trap_for_gen(new_gen));
        assert!(!tracker.try_arm_trap_for_gen(new_gen + 1));
    }

    #[test]
    fn concurrent_arm_and_advance_preserve_new_generation_clean_trap_state() {
        for _ in 0..256 {
            let tracker = EpochTracker::armed(crate::load::engine().clone(), None);
            let barrier = Barrier::new(2);
            std::thread::scope(|s| {
                let t1 = &tracker;
                let b1 = &barrier;
                s.spawn(move || {
                    b1.wait();
                    let _ = t1.try_arm_trap_for_gen(0);
                });
                let t2 = &tracker;
                let b2 = &barrier;
                s.spawn(move || {
                    b2.wait();
                    let next = t2.try_advance_gen_clear_trap().unwrap();
                    assert_eq!(next, 1);
                });
            });
            // 无论两线程先后顺序如何：由于 gen=1 从未调用 try_arm_trap_for_gen(1)，最终 trap 标志必定为 false！
            assert!(
                !tracker.should_trap_now(),
                "并发竞争下 gen=1 未触发时 trap_armed_now 必须恒为 false"
            );
        }
    }
}
