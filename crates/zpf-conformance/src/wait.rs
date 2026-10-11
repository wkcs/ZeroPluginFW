//! 带超时的轮询辅助：等待异步状态收敛。
//!
//! 测试不靠 `sleep` 猜时间：能用事件或计数器同步的就同步，必须等的才轮询，
//! 并且总有一个足够长的上限，超时就 panic 并带上描述，方便定位。

use std::future::Future;
use std::time::Duration;

use tokio::time::Instant;

/// 默认的等待上限。正常情况下条件在几毫秒内就满足，上限只用来在出错时终止测试。
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(20);

/// 两次检查之间的间隔。
const POLL_INTERVAL: Duration = Duration::from_millis(5);

/// 反复检查 `condition`，直到它返回 `true`；超过 [`DEFAULT_TIMEOUT`] 则 panic。
pub async fn eventually<F, Fut>(what: &str, condition: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    eventually_within(DEFAULT_TIMEOUT, what, condition).await;
}

/// 与 [`eventually`] 相同，但可以指定上限。
pub async fn eventually_within<F, Fut>(timeout: Duration, what: &str, mut condition: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let deadline = Instant::now() + timeout;
    loop {
        if condition().await {
            return;
        }
        assert!(Instant::now() < deadline, "等待超时（{timeout:?}）：{what}");
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}
