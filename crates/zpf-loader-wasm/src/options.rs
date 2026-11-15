//! `[runtime.wasm]` 配置解析、内存体积解析与生命周期策略参数。

use std::fmt;
use std::time::Duration;

use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;
use zpf_abi::status;

use crate::wire::OpenError;

/// 线性内存默认上限：`256MiB`。
pub const DEFAULT_MAX_MEMORY: usize = 256 * 1024 * 1024;
/// `concurrency = "pooled"` 时的默认实例数。
pub const DEFAULT_POOL_SIZE: usize = 4;
/// `concurrency = "pooled"` 时允许的最大实例数上限，防止异常超大值导致容量分配溢出。
pub const MAX_POOL_SIZE: usize = 1024;

/// 并发模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Concurrency {
    #[default]
    Serial,
    Pooled,
}

/// 解析并校验通过后的 `[runtime.wasm]` 选项。
#[derive(Debug, Clone)]
pub(crate) struct WasmOptions {
    pub(crate) max_memory: usize,
    #[allow(dead_code)]
    pub(crate) concurrency: Concurrency,
    /// 生效的池大小：`serial` 固定为 1，`pooled` 缺省为 4 且 `>= 1`。
    pub(crate) pool_size: usize,
    /// 单次调用的 epoch 超时上限。
    pub(crate) epoch_deadline: Option<Duration>,
    /// 单次调用的指令上限（`0` 已归一为 `None`）。
    pub(crate) fuel: Option<u64>,
}

impl Default for WasmOptions {
    fn default() -> Self {
        Self {
            max_memory: DEFAULT_MAX_MEMORY,
            concurrency: Concurrency::Serial,
            pool_size: 1,
            epoch_deadline: None,
            fuel: None,
        }
    }
}

/// 来自 `ZLoadRequest` 的生命周期策略参数。
#[derive(Debug, Clone, Copy)]
pub(crate) struct LifecyclePolicy {
    pub(crate) upgrade: u8,
    pub(crate) restart: u8,
    pub(crate) max_restarts: u32,
}

impl Default for LifecyclePolicy {
    fn default() -> Self {
        Self {
            upgrade: 0,
            restart: 1,
            max_restarts: 3,
        }
    }
}

/// 解析后的重启策略（`0 = never`，`1 = on-failure`，`2 = always`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RestartMode {
    Never,
    OnFailure,
    Always,
}

impl LifecyclePolicy {
    pub(crate) fn restart_mode(&self) -> Result<RestartMode, OpenError> {
        match self.restart {
            0 => Ok(RestartMode::Never),
            1 => Ok(RestartMode::OnFailure),
            2 => Ok(RestartMode::Always),
            other => Err(OpenError::new(
                status::INVALID_ARGUMENT,
                format!("未知的 restart 策略编码 {other}"),
            )),
        }
    }
}

struct RestartState {
    consecutive_traps: u32,
    failed: bool,
}

/// 池级连续 guest trap 计数与重启额度原子预扣状态机。
///
/// 内部使用短临界区同步互斥锁，绝不跨 `.await` 持有，因此任何槽位的原地重建都不会阻塞其它健康成员。
pub(crate) struct RestartTracker {
    mode: RestartMode,
    max_restarts: u32,
    state: std::sync::Mutex<RestartState>,
}

impl RestartTracker {
    pub(crate) fn new(mode: RestartMode, max_restarts: u32) -> Self {
        Self {
            mode,
            max_restarts,
            state: std::sync::Mutex::new(RestartState {
                consecutive_traps: 0,
                failed: false,
            }),
        }
    }

    /// 发生普通 guest trap 时原子尝试预扣一次重启额度：
    /// - 若 `mode == Never`、池已标记失败或 `consecutive_traps >= max_restarts`，标记 `failed = true` 并返回 `false`；
    /// - 否则 `consecutive_traps += 1` 并返回 `true`。
    pub(crate) fn try_reserve_restart(&self) -> bool {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.failed || self.mode == RestartMode::Never || st.consecutive_traps >= self.max_restarts
        {
            st.failed = true;
            return false;
        }
        st.consecutive_traps += 1;
        true
    }

    /// 成功的 `invoke` 或成功的入站流打开（`accept_ok`）后将连续 trap 计数清零。
    /// 若池已进入不可恢复失败态，则不会清除 `failed` 标记。
    pub(crate) fn on_call_succeeded(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !st.failed {
            st.consecutive_traps = 0;
        }
    }

    /// 换实例生命周期失败或不可恢复故障时将池标记为失败，阻止后续并发 trap 再预扣重启额度。
    pub(crate) fn mark_failed(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.failed = true;
    }

    /// 返回本实例池是否已经因不可恢复故障进入失败态。
    pub(crate) fn is_failed(&self) -> bool {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).failed
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawWasmOptions {
    #[serde(default, deserialize_with = "deserialize_opt_max_memory")]
    max_memory: Option<usize>,
    concurrency: Option<String>,
    pool_size: Option<usize>,
    #[serde(default, with = "humantime_serde")]
    epoch_deadline: Option<Duration>,
    fuel: Option<u64>,
}

impl WasmOptions {
    /// 解析 `ZLoadRequest.options`（`[runtime.wasm]` 透传表 TOML 片段）并结合 `upgrade` 校验冲突。
    pub(crate) fn parse(options_toml: &[u8], upgrade: u8) -> Result<Self, OpenError> {
        let stateful = match upgrade {
            0 => false,
            1 => true,
            other => {
                return Err(OpenError::new(
                    status::INVALID_ARGUMENT,
                    format!("未知的 upgrade 策略编码 {other}"),
                ));
            }
        };

        let text = std::str::from_utf8(options_toml).map_err(|err| {
            OpenError::new(
                status::INVALID_ARGUMENT,
                format!("[runtime.wasm] 选项不是合法 UTF-8: {err}"),
            )
        })?;
        let raw: RawWasmOptions = if text.trim().is_empty() {
            RawWasmOptions::default()
        } else {
            toml::from_str(text).map_err(|err| {
                OpenError::new(
                    status::INVALID_ARGUMENT,
                    format!("解析 [runtime.wasm] 选项失败: {err}"),
                )
            })?
        };

        let concurrency = match raw.concurrency.as_deref() {
            None | Some("serial") => Concurrency::Serial,
            Some("pooled") => Concurrency::Pooled,
            Some(other) => {
                return Err(OpenError::new(
                    status::INVALID_ARGUMENT,
                    format!("未知的 concurrency 模式 `{other}`，期望 `serial` 或 `pooled`"),
                ));
            }
        };

        if stateful && concurrency == Concurrency::Pooled {
            return Err(OpenError::new(
                status::INVALID_ARGUMENT,
                "upgrade = \"stateful\" 与 concurrency = \"pooled\" 冲突：实例池要求插件无状态",
            ));
        }

        let pool_size = match concurrency {
            Concurrency::Serial => 1,
            Concurrency::Pooled => {
                let size = raw.pool_size.unwrap_or(DEFAULT_POOL_SIZE);
                if size == 0 || size > MAX_POOL_SIZE {
                    return Err(OpenError::new(
                        status::INVALID_ARGUMENT,
                        format!(
                            "concurrency = \"pooled\" 时 pool_size 必须在 1..={MAX_POOL_SIZE} 之间，实际是 {size}"
                        ),
                    ));
                }
                size
            }
        };

        Ok(Self {
            max_memory: raw.max_memory.unwrap_or(DEFAULT_MAX_MEMORY),
            concurrency,
            pool_size,
            epoch_deadline: raw.epoch_deadline,
            fuel: raw.fuel.filter(|&f| f > 0),
        })
    }

    /// 合并调用级截止时刻与 `[runtime.wasm] epoch_deadline`：两者都有时取较早者，都无时返回 `None`。
    pub(crate) fn resolve_deadline_instant(
        &self,
        now: tokio::time::Instant,
        call_deadline: Option<tokio::time::Instant>,
    ) -> Option<tokio::time::Instant> {
        match (call_deadline, self.epoch_deadline.map(|dur| now + dur)) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    /// 计算单次调用生效的 epoch 期限时长：同时存在调用级 deadline 与 `epoch_deadline` 时取较早者；
    /// 两者都为 `None` 时返回 `None`（不武装 epoch）。
    #[cfg(test)]
    pub(crate) fn effective_epoch_deadline(
        &self,
        call_deadline: Option<Duration>,
    ) -> Option<Duration> {
        let now = tokio::time::Instant::now();
        self.resolve_deadline_instant(now, call_deadline.map(|dur| now + dur))
            .map(|dl| dl.saturating_duration_since(now))
    }

    /// 判断给定调用级 deadline 下本次调用是否会武装 epoch。
    pub(crate) fn epoch_armed(&self, call_deadline: Option<Duration>) -> bool {
        call_deadline.is_some() || self.epoch_deadline.is_some()
    }
}

/// 解析正整数或带单位（`B`、`KB`/`KiB`、`MB`/`MiB`、`GB`/`GiB`）的内存体积，0 或非法输入报错。
pub(crate) fn parse_byte_size(raw: &str) -> Result<usize, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("内存大小不能为空".into());
    }
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (number, unit) = s.split_at(split);
    if number.is_empty() {
        return Err(format!("无效的内存大小 `{raw}`"));
    }
    let n: u64 = number
        .parse()
        .map_err(|_| format!("无效的内存大小 `{raw}`"))?;
    if n == 0 {
        return Err("max_memory 必须大于 0".into());
    }
    let multiplier: u64 = match unit.trim() {
        "" | "B" => 1,
        "KB" => 1_000,
        "KiB" => 1 << 10,
        "MB" => 1_000_000,
        "MiB" => 1 << 20,
        "GB" => 1_000_000_000,
        "GiB" => 1 << 30,
        other => return Err(format!("未知的内存大小单位 `{other}`")),
    };
    let bytes = n
        .checked_mul(multiplier)
        .ok_or_else(|| format!("内存大小 `{raw}` 溢出"))?;
    usize::try_from(bytes).map_err(|_| format!("内存大小 `{raw}` 超出本平台地址范围"))
}

fn deserialize_opt_max_memory<'de, D: Deserializer<'de>>(d: D) -> Result<Option<usize>, D::Error> {
    const EXPECTED: &str = "期望正整数或形如 `256MiB` 的内存大小字符串";

    struct MaxMemoryVisitor;

    impl<'de> Visitor<'de> for MaxMemoryVisitor {
        type Value = Option<usize>;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("正整数或形如 `256MiB` 的内存大小字符串")
        }

        fn visit_u64<E: de::Error>(self, v: u64) -> Result<Option<usize>, E> {
            if v == 0 {
                return Err(E::custom("max_memory 必须大于 0"));
            }
            usize::try_from(v)
                .map(Some)
                .map_err(|_| E::custom(format!("内存大小 {v} 超出本平台地址范围")))
        }

        fn visit_i64<E: de::Error>(self, v: i64) -> Result<Option<usize>, E> {
            if v <= 0 {
                return Err(E::custom(format!("max_memory 必须为正整数，实际是 {v}")));
            }
            usize::try_from(v)
                .map(Some)
                .map_err(|_| E::custom(format!("内存大小 {v} 超出本平台地址范围")))
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<Option<usize>, E> {
            parse_byte_size(v).map(Some).map_err(E::custom)
        }

        fn visit_bool<E: de::Error>(self, _: bool) -> Result<Option<usize>, E> {
            Err(E::custom(format!("{EXPECTED}，实际是布尔值")))
        }

        fn visit_f64<E: de::Error>(self, _: f64) -> Result<Option<usize>, E> {
            Err(E::custom(format!("{EXPECTED}，实际是浮点数")))
        }

        fn visit_seq<A: SeqAccess<'de>>(self, _: A) -> Result<Option<usize>, A::Error> {
            Err(de::Error::custom(format!("{EXPECTED}，实际是数组")))
        }

        fn visit_map<A: MapAccess<'de>>(self, _: A) -> Result<Option<usize>, A::Error> {
            Err(de::Error::custom(format!("{EXPECTED}，实际是表")))
        }
    }

    d.deserialize_any(MaxMemoryVisitor)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_when_options_empty() {
        let opts = WasmOptions::parse(b"", 0).unwrap();
        assert_eq!(opts.max_memory, DEFAULT_MAX_MEMORY);
        assert_eq!(opts.concurrency, Concurrency::Serial);
        assert_eq!(opts.pool_size, 1);
        assert_eq!(opts.epoch_deadline, None);
        assert_eq!(opts.fuel, None);
    }

    #[test]
    fn pooled_defaults_to_four_and_serial_ignores_pool_size() {
        let pooled = WasmOptions::parse(b"concurrency = \"pooled\"\n", 0).unwrap();
        assert_eq!(pooled.concurrency, Concurrency::Pooled);
        assert_eq!(pooled.pool_size, 4);

        let max_ok = WasmOptions::parse(
            format!("concurrency = \"pooled\"\npool_size = {MAX_POOL_SIZE}\n").as_bytes(),
            0,
        )
        .unwrap();
        assert_eq!(max_ok.pool_size, MAX_POOL_SIZE);

        let too_large = WasmOptions::parse(
            format!(
                "concurrency = \"pooled\"\npool_size = {}\n",
                MAX_POOL_SIZE + 1
            )
            .as_bytes(),
            0,
        )
        .unwrap_err();
        assert_eq!(too_large.status, status::INVALID_ARGUMENT);

        let serial = WasmOptions::parse(b"concurrency = \"serial\"\npool_size = 99\n", 1).unwrap();
        assert_eq!(serial.concurrency, Concurrency::Serial);
        assert_eq!(serial.pool_size, 1);
    }

    #[test]
    fn byte_size_supports_binary_and_decimal_units_and_rejects_zero() {
        assert_eq!(parse_byte_size("4096").unwrap(), 4096);
        assert_eq!(parse_byte_size("64B").unwrap(), 64);
        assert_eq!(parse_byte_size("4KB").unwrap(), 4_000);
        assert_eq!(parse_byte_size("4KiB").unwrap(), 4 * 1024);
        assert_eq!(parse_byte_size("4MB").unwrap(), 4_000_000);
        assert_eq!(parse_byte_size("4MiB").unwrap(), 4 * 1024 * 1024);
        assert_eq!(parse_byte_size("1GB").unwrap(), 1_000_000_000);
        assert_eq!(parse_byte_size("1GiB").unwrap(), 1024 * 1024 * 1024);
        assert!(parse_byte_size("0").is_err());
        assert!(parse_byte_size("0MiB").is_err());
        assert!(parse_byte_size("-1MiB").is_err());
        assert!(parse_byte_size("abc").is_err());
    }

    #[test]
    fn effective_epoch_deadline_and_fuel_options_follow_spec() {
        let unarmed = WasmOptions::parse(b"fuel = 0\n", 0).unwrap();
        assert_eq!(unarmed.fuel, None);
        assert!(!unarmed.epoch_armed(None));
        assert_eq!(unarmed.effective_epoch_deadline(None), None);
        assert!(unarmed.epoch_armed(Some(Duration::from_millis(30))));
        assert_eq!(
            unarmed.effective_epoch_deadline(Some(Duration::from_millis(30))),
            Some(Duration::from_millis(30))
        );

        let armed = WasmOptions::parse(b"epoch_deadline = \"100ms\"\nfuel = 1000\n", 0).unwrap();
        assert_eq!(armed.fuel, Some(1000));
        assert!(armed.epoch_armed(None));
        assert_eq!(
            armed.effective_epoch_deadline(None),
            Some(Duration::from_millis(100))
        );
        assert_eq!(
            armed.effective_epoch_deadline(Some(Duration::from_millis(25))),
            Some(Duration::from_millis(25))
        );
        assert_eq!(
            armed.effective_epoch_deadline(Some(Duration::from_secs(2))),
            Some(Duration::from_millis(100))
        );
    }

    #[test]
    fn restart_tracker_shares_budget_for_on_failure_and_always_and_resets_only_when_alive() {
        for (raw_code, expected) in [
            (0, RestartMode::Never),
            (1, RestartMode::OnFailure),
            (2, RestartMode::Always),
        ] {
            let p = LifecyclePolicy {
                upgrade: 0,
                restart: raw_code,
                max_restarts: 1,
            };
            assert_eq!(p.restart_mode().unwrap(), expected);
        }
        assert_eq!(
            LifecyclePolicy {
                upgrade: 0,
                restart: 9,
                max_restarts: 1,
            }
            .restart_mode()
            .unwrap_err()
            .status,
            status::INVALID_ARGUMENT
        );

        let never = RestartTracker::new(RestartMode::Never, 5);
        assert!(!never.try_reserve_restart());
        never.on_call_succeeded();
        assert!(!never.try_reserve_restart());

        for mode in [RestartMode::OnFailure, RestartMode::Always] {
            let zero = RestartTracker::new(mode, 0);
            assert!(!zero.try_reserve_restart());

            let one = RestartTracker::new(mode, 1);
            assert!(one.try_reserve_restart());
            one.on_call_succeeded();
            assert!(one.try_reserve_restart());
            assert!(!one.try_reserve_restart());
            // 一旦耗尽标记 failed，即使再有在途成功调用完成也不能复活重启预算
            one.on_call_succeeded();
            assert!(!one.try_reserve_restart());
        }
    }
}
