//! 跨运行时 Hook 与层级 `EffectScope` 探针插件（同时支撑 `native` 动态库与 `proc` 子进程）。
//!
//! 行为完全由 `init` 阶段收到的 `key=value` 配置行驱动，使同一份二进制产物既可作为 `native`
//! 也可作为 `proc` 子进程实例加载，验证：
//! - 跨运行时 `gate` 输入改写（`updated_input`）与决策传播；
//! - 跨运行时 `matcher` 下推零调用证明；
//! - `scope.child("tmp")` 嵌套作用域释放后立即撤销临时订阅与贡献，父作用域继续存活；
//! - `SIGKILL` 故障隔离场景下的阻塞探针（`sleep` / `sleep-started`）。

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use zpf_codec::serde_support::{from_slice as cbor_from_slice, to_vec as cbor_to_vec};
use zpf_sdk::prelude::*;

#[derive(Default)]
struct ProbeCounters {
    gate_hits: AtomicUsize,
    collect_root_hits: AtomicUsize,
    collect_tmp_hits: AtomicUsize,
    obs_hits: AtomicUsize,
    sleep_started: AtomicUsize,
    last_gate_arg: Mutex<String>,
}

struct ProbeConfig {
    role: String,
    gate_priority: i32,
    gate_matcher: Option<String>,
    rewrite_gate: bool,
    gate_decision: Decision,
    gate_reason: Option<String>,
    collect_priority: i32,
    tmp_collect_priority: i32,
    own_point: Option<String>,
}

impl ProbeConfig {
    fn parse(raw: &[u8]) -> Result<Self> {
        let text = std::str::from_utf8(raw)
            .map_err(|_| Error::invalid_argument("hook-probe 配置必须是合法 UTF-8"))?;
        let mut kv = BTreeMap::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=') {
                kv.insert(k.trim().to_string(), v.trim().to_string());
            }
        }

        let role = kv
            .get("role")
            .cloned()
            .unwrap_or_else(|| "native".to_string());
        let gate_priority = kv
            .get("gate_priority")
            .and_then(|v| v.parse::<i32>().ok())
            .unwrap_or(10);
        let gate_matcher = kv.get("gate_matcher").filter(|v| !v.is_empty()).cloned();
        let rewrite_gate = kv
            .get("rewrite_gate")
            .is_some_and(|v| v == "true" || v == "1");
        let gate_decision = match kv.get("gate_decision").map(String::as_str) {
            Some("deny") => Decision::Deny,
            Some("ask") => Decision::Ask,
            Some("defer") => Decision::Defer,
            _ => Decision::Allow,
        };
        let gate_reason = kv.get("gate_reason").filter(|v| !v.is_empty()).cloned();
        let collect_priority = kv
            .get("collect_priority")
            .and_then(|v| v.parse::<i32>().ok())
            .unwrap_or(10);
        let tmp_collect_priority = kv
            .get("tmp_collect_priority")
            .and_then(|v| v.parse::<i32>().ok())
            .unwrap_or(110);
        let own_point = kv.get("own_point").filter(|v| !v.is_empty()).cloned();

        Ok(Self {
            role,
            gate_priority,
            gate_matcher,
            rewrite_gate,
            gate_decision,
            gate_reason,
            collect_priority,
            tmp_collect_priority,
            own_point,
        })
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// 跨运行时 Hook 探针插件主体。
pub struct HookProbePlugin {
    counters: Arc<ProbeCounters>,
    root_scope: Mutex<Option<ScopeHandle>>,
    child_scope: Mutex<Option<ScopeHandle>>,
}

#[zpf_plugin(manifest = "zpf.toml")]
#[zpf_sdk::async_trait]
impl Plugin for HookProbePlugin {
    async fn init(ctx: &HostContext) -> Result<Self> {
        let cfg = ProbeConfig::parse(ctx.config())?;
        let counters = Arc::new(ProbeCounters::default());

        ctx.register("test.cross.probe/ctrl@1.0.0", &[("runtime", &cfg.role)])?;

        let root_scope = ctx.scope_root(Some(&format!("{}-root", cfg.role))).await?;
        let child_scope = root_scope.child("tmp").await?;

        if let Some(own_point) = &cfg.own_point {
            let pt = HookPointSpec::new(own_point.clone(), HookMode::Observe);
            ctx.ext().declare_point(&pt, Some(&root_scope)).await?;
        }

        // 1. 在父作用域注册 Gate 处理器（支持改写 updated_input 与 matcher 下推验证）
        let mut gate_sub = SubscriptionSpec::new("test.cross.gate", format!("{}-gate", cfg.role));
        gate_sub.priority = cfg.gate_priority;
        gate_sub.matcher = cfg.gate_matcher.clone();
        let c_gate = Arc::clone(&counters);
        let role_gate = cfg.role.clone();
        let rewrite_gate = cfg.rewrite_gate;
        let gate_decision = cfg.gate_decision;
        let gate_reason = cfg.gate_reason.clone();
        ctx.ext()
            .subscribe_with_fn(gate_sub, Some(&root_scope), move |req| {
                let c = Arc::clone(&c_gate);
                let role = role_gate.clone();
                let reason = gate_reason.clone();
                async move {
                    c.gate_hits.fetch_add(1, Ordering::SeqCst);
                    let mut updated_input = None;
                    if let Ok(mut map) = cbor_from_slice::<BTreeMap<String, String>>(&req.payload) {
                        if let Some(arg) = map.get("arg") {
                            *lock(&c.last_gate_arg) = arg.clone();
                        }
                        if rewrite_gate {
                            let next_arg = match map.get("arg") {
                                Some(orig) => format!("{orig}+{role}"),
                                None => role.clone(),
                            };
                            map.insert("arg".into(), next_arg);
                            if let Ok(encoded) = cbor_to_vec(&map) {
                                updated_input = Some(encoded);
                            }
                        }
                    }
                    Ok(HookOutcome {
                        decision: Some(DecisionOutcome {
                            kind: gate_decision,
                            reason,
                        }),
                        updated_input,
                        context: vec![format!("gate:{role}").into_bytes()],
                        ..HookOutcome::default()
                    })
                }
            })
            .await?;

        // 2. 在父作用域注册 Collect 与 Observe 处理器及扩展贡献
        let mut collect_root_sub =
            SubscriptionSpec::new("test.cross.collect", format!("{}-collect-root", cfg.role));
        collect_root_sub.priority = cfg.collect_priority;
        let c_cr = Arc::clone(&counters);
        let role_cr = cfg.role.clone();
        ctx.ext()
            .subscribe_with_fn(collect_root_sub, Some(&root_scope), move |_req| {
                let c = Arc::clone(&c_cr);
                let role = role_cr.clone();
                async move {
                    c.collect_root_hits.fetch_add(1, Ordering::SeqCst);
                    Ok(HookOutcome {
                        context: vec![format!("collect:{role}:root").into_bytes()],
                        ..HookOutcome::default()
                    })
                }
            })
            .await?;

        let mut obs_sub = SubscriptionSpec::new("test.cross.obs", format!("{}-obs", cfg.role));
        obs_sub.priority = cfg.collect_priority;
        let c_obs = Arc::clone(&counters);
        ctx.ext()
            .subscribe_with_fn(obs_sub, Some(&root_scope), move |_req| {
                let c = Arc::clone(&c_obs);
                async move {
                    c.obs_hits.fetch_add(1, Ordering::SeqCst);
                    Ok(HookOutcome::empty())
                }
            })
            .await?;

        ctx.ext()
            .contribute(
                "test.cross.ext",
                format!("contrib:{}:root", cfg.role).as_bytes(),
                Some(&root_scope),
            )
            .await?;

        // 3. 在嵌套子作用域 scope.child("tmp") 注册临时 Collect 订阅与贡献
        let mut collect_tmp_sub =
            SubscriptionSpec::new("test.cross.collect", format!("{}-collect-tmp", cfg.role));
        collect_tmp_sub.priority = cfg.tmp_collect_priority;
        let c_ct = Arc::clone(&counters);
        let role_ct = cfg.role.clone();
        ctx.ext()
            .subscribe_with_fn(collect_tmp_sub, Some(&child_scope), move |_req| {
                let c = Arc::clone(&c_ct);
                let role = role_ct.clone();
                async move {
                    c.collect_tmp_hits.fetch_add(1, Ordering::SeqCst);
                    Ok(HookOutcome {
                        context: vec![format!("collect:{role}:tmp").into_bytes()],
                        ..HookOutcome::default()
                    })
                }
            })
            .await?;

        ctx.ext()
            .contribute(
                "test.cross.ext",
                format!("contrib:{}:tmp", cfg.role).as_bytes(),
                Some(&child_scope),
            )
            .await?;

        Ok(Self {
            counters,
            root_scope: Mutex::new(Some(root_scope)),
            child_scope: Mutex::new(Some(child_scope)),
        })
    }

    async fn stop(&self) -> Result<()> {
        let _ = lock(&self.child_scope).take();
        let _ = lock(&self.root_scope).take();
        Ok(())
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        match call.method.as_str() {
            "stats" => {
                let last_arg = lock(&self.counters.last_gate_arg).clone();
                let text = format!(
                    "gate={};collect_root={};collect_tmp={};obs={};last_arg={};pid={}",
                    self.counters.gate_hits.load(Ordering::SeqCst),
                    self.counters.collect_root_hits.load(Ordering::SeqCst),
                    self.counters.collect_tmp_hits.load(Ordering::SeqCst),
                    self.counters.obs_hits.load(Ordering::SeqCst),
                    last_arg,
                    std::process::id(),
                );
                Ok(Reply::new(text, Codec::Raw))
            }
            "drop-child-scope" => {
                let dropped = lock(&self.child_scope).take().is_some();
                Ok(Reply::new(
                    if dropped {
                        "dropped"
                    } else {
                        "already-dropped"
                    },
                    Codec::Raw,
                ))
            }
            "sleep" => {
                let ms: u64 = std::str::from_utf8(&call.payload)
                    .map_err(|_| Error::invalid_argument("sleep 载荷必须是十进制毫秒数"))?
                    .trim()
                    .parse()
                    .map_err(|_| Error::invalid_argument("sleep 载荷必须是合法 u64 毫秒数"))?;
                self.counters.sleep_started.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(ms)).await;
                Ok(Reply::new("slept", Codec::Raw))
            }
            "sleep-started" => Ok(Reply::new(
                self.counters
                    .sleep_started
                    .load(Ordering::SeqCst)
                    .to_string(),
                Codec::Raw,
            )),
            other => Err(Error::invalid_argument(format!(
                "hook-probe 不支持方法 `{other}`"
            ))),
        }
    }
}
