//! 跨运行时 Wasm 组件 Hook 与层级 `EffectScope` 探针插件（`wasm32-wasip2` + `zpf-sdk-wasm`）。

#![deny(warnings)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use zpf_sdk::prelude::*;

#[derive(Default)]
struct WasmCounters {
    gate_hits: AtomicUsize,
    collect_root_hits: AtomicUsize,
    collect_tmp_hits: AtomicUsize,
    obs_hits: AtomicUsize,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub struct HookProbeWasmPlugin {
    counters: Arc<WasmCounters>,
    root_scope: Mutex<Option<ScopeHandle>>,
    child_scope: Mutex<Option<ScopeHandle>>,
}

#[zpf_sdk::async_trait]
impl Plugin for HookProbeWasmPlugin {
    async fn init(ctx: &HostContext) -> Result<Self> {
        let counters = Arc::new(WasmCounters::default());

        ctx.register("test.cross.probe/ctrl@1.0.0", &[("runtime", "wasm")])?;

        let root_scope = ctx.scope_root(Some("wasm-root")).await?;
        let child_scope = root_scope.child("tmp").await?;

        // 声明插件自有命名空间 Hook 点，供热卸载零残留验证
        let own_pt = HookPointSpec::new("test.probe.wasm.own", HookMode::Observe);
        ctx.ext().declare_point(&own_pt, Some(&root_scope)).await?;

        // 1. Gate 处理器（priority = 40，匹配 "all|blockme"，用于同时验证正常执行与被上游 js Deny 短路）
        let mut gate_sub = SubscriptionSpec::new("test.cross.gate", "wasm-gate");
        gate_sub.priority = 40;
        gate_sub.matcher = Some("all|blockme".into());
        let c_gate = Arc::clone(&counters);
        ctx.ext()
            .subscribe_with_fn(gate_sub, Some(&root_scope), move |_req| {
                let c = Arc::clone(&c_gate);
                async move {
                    c.gate_hits.fetch_add(1, Ordering::SeqCst);
                    Ok(HookOutcome {
                        decision: Some(DecisionOutcome {
                            kind: Decision::Allow,
                            reason: Some("wasm-ok".into()),
                        }),
                        context: vec![b"gate:wasm".to_vec()],
                        ..HookOutcome::default()
                    })
                }
            })
            .await?;

        // 2. 父作用域 Collect / Observe 与扩展贡献
        let mut collect_root = SubscriptionSpec::new("test.cross.collect", "wasm-collect-root");
        collect_root.priority = 40;
        let c_cr = Arc::clone(&counters);
        ctx.ext()
            .subscribe_with_fn(collect_root, Some(&root_scope), move |_req| {
                let c = Arc::clone(&c_cr);
                async move {
                    c.collect_root_hits.fetch_add(1, Ordering::SeqCst);
                    Ok(HookOutcome {
                        context: vec![b"collect:wasm:root".to_vec()],
                        ..HookOutcome::default()
                    })
                }
            })
            .await?;

        let mut obs_sub = SubscriptionSpec::new("test.cross.obs", "wasm-obs");
        obs_sub.priority = 40;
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
            .contribute("test.cross.ext", b"contrib:wasm:root", Some(&root_scope))
            .await?;

        // 3. 子作用域 scope.child("tmp") 临时 Collect 订阅与贡献
        let mut collect_tmp = SubscriptionSpec::new("test.cross.collect", "wasm-collect-tmp");
        collect_tmp.priority = 140;
        let c_ct = Arc::clone(&counters);
        ctx.ext()
            .subscribe_with_fn(collect_tmp, Some(&child_scope), move |_req| {
                let c = Arc::clone(&c_ct);
                async move {
                    c.collect_tmp_hits.fetch_add(1, Ordering::SeqCst);
                    Ok(HookOutcome {
                        context: vec![b"collect:wasm:tmp".to_vec()],
                        ..HookOutcome::default()
                    })
                }
            })
            .await?;

        ctx.ext()
            .contribute("test.cross.ext", b"contrib:wasm:tmp", Some(&child_scope))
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
                let text = format!(
                    "gate={};collect_root={};collect_tmp={};obs={};last_arg=;pid=0",
                    self.counters.gate_hits.load(Ordering::SeqCst),
                    self.counters.collect_root_hits.load(Ordering::SeqCst),
                    self.counters.collect_tmp_hits.load(Ordering::SeqCst),
                    self.counters.obs_hits.load(Ordering::SeqCst),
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
            other => Err(Error::invalid_argument(format!(
                "hook-probe-wasm 不支持方法 `{other}`"
            ))),
        }
    }
}

export_wasm_plugin!(HookProbeWasmPlugin);
