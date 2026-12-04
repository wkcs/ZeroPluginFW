//! 使用 `zpf-sdk-wasm`（别名 `zpf_sdk`）+ `zpf-bindgen` 强类型绑定编写的真实 `wasm32-wasip2` 组件插件。

#![deny(warnings)]

use std::sync::atomic::{AtomicI64, AtomicU32, Ordering};
use std::sync::Arc;

use zpf_sdk::contract::{TypedReceiver, TypedSender};
use zpf_sdk::prelude::*;

pub mod bindings {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

use bindings::demo_calc::api::{
    register_attributes, serve_api, Api, ApiServer, Counter, CounterResource, Op, INTERFACE,
};
use bindings::demo_calc::peer::PeerClient;

static RELEASED_COUNT: AtomicU32 = AtomicU32::new(0);
static SAVED_OFFSET: AtomicI64 = AtomicI64::new(0);

struct LiveCounter {
    val: AtomicI64,
}

impl Drop for LiveCounter {
    fn drop(&mut self) {
        RELEASED_COUNT.fetch_add(1, Ordering::SeqCst);
    }
}

#[zpf_sdk::async_trait]
impl CounterResource for LiveCounter {
    async fn add(&self, delta: i64) -> Result<i64> {
        let prev = self.val.fetch_add(delta, Ordering::SeqCst);
        Ok(prev + delta)
    }

    async fn read(&self) -> Result<i64> {
        Ok(self.val.load(Ordering::SeqCst))
    }
}

struct CalcService {
    ctx: HostContext,
}

#[zpf_sdk::async_trait]
impl Api for CalcService {
    async fn counter_new(&self, initial: i64) -> Result<Counter> {
        Ok(Counter::local(LiveCounter {
            val: AtomicI64::new(initial + SAVED_OFFSET.load(Ordering::SeqCst)),
        }))
    }

    async fn eval(&self, expr: Op) -> Result<Op> {
        Ok(match expr {
            Op::Add((a, b)) => Op::Add((a + b, 0)),
            Op::Mul((a, b)) => Op::Mul((a * b, 1)),
            // 开放变体未知分支原样透传（ADR-015）
            Op::Unknown(raw) => Op::Unknown(raw),
        })
    }

    async fn relay_double(&self, x: i64) -> Result<i64> {
        let client = PeerClient::lookup(&self.ctx, None)?;
        client.double_val(x, InvokeOpts::default()).await
    }

    async fn released_counters(&self) -> Result<u32> {
        Ok(RELEASED_COUNT.load(Ordering::SeqCst))
    }

    async fn consume_counter(&self, c: Counter) -> Result<i64> {
        drop(c);
        Ok(777)
    }

    async fn range_stream(&self, start: i64, count: u32, out: TypedSender<i64>) -> Result<()> {
        for i in 0..i64::from(count) {
            out.send(&(start + i)).await?;
        }
        Ok(())
    }

    async fn checked_countdown(
        &self,
        start_from: i64,
        out: TypedSender<i64>,
    ) -> Result<std::result::Result<(), String>> {
        if start_from < 0 {
            return Ok(Err("起点不能为负数".to_string()));
        }
        let mut cur = start_from;
        while cur >= 0 {
            out.send(&cur).await?;
            cur -= 1;
        }
        Ok(Ok(()))
    }

    async fn running_sum(
        &self,
        seed: i64,
        mut input: TypedReceiver<i64>,
        out: TypedSender<i64>,
    ) -> Result<()> {
        let mut acc = seed;
        while let Some(item) = input.recv().await {
            acc += item?;
            out.send(&acc).await?;
        }
        Ok(())
    }
}

pub struct CalcWasmPlugin {
    server: Arc<ApiServer<CalcService>>,
}

#[zpf_sdk::async_trait]
impl Plugin for CalcWasmPlugin {
    async fn init(ctx: &HostContext) -> Result<Self> {
        let attrs = register_attributes();
        let attr_refs: Vec<(&str, &str)> = attrs.iter().map(|&(k, v)| (k, v)).collect();
        ctx.register(INTERFACE, &attr_refs)?;
        let server = serve_api(
            ctx,
            CalcService {
                ctx: ctx.clone(),
            },
        );
        Ok(Self {
            server: Arc::new(server),
        })
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        self.server.dispatch(call).await
    }

    async fn open_stream(&self, call: Call, end: StreamEnd) -> Result<()> {
        self.server.dispatch_stream(call, end).await
    }

    fn export_state(&self) -> Result<Vec<u8>> {
        Ok(SAVED_OFFSET.load(Ordering::SeqCst).to_le_bytes().to_vec())
    }

    fn import_state(&self, state: &[u8]) -> Result<()> {
        if let Ok(bytes) = <[u8; 8]>::try_from(state) {
            SAVED_OFFSET.store(i64::from_le_bytes(bytes), Ordering::SeqCst);
        }
        Ok(())
    }
}

export_wasm_plugin!(CalcWasmPlugin);
