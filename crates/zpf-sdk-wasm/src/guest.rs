//! `zpf:guest@1`（`world zpf-plugin`）导出桥接与 [`export_wasm_plugin!`] 宏。

use crate::error::Result;
use crate::host::HostContext;
use crate::plugin::Plugin;
use crate::runtime::{block_on, drain_local_tasks};
use crate::stream::StreamEnd;
use crate::types::{Call, Reply};

/// 类型擦除后的 Wasm 插件实例接口，由 [`instantiate_plugin`] 包装。
pub trait ErasedWasmPlugin: Send + Sync + 'static {
    fn start(&self) -> Result<()>;
    fn stop(&self) -> Result<()>;
    fn invoke(&self, call: Call) -> Result<Reply>;
    fn open_stream(&self, call: Call, end: StreamEnd) -> Result<()>;
    fn export_state(&self) -> Result<Vec<u8>>;
    fn import_state(&self, state: &[u8]) -> Result<()>;
}

struct PluginBox<P> {
    ctx: HostContext,
    plugin: P,
}

impl<P: Plugin> ErasedWasmPlugin for PluginBox<P> {
    fn start(&self) -> Result<()> {
        let res = block_on(self.plugin.start());
        drain_local_tasks();
        res
    }

    fn stop(&self) -> Result<()> {
        let res = block_on(self.plugin.stop());
        drain_local_tasks();
        res
    }

    fn invoke(&self, call: Call) -> Result<Reply> {
        let res = block_on(async {
            if call.method == crate::ext::HOOK_HANDLE_METHOD && call.object_id == 0 {
                if let Some(reply) = self.ctx.try_dispatch_hook(&call).await? {
                    return Ok(reply);
                }
            }
            self.plugin.invoke(call).await
        });
        drain_local_tasks();
        res
    }

    fn open_stream(&self, call: Call, end: StreamEnd) -> Result<()> {
        let res = block_on(self.plugin.open_stream(call, end));
        drain_local_tasks();
        res
    }

    fn export_state(&self) -> Result<Vec<u8>> {
        self.plugin.export_state()
    }

    fn import_state(&self, state: &[u8]) -> Result<()> {
        self.plugin.import_state(state)
    }
}

/// 实例化用户 [`Plugin`] 并包装为 [`ErasedWasmPlugin`]。
pub fn instantiate_plugin<P: Plugin>(ctx: &HostContext) -> Result<Box<dyn ErasedWasmPlugin>> {
    let plugin = block_on(P::init(ctx))?;
    drain_local_tasks();
    Ok(Box::new(PluginBox {
        ctx: ctx.clone(),
        plugin,
    }))
}

#[cfg(target_arch = "wasm32")]
struct InstanceHolder {
    ctx: HostContext,
    plugin: Box<dyn ErasedWasmPlugin>,
}

#[cfg(target_arch = "wasm32")]
static INSTANCE: std::sync::OnceLock<InstanceHolder> = std::sync::OnceLock::new();

#[cfg(target_arch = "wasm32")]
pub(crate) mod wit {
    wit_bindgen::generate!({
        path: "../zpf-loader-wasm/wit",
        world: "zpf-plugin",
        generate_all,
    });

    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use bytes::Bytes;
    use zpf_abi::handle::BORROW_FLAG;

    use super::{ErasedWasmPlugin, InstanceHolder, INSTANCE};
    use crate::backend::wasm_imp::{from_wit_codec, to_wit_codec, to_wit_error, WasmHostBackend};
    use crate::error::Error;
    use crate::host::{push_inbound_scope, HostContext, InboundCallScope};
    use crate::stream::provider_stream_end;
    use crate::types::{Call, Handle, Metadata, OriginEntry};

    extern "Rust" {
        fn __zpf_wasm_create_plugin(
            ctx: &HostContext,
        ) -> crate::error::Result<Box<dyn ErasedWasmPlugin>>;
    }

    struct GuestBridge;

    fn instance() -> Result<&'static InstanceHolder, zpf::guest::types::Error> {
        INSTANCE
            .get()
            .ok_or_else(|| to_wit_error(&Error::unavailable("Wasm 插件尚未完成 init")))
    }

    fn convert_inbound_call(
        holder: &InstanceHolder,
        wcall: zpf::guest::types::Call,
    ) -> (Call, InboundCallScope) {
        let raw_origin = wcall.meta.origin;
        let mut parsed_origin = Vec::new();
        for chunk in raw_origin.chunks_exact(3) {
            parsed_origin.push(OriginEntry {
                name: chunk[0].clone(),
                version: chunk[1].clone(),
                publisher: chunk[2].clone(),
            });
        }
        let deadline = wcall
            .meta
            .deadline_ms
            .filter(|&ms| ms > 0 && ms != zpf_abi::DEADLINE_NONE)
            .and_then(|ms| Instant::now().checked_add(Duration::from_millis(ms)));
        let scope = InboundCallScope {
            origin: raw_origin,
            traceparent: wcall.meta.traceparent.clone(),
            deadline,
        };
        let mut headers = BTreeMap::new();
        for (k, v) in wcall.meta.headers {
            headers.insert(k, v);
        }
        let handles = wcall
            .handles
            .into_iter()
            .map(|id| Handle::adopt(Arc::clone(&holder.ctx.inner), id & !BORROW_FLAG))
            .collect();
        let call = Call {
            method: wcall.method,
            payload: Bytes::from(wcall.payload),
            codec: from_wit_codec(wcall.codec),
            meta: Metadata {
                caller: (!wcall.meta.caller.is_empty()).then_some(wcall.meta.caller),
                origin: parsed_origin,
                traceparent: wcall.meta.traceparent,
                deadline,
                headers,
            },
            handles,
            object_id: wcall.object_id,
        };
        (call, scope)
    }

    impl exports::zpf::guest::plugin::Guest for GuestBridge {
        fn init(config: Vec<u8>) -> Result<(), zpf::guest::types::Error> {
            let ctx = HostContext::with_backend(Arc::new(WasmHostBackend), "wasm-guest", config);
            // SAFETY: 由用户 crate 中的 `export_wasm_plugin!` 宏生成的同签名 Rust 符号。
            let plugin = unsafe { __zpf_wasm_create_plugin(&ctx) }.map_err(|e| to_wit_error(&e))?;
            let _ = INSTANCE.set(InstanceHolder { ctx, plugin });
            Ok(())
        }

        fn start() -> Result<(), zpf::guest::types::Error> {
            instance()?.plugin.start().map_err(|e| to_wit_error(&e))
        }

        fn stop() -> Result<(), zpf::guest::types::Error> {
            let holder = instance()?;
            let res = holder.plugin.stop().map_err(|e| to_wit_error(&e));
            holder.ctx.inner.mark_closed();
            res
        }

        fn handle_invoke(
            c: zpf::guest::types::Call,
        ) -> Result<zpf::guest::types::Reply, zpf::guest::types::Error> {
            let holder = instance()?;
            let (call, scope) = convert_inbound_call(holder, c);
            let _guard = push_inbound_scope(scope);
            let reply = holder.plugin.invoke(call).map_err(|e| to_wit_error(&e))?;
            let handles = reply.handles.into_iter().map(Handle::into_wire).collect();
            Ok(zpf::guest::types::Reply {
                payload: reply.payload.to_vec(),
                codec: to_wit_codec(reply.codec),
                handles,
            })
        }

        fn handle_stream(
            c: zpf::guest::types::Call,
            sid: u64,
        ) -> Result<(), zpf::guest::types::Error> {
            let holder = instance()?;
            let (call, scope) = convert_inbound_call(holder, c);
            let _guard = push_inbound_scope(scope);
            let end = provider_stream_end(Arc::clone(&holder.ctx.inner), sid);
            holder
                .plugin
                .open_stream(call, end)
                .map_err(|e| to_wit_error(&e))
        }

        fn export_state() -> Result<Vec<u8>, zpf::guest::types::Error> {
            instance()?
                .plugin
                .export_state()
                .map_err(|e| to_wit_error(&e))
        }

        fn import_state(state: Vec<u8>) -> Result<(), zpf::guest::types::Error> {
            instance()?
                .plugin
                .import_state(&state)
                .map_err(|e| to_wit_error(&e))
        }
    }

    export!(GuestBridge);
}

/// 强制链接器将 `zpf:guest@1` 组件导出段拉入最终 `cdylib`。
#[inline(never)]
pub fn force_link_exports() {
    #[cfg(target_arch = "wasm32")]
    std::hint::black_box(&INSTANCE as *const _ as usize);
}

/// 在 Wasm 组件 crate 中导出 [`Plugin`] 实现，完成 `zpf:guest@1` 七个生命周期与调用入口绑定。
#[macro_export]
macro_rules! export_wasm_plugin {
    ($plugin_ty:ty) => {
        #[no_mangle]
        pub extern "Rust" fn __zpf_wasm_create_plugin(
            ctx: &$crate::HostContext,
        ) -> $crate::Result<::std::boxed::Box<dyn $crate::guest::ErasedWasmPlugin>> {
            $crate::guest::force_link_exports();
            $crate::guest::instantiate_plugin::<$plugin_ty>(ctx)
        }
    };
}
