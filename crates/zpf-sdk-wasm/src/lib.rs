//! `zpf` Wasm 组件（`zpf:guest@1`）插件侧 SDK。
//!
//! 公开类型与模块路径同 [`zpf-sdk`] 100% 对齐。Wasm 组件 crate 在 `Cargo.toml` 中通过包别名：
//!
//! ```toml
//! [dependencies]
//! zpf-codec = { path = "...", default-features = false }
//! zpf-sdk = { package = "zpf-sdk-wasm", path = "..." }
//! ```
//!
//! 即可**零改动**编译运行 `zpf bindgen --lang rust` 生成的强类型客户端、服务端 trait 与资源对象代码，
//! 并通过 [`export_wasm_plugin!`] 一行导出 `world zpf-plugin` 所需的全部入口。

pub mod backend;
#[cfg(feature = "contract")]
pub mod contract;
mod error;
pub mod guest;
mod host;
mod plugin;
pub mod runtime;
mod stream;
mod types;

pub use async_trait::async_trait;
pub use error::{Error, ErrorCode, Result};
pub use host::HostContext;
pub use plugin::Plugin;
pub use stream::{StreamEnd, StreamReceiver, StreamSender};
pub use types::{
    Arg, BindMode, Call, Codec, Frame, Handle, InvokeOpts, LogLevel, Metadata, OriginEntry, Reply,
    ServiceRef,
};
pub use zpf_abi as abi;

/// 常用类型集合，`use zpf_sdk::prelude::*;` 即可。
pub mod prelude {
    pub use crate::{
        export_wasm_plugin, Arg, BindMode, Call, Codec, Error, ErrorCode, Frame, Handle,
        HostContext, InvokeOpts, LogLevel, Metadata, OriginEntry, Plugin, Reply, Result,
        ServiceRef, StreamEnd, StreamReceiver, StreamSender,
    };
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use bytes::Bytes;

    use super::*;
    use crate::backend::{GuestBackend, WireOutMeta, WireReply};

    struct MockBackend {
        released: Mutex<Vec<u64>>,
        next_anon: AtomicUsize,
    }

    impl Default for MockBackend {
        fn default() -> Self {
            Self {
                released: Mutex::new(Vec::new()),
                next_anon: AtomicUsize::new(100),
            }
        }
    }

    impl GuestBackend for MockBackend {
        fn register(&self, _interface: &str, _attrs: &[(&str, &str)]) -> Result<u64> {
            Ok(1)
        }
        fn register_anonymous(&self, _token: u64) -> Result<u64> {
            Ok(self.next_anon.fetch_add(1, Ordering::SeqCst) as u64)
        }
        fn unregister(&self, _h: u64) -> Result<()> {
            Ok(())
        }
        fn lookup_one(&self, _interface_req: &str, _selector: Option<&str>) -> Result<u64> {
            Ok(42)
        }
        fn lookup_all(&self, _interface_req: &str, _selector: Option<&str>) -> Result<Vec<u64>> {
            Ok(vec![42])
        }
        fn release(&self, h: u64) {
            self.released.lock().unwrap().push(h);
        }
        fn invoke(
            &self,
            _target: u64,
            _call_id: u64,
            method: &str,
            payload: &[u8],
            codec: Codec,
            _handles: &[u64],
            _meta: Option<&WireOutMeta>,
        ) -> Result<WireReply> {
            if method == "echo" {
                Ok(WireReply {
                    payload: Bytes::copy_from_slice(payload),
                    codec,
                    handles: Vec::new(),
                })
            } else {
                Err(Error::not_found("unknown"))
            }
        }
        fn cancel(&self, _call_id: u64) {}
        fn stream_open(
            &self,
            _target: u64,
            _call_id: u64,
            _method: &str,
            _payload: &[u8],
            _codec: Codec,
            _meta: Option<&WireOutMeta>,
        ) -> Result<u64> {
            Ok(1)
        }
        fn stream_read(&self, _sid: u64) -> Result<Frame> {
            Ok(Frame::End)
        }
        fn stream_write(&self, _sid: u64, _frame: &Frame) -> Result<()> {
            Ok(())
        }
        fn stream_cancel(&self, _sid: u64) {}
        fn log(&self, _level: LogLevel, _message: &str) {}
    }

    #[test]
    fn host_unit_test_invoke_handle_drop_and_local_loopback_stream() {
        let mock = Arc::new(MockBackend::default());
        let ctx =
            HostContext::with_backend(mock.clone(), "demo.wasm", Bytes::from_static(b"a = 1"));
        assert_eq!(ctx.plugin_id(), "demo.wasm");
        assert_eq!(ctx.config().as_ref(), b"a = 1");

        runtime::block_on(async {
            let svc = ctx
                .lookup_one("demo.calc/api@^1", "", BindMode::Sticky)
                .unwrap();
            let rep = ctx
                .invoke(
                    svc,
                    "echo",
                    Bytes::from_static(b"hello"),
                    Codec::Raw,
                    InvokeOpts::default(),
                )
                .await
                .unwrap();
            assert_eq!(rep.payload.as_ref(), b"hello");

            let anon = ctx.register_anonymous(7).unwrap();
            let hid = anon.id();
            drop(anon);
            assert_eq!(mock.released.lock().unwrap().as_slice(), &[hid]);

            // 验证单线程协作式执行器推进 spawn_local + 进程内回路流
            let (tx, mut rx) = contract::in_process::<u32>("nums");
            contract::spawn_local(async move {
                tx.send(&10).await.unwrap();
                tx.send(&20).await.unwrap();
            });
            assert_eq!(rx.recv().await.unwrap().unwrap(), 10);
            assert_eq!(rx.recv().await.unwrap().unwrap(), 20);
            assert!(rx.recv().await.is_none());
        });
    }
}
