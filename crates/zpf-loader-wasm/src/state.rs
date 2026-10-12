//! 每个组件实例的 Store 数据：WASI、HTTP，以及池大小为 1 的忙闲标记。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use wasmtime::component::ResourceTable;
use wasmtime_wasi::{DirPerms, FilePerms, WasiCtx, WasiCtxView, WasiView};
use wasmtime_wasi_http::p2::{WasiHttpCtxView, WasiHttpView};
use wasmtime_wasi_http::WasiHttpCtx;
use zpf_abi::status;

use crate::bindings::zpf::guest::host::Host;
use crate::bindings::zpf::guest::types::{Error, Frame, Metadata, Reply};

/// 实例的宿主状态。`busy` 与适配对象共享：池大小为 1，正在执行 guest 时没有第二份实例。
pub struct State {
    table: ResourceTable,
    wasi: WasiCtx,
    http: WasiHttpCtx,
    pub busy: Arc<AtomicBool>,
}

impl State {
    pub fn new(preopen: &std::path::Path, busy: Arc<AtomicBool>) -> wasmtime::Result<Self> {
        let guest_path = preopen.to_str().ok_or_else(|| {
            wasmtime::Error::msg(format!("插件数据目录 {} 不是 UTF-8", preopen.display()))
        })?;
        let mut builder = WasiCtx::builder();
        builder.preopened_dir(preopen, guest_path, DirPerms::all(), FilePerms::all())?;
        Ok(Self {
            table: ResourceTable::new(),
            wasi: builder.build(),
            http: WasiHttpCtx::new(),
            busy,
        })
    }
}

impl WasiView for State {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

impl WasiHttpView for State {
    fn http(&mut self) -> WasiHttpCtxView<'_> {
        WasiHttpCtxView {
            ctx: &mut self.http,
            table: &mut self.table,
            hooks: Default::default(),
        }
    }
}

fn host_error(code: u32, message: impl Into<String>, retryable: bool) -> Error {
    Error {
        code,
        message: message.into(),
        details: None,
        retryable,
    }
}

fn not_wired() -> Error {
    host_error(status::INTERNAL, "宿主函数尚未接通", false)
}

/// 池里没有空闲实例。不排队，避免 guest 等自己而卡住。
fn no_free_instance() -> Error {
    host_error(status::UNAVAILABLE, "没有空闲实例", true)
}

impl Host for State {
    async fn register(
        &mut self,
        r#interface: String,
        attributes: Vec<(String, String)>,
    ) -> Result<u64, Error> {
        let _ = (r#interface, attributes);
        Err(not_wired())
    }

    async fn register_anonymous(&mut self, token: u64) -> Result<u64, Error> {
        let _ = token;
        Err(not_wired())
    }

    async fn unregister(&mut self, h: u64) -> Result<(), Error> {
        let _ = h;
        Err(not_wired())
    }

    async fn lookup_one(
        &mut self,
        interface_req: String,
        selector: Option<String>,
    ) -> Result<u64, Error> {
        let _ = (interface_req, selector);
        Err(not_wired())
    }

    async fn lookup_all(
        &mut self,
        interface_req: String,
        selector: Option<String>,
    ) -> Result<Vec<u64>, Error> {
        let _ = (interface_req, selector);
        Err(not_wired())
    }

    async fn release(&mut self, h: u64) {
        let _ = h;
    }

    async fn invoke(
        &mut self,
        target: u64,
        id: u64,
        method: String,
        payload: Vec<u8>,
        codec: crate::bindings::zpf::guest::types::Codec,
        handles: Vec<u64>,
        meta: Option<Metadata>,
    ) -> Result<Reply, Error> {
        let _ = (target, id, method, payload, codec, handles, meta);
        // 本实例正在执行 guest。池大小为 1，回到本插件的调用没有第二份实例。
        if self.busy.load(Ordering::SeqCst) {
            return Err(no_free_instance());
        }
        Err(not_wired())
    }

    async fn cancel(&mut self, id: u64) {
        let _ = id;
    }

    async fn stream_open(
        &mut self,
        target: u64,
        id: u64,
        method: String,
        payload: Vec<u8>,
        codec: crate::bindings::zpf::guest::types::Codec,
        meta: Option<Metadata>,
    ) -> Result<u64, Error> {
        let _ = (target, id, method, payload, codec, meta);
        Err(not_wired())
    }

    async fn stream_read(&mut self, sid: u64) -> Result<Frame, Error> {
        let _ = sid;
        Err(not_wired())
    }

    async fn stream_write(&mut self, sid: u64, f: Frame) -> Result<(), Error> {
        let _ = (sid, f);
        Err(not_wired())
    }

    async fn stream_cancel(&mut self, sid: u64) {
        let _ = sid;
    }

    async fn log(&mut self, level: u8, message: String) {
        let _ = (level, message);
    }
}
