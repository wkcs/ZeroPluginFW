//! 每个组件实例的 Store 数据：WASI、HTTP，以及池大小为 1 的忙闲标记。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use wasmtime::component::ResourceTable;
use wasmtime_wasi::{DirPerms, FilePerms, WasiCtx, WasiCtxView, WasiView};
use wasmtime_wasi_http::p2::{WasiHttpCtxView, WasiHttpView};
use wasmtime_wasi_http::WasiHttpCtx;
use zpf_abi::status;

use crate::bindings::zpf::guest::host::Host;
use crate::bindings::zpf::guest::types::{Error, Frame, Metadata, Reply};

/// 测试专用的阻塞门。guest 调用 `host.log` 且消息是 `hold` 时停在这里，
/// 直到这次调用被 `cancel` 或 `destroy` 取消。
pub struct HoldGate {
    entered: AtomicBool,
    exited: AtomicBool,
}

impl HoldGate {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            entered: AtomicBool::new(false),
            exited: AtomicBool::new(false),
        })
    }

    pub fn wait_entered(&self) {
        let start = std::time::Instant::now();
        while !self.entered.load(Ordering::SeqCst) {
            if start.elapsed() > Duration::from_secs(10) {
                panic!("guest 没有进入会阻塞的宿主导入");
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    pub fn has_exited(&self) -> bool {
        self.exited.load(Ordering::SeqCst)
    }

    fn mark_entered(&self) {
        self.entered.store(true, Ordering::SeqCst);
    }

    fn mark_exited(&self) {
        self.exited.store(true, Ordering::SeqCst);
    }
}

/// 实例的宿主状态。`busy` 与适配对象共享：池大小为 1，正在执行 guest 时没有第二份实例。
pub struct State {
    table: ResourceTable,
    wasi: WasiCtx,
    http: WasiHttpCtx,
    pub busy: Arc<AtomicBool>,
    /// `destroy` 置位后，阻塞中的宿主导入应当返回。
    shutdown: Arc<AtomicBool>,
    /// 当前 `invoke` 的取消标记。`cancel(call_id)` 置位这一份。
    call_stop: Arc<AtomicBool>,
    /// 测试专用。有它时，`log("hold")` 会停到这次调用被取消。
    block: Option<Arc<HoldGate>>,
}

impl State {
    pub fn new(
        preopen: &std::path::Path,
        busy: Arc<AtomicBool>,
        shutdown: Arc<AtomicBool>,
        block: Option<Arc<HoldGate>>,
    ) -> wasmtime::Result<Self> {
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
            shutdown,
            call_stop: Arc::new(AtomicBool::new(false)),
            block,
        })
    }

    /// 把这次 `invoke` 的取消标记装到宿主函数能看见的地方。
    pub(crate) fn bind_call_stop(&mut self, stop: Arc<AtomicBool>) {
        self.call_stop = stop;
    }

    fn call_stopped(&self) -> bool {
        self.shutdown.load(Ordering::SeqCst) || self.call_stop.load(Ordering::SeqCst)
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
        let _ = level;
        // 只有装了测试门、并且 guest 用约定的消息进来时才阻塞。
        // 生产路径上的 log 仍然立刻返回。
        let Some(gate) = self.block.clone() else {
            return;
        };
        if message != "hold" {
            return;
        }
        gate.mark_entered();
        loop {
            if self.call_stopped() {
                gate.mark_exited();
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}
