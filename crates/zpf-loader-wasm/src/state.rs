//! 每个组件实例的 Store 数据：WASI、HTTP，以及池大小为 1 的忙闲标记。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use wasmtime::component::ResourceTable;
use wasmtime_wasi::{DirPerms, FilePerms, WasiCtx, WasiCtxView, WasiView};
use wasmtime_wasi_http::p2::{WasiHttpCtxView, WasiHttpView};
use wasmtime_wasi_http::WasiHttpCtx;

use crate::streams::StreamHub;

/// 测试专用的阻塞门。guest 调用 `host.log` 且消息是 `hold` 时停在这里，
/// 直到这次调用被 `cancel` 或 `destroy` 取消，或测试调用 [`HoldGate::release`]。
pub struct HoldGate {
    entered: AtomicBool,
    exited: AtomicBool,
    released: AtomicBool,
}

impl HoldGate {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            entered: AtomicBool::new(false),
            exited: AtomicBool::new(false),
            released: AtomicBool::new(false),
        })
    }

    /// 让停在 `hold` 上的 guest 继续执行，不把这次调用标成取消。
    pub fn release(&self) {
        self.released.store(true, Ordering::SeqCst);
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

/// `ZHostApi` 指针。裸指针本身不是 `Send`，包一层才能放进 wasmtime 的 `Store`。
///
/// # Safety
///
/// 指针在实例存活期间有效，指向的函数表可跨线程调用（`ZHostApi: Sync`）。
/// 空指针表示这只组件没有宿主。
#[derive(Clone, Copy)]
pub(crate) struct HostSlot(*const zpf_abi::ZHostApi);

// SAFETY: 见结构体注释。移动指针不解引用。
unsafe impl Send for HostSlot {}
// SAFETY: 同上。并发读取由宿主函数表自己保证。
unsafe impl Sync for HostSlot {}

impl HostSlot {
    pub(crate) fn new(api: *const zpf_abi::ZHostApi) -> Self {
        Self(api)
    }

    pub(crate) fn get(&self) -> *const zpf_abi::ZHostApi {
        self.0
    }
}

/// 实例的宿主状态：WASI、HTTP，以及这次调用的取消标记。
pub struct State {
    table: ResourceTable,
    wasi: WasiCtx,
    http: WasiHttpCtx,
    /// `destroy` 置位后，阻塞中的宿主导入应当返回。
    shutdown: Arc<AtomicBool>,
    /// 当前 guest 入口的取消标记。入口结束就换掉，不能留到下一次。
    call_stop: Arc<AtomicBool>,
    /// 测试专用。有它时，`log("hold")` 会停到这次调用被取消。
    block: Option<Arc<HoldGate>>,
    host: HostSlot,
    /// 与 `Adapter` 共享。帧和额度不经过 `Store` 锁，避免读流时把自己卡住。
    streams: Arc<StreamHub>,
}

impl State {
    pub fn new(
        preopen: &std::path::Path,
        shutdown: Arc<AtomicBool>,
        block: Option<Arc<HoldGate>>,
        host: HostSlot,
        streams: Arc<StreamHub>,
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
            shutdown,
            call_stop: Arc::new(AtomicBool::new(false)),
            block,
            host,
            streams,
        })
    }

    pub(crate) fn stream_hub(&self) -> Arc<StreamHub> {
        Arc::clone(&self.streams)
    }

    /// 装上这次入口的取消标记。`invoke` 用这次调用的标记，其它入口用一份新的。
    pub(crate) fn bind_call_stop(&mut self, stop: Arc<AtomicBool>) {
        self.call_stop = stop;
    }

    /// 入口结束。丢掉这次的标记，换一份未置位的，避免取消串到下一次入口。
    pub(crate) fn unbind_call_stop(&mut self) {
        self.call_stop = Arc::new(AtomicBool::new(false));
    }

    pub(crate) fn call_stopped(&self) -> bool {
        self.shutdown.load(Ordering::SeqCst) || self.call_stop.load(Ordering::SeqCst)
    }

    pub(crate) fn shutdown_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.shutdown)
    }

    pub(crate) fn call_stop_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.call_stop)
    }

    pub(crate) fn host_api(&self) -> *const zpf_abi::ZHostApi {
        self.host.get()
    }

    /// 测试门：`log("hold")` 停到这次调用被取消，或测试放开这道门。没有测试门时立刻返回。
    pub(crate) async fn block_if_hold(&mut self, message: &str) {
        let Some(gate) = self.block.clone() else {
            return;
        };
        if message != "hold" {
            return;
        }
        gate.mark_entered();
        loop {
            if self.call_stopped() || gate.released.load(Ordering::SeqCst) {
                gate.mark_exited();
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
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
