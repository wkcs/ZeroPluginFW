//! 每个组件实例的 Store 数据：WASI、HTTP，以及池大小为 1 的忙闲标记。

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use wasmtime::component::ResourceTable;
use wasmtime_wasi::{WasiCtx, WasiCtxView, WasiView};
use wasmtime_wasi_http::p2::{WasiHttpCtxView, WasiHttpView};
use wasmtime_wasi_http::WasiHttpCtx;

use crate::streams::StreamHub;
use crate::wasi_policy::PolicyHttpView;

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

/// 当前入站调用向出站调用传播的上下文（对齐 `zpf-sdk` 的 `CallScope`）。
#[derive(Clone, Default)]
pub(crate) struct InboundScope {
    /// 入站 `ZCall.origin` 的原始字节，出站时原样回传给内核追加本跳
    pub(crate) origin_raw: Vec<u8>,
    pub(crate) traceparent: Option<String>,
    pub(crate) deadline: Option<tokio::time::Instant>,
}

/// 出站宿主调用在途计数守卫，供无 `plugin_id` 的假内核单测判定自调用重入。
pub(crate) struct OutboundInflightGuard(Arc<AtomicUsize>);

impl Drop for OutboundInflightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// 实例的宿主状态：WASI、HTTP，以及这次调用的取消标记与传播上下文。
pub struct State {
    table: ResourceTable,
    wasi: WasiCtx,
    http: WasiHttpCtx,
    allowed_net: Arc<BTreeSet<String>>,
    /// `destroy` 置位后，阻塞中的宿主导入应当返回。
    shutdown: Arc<AtomicBool>,
    /// 当前 guest 入口的取消标记。入口结束就换掉，不能留到下一次。
    call_stop: Arc<AtomicBool>,
    /// 当前入站调用的传播作用域。非调用入口（init/start/stop）或离开入口后为空。
    inbound_scope: InboundScope,
    /// 当前正在等待内核完成的出站调用数（`invoke` / `stream_open`）。
    outbound_inflight: Arc<AtomicUsize>,
    /// 测试专用。有它时，`log("hold")` 会停到这次调用被取消。
    block: Option<Arc<HoldGate>>,
    host: HostSlot,
    /// 与 `Adapter` 共享。帧和额度不经过 `Store` 锁，避免读流时把自己卡住。
    streams: Arc<StreamHub>,
}

impl State {
    pub fn new(
        wasi: WasiCtx,
        allowed_net: Arc<BTreeSet<String>>,
        shutdown: Arc<AtomicBool>,
        outbound_inflight: Arc<AtomicUsize>,
        block: Option<Arc<HoldGate>>,
        host: HostSlot,
        streams: Arc<StreamHub>,
    ) -> Self {
        Self {
            table: ResourceTable::new(),
            wasi,
            http: WasiHttpCtx::new(),
            allowed_net,
            shutdown,
            call_stop: Arc::new(AtomicBool::new(false)),
            inbound_scope: InboundScope::default(),
            outbound_inflight,
            block,
            host,
            streams,
        }
    }

    pub(crate) fn denied_http(&mut self) -> PolicyHttpView<'_> {
        PolicyHttpView {
            inner: WasiHttpCtxView {
                ctx: &mut self.http,
                table: &mut self.table,
                hooks: Default::default(),
            },
            allowed_net: None,
        }
    }

    pub(crate) fn filtered_http(&mut self) -> PolicyHttpView<'_> {
        PolicyHttpView {
            inner: WasiHttpCtxView {
                ctx: &mut self.http,
                table: &mut self.table,
                hooks: Default::default(),
            },
            allowed_net: Some(&self.allowed_net),
        }
    }

    pub(crate) fn http_request_options_count(&mut self) -> usize {
        use wasmtime_wasi_http::p2::types::HostRequestOptions;
        self.table
            .iter_mut()
            .filter(|entry| (**entry).is::<HostRequestOptions>())
            .count()
    }

    pub(crate) fn stream_hub(&self) -> Arc<StreamHub> {
        Arc::clone(&self.streams)
    }

    /// 装上这次入口的取消标记与入站传播上下文。
    pub(crate) fn bind_entry(&mut self, stop: Arc<AtomicBool>, scope: InboundScope) {
        self.call_stop = stop;
        self.inbound_scope = scope;
    }

    /// 入口结束。丢掉这次的标记与入站上下文，避免串到下一次入口。
    pub(crate) fn unbind_entry(&mut self) {
        self.call_stop = Arc::new(AtomicBool::new(false));
        self.inbound_scope = InboundScope::default();
    }

    pub(crate) fn inbound_scope(&self) -> &InboundScope {
        &self.inbound_scope
    }

    pub(crate) fn enter_outbound(&self) -> OutboundInflightGuard {
        self.outbound_inflight.fetch_add(1, Ordering::SeqCst);
        OutboundInflightGuard(Arc::clone(&self.outbound_inflight))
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
