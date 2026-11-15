//! 虚表级集成测试封装：`TestInstance` 与 `CallCanceller`。

use std::ffi::c_void;
use std::path::Path;
use std::sync::Arc;

use zpf_abi::{
    codec, frame_kind, status, ZBytes, ZCall, ZCompletion, ZFrame, ZHostApi, ZResult, ZStreamParams,
};

use crate::adapter::{clone_adapter, Adapter, INSTANCE_VTABLE};
use crate::pool::LifecyclePolicy;
use crate::state::{HoldGate, HostSlot};
use crate::wire::{copy_bytes, GuestFail, GuestOutcome, OpenError, RawInbound};

/// 虚表上的实例，给装入测试调用 `invoke` / `cancel` / `destroy`。
///
/// `this` 与内核拿到的一样，是 `Arc::into_raw` 的指针。
#[doc(hidden)]
pub struct TestInstance {
    this: *mut c_void,
}

// SAFETY: `this` 指向 `Arc<Adapter>`，`Adapter` 是 `Send + Sync`。共享方法只并发进入线程安全的虚表或克隆 `Arc`，`destroy` 需要独占所有权。
unsafe impl Send for TestInstance {}
// SAFETY: 同上。`&TestInstance` 在 `destroy` 前可安全跨线程共享并发调用。
unsafe impl Sync for TestInstance {}

/// 测试用的取消器。`this` 在 `destroy` 之前可从宿主回调线程调用。
#[doc(hidden)]
pub struct CallCanceller {
    this: *mut c_void,
}

// SAFETY: 与 `TestInstance` 相同，只复制指针。`cancel` 在销毁前可跨线程调用。
unsafe impl Send for CallCanceller {}
// SAFETY: 同上。并发 `cancel` 只置位原子标记。
unsafe impl Sync for CallCanceller {}

impl CallCanceller {
    pub fn cancel(&self, call_id: u64) {
        if self.this.is_null() {
            return;
        }
        // SAFETY: `this` 来自仍活着的 `TestInstance`，`destroy` 还没调用。
        unsafe { (INSTANCE_VTABLE.cancel)(self.this, call_id) };
    }
}

impl TestInstance {
    pub async fn open(
        path: &Path,
        permissions: &[u8],
        hold: Option<Arc<HoldGate>>,
        host: Option<&ZHostApi>,
    ) -> Result<Self, String> {
        Self::open_with_options(path, permissions, &[], 0, hold, host)
            .await
            .map_err(|err| err.message)
    }

    pub async fn open_with_options(
        path: &Path,
        permissions: &[u8],
        options: &[u8],
        upgrade: u8,
        hold: Option<Arc<HoldGate>>,
        host: Option<&ZHostApi>,
    ) -> Result<Self, OpenError> {
        let default = LifecyclePolicy::default();
        Self::open_with_lifecycle(
            path,
            permissions,
            options,
            upgrade,
            default.restart,
            default.max_restarts,
            hold,
            host,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn open_with_lifecycle(
        path: &Path,
        permissions: &[u8],
        options: &[u8],
        upgrade: u8,
        restart: u8,
        max_restarts: u32,
        hold: Option<Arc<HoldGate>>,
        host: Option<&ZHostApi>,
    ) -> Result<Self, OpenError> {
        let host = HostSlot::new(host.map(std::ptr::from_ref).unwrap_or(std::ptr::null()));
        let lifecycle = LifecyclePolicy {
            upgrade,
            restart,
            max_restarts,
        };
        let adapter = Adapter::open_request(
            crate::load::engine(),
            path,
            permissions,
            options,
            lifecycle,
            hold,
            host,
        )
        .await?;
        Ok(Self {
            this: Arc::into_raw(Arc::new(adapter)).cast_mut().cast(),
        })
    }

    pub fn begin_init(&self) -> std::sync::mpsc::Receiver<u32> {
        self.begin_init_with(&[])
    }

    pub fn begin_init_with(&self, config: &[u8]) -> std::sync::mpsc::Receiver<u32> {
        let (tx, rx) = std::sync::mpsc::channel();
        let done = ZCompletion {
            ctx: Box::into_raw(Box::new(tx)).cast(),
            complete: complete_status,
        };
        // SAFETY: `this` 仍由本对象持有，`destroy` 还没调用。
        unsafe { (INSTANCE_VTABLE.init)(self.this, owned_zbytes(config), done) };
        rx
    }

    pub fn begin_start(&self) -> std::sync::mpsc::Receiver<u32> {
        let (tx, rx) = std::sync::mpsc::channel();
        let done = ZCompletion {
            ctx: Box::into_raw(Box::new(tx)).cast(),
            complete: complete_status,
        };
        // SAFETY: `this` 仍由本对象持有，`destroy` 还没调用。
        unsafe { (INSTANCE_VTABLE.start)(self.this, done) };
        rx
    }

    pub fn begin_stop(&self) -> std::sync::mpsc::Receiver<u32> {
        let (tx, rx) = std::sync::mpsc::channel();
        let done = ZCompletion {
            ctx: Box::into_raw(Box::new(tx)).cast(),
            complete: complete_status,
        };
        // SAFETY: `this` 仍由本对象持有，`destroy` 还没调用。
        unsafe { (INSTANCE_VTABLE.stop)(self.this, done) };
        rx
    }

    /// 发起一次方法名为 `hold` 的调用。guest 会进入阻塞的 `host.log`。
    pub fn begin_hold(&self, call_id: u64, payload: &[u8]) -> std::sync::mpsc::Receiver<u32> {
        self.begin_call(call_id, "hold", payload)
    }

    pub fn begin_call(
        &self,
        call_id: u64,
        method: &str,
        payload: &[u8],
    ) -> std::sync::mpsc::Receiver<u32> {
        let (tx, rx) = std::sync::mpsc::channel();
        let done = ZCompletion {
            ctx: Box::into_raw(Box::new(tx)).cast(),
            complete: complete_status,
        };
        let call = ZCall {
            call_id,
            method: owned_zbytes(method.as_bytes()),
            payload: owned_zbytes(payload),
            codec: codec::RAW,
            _pad: [0; 7],
            caller: ZBytes::EMPTY,
            origin: ZBytes::EMPTY,
            traceparent: ZBytes::EMPTY,
            headers: ZBytes::EMPTY,
            handles: ZBytes::EMPTY,
            deadline_ms: 0,
            object_id: 0,
        };
        // SAFETY: `this` 仍由本对象持有，`destroy` 还没调用。
        unsafe { (INSTANCE_VTABLE.invoke)(self.this, call, done) };
        rx
    }

    /// 用调用方准备好的 ABI 字节发起入站调用，完成时带回载荷与句柄。
    pub fn invoke_raw(&self, inbound: RawInbound) -> std::sync::mpsc::Receiver<GuestOutcome> {
        let (tx, rx) = std::sync::mpsc::channel();
        let done = ZCompletion {
            ctx: Box::into_raw(Box::new(tx)).cast(),
            complete: complete_outcome,
        };
        let call = ZCall {
            call_id: inbound.call_id,
            method: owned_zbytes(inbound.method.as_bytes()),
            payload: owned_zbytes(&inbound.payload),
            codec: inbound.codec,
            _pad: [0; 7],
            caller: owned_zbytes(&inbound.caller),
            origin: owned_zbytes(&inbound.origin),
            traceparent: owned_zbytes(&inbound.traceparent),
            headers: owned_zbytes(&inbound.headers),
            handles: owned_zbytes(&inbound.handles),
            deadline_ms: inbound.deadline_ms,
            object_id: inbound.object_id,
        };
        // SAFETY: 同 `begin_call`。
        unsafe { (INSTANCE_VTABLE.invoke)(self.this, call, done) };
        rx
    }

    /// 内核打开一条流。`sid` 用内核分配的编号；完成时带回 guest 的结果。
    pub fn begin_stream(
        &self,
        call_id: u64,
        sid: u64,
        method: &str,
        payload: &[u8],
        initial_credit: u32,
        max_frame_size: u32,
    ) -> std::sync::mpsc::Receiver<GuestOutcome> {
        self.begin_stream_with_deadline(
            call_id,
            sid,
            method,
            payload,
            initial_credit,
            max_frame_size,
            0,
        )
    }

    /// 内核打开一条带 `deadline_ms`（0 表示无调用级期限）的入站流。
    #[allow(clippy::too_many_arguments)]
    pub fn begin_stream_with_deadline(
        &self,
        call_id: u64,
        sid: u64,
        method: &str,
        payload: &[u8],
        initial_credit: u32,
        max_frame_size: u32,
        deadline_ms: u64,
    ) -> std::sync::mpsc::Receiver<GuestOutcome> {
        let (tx, rx) = std::sync::mpsc::channel();
        let done = ZCompletion {
            ctx: Box::into_raw(Box::new(tx)).cast(),
            complete: complete_outcome,
        };
        let call = ZCall {
            call_id,
            method: owned_zbytes(method.as_bytes()),
            payload: owned_zbytes(payload),
            codec: codec::RAW,
            _pad: [0; 7],
            caller: ZBytes::EMPTY,
            origin: ZBytes::EMPTY,
            traceparent: ZBytes::EMPTY,
            headers: ZBytes::EMPTY,
            handles: ZBytes::EMPTY,
            deadline_ms,
            object_id: 0,
        };
        let params = ZStreamParams {
            initial_credit,
            max_frame_size,
        };
        // SAFETY: `this` 仍由本对象持有，`destroy` 还没调用。
        unsafe { (INSTANCE_VTABLE.stream_open)(self.this, call, sid, params, done) };
        rx
    }

    /// 往这条流的接收队列推一帧数据。缓冲只在本次调用期间有效。
    pub fn push_data(&self, sid: u64, data: &[u8]) {
        if self.this.is_null() {
            return;
        }
        let frame = ZFrame {
            kind: frame_kind::DATA,
            code: 0,
            retryable: 0,
            _pad: [0; 7],
            data: ZBytes::borrowed(data),
        };
        // SAFETY: 同 `begin_stream`。`data` 活过这次同步调用。
        unsafe { (INSTANCE_VTABLE.stream_frame)(self.this, sid, frame) };
    }

    /// 往这条流送一个结束帧。
    pub fn push_end(&self, sid: u64) {
        if self.this.is_null() {
            return;
        }
        let frame = ZFrame {
            kind: frame_kind::END,
            code: 0,
            retryable: 0,
            _pad: [0; 7],
            data: ZBytes::EMPTY,
        };
        // SAFETY: 同 `push_data`。
        unsafe { (INSTANCE_VTABLE.stream_frame)(self.this, sid, frame) };
    }

    /// 归还 guest 的发送额度。
    pub fn grant(&self, sid: u64, credit: u32) {
        if self.this.is_null() {
            return;
        }
        // SAFETY: 同 `begin_stream`。
        unsafe { (INSTANCE_VTABLE.stream_grant)(self.this, sid, credit) };
    }

    /// 这条流是否还在表里。两端都结束后应为 false；sink 只还额度，不算还在。
    pub fn has_stream(&self, sid: u64) -> bool {
        if self.this.is_null() {
            return false;
        }
        // SAFETY: `this` 仍由本对象持有，`destroy` 还没调用。
        let adapter = unsafe { clone_adapter(self.this) };
        adapter.streams().contains(sid)
    }

    /// 等待当前在池调度器上排队的调用数至少达到 `target`（不自旋、不靠固定 `sleep` 猜先后）。
    pub fn wait_queued_waiters(&self, target: usize, timeout: std::time::Duration) -> bool {
        if self.this.is_null() {
            return false;
        }
        // SAFETY: `this` 仍由本对象持有，`destroy` 还没调用。
        let adapter = unsafe { clone_adapter(self.this) };
        adapter.wait_queued_waiters(target, timeout)
    }

    /// 判断在该实例的 `[runtime.wasm]` 配置下，给定调用级 deadline 是否会武装 epoch。
    pub fn epoch_armed(&self, call_deadline: Option<std::time::Duration>) -> bool {
        if self.this.is_null() {
            return false;
        }
        // SAFETY: `this` 仍由本对象持有，`destroy` 还没调用。
        let adapter = unsafe { clone_adapter(self.this) };
        adapter.epoch_armed(call_deadline)
    }

    /// 在健康实例槽位上调用 guest 的 `export-state` 导出状态字节；若实例已损坏则返回包含 `实例已损坏` 的错误。
    pub async fn export_state(&self) -> Result<Vec<u8>, GuestFail> {
        if self.this.is_null() {
            return Err(GuestFail::new(
                status::INVALID_ARGUMENT,
                false,
                "实例已经销毁",
            ));
        }
        // SAFETY: `this` 仍由本对象持有，`destroy` 还没调用。
        let adapter = unsafe { clone_adapter(self.this) };
        adapter.export_state().await
    }

    /// 在健康实例槽位上调用 guest 的 `import-state` 导入状态字节；若实例已损坏则返回包含 `实例已损坏` 的错误。
    pub async fn import_state(&self, state: Vec<u8>) -> Result<(), GuestFail> {
        if self.this.is_null() {
            return Err(GuestFail::new(
                status::INVALID_ARGUMENT,
                false,
                "实例已经销毁",
            ));
        }
        // SAFETY: `this` 仍由本对象持有，`destroy` 还没调用。
        let adapter = unsafe { clone_adapter(self.this) };
        adapter.import_state(state).await
    }

    pub fn canceller(&self) -> CallCanceller {
        CallCanceller { this: self.this }
    }

    pub fn cancel(&self, call_id: u64) {
        self.canceller().cancel(call_id);
    }

    pub fn destroy(mut self) {
        self.destroy_in_place();
    }

    fn destroy_in_place(&mut self) {
        let this = std::mem::replace(&mut self.this, std::ptr::null_mut());
        if !this.is_null() {
            // SAFETY: 归还 `Arc::into_raw` 的那一份所有权，只调用一次。
            unsafe { (INSTANCE_VTABLE.destroy)(this) };
        }
    }
}

impl Drop for TestInstance {
    fn drop(&mut self) {
        self.destroy_in_place();
    }
}

unsafe extern "C" fn complete_status(ctx: *mut c_void, mut result: ZResult) {
    // SAFETY: `ctx` 是 `begin_*` 放进去的 `Box<Sender<u32>>`，完成回调只触发一次。
    let tx = unsafe { Box::from_raw(ctx.cast::<std::sync::mpsc::Sender<u32>>()) };
    let code = result.code;
    unsafe {
        result.payload.release();
        result.details.release();
        result.handles.release();
    }
    let _ = tx.send(code);
}

unsafe extern "C" fn complete_outcome(ctx: *mut c_void, mut result: ZResult) {
    // SAFETY: `ctx` 是 `invoke_raw` 放进去的发送端，完成回调只触发一次。
    let tx = unsafe { Box::from_raw(ctx.cast::<std::sync::mpsc::Sender<GuestOutcome>>()) };
    let payload = copy_bytes(&result.payload);
    let details = copy_bytes(&result.details);
    let handles = decode_handle_bytes(&result.handles);
    let outcome = GuestOutcome {
        code: result.code,
        retryable: result.retryable != 0,
        fatal: result.code == status::PLUGIN_FAULT && result._pad[0] != 1,
        codec: result.codec,
        payload,
        details: (!details.is_empty()).then_some(details),
        handles,
    };
    unsafe {
        result.payload.release();
        result.details.release();
        result.handles.release();
    }
    let _ = tx.send(outcome);
}

fn decode_handle_bytes(bytes: &ZBytes) -> Vec<u64> {
    let raw = copy_bytes(bytes);
    if !raw.len().is_multiple_of(8) {
        return Vec::new();
    }
    raw.chunks_exact(8)
        .map(|chunk| u64::from_le_bytes(chunk.try_into().expect("8 字节")))
        .collect()
}

fn owned_zbytes(bytes: &[u8]) -> ZBytes {
    if bytes.is_empty() {
        return ZBytes::EMPTY;
    }
    let boxed = bytes.to_vec().into_boxed_slice();
    let len = boxed.len();
    let ptr = boxed.as_ptr();
    unsafe extern "C" fn release(owner: *mut c_void) {
        drop(unsafe { Box::from_raw(owner.cast::<Box<[u8]>>()) });
    }
    ZBytes {
        ptr,
        len,
        owner: Box::into_raw(Box::new(boxed)).cast(),
        release: Some(release),
    }
}
