//! 把 wasm 组件实例池（[`Pool`]）适配成内核的 `ZInstance` 虚表。

use std::collections::HashMap;
use std::ffi::c_void;
use std::future::Future;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex as StdMutex};

use zpf_abi::{
    codec, status, ZBytes, ZCall, ZCompletion, ZFrame, ZInstanceVTable, ZResult, ZStreamParams,
};

use crate::pool::{LifecyclePolicy, Pool, SlotAcquire};
use crate::state::{HoldGate, HostSlot, InboundScope};
use crate::streams::{decode_in_frame, StreamHub};
use crate::wire::{
    copy_bytes, encode_handles, guest_call_and_scope, guest_zresult, inbound_call, release_zcall,
    take_inbound,
};

#[doc(hidden)]
pub use crate::test_support::{CallCanceller, TestInstance};
pub use crate::wire::GuestFail;
#[doc(hidden)]
pub use crate::wire::{GuestOutcome, OpenError, RawInbound};

/// 已经实例化的组件池适配对象。测试和 `ZInstance` 虚表都通过它调用 guest。
///
/// 虚表里的 `this` 是 `Arc::into_raw` 的指针。在途任务各自再持有一份 `Arc`，
/// `destroy` 必须先取消并等这些任务结束，才能丢掉池内各 `Store`。
pub struct Adapter {
    pool: Pool,
    flights: Arc<Flights>,
    calls: StdMutex<HashMap<u64, Arc<AtomicBool>>>,
}

/// 在途虚表任务的计数。`destroy` 等到它归零。
struct Flights {
    count: StdMutex<usize>,
    cv: Condvar,
}

struct Flight(Arc<Flights>);

impl Flight {
    fn enter(flights: &Arc<Flights>) -> Self {
        let mut count = flights.count.lock().unwrap_or_else(|err| err.into_inner());
        *count += 1;
        Self(Arc::clone(flights))
    }
}

impl Drop for Flight {
    fn drop(&mut self) {
        let mut count = self.0.count.lock().unwrap_or_else(|err| err.into_inner());
        *count -= 1;
        if *count == 0 {
            self.0.cv.notify_all();
        }
    }
}

impl Adapter {
    pub(crate) async fn open(
        path: &Path,
        permissions: &[u8],
        host: HostSlot,
    ) -> Result<Self, OpenError> {
        Self::open_request(
            path,
            permissions,
            &[],
            LifecyclePolicy::default(),
            None,
            host,
        )
        .await
    }

    pub(crate) async fn open_request(
        path: &Path,
        permissions: &[u8],
        options: &[u8],
        lifecycle: LifecyclePolicy,
        hold: Option<Arc<HoldGate>>,
        host: HostSlot,
    ) -> Result<Self, OpenError> {
        let pool = Pool::open(path, permissions, options, lifecycle, hold, host).await?;
        Ok(Self {
            pool,
            flights: Arc::new(Flights {
                count: StdMutex::new(0),
                cv: Condvar::new(),
            }),
            calls: StdMutex::new(HashMap::new()),
        })
    }

    pub(crate) fn streams(&self) -> &Arc<StreamHub> {
        self.pool.streams()
    }

    pub(crate) fn wait_queued_waiters(&self, target: usize, timeout: std::time::Duration) -> bool {
        self.pool.wait_queued_waiters(target, timeout)
    }

    pub(crate) fn epoch_armed(&self, call_deadline: Option<std::time::Duration>) -> bool {
        self.pool.epoch_armed(call_deadline)
    }

    /// 走 `probe`。该方法会在载荷后附加 `|zpf-guest`，用来确认调用进了 guest。
    /// `echo` 原样返回，不能用来做这个判断。
    pub(crate) async fn invoke(&self, payload: &[u8]) -> Result<Vec<u8>, String> {
        let outcome = self.call_method("probe", payload, codec::RAW).await;
        if outcome.code == status::OK {
            Ok(outcome.payload)
        } else {
            Err(String::from_utf8_lossy(&outcome.payload).into_owned())
        }
    }

    /// 在健康实例槽位上调用 guest 的 `export-state` 导出状态字节；若实例已损坏则返回包含 `实例已损坏` 的错误。
    pub async fn export_state(&self) -> Result<Vec<u8>, GuestFail> {
        let _flight = Flight::enter(&self.flights);
        self.pool.export_state().await
    }

    /// 在健康实例槽位上调用 guest 的 `import-state` 导入状态字节；若实例已损坏则返回包含 `实例已损坏` 的错误。
    pub async fn import_state(&self, state: Vec<u8>) -> Result<(), GuestFail> {
        let _flight = Flight::enter(&self.flights);
        self.pool.import_state(state).await
    }

    pub(crate) async fn init_outcome(&self, config: Vec<u8>) -> GuestOutcome {
        match self.pool.call_init(config).await {
            Ok(()) => GuestOutcome::success(Vec::new(), codec::RAW, Vec::new()),
            Err(err) => GuestOutcome::from_fail(err),
        }
    }

    pub(crate) async fn call_method(
        &self,
        method: &str,
        payload: &[u8],
        codec_byte: u8,
    ) -> GuestOutcome {
        let call = inbound_call(1, 0, method, payload.to_vec(), codec_byte, 0);
        let stop = Arc::new(AtomicBool::new(false));
        let lease = match self.pool.acquire_slot(&[], &stop, None).await {
            SlotAcquire::Ready { lease, .. } => lease,
            SlotAcquire::SelfReentry => {
                return GuestOutcome::from_fail(GuestFail::new(
                    status::UNAVAILABLE,
                    true,
                    "没有空闲实例",
                ));
            }
            SlotAcquire::Cancelled => {
                return GuestOutcome::from_fail(GuestFail::new(
                    status::CANCELLED,
                    false,
                    "调用被取消",
                ));
            }
            SlotAcquire::DeadlineExceeded => {
                return GuestOutcome::from_fail(GuestFail::new(
                    status::DEADLINE_EXCEEDED,
                    false,
                    "调用超过 deadline",
                ));
            }
            SlotAcquire::PoolFailed => {
                return GuestOutcome::from_fail(GuestFail::new(
                    status::PLUGIN_FAULT,
                    true,
                    "组件实例重建失败，池已不可用",
                ));
            }
        };
        match self
            .pool
            .run_invoke_on_lease(lease, call, stop, InboundScope::default())
            .await
        {
            Ok(reply) => GuestOutcome::success(reply.payload, reply.codec, reply.handles),
            Err(err) => GuestOutcome::from_fail(err),
        }
    }

    pub(crate) async fn http_request_options_count(&self) -> usize {
        self.pool.http_request_options_count().await
    }

    fn cancel_call(&self, call_id: u64) {
        if let Some(flag) = self
            .calls
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .get(&call_id)
            .cloned()
        {
            flag.store(true, Ordering::SeqCst);
        }
    }

    /// 取消全部在途调用，并等到它们的任务退出。返回之后才能释放各槽位的 `Store`。
    fn shutdown_and_wait(&self) {
        self.pool.shutdown_flag().store(true, Ordering::SeqCst);
        let flags: Vec<_> = self
            .calls
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .values()
            .cloned()
            .collect();
        for flag in flags {
            flag.store(true, Ordering::SeqCst);
        }
        let mut count = self
            .flights
            .count
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        while *count > 0 {
            count = self
                .flights
                .cv
                .wait(count)
                .unwrap_or_else(|err| err.into_inner());
        }
    }
}

fn finish_empty(guard: DoneGuard, outcome: Result<(), GuestFail>) {
    match &outcome {
        Ok(()) => guard.finish(ZResult::ok(ZBytes::EMPTY, codec::RAW)),
        Err(err) => guard.finish(err.to_zresult()),
    }
}

/// 处理函数返回之后补上终止帧，或者在还没接受时让打开失败。
fn finish_stream(hub: &StreamHub, sid: u64, outcome: Result<(), GuestFail>) {
    let Some(slot) = hub.get(sid) else {
        return;
    };
    match outcome {
        Ok(()) => {
            slot.accept_ok();
            let send = slot.begin_terminal();
            // 先封住接收端再发终止帧。测试看到终止帧时，流槽已经按两端结束摘掉。
            hub.mark_receiver_gone(sid);
            if send {
                hub.send_end(sid);
            }
        }
        Err(err) => {
            if slot.reject(&err) {
                hub.remove(sid);
                return;
            }
            let send = slot.begin_terminal();
            slot.fail_writers(err.code, err.retryable, err.message.clone());
            hub.mark_receiver_gone(sid);
            if send {
                hub.send_error(sid, err.code, err.retryable, err.fatal, &err.message);
            }
        }
    }
}

/// 完成回调的守卫：任务中途丢掉时仍完成一次，避免内核一直等。
struct DoneGuard {
    done: Option<ZCompletion>,
}

impl DoneGuard {
    fn new(done: ZCompletion) -> Self {
        Self { done: Some(done) }
    }

    fn finish(mut self, result: ZResult) {
        if let Some(done) = self.done.take() {
            // SAFETY: `done` 由调用方传入，此处保证至多调用一次。
            unsafe { (done.complete)(done.ctx, result) };
        }
    }
}

impl Drop for DoneGuard {
    fn drop(&mut self) {
        if let Some(done) = self.done.take() {
            let result = ZResult::err(
                status::INTERNAL,
                false,
                ZBytes::borrowed("加载器没有完成这次调用".as_bytes()),
            );
            // SAFETY: 兜底只触发于 `finish` 未调用时，确保 `ZCompletion` 恰好完成一次。
            unsafe { (done.complete)(done.ctx, result) };
        }
    }
}

fn spawn_tracked(adapter: &Arc<Adapter>, fut: impl Future<Output = ()> + Send + 'static) {
    let flight = Flight::enter(&adapter.flights);
    // 任务放在加载器自己的运行时上。`destroy` 是同步的，而且内核往往已经
    // 在另一个运行时里调用它；若任务跟调用方挤在同一个运行时，等待会把自己卡住。
    crate::load::loader_runtime().spawn(async move {
        fut.await;
        // 任务里的 `Arc` 在 `fut` 结束时已经放下。计数归零后再让 `destroy` 继续。
        drop(flight);
    });
}

fn register_call(adapter: &Adapter, call_id: u64) -> Arc<AtomicBool> {
    let flag = Arc::new(AtomicBool::new(false));
    adapter
        .calls
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .insert(call_id, Arc::clone(&flag));
    flag
}

fn unregister_call(adapter: &Adapter, call_id: u64) {
    adapter
        .calls
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .remove(&call_id);
}

/// 从虚表 `this` 再拿一份 `Arc`。
///
/// # Safety
///
/// `this` 必须是 `Arc::into_raw` 得到的指针，而且那份 `Arc` 还活着
/// （`destroy` 还没归还最后一份所有权）。这里只增加强引用计数。
/// 返回的 `Arc` 离开作用域后，指针本身仍然有效，直到 `destroy` 回收它。
pub(crate) unsafe fn clone_adapter(this: *mut c_void) -> Arc<Adapter> {
    let ptr = this.cast::<Adapter>().cast_const();
    unsafe { Arc::increment_strong_count(ptr) };
    unsafe { Arc::from_raw(ptr) }
}

pub(crate) static INSTANCE_VTABLE: ZInstanceVTable = ZInstanceVTable {
    size: std::mem::size_of::<ZInstanceVTable>(),
    init: vt_init,
    start: vt_start,
    stop: vt_stop,
    invoke: vt_invoke,
    cancel: vt_cancel,
    stream_open: vt_stream_open,
    stream_frame: vt_stream_frame,
    stream_grant: vt_stream_grant,
    destroy: vt_destroy,
    update_grants: Some(vt_update_grants),
};

unsafe extern "C" fn vt_update_grants(this: *mut c_void, mut grants: ZBytes) -> u32 {
    let bytes = copy_bytes(&grants);
    unsafe { grants.release() };
    if this.is_null() {
        return status::INVALID_ARGUMENT;
    }
    let adapter = unsafe { clone_adapter(this) };
    adapter.pool.update_grants(&bytes)
}

unsafe extern "C" fn vt_init(this: *mut c_void, mut config: ZBytes, done: ZCompletion) {
    let bytes = copy_bytes(&config);
    unsafe { config.release() };
    // SAFETY: 内核在 `destroy` 之前调用。`this` 指向仍活着的 `Arc<Adapter>`。
    let adapter = unsafe { clone_adapter(this) };
    let task = Arc::clone(&adapter);
    spawn_tracked(&adapter, async move {
        let guard = DoneGuard::new(done);
        let outcome = task.pool.call_init(bytes).await;
        finish_empty(guard, outcome);
    });
}

unsafe extern "C" fn vt_start(this: *mut c_void, done: ZCompletion) {
    // SAFETY: 同 `vt_init`。
    let adapter = unsafe { clone_adapter(this) };
    let task = Arc::clone(&adapter);
    spawn_tracked(&adapter, async move {
        let guard = DoneGuard::new(done);
        finish_empty(guard, task.pool.call_start().await);
    });
}

unsafe extern "C" fn vt_stop(this: *mut c_void, done: ZCompletion) {
    // SAFETY: 同 `vt_init`。
    let adapter = unsafe { clone_adapter(this) };
    let task = Arc::clone(&adapter);
    spawn_tracked(&adapter, async move {
        let guard = DoneGuard::new(done);
        finish_empty(guard, task.pool.call_stop().await);
    });
}

unsafe extern "C" fn vt_invoke(this: *mut c_void, mut call: ZCall, done: ZCompletion) {
    // SAFETY: 同 `vt_init`。克隆在 `spawn` 之前完成，任务持有的 `Arc` 保证
    // 后续解引用时对象还活着；`destroy` 会等这个任务结束才释放各槽位 `Store`。
    let adapter = unsafe { clone_adapter(this) };
    let mut owned = match take_inbound(&mut call, adapter.pool.host()) {
        Ok(owned) => owned,
        Err(message) => {
            DoneGuard::new(done).finish(guest_zresult(status::INVALID_ARGUMENT, false, &message));
            return;
        }
    };
    let call_id = owned.id;
    let stop = register_call(&adapter, call_id);
    let task = Arc::clone(&adapter);
    spawn_tracked(&adapter, async move {
        let guard = DoneGuard::new(done);
        let host = task.pool.host();
        if owned.object_id == 0
            && (owned.method == "$export_state" || owned.method == "$import_state")
        {
            crate::host_impl::release_handles_via_slot(host, &owned.handles);
            if owned.method == "$export_state" {
                let outcome = task.export_state().await;
                unregister_call(&task, call_id);
                match outcome {
                    Ok(bytes) => guard.finish(ZResult::ok(ZBytes::borrowed(&bytes), codec::RAW)),
                    Err(err) => guard.finish(err.to_zresult()),
                }
            } else {
                let outcome = task.import_state(owned.payload).await;
                unregister_call(&task, call_id);
                match outcome {
                    Ok(()) => guard.finish(ZResult::ok(ZBytes::EMPTY, codec::RAW)),
                    Err(err) => guard.finish(err.to_zresult()),
                }
            }
            return;
        }
        let lease = match task
            .pool
            .acquire_slot(&owned.origin, &stop, owned.deadline)
            .await
        {
            SlotAcquire::Ready { lease, waited } => {
                if waited {
                    if let Some(dl) = owned.deadline {
                        owned.deadline_ms = crate::host_impl::remaining_deadline_ms(dl);
                    }
                }
                lease
            }
            SlotAcquire::SelfReentry => {
                unregister_call(&task, call_id);
                crate::host_impl::release_handles_via_slot(host, &owned.handles);
                guard.finish(guest_zresult(status::UNAVAILABLE, true, "没有空闲实例"));
                return;
            }
            SlotAcquire::Cancelled => {
                unregister_call(&task, call_id);
                crate::host_impl::release_handles_via_slot(host, &owned.handles);
                guard.finish(guest_zresult(status::CANCELLED, false, "调用被取消"));
                return;
            }
            SlotAcquire::DeadlineExceeded => {
                unregister_call(&task, call_id);
                crate::host_impl::release_handles_via_slot(host, &owned.handles);
                guard.finish(guest_zresult(
                    status::DEADLINE_EXCEEDED,
                    false,
                    "调用排队等待超过 deadline",
                ));
                return;
            }
            SlotAcquire::PoolFailed => {
                unregister_call(&task, call_id);
                crate::host_impl::release_handles_via_slot(host, &owned.handles);
                guard.finish(guest_zresult(
                    status::PLUGIN_FAULT,
                    true,
                    "组件实例重建失败，池已不可用",
                ));
                return;
            }
        };
        let (inbound, scope) = guest_call_and_scope(owned);
        let outcome = task
            .pool
            .run_invoke_on_lease(lease, inbound, Arc::clone(&stop), scope)
            .await;
        unregister_call(&task, call_id);
        match &outcome {
            Ok(reply) => {
                let encoded = encode_handles(&reply.handles);
                let mut result = ZResult::ok(ZBytes::borrowed(&reply.payload), reply.codec);
                if !encoded.is_empty() {
                    result.handles = ZBytes::borrowed(&encoded);
                }
                guard.finish(result);
            }
            Err(err) => {
                guard.finish(err.to_zresult());
            }
        }
    });
}

unsafe extern "C" fn vt_cancel(this: *mut c_void, call_id: u64) {
    if this.is_null() {
        return;
    }
    // SAFETY: 同 `vt_init`。`destroy` 之后内核不再调用 `cancel`。
    let adapter = unsafe { clone_adapter(this) };
    adapter.cancel_call(call_id);
}

unsafe extern "C" fn vt_stream_open(
    this: *mut c_void,
    mut call: ZCall,
    sid: u64,
    params: ZStreamParams,
    done: ZCompletion,
) {
    if this.is_null() {
        release_zcall(&mut call);
        DoneGuard::new(done).finish(guest_zresult(
            status::INVALID_ARGUMENT,
            false,
            "实例已经销毁",
        ));
        return;
    }
    // SAFETY: 同 `vt_init`。
    let adapter = unsafe { clone_adapter(this) };
    let host = adapter.pool.host();
    let mut owned = match take_inbound(&mut call, host) {
        Ok(owned) => owned,
        Err(message) => {
            DoneGuard::new(done).finish(guest_zresult(status::INVALID_ARGUMENT, false, &message));
            return;
        }
    };
    let call_id = owned.id;
    let stop = register_call(&adapter, call_id);
    let slot = adapter.streams().new_inbound_slot(
        params.initial_credit,
        params.max_frame_size as usize,
        done,
    );
    if !adapter.streams().try_insert(sid, Arc::clone(&slot)) {
        crate::host_impl::release_handles_via_slot(host, &owned.handles);
        slot.reject(&GuestFail::new(
            status::INVALID_ARGUMENT,
            false,
            "流编号已经存在",
        ));
        unregister_call(&adapter, call_id);
        return;
    }
    let task = Arc::clone(&adapter);
    spawn_tracked(&adapter, async move {
        let host = task.pool.host();
        let lease = match task
            .pool
            .acquire_slot(&owned.origin, &stop, owned.deadline)
            .await
        {
            SlotAcquire::Ready { lease, waited } => {
                if waited {
                    if let Some(dl) = owned.deadline {
                        owned.deadline_ms = crate::host_impl::remaining_deadline_ms(dl);
                    }
                }
                lease
            }
            SlotAcquire::SelfReentry => {
                unregister_call(&task, call_id);
                crate::host_impl::release_handles_via_slot(host, &owned.handles);
                finish_stream(
                    task.streams(),
                    sid,
                    Err(GuestFail::new(status::UNAVAILABLE, true, "没有空闲实例")),
                );
                return;
            }
            SlotAcquire::Cancelled => {
                unregister_call(&task, call_id);
                crate::host_impl::release_handles_via_slot(host, &owned.handles);
                finish_stream(
                    task.streams(),
                    sid,
                    Err(GuestFail::new(status::CANCELLED, false, "调用被取消")),
                );
                return;
            }
            SlotAcquire::DeadlineExceeded => {
                unregister_call(&task, call_id);
                crate::host_impl::release_handles_via_slot(host, &owned.handles);
                finish_stream(
                    task.streams(),
                    sid,
                    Err(GuestFail::new(
                        status::DEADLINE_EXCEEDED,
                        false,
                        "流打开排队等待超过 deadline",
                    )),
                );
                return;
            }
            SlotAcquire::PoolFailed => {
                unregister_call(&task, call_id);
                crate::host_impl::release_handles_via_slot(host, &owned.handles);
                finish_stream(
                    task.streams(),
                    sid,
                    Err(GuestFail::new(
                        status::PLUGIN_FAULT,
                        true,
                        "组件实例重建失败，池已不可用",
                    )),
                );
                return;
            }
        };
        let (inbound, scope) = guest_call_and_scope(owned);
        let outcome = task
            .pool
            .run_stream_on_lease(lease, inbound, sid, Arc::clone(&stop), scope)
            .await;
        unregister_call(&task, call_id);
        finish_stream(task.streams(), sid, outcome);
    });
}

unsafe extern "C" fn vt_stream_frame(this: *mut c_void, sid: u64, mut frame: ZFrame) {
    let kind = frame.kind;
    let code = frame.code;
    let retryable = frame.retryable;
    let data = copy_bytes(&frame.data);
    unsafe { frame.data.release() };
    if this.is_null() {
        return;
    }
    let Some(incoming) = decode_in_frame(kind, code, retryable, data) else {
        return;
    };
    // SAFETY: 同 `vt_init`。内核在 `destroy` 返回之前才调用。
    let adapter = unsafe { clone_adapter(this) };
    adapter.streams().push(sid, incoming);
}

unsafe extern "C" fn vt_stream_grant(this: *mut c_void, sid: u64, credit: u32) {
    if this.is_null() {
        return;
    }
    // SAFETY: 同 `vt_stream_frame`。只加额度，不拿 `Store` 锁。
    let adapter = unsafe { clone_adapter(this) };
    adapter.streams().grant(sid, credit);
}

unsafe extern "C" fn vt_destroy(this: *mut c_void) {
    if this.is_null() {
        return;
    }
    // SAFETY: `this` 是 `load` 里 `Arc::into_raw` 的那一份所有权，只在这里回收一次。
    // 在途任务还持有其它克隆时，先取消并等待它们结束，再丢弃池内各 `Store`。
    let adapter = unsafe { Arc::from_raw(this.cast::<Adapter>().cast_const()) };
    adapter.shutdown_and_wait();
}
