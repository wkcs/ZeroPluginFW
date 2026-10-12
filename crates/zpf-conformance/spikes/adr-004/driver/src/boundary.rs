//! “A 的仅边界原型”：绕过内核 `Router`，直接用 `ZInstanceVTable.invoke` + `ZCompletion` 调用 dlopen 的 cdylib。
//!
//! 这条路径只包含**插件边界**本身：
//!
//! ```text
//! 调用方线程 --invoke(vtable)--> SDK（解析、登记任务、spawn）--> 插件运行时的工作线程执行处理函数
//!            <--ZCompletion 回调（在工作线程上调用）-- 复制结果、唤醒调用方
//! ```
//!
//! 与内核全链路（`Router` -> `NativeInstance` -> 全局完成表 -> oneshot）相比，它没有路由、绑定表、ACL、
//! 在途计数、取消守卫与全局完成表，用来与方案 B 原型（同样只含边界）做公平比较。
//!
//! 与内核路径的两处细节差异（都让本路径更“轻”，所以得到的是边界开销的下限）：
//!
//! - `ZCall` 的 `caller`、`origin`、`traceparent`、`headers` 都是空的，载荷用**借用**的 `ZBytes`（内核用拥有所有权的缓冲）；
//! - 完成回调直接把 `oneshot::Sender`（或 `mpsc` 发送端）装在 `ctx` 里，不经过全局完成表。
//!
//! 为了让 SDK 的 `create`/`init` 能运行，这里提供一份桩 `ZHostApi`：`register` 返回成功，其余返回 `UNAVAILABLE`。

use std::ffi::c_void;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;

use bytes::Bytes;
use tokio::sync::oneshot;
use zpf_abi::{
    check_entry, codec, status, EntryFn, ZBytes, ZCall, ZCompletion, ZFrame, ZHostApi, ZInstance,
    ZPluginEntry, ZResult, ENTRY_SYMBOL,
};

/// 一次调用的结果：成功的载荷，或（状态码，消息）。
pub type Outcome = Result<Bytes, (u32, String)>;

/// 接管 `ZResult`：复制内容并释放内核/插件分配的缓冲。
fn take_outcome(mut result: ZResult) -> Outcome {
    // SAFETY: 结果的所有权转移给我们；先复制再释放，之后不再触碰原指针。
    unsafe {
        let outcome = if result.code == status::OK {
            Ok(Bytes::copy_from_slice(result.payload.as_slice()))
        } else {
            Err((
                result.code,
                String::from_utf8_lossy(result.payload.as_slice()).into_owned(),
            ))
        };
        result.payload.release();
        result.details.release();
        result.handles.release();
        outcome
    }
}

/// `ZCompletion`（tokio 版）：`ctx` 是 `Box<oneshot::Sender<Outcome>>`。
unsafe extern "C" fn complete_tokio(ctx: *mut c_void, result: ZResult) {
    // SAFETY: `ctx` 来自 `Box::into_raw(Box<oneshot::Sender<Outcome>>)`，ABI 保证 `complete` 恰好调用一次。
    let tx = unsafe { Box::from_raw(ctx.cast::<oneshot::Sender<Outcome>>()) };
    let _ = tx.send(take_outcome(result));
}

/// `ZCompletion`（std 版）：`ctx` 是 `Box<mpsc::SyncSender<Outcome>>`，调用方用阻塞的 `recv` 等待。
unsafe extern "C" fn complete_sync(ctx: *mut c_void, result: ZResult) {
    // SAFETY: 同 `complete_tokio`。
    let tx = unsafe { Box::from_raw(ctx.cast::<mpsc::SyncSender<Outcome>>()) };
    let _ = tx.send(take_outcome(result));
}

// ---------------------------------------------------------------------------
// 桩 ZHostApi
// ---------------------------------------------------------------------------

static ZERO_HANDLE: [u8; 8] = [0; 8];

fn unavailable() -> ZResult {
    ZResult::err(status::UNAVAILABLE, false, ZBytes::borrowed(b"spike stub"))
}

unsafe extern "C" fn stub_register(
    _: *mut c_void,
    mut interface: ZBytes,
    mut attrs: ZBytes,
) -> ZResult {
    // SAFETY: 参数所有权转移给我们，`release` 幂等。
    unsafe {
        interface.release();
        attrs.release();
    }
    // 成功时 payload 是 8 字节小端注册号
    ZResult::ok(ZBytes::borrowed(&ZERO_HANDLE), codec::RAW)
}

unsafe extern "C" fn stub_register_anonymous(_: *mut c_void, _: u64) -> ZResult {
    unavailable()
}

unsafe extern "C" fn stub_lookup_one(_: *mut c_void, _: ZBytes, _: ZBytes, _: u8) -> ZResult {
    unavailable()
}

unsafe extern "C" fn stub_lookup_all(_: *mut c_void, _: ZBytes, _: ZBytes) -> ZResult {
    unavailable()
}

unsafe extern "C" fn stub_invoke(_: *mut c_void, _: u64, _: ZCall, done: ZCompletion) {
    // SAFETY: `done` 恰好调用一次。
    unsafe { (done.complete)(done.ctx, unavailable()) }
}

unsafe extern "C" fn stub_cancel(_: *mut c_void, _: u64) {}

unsafe extern "C" fn stub_open_stream(_: *mut c_void, _: u64, _: ZCall, _: u64, done: ZCompletion) {
    // SAFETY: `done` 恰好调用一次。
    unsafe { (done.complete)(done.ctx, unavailable()) }
}

unsafe extern "C" fn stub_stream_frame(_: *mut c_void, _: u64, mut frame: ZFrame) {
    // SAFETY: 帧的所有权转移给我们。
    unsafe { frame.data.release() }
}

unsafe extern "C" fn stub_stream_grant(_: *mut c_void, _: u64, _: u32) {}

unsafe extern "C" fn stub_release_handle(_: *mut c_void, _: u64) -> ZResult {
    ZResult::ok(ZBytes::EMPTY, codec::RAW)
}

unsafe extern "C" fn stub_log(_: *mut c_void, _: u32, mut message: ZBytes) {
    // SAFETY: 参数所有权转移给我们。
    unsafe { message.release() }
}

unsafe extern "C" fn stub_register_loader(
    _: *mut c_void,
    mut kind: ZBytes,
    _: *mut c_void,
    _: *const zpf_abi::ZLoaderVTable,
) -> ZResult {
    // SAFETY: 参数所有权转移给我们，`release` 幂等。
    unsafe {
        kind.release();
    }
    ZResult::err(
        status::UNAVAILABLE,
        false,
        ZBytes::borrowed("加载器尚未登记".as_bytes()),
    )
}

unsafe extern "C" fn stub_unregister(_: *mut c_void, _: u64) -> ZResult {
    ZResult::err(
        status::UNAVAILABLE,
        false,
        ZBytes::borrowed("加载器尚未登记".as_bytes()),
    )
}

fn stub_host_api(worker_threads: u32) -> ZHostApi {
    ZHostApi {
        size: std::mem::size_of::<ZHostApi>(),
        host: std::ptr::null_mut(),
        plugin_id: ZBytes::borrowed(b"spike.raw@1.0.0#7q3kx2ab"),
        worker_threads,
        _pad: 0,
        register: stub_register,
        register_anonymous: stub_register_anonymous,
        lookup_one: stub_lookup_one,
        lookup_all: stub_lookup_all,
        invoke: stub_invoke,
        cancel: stub_cancel,
        open_stream: stub_open_stream,
        stream_frame: stub_stream_frame,
        stream_grant: stub_stream_grant,
        release_handle: stub_release_handle,
        log: stub_log,
        register_loader: stub_register_loader,
        unregister: stub_unregister,
    }
}

// ---------------------------------------------------------------------------
// 直接驱动 vtable 的插件
// ---------------------------------------------------------------------------

/// 一个已经 `dlopen`、`create`、`init`、`start` 的插件实例，直接通过 `ZInstanceVTable` 调用。
pub struct RawPlugin {
    instance: ZInstance,
    /// 桩函数表：实例存活期间必须保持有效，所以装箱后随实例一起存放
    _api: Box<ZHostApi>,
    next_call_id: AtomicU64,
}

// SAFETY: `ZInstance` 与 `ZHostApi` 都是 `Send + Sync`（ABI 约定 `invoke` 可以并发）。
unsafe impl Send for RawPlugin {}
unsafe impl Sync for RawPlugin {}

impl RawPlugin {
    /// 装入 `path`（库永不 `dlclose`，与内核一致），创建实例并完成 `init`、`start`。
    ///
    /// `worker_threads` 写进桩 `ZHostApi.worker_threads`（0 表示 SDK 默认值），与内核从清单传下来的值同义。
    pub fn load(path: &Path, worker_threads: u32) -> RawPlugin {
        // SAFETY: 加载动态库会执行库的初始化代码，这里装入的是自己刚构建的预研插件。
        let library = unsafe { libloading::Library::new(path) }
            .unwrap_or_else(|e| panic!("dlopen {} 失败: {e}", path.display()));
        // 永不 dlclose：插件的运行时线程可能在 destroy 之后还在执行库里的代码
        let library: &'static libloading::Library = Box::leak(Box::new(library));
        // SAFETY: 约定该符号的签名是 `EntryFn`。
        let entry_fn: EntryFn = *unsafe { library.get::<EntryFn>(ENTRY_SYMBOL) }
            .unwrap_or_else(|e| panic!("缺少入口符号: {e}"));

        unsafe extern "C" fn unfilled(_: *const ZHostApi, _: *mut ZInstance) -> u32 {
            status::INTERNAL
        }
        let mut entry = ZPluginEntry {
            size: 0,
            abi_major: 0,
            abi_minor: 0,
            _pad: 0,
            create: unfilled,
        };
        // SAFETY: `entry` 是有效的可写位置。
        let code = unsafe { entry_fn(&mut entry) };
        assert_eq!(code, status::OK, "入口函数失败");
        check_entry(&entry).unwrap_or_else(|e| panic!("ABI 不兼容: {e}"));

        let api = Box::new(stub_host_api(worker_threads));
        let mut instance = ZInstance {
            this: std::ptr::null_mut(),
            vtable: std::ptr::null(),
        };
        // SAFETY: `api` 在实例存活期间有效（装箱后随 `RawPlugin` 存放）；`instance` 可写。
        let code = unsafe { (entry.create)(&*api, &mut instance) };
        assert_eq!(code, status::OK, "create 失败");
        let plugin = RawPlugin {
            instance,
            _api: api,
            next_call_id: AtomicU64::new(1),
        };
        plugin.lifecycle(|vt, this, done| {
            // SAFETY: `this` 与函数表来自刚创建的实例。
            unsafe { (vt.init)(this, ZBytes::EMPTY, done) }
        });
        plugin.lifecycle(|vt, this, done| {
            // SAFETY: 同上。
            unsafe { (vt.start)(this, done) }
        });
        plugin
    }

    fn lifecycle(&self, start: impl FnOnce(&zpf_abi::ZInstanceVTable, *mut c_void, ZCompletion)) {
        let (tx, rx) = mpsc::sync_channel::<Outcome>(1);
        let done = ZCompletion {
            ctx: Box::into_raw(Box::new(tx)).cast::<c_void>(),
            complete: complete_sync,
        };
        // SAFETY: 实例存活，函数表有效。
        start(unsafe { &*self.instance.vtable }, self.instance.this, done);
        rx.recv()
            .expect("完成回调没有交出结果")
            .unwrap_or_else(|(code, message)| panic!("生命周期回调失败: {code} {message}"));
    }

    fn zcall<'a>(&self, method: &'a str, payload: &'a Bytes) -> ZCall {
        ZCall {
            call_id: self.next_call_id.fetch_add(1, Ordering::Relaxed),
            method: ZBytes::borrowed(method.as_bytes()),
            payload: ZBytes::borrowed(payload),
            codec: codec::RAW,
            _pad: [0; 7],
            caller: ZBytes::EMPTY,
            origin: ZBytes::EMPTY,
            traceparent: ZBytes::EMPTY,
            headers: ZBytes::EMPTY,
            handles: ZBytes::EMPTY,
            deadline_ms: 0,
            object_id: 0,
        }
    }

    /// 一元调用，调用方是 tokio 任务：用 `oneshot` 等待完成回调。
    pub async fn invoke(&self, method: &str, payload: &Bytes) -> Outcome {
        let (tx, rx) = oneshot::channel::<Outcome>();
        let done = ZCompletion {
            ctx: Box::into_raw(Box::new(tx)).cast::<c_void>(),
            complete: complete_tokio,
        };
        let call = self.zcall(method, payload);
        // SAFETY: 实例存活；借用的缓冲在 `invoke` 返回前有效（SDK 在返回前复制）；`done` 恰好被调用一次。
        unsafe { ((*self.instance.vtable).invoke)(self.instance.this, call, done) };
        rx.await.expect("完成回调没有交出结果")
    }

    /// 一元调用，调用方是普通线程：用 `mpsc` 阻塞等待完成回调（与 tokio 唤醒路径对照）。
    pub fn invoke_blocking(&self, method: &str, payload: &Bytes) -> Outcome {
        let (tx, rx) = mpsc::sync_channel::<Outcome>(1);
        let done = ZCompletion {
            ctx: Box::into_raw(Box::new(tx)).cast::<c_void>(),
            complete: complete_sync,
        };
        let call = self.zcall(method, payload);
        // SAFETY: 同 `invoke`。
        unsafe { ((*self.instance.vtable).invoke)(self.instance.this, call, done) };
        rx.recv().expect("完成回调没有交出结果")
    }
}

impl Drop for RawPlugin {
    fn drop(&mut self) {
        // 先 stop 再 destroy，与内核的关闭顺序一致
        self.lifecycle(|vt, this, done| {
            // SAFETY: 实例仍然存活。
            unsafe { (vt.stop)(this, done) }
        });
        // SAFETY: `destroy` 只调用一次，之后不再使用 `this`；此时没有在途调用。
        unsafe { ((*self.instance.vtable).destroy)(self.instance.this) };
    }
}
