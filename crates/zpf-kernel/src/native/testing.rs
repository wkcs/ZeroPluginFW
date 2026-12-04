//! 测试用的“假插件”与辅助：手写的 `extern "C"` 实现，用线程模拟异步完成。
//!
//! 不依赖尚未存在的 SDK，只用 `zpf-abi` 的类型驱动 [`super::NativeInstance`]，
//! 也通过 `ZHostApi` 反过来回调内核。
//!
//! 每个测试用一个独一无二的插件名取得自己的 [`Fake`]（全局表按名字索引，测试之间互不干扰）：
//! `create` 时假插件从 `ZHostApi.plugin_id` 里取出名字，找到对应的 `Fake`，行为由 `Fake` 上的开关与调用方法名决定。

use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::size_of;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use zpf_abi::{
    codec, frame_kind, status, StrList, ZBytes, ZCall, ZCompletion, ZFrame, ZHostApi, ZInstance,
    ZInstanceVTable, ZPluginEntry, ZResult, ZStreamParams, ABI_MAJOR, ABI_MINOR,
};

use super::{lock, NativeFactory, NativeInstance, NativeResult};
use crate::host::HostCtx;
use crate::ids::PluginId;
use crate::instance::Instance;
use crate::manifest::Manifest;
use crate::registry::Registry;
use crate::router::{Caller, Router};
use crate::slot::{InstanceId, InstanceSlot};
use crate::stream::StreamLimits;
use crate::testutil::{manifest_toml, MockInstance};

// ---------------------------------------------------------------------------
// 假插件的可观测状态
// ---------------------------------------------------------------------------

/// 假插件收到的一次调用（已复制，原缓冲已释放）。
#[derive(Debug, Clone, Default)]
pub(crate) struct SeenCall {
    pub call_id: u64,
    pub method: String,
    pub payload: Vec<u8>,
    pub codec: u8,
    pub caller: String,
    pub origin: Vec<(String, String, String)>,
    pub traceparent: String,
    pub headers: Vec<(String, String)>,
    pub deadline_ms: u64,
    /// `ZCall.handles` 解码后的编号（内核交给插件的句柄都不带 borrow 标志）
    pub handles: Vec<u64>,
    pub object_id: u64,
}

/// 假插件在一条流上收到的帧。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RecvFrame {
    pub kind: u32,
    pub code: u32,
    pub data: Vec<u8>,
}

struct Credit {
    n: Mutex<u64>,
    cv: Condvar,
}

impl Credit {
    fn new(n: u64) -> Self {
        Self {
            n: Mutex::new(n),
            cv: Condvar::new(),
        }
    }

    fn add(&self, n: u64) {
        *lock(&self.n) += n;
        self.cv.notify_all();
    }

    /// 阻塞取 1 点额度；实例关闭时返回 `false`。
    fn acquire(&self, closed: &AtomicBool) -> bool {
        let mut n = lock(&self.n);
        loop {
            if closed.load(Ordering::SeqCst) {
                return false;
            }
            if *n > 0 {
                *n -= 1;
                return true;
            }
            n = self
                .cv
                .wait_timeout(n, Duration::from_millis(20))
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }
}

/// 假插件一侧的一条流。
pub(crate) struct FakeStream {
    credit: Credit,
    pub recv: Mutex<Vec<RecvFrame>>,
    /// 每收到一个数据帧就向内核归还 1 点额度（扮演守规矩的接收方）
    auto_grant: bool,
    /// 收到 `END` 后回送一个 `END`
    echo_end: bool,
}

impl FakeStream {
    pub(crate) fn frames(&self) -> Vec<RecvFrame> {
        lock(&self.recv).clone()
    }

    pub(crate) fn data(&self) -> Vec<Vec<u8>> {
        self.frames()
            .into_iter()
            .filter(|f| f.kind == frame_kind::DATA)
            .map(|f| f.data)
            .collect()
    }

    pub(crate) fn kinds(&self) -> Vec<u32> {
        self.frames().iter().map(|f| f.kind).collect()
    }

    /// 取一点发送额度（对应 SDK 里 `StreamSender::send` 先在本地信号量上取额度）。
    pub(crate) fn take_credit(&self, fake: &Fake) -> bool {
        self.credit.acquire(&fake.closed)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct HostPtr(*const ZHostApi);

// SAFETY: `ZHostApi` 只含函数指针和不透明指针，内核保证它在实例存活期间有效且可跨线程使用；
// 假插件在 `destroy` 里先 join 所有线程再返回。
unsafe impl Send for HostPtr {}
unsafe impl Sync for HostPtr {}

impl HostPtr {
    fn api(&self) -> &ZHostApi {
        // SAFETY: 见上。
        unsafe { &*self.0 }
    }

    /// 发一帧。数据是借用的，内核在函数返回前就复制了它。
    pub(crate) fn stream_frame(&self, sid: u64, kind: u32, code: u32, data: &[u8]) {
        let api = self.api();
        let frame = ZFrame {
            kind,
            code,
            retryable: 0,
            _pad: [0; 7],
            data: ZBytes::borrowed(data),
        };
        // SAFETY: `api.host` 与函数表由内核提供并保持有效。
        unsafe { (api.stream_frame)(api.host, sid, frame) }
    }

    pub(crate) fn stream_grant(&self, sid: u64, credit: u32) {
        let api = self.api();
        // SAFETY: 同上。
        unsafe { (api.stream_grant)(api.host, sid, credit) }
    }
}

#[derive(Default)]
pub(crate) struct Fake {
    pub fail_init: AtomicBool,
    pub fail_start: AtomicBool,
    pub fail_stop: AtomicBool,
    /// `init` 时通过 `ZHostApi.register` 注册的接口
    pub register: Mutex<Vec<String>>,
    pub events: Mutex<Vec<String>>,
    pub calls: Mutex<Vec<SeenCall>>,
    pub cancels: Mutex<Vec<u64>>,
    held: Mutex<Vec<(u64, ZCompletion)>>,
    /// 因 `cancel` 而完成的挂起调用数
    pub held_completed: AtomicUsize,
    /// `dup` 方法的三次完成调用都已返回
    pub dup_finished: AtomicBool,
    pub destroyed: AtomicUsize,
    pub config: Mutex<Option<Vec<u8>>>,
    host: Mutex<Option<HostPtr>>,
    pub streams: Mutex<HashMap<u64, Arc<FakeStream>>>,
    pub stream_opens: Mutex<Vec<(u64, ZStreamParams, String)>>,
    /// 假提供者已经发出的数据帧数
    pub sent: AtomicUsize,
    /// 收到未知 sid 的帧的次数
    pub unknown_frames: AtomicUsize,
    /// 假插件放进应答的 `handles` 缓冲被内核释放的次数（缓冲都带释放计数）
    pub handles_released: Arc<AtomicUsize>,
    /// `late-handles` 方法完成的次数
    pub late_done: AtomicUsize,
    closed: AtomicBool,
}

impl Fake {
    /// 取得（或创建）名为 `name` 的假插件状态。
    pub(crate) fn named(name: &str) -> Arc<Fake> {
        static FAKES: OnceLock<Mutex<HashMap<String, Arc<Fake>>>> = OnceLock::new();
        lock(FAKES.get_or_init(Default::default))
            .entry(name.to_string())
            .or_default()
            .clone()
    }

    pub(crate) fn events(&self) -> Vec<String> {
        lock(&self.events).clone()
    }

    pub(crate) fn event_index(&self, name: &str) -> Option<usize> {
        self.events().iter().position(|e| e == name)
    }

    pub(crate) fn host(&self) -> HostPtr {
        lock(&self.host).expect("实例尚未创建")
    }

    pub(crate) fn call(&self, i: usize) -> SeenCall {
        lock(&self.calls)[i].clone()
    }

    /// 收到的、方法名为 `method` 的全部调用。
    pub(crate) fn calls_of(&self, method: &str) -> Vec<SeenCall> {
        lock(&self.calls)
            .iter()
            .filter(|c| c.method == method)
            .cloned()
            .collect()
    }

    pub(crate) fn stream(&self, sid: u64) -> Arc<FakeStream> {
        lock(&self.streams)
            .get(&sid)
            .cloned()
            .unwrap_or_else(|| panic!("假插件上没有流 {sid}"))
    }

    /// 预先登记一条插件作为消费者的流（插件自己分配奇数 `sid`），
    /// 之后内核转发过来的帧、额度都记在这里。
    pub(crate) fn expect_stream(
        &self,
        sid: u64,
        initial_credit: u64,
        auto_grant: bool,
    ) -> Arc<FakeStream> {
        let stream = Arc::new(FakeStream {
            credit: Credit::new(initial_credit),
            recv: Mutex::new(Vec::new()),
            auto_grant,
            echo_end: false,
        });
        lock(&self.streams).insert(sid, stream.clone());
        stream
    }

    fn log(&self, what: &str) {
        lock(&self.events).push(what.to_string());
    }
}

struct FakeInstance {
    fake: Arc<Fake>,
    host: HostPtr,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

impl FakeInstance {
    fn spawn(&self, f: impl FnOnce() + Send + 'static) {
        lock(&self.threads).push(std::thread::spawn(f));
    }
}

/// # Safety
///
/// `this` 必须是 `fake_create` 交出的指针，且实例尚未销毁。
unsafe fn inst<'a>(this: *mut c_void) -> &'a FakeInstance {
    unsafe { &*this.cast::<FakeInstance>() }
}

// ---------------------------------------------------------------------------
// 完成辅助
// ---------------------------------------------------------------------------

fn complete_ok(done: &ZCompletion, payload: &[u8], codec: u8) {
    let result = ZResult::ok(ZBytes::borrowed(payload), codec);
    // SAFETY: `done` 来自内核，按 ABI 约定可以在任意线程调用；载荷是借用的，内核在返回前复制。
    unsafe { (done.complete)(done.ctx, result) }
}

fn complete_err(done: &ZCompletion, code: u32, message: &str) {
    // 与 SDK 一致：`Unavailable` 与 `PluginFault` 默认可重试
    let retryable = matches!(code, status::UNAVAILABLE | status::PLUGIN_FAULT);
    let result = ZResult::err(code, retryable, ZBytes::borrowed(message.as_bytes()));
    // SAFETY: 同 `complete_ok`。
    unsafe { (done.complete)(done.ctx, result) }
}

/// 带句柄数组的完成。`handles` 是原样的字节（可以故意写成非法的），缓冲带释放计数。
fn complete_with_handles(done: &ZCompletion, fake: &Fake, ok: bool, handles: &[u8]) {
    let mut result = if ok {
        ZResult::ok(ZBytes::borrowed(b"ok"), codec::RAW)
    } else {
        ZResult::err(
            status::INTERNAL,
            false,
            ZBytes::borrowed("带句柄的失败（测试注入）".as_bytes()),
        )
    };
    result.handles = counted(handles, &fake.handles_released);
    // SAFETY: 同 `complete_ok`；`handles` 缓冲所有权转移给内核，内核恰好释放一次。
    unsafe { (done.complete)(done.ctx, result) }
}

/// 把十进制、逗号分隔的编号编码成句柄数组（编号原样写入，可以带 `BORROW_FLAG`）。
fn raw_handle_list(payload: &[u8]) -> Vec<u8> {
    String::from_utf8_lossy(payload)
        .split(',')
        .filter(|item| !item.is_empty())
        .flat_map(|item| item.parse::<u64>().expect("十进制编号").to_le_bytes())
        .collect()
}

fn string_list(bytes: &ZBytes) -> Vec<String> {
    // SAFETY: 调用方保证缓冲有效（尚未 release）。
    StrList::new(unsafe { bytes.as_slice() })
        .map(|item| String::from_utf8(item.expect("列表编码正确").to_vec()).expect("UTF-8"))
        .collect()
}

/// 接管内核交来的 `ZCall`：复制并释放每个缓冲。
fn take_call(mut call: ZCall) -> SeenCall {
    // SAFETY: 内核按值转移了所有权，缓冲在 `release` 之前有效；先复制再释放。
    unsafe {
        let origin_items = string_list(&call.origin);
        let header_items = string_list(&call.headers);
        let seen = SeenCall {
            call_id: call.call_id,
            method: String::from_utf8(call.method.as_slice().to_vec()).unwrap(),
            payload: call.payload.as_slice().to_vec(),
            codec: call.codec,
            caller: String::from_utf8(call.caller.as_slice().to_vec()).unwrap(),
            origin: origin_items
                .chunks(3)
                .map(|t| (t[0].clone(), t[1].clone(), t[2].clone()))
                .collect(),
            traceparent: String::from_utf8(call.traceparent.as_slice().to_vec()).unwrap(),
            headers: header_items
                .chunks(2)
                .map(|kv| (kv[0].clone(), kv[1].clone()))
                .collect(),
            deadline_ms: call.deadline_ms,
            handles: zpf_abi::HandleList::new(call.handles.as_slice())
                .map(|item| {
                    let (id, borrow) = item.expect("内核交来的句柄数组长度合法");
                    assert!(!borrow, "内核交给插件的句柄不带 borrow 标志");
                    id
                })
                .collect(),
            object_id: call.object_id,
        };
        call.method.release();
        call.payload.release();
        call.caller.release();
        call.origin.release();
        call.traceparent.release();
        call.headers.release();
        call.handles.release();
        seen
    }
}

// ---------------------------------------------------------------------------
// extern "C" 假插件
// ---------------------------------------------------------------------------

unsafe extern "C" fn fake_init(this: *mut c_void, mut config: ZBytes, done: ZCompletion) {
    // SAFETY: `this` 来自 `fake_create`，内核保证存活期间有效；`config` 的所有权已转移给我们。
    let me = unsafe { inst(this) };
    unsafe {
        *lock(&me.fake.config) = Some(config.as_slice().to_vec());
        config.release();
    }
    me.fake.log("init");
    let api = me.host.api();
    for interface in lock(&me.fake.register).clone() {
        // SAFETY: 宿主函数表有效；字符串参数是借用的。
        let result = unsafe {
            (api.register)(
                api.host,
                ZBytes::borrowed(interface.as_bytes()),
                ZBytes::EMPTY,
            )
        };
        let result = NativeResult::from_raw(result);
        assert_eq!(
            result.code,
            status::OK,
            "假插件 init 里注册 {interface} 失败"
        );
    }
    let fail = me.fake.fail_init.load(Ordering::SeqCst);
    me.spawn(move || {
        if fail {
            complete_err(&done, status::INTERNAL, "init 失败（测试注入）");
        } else {
            complete_ok(&done, b"", codec::RAW);
        }
    });
}

unsafe extern "C" fn fake_start(this: *mut c_void, done: ZCompletion) {
    // SAFETY: 同 `fake_init`。
    let me = unsafe { inst(this) };
    me.fake.log("start");
    let fail = me.fake.fail_start.load(Ordering::SeqCst);
    me.spawn(move || {
        if fail {
            complete_err(&done, status::UNAVAILABLE, "start 失败（测试注入）");
        } else {
            complete_ok(&done, b"", codec::RAW);
        }
    });
}

unsafe extern "C" fn fake_stop(this: *mut c_void, done: ZCompletion) {
    // SAFETY: 同 `fake_init`。
    let me = unsafe { inst(this) };
    me.fake.log("stop");
    let fail = me.fake.fail_stop.load(Ordering::SeqCst);
    me.spawn(move || {
        if fail {
            complete_err(&done, status::INTERNAL, "stop 失败（测试注入）");
        } else {
            complete_ok(&done, b"", codec::RAW);
        }
    });
}

unsafe extern "C" fn fake_invoke(this: *mut c_void, call: ZCall, done: ZCompletion) {
    // SAFETY: 同 `fake_init`。
    let me = unsafe { inst(this) };
    let seen = take_call(call);
    lock(&me.fake.calls).push(seen.clone());
    let fake = me.fake.clone();
    let method = seen.method.clone();
    match method.as_str() {
        // 在 `invoke` 返回之前就完成：ABI 允许 `done` 在函数返回前被调用
        "sync" => complete_ok(&done, b"sync", seen.codec),
        "echo" | "meta" => me.spawn(move || {
            let mut reply = b"fake:".to_vec();
            reply.extend_from_slice(&seen.payload);
            complete_ok(&done, &reply, seen.codec);
        }),
        // 一直挂起，直到被 `cancel`
        "hold" => lock(&fake.held).push((seen.call_id, done)),
        // 同一个 `done` 调用三次，后两次必须被忽略
        "dup" => me.spawn(move || {
            complete_ok(&done, b"first", codec::RAW);
            complete_err(&done, status::INTERNAL, "second");
            complete_ok(&done, b"third", codec::RAW);
            fake.dup_finished.store(true, Ordering::SeqCst);
        }),
        // 内核转来的 `$release`：只记录（上面已经记了），成功完成
        "$release" => complete_ok(&done, b"", codec::RAW),
        // 载荷是十进制、逗号分隔的编号：原样放进成功应答的 `handles`
        "reply-handles" => me.spawn(move || {
            complete_with_handles(&done, &fake, true, &raw_handle_list(&seen.payload));
        }),
        // 同上，但是以失败状态完成
        "fail-with-handles" => me.spawn(move || {
            complete_with_handles(&done, &fake, false, &raw_handle_list(&seen.payload));
        }),
        // 长度不是 8 的倍数的 `handles`
        "reply-bad-length" => me.spawn(move || {
            complete_with_handles(&done, &fake, true, &[1, 0, 0, 0, 0]);
        }),
        // 被取消之后才完成（此时内核已经注销了完成处理器），应答里带句柄
        "late-handles" => me.spawn(move || {
            let call_id = seen.call_id;
            while !lock(&fake.cancels).contains(&call_id) && !fake.closed.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(5));
            }
            complete_with_handles(&done, &fake, true, &raw_handle_list(&seen.payload));
            fake.late_done.fetch_add(1, Ordering::SeqCst);
        }),
        // 在被调用期间，通过自己的 `ZHostApi.invoke` 对收到的第一个句柄发起 `echo`，把结果当作自己的结果
        "relay" => me.spawn(move || {
            let host = FakeHost::new(&fake);
            let rx = host.invoke(
                seen.handles[0],
                &CallSpec::new(seen.call_id, "echo", b"relay"),
            );
            let result = rx.blocking_recv().expect("完成回调被调用");
            if result.code == status::OK {
                complete_ok(&done, &result.payload, codec::RAW);
            } else {
                complete_err(&done, result.code, "转发失败");
            }
        }),
        // 载荷是十进制的状态码
        "status" => me.spawn(move || {
            let code: u32 = String::from_utf8_lossy(&seen.payload).parse().unwrap();
            complete_err(&done, code, "假插件的失败（测试注入）");
        }),
        other => complete_err(
            &done,
            status::INVALID_ARGUMENT,
            &format!("未知方法 {other}"),
        ),
    }
}

unsafe extern "C" fn fake_cancel(this: *mut c_void, call_id: u64) {
    // SAFETY: 同 `fake_init`。
    let me = unsafe { inst(this) };
    lock(&me.fake.cancels).push(call_id);
    let held = {
        let mut held = lock(&me.fake.held);
        held.iter()
            .position(|(id, _)| *id == call_id)
            .map(|i| held.remove(i).1)
    };
    if let Some(done) = held {
        let fake = me.fake.clone();
        me.spawn(move || {
            complete_err(&done, status::CANCELLED, "调用被取消");
            fake.held_completed.fetch_add(1, Ordering::SeqCst);
        });
    }
}

unsafe extern "C" fn fake_stream_open(
    this: *mut c_void,
    call: ZCall,
    sid: u64,
    params: ZStreamParams,
    done: ZCompletion,
) {
    // SAFETY: 同 `fake_init`。
    let me = unsafe { inst(this) };
    let seen = take_call(call);
    lock(&me.fake.stream_opens).push((sid, params, seen.method.clone()));
    let (auto_grant, echo_end) = match seen.method.as_str() {
        "sink" => (true, true),
        "sink-nogrant" => (false, true),
        _ => (true, false),
    };
    let stream = Arc::new(FakeStream {
        credit: Credit::new(u64::from(params.initial_credit)),
        recv: Mutex::new(Vec::new()),
        auto_grant,
        echo_end,
    });
    if seen.method == "reject" {
        me.spawn(move || complete_err(&done, status::INVALID_ARGUMENT, "拒绝这条流"));
        return;
    }
    lock(&me.fake.streams).insert(sid, stream.clone());
    let host = me.host;
    let fake = me.fake.clone();
    me.spawn(move || {
        complete_ok(&done, b"", codec::RAW);
        if seen.method == "count" {
            let n: usize = String::from_utf8_lossy(&seen.payload).parse().unwrap();
            for i in 0..n {
                // 额度由内核通过 `stream_grant` 归还：这是背压的门控
                if !stream.credit.acquire(&fake.closed) {
                    return;
                }
                host.stream_frame(sid, frame_kind::DATA, 0, i.to_string().as_bytes());
                fake.sent.fetch_add(1, Ordering::SeqCst);
            }
            host.stream_frame(sid, frame_kind::END, 0, b"");
        }
    });
}

unsafe extern "C" fn fake_stream_frame(this: *mut c_void, sid: u64, mut frame: ZFrame) {
    // SAFETY: 同 `fake_init`；帧的所有权已转移给我们。
    let me = unsafe { inst(this) };
    let data = unsafe { frame.data.as_slice().to_vec() };
    unsafe { frame.data.release() };
    let Some(stream) = lock(&me.fake.streams).get(&sid).cloned() else {
        me.fake.unknown_frames.fetch_add(1, Ordering::SeqCst);
        return;
    };
    lock(&stream.recv).push(RecvFrame {
        kind: frame.kind,
        code: frame.code,
        data,
    });
    if frame.kind == frame_kind::DATA && stream.auto_grant {
        me.host.stream_grant(sid, 1);
    }
    if frame.kind == frame_kind::END && stream.echo_end {
        me.host.stream_frame(sid, frame_kind::END, 0, b"");
    }
}

unsafe extern "C" fn fake_stream_grant(this: *mut c_void, sid: u64, credit: u32) {
    // SAFETY: 同 `fake_init`。
    let me = unsafe { inst(this) };
    if let Some(stream) = lock(&me.fake.streams).get(&sid) {
        stream.credit.add(u64::from(credit));
    }
}

unsafe extern "C" fn fake_destroy(this: *mut c_void) {
    // SAFETY: `this` 来自 `Box::into_raw`，`destroy` 只会被调用一次。
    let me = unsafe { Box::from_raw(this.cast::<FakeInstance>()) };
    me.fake.closed.store(true, Ordering::SeqCst);
    // 先等所有线程结束再返回：内核会随后回收 `ZHostApi`，线程不能再碰它
    let threads: Vec<JoinHandle<()>> = lock(&me.threads).drain(..).collect();
    for thread in threads {
        let _ = thread.join();
    }
    me.fake.log("destroy");
    me.fake.destroyed.fetch_add(1, Ordering::SeqCst);
}

static FAKE_VTABLE: ZInstanceVTable = ZInstanceVTable {
    size: size_of::<ZInstanceVTable>(),
    init: fake_init,
    start: fake_start,
    stop: fake_stop,
    invoke: fake_invoke,
    cancel: fake_cancel,
    stream_open: fake_stream_open,
    stream_frame: fake_stream_frame,
    stream_grant: fake_stream_grant,
    destroy: fake_destroy,
    update_grants: None,
};

/// 函数表过小的“坏”实例使用的函数表（只有 `size` 字段有意义）。
static SMALL_VTABLE: ZInstanceVTable = ZInstanceVTable {
    size: size_of::<usize>(),
    init: fake_init,
    start: fake_start,
    stop: fake_stop,
    invoke: fake_invoke,
    cancel: fake_cancel,
    stream_open: fake_stream_open,
    stream_frame: fake_stream_frame,
    stream_grant: fake_stream_grant,
    destroy: fake_destroy,
    update_grants: None,
};

unsafe extern "C" fn fake_create(host: *const ZHostApi, out: *mut ZInstance) -> u32 {
    // SAFETY: `host` 由内核提供，在实例存活期间有效；`plugin_id` 是借用的 UTF-8。
    let api = unsafe { &*host };
    let id = String::from_utf8(unsafe { api.plugin_id.as_slice() }.to_vec()).unwrap();
    let name = id.split('@').next().unwrap();
    let fake = Fake::named(name);
    *lock(&fake.host) = Some(HostPtr(host));
    let instance = Box::new(FakeInstance {
        fake,
        host: HostPtr(host),
        threads: Mutex::new(Vec::new()),
    });
    // SAFETY: `out` 由内核提供，可写。
    unsafe {
        *out = ZInstance {
            this: Box::into_raw(instance).cast::<c_void>(),
            vtable: &FAKE_VTABLE,
        };
    }
    status::OK
}

unsafe extern "C" fn create_failing(_host: *const ZHostApi, _out: *mut ZInstance) -> u32 {
    status::UNAVAILABLE
}

unsafe extern "C" fn create_small_vtable(_host: *const ZHostApi, out: *mut ZInstance) -> u32 {
    // SAFETY: `out` 由内核提供，可写。
    unsafe {
        *out = ZInstance {
            this: std::ptr::null_mut(),
            vtable: &SMALL_VTABLE,
        };
    }
    status::OK
}

unsafe extern "C" fn create_null_vtable(_host: *const ZHostApi, _out: *mut ZInstance) -> u32 {
    status::OK
}

pub(crate) fn entry_with(
    create: unsafe extern "C" fn(*const ZHostApi, *mut ZInstance) -> u32,
) -> ZPluginEntry {
    ZPluginEntry {
        size: size_of::<ZPluginEntry>(),
        abi_major: ABI_MAJOR,
        abi_minor: ABI_MINOR,
        _pad: 0,
        create,
    }
}

pub(crate) fn fake_entry() -> ZPluginEntry {
    entry_with(fake_create)
}

pub(crate) fn failing_entry() -> ZPluginEntry {
    entry_with(create_failing)
}

pub(crate) fn small_vtable_entry() -> ZPluginEntry {
    entry_with(create_small_vtable)
}

pub(crate) fn null_vtable_entry() -> ZPluginEntry {
    entry_with(create_null_vtable)
}

pub(crate) fn factory() -> NativeFactory {
    NativeFactory::new(fake_entry(), None)
}

// ---------------------------------------------------------------------------
// 内核一侧的测试环境
// ---------------------------------------------------------------------------

pub(crate) const PROVIDES_ECHO: &str =
    "[[provides]]\ninterface = \"test.echo/echo@1.0.0\"\nattributes = { vendor = \"zpf\" }";
pub(crate) const REQUIRES_ECHO: &str =
    "[contracts]\n\"test.echo\" = \"^1\"\n[[requires]]\ninterface = \"test.echo/echo@^1\"";

/// 注册表与路由，用来在没有完整 `Kernel` 的情况下装入实例。
pub(crate) struct Env {
    pub registry: Arc<Registry>,
    pub router: Arc<Router>,
    pub faults: mpsc::UnboundedReceiver<InstanceId>,
}

impl Env {
    pub(crate) fn new() -> Self {
        Self::with_limits(StreamLimits::default())
    }

    pub(crate) fn with_limits(limits: StreamLimits) -> Self {
        let registry = Arc::new(Registry::new());
        let (tx, faults) = mpsc::unbounded_channel();
        Self {
            router: Arc::new(Router::new(registry.clone(), limits, tx)),
            registry,
            faults,
        }
    }

    pub(crate) fn host_for(&self, name: &str, extra: &str) -> HostCtx {
        let manifest =
            Arc::new(Manifest::parse(&manifest_toml(name, "1.0.0", extra), "t.toml").unwrap());
        HostCtx::new(
            Caller {
                plugin: manifest.identity(),
                instance: InstanceId::next(),
            },
            manifest,
            self.registry.clone(),
            self.router.clone(),
        )
    }

    /// 发布一个提供 `test.echo/echo@1.0.0` 的纯 Rust 提供者。
    pub(crate) fn publish_mock(&self, mock: MockInstance) -> Arc<MockInstance> {
        let host = self.host_for("test.echo", PROVIDES_ECHO);
        host.register("test.echo/echo@1.0.0", &[]).unwrap();
        let mock = Arc::new(mock);
        let slot = InstanceSlot::new(host.instance_id(), host.plugin_id().clone(), mock.clone());
        self.registry.publish(&slot);
        mock
    }
}

/// 装入并（可选）初始化、启动的一个假插件。
pub(crate) struct Running {
    pub native: Arc<NativeInstance>,
    pub instance: Arc<dyn Instance>,
    pub fake: Arc<Fake>,
    pub host: HostCtx,
    /// 与内核启动时一样，装入后立即登记到路由（匿名服务需要它找到提供者自己）
    pub slot: Arc<InstanceSlot>,
}

/// 只装入（`create`）一个假插件，不初始化。
pub(crate) async fn load(env: &Env, name: &str, extra: &str) -> Running {
    let fake = Fake::named(name);
    let host = env.host_for(name, extra);
    let native = Arc::new(factory().create_instance(host.clone()).unwrap());
    let slot = InstanceSlot::new(host.instance_id(), host.plugin_id().clone(), native.clone());
    env.router.attach_slot(&slot);
    Running {
        instance: native.clone(),
        native,
        fake,
        host,
        slot,
    }
}

/// 装入、`init`、`start`，并把它发布到注册表（提供者需要）。
pub(crate) async fn load_and_start(env: &Env, name: &str, extra: &str) -> Running {
    let running = load(env, name, extra).await;
    running.instance.init(Bytes::new()).await.unwrap();
    running.instance.start().await.unwrap();
    env.registry.publish(&running.slot);
    running
}

// ---------------------------------------------------------------------------
// 测试一侧扮演插件、通过 ZHostApi 回调内核
// ---------------------------------------------------------------------------

/// 一次插件发起的调用的描述。字节缓冲由它持有，`ZCall` 借用它们。
pub(crate) struct CallSpec {
    pub call_id: u64,
    pub method: String,
    pub payload: Vec<u8>,
    pub codec: u8,
    pub traceparent: String,
    pub deadline_ms: u64,
    origin: Vec<u8>,
    headers: Vec<u8>,
    handles: Vec<u8>,
}

fn encode(items: &[&[u8]]) -> Vec<u8> {
    items
        .iter()
        .flat_map(|i| {
            let mut v = (i.len() as u32).to_le_bytes().to_vec();
            v.extend_from_slice(i);
            v
        })
        .collect()
}

impl CallSpec {
    pub(crate) fn new(call_id: u64, method: &str, payload: &[u8]) -> Self {
        Self {
            call_id,
            method: method.to_string(),
            payload: payload.to_vec(),
            codec: codec::RAW,
            traceparent: String::new(),
            deadline_ms: 0,
            origin: Vec::new(),
            headers: Vec::new(),
            handles: Vec::new(),
        }
    }

    /// 请求里的句柄：每个是 `own`（编号原样）或 `borrow`（`BORROW_FLAG | 编号`）。
    pub(crate) fn handles(mut self, items: &[u64]) -> Self {
        self.handles = items.iter().flat_map(|h| h.to_le_bytes()).collect();
        self
    }

    /// 原样的句柄字节（可以故意写成长度非法的）。
    pub(crate) fn raw_handles(mut self, bytes: Vec<u8>) -> Self {
        self.handles = bytes;
        self
    }

    pub(crate) fn origin(mut self, chain: &[PluginId]) -> Self {
        let items: Vec<String> = chain
            .iter()
            .flat_map(|p| [p.name.clone(), p.version.to_string(), p.publisher.clone()])
            .collect();
        let refs: Vec<&[u8]> = items.iter().map(|s| s.as_bytes()).collect();
        self.origin = encode(&refs);
        self
    }

    pub(crate) fn raw_origin(mut self, items: &[&str]) -> Self {
        let refs: Vec<&[u8]> = items.iter().map(|s| s.as_bytes()).collect();
        self.origin = encode(&refs);
        self
    }

    pub(crate) fn raw_origin_bytes(mut self, bytes: Vec<u8>) -> Self {
        self.origin = bytes;
        self
    }

    pub(crate) fn headers(mut self, pairs: &[(&str, &str)]) -> Self {
        let refs: Vec<&[u8]> = pairs
            .iter()
            .flat_map(|(k, v)| [k.as_bytes(), v.as_bytes()])
            .collect();
        self.headers = encode(&refs);
        self
    }

    pub(crate) fn traceparent(mut self, tp: &str) -> Self {
        self.traceparent = tp.to_string();
        self
    }

    pub(crate) fn deadline_ms(mut self, ms: u64) -> Self {
        self.deadline_ms = ms;
        self
    }

    /// 借用自己的缓冲生成 `ZCall`（`release == None`），内核在宿主函数返回前复制。
    pub(crate) fn to_z(&self) -> ZCall {
        ZCall {
            call_id: self.call_id,
            method: ZBytes::borrowed(self.method.as_bytes()),
            payload: ZBytes::borrowed(&self.payload),
            codec: self.codec,
            _pad: [0; 7],
            caller: ZBytes::EMPTY,
            origin: ZBytes::borrowed(&self.origin),
            traceparent: ZBytes::borrowed(self.traceparent.as_bytes()),
            headers: ZBytes::borrowed(&self.headers),
            handles: ZBytes::borrowed(&self.handles),
            deadline_ms: self.deadline_ms,
            // 插件发起调用时填的 `object_id` 会被内核忽略：故意填一个非零值来验证
            object_id: 0xDEAD,
        }
    }

    /// 与 [`CallSpec::to_z`] 相同，但每个缓冲都带释放函数，每释放一个计数加 1。
    pub(crate) fn to_counted_z(&self, counter: &Arc<AtomicUsize>) -> ZCall {
        ZCall {
            call_id: self.call_id,
            method: counted(self.method.as_bytes(), counter),
            payload: counted(&self.payload, counter),
            codec: self.codec,
            _pad: [0; 7],
            caller: counted(b"", counter),
            origin: counted(&self.origin, counter),
            traceparent: counted(self.traceparent.as_bytes(), counter),
            headers: counted(&self.headers, counter),
            // 没有句柄时保持空缓冲（不带释放函数），已有的释放计数断言不变
            handles: if self.handles.is_empty() {
                ZBytes::EMPTY
            } else {
                counted(&self.handles, counter)
            },
            deadline_ms: self.deadline_ms,
            object_id: 0xDEAD,
        }
    }
}

struct CountedBuf {
    _data: Vec<u8>,
    counter: Arc<AtomicUsize>,
}

unsafe extern "C" fn release_counted(owner: *mut c_void) {
    // SAFETY: `owner` 来自 `counted` 里的 `Box::into_raw`，每个缓冲只释放一次。
    let buf = unsafe { Box::from_raw(owner.cast::<CountedBuf>()) };
    buf.counter.fetch_add(1, Ordering::SeqCst);
}

/// 带释放计数的缓冲，用来验证内核确实释放了转移给它的缓冲。
pub(crate) fn counted(data: &[u8], counter: &Arc<AtomicUsize>) -> ZBytes {
    let owner = Box::new(CountedBuf {
        _data: data.to_vec(),
        counter: counter.clone(),
    });
    ZBytes {
        ptr: owner._data.as_ptr(),
        len: owner._data.len(),
        owner: Box::into_raw(owner).cast::<c_void>(),
        release: Some(release_counted),
    }
}

struct DoneCtx {
    tx: oneshot::Sender<NativeResult>,
    fake: Arc<Fake>,
}

unsafe extern "C" fn test_done(ctx: *mut c_void, result: ZResult) {
    // SAFETY: `ctx` 来自 `FakeHost::completion` 里的 `Box::into_raw`，内核恰好调用一次。
    let ctx = unsafe { Box::from_raw(ctx.cast::<DoneCtx>()) };
    let result = NativeResult::from_raw(result);
    ctx.fake.log(&format!("host-done:{}", result.code));
    let _ = ctx.tx.send(result);
}

/// 测试一侧扮演插件，通过 `ZHostApi` 回调内核。
pub(crate) struct FakeHost {
    fake: Arc<Fake>,
    ptr: HostPtr,
}

impl FakeHost {
    pub(crate) fn new(fake: &Arc<Fake>) -> Self {
        Self {
            fake: fake.clone(),
            ptr: fake.host(),
        }
    }

    pub(crate) fn completion(&self) -> (ZCompletion, oneshot::Receiver<NativeResult>) {
        let (tx, rx) = oneshot::channel();
        let ctx = Box::into_raw(Box::new(DoneCtx {
            tx,
            fake: self.fake.clone(),
        }));
        (
            ZCompletion {
                ctx: ctx.cast::<c_void>(),
                complete: test_done,
            },
            rx,
        )
    }

    pub(crate) fn register(&self, interface: &str, attrs: &[(&str, &str)]) -> NativeResult {
        let refs: Vec<&[u8]> = attrs
            .iter()
            .flat_map(|(k, v)| [k.as_bytes(), v.as_bytes()])
            .collect();
        let attrs = encode(&refs);
        let api = self.ptr.api();
        // SAFETY: 函数表有效；字符串参数借用。
        NativeResult::from_raw(unsafe {
            (api.register)(
                api.host,
                ZBytes::borrowed(interface.as_bytes()),
                ZBytes::borrowed(&attrs),
            )
        })
    }

    pub(crate) fn register_anonymous(&self, token: u64) -> NativeResult {
        let api = self.ptr.api();
        // SAFETY: 同上。
        NativeResult::from_raw(unsafe { (api.register_anonymous)(api.host, token) })
    }

    pub(crate) fn lookup_one(&self, req: &str, selector: &str, mode: u8) -> NativeResult {
        let api = self.ptr.api();
        // SAFETY: 同上。
        NativeResult::from_raw(unsafe {
            (api.lookup_one)(
                api.host,
                ZBytes::borrowed(req.as_bytes()),
                ZBytes::borrowed(selector.as_bytes()),
                mode,
            )
        })
    }

    pub(crate) fn lookup_all(&self, req: &str, selector: &str) -> NativeResult {
        let api = self.ptr.api();
        // SAFETY: 同上。
        NativeResult::from_raw(unsafe {
            (api.lookup_all)(
                api.host,
                ZBytes::borrowed(req.as_bytes()),
                ZBytes::borrowed(selector.as_bytes()),
            )
        })
    }

    pub(crate) fn release_handle(&self, handle: u64) -> NativeResult {
        let api = self.ptr.api();
        // SAFETY: 同上。
        NativeResult::from_raw(unsafe { (api.release_handle)(api.host, handle) })
    }

    pub(crate) fn log(&self, level: u32, message: &str) {
        let api = self.ptr.api();
        // SAFETY: 同上。
        unsafe { (api.log)(api.host, level, ZBytes::borrowed(message.as_bytes())) }
    }

    pub(crate) fn invoke(&self, handle: u64, spec: &CallSpec) -> oneshot::Receiver<NativeResult> {
        self.invoke_z(handle, spec.to_z())
    }

    pub(crate) fn invoke_z(&self, handle: u64, call: ZCall) -> oneshot::Receiver<NativeResult> {
        let (done, rx) = self.completion();
        let api = self.ptr.api();
        // SAFETY: 同上；`call` 的缓冲在本函数返回前有效（或带释放函数、所有权转移）。
        unsafe { (api.invoke)(api.host, handle, call, done) };
        rx
    }

    pub(crate) fn cancel(&self, call_id: u64) {
        let api = self.ptr.api();
        // SAFETY: 同上。
        unsafe { (api.cancel)(api.host, call_id) }
    }

    pub(crate) fn open_stream(
        &self,
        handle: u64,
        spec: &CallSpec,
        sid: u64,
    ) -> oneshot::Receiver<NativeResult> {
        self.open_stream_z(handle, spec.to_z(), sid)
    }

    pub(crate) fn open_stream_z(
        &self,
        handle: u64,
        call: ZCall,
        sid: u64,
    ) -> oneshot::Receiver<NativeResult> {
        let (done, rx) = self.completion();
        let api = self.ptr.api();
        // SAFETY: 同 `invoke_z`。
        unsafe { (api.open_stream)(api.host, handle, call, sid, done) };
        rx
    }

    pub(crate) fn stream_frame(&self, sid: u64, kind: u32, code: u32, data: &[u8]) {
        self.ptr.stream_frame(sid, kind, code, data);
    }

    pub(crate) fn stream_frame_z(&self, sid: u64, frame: ZFrame) {
        let api = self.ptr.api();
        // SAFETY: 同 `invoke_z`。
        unsafe { (api.stream_frame)(api.host, sid, frame) }
    }

    pub(crate) fn stream_grant(&self, sid: u64, credit: u32) {
        self.ptr.stream_grant(sid, credit);
    }
}

/// 把 8 字节小端的返回值解成 `u64`。
pub(crate) fn le_u64(result: &NativeResult) -> u64 {
    assert_eq!(result.code, status::OK, "期望成功，实际是 {}", result.code);
    u64::from_le_bytes(result.payload[..8].try_into().unwrap())
}

/// 解出应答里的句柄数组（编号不应带 borrow 标志）。
pub(crate) fn handles_of(result: &NativeResult) -> Vec<u64> {
    zpf_abi::HandleList::new(&result.handles)
        .map(|item| {
            let (id, borrow) = item.expect("应答的句柄数组长度合法");
            assert!(!borrow, "应答里的句柄都是 own");
            id
        })
        .collect()
}

/// 轮询等待条件成立，超时则 panic。
pub(crate) async fn wait_until(what: &str, cond: impl Fn() -> bool) {
    for _ in 0..1000 {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("等待超时: {what}");
}

/// 带超时地等待一个 Future，避免测试挂死。
pub(crate) async fn within<T>(fut: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(10), fut)
        .await
        .expect("等待超时")
}

/// 一个永不取消的令牌，给直接构造的流用。
pub(crate) fn no_cancel() -> CancellationToken {
    CancellationToken::new()
}
