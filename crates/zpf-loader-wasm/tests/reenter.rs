//! Task C5：组件自调用重入（`reenter`）测试。
//!
//! 覆盖：
//! - `serial`（默认池大小 1）探针在 `handle-invoke` 里通过 `host.invoke` 调用自身：
//!   内层立即得到 `Unavailable`（`code == 2`，`retryable == true`）不排队死锁，外层正常返回 `OK`，
//!   随后普通调用仍正常成功（含内层入站 `own` 句柄被立即回收不泄漏）；
//! - 带真实内核风格 `ZHostApi.plugin_id` + `ZCall.origin` 链路的直接自调用（`A -> A`）与
//!   两跳间接自调用（`A -> B -> A`）均立即返回 `Unavailable` 且外层正常完成，同时非重入的外部并发调用正常排队完成；
//! - `pooled`（`pool_size = 2`）下第 1 次重入成功调度到空闲槽位 1，在槽位 1 内再次嵌套重入时
//!   因 2 个槽位全忙立即得到 `Unavailable`，且外两层均正常返回成功。

mod common;

use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::size_of;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use common::{
    decode_str_list, encode_handles, encode_str_list, init_and_start, noop_register_loader,
    owned_zbytes, permissions_for, plain_inbound, probe_wasm, release_call, slice_of, text,
    PUBLISHER_ALPHA, PUBLISHER_BETA, PUBLISHER_DRIVER,
};
use tempfile::TempDir;
use zpf_abi::{codec, handle, status, ZBytes, ZCall, ZCompletion, ZFrame, ZHostApi, ZResult};
use zpf_loader_wasm::{GuestOutcome, RawInbound, TestInstance};

struct PendingPark {
    done: ZCompletion,
}

// SAFETY: `ZCompletion` 按 ABI 约定可跨线程完成一次。
unsafe impl Send for PendingPark {}

struct RouterNode {
    /// 内核 `ZHostApi.plugin_id` 文本（`名称@版本#短指纹`）；为空表示模拟无 `plugin_id` 的简易假内核。
    plugin_id: Vec<u8>,
    /// 内核追加进 `ZCall.origin` 的完整三元组 `[name, version, publisher]`。
    origin_triple: Option<[String; 3]>,
    inst: Mutex<Option<Arc<TestInstance>>>,
}

#[derive(Default)]
struct FakeRouter {
    nodes: Mutex<HashMap<usize, Arc<RouterNode>>>,
    routes: Mutex<HashMap<String, u64>>,
    handles: Mutex<HashMap<u64, usize>>,
    next_call_id: AtomicU64,
    next_reg_id: AtomicU64,
    released_handles: Mutex<Vec<u64>>,
    parked: Mutex<HashMap<String, PendingPark>>,
    bg_threads: Mutex<Vec<std::thread::JoinHandle<()>>>,
    cv: Condvar,
}

struct NodeCtx {
    router: Arc<FakeRouter>,
    node_id: usize,
}

impl FakeRouter {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            next_call_id: AtomicU64::new(10_000),
            next_reg_id: AtomicU64::new(100),
            ..Self::default()
        })
    }

    fn register_node(
        self: &Arc<Self>,
        node_id: usize,
        plugin_id: &[u8],
        origin_triple: Option<[&str; 3]>,
        provided_ifaces: &[&str],
    ) -> Box<NodeCtx> {
        let node = Arc::new(RouterNode {
            plugin_id: plugin_id.to_vec(),
            origin_triple: origin_triple
                .map(|[n, v, p]| [n.to_string(), v.to_string(), p.to_string()]),
            inst: Mutex::new(None),
        });
        self.nodes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(node_id, node);

        let mut routes = self.routes.lock().unwrap_or_else(|e| e.into_inner());
        let mut handles = self.handles.lock().unwrap_or_else(|e| e.into_inner());
        for (idx, iface) in provided_ifaces.iter().enumerate() {
            let h = ((node_id as u64 + 1) << 16) | (idx as u64 + 1);
            routes.insert((*iface).to_string(), h);
            handles.insert(h, node_id);
        }

        Box::new(NodeCtx {
            router: Arc::clone(self),
            node_id,
        })
    }

    fn bind_instance(&self, node_id: usize, inst: Arc<TestInstance>) {
        let nodes = self.nodes.lock().unwrap_or_else(|e| e.into_inner());
        let node = nodes.get(&node_id).expect("节点已注册");
        *node.inst.lock().unwrap_or_else(|e| e.into_inner()) = Some(inst);
    }

    fn detach_all_instances(&self) {
        let handles: Vec<_> = self
            .bg_threads
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
            .collect();
        for h in handles {
            let _ = h.join();
        }
        let nodes = self.nodes.lock().unwrap_or_else(|e| e.into_inner());
        for node in nodes.values() {
            let _ = node.inst.lock().unwrap_or_else(|e| e.into_inner()).take();
        }
    }

    fn released_handles(&self) -> Vec<u64> {
        self.released_handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn wait_parked(&self, tag: &str, timeout: Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        let mut guard = self.parked.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if guard.contains_key(tag) {
                return true;
            }
            let now = std::time::Instant::now();
            if now >= deadline {
                return false;
            }
            let (next, _) = self
                .cv
                .wait_timeout(guard, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            guard = next;
        }
    }

    fn release_parked(&self, tag: &str, reply: &[u8]) -> bool {
        let item = self
            .parked
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(tag);
        let Some(pending) = item else {
            return false;
        };
        self.cv.notify_all();
        let res = ZResult::ok(owned_zbytes(reply), codec::RAW);
        unsafe { (pending.done.complete)(pending.done.ctx, res) };
        true
    }
}

unsafe extern "C" fn router_register(
    host: *mut c_void,
    mut iface: ZBytes,
    mut attrs: ZBytes,
) -> ZResult {
    unsafe {
        iface.release();
        attrs.release();
    }
    let ctx = unsafe { &*host.cast::<NodeCtx>() };
    let id = ctx.router.next_reg_id.fetch_add(1, Ordering::SeqCst);
    ZResult::ok(owned_zbytes(&id.to_le_bytes()), codec::RAW)
}

unsafe extern "C" fn router_register_anon(_host: *mut c_void, _token: u64) -> ZResult {
    ZResult::ok(owned_zbytes(&1u64.to_le_bytes()), codec::RAW)
}

unsafe extern "C" fn router_lookup_one(
    host: *mut c_void,
    mut req: ZBytes,
    mut sel: ZBytes,
    _mode: u8,
) -> ZResult {
    let iface = String::from_utf8_lossy(unsafe { slice_of(&req) }).into_owned();
    unsafe {
        req.release();
        sel.release();
    }
    let ctx = unsafe { &*host.cast::<NodeCtx>() };
    if iface == "test.driver/probe@^1" {
        // 特殊驱动门控目标句柄
        return ZResult::ok(owned_zbytes(&u64::MAX.to_le_bytes()), codec::RAW);
    }
    let handle_opt = ctx
        .router
        .routes
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&iface)
        .copied();
    match handle_opt {
        Some(h) => ZResult::ok(owned_zbytes(&h.to_le_bytes()), codec::RAW),
        None => ZResult::err(
            status::NOT_FOUND,
            false,
            owned_zbytes(format!("未找到路由 `{iface}`").as_bytes()),
        ),
    }
}

unsafe extern "C" fn router_lookup_all(
    _host: *mut c_void,
    mut req: ZBytes,
    mut sel: ZBytes,
) -> ZResult {
    unsafe {
        req.release();
        sel.release();
    }
    ZResult::ok(ZBytes::EMPTY, codec::RAW)
}

unsafe extern "C" fn router_invoke(
    host: *mut c_void,
    target: u64,
    mut call: ZCall,
    done: ZCompletion,
) {
    let ctx = unsafe { &*host.cast::<NodeCtx>() };
    let method = String::from_utf8_lossy(unsafe { slice_of(&call.method) }).into_owned();
    let payload = unsafe { slice_of(&call.payload) }.to_vec();
    let codec_byte = call.codec;
    let origin_in = unsafe { slice_of(&call.origin) }.to_vec();
    let traceparent = unsafe { slice_of(&call.traceparent) }.to_vec();
    let headers = unsafe { slice_of(&call.headers) }.to_vec();
    let handles = unsafe { slice_of(&call.handles) }.to_vec();
    let deadline_ms = call.deadline_ms;
    let object_id = call.object_id;
    unsafe { release_call(&mut call) };

    if target == u64::MAX && method == "park" {
        let text_payload = String::from_utf8_lossy(&payload).into_owned();
        let tag = text_payload
            .split_once(':')
            .map(|(t, _)| t.to_string())
            .unwrap_or(text_payload);
        ctx.router
            .parked
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(tag, PendingPark { done });
        ctx.router.cv.notify_all();
        return;
    }

    let caller_node = ctx
        .router
        .nodes
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&ctx.node_id)
        .cloned();
    let target_node_id = ctx
        .router
        .handles
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&target)
        .copied();
    let target_inst = target_node_id
        .and_then(|nid| {
            ctx.router
                .nodes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&nid)
                .cloned()
        })
        .and_then(|node| node.inst.lock().unwrap_or_else(|e| e.into_inner()).clone());

    let Some(target_inst) = target_inst else {
        let res = ZResult::err(
            status::UNAVAILABLE,
            true,
            owned_zbytes("目标插件实例不存在".as_bytes()),
        );
        unsafe { (done.complete)(done.ctx, res) };
        return;
    };

    // 对齐真实内核 `Router::invoke`：在调用方传入的入站 `origin` 后追加调用方插件自身的三元组，并填写 `caller`。
    let (caller_bytes, next_origin) = match caller_node.and_then(|n| {
        n.origin_triple
            .clone()
            .map(|triple| (n.plugin_id.clone(), triple))
    }) {
        Some((pid, [name, ver, pub_fp])) => {
            let mut items = decode_str_list(&origin_in);
            items.push(name);
            items.push(ver);
            items.push(pub_fp);
            let refs: Vec<&str> = items.iter().map(String::as_str).collect();
            (pid, encode_str_list(&refs))
        }
        None => (Vec::new(), origin_in),
    };

    let routed_call_id = ctx.router.next_call_id.fetch_add(1, Ordering::SeqCst);
    let rx = target_inst.invoke_raw(RawInbound {
        call_id: routed_call_id,
        object_id,
        method,
        payload,
        codec: codec_byte,
        caller: caller_bytes,
        origin: next_origin,
        traceparent,
        headers,
        handles,
        deadline_ms,
    });

    // 在独立桥接线程将内层 `GuestOutcome` 转换回外层 `ZCompletion`，绝不阻塞当前工作线程。
    let pending = PendingPark { done };
    let handle = std::thread::spawn(move || {
        let done = pending;
        let zres = match rx.recv_timeout(Duration::from_secs(5)) {
            Ok(outcome) => outcome_to_zresult(outcome),
            Err(_) => ZResult::err(
                status::DEADLINE_EXCEEDED,
                false,
                owned_zbytes("假内核等待内层调用超时（疑似发生重入死锁）".as_bytes()),
            ),
        };
        unsafe { (done.done.complete)(done.done.ctx, zres) };
    });
    ctx.router
        .bg_threads
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(handle);
}

fn outcome_to_zresult(outcome: GuestOutcome) -> ZResult {
    if outcome.code == status::OK {
        let mut res = ZResult::ok(owned_zbytes(&outcome.payload), outcome.codec);
        if !outcome.handles.is_empty() {
            res.handles = owned_zbytes(&encode_handles(&outcome.handles));
        }
        res
    } else {
        let mut res = ZResult::err(
            outcome.code,
            outcome.retryable,
            owned_zbytes(&outcome.payload),
        );
        if let Some(details) = outcome.details.as_deref().filter(|d| !d.is_empty()) {
            res.details = owned_zbytes(details);
        }
        if outcome.code == status::PLUGIN_FAULT && !outcome.fatal {
            res._pad[0] = 1;
        }
        res
    }
}

unsafe extern "C" fn router_cancel(_host: *mut c_void, _call_id: u64) {}

unsafe extern "C" fn router_open_stream(
    host: *mut c_void,
    target: u64,
    mut call: ZCall,
    sid: u64,
    done: ZCompletion,
) {
    let ctx = unsafe { &*host.cast::<NodeCtx>() };
    let method = String::from_utf8_lossy(unsafe { slice_of(&call.method) }).into_owned();
    let payload = unsafe { slice_of(&call.payload) }.to_vec();
    unsafe { release_call(&mut call) };

    let target_node_id = ctx
        .router
        .handles
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&target)
        .copied();
    let target_inst = target_node_id
        .and_then(|nid| {
            ctx.router
                .nodes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&nid)
                .cloned()
        })
        .and_then(|node| node.inst.lock().unwrap_or_else(|e| e.into_inner()).clone());

    let Some(target_inst) = target_inst else {
        let res = ZResult::err(
            status::UNAVAILABLE,
            true,
            owned_zbytes("目标插件实例不存在".as_bytes()),
        );
        unsafe { (done.complete)(done.ctx, res) };
        return;
    };

    let routed_call_id = ctx.router.next_call_id.fetch_add(1, Ordering::SeqCst);
    // 入站流编号使用偶数避免与出站奇数 sid 碰撞
    let inbound_sid = sid.saturating_mul(2).max(2);
    let rx = target_inst.begin_stream(routed_call_id, inbound_sid, &method, &payload, 4, 1024);
    let pending = PendingPark { done };
    let handle = std::thread::spawn(move || {
        let done = pending;
        let zres = match rx.recv_timeout(Duration::from_secs(5)) {
            Ok(outcome) if outcome.code == status::OK => {
                // `open_stream` 成功时 payload 是 ZStreamParams（8 字节：initial_credit=4, max_frame_size=1024）
                let mut params = Vec::with_capacity(8);
                params.extend_from_slice(&4u32.to_le_bytes());
                params.extend_from_slice(&1024u32.to_le_bytes());
                ZResult::ok(owned_zbytes(&params), codec::RAW)
            }
            Ok(outcome) => outcome_to_zresult(outcome),
            Err(_) => ZResult::err(
                status::DEADLINE_EXCEEDED,
                false,
                owned_zbytes("假内核等待流打开超时（疑似重入死锁）".as_bytes()),
            ),
        };
        unsafe { (done.done.complete)(done.done.ctx, zres) };
    });
    ctx.router
        .bg_threads
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(handle);
}

unsafe extern "C" fn router_stream_frame(_host: *mut c_void, _sid: u64, mut frame: ZFrame) {
    unsafe { frame.data.release() };
}

unsafe extern "C" fn router_stream_grant(_host: *mut c_void, _sid: u64, _credit: u32) {}

unsafe extern "C" fn router_release(host: *mut c_void, h: u64) -> ZResult {
    let ctx = unsafe { &*host.cast::<NodeCtx>() };
    let node_handles = ctx.router.handles.lock().unwrap_or_else(|e| e.into_inner());
    // 只记录测试显式塞入的业务调用句柄（排除路由表中的服务句柄）
    if !node_handles.contains_key(&h) && h != u64::MAX {
        drop(node_handles);
        ctx.router
            .released_handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(h);
    }
    ZResult::ok(ZBytes::EMPTY, codec::RAW)
}

unsafe extern "C" fn router_log(_host: *mut c_void, _level: u32, mut msg: ZBytes) {
    unsafe { msg.release() };
}

unsafe extern "C" fn router_unregister(_host: *mut c_void, _reg: u64) -> ZResult {
    ZResult::ok(ZBytes::EMPTY, codec::RAW)
}

fn make_node_api<'a>(ctx: &'a NodeCtx, plugin_id: &'a [u8]) -> ZHostApi {
    ZHostApi {
        size: size_of::<ZHostApi>(),
        host: std::ptr::from_ref(ctx).cast_mut().cast(),
        plugin_id: if plugin_id.is_empty() {
            ZBytes::EMPTY
        } else {
            ZBytes::borrowed(plugin_id)
        },
        worker_threads: 0,
        _pad: 0,
        register: router_register,
        register_anonymous: router_register_anon,
        lookup_one: router_lookup_one,
        lookup_all: router_lookup_all,
        invoke: router_invoke,
        cancel: router_cancel,
        open_stream: router_open_stream,
        stream_frame: router_stream_frame,
        stream_grant: router_stream_grant,
        release_handle: router_release,
        log: router_log,
        register_loader: noop_register_loader,
        unregister: router_unregister,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn serial_self_reentry_via_host_invoke_returns_unavailable_and_recovers() {
    let wasm = probe_wasm();
    let temp = TempDir::new().expect("创建临时目录");
    let perms = permissions_for(&temp, "serial-reenter");

    let router = FakeRouter::new();
    let ctx = router.register_node(0, b"", None, &["test.echo/echo@^1"]);
    let api = make_node_api(&ctx, b"");

    let inst = Arc::new(
        TestInstance::open_with_options(&wasm, perms.as_bytes(), b"", 0, None, Some(&api))
            .await
            .expect("装入默认 serial 实例"),
    );
    router.bind_instance(0, Arc::clone(&inst));
    init_and_start(&inst, b"");

    // 外层调用 reenter（同时附带入站 own 句柄 901 与借用句柄 902，验证内层被 SelfReentry 拒绝时只释放 own 句柄 901）
    let mut call = plain_inbound(1, "reenter", b"");
    call.handles = encode_handles(&[901, 902 | handle::BORROW_FLAG]);
    let out = inst
        .invoke_raw(call)
        .recv_timeout(Duration::from_secs(3))
        .expect("serial 自调用重入不应死锁");
    assert_eq!(
        out.code,
        status::OK,
        "外层 reenter 应正常返回成功: {}",
        text(&out)
    );
    let body = text(&out);
    assert!(
        body.starts_with("seq=1;inner=err:code=2;retryable=true;"),
        "内层自调用应立即得到可重试的 Unavailable(code=2)，实际: {body}"
    );
    assert_eq!(
        router.released_handles(),
        vec![901],
        "内层被重入拒绝时应立即释放传入的 own 句柄且不碰 borrow 句柄"
    );

    // 随后再发起普通调用仍然正常成功，并复用同一个槽位（seq=2）
    let echo_out = inst
        .invoke_raw(plain_inbound(2, "echo", b"still-healthy"))
        .recv_timeout(Duration::from_secs(3))
        .expect("重入恢复后普通 echo 完成");
    assert_eq!(echo_out.code, status::OK);
    assert_eq!(echo_out.payload, b"still-healthy");

    let ping_out = inst
        .invoke_raw(plain_inbound(3, "slot-ping", b"after-reenter"))
        .recv_timeout(Duration::from_secs(3))
        .expect("slot-ping 完成");
    assert_eq!(ping_out.code, status::OK);
    assert!(
        text(&ping_out).starts_with("seq=2;"),
        "serial 单槽位实例后续调用序号应递增为 seq=2，实际: {}",
        text(&ping_out)
    );

    // 顺手验证在 handle-invoke 内通过 host.stream_open 自调用打开入站流同样立即返回 Unavailable(code=2, retryable=true)
    let stream_reenter = inst
        .invoke_raw(plain_inbound(4, "reenter-stream", b""))
        .recv_timeout(Duration::from_secs(3))
        .expect("serial 流重入不应死锁");
    assert_eq!(stream_reenter.code, status::OK, "{}", text(&stream_reenter));
    assert!(
        text(&stream_reenter).starts_with("seq=3;stream=err:code=2;retryable=true;"),
        "流打开自调用重入应立即返回可重试 Unavailable(code=2)，实际: {}",
        text(&stream_reenter)
    );

    router.detach_all_instances();
    Arc::try_unwrap(inst).ok().expect("唯一强引用").destroy();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kernel_style_plugin_id_and_origin_chain_rejects_direct_and_two_hop_indirect_reentry() {
    let wasm = probe_wasm();
    let temp = TempDir::new().expect("创建临时目录");
    let perms_a = permissions_for(&temp, "reenter-alpha");
    let perms_b = permissions_for(&temp, "reenter-beta");

    let pid_a = b"test.alpha@1.0.0#01020304";
    let pid_b = b"test.beta@1.0.0#05060708";

    let router = FakeRouter::new();
    let ctx_a = router.register_node(
        0,
        pid_a,
        Some(["test.alpha", "1.0.0", PUBLISHER_ALPHA]),
        &["test.self/alpha@^1"],
    );
    let ctx_b = router.register_node(
        1,
        pid_b,
        Some(["test.beta", "1.0.0", PUBLISHER_BETA]),
        &["test.peer/beta@^1"],
    );
    let api_a = make_node_api(&ctx_a, pid_a);
    let api_b = make_node_api(&ctx_b, pid_b);

    let inst_a = Arc::new(
        TestInstance::open_with_options(&wasm, perms_a.as_bytes(), b"", 0, None, Some(&api_a))
            .await
            .expect("装入插件 A"),
    );
    let inst_b = Arc::new(
        TestInstance::open_with_options(&wasm, perms_b.as_bytes(), b"", 0, None, Some(&api_b))
            .await
            .expect("装入插件 B"),
    );
    router.bind_instance(0, Arc::clone(&inst_a));
    router.bind_instance(1, Arc::clone(&inst_b));
    init_and_start(&inst_a, b"node=A");
    init_and_start(&inst_b, b"node=B");

    let driver_origin = encode_str_list(&["test.driver", "1.0.0", PUBLISHER_DRIVER]);

    // 1. 直接自调用（driver -> A -> A）：入站 origin 链路 [driver, A] 命中 A 自身，立即返回 Unavailable
    let mut direct = plain_inbound(1, "reenter", b"test.self/alpha@^1|echo|self-loop");
    direct.origin = driver_origin.clone();
    let direct_out = inst_a
        .invoke_raw(direct)
        .recv_timeout(Duration::from_secs(3))
        .expect("A -> A 直接自调用完成");
    assert_eq!(direct_out.code, status::OK, "{}", text(&direct_out));
    assert!(
        text(&direct_out).starts_with("seq=1;inner=err:code=2;retryable=true;"),
        "A -> A 应立即返回 Unavailable(code=2, retryable=true)，实际: {}",
        text(&direct_out)
    );

    // 2. 两跳间接自调用（driver -> A -> B -> A）：
    //    A 调 B（origin=[driver, A]，B 空闲正常执行），B 再回调 A（origin=[driver, A, B]，A 在忙且 origin 含 A -> Unavailable）
    let mut two_hop = plain_inbound(
        2,
        "reenter",
        b"test.peer/beta@^1|reenter|test.self/alpha@^1|echo|back-to-a",
    );
    two_hop.origin = driver_origin.clone();
    let two_hop_out = inst_a
        .invoke_raw(two_hop)
        .recv_timeout(Duration::from_secs(3))
        .expect("A -> B -> A 两跳间接自调用完成");
    assert_eq!(two_hop_out.code, status::OK, "{}", text(&two_hop_out));
    let two_hop_body = text(&two_hop_out);
    assert!(
        two_hop_body.starts_with("seq=2;inner=ok:seq=1;inner=err:code=2;retryable=true;"),
        "期望 A(seq=2) 收到 B(seq=1) 成功返回，且 B 观察到回调 A 返回 Unavailable(code=2, retryable=true)，实际: {two_hop_body}"
    );

    // 3. 反面对照：当 A 正挂起在出站调用期间（outbound_inflight > 0），不含 A origin 的外部并发调用应正常排队而非误判为重入
    let mut hold_a = plain_inbound(3, "park-invoke", b"hold-a");
    hold_a.origin = driver_origin.clone();
    let hold_rx = inst_a.invoke_raw(hold_a);
    assert!(
        router.wait_parked("hold-a", Duration::from_secs(3)),
        "A 应进入挂起的出站调用"
    );

    let mut external = plain_inbound(4, "echo", b"queued-external");
    external.origin = driver_origin;
    let external_rx = inst_a.invoke_raw(external);
    assert!(
        inst_a.wait_queued_waiters(1, Duration::from_secs(2)),
        "不含 A 身份的外部并发调用应进入等待队列，不应被误拒为 SelfReentry"
    );

    assert!(router.release_parked("hold-a", b"released"));
    assert_eq!(
        hold_rx.recv_timeout(Duration::from_secs(3)).unwrap().code,
        status::OK
    );
    let ext_out = external_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("排队的外部调用在 A 空闲后完成");
    assert_eq!(ext_out.code, status::OK);
    assert_eq!(ext_out.payload, b"queued-external");

    // 随后分别普通调用 A 与 B 均正常成功
    let ok_b = inst_b
        .invoke_raw(plain_inbound(5, "echo", b"b-ok"))
        .recv_timeout(Duration::from_secs(3))
        .expect("B 普通调用完成");
    assert_eq!(ok_b.code, status::OK);
    assert_eq!(ok_b.payload, b"b-ok");

    router.detach_all_instances();
    Arc::try_unwrap(inst_a)
        .ok()
        .expect("唯一强引用 A")
        .destroy();
    Arc::try_unwrap(inst_b)
        .ok()
        .expect("唯一强引用 B")
        .destroy();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pooled_size_two_schedules_first_reentry_to_slot1_and_rejects_second_nested_reentry() {
    let wasm = probe_wasm();
    let temp = TempDir::new().expect("创建临时目录");
    let perms = permissions_for(&temp, "pooled-reenter");
    let opts = b"concurrency = \"pooled\"\npool_size = 2\n";
    let pid = b"test.pooled@1.0.0#01020304";

    let router = FakeRouter::new();
    let ctx = router.register_node(
        0,
        pid,
        Some(["test.pooled", "1.0.0", PUBLISHER_ALPHA]),
        &["test.echo/echo@^1"],
    );
    let api = make_node_api(&ctx, pid);

    let inst = Arc::new(
        TestInstance::open_with_options(&wasm, perms.as_bytes(), opts, 0, None, Some(&api))
            .await
            .expect("装入 pooled(pool_size = 2) 实例"),
    );
    router.bind_instance(0, Arc::clone(&inst));
    init_and_start(&inst, b"pooled=2");

    // 第 1 层（槽位 0，seq=1）调用 `reenter` 载荷 `"|reenter|"`
    // -> 第 2 层（重入调度到空闲槽位 1，seq=1）调用 `reenter` 载荷 `""`
    // -> 第 3 层（再次重入，此时 2 个槽位全忙）调用 `echo` 立即收到 Unavailable(code=2, retryable=true)
    // -> 第 2 层与第 1 层均正常返回 status::OK！
    let mut nested = plain_inbound(1, "reenter", b"|reenter|");
    nested.origin = encode_str_list(&["test.driver", "1.0.0", PUBLISHER_DRIVER]);
    let out = inst
        .invoke_raw(nested)
        .recv_timeout(Duration::from_secs(3))
        .expect("pooled(2) 嵌套重入完成");
    assert_eq!(out.code, status::OK, "外层应正常返回成功: {}", text(&out));
    let body = text(&out);
    assert!(
        body.starts_with("seq=1;inner=ok:seq=1;inner=err:code=2;retryable=true;"),
        "期望槽位 0(seq=1) -> 槽位 1(seq=1) 成功 -> 第三层全忙返回 Unavailable(code=2, retryable=true)，实际: {body}"
    );

    // 两层都退出后，两个槽位重新空闲，普通调用选回最小编号槽位 0（seq=2）并成功
    let after = inst
        .invoke_raw(plain_inbound(2, "slot-ping", b"recovered"))
        .recv_timeout(Duration::from_secs(3))
        .expect("普通调用完成");
    assert_eq!(after.code, status::OK, "{}", text(&after));
    assert!(
        text(&after).starts_with("seq=2;"),
        "两个槽位空闲后普通调用应落在槽位 0 并看到 seq=2，实际: {}",
        text(&after)
    );

    // 补充：仅 1 层自调用（`|echo|hello-slot1`）时，内层在槽位 1 上完整执行成功并返回载荷
    let mut single_reenter = plain_inbound(3, "reenter", b"|echo|hello-slot1");
    single_reenter.origin = encode_str_list(&["test.driver", "1.0.0", PUBLISHER_DRIVER]);
    let single_out = inst
        .invoke_raw(single_reenter)
        .recv_timeout(Duration::from_secs(3))
        .expect("pooled(2) 单层重入完成");
    assert_eq!(single_out.code, status::OK);
    assert_eq!(text(&single_out), "seq=3;inner=ok:hello-slot1");

    router.detach_all_instances();
    Arc::try_unwrap(inst).ok().expect("唯一强引用").destroy();
}
