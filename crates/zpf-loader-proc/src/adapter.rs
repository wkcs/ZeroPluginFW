//! `ProcAdapter`：将托管的 `zpf-plugin-host` 子进程适配为内核 `ZInstanceVTable`。

use std::collections::HashMap;
use std::ffi::c_void;
use std::future::Future;
use std::mem::size_of;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::{mpsc, oneshot, watch};
use zpf_abi::{
    frame_kind, handle, status, HandleList, StrList, ZBytes, ZCall, ZCompletion, ZFrame,
    ZInstanceVTable, ZResult, ZStreamParams,
};
use zpf_zpp::messages::{
    method, CancelParams, EmptyObject, HelloParams, HelloResult, HostInvokeParams, HostLogParams,
    InitParams, InvokeParams, InvokeResult, LookupAllParams, LookupOneParams, PingParams,
    PingResult, RegisterAnonymousParams, RegisterParams, ReleaseParams, StreamCancelParams,
    StreamFrameKind, StreamFrameParams, StreamGrantParams, StreamOpenParams, StreamOpenResult,
    UnregisterParams, ZppMeta,
};
use zpf_zpp::{
    BoxRpcFuture, Connection, ConnectionError, RpcError, RpcHandler, WireValue, ZppBytes, ZppCodec,
    PROTOCOL_VERSION,
};

use crate::env_policy::EnvPolicy;
use crate::host_bridge::{
    copy_zbytes, encode_handles, err_zresult, kernel_result_to_invoke_reply, lock,
    ok_empty_zresult, owned_bytes, ActiveOrigins, HostSlot, OriginLease,
};
use crate::load::loader_runtime;
use crate::options::{resolve_host_bin, LoaderConfig, ProcLoadError, ProcOptions};
use crate::process::{
    plugin_host_command_spec, spawn_custom_process, CustomCommandSpec, ManagedChild,
};

const DEFAULT_HOST_STREAM_CREDIT: u32 = 64;

/// 全局记录最近按插件前缀装入的子进程 PID，供集成测试注入信号（`SIGKILL`/`SIGSTOP`）使用。
fn pid_registry() -> &'static Mutex<HashMap<String, u32>> {
    static REG: OnceLock<Mutex<HashMap<String, u32>>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn record_plugin_pid(plugin_id: &str, plugin_data: &Path, pid: Option<u32>) {
    if let Some(pid) = pid {
        let mut map = lock(pid_registry());
        map.insert(plugin_id.to_owned(), pid);
        map.insert(plugin_data.to_string_lossy().into_owned(), pid);
        if let Some(name) = plugin_id.split('@').next() {
            map.insert(name.to_owned(), pid);
        }
    }
}

/// 查询指定插件名或完整 `PluginId` 最近一次装入的子进程 PID。
#[doc(hidden)]
pub fn child_pid_for_plugin(name_or_id: &str) -> Option<u32> {
    lock(pid_registry()).get(name_or_id).copied()
}

/// 按唯一的 `$PLUGIN_DATA` 目录路径精确查询该实例的子进程 PID（支持多内核并发同名测试无冲突）。
#[doc(hidden)]
pub fn child_pid_for_data_dir(plugin_data: &Path) -> Option<u32> {
    lock(pid_registry())
        .get(plugin_data.to_string_lossy().as_ref())
        .copied()
}

// ---------------------------------------------------------------------------
// Flights 在途任务屏障（保证 vt_destroy 同步排空时不阻塞同一运行时）
// ---------------------------------------------------------------------------

struct Flights {
    count: Mutex<usize>,
    cv: Condvar,
}

impl Flights {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            count: Mutex::new(0),
            cv: Condvar::new(),
        })
    }

    fn wait_zero(&self) {
        let mut cnt = lock(&self.count);
        while *cnt > 0 {
            cnt = self
                .cv
                .wait(cnt)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
}

struct FlightGuard(Arc<Flights>);

impl FlightGuard {
    fn enter(flights: &Arc<Flights>) -> Self {
        *lock(&flights.count) += 1;
        Self(Arc::clone(flights))
    }
}

impl Drop for FlightGuard {
    fn drop(&mut self) {
        let mut cnt = lock(&self.0.count);
        *cnt -= 1;
        if *cnt == 0 {
            self.0.cv.notify_all();
        }
    }
}

// ---------------------------------------------------------------------------
// DoneGuard：保证内核交来的每个 ZCompletion 恰好完成一次
// ---------------------------------------------------------------------------

struct DoneCell {
    done: Mutex<Option<ZCompletion>>,
}

impl DoneCell {
    fn new(done: ZCompletion) -> Arc<Self> {
        Arc::new(Self {
            done: Mutex::new(Some(done)),
        })
    }

    fn finish(&self, make: impl FnOnce() -> ZResult) -> bool {
        let Some(done) = lock(&self.done).take() else {
            return false;
        };
        let res = make();
        let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
            (done.complete)(done.ctx, res);
        }));
        true
    }
}

impl Drop for DoneCell {
    fn drop(&mut self) {
        if let Some(done) = lock(&self.done).take() {
            let res = err_zresult(
                status::INTERNAL,
                false,
                false,
                "proc 加载器放弃了未完成回调",
            );
            let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
                (done.complete)(done.ctx, res);
            }));
        }
    }
}

// ---------------------------------------------------------------------------
// 入站流缓冲与活跃流追踪（消除 stream/open 应答与首帧竞态，精确管理 OriginLease）
// ---------------------------------------------------------------------------

enum BufferedStreamEvent {
    Frame(StreamFrameParams),
    Grant(u32),
}

enum StreamState {
    /// 入站流已发出 `stream/open`，但尚未完成内核 `done`：暂存子进程抢先发来的帧与额度。
    InboundOpening {
        buffered: Vec<BufferedStreamEvent>,
        _origin: OriginLease,
    },
    /// 入站流已接受：直接转发帧/额度，直到收到任一方向的终止帧再释放 `_origin`。
    InboundOpen { _origin: OriginLease },
    /// 子进程主动发起的出站流（奇数 `sid`）。
    OutboundOpen,
}

// ---------------------------------------------------------------------------
// ProcSession：被 Connection 持有的对称 RPC/通知处理器
// ---------------------------------------------------------------------------

struct ProcSession {
    host: HostSlot,
    codec: ZppCodec,
    max_frame_size: u32,
    active_origins: Arc<ActiveOrigins>,
    shutting_down: AtomicBool,
    broken_reason: Mutex<Option<String>>,
    hello_tx: Mutex<Option<oneshot::Sender<HelloParams>>>,
    conn_slot: Mutex<Option<Connection>>,
    child_slot: Mutex<Option<Arc<ManagedChild>>>,
    /// 所有尚未完成的入站 `ZCompletion`（`key -> DoneCell`），`fail_process` 时立即排空并以 fatal `PluginFault` 完成。
    pending_dones: Mutex<HashMap<u64, Arc<DoneCell>>>,
    next_done_key: AtomicU64,
    /// 入站 `call_id -> rpc_id`，供 `vt_cancel` 发送 `$/cancel`。
    inbound_calls: Mutex<HashMap<u64, u64>>,
    /// 子进程出站 `rpc_id -> call_id`，供收到子进程 `$/cancel` 时调 `host.cancel(call_id)`。
    outbound_calls: Mutex<HashMap<u64, u64>>,
    /// 所有活跃流（偶数入站 + 奇数出站）。
    streams: Mutex<HashMap<u64, StreamState>>,
}

impl ProcSession {
    fn is_broken(&self) -> Option<String> {
        lock(&self.broken_reason).clone()
    }

    fn register_done(&self, cell: &Arc<DoneCell>) -> Result<u64, String> {
        let mut map = lock(&self.pending_dones);
        if let Some(reason) = self.is_broken() {
            return Err(reason);
        }
        let key = self.next_done_key.fetch_add(1, Ordering::Relaxed);
        map.insert(key, Arc::clone(cell));
        Ok(key)
    }

    fn remove_done(&self, key: u64) {
        lock(&self.pending_dones).remove(&key);
    }

    /// 幂等触发子进程故障：立即唤醒全部入站 `ZCompletion` 与活跃流，强杀并回收子进程。
    fn fail_process(self: &Arc<Self>, reason: impl Into<String>) {
        if self.shutting_down.load(Ordering::Acquire) {
            return;
        }
        let reason = reason.into();
        {
            let mut guard = lock(&self.broken_reason);
            if guard.is_some() {
                return;
            }
            *guard = Some(reason.clone());
        }

        self.host.log(4, &format!("proc 子进程故障: {reason}"));

        // 1. 立即以 fatal = true 的 PLUGIN_FAULT 完成所有未决入站调用与生命周期操作
        let dones: Vec<_> = lock(&self.pending_dones)
            .drain()
            .map(|(_, cell)| cell)
            .collect();
        for cell in dones {
            cell.finish(|| err_zresult(status::PLUGIN_FAULT, false, true, &reason));
        }

        // 2. 排空所有活跃流，向内核注入 ERROR(PLUGIN_FAULT) 终止帧（OriginLease 随析构释放）
        let active_sids: Vec<u64> = lock(&self.streams)
            .drain()
            .filter_map(|(sid, state)| match state {
                // 尚未调用 `done` 的入站流已由上面的 `pending_dones` 以错误完成，不发流帧
                StreamState::InboundOpening { .. } => None,
                StreamState::InboundOpen { .. } | StreamState::OutboundOpen => Some(sid),
            })
            .collect();
        for sid in active_sids {
            self.host.stream_fault_error(sid, &reason);
        }

        // 3. 关闭连接并异步强杀回收子进程
        if let Some(conn) = lock(&self.conn_slot).clone() {
            conn.close(&reason);
        }
        if let Some(child) = lock(&self.child_slot).clone() {
            loader_runtime().spawn(async move {
                child.force_kill_and_reap().await;
            });
        }
    }

    fn deliver_child_stream_frame(&self, params: StreamFrameParams) {
        let sid = params.sid;
        let is_terminal = matches!(params.kind, StreamFrameKind::End | StreamFrameKind::Failed);
        let mut forward_now = false;
        {
            let mut streams = lock(&self.streams);
            match streams.get_mut(&sid) {
                Some(StreamState::InboundOpening { buffered, .. }) => {
                    buffered.push(BufferedStreamEvent::Frame(params.clone()));
                }
                Some(StreamState::InboundOpen { .. } | StreamState::OutboundOpen) => {
                    forward_now = true;
                    if is_terminal {
                        streams.remove(&sid);
                    }
                }
                None => {}
            }
        }
        if forward_now {
            self.host.stream_frame(params);
        }
    }

    fn deliver_child_stream_grant(&self, sid: u64, credit: u32) {
        let mut forward_now = false;
        {
            let mut streams = lock(&self.streams);
            match streams.get_mut(&sid) {
                Some(StreamState::InboundOpening { buffered, .. }) => {
                    buffered.push(BufferedStreamEvent::Grant(credit));
                }
                Some(StreamState::InboundOpen { .. } | StreamState::OutboundOpen) => {
                    forward_now = true;
                }
                None => {}
            }
        }
        if forward_now {
            self.host.stream_grant(sid, credit);
        }
    }

    /// 入站流 `done` 成功完成后将 `InboundOpening` 转为 `InboundOpen` 并按序刷出暂存事件。
    fn promote_inbound_stream(&self, sid: u64) {
        let mut to_flush = Vec::new();
        {
            let mut streams = lock(&self.streams);
            let Some(prev) = streams.remove(&sid) else {
                return;
            };
            match prev {
                StreamState::InboundOpening { buffered, _origin } => {
                    let has_terminal = buffered.iter().any(|ev| {
                        matches!(
                            ev,
                            BufferedStreamEvent::Frame(f)
                                if matches!(f.kind, StreamFrameKind::End | StreamFrameKind::Failed)
                        )
                    });
                    to_flush = buffered;
                    if !has_terminal {
                        streams.insert(sid, StreamState::InboundOpen { _origin });
                    }
                }
                other => {
                    streams.insert(sid, other);
                }
            }
        }

        for ev in to_flush {
            match ev {
                BufferedStreamEvent::Frame(f) => self.host.stream_frame(f),
                BufferedStreamEvent::Grant(c) => self.host.stream_grant(sid, c),
            }
        }
    }
}

impl RpcHandler for ProcSession {
    fn on_request(&self, id: u64, method_name: String, params: WireValue) -> BoxRpcFuture<'_> {
        Box::pin(async move {
            match method_name.as_str() {
                method::ZPP_HELLO => {
                    let hello: HelloParams = params.into_typed().map_err(|e| {
                        RpcError::new(status::INVALID_ARGUMENT, format!("zpp/hello 格式错误: {e}"))
                    })?;
                    let plugin_id = hello.plugin_id.clone();
                    let (_, worker_threads) = self.host.plugin_identity_and_threads();
                    if let Some(tx) = lock(&self.hello_tx).take() {
                        let _ = tx.send(hello);
                    }
                    let res = HelloResult {
                        protocol_version: PROTOCOL_VERSION,
                        codec: self.codec,
                        max_frame_size: self.max_frame_size,
                        initial_credit: DEFAULT_HOST_STREAM_CREDIT,
                        plugin_id,
                        worker_threads,
                    };
                    WireValue::from_typed(&res)
                        .map_err(|e| RpcError::new(status::INTERNAL, e.to_string()))
                }
                method::HOST_REGISTER => {
                    let p: RegisterParams = params
                        .into_typed()
                        .map_err(|e| RpcError::new(status::INVALID_ARGUMENT, e.to_string()))?;
                    let res = self.host.register(p)?;
                    WireValue::from_typed(&res)
                        .map_err(|e| RpcError::new(status::INTERNAL, e.to_string()))
                }
                method::HOST_REGISTER_ANONYMOUS => {
                    let p: RegisterAnonymousParams = params
                        .into_typed()
                        .map_err(|e| RpcError::new(status::INVALID_ARGUMENT, e.to_string()))?;
                    let res = self.host.register_anonymous(p)?;
                    WireValue::from_typed(&res)
                        .map_err(|e| RpcError::new(status::INTERNAL, e.to_string()))
                }
                method::HOST_UNREGISTER => {
                    let p: UnregisterParams = params
                        .into_typed()
                        .map_err(|e| RpcError::new(status::INVALID_ARGUMENT, e.to_string()))?;
                    let res = self.host.unregister(p)?;
                    WireValue::from_typed(&res)
                        .map_err(|e| RpcError::new(status::INTERNAL, e.to_string()))
                }
                method::HOST_LOOKUP_ONE => {
                    let p: LookupOneParams = params
                        .into_typed()
                        .map_err(|e| RpcError::new(status::INVALID_ARGUMENT, e.to_string()))?;
                    let res = self.host.lookup_one(p)?;
                    WireValue::from_typed(&res)
                        .map_err(|e| RpcError::new(status::INTERNAL, e.to_string()))
                }
                method::HOST_LOOKUP_ALL => {
                    let p: LookupAllParams = params
                        .into_typed()
                        .map_err(|e| RpcError::new(status::INVALID_ARGUMENT, e.to_string()))?;
                    let res = self.host.lookup_all(p)?;
                    WireValue::from_typed(&res)
                        .map_err(|e| RpcError::new(status::INTERNAL, e.to_string()))
                }
                method::HOST_RELEASE => {
                    let p: ReleaseParams = params
                        .into_typed()
                        .map_err(|e| RpcError::new(status::INVALID_ARGUMENT, e.to_string()))?;
                    let res = self.host.release(p)?;
                    WireValue::from_typed(&res)
                        .map_err(|e| RpcError::new(status::INTERNAL, e.to_string()))
                }
                method::HOST_INVOKE => {
                    let p: HostInvokeParams = params
                        .into_typed()
                        .map_err(|e| RpcError::new(status::INVALID_ARGUMENT, e.to_string()))?;
                    // Origin 防伪造校验（07 章 4.1 节 & 规格 4.4 节）
                    if let Err(denied) = self.active_origins.validate(&p.meta.origin) {
                        self.host.release_handles_quiet(&p.handles);
                        return Err(denied);
                    }
                    lock(&self.outbound_calls).insert(id, p.call_id);
                    let raw_res = self.host.invoke_raw(&p).await;
                    let still_tracked = lock(&self.outbound_calls).remove(&id).is_some();
                    let kr = raw_res?;
                    let (reply, owned_handles) = kernel_result_to_invoke_reply(kr, self.host)?;
                    if self.is_broken().is_some() || !still_tracked {
                        self.host.release_handles_quiet(&owned_handles);
                        return Err(RpcError::new(status::CANCELLED, "出站调用已取消或连接已断"));
                    }
                    WireValue::from_typed(&reply)
                        .map_err(|e| RpcError::new(status::INTERNAL, e.to_string()))
                }
                method::STREAM_OPEN => {
                    let p: StreamOpenParams = params
                        .into_typed()
                        .map_err(|e| RpcError::new(status::INVALID_ARGUMENT, e.to_string()))?;
                    if p.sid.is_multiple_of(2) {
                        self.host.release_handles_quiet(&p.handles);
                        return Err(RpcError::new(
                            status::INVALID_ARGUMENT,
                            format!("子进程发起的 stream/open sid 必须为奇数，收到 {}", p.sid),
                        ));
                    }
                    if let Err(denied) = self.active_origins.validate(&p.meta.origin) {
                        self.host.release_handles_quiet(&p.handles);
                        return Err(denied);
                    }
                    lock(&self.streams).insert(p.sid, StreamState::OutboundOpen);
                    lock(&self.outbound_calls).insert(id, p.call_id);
                    let res = self.host.open_stream(&p).await;
                    lock(&self.outbound_calls).remove(&id);
                    match res {
                        Ok(open_res) => WireValue::from_typed(&open_res)
                            .map_err(|e| RpcError::new(status::INTERNAL, e.to_string())),
                        Err(err) => {
                            lock(&self.streams).remove(&p.sid);
                            Err(err)
                        }
                    }
                }
                other => Err(RpcError::new(
                    status::NOT_FOUND,
                    format!("宿主不支持的 ZPP 请求方法: {other}"),
                )),
            }
        })
    }

    fn on_notification(&self, method_name: String, params: WireValue) {
        match method_name.as_str() {
            method::HOST_LOG => {
                if let Ok(p) = params.into_typed::<HostLogParams>() {
                    self.host.log(p.level, &p.message);
                }
            }
            method::CANCEL => {
                if let Ok(p) = params.into_typed::<CancelParams>() {
                    let cid = p
                        .call_id
                        .or_else(|| lock(&self.outbound_calls).remove(&p.id));
                    if let Some(call_id) = cid {
                        if p.id != 0 {
                            lock(&self.outbound_calls).remove(&p.id);
                        }
                        self.host.cancel(call_id);
                    }
                }
            }
            method::STREAM_FRAME => {
                if let Ok(p) = params.into_typed::<StreamFrameParams>() {
                    self.deliver_child_stream_frame(p);
                }
            }
            method::STREAM_GRANT => {
                if let Ok(p) = params.into_typed::<StreamGrantParams>() {
                    self.deliver_child_stream_grant(p.sid, p.credit);
                }
            }
            method::STREAM_CANCEL => {
                if let Ok(p) = params.into_typed::<StreamCancelParams>() {
                    let reason = p.reason.unwrap_or_else(|| "子进程取消了流".to_string());
                    self.deliver_child_stream_frame(StreamFrameParams {
                        sid: p.sid,
                        kind: StreamFrameKind::Failed,
                        data: None,
                        error: Some(RpcError::new(status::CANCELLED, reason)),
                    });
                }
            }
            _ => {}
        }
    }

    fn on_closed(&self, reason: &str) {
        if self.shutting_down.load(Ordering::Acquire) {
            return;
        }
        // `on_closed` 在 `Shared<ProcSession>` 内持有 `Arc<ProcSession>` 调用；
        // 这里通过克隆必要句柄触发同等的幂等故障收口。
        let reason_str = format!("ZPP 连接异常关闭: {reason}");
        {
            let mut guard = lock(&self.broken_reason);
            if guard.is_some() {
                return;
            }
            *guard = Some(reason_str.clone());
        }
        self.host.log(4, &reason_str);

        let dones: Vec<_> = lock(&self.pending_dones)
            .drain()
            .map(|(_, cell)| cell)
            .collect();
        for cell in dones {
            cell.finish(|| err_zresult(status::PLUGIN_FAULT, false, true, &reason_str));
        }

        let active_sids: Vec<u64> = lock(&self.streams)
            .drain()
            .filter_map(|(sid, state)| match state {
                StreamState::InboundOpening { .. } => None,
                StreamState::InboundOpen { .. } | StreamState::OutboundOpen => Some(sid),
            })
            .collect();
        for sid in active_sids {
            self.host.stream_fault_error(sid, &reason_str);
        }

        if let Some(child) = lock(&self.child_slot).clone() {
            loader_runtime().spawn(async move {
                child.force_kill_and_reap().await;
            });
        }
    }
}

// ---------------------------------------------------------------------------
// ProcAdapter 本体与 ZInstanceVTable
// ---------------------------------------------------------------------------

enum OutboundNotify {
    StreamFrame(StreamFrameParams),
    StreamGrant(StreamGrantParams),
}

/// 子进程会话建立策略：独立子进程启动或已建立流传输（如 JS `host_group` 共享守护进程）。
pub enum SpawnStrategy {
    Command(CustomCommandSpec),
    Preconnected {
        reader: std::pin::Pin<Box<dyn tokio::io::AsyncRead + Send>>,
        writer: std::pin::Pin<Box<dyn tokio::io::AsyncWrite + Send>>,
        child: Arc<ManagedChild>,
    },
}

pub struct ProcAdapter {
    host: HostSlot,
    conn: Connection,
    notify_tx: mpsc::UnboundedSender<OutboundNotify>,
    child: Arc<ManagedChild>,
    session: Arc<ProcSession>,
    env_policy: EnvPolicy,
    options: ProcOptions,
    flights: Arc<Flights>,
    ping_stop_tx: watch::Sender<bool>,
}

impl ProcAdapter {
    pub(crate) async fn open(
        library_path: &Path,
        permissions: &[u8],
        options_raw: &[u8],
        loader_cfg: &LoaderConfig,
        host: HostSlot,
    ) -> Result<Self, ProcLoadError> {
        let options = ProcOptions::parse(options_raw)?;
        let env_policy = EnvPolicy::from_permissions(permissions, library_path)?;
        let host_bin = resolve_host_bin(&options, loader_cfg)?;
        let wire_codec = ZppCodec::from_env().map_err(|e| {
            ProcLoadError::new(status::INVALID_ARGUMENT, format!("ZPF_ZPP_CODEC 无效: {e}"))
        })?;
        let (plugin_id, worker_threads) = host.plugin_identity_and_threads();
        let sandbox_spec = crate::sandbox::SandboxSpec::from_env_policy(
            &env_policy,
            library_path,
            Some(&host_bin),
            None,
        )?;
        let decision = crate::sandbox::evaluate_sandbox_plan(
            crate::sandbox::probe_host_sandbox(),
            &sandbox_spec,
            options.sandbox,
            loader_cfg.sandbox_fallback,
            &plugin_id,
        )?;
        if let Some(audit_msg) = &decision.fallback_audit {
            host.log(3, &format!("[audit:dangerous-option] {audit_msg}"));
        }
        let spec = plugin_host_command_spec(
            &host_bin,
            library_path,
            &plugin_id,
            worker_threads,
            &options,
            wire_codec,
            decision.apply_os_sandbox.then_some(&sandbox_spec),
        )?;
        Self::open_custom(
            env_policy,
            options,
            wire_codec,
            host,
            plugin_id,
            SpawnStrategy::Command(spec),
        )
        .await
    }

    /// 通用进程外 ZPP 实例构造器：供 `proc`、`js`、`exec` 加载器统一建立握手、心跳、origin 校验与回收。
    pub async fn open_custom(
        env_policy: EnvPolicy,
        options: ProcOptions,
        wire_codec: ZppCodec,
        host: HostSlot,
        plugin_id: String,
        strategy: SpawnStrategy,
    ) -> Result<Self, ProcLoadError> {
        let (hello_tx, hello_rx) = oneshot::channel();
        let session = Arc::new(ProcSession {
            host,
            codec: wire_codec,
            max_frame_size: options.max_frame_size,
            active_origins: ActiveOrigins::new(),
            shutting_down: AtomicBool::new(false),
            broken_reason: Mutex::new(None),
            hello_tx: Mutex::new(Some(hello_tx)),
            conn_slot: Mutex::new(None),
            child_slot: Mutex::new(None),
            pending_dones: Mutex::new(HashMap::new()),
            next_done_key: AtomicU64::new(1),
            inbound_calls: Mutex::new(HashMap::new()),
            outbound_calls: Mutex::new(HashMap::new()),
            streams: Mutex::new(HashMap::new()),
        });

        let (conn, child) = match strategy {
            SpawnStrategy::Command(spec) => {
                spawn_custom_process(
                    &spec,
                    &options,
                    &env_policy,
                    wire_codec,
                    host,
                    Arc::clone(&session),
                )
                .await?
            }
            SpawnStrategy::Preconnected {
                reader,
                writer,
                child,
            } => {
                let handshake_limit = options
                    .max_frame_size
                    .min(zpf_zpp::HANDSHAKE_MAX_FRAME_SIZE);
                let conn = Connection::spawn(
                    reader,
                    writer,
                    wire_codec,
                    handshake_limit,
                    Arc::clone(&session),
                );
                (conn, child)
            }
        };

        *lock(&session.conn_slot) = Some(conn.clone());
        *lock(&session.child_slot) = Some(Arc::clone(&child));

        // 等待子进程发来 `zpp/hello`
        let hello = match tokio::time::timeout(options.handshake_timeout, hello_rx).await {
            Ok(Ok(h)) => h,
            Ok(Err(_)) => {
                child.force_kill_and_reap().await;
                return Err(ProcLoadError::new(
                    status::PLUGIN_FAULT,
                    "子进程在完成 zpp/hello 握手前异常退出",
                ));
            }
            Err(_) => {
                conn.close("zpp/hello 握手超时");
                child.force_kill_and_reap().await;
                return Err(ProcLoadError::new(
                    status::DEADLINE_EXCEEDED,
                    format!(
                        "等待子进程 zpp/hello 握手超时（{:?}）",
                        options.handshake_timeout
                    ),
                ));
            }
        };

        if let Some(load_err) = hello.load_error {
            let code = load_err.normalized_code();
            let msg = load_err.message;
            // 给子进程一点点时间收下握手应答并自行退出，随后兜底回收
            let _ = tokio::time::timeout(Duration::from_millis(200), async {
                tokio::time::sleep(Duration::from_millis(20)).await;
            })
            .await;
            conn.close("子进程报告装入错误");
            child.force_kill_and_reap().await;
            return Err(ProcLoadError::new(code, msg));
        }

        if hello.protocol_version != PROTOCOL_VERSION {
            conn.close("ZPP 协议版本不匹配");
            child.force_kill_and_reap().await;
            return Err(ProcLoadError::new(
                status::INCOMPATIBLE,
                format!(
                    "子进程 ZPP 协议主版本 {} 与宿主 {PROTOCOL_VERSION} 不兼容",
                    hello.protocol_version
                ),
            ));
        }

        conn.set_max_frame_size(options.max_frame_size);
        record_plugin_pid(&plugin_id, env_policy.plugin_data(), child.pid());

        let (ping_stop_tx, ping_stop_rx) = watch::channel(false);
        if !options.ping_interval.is_zero() {
            spawn_heartbeat_task(
                conn.clone(),
                Arc::clone(&session),
                options.ping_interval,
                options.ping_timeout,
                options.ping_max_misses,
                ping_stop_rx,
            );
        }

        let (notify_tx, mut notify_rx) = mpsc::unbounded_channel::<OutboundNotify>();
        let notify_conn = conn.clone();
        tokio::spawn(async move {
            while let Some(item) = notify_rx.recv().await {
                let res = match item {
                    OutboundNotify::StreamFrame(frame) => {
                        notify_conn.notify(method::STREAM_FRAME, &frame).await
                    }
                    OutboundNotify::StreamGrant(grant) => {
                        notify_conn.notify(method::STREAM_GRANT, &grant).await
                    }
                };
                if res.is_err() {
                    break;
                }
            }
        });

        Ok(Self {
            host,
            conn,
            notify_tx,
            child,
            session,
            env_policy,
            options,
            flights: Flights::new(),
            ping_stop_tx,
        })
    }

    pub fn child_pid(&self) -> Option<u32> {
        self.child.pid()
    }

    fn spawn_tracked(&self, fut: impl Future<Output = ()> + Send + 'static) {
        let guard = FlightGuard::enter(&self.flights);
        loader_runtime().spawn(async move {
            let _guard = guard;
            fut.await;
        });
    }

    fn shutdown_and_wait(&self) {
        self.session.shutting_down.store(true, Ordering::Release);
        let _ = self.ping_stop_tx.send(true);

        let conn = self.conn.clone();
        let child = Arc::clone(&self.child);
        let grace = self.options.shutdown_grace;

        // 在独立线程驱动关闭，确保即便 vt_destroy 在某个 Tokio 运行时内被调用也不会阻塞/panic
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        loader_runtime().spawn(async move {
            child.graceful_shutdown(&conn, grace).await;
            conn.close("实例已销毁");
            let _ = tx.send(());
        });
        let _ = rx.recv();

        // 兜底完成任何残余等待者并等待全部在途任务退出
        let leftovers: Vec<_> = lock(&self.session.pending_dones)
            .drain()
            .map(|(_, c)| c)
            .collect();
        for cell in leftovers {
            cell.finish(|| err_zresult(status::CANCELLED, false, false, "插件实例已销毁"));
        }
        lock(&self.session.streams).clear();
        self.flights.wait_zero();
    }
}

fn spawn_heartbeat_task(
    conn: Connection,
    session: Arc<ProcSession>,
    interval: Duration,
    timeout: Duration,
    max_misses: u32,
    mut stop_rx: watch::Receiver<bool>,
) {
    loader_runtime().spawn(async move {
        let mut seq = 1u64;
        let mut misses = 0u32;
        loop {
            tokio::select! {
                biased;
                _ = wait_true(&mut stop_rx) => break,
                _ = tokio::time::sleep(interval) => {}
            }
            if session.shutting_down.load(Ordering::Acquire) || session.is_broken().is_some() {
                break;
            }
            let ping_params = PingParams { seq };
            let ping_fut = conn.request::<_, PingResult>(method::PING, &ping_params);
            match tokio::time::timeout(timeout, ping_fut).await {
                Ok(Ok(pong)) if pong.seq == seq => {
                    misses = 0;
                }
                Ok(Ok(_)) => {
                    session.fail_process("子进程 $/ping 返回序号不匹配");
                    break;
                }
                Ok(Err(err)) => {
                    session.fail_process(format!("心跳请求失败: {err}"));
                    break;
                }
                Err(_) => {
                    misses += 1;
                    if misses >= max_misses {
                        session.fail_process(format!(
                            "子进程心跳连续 {misses} 次超时（单次超时 {timeout:?}）"
                        ));
                        break;
                    }
                }
            }
            seq = seq.wrapping_add(1);
        }
    });
}

async fn wait_true(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

// ---------------------------------------------------------------------------
// 入站 ZCall / ZFrame 解码辅助
// ---------------------------------------------------------------------------

struct RawInboundZCall(ZCall);

impl Drop for RawInboundZCall {
    fn drop(&mut self) {
        unsafe {
            self.0.method.release();
            self.0.payload.release();
            self.0.caller.release();
            self.0.origin.release();
            self.0.traceparent.release();
            self.0.headers.release();
            self.0.handles.release();
        }
    }
}

struct ParsedInbound {
    call_id: u64,
    object_id: u64,
    method: String,
    payload: Bytes,
    codec: u8,
    handles: Vec<u64>,
    meta: ZppMeta,
}

fn parse_inbound_zcall(raw: &RawInboundZCall) -> Result<ParsedInbound, (String, Vec<u64>)> {
    let c = &raw.0;
    let handles_bytes = copy_zbytes(&c.handles);
    let mut parsed_handles = Vec::with_capacity(handles_bytes.len() / 8);
    let mut handle_err = None;
    for item in HandleList::new(&handles_bytes) {
        match item {
            Ok((id, true)) => parsed_handles.push(id | handle::BORROW_FLAG),
            Ok((id, false)) => parsed_handles.push(id),
            Err(_) => {
                handle_err = Some("入站 handles 字节数不是 8 的倍数".to_string());
                break;
            }
        }
    }
    if let Some(why) = handle_err {
        return Err((why, parsed_handles));
    }

    let fail = |msg: String| Err((msg, parsed_handles.clone()));

    let method = match String::from_utf8(copy_zbytes(&c.method)) {
        Ok(m) => m,
        Err(_) => return fail("入站方法名不是合法 UTF-8".to_string()),
    };
    let caller = match String::from_utf8(copy_zbytes(&c.caller)) {
        Ok(s) => s,
        Err(_) => return fail("caller 不是合法 UTF-8".to_string()),
    };
    let trace_raw = copy_zbytes(&c.traceparent);
    let traceparent = if trace_raw.is_empty() {
        None
    } else {
        match String::from_utf8(trace_raw) {
            Ok(s) => Some(s),
            Err(_) => return fail("traceparent 不是合法 UTF-8".to_string()),
        }
    };

    let origin_bytes = copy_zbytes(&c.origin);
    let mut origin = Vec::new();
    for item in StrList::new(&origin_bytes) {
        let Ok(slice) = item else {
            return fail("origin 字符串列表损坏".to_string());
        };
        let Ok(s) = std::str::from_utf8(slice) else {
            return fail("origin 含有非 UTF-8 项".to_string());
        };
        origin.push(s.to_owned());
    }

    let headers_bytes = copy_zbytes(&c.headers);
    let mut header_items = Vec::new();
    for item in StrList::new(&headers_bytes) {
        let Ok(slice) = item else {
            return fail("headers 字符串列表损坏".to_string());
        };
        let Ok(s) = std::str::from_utf8(slice) else {
            return fail("headers 含有非 UTF-8 项".to_string());
        };
        header_items.push(s.to_owned());
    }
    if !header_items.len().is_multiple_of(2) {
        return fail("headers 键值项数必须为偶数".to_string());
    }
    let mut headers = Vec::with_capacity(header_items.len() / 2);
    let mut it = header_items.into_iter();
    while let (Some(k), Some(v)) = (it.next(), it.next()) {
        headers.push((k, v));
    }

    let deadline_ms = (c.deadline_ms != 0).then_some(c.deadline_ms);
    let payload = Bytes::from(copy_zbytes(&c.payload));

    Ok(ParsedInbound {
        call_id: c.call_id,
        object_id: c.object_id,
        method,
        payload,
        codec: c.codec,
        handles: parsed_handles,
        meta: ZppMeta {
            caller,
            origin,
            traceparent,
            deadline_ms,
            headers,
        },
    })
}

fn conn_err_to_plugin_zresult(session: &Arc<ProcSession>, err: ConnectionError) -> ZResult {
    match err {
        ConnectionError::Rpc(rpc) => {
            let code = rpc.normalized_code();
            let retryable = rpc.is_retryable();
            let fatal = rpc.is_fatal();
            let mut r = err_zresult(code, retryable, fatal, &rpc.message);
            if let Some(details) = rpc.data.and_then(|d| d.details) {
                r.details = owned_bytes(details.0);
            }
            r
        }
        other => {
            let msg = format!("ZPP 通信故障: {other}");
            session.fail_process(msg.clone());
            err_zresult(status::PLUGIN_FAULT, false, true, &msg)
        }
    }
}

// ---------------------------------------------------------------------------
// ZInstanceVTable C ABI 入口函数
// ---------------------------------------------------------------------------

pub(crate) static INSTANCE_VTABLE: ZInstanceVTable = ZInstanceVTable {
    size: size_of::<ZInstanceVTable>(),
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
    let bytes = copy_zbytes(&grants);
    unsafe { grants.release() };
    if this.is_null() {
        return status::INVALID_ARGUMENT;
    }
    let adapter = unsafe { clone_adapter(this) };
    match EnvPolicy::from_permissions(&bytes, adapter.env_policy.plugin_data()) {
        Ok(next) if next == adapter.env_policy => zpf_abi::grant_outcome::APPLIED,
        Ok(_) => zpf_abi::grant_outcome::RESTART_REQUIRED,
        Err(e) => e.status,
    }
}

unsafe fn clone_adapter(this: *mut c_void) -> Arc<ProcAdapter> {
    let raw = this.cast::<ProcAdapter>().cast_const();
    unsafe {
        Arc::increment_strong_count(raw);
        Arc::from_raw(raw)
    }
}

unsafe extern "C" fn vt_init(this: *mut c_void, mut config: ZBytes, done: ZCompletion) {
    let cfg_bytes = Bytes::from(copy_zbytes(&config));
    unsafe { config.release() };
    let cell = DoneCell::new(done);
    if this.is_null() {
        cell.finish(|| err_zresult(status::INVALID_ARGUMENT, false, false, "实例指针为空"));
        return;
    }
    let adapter = unsafe { clone_adapter(this) };
    let done_key = match adapter.session.register_done(&cell) {
        Ok(k) => k,
        Err(reason) => {
            cell.finish(|| err_zresult(status::PLUGIN_FAULT, false, true, &reason));
            return;
        }
    };
    let task_adapter = Arc::clone(&adapter);
    adapter.spawn_tracked(async move {
        let res = task_adapter
            .conn
            .request::<_, EmptyObject>(
                method::PLUGIN_INIT,
                &InitParams {
                    config: ZppBytes(cfg_bytes),
                },
            )
            .await;
        task_adapter.session.remove_done(done_key);
        match res {
            Ok(_) => {
                cell.finish(ok_empty_zresult);
            }
            Err(err) => {
                let zres = conn_err_to_plugin_zresult(&task_adapter.session, err);
                cell.finish(|| zres);
            }
        }
    });
}

unsafe extern "C" fn vt_start(this: *mut c_void, done: ZCompletion) {
    vt_simple_lifecycle(this, done, method::PLUGIN_START);
}

unsafe extern "C" fn vt_stop(this: *mut c_void, done: ZCompletion) {
    vt_simple_lifecycle(this, done, method::PLUGIN_STOP);
}

fn vt_simple_lifecycle(this: *mut c_void, done: ZCompletion, method_name: &'static str) {
    let cell = DoneCell::new(done);
    if this.is_null() {
        cell.finish(|| err_zresult(status::INVALID_ARGUMENT, false, false, "实例指针为空"));
        return;
    }
    let adapter = unsafe { clone_adapter(this) };
    let done_key = match adapter.session.register_done(&cell) {
        Ok(k) => k,
        Err(reason) => {
            cell.finish(|| err_zresult(status::PLUGIN_FAULT, false, true, &reason));
            return;
        }
    };
    let task_adapter = Arc::clone(&adapter);
    adapter.spawn_tracked(async move {
        let res = task_adapter
            .conn
            .request::<_, EmptyObject>(method_name, &EmptyObject {})
            .await;
        task_adapter.session.remove_done(done_key);
        match res {
            Ok(_) => {
                cell.finish(ok_empty_zresult);
            }
            Err(err) => {
                let zres = conn_err_to_plugin_zresult(&task_adapter.session, err);
                cell.finish(|| zres);
            }
        }
    });
}

unsafe extern "C" fn vt_invoke(this: *mut c_void, call: ZCall, done: ZCompletion) {
    let raw_call = RawInboundZCall(call);
    let cell = DoneCell::new(done);
    if this.is_null() {
        cell.finish(|| err_zresult(status::INVALID_ARGUMENT, false, false, "实例指针为空"));
        return;
    }
    let adapter = unsafe { clone_adapter(this) };
    let parsed = match parse_inbound_zcall(&raw_call) {
        Ok(p) => p,
        Err((why, handles)) => {
            adapter.host.release_handles_quiet(&handles);
            cell.finish(|| err_zresult(status::INVALID_ARGUMENT, false, false, &why));
            return;
        }
    };
    drop(raw_call);

    let done_key = match adapter.session.register_done(&cell) {
        Ok(k) => k,
        Err(reason) => {
            adapter.host.release_handles_quiet(&parsed.handles);
            cell.finish(|| err_zresult(status::PLUGIN_FAULT, false, true, &reason));
            return;
        }
    };

    if parsed.object_id == 0
        && (parsed.method == "$export_state" || parsed.method == "$import_state")
    {
        adapter.host.release_handles_quiet(&parsed.handles);
        let is_export = parsed.method == "$export_state";
        let state_payload = parsed.payload;
        let task_adapter = Arc::clone(&adapter);
        adapter.spawn_tracked(async move {
            if is_export {
                let res = task_adapter
                    .conn
                    .request::<_, zpf_zpp::messages::ExportStateResult>(
                        method::PLUGIN_EXPORT_STATE,
                        &EmptyObject {},
                    )
                    .await;
                task_adapter.session.remove_done(done_key);
                match res {
                    Ok(out) => {
                        cell.finish(|| ZResult::ok(owned_bytes(out.state.0), zpf_abi::codec::RAW));
                    }
                    Err(err) => {
                        let zres = conn_err_to_plugin_zresult(&task_adapter.session, err);
                        cell.finish(|| zres);
                    }
                }
            } else {
                let res = task_adapter
                    .conn
                    .request::<_, EmptyObject>(
                        method::PLUGIN_IMPORT_STATE,
                        &zpf_zpp::messages::ImportStateParams {
                            state: ZppBytes(state_payload),
                        },
                    )
                    .await;
                task_adapter.session.remove_done(done_key);
                match res {
                    Ok(_) => {
                        cell.finish(ok_empty_zresult);
                    }
                    Err(err) => {
                        let zres = conn_err_to_plugin_zresult(&task_adapter.session, err);
                        cell.finish(|| zres);
                    }
                }
            }
        });
        return;
    }

    let call_id = parsed.call_id;
    let rpc_id = adapter.conn.allocate_id();
    lock(&adapter.session.inbound_calls).insert(call_id, rpc_id);
    let mut origin_lease = adapter
        .session
        .active_origins
        .enter(parsed.meta.origin.clone());

    let params = InvokeParams {
        call_id,
        object_id: parsed.object_id,
        method: parsed.method,
        payload: ZppBytes(parsed.payload),
        codec: parsed.codec,
        handles: parsed.handles,
        meta: parsed.meta,
    };

    let task_adapter = Arc::clone(&adapter);
    adapter.spawn_tracked(async move {
        let res = task_adapter
            .conn
            .request_with_id::<_, InvokeResult>(rpc_id, method::PLUGIN_INVOKE, &params)
            .await;
        origin_lease.release();
        lock(&task_adapter.session.inbound_calls).remove(&call_id);
        task_adapter.session.remove_done(done_key);

        match res {
            Ok(reply) => {
                // 检查子进程应答是否非法携带了 borrow 位句柄
                if reply.handles.iter().any(|&h| h & handle::BORROW_FLAG != 0) {
                    let valid_owns: Vec<u64> = reply
                        .handles
                        .iter()
                        .copied()
                        .filter(|&h| h & handle::BORROW_FLAG == 0)
                        .collect();
                    task_adapter.host.release_handles_quiet(&valid_owns);
                    let msg = "子进程应答句柄非法置位了 borrow 标志";
                    cell.finish(|| err_zresult(status::PLUGIN_FAULT, false, true, msg));
                    task_adapter.session.fail_process(msg);
                    return;
                }
                let reply_handles = reply.handles.clone();
                let delivered = cell.finish(|| {
                    let mut r = ZResult::ok(owned_bytes(reply.payload.0), reply.codec);
                    if !reply.handles.is_empty() {
                        r.handles = owned_bytes(encode_handles(&reply.handles));
                    }
                    r
                });
                if !delivered {
                    // 调用已因故障或销毁提前完成，回收迟到应答里的孤儿句柄
                    task_adapter.host.release_handles_quiet(&reply_handles);
                }
            }
            Err(err) => {
                let zres = conn_err_to_plugin_zresult(&task_adapter.session, err);
                cell.finish(|| zres);
            }
        }
    });
}

unsafe extern "C" fn vt_cancel(this: *mut c_void, call_id: u64) {
    if this.is_null() {
        return;
    }
    let adapter = unsafe { clone_adapter(this) };
    let rpc_id = lock(&adapter.session.inbound_calls)
        .get(&call_id)
        .copied()
        .unwrap_or(0);
    let conn = adapter.conn.clone();
    adapter.spawn_tracked(async move {
        let _ = conn
            .notify(
                method::CANCEL,
                &CancelParams {
                    id: rpc_id,
                    call_id: Some(call_id),
                },
            )
            .await;
    });
}

unsafe extern "C" fn vt_stream_open(
    this: *mut c_void,
    call: ZCall,
    sid: u64,
    params: ZStreamParams,
    done: ZCompletion,
) {
    let raw_call = RawInboundZCall(call);
    let cell = DoneCell::new(done);
    if this.is_null() {
        cell.finish(|| err_zresult(status::INVALID_ARGUMENT, false, false, "实例指针为空"));
        return;
    }
    let adapter = unsafe { clone_adapter(this) };
    let parsed = match parse_inbound_zcall(&raw_call) {
        Ok(p) => p,
        Err((why, handles)) => {
            adapter.host.release_handles_quiet(&handles);
            cell.finish(|| err_zresult(status::INVALID_ARGUMENT, false, false, &why));
            return;
        }
    };
    drop(raw_call);

    let done_key = match adapter.session.register_done(&cell) {
        Ok(k) => k,
        Err(reason) => {
            adapter.host.release_handles_quiet(&parsed.handles);
            cell.finish(|| err_zresult(status::PLUGIN_FAULT, false, true, &reason));
            return;
        }
    };

    let call_id = parsed.call_id;
    let rpc_id = adapter.conn.allocate_id();
    let origin_lease = adapter
        .session
        .active_origins
        .enter(parsed.meta.origin.clone());
    {
        let mut streams = lock(&adapter.session.streams);
        if streams.contains_key(&sid) {
            adapter.session.remove_done(done_key);
            adapter.host.release_handles_quiet(&parsed.handles);
            cell.finish(|| err_zresult(status::INVALID_ARGUMENT, false, false, "流 sid 已存在"));
            return;
        }
        streams.insert(
            sid,
            StreamState::InboundOpening {
                buffered: Vec::new(),
                _origin: origin_lease,
            },
        );
    }
    lock(&adapter.session.inbound_calls).insert(call_id, rpc_id);

    let open_req = StreamOpenParams {
        target: None,
        call_id,
        sid,
        object_id: parsed.object_id,
        method: parsed.method,
        payload: ZppBytes(parsed.payload),
        codec: parsed.codec,
        handles: parsed.handles,
        meta: parsed.meta,
        initial_credit: Some(params.initial_credit),
        max_frame_size: Some(params.max_frame_size),
    };

    let task_adapter = Arc::clone(&adapter);
    adapter.spawn_tracked(async move {
        let res = task_adapter
            .conn
            .request_with_id::<_, StreamOpenResult>(rpc_id, method::STREAM_OPEN, &open_req)
            .await;
        lock(&task_adapter.session.inbound_calls).remove(&call_id);
        task_adapter.session.remove_done(done_key);

        match res {
            Ok(_) => {
                // 先在唤醒内核消费者前转正流状态并刷出缓存帧，防止消费者立即发帧与转正竞态
                task_adapter.session.promote_inbound_stream(sid);
                let delivered = cell.finish(ok_empty_zresult);
                if !delivered {
                    lock(&task_adapter.session.streams).remove(&sid);
                }
            }
            Err(err) => {
                lock(&task_adapter.session.streams).remove(&sid);
                let zres = conn_err_to_plugin_zresult(&task_adapter.session, err);
                cell.finish(|| zres);
            }
        }
    });
}

unsafe extern "C" fn vt_stream_frame(this: *mut c_void, sid: u64, mut frame: ZFrame) {
    let kind = frame.kind;
    let code = frame.code;
    let retryable = frame.retryable != 0;
    let pad0 = frame._pad[0];
    let data = Bytes::from(copy_zbytes(&frame.data));
    unsafe { frame.data.release() };
    if this.is_null() {
        return;
    }
    let adapter = unsafe { clone_adapter(this) };

    let zpp_frame = match kind {
        frame_kind::DATA => StreamFrameParams {
            sid,
            kind: StreamFrameKind::Data,
            data: Some(ZppBytes(data)),
            error: None,
        },
        frame_kind::END => StreamFrameParams {
            sid,
            kind: StreamFrameKind::End,
            data: None,
            error: None,
        },
        frame_kind::ERROR => {
            let msg = String::from_utf8_lossy(&data).into_owned();
            let norm = if (1..=10).contains(&code) {
                code
            } else {
                status::INTERNAL
            };
            let fatal = (norm == status::PLUGIN_FAULT).then_some(pad0 != 1);
            // 若内核以 CANCELLED 终止流，同时释放宿主侧入站流 OriginLease
            lock(&adapter.session.streams).remove(&sid);
            StreamFrameParams {
                sid,
                kind: StreamFrameKind::Failed,
                data: None,
                error: Some(RpcError::new(norm, msg).with_data(retryable, None, fatal)),
            }
        }
        _ => return,
    };

    let _ = adapter
        .notify_tx
        .send(OutboundNotify::StreamFrame(zpp_frame));
}

unsafe extern "C" fn vt_stream_grant(this: *mut c_void, sid: u64, credit: u32) {
    if this.is_null() {
        return;
    }
    let adapter = unsafe { clone_adapter(this) };
    let _ = adapter
        .notify_tx
        .send(OutboundNotify::StreamGrant(StreamGrantParams {
            sid,
            credit,
        }));
}

unsafe extern "C" fn vt_destroy(this: *mut c_void) {
    if this.is_null() {
        return;
    }
    let adapter = unsafe { Arc::from_raw(this.cast::<ProcAdapter>().cast_const()) };
    adapter.shutdown_and_wait();
}
