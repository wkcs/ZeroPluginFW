//! 仅供单元测试使用的辅助函数。

// 辅助函数按需使用，部分只在后续模块的测试里才会用到。
#![allow(dead_code)]

use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;

use crate::contract::{ContractRegistry, ContractVerdict, ProviderContract};
use crate::error::{ErrorCode, Result, ZpfError};
use crate::host::{HostCtx, PluginFactory};
use crate::ids::{InterfaceId, PluginId};
use crate::instance::{Call, Codec, Instance, Reply};
use crate::router::BindMode;
use crate::slot::{InstanceId, InstanceSlot};
use crate::stream::{Frame, StreamEnd};

/// 测试用发布者指纹 1，短指纹是 `7q3kx2ab`
pub fn fp() -> String {
    format!("ed25519:{}7q3k", "7q3kx2ab".repeat(6))
}

/// 测试用发布者指纹 2，短指纹是 `m4n5pq67`
pub fn fp2() -> String {
    format!("ed25519:{}m4n5", "m4n5pq67".repeat(6))
}

/// 生成一份最小的合法清单文本，`extra` 追加在 `[runtime]` 之后。
pub fn manifest_toml(name: &str, version: &str, extra: &str) -> String {
    format!(
        "schema = 1\n\n[plugin]\nname = \"{name}\"\nversion = \"{version}\"\npublisher = \"{}\"\n\n[runtime]\nloader = \"native\"\n\n{extra}\n",
        fp()
    )
}

/// 在 `dir/folder/zpf.toml` 写入一个插件清单。
pub fn write_plugin(dir: &Path, folder: &str, name: &str, version: &str, extra: &str) {
    let root = dir.join(folder);
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("zpf.toml"), manifest_toml(name, version, extra)).unwrap();
}

/// 测试用的插件身份：版本 1.0.0，发布者为 [`fp`]。
pub fn plugin_id(name: &str) -> PluginId {
    PluginId {
        name: name.to_string(),
        version: semver::Version::new(1, 0, 0),
        publisher: fp(),
    }
}

/// 可配置行为的纯 Rust 测试实例。
///
/// - `invoke`：方法 `echo`（默认）返回 `"<name>:<payload>"`；`sleep` 睡眠 `delay`；
///   `fail` 返回 `fail_code`。
///   [`MockInstance::with_nonfatal_plugin_fault`] 让下一次调用返回非 fatal 的 `PluginFault`。
/// - `open_stream`：方法 `count` 按载荷中的数字 n 依次发送 n 个数据帧再 `End`；
///   `echo` 把收到的数据帧原样回送，直到收到 `End`；
///   `hold` 立刻接受并返回，端点由后台任务持有，直到 [`MockInstance::with_stream_hold`] 的接收端结束。
/// - 生命周期回调把 `"<回调>:<name>"` 追加到共享日志，便于断言启停顺序。
/// - 能力对象：成功的应答带上 `reply_handles` 里预先放好的句柄（取走一次即清空）；
///   `$release` 不计入 `invoked`、不覆盖 `last_call`，只把 `object_id` 记入 `releases`。
pub struct MockInstance {
    pub name: String,
    pub log: Arc<Mutex<Vec<String>>>,
    pub delay: Duration,
    pub fail_code: ErrorCode,
    pub fail_init: bool,
    pub fail_start: bool,
    pub hang_start: bool,
    pub panic_start: bool,
    pub panic_stop: bool,
    pub hang_stop: bool,
    /// 设置后，`start` 要等到这个信号才返回
    pub start_gate: Option<Arc<tokio::sync::Notify>>,
    /// 进入过 `invoke` 的次数
    pub invoked: AtomicUsize,
    /// `invoke` 的 Future 在完成前被丢弃（即被取消）的次数
    pub cancelled: AtomicUsize,
    /// 最近一次收到的调用（含流），用于断言元数据、句柄与 `object_id`
    pub last_call: Mutex<Option<Call>>,
    /// 下一次成功应答携带的句柄（提供者名下的编号）
    pub reply_handles: Mutex<Vec<u64>>,
    /// 收到的每一次 `$release` 的 `object_id`，按到达顺序
    pub releases: Mutex<Vec<u64>>,
    /// `hold` 流的端点守到这个接收端结束。用来把“已经接受”和“处理函数还在跑”拆开。
    stream_hold: Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
    /// 下一次普通 `invoke` 返回非 fatal 的 `PluginFault`。
    nonfatal_plugin_fault: AtomicBool,
}

impl MockInstance {
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_string(),
            log: Arc::new(Mutex::new(Vec::new())),
            delay: Duration::from_secs(3600),
            fail_code: ErrorCode::Internal,
            fail_init: false,
            fail_start: false,
            hang_start: false,
            panic_start: false,
            panic_stop: false,
            hang_stop: false,
            start_gate: None,
            invoked: AtomicUsize::new(0),
            cancelled: AtomicUsize::new(0),
            last_call: Mutex::new(None),
            reply_handles: Mutex::new(Vec::new()),
            releases: Mutex::new(Vec::new()),
            stream_hold: Mutex::new(None),
            nonfatal_plugin_fault: AtomicBool::new(false),
        }
    }

    /// 流方法 `hold` 接受后仍持有端点，直到 `rx` 收到值或被丢弃。
    pub fn with_stream_hold(self, rx: tokio::sync::oneshot::Receiver<()>) -> Self {
        *self.stream_hold.lock().unwrap() = Some(rx);
        self
    }

    /// 最近一次调用收到的句柄。还没有收到过调用时 panic。
    pub fn last_handles(&self) -> Vec<u64> {
        self.last_call
            .lock()
            .unwrap()
            .as_ref()
            .expect("还没有收到调用")
            .handles
            .clone()
    }

    pub fn releases(&self) -> Vec<u64> {
        self.releases.lock().unwrap().clone()
    }

    /// 与其他实例共用一份日志。
    pub fn with_log(mut self, log: &Arc<Mutex<Vec<String>>>) -> Self {
        self.log = log.clone();
        self
    }

    pub fn with_delay(mut self, delay: Duration) -> Self {
        self.delay = delay;
        self
    }

    pub fn with_fail_code(mut self, code: ErrorCode) -> Self {
        self.fail_code = code;
        self
    }

    /// 下一次 `invoke` 返回 `ZpfError::new(ErrorCode::PluginFault, "trap").non_fatal()`。
    pub fn with_nonfatal_plugin_fault(self) -> Self {
        self.nonfatal_plugin_fault.store(true, Ordering::SeqCst);
        self
    }

    fn record(&self, what: &str) {
        self.log
            .lock()
            .unwrap()
            .push(format!("{what}:{}", self.name));
    }
}

struct CancelGuard<'a> {
    counter: &'a AtomicUsize,
    armed: bool,
}

impl Drop for CancelGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.counter.fetch_add(1, Ordering::SeqCst);
        }
    }
}

#[async_trait]
impl Instance for MockInstance {
    async fn init(&self, _config: Bytes) -> Result<()> {
        self.record("init");
        if self.fail_init {
            return Err(ZpfError::new(ErrorCode::Internal, "init 失败（测试注入）"));
        }
        Ok(())
    }

    async fn start(&self) -> Result<()> {
        self.record("start");
        if self.panic_start {
            panic!("start 中 panic（测试注入）");
        }
        if self.hang_start {
            std::future::pending::<()>().await;
        }
        if let Some(gate) = &self.start_gate {
            gate.notified().await;
        }
        if self.fail_start {
            return Err(ZpfError::new(ErrorCode::Internal, "start 失败（测试注入）"));
        }
        Ok(())
    }

    async fn stop(&self) -> Result<()> {
        self.record("stop");
        if self.panic_stop {
            panic!("stop 中 panic（测试注入）");
        }
        if self.hang_stop {
            std::future::pending::<()>().await;
        }
        Ok(())
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        if call.method == crate::router::RELEASE_METHOD {
            self.releases.lock().unwrap().push(call.object_id);
            return Ok(Reply {
                payload: Bytes::new(),
                codec: Codec::Raw,
                handles: Vec::new(),
            });
        }
        self.invoked.fetch_add(1, Ordering::SeqCst);
        *self.last_call.lock().unwrap() = Some(call.clone());
        let mut guard = CancelGuard {
            counter: &self.cancelled,
            armed: true,
        };
        if self.nonfatal_plugin_fault.swap(false, Ordering::SeqCst) {
            guard.armed = false;
            return Err(ZpfError::new(ErrorCode::PluginFault, "trap").non_fatal());
        }
        match call.method.as_str() {
            "sleep" => tokio::time::sleep(self.delay).await,
            "fail" => {
                guard.armed = false;
                return Err(ZpfError::new(self.fail_code, "调用失败（测试注入）"));
            }
            _ => {}
        }
        guard.armed = false;
        let mut payload = format!("{}:", self.name).into_bytes();
        payload.extend_from_slice(&call.payload);
        Ok(Reply {
            payload: Bytes::from(payload),
            codec: call.codec,
            handles: std::mem::take(&mut *self.reply_handles.lock().unwrap()),
        })
    }

    async fn open_stream(&self, call: Call, mut end: StreamEnd) -> Result<()> {
        *self.last_call.lock().unwrap() = Some(call.clone());
        match call.method.as_str() {
            "count" => {
                let n: usize = std::str::from_utf8(&call.payload)
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| {
                        ZpfError::new(ErrorCode::InvalidArgument, "count 需要数字载荷")
                    })?;
                tokio::spawn(async move {
                    for i in 0..n {
                        let frame = Frame::Data(Bytes::from(i.to_string()));
                        if end.tx.send(frame).await.is_err() {
                            return;
                        }
                    }
                    let _ = end.tx.send(Frame::End).await;
                });
                Ok(())
            }
            "echo" => {
                tokio::spawn(async move {
                    while let Some(frame) = end.rx.recv().await {
                        end.rx.grant(1);
                        match frame {
                            Frame::Data(bytes) => {
                                if end.tx.send(Frame::Data(bytes)).await.is_err() {
                                    return;
                                }
                            }
                            Frame::End => {
                                let _ = end.tx.send(Frame::End).await;
                                return;
                            }
                            Frame::Error(_) => return,
                        }
                    }
                });
                Ok(())
            }
            "hold" => {
                let hold = self.stream_hold.lock().unwrap().take();
                tokio::spawn(async move {
                    if let Some(rx) = hold {
                        let _ = rx.await;
                    }
                    drop(end);
                });
                Ok(())
            }
            other => Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                format!("未知的流方法 `{other}`"),
            )),
        }
    }
}

/// 为一个 [`MockInstance`] 创建槽位，返回（实例，槽位）。
pub fn mock_slot(name: &str) -> (Arc<MockInstance>, Arc<InstanceSlot>) {
    mock_slot_from(MockInstance::new(name))
}

pub fn mock_slot_from(mock: MockInstance) -> (Arc<MockInstance>, Arc<InstanceSlot>) {
    let mock = Arc::new(mock);
    let slot = InstanceSlot::new(InstanceId::next(), plugin_id(&mock.name), mock.clone());
    (mock, slot)
}

/// `init` 阶段由测试注入的动作，可以使用该实例的宿主上下文（注册能力、查找依赖……）。
pub type InitHook = Arc<dyn Fn(&HostCtx) -> Result<()> + Send + Sync>;

/// 在 `init` 里注册 `interface` 的钩子。
pub fn registers(interface: &'static str) -> InitHook {
    Arc::new(move |host| host.register(interface, &[]).map(|_| ()))
}

/// 在 `init` 里查找 `req` 的钩子，找不到则 `init` 失败。
pub fn looks_up(req: &'static str) -> InitHook {
    Arc::new(move |host| host.lookup_one(req, None, BindMode::Rebindable).map(|_| ()))
}

/// 把 [`MockInstance`] 与宿主上下文、`init` 钩子组合起来的实例。
struct HostedMock {
    mock: Arc<MockInstance>,
    host: HostCtx,
    init_hook: Option<InitHook>,
    drops: Arc<AtomicUsize>,
}

impl Drop for HostedMock {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::SeqCst);
    }
}

#[async_trait]
impl Instance for HostedMock {
    async fn init(&self, config: Bytes) -> Result<()> {
        self.mock.init(config).await?;
        match &self.init_hook {
            Some(hook) => hook(&self.host),
            None => Ok(()),
        }
    }

    async fn start(&self) -> Result<()> {
        self.mock.start().await
    }

    async fn stop(&self) -> Result<()> {
        self.mock.stop().await
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        self.mock.invoke(call).await
    }

    async fn open_stream(&self, call: Call, end: StreamEnd) -> Result<()> {
        self.mock.open_stream(call, end).await
    }
}

/// 测试用插件工厂。`create` 时记下实例的宿主上下文，测试之后可以用 [`MockFactory::host`]
/// 扮演这个插件去查找和调用别的插件。
pub struct MockFactory {
    pub mock: Arc<MockInstance>,
    init_hook: Option<InitHook>,
    pub fail_create: bool,
    host: Mutex<Option<HostCtx>>,
    /// 这个工厂创建的实例被释放（Drop）的次数
    pub dropped: Arc<AtomicUsize>,
}

impl MockFactory {
    pub fn new(mock: MockInstance) -> Self {
        Self {
            mock: Arc::new(mock),
            init_hook: None,
            fail_create: false,
            host: Mutex::new(None),
            dropped: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub fn with_init(mut self, hook: InitHook) -> Self {
        self.init_hook = Some(hook);
        self
    }

    pub fn failing_create(mut self) -> Self {
        self.fail_create = true;
        self
    }

    /// 实例创建后的宿主上下文。实例尚未创建时 panic。
    pub fn host(&self) -> HostCtx {
        self.host.lock().unwrap().clone().expect("实例尚未创建")
    }
}

#[async_trait]
impl PluginFactory for MockFactory {
    async fn create(&self, host: HostCtx) -> Result<Arc<dyn Instance>> {
        if self.fail_create {
            return Err(ZpfError::new(ErrorCode::Internal, "装入失败（测试注入）"));
        }
        *self.host.lock().unwrap() = Some(host.clone());
        Ok(Arc::new(HostedMock {
            mock: self.mock.clone(),
            host,
            init_hook: self.init_hook.clone(),
            drops: self.dropped.clone(),
        }))
    }
}

/// 在 `f` 执行期间捕获当前线程上所有 `WARN` 级别的 `tracing` 事件，返回每条事件的全部字段拼成的文本。
///
/// 只对同步代码有效（订阅者按线程设置）。用来断言“只是警告、不是错误”的路径。
pub fn capture_warnings<R>(f: impl FnOnce() -> R) -> (R, Vec<String>) {
    use std::fmt::Write as _;
    use tracing::field::{Field, Visit};
    use tracing::span::{Attributes, Id, Record};
    use tracing::{Event, Level, Metadata, Subscriber};

    struct Collector(Arc<Mutex<Vec<String>>>);

    struct Fields(String);

    impl Visit for Fields {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            let _ = write!(self.0, "{}={value:?} ", field.name());
        }
    }

    impl Subscriber for Collector {
        fn enabled(&self, metadata: &Metadata<'_>) -> bool {
            *metadata.level() <= Level::WARN
        }
        fn new_span(&self, _: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }
        fn record(&self, _: &Id, _: &Record<'_>) {}
        fn record_follows_from(&self, _: &Id, _: &Id) {}
        fn event(&self, event: &Event<'_>) {
            if *event.metadata().level() == Level::WARN {
                let mut fields = Fields(String::new());
                event.record(&mut fields);
                self.0.lock().unwrap().push(fields.0);
            }
        }
        fn enter(&self, _: &Id) {}
        fn exit(&self, _: &Id) {}
    }

    let sink = Arc::new(Mutex::new(Vec::new()));
    let result = tracing::subscriber::with_default(Collector(sink.clone()), f);
    let warnings = std::mem::take(&mut *sink.lock().unwrap());
    (result, warnings)
}

/// 手写的 [`ContractRegistry`] 假实现：总是返回固定的结论，并记录每次 `check` 的参数。
pub struct FakeContracts {
    verdict: ContractVerdict,
    pub calls: Mutex<Vec<(InterfaceId, ProviderContract)>>,
}

impl FakeContracts {
    pub fn new(verdict: ContractVerdict) -> Arc<Self> {
        Arc::new(Self {
            verdict,
            calls: Mutex::new(Vec::new()),
        })
    }

    pub fn call_count(&self) -> usize {
        self.calls.lock().unwrap().len()
    }
}

impl ContractRegistry for FakeContracts {
    fn check(&self, interface: &InterfaceId, provider: &ProviderContract) -> ContractVerdict {
        self.calls
            .lock()
            .unwrap()
            .push((interface.clone(), provider.clone()));
        self.verdict.clone()
    }
}
