//! 静态与动态加载**共用**的集成测试环境。
//!
//! 结构（`static_native.rs` 与 `dynamic_native.rs` 各用自己的 `Mode` 复用）：
//!
//! - [`Mode`]：插件是怎样装进内核的。`Static` 直接链接 `echo-provider`/`echo-consumer` 的 `PLUGIN`；
//!   `Dynamic` 构建它们的 cdylib，摆进临时应用目录，用 `Boot` 从应用配置加载（见 [`dynamic`]）。
//! - [`build_env`]：构造并启动内核，返回 [`Env`]。**这是唯一依赖加载方式的地方**，
//!   其余代码只通过驱动插件的 `HostCtx` 与内核交互，所以与加载方式无关。
//! - `cases.rs` 里的 `pub async fn case_xxx(mode: Mode)`：每个用例自己调用 `build_env(mode, ...)`，
//!   静态与动态两个测试文件各用自己的 `Mode` 把全部用例跑一遍。
//!
//! 每个用例构造一个独立的内核，用例之间互不影响（插件的计数器属于实例，不是进程里的静态变量）。

// 静态与动态两个测试 crate 各自只用到其中一部分
#![allow(dead_code)]

pub mod cases;
pub mod dynamic;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
use zpf_conformance::manifests::{echo2_manifest, static_spec_with_manifest};
use zpf_conformance::wait::eventually;
use zpf_conformance::DriverFactory;
use zpf_kernel::error::Result;
use zpf_kernel::host::{HostCtx, ServiceRef};
use zpf_kernel::instance::{Codec, Reply};
use zpf_kernel::kernel::{Kernel, KernelBuilder, KernelConfig, PluginSpec};
use zpf_kernel::router::{BindMode, InvokeOpts};
use zpf_kernel::state::{LifecycleEvent, PluginState};
use zpf_kernel::stream::{StreamEnd, StreamLimits};

/// 插件的加载方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// 静态链接：`PluginSpec::static_native(&PLUGIN)`
    Static,
    /// 动态加载（dlopen）：`Boot` 读取应用配置，从临时目录里的插件包装入 cdylib
    Dynamic,
}

/// 被测插件使用的运行时。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Runtime {
    /// 原生插件（静态链接或动态加载 cdylib）
    #[default]
    Native,
    /// Wasm 组件插件（`loader = "wasm"`，由 `zpf.loader.wasm` 装入）
    Wasm,
    /// 原生插件在独立子进程运行（`loader_override = "proc"`，由 `zpf.loader.proc` + `zpf-plugin-host` 装入）
    Proc,
    /// JS/TS 进程外插件（`loader = "js"`，由 `zpf.loader.js` + `zpf-js-host` 装入）
    Js,
}

/// 构造环境时的可选项。
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// 再装一份 `test.echo2`（同一份代码、另一份清单），用来测 rebindable 重新绑定与跨实例对象传递
    pub second_provider: bool,
    /// 覆盖内核的流初始额度（`KernelConfig.limits.initial_credit`）
    pub initial_credit: Option<u32>,
    /// 提供者（`test.echo` 及可选的 `test.echo2`）的运行时
    pub provider: Runtime,
    /// 消费者（`test.consumer`）的运行时
    pub consumer: Runtime,
}

impl Options {
    pub fn with_second_provider(mut self) -> Self {
        self.second_provider = true;
        self
    }

    pub fn with_initial_credit(mut self, credit: u32) -> Self {
        self.initial_credit = Some(credit);
        self
    }

    pub fn with_provider(mut self, provider: Runtime) -> Self {
        self.provider = provider;
        self
    }

    pub fn with_consumer(mut self, consumer: Runtime) -> Self {
        self.consumer = consumer;
        self
    }
}

/// 一个运行中的内核加上与它交互所需的东西。
pub struct Env {
    pub mode: Mode,
    pub options: Options,
    pub kernel: Kernel,
    pub driver: Arc<DriverFactory>,
    /// 驱动插件指向 echo 提供者（`test.echo/echo@^1`）的 rebindable 句柄
    pub echo: ServiceRef,
    /// 驱动插件指向 consumer（`test.consumer/relay@^1`）的 rebindable 句柄
    pub relay: ServiceRef,
    /// 启动之前订阅的生命周期事件，从内核启动的第一个事件开始记录
    events: Mutex<broadcast::Receiver<LifecycleEvent>>,
    /// 动态模式（及 wasm 模式）的临时应用目录，随 `Env` 一起删除
    app: Option<dynamic::App>,
}

/// 静态模式：返回装进内核的各个提供者与消费者的 `PluginSpec`，**顺序决定“先激活者优先”**：
/// echo 在 echo2 之前，所以 rebindable 句柄总是先落在 `test.echo` 上。
///
/// 动态模式没有对应的函数：顺序由 `Boot` 的解析结果决定（按发布者、名称排序，`test.echo` 排在 `test.echo2` 之前，
/// 同样满足上面的要求），见 [`dynamic::builder`]。
fn static_specs(options: &Options) -> Vec<PluginSpec> {
    let mut specs = vec![PluginSpec::static_native(&echo_provider::PLUGIN)
        .unwrap_or_else(|e| panic!("装入 echo-provider 失败: {e}"))];
    if options.second_provider {
        specs.push(static_spec_with_manifest(
            &echo_provider::PLUGIN,
            &echo2_manifest(echo_provider::PLUGIN.manifest),
        ));
    }
    specs.push(
        PluginSpec::static_native(&echo_consumer::PLUGIN)
            .unwrap_or_else(|e| panic!("装入 echo-consumer 失败: {e}")),
    );
    specs
}

/// 按 `mode` 得到装好 provider 与 consumer 的内核构建器（还没有驱动插件）。**这是 `Mode` 唯一分叉的地方。**
fn plugin_builder(mode: Mode, options: &Options) -> (KernelBuilder, Option<dynamic::App>) {
    match mode {
        Mode::Static => {
            assert!(
                options.provider == Runtime::Native && options.consumer == Runtime::Native,
                "Mode::Static 只支持 Native 运行时，wasm 测试请使用 Mode::Dynamic"
            );
            let mut config = KernelConfig::default();
            if let Some(credit) = options.initial_credit {
                config.limits = StreamLimits {
                    initial_credit: credit,
                    ..StreamLimits::default()
                };
            }
            let mut builder = Kernel::builder().config(config);
            for spec in static_specs(options) {
                builder = builder.plugin(spec);
            }
            (builder, None)
        }
        Mode::Dynamic => {
            let (builder, app) = dynamic::builder(options);
            (builder, Some(app))
        }
    }
}

/// 构造并启动内核，确认全部插件都进入 `Active`。
pub async fn build_env(mode: Mode, options: Options) -> Env {
    let (builder, app) = plugin_builder(mode, &options);
    let mut env = start_env(mode, builder, DriverFactory::new(), app).await;
    env.options = options;
    env
}

/// 在 `builder`（已装好被测插件）上加驱动插件，构建并启动内核，确认全部插件都进入 `Active`。
/// 需要自己拼内核（例如静态与动态混用）的测试直接用它。
pub async fn start_env(
    mode: Mode,
    builder: KernelBuilder,
    driver: Arc<DriverFactory>,
    app: Option<dynamic::App>,
) -> Env {
    let kernel = builder
        .plugin(driver.spec())
        .build()
        .unwrap_or_else(|e| panic!("构建内核失败: {e}"));
    // 先订阅再启动，才能看到启动期的全部事件
    let events = kernel.subscribe();
    kernel
        .start()
        .await
        .unwrap_or_else(|e| panic!("启动内核失败: {e}"));
    for status in kernel.status() {
        assert_eq!(
            status.state,
            PluginState::Active,
            "插件 {} 没有进入 Active: {:?}",
            status.name,
            status.reason
        );
    }

    let host = driver.host();
    let echo = host
        .lookup_one("test.echo/echo@^1", None, BindMode::Rebindable)
        .unwrap_or_else(|e| panic!("驱动查找 echo 失败: {e}"));
    let relay = host
        .lookup_one("test.consumer/relay@^1", None, BindMode::Rebindable)
        .unwrap_or_else(|e| panic!("驱动查找 relay 失败: {e}"));
    Env {
        mode,
        options: Options::default(),
        kernel,
        driver,
        echo,
        relay,
        events: Mutex::new(events),
        app,
    }
}

/// 应答载荷的 UTF-8 文本。
pub fn text(reply: &Reply) -> String {
    String::from_utf8(reply.payload.to_vec()).expect("应答载荷应当是 UTF-8")
}

impl Env {
    /// 动态模式临时应用根目录。
    pub fn app_path(&self) -> &std::path::Path {
        self.app
            .as_ref()
            .expect("动态模式应持有临时应用目录")
            .path()
    }

    /// 驱动插件的宿主上下文。
    pub fn host(&self) -> HostCtx {
        self.driver.host()
    }

    /// 以驱动插件的身份创建句柄。
    pub fn bind(&self, req: &str, selector: Option<&str>, mode: BindMode) -> ServiceRef {
        self.host()
            .lookup_one(req, selector, mode)
            .unwrap_or_else(|e| panic!("查找 {req}（选择器 {selector:?}）失败: {e}"))
    }

    /// 发起一元调用，载荷编码为 `Raw`，不带任何选项。
    pub async fn call(&self, target: ServiceRef, method: &str, payload: &[u8]) -> Result<Reply> {
        self.invoke(target, method, payload, Codec::Raw, InvokeOpts::default())
            .await
    }

    /// 发起一元调用，可以指定编码与选项。
    pub async fn invoke(
        &self,
        target: ServiceRef,
        method: &str,
        payload: &[u8],
        codec: Codec,
        opts: InvokeOpts,
    ) -> Result<Reply> {
        self.host()
            .invoke(target, method, Bytes::copy_from_slice(payload), codec, opts)
            .await
    }

    /// 发起一次必须成功的调用，返回应答文本。
    pub async fn call_text(&self, target: ServiceRef, method: &str, payload: &[u8]) -> String {
        match self.call(target, method, payload).await {
            Ok(reply) => text(&reply),
            Err(e) => panic!("调用 {method} 失败: {e}"),
        }
    }

    /// 在后台任务里发起调用，用于需要中途丢弃（取消）的场景。
    pub fn spawn_call(
        &self,
        target: ServiceRef,
        method: &str,
        payload: &[u8],
        opts: InvokeOpts,
    ) -> JoinHandle<Result<Reply>> {
        let host = self.host();
        let method = method.to_string();
        let payload = Bytes::copy_from_slice(payload);
        tokio::spawn(async move {
            host.invoke(target, &method, payload, Codec::Raw, opts)
                .await
        })
    }

    /// 打开一条流。
    pub async fn open_stream(
        &self,
        target: ServiceRef,
        method: &str,
        payload: &[u8],
        opts: InvokeOpts,
    ) -> Result<StreamEnd> {
        self.host()
            .open_stream(
                target,
                method,
                Bytes::copy_from_slice(payload),
                Codec::Raw,
                opts,
            )
            .await
    }

    /// 读取 echo 提供者的某个计数器（方法名见 echo-provider 的文档）。
    ///
    /// 当提供者为单 `Store` 的 wasm 组件且存在 `$PLUGIN_DATA/<method>` 计数文件时，
    /// 直接读取落盘计数，避免在流或 `sleep` 挂起持锁期间发起 RPC 造成死锁。
    pub async fn counter(&self, target: ServiceRef, method: &str) -> usize {
        if self.options.provider == Runtime::Wasm {
            if let Some(app) = &self.app {
                let path = app
                    .path()
                    .join(".zpf")
                    .join("plugins")
                    .join("test.echo")
                    .join(method);
                if let Ok(raw) = std::fs::read_to_string(&path) {
                    let trimmed = raw.trim();
                    if !trimmed.is_empty() {
                        return trimmed.parse().unwrap_or_else(|e| {
                            panic!("计数文件 {} 内容不是数字 ({raw:?}): {e}", path.display())
                        });
                    }
                }
            }
        }
        self.call_text(target, method, b"")
            .await
            .parse()
            .unwrap_or_else(|e| panic!("计数器 {method} 返回的不是数字: {e}"))
    }

    pub fn state(&self, plugin: &str) -> PluginState {
        self.kernel
            .state(plugin)
            .unwrap_or_else(|| panic!("内核里没有插件 {plugin}"))
    }

    /// 等待插件进入指定状态。
    pub async fn wait_state(&self, plugin: &str, expected: PluginState) {
        eventually(&format!("插件 {plugin} 进入 {expected:?}"), || async {
            self.kernel.state(plugin) == Some(expected)
        })
        .await;
    }

    /// 取出自上次以来收到的全部生命周期事件。
    pub fn drain_events(&self) -> Vec<LifecycleEvent> {
        let mut rx = self
            .events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut out = Vec::new();
        while let Ok(event) = rx.try_recv() {
            out.push(event);
        }
        out
    }

    /// 所有已发布能力的提供者槽位上的在途调用总数（流在两个端点都释放之前也算）。
    pub fn inflight_total(&self) -> usize {
        self.kernel
            .registry()
            .list()
            .iter()
            .map(|entry| entry.slot.inflight())
            .sum()
    }

    /// 等待所有提供者上的在途调用都结束。
    ///
    /// 当 wasm 提供者仍处于 `Active` 时，排空后通过 RPC 校验落盘计数与组件内存计数一致。
    pub async fn wait_idle(&self) {
        eventually("所有提供者上的在途调用都结束", || async {
            self.inflight_total() == 0
        })
        .await;
        if self.options.provider == Runtime::Wasm
            && self.kernel.state("test.echo") == Some(PluginState::Active)
        {
            if let Some(app) = &self.app {
                let echo = self.bind(
                    "test.echo/echo@^1",
                    Some("zpf.provider=test.echo"),
                    BindMode::Sticky,
                );
                let dir = app.path().join(".zpf").join("plugins").join("test.echo");
                for method in [
                    "started_count",
                    "cancelled_count",
                    "stream_started_count",
                    "stream_sent_count",
                    "stream_stopped_count",
                ] {
                    // 先走 RPC（等待单 Store 排空并解锁），再读落盘文件比对，避免转换瞬间的观测竞争
                    let from_rpc: usize = self
                        .call_text(echo, method, b"")
                        .await
                        .parse()
                        .unwrap_or_else(|e| panic!("RPC 计数器 {method} 不是数字: {e}"));
                    let path = dir.join(method);
                    if let Ok(raw) = std::fs::read_to_string(&path) {
                        let from_file: usize = raw.trim().parse().unwrap_or_else(|e| {
                            panic!("计数文件 {} 不是数字: {e}", path.display())
                        });
                        assert_eq!(
                            from_file, from_rpc,
                            "排空后 {method} 落盘计数与 RPC 计数不一致"
                        );
                    }
                }
                let _ = self.host().release(echo);
            }
        }
    }

    /// 用例结束时的收尾：停止内核，确认每个插件都被卸载。
    pub async fn finish(self) {
        self.kernel.shutdown().await;
        for status in self.kernel.status() {
            assert_eq!(
                status.state,
                PluginState::Unloaded,
                "关闭后插件 {} 应当已卸载: {:?}",
                status.name,
                status.reason
            );
        }
    }
}

/// 一个事件第一次出现的位置：`plugin` 迁移到 `to`。
pub fn event_index(events: &[LifecycleEvent], plugin: &str, to: PluginState) -> usize {
    events
        .iter()
        .position(|e| e.plugin == plugin && e.to == to)
        .unwrap_or_else(|| panic!("没有找到事件 {plugin} -> {to:?}，事件序列: {events:#?}"))
}

/// echo-provider 的 `whoami` 应答。
#[derive(Debug)]
pub struct Whoami {
    pub caller: String,
    /// 入口链，每项形如 `名称@版本#发布者指纹`
    pub origin: Vec<String>,
    pub traceparent: String,
}

pub fn parse_whoami(text: &str) -> Whoami {
    let mut caller = None;
    let mut origin = None;
    let mut traceparent = None;
    for part in text.split(';') {
        if let Some(v) = part.strip_prefix("caller=") {
            caller = Some(v.to_string());
        } else if let Some(v) = part.strip_prefix("origin=") {
            origin = Some(
                v.split(',')
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect(),
            );
        } else if let Some(v) = part.strip_prefix("traceparent=") {
            traceparent = Some(v.to_string());
        }
    }
    Whoami {
        caller: caller.unwrap_or_else(|| panic!("whoami 应答缺少 caller: {text}")),
        origin: origin.unwrap_or_else(|| panic!("whoami 应答缺少 origin: {text}")),
        traceparent: traceparent.unwrap_or_else(|| panic!("whoami 应答缺少 traceparent: {text}")),
    }
}

/// 断言 `traceparent` 是合法的 W3C Trace Context：`00-<32 位十六进制>-<16 位十六进制>-<2 位十六进制>`。
pub fn assert_valid_traceparent(traceparent: &str) {
    let parts: Vec<&str> = traceparent.split('-').collect();
    let hex = |s: &str, len: usize| {
        s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    };
    assert!(
        matches!(parts.as_slice(), [v, trace, parent, flags]
            if hex(v, 2) && hex(trace, 32) && hex(parent, 16) && hex(flags, 2)),
        "traceparent 格式不合法: `{traceparent}`"
    );
}

/// 一个明显不会撞上内核自己生成的合法 traceparent，用来验证显式指定的值能一路传到末端。
pub const FIXED_TRACEPARENT: &str = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";

/// 距离现在 `millis` 毫秒的 deadline。
pub fn deadline_in(millis: u64) -> tokio::time::Instant {
    tokio::time::Instant::now() + Duration::from_millis(millis)
}
