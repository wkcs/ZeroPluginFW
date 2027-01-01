//! 应用目录与内核环境：方案 A 的全链路入口。
//!
//! # 30 份拷贝的做法
//!
//! 同一路径重复 `dlopen` 得到同一个句柄、共享同一份 tokio 状态，测量会失真。所以 [`AppDir::create`]
//! 把 cdylib **拷贝成 N 个不同文件名**（`libspike_echo_00.dylib`、`libspike_echo_01.dylib`……），
//! 每份配一份**不同名字**的清单（`spike.p00`、`spike.p01`……），摆成内核 `Boot` 能直接读取的应用目录。
//! 预研显式要求 `Boot` 为每份拷贝调用 `dlopen` 并保活至进程退出，避免默认的按内容复用。
//! 每份都提供同一个接口 `spike.echo/echo@1.0.0`，驱动插件用 `lookup_all` + `bind_member` 逐个绑定。
//!
//! 装入之后，插件的 `static_addr` 方法返回各自映像里一个静态变量的地址；地址互不相同才说明确实是 N 份独立的映像
//! （见 [`Env::distinct_static_addrs`]）。

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use bytes::Bytes;
use tempfile::TempDir;
use zpf_conformance::manifests::{with_native_target, PUBLISHER};
use zpf_kernel::boot::{Boot, HOST_TARGET};
use zpf_kernel::error::{ErrorCode, Result as KernelResult, ZpfError};
use zpf_kernel::host::{HostCtx, PluginFactory, ServiceRef};
use zpf_kernel::instance::{Call, Codec, Instance, Reply};
use zpf_kernel::kernel::{Kernel, PluginSpec};
use zpf_kernel::manifest::Manifest;
use zpf_kernel::router::InvokeOpts;
use zpf_kernel::state::PluginState;
use zpf_kernel::stream::StreamEnd;

use crate::plugins::PluginLibs;

/// 清单模板里的占位插件名，会被替换成 `spike.pNN`。
const TEMPLATE_NAME: &str = "spike.p00";

/// 插件共同提供的接口。
pub const INTERFACE_REQ: &str = "spike.echo/echo@^1";

/// 预研插件的种类。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `spike-echo`：只依赖 SDK 与 tokio 的最小插件
    Echo,
    /// `spike-fetch`：额外依赖 reqwest（hyper、url 等），代表“较重”的插件
    Fetch,
}

impl Kind {
    pub fn crate_name(self) -> &'static str {
        match self {
            Kind::Echo => "spike-echo",
            Kind::Fetch => "spike-fetch",
        }
    }

    pub fn from_name(name: &str) -> Option<Kind> {
        match name {
            "echo" => Some(Kind::Echo),
            "fetch" => Some(Kind::Fetch),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Kind::Echo => "echo",
            Kind::Fetch => "fetch",
        }
    }

    /// 插件 crate 里的清单模板（编译期嵌入）。
    fn template(self) -> &'static str {
        match self {
            Kind::Echo => include_str!("../../plugins/spike-echo/zpf.toml"),
            Kind::Fetch => include_str!("../../plugins/spike-fetch/zpf.toml"),
        }
    }
}

/// 第 `index` 份拷贝的插件名。
pub fn plugin_name(index: usize) -> String {
    format!("spike.p{index:02}")
}

/// 由模板派生第 `index` 份拷贝的清单：改名、指向真实产物，必要时写入 `[runtime.native] worker_threads`。
///
/// `worker_threads` 为 `None` 时不写（`ZHostApi.worker_threads = 0`，由 SDK 取默认值）。
pub fn plugin_manifest(
    kind: Kind,
    index: usize,
    artifact: &str,
    worker_threads: Option<u32>,
) -> String {
    let named = kind.template().replace(TEMPLATE_NAME, &plugin_name(index));
    let mut text = with_native_target(&named, HOST_TARGET, artifact);
    if let Some(n) = worker_threads {
        let marker = "[runtime.native.targets]";
        assert!(text.contains(marker), "清单模板里没有 {marker}");
        text = text.replace(
            marker,
            &format!("[runtime.native]\nworker_threads = {n}\n\n{marker}"),
        );
    }
    text
}

/// 一个临时的应用目录：`zpf.app.toml` 加 `plugins/` 目录来源，随值一起删除。
pub struct AppDir {
    dir: TempDir,
    /// 摆进去的插件名（按序号）
    pub names: Vec<String>,
}

impl AppDir {
    /// 创建应用目录：把 `kind` 的 cdylib 拷贝成 `count` 份并写好清单与应用配置。
    ///
    /// `count == 0` 得到一个没有任何 native 插件的应用（内核基线）。
    pub fn create(
        libs: &PluginLibs,
        kind: Kind,
        count: usize,
        worker_threads: Option<u32>,
    ) -> Self {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let plugins_dir = dir.path().join("plugins");
        fs::create_dir(&plugins_dir).unwrap();
        let source = libs.path(kind.crate_name());
        let stem = source.file_stem().unwrap().to_string_lossy().into_owned();
        let extension = source.extension().unwrap().to_string_lossy().into_owned();

        let mut names = Vec::new();
        for index in 0..count {
            let name = plugin_name(index);
            let root = plugins_dir.join(format!("p{index:02}"));
            let artifacts = root.join("artifacts");
            fs::create_dir_all(&artifacts).unwrap();
            // 拷贝成不同的文件名（不是硬链接、不是符号链接）：得到互不相同的文件，dlopen 各装一份映像
            let file = format!("{stem}_{index:02}.{extension}");
            fs::copy(&source, artifacts.join(&file)).unwrap();
            let manifest =
                plugin_manifest(kind, index, &format!("artifacts/{file}"), worker_threads);
            fs::write(root.join("zpf.toml"), manifest).unwrap();
            names.push(name);
        }

        let requests: String = names
            .iter()
            .map(|name| format!("\"{name}\" = {{ version = \"^1\" }}\n"))
            .collect();
        let profile = format!(
            "schema = 1\n\n[app]\nname = \"adr004\"\n\n[publishers]\nzero = {{ key = \"{PUBLISHER}\" }}\n\n\
             [sources]\ncatalogs = [\"dir:./plugins\"]\n\n[plugins]\n{requests}"
        );
        fs::write(dir.path().join("zpf.app.toml"), profile).unwrap();
        Self { dir, names }
    }

    /// 应用配置文件的路径。
    pub fn profile_path(&self) -> PathBuf {
        self.dir.path().join("zpf.app.toml")
    }

    /// 应用目录的根。
    pub fn root(&self) -> &Path {
        self.dir.path()
    }

    /// 取消自动删除并返回路径（子进程测量时由父进程负责清理，不需要）。
    pub fn into_path(self) -> PathBuf {
        self.dir.keep()
    }
}

// ---------------------------------------------------------------------------
// 驱动插件（纯 Rust，不带任何运行时或线程）
// ---------------------------------------------------------------------------

fn driver_manifest() -> String {
    format!(
        r#"schema = 1

[plugin]
name = "spike.driver"
version = "1.0.0"
publisher = "{PUBLISHER}"

[runtime]
loader = "native"

[contracts]
"spike.echo" = "^1"

[[requires]]
interface = "{INTERFACE_REQ}"
cardinality = "many"
when = "lazy"
"#
    )
}

/// 驱动插件的工厂：内核创建驱动实例时记下它的 `HostCtx`，之后以驱动的身份发起调用。
///
/// 驱动是纯 Rust 的空壳，不创建运行时也不创建线程，所以“只有驱动”的内核就是“零个 native 插件”的基线。
#[derive(Default)]
pub struct DriverFactory {
    host: Mutex<Option<HostCtx>>,
}

impl DriverFactory {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn spec(self: &Arc<Self>) -> PluginSpec {
        let manifest = Manifest::parse(&driver_manifest(), "<驱动清单>")
            .unwrap_or_else(|e| panic!("驱动清单无效: {e}"));
        PluginSpec::new(manifest, self.clone())
    }

    pub fn host(&self) -> HostCtx {
        self.host
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .expect("驱动插件尚未创建：内核还没有启动")
    }
}

#[async_trait]
impl PluginFactory for DriverFactory {
    async fn create(&self, host: HostCtx) -> KernelResult<Arc<dyn Instance>> {
        *self.host.lock().unwrap_or_else(PoisonError::into_inner) = Some(host);
        Ok(Arc::new(DriverInstance))
    }
}

struct DriverInstance;

#[async_trait]
impl Instance for DriverInstance {
    async fn init(&self, _config: Bytes) -> KernelResult<()> {
        Ok(())
    }
    async fn start(&self) -> KernelResult<()> {
        Ok(())
    }
    async fn stop(&self) -> KernelResult<()> {
        Ok(())
    }
    async fn invoke(&self, call: Call) -> KernelResult<Reply> {
        Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("驱动插件不提供方法 `{}`", call.method),
        ))
    }
    async fn open_stream(&self, call: Call, _end: StreamEnd) -> KernelResult<()> {
        Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("驱动插件不提供流方法 `{}`", call.method),
        ))
    }
}

// ---------------------------------------------------------------------------
// 内核环境
// ---------------------------------------------------------------------------

/// 一个运行中的内核加上驱动插件持有的、指向每个 native 插件的句柄。
pub struct Env {
    pub kernel: Kernel,
    pub driver: Arc<DriverFactory>,
    /// 每个 native 插件一个句柄（粘性绑定到具体的提供者），顺序与插件名排序一致
    pub targets: Vec<ServiceRef>,
    _app: Option<AppDir>,
}

impl Env {
    /// 用 `Boot` 从应用目录构建内核（真实的 dlopen 路径），加上驱动插件并启动，
    /// 确认全部插件 `Active`，然后绑定每个提供者。必须在 tokio 运行时里调用。
    pub async fn start(app: AppDir) -> Env {
        let profile = app.profile_path();
        let expected = app.names.len();
        Self::start_from_profile(&profile, expected, Some(app)).await
    }

    /// 同 [`Env::start`]，但直接读取已有的应用配置（子进程测量用）。`expected` 是应当绑定到的插件数量。
    pub async fn start_from_profile(profile: &Path, expected: usize, app: Option<AppDir>) -> Env {
        let builder = Boot::new()
            .profile(profile)
            .with_independent_eager_native_images()
            .into_builder()
            .unwrap_or_else(|e| panic!("Boot 失败: {e}"));
        let driver = DriverFactory::new();
        let kernel = builder
            .plugin(driver.spec())
            .build()
            .unwrap_or_else(|e| panic!("构建内核失败: {e}"));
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
        let set = host
            .lookup_all(INTERFACE_REQ, None)
            .unwrap_or_else(|e| panic!("驱动查找失败: {e}"));
        let mut members = set.members();
        members.sort_by_key(|entry| entry.plugin.to_string());
        let targets: Vec<ServiceRef> = members
            .iter()
            .map(|entry| {
                host.bind_member(entry)
                    .unwrap_or_else(|e| panic!("绑定提供者失败: {e}"))
            })
            .collect();
        assert_eq!(
            targets.len(),
            expected,
            "绑定到的提供者数量与插件数量不一致"
        );
        Env {
            kernel,
            driver,
            targets,
            _app: app,
        }
    }

    pub fn host(&self) -> HostCtx {
        self.driver.host()
    }

    /// 应用目录的根（测试用它找到插件包里的动态库）。
    pub fn app_root(&self) -> &Path {
        self._app.as_ref().expect("该环境没有持有应用目录").root()
    }

    /// 通过内核路由调用第 `index` 个插件的 `method`，载荷编码为 `Raw`。
    pub async fn call(&self, index: usize, method: &str, payload: Bytes) -> KernelResult<Reply> {
        self.call_with(index, method, payload, Codec::Raw).await
    }

    /// 通过内核路由调用第 `index` 个插件的 `method`，载荷使用给定编码。
    pub async fn call_with(
        &self,
        index: usize,
        method: &str,
        payload: Bytes,
        codec: Codec,
    ) -> KernelResult<Reply> {
        self.host()
            .invoke(
                self.targets[index],
                method,
                payload,
                codec,
                InvokeOpts::default(),
            )
            .await
    }

    /// 对每个插件调用 `static_addr`，返回它们的地址；断言全部互不相同（即确实装入了 N 份独立映像）。
    pub async fn distinct_static_addrs(&self) -> Vec<usize> {
        let mut addrs = Vec::new();
        for index in 0..self.targets.len() {
            let reply = self
                .call(index, "static_addr", Bytes::new())
                .await
                .unwrap_or_else(|e| panic!("static_addr 调用失败: {e}"));
            let text = String::from_utf8(reply.payload.to_vec()).expect("static_addr 应返回 UTF-8");
            addrs.push(text.parse::<usize>().expect("static_addr 应返回十进制地址"));
        }
        let mut unique = addrs.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(
            unique.len(),
            addrs.len(),
            "有些插件共享了同一份映像: {addrs:?}"
        );
        addrs
    }

    /// 停止内核（逆序停止并销毁全部插件）。
    pub async fn shutdown(self) {
        self.kernel.shutdown().await;
    }
}
