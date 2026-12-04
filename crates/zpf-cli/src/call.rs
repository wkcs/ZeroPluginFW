//! `zpf call` 命令行子命令：运行期动态契约调用。

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use clap::Args;
use zpf_dynamic::{call_dynamic, split_json_array_frames, DynamicCatalog, DynamicError};
use zpf_kernel::error::{ErrorCode, ZpfError};
use zpf_kernel::host::{HostCtx, PluginFactory};
use zpf_kernel::instance::{Call, Instance, Reply};
use zpf_kernel::kernel::PluginSpec;
use zpf_kernel::manifest::{Manifest, KERNEL_PACKAGE};
use zpf_kernel::profile::AppProfile;
use zpf_kernel::router::InvokeOpts;
use zpf_kernel::stream::StreamEnd;

use crate::format::{format_error_chain, EXIT_BOOT_FAILED, EXIT_OK, EXIT_PLUGIN_FAILED};
use crate::{app_boot, write_line, SharedWriter, CONTRACTS_DIR};

const FALLBACK_CLI_PUBLISHER: &str = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k";

/// `zpf call` 命令行参数。
#[derive(Debug, Args, Clone)]
pub struct CallArgs {
    /// 应用配置文件（zpf.app.toml）的路径
    #[arg(long, value_name = "app.toml")]
    pub app: PathBuf,
    /// 契约路径（单个 `.wit` 文件或契约目录；缺省时读取应用目录下的 `contracts/` 并附带内置元契约）
    #[arg(long, value_name = "路径")]
    pub contract: Option<PathBuf>,
    /// 可选的属性筛选选择器
    #[arg(long, value_name = "选择器")]
    pub selector: Option<String>,
    /// 指定目标契约包所属发布者别名或完整 `ed25519:...` 指纹（缺省时从应用配置自动推断）
    #[arg(long, value_name = "发布者")]
    pub publisher: Option<String>,
    /// 覆盖本次调用的超时毫秒数
    #[arg(long, value_name = "毫秒")]
    pub timeout_ms: Option<u64>,
    /// 客户端流或双向流的输入数据帧（JSON 数组文本，如 `"[1, 2, 3]"`）
    #[arg(long, value_name = "JSON数组")]
    pub input_frames: Option<String>,
    /// 接口请求（如 `demo.calc/api@^1` 或 `demo.calc/api@1.0.0`）
    #[arg(value_name = "接口要求")]
    pub interface_req: String,
    /// 方法名（自由函数如 `sum-pair`，资源方法如 `counter.add`）
    #[arg(value_name = "方法名")]
    pub method: String,
    /// JSON 对象格式的方法参数（缺省为 `"{}"`）
    #[arg(value_name = "JSON参数")]
    pub args_json: Option<String>,
}

#[derive(Default)]
struct CliCallerFactory {
    host: Mutex<Option<HostCtx>>,
}

impl CliCallerFactory {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn host(&self) -> Option<HostCtx> {
        self.host
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

struct CliCallerInstance;

#[async_trait]
impl PluginFactory for CliCallerFactory {
    async fn create(&self, host: HostCtx) -> Result<Arc<dyn Instance>, ZpfError> {
        *self
            .host
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(host);
        Ok(Arc::new(CliCallerInstance))
    }
}

#[async_trait]
impl Instance for CliCallerInstance {
    async fn init(&self, _config: Bytes) -> Result<(), ZpfError> {
        Ok(())
    }
    async fn start(&self) -> Result<(), ZpfError> {
        Ok(())
    }
    async fn stop(&self) -> Result<(), ZpfError> {
        Ok(())
    }
    async fn invoke(&self, call: Call) -> Result<Reply, ZpfError> {
        Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("CLI 调用端不提供方法 `{}`", call.method),
        ))
    }
    async fn open_stream(&self, call: Call, _end: StreamEnd) -> Result<(), ZpfError> {
        Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("CLI 调用端不提供流方法 `{}`", call.method),
        ))
    }
}

fn infer_target_publisher(
    profile: &AppProfile,
    target_pkg: &str,
    explicit: Option<&str>,
) -> Result<String, String> {
    if let Some(exp) = explicit {
        if exp.starts_with("ed25519:") {
            return Ok(exp.to_string());
        }
        if let Some(entry) = profile.publishers.get(exp) {
            return Ok(entry.key.clone());
        }
        return Err(format!("应用配置 `[publishers]` 中不存在别名 `{exp}`"));
    }

    if let Some(p_entry) = profile.plugins.get(target_pkg) {
        if let Some(pub_ref) = &p_entry.publisher {
            if pub_ref.starts_with("ed25519:") {
                return Ok(pub_ref.clone());
            }
            if let Some(entry) = profile.publishers.get(pub_ref) {
                return Ok(entry.key.clone());
            }
        }
    }

    if let Some(first) = profile.publishers.values().next() {
        return Ok(first.key.clone());
    }
    Ok(FALLBACK_CLI_PUBLISHER.to_string())
}

fn build_caller_manifest(
    target_pkg: &str,
    range_str: &str,
    publisher_key: &str,
) -> Result<Manifest, String> {
    let contracts_block = if target_pkg == KERNEL_PACKAGE {
        String::new()
    } else {
        format!(
            "[publishers]\ntarget = {publisher_key:?}\n\n[contracts]\n{target_pkg:?} = {{ version = {range_str:?}, publisher = \"target\" }}\n"
        )
    };
    let toml_text = format!(
        "schema = 1\n\n[plugin]\nname = \"zpf.cli.caller\"\nversion = \"1.0.0\"\npublisher = {FALLBACK_CLI_PUBLISHER:?}\n\n\
         [runtime]\nloader = \"native\"\n\n[runtime.native.targets]\n\"placeholder\" = \"placeholder/libcli\"\n\n{contracts_block}"
    );
    Manifest::parse(&toml_text, "<zpf-call-caller>").map_err(|e| e.to_string())
}

fn load_dynamic_catalog(
    app_path: &Path,
    explicit_contract: Option<&Path>,
) -> Result<DynamicCatalog, DynamicError> {
    let mut catalog = DynamicCatalog::new();
    if let Some(cpath) = explicit_contract {
        catalog.load_path(cpath)?;
    } else {
        let base_dir = app_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let default_dir = base_dir.join(CONTRACTS_DIR);
        if default_dir.is_dir() {
            catalog.load_path(&default_dir)?;
        }
    }
    Ok(catalog)
}

/// 执行 `zpf call`，返回进程退出码（0 成功，1 远端调用失败或业务流错误，2 配置/契约/入参校验失败）。
pub async fn execute_call(args: &CallArgs, out: SharedWriter, err_out: SharedWriter) -> u8 {
    // 1. 加载契约并提前完成方法签名解析与 JSON 入参校验（在启动内核之前快速失败）
    let catalog = match load_dynamic_catalog(&args.app, args.contract.as_deref()) {
        Ok(cat) => cat,
        Err(e) => {
            write_line(&err_out, &format!("错误: {e}"));
            return EXIT_BOOT_FAILED;
        }
    };
    let resolved = match catalog.resolve_method(&args.interface_req, &args.method) {
        Ok(r) => r,
        Err(e) => {
            write_line(&err_out, &format!("错误: {e}"));
            return EXIT_BOOT_FAILED;
        }
    };
    let args_json = args.args_json.as_deref().unwrap_or("{}");
    if let Err(e) = resolved.encode_args_json(args_json) {
        write_line(&err_out, &format!("错误: {e}"));
        return EXIT_BOOT_FAILED;
    }
    let input_frames: Vec<String> = match &args.input_frames {
        Some(raw) => match split_json_array_frames(raw) {
            Ok(frames) => {
                for f in &frames {
                    if let Err(e) = resolved.encode_input_frame_json(f) {
                        write_line(&err_out, &format!("错误: {e}"));
                        return EXIT_BOOT_FAILED;
                    }
                }
                frames
            }
            Err(e) => {
                write_line(&err_out, &format!("错误: {e}"));
                return EXIT_BOOT_FAILED;
            }
        },
        None => Vec::new(),
    };

    // 2. 读取应用配置以推断发布者并构建内核
    let raw_profile = match std::fs::read_to_string(&args.app) {
        Ok(s) => s,
        Err(e) => {
            write_line(
                &err_out,
                &format!("错误: 读取应用配置 {} 失败: {e}", args.app.display()),
            );
            return EXIT_BOOT_FAILED;
        }
    };
    let profile = match AppProfile::parse(&raw_profile, &args.app.display().to_string()) {
        Ok(p) => p,
        Err(e) => {
            write_line(&err_out, &format!("错误: 应用配置无效: {e}"));
            return EXIT_BOOT_FAILED;
        }
    };
    let pub_key = match infer_target_publisher(
        &profile,
        &resolved.interface_req.package,
        args.publisher.as_deref(),
    ) {
        Ok(k) => k,
        Err(msg) => {
            write_line(&err_out, &format!("错误: {msg}"));
            return EXIT_BOOT_FAILED;
        }
    };
    let caller_manifest = match build_caller_manifest(
        &resolved.interface_req.package,
        &resolved.interface_req.req.to_string(),
        &pub_key,
    ) {
        Ok(m) => m,
        Err(msg) => {
            write_line(&err_out, &format!("错误: 无法构造调用者清单: {msg}"));
            return EXIT_BOOT_FAILED;
        }
    };

    let caller_factory = CliCallerFactory::new();
    let builder = match app_boot(&args.app).into_builder() {
        Ok(b) => b,
        Err(e) => {
            write_line(&err_out, &format_error_chain(&e));
            return EXIT_BOOT_FAILED;
        }
    };
    let kernel = match builder
        .plugin(PluginSpec::new(
            caller_manifest,
            Arc::clone(&caller_factory) as _,
        ))
        .build()
    {
        Ok(k) => k,
        Err(e) => {
            write_line(&err_out, &format!("错误: 构建内核失败: {e}"));
            return EXIT_BOOT_FAILED;
        }
    };

    if let Err(e) = kernel.start().await {
        write_line(&err_out, &format!("错误: 启动内核失败: {e}"));
        kernel.shutdown().await;
        return EXIT_PLUGIN_FAILED;
    }

    let Some(host) = caller_factory.host() else {
        write_line(&err_out, "错误: 诊断调用插件未能启动");
        kernel.shutdown().await;
        return EXIT_PLUGIN_FAILED;
    };

    let mut opts = InvokeOpts::default();
    if let Some(ms) = args.timeout_ms {
        opts.deadline = tokio::time::Instant::now().checked_add(Duration::from_millis(ms));
    }

    let call_res = call_dynamic(
        &host,
        &resolved,
        args.selector.as_deref(),
        args_json,
        &input_frames,
        opts,
        |json_line| {
            write_line(&out, json_line);
        },
    )
    .await;

    let statuses = kernel.status();
    kernel.shutdown().await;

    match call_res {
        Ok(()) => EXIT_OK,
        Err(DynamicError::Codec(_) | DynamicError::ShapeMismatch(_)) => {
            if let Err(e) = call_res {
                write_line(&err_out, &format!("错误: {e}"));
            }
            EXIT_BOOT_FAILED
        }
        Err(e) => {
            write_line(&err_out, &format!("错误: {e}"));
            for st in &statuses {
                if st.state == zpf_kernel::state::PluginState::Failed {
                    write_line(
                        &err_out,
                        &format!(
                            "提示: 插件 {} 启动失败: {}",
                            st.name,
                            st.reason.as_deref().unwrap_or("未知原因")
                        ),
                    );
                }
            }
            EXIT_PLUGIN_FAILED
        }
    }
}
