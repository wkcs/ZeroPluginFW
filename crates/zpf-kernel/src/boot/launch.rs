//! `Boot`：从应用配置（`zpf.app.toml`）启动内核。
//!
//! 流程：读取并校验应用配置 -> 展开 `[plugins]` 请求 -> 扫描 `sources.catalogs` 里的 `dir:` 目录
//! -> 与静态插件一起 `resolve` -> 为每个插件构造 [`PluginSpec`] -> [`Kernel`]。
//!
//! # 失败语义
//!
//! - **整体失败**（[`BootError`]）：应用配置无法读取、解析或校验；`sources.catalogs` 里的目录无法列出；
//!   `[kernel]` 段的值映射不到内核配置；内核构建失败（依赖环、重复插件）。
//! - **单个插件失败**不会让 `build` 失败，而是通过 [`KernelBuilder::reject`] 记入内核：
//!   它在 [`Kernel::status`] 里是 `Failed`（带原因），并在内核启动时广播一条生命周期事件。
//!   这类失败包括：找不到满足版本要求的插件（或它的硬依赖）、清单里没有当前宿主的目标三元组、
//!   产物路径不合法、动态库无法装入或 ABI 不兼容、配置无法序列化、加载器未知或 wasm/js/proc 的产物缺失。
//!
//! 被拒绝的插件**不进入依赖图**，所以依赖它的插件在启动的第一阶段就会因为“依赖不在应用中”
//! （硬依赖缺失，或能力依赖的提供者不足）而 `Failed`，而不是走图里的 `blocked_by` 跳过规则
//! （`blocked_by` 只处理“图里的节点在启动期间失败”）。这与直接使用 `KernelBuilder::reject` 的语义一致。
//!
//! 来源里**无效的清单**（语法或校验失败）只在 `scan` 时记一条警告：没有人请求它们时它们与启动无关，
//! 不应让应用报告出一个名字都不确定的失败插件；有人请求、却因此找不到时，无效清单会出现在
//! 该插件被拒绝的原因里（见 `ResolveError::NotFound` 的提示）。

use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use zpf_abi::StaticPlugin;

use super::deferred::DeferredLoaderFactory;
use super::dynamic::{artifact_path, DynamicFactory, RetainedImages};
use super::HOST_TARGET;
use crate::contract::ContractRegistry;
use crate::error::{ConfigError, ErrorCode, ZpfError};
use crate::grants::{compute_kernel_permissions, effective_permissions_toml, grant_for, paths_for};
use crate::kernel::{Kernel, KernelBuilder, KernelConfig, KernelError, PluginSpec};
use crate::loopback::LoopbackApprover;
use crate::manifest::{LoaderKind, Manifest};
use crate::profile::{AppProfile, KernelSection, PluginRequest};
use crate::resolve::{resolve, ResolvedPlugin};
use crate::security::SecurityPolicy;
use crate::slot::PluginLimits;
use crate::source::{dir_from_spec, Candidate, DirSource, SourceError};
use crate::stream::StreamLimits;

/// 引导失败：这些错误让整个内核无法构建。单个插件的问题不在此列，见模块文档。
#[derive(Debug, thiserror::Error)]
pub enum BootError {
    /// 没有调用 [`Boot::profile`]。
    #[error("没有指定应用配置：请先调用 Boot::profile")]
    MissingProfile,
    /// 应用配置文件无法读取。
    #[error("读取应用配置 {path} 失败: {source}")]
    ProfileRead {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    /// 应用配置无法解析或没有通过校验。
    #[error("应用配置无效: {0}")]
    Profile(#[from] ConfigError),
    /// `sources.catalogs` 里的来源无法使用（例如目录不存在）。
    #[error("插件来源不可用: {0}")]
    Source(#[from] SourceError),
    /// `[kernel]` 段的值无法映射成内核配置。
    #[error("应用配置 {file} 的字段 `{field}` 无效: {message}")]
    KernelConfig {
        file: String,
        field: String,
        message: String,
    },
    /// 构建内核失败（依赖图有环、重复的插件）。
    #[error("构建内核失败: {0}")]
    Kernel(#[from] KernelError),
}

/// 从应用配置启动内核的构建器。
///
/// ```ignore
/// let kernel = Boot::new()
///     .static_plugin(&my_plugin::PLUGIN)
///     .profile("zpf.app.toml")
///     .build()?;
/// ```
struct PreResolvedPlan {
    profile: AppProfile,
    resolved: Vec<ResolvedPlugin>,
    rejected: Vec<(String, String)>,
}

#[derive(Default)]
pub struct Boot {
    statics: Vec<&'static StaticPlugin>,
    profile: Option<PathBuf>,
    pre_resolved: Option<PreResolvedPlan>,
    contracts: Option<Arc<dyn ContractRegistry>>,
    security_policy: Option<SecurityPolicy>,
    loopback_approver: Option<Arc<dyn LoopbackApprover>>,
    retained_images: RetainedImages,
}

impl Boot {
    pub fn new() -> Self {
        Self::default()
    }

    /// 仅供预研测量。引导时立即激活且逻辑卸载的原生库逐份装入，常驻至进程退出。
    /// 调用方须提供不同的文件拷贝，同一文件可能仍被系统加载器复用。
    /// 此选项不影响懒激活、物理卸载或运行时安装。
    #[cfg(feature = "independent-native-images")]
    pub fn with_independent_eager_native_images(mut self) -> Self {
        self.retained_images = RetainedImages::Independent;
        self
    }

    /// 登记一个静态链接的插件（`#[zpf_plugin]` 生成的 `PLUGIN`）。
    ///
    /// 静态插件和目录里的插件一样，只有应用配置的 `[plugins]` 请求到（或被依赖）时才会启动。
    /// 名称、版本、发布者都相同时静态插件优先于目录里的插件；版本更高的目录插件仍然胜出（`resolve` 选最高版本）。
    pub fn static_plugin(mut self, plugin: &'static StaticPlugin) -> Self {
        self.statics.push(plugin);
        self
    }

    /// 获取已登记的静态插件切片（供上层规划器收集静态插件清单候选）。
    pub fn static_plugins(&self) -> &[&'static StaticPlugin] {
        &self.statics
    }

    /// 应用配置文件的路径。相对路径按当前工作目录解析；
    /// 配置里 `dir:` 来源和插件产物的相对路径都以配置文件所在目录为基准。
    pub fn profile(mut self, path: impl Into<PathBuf>) -> Self {
        self.profile = Some(path.into());
        self
    }

    /// 注入由外部规划器（`zpf-plan`）完成分层合并、PubGrub 求解、锁文件与 CAS 入库后的结果，跳过内置 `DirSource` 扫描与贪心解析。
    pub fn with_pre_resolved(
        mut self,
        profile: AppProfile,
        resolved: Vec<ResolvedPlugin>,
        rejected: Vec<(String, String)>,
    ) -> Self {
        self.pre_resolved = Some(PreResolvedPlan {
            profile,
            resolved,
            rejected,
        });
        self
    }

    /// 设置注册时校验契约指纹用的 [`ContractRegistry`]；不设置时不校验（见 [`crate::contract::NoContracts`]）。
    pub fn contracts(mut self, contracts: Arc<dyn ContractRegistry>) -> Self {
        self.contracts = Some(contracts);
        self
    }

    /// 设置内核生效安全策略（ADR-021）。
    pub fn security_policy(mut self, policy: SecurityPolicy) -> Self {
        self.security_policy = Some(policy);
        self
    }

    /// 注册宿主侧一次性回环捕获审批回调（`permissive` 模式下每次打开监听必经确认，ADR-021）。
    pub fn loopback_approver(mut self, approver: Arc<dyn LoopbackApprover>) -> Self {
        self.loopback_approver = Some(approver);
        self
    }

    /// 构建内核。失败语义见模块文档。
    ///
    /// 必须在 tokio 运行时内调用，否则对象的 `$release` 不会发出。见 [`KernelBuilder::build`](crate::kernel::KernelBuilder::build)。
    pub fn build(self) -> Result<Kernel, BootError> {
        Ok(self.into_builder()?.build()?)
    }

    /// 与 [`Boot::build`] 相同，但在最后一步之前停下，返回 [`KernelBuilder`]。
    /// 调用方可以再追加自己的 `PluginSpec`（例如测试里的驱动插件），或覆盖内核配置。
    pub fn into_builder(self) -> Result<KernelBuilder, BootError> {
        let profile_path = self.profile.as_deref().ok_or(BootError::MissingProfile)?;
        let file = profile_path.display().to_string();
        let base = profile_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));

        if let Some(PreResolvedPlan {
            profile,
            resolved,
            rejected,
        }) = self.pre_resolved
        {
            let config = kernel_config(&profile.kernel, &file)?;
            let host_requires = profile.resolve_host_requires(&file)?;
            let base_plugin_limits = config.plugin_limits;
            let mut builder = Kernel::builder()
                .config(config)
                .with_host_requires(host_requires);
            if let Some(contracts) = self.contracts {
                builder = builder.contracts(contracts);
            }
            let mut static_plugins: Vec<&'static StaticPlugin> = Vec::new();
            for (i, plugin) in self.statics.iter().copied().enumerate() {
                match PluginSpec::static_native(plugin) {
                    Ok(_) => static_plugins.push(plugin),
                    Err(e) => builder = builder.reject(format!("<静态插件#{i}>"), e.to_string()),
                }
            }
            for (name, reason) in rejected {
                builder = builder.reject(name, reason);
            }
            for plugin in resolved {
                let name = plugin.manifest.plugin.name.clone();
                match plugin_spec_with_images(
                    &plugin,
                    &static_plugins,
                    &profile,
                    base,
                    base_plugin_limits,
                    self.retained_images,
                ) {
                    Ok(spec) => builder = builder.plugin(spec),
                    Err(reason) => builder = builder.reject(name, reason),
                }
            }
            builder = attach_loopback_opts(
                builder,
                &profile,
                self.security_policy,
                self.loopback_approver,
            );
            builder = builder.with_install_context(crate::kernel::RuntimeInstallContext {
                profile,
                config_dir: base.to_path_buf(),
                static_plugins,
            });
            return Ok(builder);
        }

        let text =
            std::fs::read_to_string(profile_path).map_err(|source| BootError::ProfileRead {
                path: profile_path.to_path_buf(),
                source,
            })?;
        let profile = AppProfile::parse(&text, &file)?;
        let config = kernel_config(&profile.kernel, &file)?;
        let host_requires = profile.resolve_host_requires(&file)?;
        let base_plugin_limits = config.plugin_limits;
        if let Some(lockfile) = &profile.kernel.lockfile {
            tracing::warn!("直接引导模式未挂载 zpf-plan，忽略 [kernel] lockfile = `{lockfile}`");
        }
        let requests = profile.plugin_requests(&file)?;

        let mut builder = Kernel::builder()
            .config(config)
            .with_host_requires(host_requires);
        if let Some(contracts) = self.contracts {
            builder = builder.contracts(contracts);
        }

        // 静态插件排在所有目录来源之前：同名同版本时 `resolve` 取排在前面的来源
        let mut static_source = DirSource::default();
        let mut static_plugins: Vec<&'static StaticPlugin> = Vec::new();
        for (i, plugin) in self.statics.iter().copied().enumerate() {
            match PluginSpec::static_native(plugin) {
                Ok(spec) => {
                    static_source.candidates.push(Candidate {
                        root: None,
                        manifest: spec.manifest,
                    });
                    static_plugins.push(plugin);
                }
                Err(e) => {
                    // 清单都解析不出来时没有插件名可用，用序号占位
                    builder = builder.reject(format!("<静态插件#{i}>"), e.to_string());
                }
            }
        }
        let mut sources = vec![static_source];
        for catalog in &profile.sources.catalogs {
            let dir = dir_from_spec(catalog, base)?;
            sources.push(DirSource::scan(&dir)?);
        }

        let (resolved, failed) = resolve_each(&requests, &sources);
        for (name, reason) in failed {
            builder = builder.reject(name, reason);
        }

        for plugin in resolved {
            let name = plugin.manifest.plugin.name.clone();
            match plugin_spec_with_images(
                &plugin,
                &static_plugins,
                &profile,
                base,
                base_plugin_limits,
                self.retained_images,
            ) {
                Ok(spec) => builder = builder.plugin(spec),
                Err(reason) => builder = builder.reject(name, reason),
            }
        }
        builder = attach_loopback_opts(
            builder,
            &profile,
            self.security_policy,
            self.loopback_approver,
        );
        builder = builder.with_install_context(crate::kernel::RuntimeInstallContext {
            profile,
            config_dir: base.to_path_buf(),
            static_plugins,
        });
        Ok(builder)
    }
}

fn attach_loopback_opts(
    mut builder: KernelBuilder,
    profile: &AppProfile,
    policy: Option<SecurityPolicy>,
    approver: Option<Arc<dyn LoopbackApprover>>,
) -> KernelBuilder {
    if profile.app.mode == crate::profile::AppMode::Production
        && profile
            .grants
            .values()
            .any(|g| crate::grants::has_named_perm(g, "loopback", "capture"))
    {
        tracing::warn!(
            app = %profile.app.name,
            "安全警示：生产环境应用配置经显式审批授予了 loopback.capture 权限（仅允许回环一次性回调捕获，ADR-021）"
        );
    }
    if let Some(p) = policy {
        builder = builder.with_security_policy(p);
    }
    if let Some(a) = approver {
        builder = builder.with_loopback_approver(a);
    }
    builder
}

/// `[kernel]` 段到 [`KernelConfig`] 的映射。
///
/// `callback_timeout`、`drain_grace` 等没有对应应用配置项的字段保持内核默认值。
pub(crate) fn kernel_config(
    section: &KernelSection,
    file: &str,
) -> Result<KernelConfig, BootError> {
    let invalid = |field: &str, message: String| BootError::KernelConfig {
        file: file.to_string(),
        field: field.to_string(),
        message,
    };
    // ABI 里 `ZStreamParams.max_frame_size` 是 u32：超过它的上限对插件没有意义
    if section.max_frame_size > u64::from(u32::MAX) {
        return Err(invalid(
            "kernel.max_frame_size",
            format!(
                "{} 字节超过了单帧上限 {} 字节（4 GiB - 1）",
                section.max_frame_size,
                u32::MAX
            ),
        ));
    }
    let max_frame_size = usize::try_from(section.max_frame_size).map_err(|_| {
        invalid(
            "kernel.max_frame_size",
            format!("{} 字节超出本平台的地址范围", section.max_frame_size),
        )
    })?;
    let max_payload_size = usize::try_from(section.max_payload_size).map_err(|_| {
        invalid(
            "kernel.max_payload_size",
            format!("{} 字节超出本平台的地址范围", section.max_payload_size),
        )
    })?;
    Ok(KernelConfig {
        drain_timeout: section.drain_timeout,
        limits: StreamLimits {
            initial_credit: section.stream_initial_credit,
            max_frame_size,
        },
        plugin_limits: PluginLimits {
            max_inflight: section.max_inflight,
            max_open_streams: section.max_open_streams,
            max_payload_size,
            default_deadline: section.default_deadline,
        },
        ..KernelConfig::default()
    })
}

/// 逐个请求解析：能解析的进入结果，不能的（找不到版本、硬依赖缺失、与已接受的请求冲突）单独拒绝。
///
/// `resolve` 要么全部成功要么整体失败，而单个插件的问题不应该拖垮整个应用。做法是按配置顺序
/// 逐个把请求加入已接受集合并重新 `resolve`：加入后失败的请求被拒绝（原因是 `resolve` 的错误），
/// 不进入集合。冲突的归属因此取决于请求顺序（`[plugins]` 是按键排序的表，所以是确定的）：
/// 先出现的请求保留，后出现、与之冲突的被拒绝。M1 的配置规模很小，重复解析的开销可以忽略。
fn resolve_each(
    requests: &[PluginRequest],
    sources: &[DirSource],
) -> (Vec<ResolvedPlugin>, Vec<(String, String)>) {
    let mut accepted: Vec<PluginRequest> = Vec::new();
    let mut resolved: Vec<ResolvedPlugin> = Vec::new();
    let mut failed: Vec<(String, String)> = Vec::new();
    for request in requests {
        accepted.push(request.clone());
        match resolve(&accepted, sources) {
            Ok(result) => resolved = result,
            Err(e) => {
                accepted.pop();
                failed.push((request.name.clone(), format!("无法解析: {e}")));
            }
        }
    }
    (resolved, failed)
}

/// 为一个已解析的插件构造 [`PluginSpec`]；失败返回原因（由调用方记为拒绝）。
pub(crate) fn plugin_spec(
    plugin: &ResolvedPlugin,
    static_plugins: &[&'static StaticPlugin],
    profile: &AppProfile,
    config_dir: &Path,
    base_limits: PluginLimits,
) -> Result<PluginSpec, String> {
    plugin_spec_with_images(
        plugin,
        static_plugins,
        profile,
        config_dir,
        base_limits,
        RetainedImages::ShareByContent,
    )
}

fn plugin_spec_with_images(
    plugin: &ResolvedPlugin,
    static_plugins: &[&'static StaticPlugin],
    profile: &AppProfile,
    config_dir: &Path,
    base_limits: PluginLimits,
    images: RetainedImages,
) -> Result<PluginSpec, String> {
    let identity = plugin.manifest.identity();
    let context = |why: String| format!("装入插件 {identity} 失败: {why}");

    let loader = effective_loader(plugin).map_err(context)?;
    let config = config_bytes(plugin).map_err(context)?;
    let custom_limits = if profile
        .limits_section_for(&identity.name, &identity.publisher)
        .is_some()
    {
        Some(
            profile
                .effective_limits_for(&identity.name, &identity.publisher, base_limits)
                .map_err(context)?,
        )
    } else {
        None
    };
    // 依赖图和 `loader_problem` 读的是放进 `PluginSpec` 的清单，所以把生效加载器写回去。
    // 静态插件仍走 `PluginSpec::static_native`，它自己检查静态清单必须是 native。
    let mut manifest = plugin.manifest.clone();
    manifest.runtime.loader = loader;
    // `loader_override = "wasm"` 时清单本身可能仍是 native。写回之后再查一次。
    if let Some(message) = manifest.reject_wasm_process_spawn() {
        return Err(context(message.to_string()));
    }

    let mut spec = match loader {
        LoaderKind::Native => match &plugin.root {
            // 静态插件：入口就在可执行文件里，不读目录
            None => {
                let static_plugin = static_plugins
                    .iter()
                    .find(|s| is_same_plugin(s, &plugin.manifest))
                    .ok_or_else(|| context("内部错误: 找不到对应的静态插件".into()))?;
                PluginSpec::static_native(static_plugin).map_err(|e| context(e.to_string()))?
            }
            Some(root) => {
                // I-1：缺目标三元组在引导校验阶段就拒绝，而不是等到加载时
                let relative = manifest
                    .native_artifact(HOST_TARGET)
                    .map_err(|e| context(e.to_string()))?;
                let path = artifact_path(root, relative).map_err(|e| context(e.to_string()))?;
                let unload_safe = manifest.runtime.unload_safe;
                let factory = if manifest.runtime.lifecycle.activation
                    == crate::manifest::ActivationMode::Lazy
                {
                    ensure_artifact_file(&path).map_err(context)?;
                    let absolute = std::path::absolute(&path).map_err(|e| {
                        context(format!("无法确定产物 {} 的绝对路径: {e}", path.display()))
                    })?;
                    DynamicFactory::deferred_with_policy(absolute, unload_safe)
                } else {
                    DynamicFactory::load_eager(&path, unload_safe, images)
                        .map_err(|e| context(e.to_string()))?
                        .into_factory()
                };
                PluginSpec::new(manifest, factory)
            }
        },
        LoaderKind::ContractOnly => PluginSpec::contract_only(manifest),
        LoaderKind::Wasm | LoaderKind::Js | LoaderKind::Proc | LoaderKind::Exec => {
            let root = plugin
                .root
                .as_deref()
                .ok_or_else(|| context("静态插件的加载器必须是 native".into()))?;
            let absolute = if loader == LoaderKind::Js {
                // 与嵌入式安装共用真实包根校验，避免目录链接把 JS 入口和读权限引向包外。
                super::factory::resolve_entry_path(root, &manifest)
                    .map_err(|e| context(e.to_string()))?
            } else {
                let relative = match loader {
                    LoaderKind::Proc => proc_artifact_relative(&manifest).map_err(context)?,
                    _ => manifest
                        .runtime
                        .entry
                        .as_deref()
                        .map(str::trim)
                        .filter(|entry| !entry.is_empty())
                        .ok_or_else(|| context("清单缺少 `entry`".into()))?,
                };
                let path = artifact_path(root, relative).map_err(|e| context(e.to_string()))?;
                ensure_artifact_file(&path).map_err(context)?;
                std::path::absolute(&path).map_err(|e| {
                    context(format!("无法确定产物 {} 的绝对路径: {e}", path.display()))
                })?
            };
            let lifecycle = manifest.runtime.lifecycle.clone();
            let permissions =
                deferred_permissions(&manifest, profile, config_dir).map_err(context)?;
            let options = loader_option_bytes(&manifest, loader, profile).map_err(context)?;
            let factory = Arc::new(DeferredLoaderFactory::new(
                loader.as_str(),
                absolute,
                config.clone(),
                permissions,
                options,
                lifecycle,
            ));
            PluginSpec::new(manifest, factory)
        }
    };
    let granted = grant_for(&profile.grants, &identity.name, &identity.publisher);
    let kernel_perms = compute_kernel_permissions(&plugin.manifest.permissions, &granted);
    spec = spec
        .with_config(config)
        .with_kernel_permissions(kernel_perms);
    if let Some(limits) = custom_limits {
        spec = spec.with_limits(limits);
    }
    Ok(spec)
}

/// `proc` 加载器的产物路径：显式 `runtime.entry` 优先；缺失时回退按当前宿主 `HOST_TARGET`
/// 读取 `[runtime.native.targets]`，从而使既有 `loader = "native"` 插件可直接通过 `loader_override = "proc"` 运行。
fn proc_artifact_relative(manifest: &Manifest) -> std::result::Result<&str, String> {
    if let Some(entry) = manifest
        .runtime
        .entry
        .as_deref()
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
    {
        return Ok(entry);
    }
    let targets = &manifest.runtime.native.targets;
    if targets.is_empty() {
        return Err(
            "清单缺少 `entry`，且 `[runtime.native.targets]` 为空（无法确定 proc 产物）".into(),
        );
    }
    targets.get(HOST_TARGET).map(String::as_str).ok_or_else(|| {
        let available: Vec<&str> = targets.keys().map(String::as_str).collect();
        ZpfError::new(
            ErrorCode::Incompatible,
            format!(
                "插件 {} 不支持当前目标 {HOST_TARGET}，可用目标: {}",
                manifest.plugin.name,
                available.join(", ")
            ),
        )
        .to_string()
    })
}

/// 有 `loader_override` 时用它，否则用清单的 `runtime.loader`。
fn effective_loader(plugin: &ResolvedPlugin) -> Result<LoaderKind, String> {
    let Some(raw) = plugin.loader_override.as_deref() else {
        return Ok(plugin.manifest.runtime.loader);
    };
    match raw {
        "native" => Ok(LoaderKind::Native),
        "wasm" => Ok(LoaderKind::Wasm),
        "js" => Ok(LoaderKind::Js),
        "proc" => Ok(LoaderKind::Proc),
        "exec" => Ok(LoaderKind::Exec),
        "none" => Ok(LoaderKind::ContractOnly),
        other => Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("未知的加载器 \"{other}\""),
        )
        .to_string()),
    }
}

/// `entry` 解析出来的路径必须是插件根目录内已经存在的普通文件。
fn ensure_artifact_file(path: &Path) -> Result<(), String> {
    match std::fs::metadata(path) {
        Ok(meta) if meta.is_file() => Ok(()),
        Ok(_) => Err(format!("产物 {} 不是普通文件", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Err(format!("NotFound: 产物 {} 不存在", path.display()))
        }
        Err(e) => Err(format!("无法访问产物 {}: {e}", path.display())),
    }
}

fn is_same_plugin(plugin: &StaticPlugin, manifest: &Manifest) -> bool {
    // 清单文本在构造候选时已经解析成功过，这里再解析一次只为比较身份
    Manifest::parse(plugin.manifest, "<静态插件清单>").is_ok_and(|m| {
        m.plugin.name == manifest.plugin.name
            && m.plugin.version == manifest.plugin.version
            && m.plugin.publisher == manifest.plugin.publisher
    })
}

/// wasm / js / proc / exec 的生效权限。native 不调用这里。
fn deferred_permissions(
    manifest: &Manifest,
    profile: &AppProfile,
    config_dir: &Path,
) -> Result<Bytes, String> {
    let paths = paths_for(
        config_dir,
        profile.app.data_dir.as_deref(),
        profile.app.workspace.as_deref(),
        &manifest.plugin.name,
    )?;
    let granted = grant_for(
        &profile.grants,
        &manifest.plugin.name,
        &manifest.plugin.publisher,
    );
    let (text, warnings) = effective_permissions_toml(&manifest.permissions, &granted, &paths)
        .map_err(|err| err.message)?;
    for warning in warnings {
        tracing::warn!(plugin = %manifest.identity(), "{warning}");
    }
    Ok(Bytes::from(text))
}

/// 应用配置里该插件的 `config` 表，序列化成 TOML 文本；没有配置时为空。
fn config_bytes(plugin: &ResolvedPlugin) -> Result<Bytes, String> {
    match &plugin.config {
        None => Ok(Bytes::new()),
        Some(table) => toml::to_string(table)
            .map(Bytes::from)
            .map_err(|e| format!("应用配置里的 config 无法序列化为 TOML: {e}")),
    }
}

/// 清单里 `[runtime.<kind>]` 透传段序列化为 TOML；对 `js` 加载器额外附带应用级 `[debug] inspect` 与 `app.mode`。
fn loader_option_bytes(
    manifest: &Manifest,
    loader: LoaderKind,
    profile: &AppProfile,
) -> Result<Bytes, String> {
    let mut table = match manifest.runtime.loader_options.get(loader.as_str()) {
        None => toml::Table::new(),
        Some(toml::Value::Table(t)) => t.clone(),
        Some(_) => return Err(format!("清单里的 [runtime.{}] 必须是表", loader.as_str())),
    };

    if loader == LoaderKind::Js {
        let inspect =
            profile.inspect_enabled_for(&manifest.plugin.name, &manifest.plugin.publisher);
        if inspect {
            tracing::warn!(
                plugin = %manifest.identity(),
                "安全警示：已为 JS 插件开启调试器（--inspect=127.0.0.1:0），仅绑定回环地址，严禁用于生产环境！"
            );
            table.insert("debug_inspect".into(), toml::Value::Boolean(true));
        }
        if profile.app.mode == crate::profile::AppMode::Production {
            table.insert(
                "app_mode".into(),
                toml::Value::String(profile.app.mode.as_str().into()),
            );
        }
    }

    if table.is_empty() {
        return Ok(Bytes::new());
    }
    toml::to_string(&table).map(Bytes::from).map_err(|e| {
        format!(
            "清单里的 [runtime.{}] 无法序列化为 TOML: {e}",
            loader.as_str()
        )
    })
}

#[cfg(test)]
mod tests {
    use std::ffi::c_void;
    use std::fs;
    use std::sync::{Arc, Mutex};

    use async_trait::async_trait;
    use bytes::Bytes;
    use zpf_abi::{
        codec, status, ZBytes, ZCall, ZCompletion, ZFrame, ZHostApi, ZInstance, ZInstanceVTable,
        ZLoadRequest, ZLoaderVTable, ZPluginEntry, ZResult, ZStreamParams, ABI_MAJOR, ABI_MINOR,
    };

    use super::*;
    use crate::contract::ContractVerdict;
    use crate::error::{ErrorCode, Result, ZpfError};
    use crate::host::{HostCtx, PluginFactory};
    use crate::instance::{Call, Codec, Instance, Reply};
    use crate::router::{BindMode, InvokeOpts};
    use crate::state::PluginState;
    use crate::stream::StreamEnd;
    use crate::testutil::{fp, manifest_toml, FakeContracts, InitHook, MockFactory, MockInstance};

    /// 一个应用目录：`zpf.app.toml` 加 `plugins/` 目录来源。
    struct App {
        dir: tempfile::TempDir,
    }

    impl App {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            fs::create_dir(dir.path().join("plugins")).unwrap();
            Self { dir }
        }

        fn profile_path(&self) -> PathBuf {
            self.dir.path().join("zpf.app.toml")
        }

        fn plugins_dir(&self) -> PathBuf {
            self.dir.path().join("plugins")
        }

        /// 写应用配置：`plugins` 是 `[plugins]` 表的内容，`extra` 追加在最后（例如 `[kernel]`）。
        fn write_profile(&self, plugins: &str, extra: &str) {
            let text = format!(
                "schema = 1\n\n[app]\nname = \"demo\"\n\n[publishers]\nzero = {{ key = \"{}\" }}\n\n\
                 [sources]\ncatalogs = [\"dir:./plugins\"]\n\n[plugins]\n{plugins}\n\n{extra}\n",
                fp()
            );
            fs::write(self.profile_path(), text).unwrap();
        }

        /// 写一个 native 插件包，清单的 `[runtime.native.targets]` 由 `targets` 给出。
        fn write_native(
            &self,
            folder: &str,
            name: &str,
            version: &str,
            extra: &str,
            targets: &str,
        ) {
            let root = self.plugins_dir().join(folder);
            fs::create_dir_all(&root).unwrap();
            let extra = format!("{extra}\n[runtime.native.targets]\n{targets}\n");
            fs::write(root.join("zpf.toml"), manifest_toml(name, version, &extra)).unwrap();
        }

        /// 写一个 `loader = "wasm"` 的包，并在旁边放一个空的 `plugin.wasm`。
        fn write_wasm_guest(&self, folder: &str, name: &str, extra: &str) {
            let root = self.plugins_dir().join(folder);
            fs::create_dir_all(&root).unwrap();
            let text = manifest_toml(name, "1.0.0", extra)
                .replace("loader = \"native\"", "loader = \"wasm\"");
            fs::write(root.join("zpf.toml"), text).unwrap();
            fs::write(root.join("plugin.wasm"), []).unwrap();
        }

        /// 写一个没有代码的包（`loader = "none"`），不需要动态库就能启动到 `Active`。
        fn write_contract_only(&self, folder: &str, name: &str, version: &str, extra: &str) {
            let root = self.plugins_dir().join(folder);
            fs::create_dir_all(&root).unwrap();
            let text = manifest_toml(name, version, extra)
                .replace("loader = \"native\"", "loader = \"none\"");
            fs::write(root.join("zpf.toml"), text).unwrap();
        }

        fn boot(&self) -> Boot {
            Boot::new().profile(self.profile_path())
        }
    }

    fn status_of(kernel: &Kernel, name: &str) -> crate::kernel::PluginStatus {
        kernel
            .status()
            .into_iter()
            .find(|s| s.name == name)
            .unwrap_or_else(|| panic!("内核里没有插件 {name}: {:?}", kernel.status()))
    }

    fn reason_of(kernel: &Kernel, name: &str) -> String {
        status_of(kernel, name).reason.unwrap_or_default()
    }

    const FAKE_TARGET: &str = "\"fake-unknown-none\" = \"libfake.so\"";

    // ---------------- BootError：整体失败 ----------------

    #[test]
    fn build_without_profile_is_missing_profile() {
        assert!(matches!(
            Boot::new().build().err(),
            Some(BootError::MissingProfile)
        ));
    }

    #[test]
    fn unreadable_profile_is_a_boot_error_with_the_path() {
        let app = App::new();
        let err = app.boot().build().err().expect("文件不存在应当失败");
        assert!(matches!(err, BootError::ProfileRead { .. }), "{err}");
        assert!(err.to_string().contains("zpf.app.toml"), "{err}");
    }

    #[test]
    fn invalid_profile_is_a_boot_error_with_the_field() {
        let app = App::new();
        // schema 不受支持
        fs::write(app.profile_path(), "schema = 9\n[app]\nname = \"x\"\n").unwrap();
        let err = app.boot().build().err().expect("应当失败");
        assert!(matches!(err, BootError::Profile(_)), "{err}");
        assert!(err.to_string().contains("schema"), "{err}");

        fs::write(app.profile_path(), "schema = = 1").unwrap();
        assert!(matches!(
            app.boot().build().err(),
            Some(BootError::Profile(_))
        ));
    }

    #[test]
    fn missing_catalog_directory_is_a_boot_error() {
        let app = App::new();
        app.write_profile("", "");
        fs::remove_dir(app.plugins_dir()).unwrap();
        let err = app.boot().build().err().expect("目录不存在应当失败");
        assert!(matches!(err, BootError::Source(_)), "{err}");
        assert!(err.to_string().contains("plugins"), "{err}");
    }

    #[test]
    fn oversized_max_frame_size_is_a_kernel_config_error() {
        let app = App::new();
        app.write_profile("", "[kernel]\nmax_frame_size = \"8GiB\"");
        let err = app.boot().build().err().expect("应当失败");
        match &err {
            BootError::KernelConfig { field, .. } => assert_eq!(field, "kernel.max_frame_size"),
            other => panic!("期望 KernelConfig，实际 {other}"),
        }
    }

    #[test]
    fn kernel_section_maps_to_kernel_config() {
        let section = KernelSection {
            drain_timeout: std::time::Duration::from_secs(7),
            stream_initial_credit: 3,
            max_frame_size: 4096,
            lockfile: None,
            ..KernelSection::default()
        };
        let config = kernel_config(&section, "zpf.app.toml").unwrap();
        assert_eq!(config.drain_timeout, std::time::Duration::from_secs(7));
        assert_eq!(config.limits.initial_credit, 3);
        assert_eq!(config.limits.max_frame_size, 4096);
        // 应用配置里没有的项保持默认
        let default = KernelConfig::default();
        assert_eq!(config.drain_grace, default.drain_grace);
        assert_eq!(config.callback_timeout, default.callback_timeout);

        // 应用配置的默认值（1 MiB）原样映射
        let config = kernel_config(&KernelSection::default(), "zpf.app.toml").unwrap();
        assert_eq!(config.limits.max_frame_size, 1 << 20);
        assert_eq!(config.limits.initial_credit, 16);
    }

    #[test]
    fn kernel_section_from_the_profile_text_reaches_the_builder() {
        // 端到端确认 `[kernel]` 的值被解析并通过映射（非法值能被拒绝已由上一个用例证明）
        let app = App::new();
        app.write_profile(
            "",
            "[kernel]\ndrain_timeout = \"5s\"\nstream_initial_credit = 4\nmax_frame_size = \"64KiB\"",
        );
        assert!(app.boot().build().is_ok());
    }

    // ---------------- 单个插件失败：reject ----------------

    #[test]
    fn missing_host_target_rejects_the_plugin_without_failing_build() {
        let app = App::new();
        app.write_native("a", "test.a", "1.0.0", "", FAKE_TARGET);
        app.write_profile("\"test.a\" = { version = \"^1\" }", "");
        let kernel = app.boot().build().expect("单个插件的问题不应让 build 失败");

        let status = status_of(&kernel, "test.a");
        assert_eq!(status.state, PluginState::Failed);
        let reason = status.reason.unwrap();
        assert!(
            reason.contains("fake-unknown-none"),
            "应列出可用目标: {reason}"
        );
        assert!(reason.contains(HOST_TARGET), "应写明当前目标: {reason}");
    }

    #[test]
    fn native_plugin_without_any_target_is_rejected() {
        // I-1：清单没有任何目标三元组，`Manifest::validate` 放过它，引导校验必须拒绝
        let app = App::new();
        app.write_native("a", "test.a", "1.0.0", "", "");
        app.write_profile("\"test.a\" = { version = \"^1\" }", "");
        let kernel = app.boot().build().unwrap();
        assert_eq!(status_of(&kernel, "test.a").state, PluginState::Failed);
        assert!(
            reason_of(&kernel, "test.a").contains("runtime.native.targets"),
            "{}",
            reason_of(&kernel, "test.a")
        );
    }

    #[test]
    fn missing_artifact_file_rejects_the_plugin_as_not_found() {
        let app = App::new();
        app.write_native(
            "a",
            "test.a",
            "1.0.0",
            "",
            &format!("\"{HOST_TARGET}\" = \"artifacts/libmissing.so\""),
        );
        app.write_profile("\"test.a\" = { version = \"^1\" }", "");
        let kernel = app.boot().build().unwrap();
        let reason = reason_of(&kernel, "test.a");
        assert_eq!(status_of(&kernel, "test.a").state, PluginState::Failed);
        assert!(reason.contains("NotFound"), "{reason}");
        assert!(reason.contains("libmissing.so"), "{reason}");
    }

    #[cfg(unix)]
    #[test]
    fn boot_rejects_js_entry_escaping_via_directory_symlink() {
        let app = App::new();
        let root = app.plugins_dir().join("guest");
        let outside = app.dir.path().join("outside");
        fs::create_dir(&root).unwrap();
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("index.ts"), "export default {}").unwrap();
        fs::write(outside.join("package.json"), "{}").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("src")).unwrap();
        let manifest = manifest_toml("test.guest", "1.0.0", "entry = 'src/index.ts'\n")
            .replace("loader = \"native\"", "loader = \"js\"");
        fs::write(root.join("zpf.toml"), manifest).unwrap();
        app.write_profile("\"test.guest\" = { version = \"^1\" }", "");
        let kernel = app.boot().build().unwrap();
        let reason = reason_of(&kernel, "test.guest");
        assert!(reason.contains("超出插件根目录"), "{reason}");
        assert_eq!(status_of(&kernel, "test.guest").state, PluginState::Failed);
    }

    #[test]
    fn artifact_paths_escaping_the_plugin_root_are_rejected_before_loading() {
        let app = App::new();
        // 在插件根目录之外放一个真实存在的文件：如果路径检查不拦住，错误会变成 dlopen 失败
        fs::write(app.dir.path().join("outside.so"), "x").unwrap();
        let absolute = app.dir.path().join("outside.so");
        let cases = [
            ("parent", "../../outside.so".to_string()),
            ("nested", "sub/../../../outside.so".to_string()),
            ("absolute", absolute.display().to_string()),
        ];
        for (folder, path) in &cases {
            app.write_native(
                folder,
                &format!("test.{folder}"),
                "1.0.0",
                "",
                &format!("\"{HOST_TARGET}\" = {path:?}"),
            );
        }
        let plugins: String = cases
            .iter()
            .map(|(f, _)| format!("\"test.{f}\" = {{ version = \"^1\" }}\n"))
            .collect();
        app.write_profile(&plugins, "");
        let kernel = app.boot().build().unwrap();
        for (folder, path) in &cases {
            let name = format!("test.{folder}");
            let reason = reason_of(&kernel, &name);
            assert_eq!(status_of(&kernel, &name).state, PluginState::Failed);
            assert!(reason.contains("不合法"), "路径 {path}: {reason}");
            assert!(!reason.contains("dlopen"), "不应走到加载: {reason}");
        }
    }

    #[test]
    fn non_library_artifact_rejects_the_plugin_as_incompatible() {
        let app = App::new();
        app.write_native(
            "a",
            "test.a",
            "1.0.0",
            "",
            &format!("\"{HOST_TARGET}\" = \"libfake.so\""),
        );
        fs::write(app.plugins_dir().join("a").join("libfake.so"), "不是动态库").unwrap();
        app.write_profile("\"test.a\" = { version = \"^1\" }", "");
        let kernel = app.boot().build().unwrap();
        let reason = reason_of(&kernel, "test.a");
        assert_eq!(status_of(&kernel, "test.a").state, PluginState::Failed);
        assert!(reason.contains("Incompatible"), "{reason}");
        assert!(reason.contains("libfake.so"), "{reason}");
    }

    #[test]
    fn unresolvable_request_is_rejected_by_its_name() {
        let app = App::new();
        app.write_contract_only("ok", "test.ok", "1.0.0", "");
        app.write_contract_only("old", "test.old", "1.0.0", "");
        app.write_profile(
            "\"test.ok\" = { version = \"^1\" }\n\"test.old\" = { version = \"^2\" }\n\"test.ghost\" = { version = \"^1\" }",
            "",
        );
        let kernel = app.boot().build().expect("找不到版本不应让 build 失败");
        let old = reason_of(&kernel, "test.old");
        assert_eq!(status_of(&kernel, "test.old").state, PluginState::Failed);
        assert!(old.contains("1.0.0"), "应列出已有版本: {old}");
        assert_eq!(status_of(&kernel, "test.ghost").state, PluginState::Failed);
        // 无关的插件不受影响
        assert_eq!(status_of(&kernel, "test.ok").state, PluginState::Discovered);
    }

    #[test]
    fn invalid_manifest_shows_up_in_the_reason_of_the_requested_plugin() {
        let app = App::new();
        let bad = app.plugins_dir().join("bad");
        fs::create_dir(&bad).unwrap();
        fs::write(bad.join("zpf.toml"), manifest_toml("Bad.Name", "1.0.0", "")).unwrap();
        // 一个没有人请求的无效清单（上面那个）不应制造失败插件，被请求的插件才报告
        app.write_profile("\"test.a\" = { version = \"^1\" }", "");
        let kernel = app.boot().build().unwrap();
        assert_eq!(kernel.status().len(), 1, "{:?}", kernel.status());
        let reason = reason_of(&kernel, "test.a");
        assert!(reason.contains("无效清单"), "{reason}");
        assert!(reason.contains("plugin.name"), "{reason}");
    }

    #[test]
    fn unrequested_invalid_manifest_creates_no_failed_plugin() {
        let app = App::new();
        let bad = app.plugins_dir().join("bad");
        fs::create_dir(&bad).unwrap();
        fs::write(bad.join("zpf.toml"), [0xff, 0xfe]).unwrap();
        app.write_contract_only("ok", "test.ok", "1.0.0", "");
        app.write_profile("\"test.ok\" = { version = \"^1\" }", "");
        let kernel = app.boot().build().unwrap();
        assert_eq!(kernel.status().len(), 1, "{:?}", kernel.status());
    }

    /// 登记 kind 为 `wasm` 的 native 加载器。`ctrl` 非空时，`load` 记下路径并交回 echo 实例。
    struct NativeLoaderFactory {
        kind: &'static str,
        ctrl: Option<Arc<LoaderCtrl>>,
        host: Mutex<Option<HostCtx>>,
    }

    struct LoaderCtrl {
        path: Mutex<Option<String>>,
        permissions: Mutex<Option<String>>,
        options: Mutex<Option<String>>,
        /// 为真时 `load` 交回的实例不注册能力。`loader = "none"` 不能声明 `[[provides]]`。
        idle: bool,
    }

    struct NativeLoaderInstance {
        kind: &'static str,
        ctrl: Option<Arc<LoaderCtrl>>,
        host: HostCtx,
    }

    impl NativeLoaderFactory {
        fn recording() -> Arc<Self> {
            Arc::new(Self {
                kind: "wasm",
                ctrl: Some(Arc::new(LoaderCtrl {
                    path: Mutex::new(None),
                    permissions: Mutex::new(None),
                    options: Mutex::new(None),
                    idle: false,
                })),
                host: Mutex::new(None),
            })
        }

        /// 同 [`Self::recording`]，但交回的实例不注册能力，所以没有 `[[provides]]` 也能到 `Active`。
        fn recording_idle() -> Arc<Self> {
            Arc::new(Self {
                kind: "wasm",
                ctrl: Some(Arc::new(LoaderCtrl {
                    path: Mutex::new(None),
                    permissions: Mutex::new(None),
                    options: Mutex::new(None),
                    idle: true,
                })),
                host: Mutex::new(None),
            })
        }

        fn registering() -> Arc<Self> {
            Arc::new(Self {
                kind: "wasm",
                ctrl: None,
                host: Mutex::new(None),
            })
        }

        fn host(&self) -> HostCtx {
            self.host.lock().unwrap().clone().expect("实例尚未创建")
        }
    }

    #[async_trait]
    impl PluginFactory for NativeLoaderFactory {
        async fn create(&self, host: HostCtx) -> Result<Arc<dyn Instance>> {
            *self.host.lock().unwrap() = Some(host.clone());
            Ok(Arc::new(NativeLoaderInstance {
                kind: self.kind,
                ctrl: self.ctrl.clone(),
                host,
            }))
        }
    }

    #[async_trait]
    impl Instance for NativeLoaderInstance {
        async fn init(&self, _config: Bytes) -> Result<()> {
            let (this, vtable) = match &self.ctrl {
                Some(ctrl) => (
                    Arc::as_ptr(ctrl).cast_mut().cast::<c_void>(),
                    &RECORDING_LOADER as *const ZLoaderVTable,
                ),
                None => (std::ptr::null_mut(), &STUB_LOADER as *const ZLoaderVTable),
            };
            // 登记发生在 init，而不是 create：加载器要等宿主函数表可用之后才能登记。
            self.host
                .loaders()
                .register(self.host.instance_id(), self.kind, this, vtable)
        }

        async fn start(&self) -> Result<()> {
            Ok(())
        }

        async fn stop(&self) -> Result<()> {
            Ok(())
        }

        async fn invoke(&self, _call: Call) -> Result<Reply> {
            Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                "加载器不接受调用",
            ))
        }

        async fn open_stream(&self, _call: Call, _end: StreamEnd) -> Result<()> {
            Err(ZpfError::new(ErrorCode::InvalidArgument, "加载器不接受流"))
        }
    }

    fn loader_manifest(name: &str, contracts: &str) -> Manifest {
        let extra = format!(
            "[[provides]]\ninterface = \"zpf.kernel/loader@1.0.0\"\n\
             attributes = {{ kind = \"wasm\" }}\n{contracts}"
        );
        Manifest::parse(&manifest_toml(name, "1.0.0", &extra), "t.toml").unwrap()
    }

    #[tokio::test]
    async fn wasm_plugin_is_loaded_through_the_registered_loader() {
        let app = App::new();
        app.write_wasm_guest(
            "guest",
            "test.guest",
            "entry = \"plugin.wasm\"\n\
             [runtime.wasm]\nmax_memory = \"64MiB\"\n\
             [[provides]]\ninterface = \"test.guest/echo@1.0.0\"\n\
             [permissions]\nenv = [\"OPENAI_API_KEY\"]\n",
        );
        app.write_profile(
            "\"test.guest\" = { version = \"^1\" }",
            "[grants.\"test.guest\"]\nenv = [\"OPENAI_API_KEY\"]\n",
        );
        let loader = NativeLoaderFactory::recording();
        let kernel = app
            .boot()
            .into_builder()
            .unwrap()
            .plugin(PluginSpec::new(
                loader_manifest("test.loader", "[contracts]\n\"test.guest\" = \"^1\"\n"),
                loader.clone(),
            ))
            .build()
            .unwrap();
        kernel.start().await.unwrap();

        let ctrl = loader.ctrl.as_ref().unwrap();
        let path = ctrl
            .path
            .lock()
            .unwrap()
            .clone()
            .expect("load 应当收到路径");
        assert!(
            path.ends_with("plugin.wasm"),
            "load 收到的路径应以 plugin.wasm 结尾: {path}"
        );
        let permissions = ctrl
            .permissions
            .lock()
            .unwrap()
            .clone()
            .expect("load 应当收到生效权限");
        assert!(
            permissions.contains("OPENAI_API_KEY"),
            "permissions = {permissions}"
        );
        let plugin_data = app
            .dir
            .path()
            .join(".zpf")
            .join("plugins")
            .join("test.guest");
        assert!(
            permissions.contains(plugin_data.to_str().expect("路径应为 UTF-8")),
            "permissions = {permissions}, plugin_data = {}",
            plugin_data.display()
        );
        let options = ctrl.options.lock().unwrap().clone().unwrap_or_default();
        let parsed: toml::Table = toml::from_str(&options).expect("options 应是合法 TOML");
        assert_eq!(
            parsed.get("max_memory").and_then(toml::Value::as_str),
            Some("64MiB"),
            "options 应包含 [runtime.wasm] 的键值: {options}"
        );

        let host = loader.host();
        let target = host
            .lookup_one("test.guest/echo@^1", None, BindMode::Rebindable)
            .unwrap();
        let reply = host
            .invoke(
                target,
                "echo",
                Bytes::from_static(b"hi"),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        assert_eq!(&reply.payload[..], b"hi");
        kernel.shutdown().await;
    }

    #[tokio::test]
    async fn wasm_runtime_options_are_forwarded_and_empty_when_absent() {
        // 1. 清单含 [runtime.wasm]：load 收到非空 TOML 片段，解析出 concurrency 与 pool_size
        {
            let app = App::new();
            app.write_wasm_guest(
                "guest",
                "test.guest",
                "entry = \"plugin.wasm\"\n\
                 [runtime.wasm]\nconcurrency = \"pooled\"\npool_size = 2\n",
            );
            app.write_profile("\"test.guest\" = { version = \"^1\" }", "");
            let loader = NativeLoaderFactory::recording_idle();
            let kernel = app
                .boot()
                .into_builder()
                .unwrap()
                .plugin(PluginSpec::new(
                    loader_manifest("test.loader", ""),
                    loader.clone(),
                ))
                .build()
                .unwrap();
            kernel.start().await.unwrap();
            assert_eq!(status_of(&kernel, "test.guest").state, PluginState::Active);

            let options = loader
                .ctrl
                .as_ref()
                .unwrap()
                .options
                .lock()
                .unwrap()
                .clone()
                .expect("load 应当记录 options");
            assert!(!options.is_empty(), "有 [runtime.wasm] 时 options 不应为空");
            assert!(
                !options.contains("[runtime.wasm]"),
                "options 应是透传表内部键值片段，而不是整份清单: {options}"
            );
            let parsed: toml::Table = toml::from_str(&options).expect("options 应是合法 TOML");
            assert_eq!(
                parsed.get("concurrency").and_then(toml::Value::as_str),
                Some("pooled")
            );
            assert_eq!(
                parsed.get("pool_size").and_then(toml::Value::as_integer),
                Some(2)
            );
            kernel.shutdown().await;
        }

        // 2. 清单不含 [runtime.wasm]（即使有 [runtime.js] 也不混入）：options 为空字节
        {
            let app = App::new();
            app.write_wasm_guest(
                "guest",
                "test.guest",
                "entry = \"plugin.wasm\"\n[runtime.js]\nengines = [\"deno>=2\"]\n",
            );
            app.write_profile("\"test.guest\" = { version = \"^1\" }", "");
            let loader = NativeLoaderFactory::recording_idle();
            let kernel = app
                .boot()
                .into_builder()
                .unwrap()
                .plugin(PluginSpec::new(
                    loader_manifest("test.loader", ""),
                    loader.clone(),
                ))
                .build()
                .unwrap();
            kernel.start().await.unwrap();
            assert_eq!(status_of(&kernel, "test.guest").state, PluginState::Active);

            let options = loader
                .ctrl
                .as_ref()
                .unwrap()
                .options
                .lock()
                .unwrap()
                .clone()
                .expect("load 应当记录 options");
            assert!(
                options.is_empty(),
                "没有 [runtime.wasm] 段时 options 应为空字节，实际: {options}"
            );
            kernel.shutdown().await;
        }
    }

    #[tokio::test]
    async fn missing_loader_fails_the_plugin_at_create() {
        let app = App::new();
        app.write_wasm_guest("guest", "test.guest", "entry = \"plugin.wasm\"\n");
        app.write_profile("\"test.guest\" = { version = \"^1\" }", "");
        // 图上有加载器边，但 init 不登记 kind，失败发生在延迟工厂的 create。
        let provider = Arc::new(MockFactory::new(MockInstance::new("test.loader")));
        let kernel = app
            .boot()
            .into_builder()
            .unwrap()
            .plugin(PluginSpec::new(
                loader_manifest("test.loader", ""),
                provider,
            ))
            .build()
            .unwrap();
        kernel.start().await.unwrap();
        assert_eq!(status_of(&kernel, "test.guest").state, PluginState::Failed);
        let reason = reason_of(&kernel, "test.guest");
        assert!(reason.contains("找不到"), "{reason}");
        assert!(reason.contains("wasm"), "{reason}");
        assert!(!reason.contains("M1 不支持"), "{reason}");
        assert!(
            reason.contains("装入"),
            "应当在 create 失败，而不是引导阶段拒绝: {reason}"
        );
        assert_eq!(status_of(&kernel, "test.loader").state, PluginState::Active);
        kernel.shutdown().await;
    }

    #[tokio::test]
    async fn duplicate_loader_kind_is_rejected() {
        let app = App::new();
        app.write_profile("", "");
        let kernel = app
            .boot()
            .into_builder()
            .unwrap()
            .plugin(PluginSpec::new(
                loader_manifest("test.loader.a", ""),
                NativeLoaderFactory::registering(),
            ))
            .plugin(PluginSpec::new(
                loader_manifest("test.loader.b", ""),
                NativeLoaderFactory::registering(),
            ))
            .build()
            .unwrap();
        kernel.start().await.unwrap();
        let status = kernel.status();
        let failed: Vec<_> = status
            .iter()
            .filter(|s| s.state == PluginState::Failed)
            .collect();
        let active: Vec<_> = status
            .iter()
            .filter(|s| s.state == PluginState::Active)
            .collect();
        assert_eq!(failed.len(), 1, "{status:?}");
        assert_eq!(active.len(), 1, "{status:?}");
        let reason = failed[0].reason.as_deref().unwrap_or("");
        assert!(reason.contains("InvalidArgument"), "{reason}");
        assert!(reason.contains("wasm"), "{reason}");
        kernel.shutdown().await;
    }

    #[tokio::test]
    async fn wasm_overridden_to_none_starts_without_a_loader() {
        let app = App::new();
        app.write_wasm_guest("guest", "test.guest", "");
        app.write_profile(
            "\"test.guest\" = { version = \"^1\", loader_override = \"none\" }",
            "",
        );
        let kernel = app.boot().build().unwrap();
        kernel.start().await.unwrap();
        assert_eq!(status_of(&kernel, "test.guest").state, PluginState::Active);
        assert!(
            !reason_of(&kernel, "test.guest").contains("找不到 kind = wasm"),
            "{}",
            reason_of(&kernel, "test.guest")
        );
        kernel.shutdown().await;
    }

    #[tokio::test]
    async fn contract_only_overridden_to_wasm_is_loaded_by_the_registered_loader() {
        let app = App::new();
        app.write_contract_only("guest", "test.guest", "1.0.0", "entry = \"plugin.wasm\"\n");
        fs::write(app.plugins_dir().join("guest").join("plugin.wasm"), []).unwrap();
        app.write_profile(
            "\"test.guest\" = { version = \"^1\", loader_override = \"wasm\" }",
            "",
        );
        let loader = NativeLoaderFactory::recording_idle();
        let kernel = app
            .boot()
            .into_builder()
            .unwrap()
            .plugin(PluginSpec::new(
                loader_manifest("test.loader", ""),
                loader.clone(),
            ))
            .build()
            .unwrap();
        kernel.start().await.unwrap();
        let path = loader
            .ctrl
            .as_ref()
            .unwrap()
            .path
            .lock()
            .unwrap()
            .clone()
            .expect("load 应当被调用");
        assert!(
            path.ends_with("plugin.wasm"),
            "load 收到的路径应以 plugin.wasm 结尾: {path}"
        );
        assert_eq!(status_of(&kernel, "test.guest").state, PluginState::Active);
        kernel.shutdown().await;
    }

    #[tokio::test]
    async fn wasm_override_without_a_loader_fails_before_create() {
        let app = App::new();
        // 清单本身不是 wasm：边只能来自写回后的生效加载器。
        app.write_contract_only("guest", "test.guest", "1.0.0", "entry = \"plugin.wasm\"\n");
        fs::write(app.plugins_dir().join("guest").join("plugin.wasm"), []).unwrap();
        app.write_profile(
            "\"test.guest\" = { version = \"^1\", loader_override = \"wasm\" }",
            "",
        );
        let kernel = app.boot().build().unwrap();
        kernel.start().await.unwrap();
        assert_eq!(status_of(&kernel, "test.guest").state, PluginState::Failed);
        let reason = reason_of(&kernel, "test.guest");
        assert!(reason.contains("找不到 kind = wasm"), "{reason}");
        assert!(
            !reason.contains("装入"),
            "应当在启动第一阶段失败，而不是进入 create: {reason}"
        );
        kernel.shutdown().await;
    }

    #[test]
    fn wasm_overridden_to_native_reports_a_missing_native_artifact() {
        let app = App::new();
        app.write_wasm_guest("guest", "test.guest", "");
        app.write_profile(
            "\"test.guest\" = { version = \"^1\", loader_override = \"native\" }",
            "",
        );
        let kernel = app.boot().build().unwrap();
        assert_eq!(status_of(&kernel, "test.guest").state, PluginState::Failed);
        let reason = reason_of(&kernel, "test.guest");
        assert!(
            reason.contains("targets") || reason.contains("不存在"),
            "{reason}"
        );
        assert!(!reason.contains("不是 native"), "{reason}");
    }

    #[test]
    fn native_overridden_to_wasm_rejects_process_spawn() {
        let app = App::new();
        app.write_native(
            "guest",
            "test.guest",
            "1.0.0",
            "[permissions]\n\"process.spawn\" = []\n",
            FAKE_TARGET,
        );
        app.write_profile(
            "\"test.guest\" = { version = \"^1\", loader_override = \"wasm\" }",
            "",
        );
        let kernel = app.boot().build().unwrap();
        assert_eq!(status_of(&kernel, "test.guest").state, PluginState::Failed);
        let reason = reason_of(&kernel, "test.guest");
        assert!(reason.contains("process.spawn"), "{reason}");
        assert!(reason.contains("启动进程"), "{reason}");
    }

    struct EchoInst {
        api: *const ZHostApi,
    }

    unsafe fn release_bytes(bytes: &ZBytes) {
        // SAFETY: 按值复制出一份 `ZBytes` 再释放。调用方保证这份所有权尚未释放。
        let mut owned = unsafe { std::ptr::read(bytes) };
        unsafe { owned.release() };
    }

    unsafe fn release_call(mut call: ZCall) {
        unsafe {
            call.method.release();
            call.payload.release();
            call.caller.release();
            call.origin.release();
            call.traceparent.release();
            call.headers.release();
            call.handles.release();
        }
    }

    unsafe fn release_result(mut result: ZResult) {
        unsafe {
            result.payload.release();
            result.details.release();
            result.handles.release();
        }
    }

    fn complete_ok(done: &ZCompletion, payload: &[u8], codec_id: u8) {
        let result = ZResult::ok(ZBytes::borrowed(payload), codec_id);
        // SAFETY: `done` 由内核提供；借用的载荷在 `complete` 返回前被复制。
        unsafe { (done.complete)(done.ctx, result) };
    }

    unsafe extern "C" fn recording_load(
        this: *mut c_void,
        req: *const ZLoadRequest,
        out: *mut ZInstance,
    ) -> u32 {
        // SAFETY: `this` 是 `LoaderCtrl` 的 `Arc` 指针，工厂持有另一份引用；
        // `req` 由内核填写，拥有的缓冲在复制之后、返回之前释放。
        let req = unsafe { &*req };
        let path = std::str::from_utf8(unsafe { req.path.as_slice() })
            .unwrap_or("")
            .to_string();
        let permissions = std::str::from_utf8(unsafe { req.permissions.as_slice() })
            .unwrap_or("")
            .to_string();
        let options = std::str::from_utf8(unsafe { req.options.as_slice() })
            .unwrap_or("")
            .to_string();
        let ctrl = unsafe { &*this.cast::<LoaderCtrl>() };
        *ctrl.path.lock().unwrap() = Some(path);
        *ctrl.permissions.lock().unwrap() = Some(permissions);
        *ctrl.options.lock().unwrap() = Some(options);
        let vtable = if ctrl.idle {
            &IDLE_VTABLE
        } else {
            &ECHO_VTABLE
        };
        unsafe {
            release_bytes(&req.path);
            release_bytes(&req.config);
            release_bytes(&req.permissions);
            release_bytes(&req.options);
            *out = ZInstance {
                this: Box::into_raw(Box::new(EchoInst { api: req.host })).cast::<c_void>(),
                vtable,
            };
        }
        status::OK
    }

    unsafe extern "C" fn stub_load(
        _this: *mut c_void,
        req: *const ZLoadRequest,
        _out: *mut ZInstance,
    ) -> u32 {
        // SAFETY: 同 `recording_load`，只释放拥有的缓冲。
        let req = unsafe { &*req };
        unsafe {
            release_bytes(&req.path);
            release_bytes(&req.config);
            release_bytes(&req.permissions);
            release_bytes(&req.options);
        }
        status::INTERNAL
    }

    unsafe extern "C" fn idle_init(_this: *mut c_void, mut config: ZBytes, done: ZCompletion) {
        // SAFETY: `config` 的所有权已转移过来。这个实例不注册能力。
        unsafe { config.release() };
        complete_ok(&done, b"", codec::RAW);
    }

    unsafe extern "C" fn echo_init(this: *mut c_void, mut config: ZBytes, done: ZCompletion) {
        // SAFETY: `this` 是 `load` 交出的 `EchoInst`，`config` 的所有权已转移过来。
        unsafe { config.release() };
        let me = unsafe { &*this.cast::<EchoInst>() };
        let api = unsafe { &*me.api };
        let result = unsafe {
            (api.register)(
                api.host,
                ZBytes::borrowed(b"test.guest/echo@1.0.0"),
                ZBytes::EMPTY,
            )
        };
        let code = result.code;
        unsafe { release_result(result) };
        if code == status::OK {
            complete_ok(&done, b"", codec::RAW);
        } else {
            let err = ZResult::err(code, false, ZBytes::borrowed(b"register failed"));
            unsafe { (done.complete)(done.ctx, err) };
        }
    }

    unsafe extern "C" fn echo_start(_this: *mut c_void, done: ZCompletion) {
        complete_ok(&done, b"", codec::RAW);
    }

    unsafe extern "C" fn echo_stop(_this: *mut c_void, done: ZCompletion) {
        complete_ok(&done, b"", codec::RAW);
    }

    unsafe extern "C" fn echo_invoke(_this: *mut c_void, call: ZCall, done: ZCompletion) {
        // SAFETY: `call` 的缓冲所有权已转移过来，复制载荷后再释放。
        let payload = unsafe { call.payload.as_slice() }.to_vec();
        let codec_id = call.codec;
        unsafe { release_call(call) };
        complete_ok(&done, &payload, codec_id);
    }

    unsafe extern "C" fn echo_cancel(_this: *mut c_void, _call_id: u64) {}

    unsafe extern "C" fn echo_stream_open(
        _this: *mut c_void,
        call: ZCall,
        _sid: u64,
        _params: ZStreamParams,
        done: ZCompletion,
    ) {
        unsafe { release_call(call) };
        complete_ok(&done, b"", codec::RAW);
    }

    unsafe extern "C" fn echo_stream_frame(_this: *mut c_void, _sid: u64, mut frame: ZFrame) {
        unsafe { frame.data.release() };
    }

    unsafe extern "C" fn echo_stream_grant(_this: *mut c_void, _sid: u64, _credit: u32) {}

    unsafe extern "C" fn echo_destroy(this: *mut c_void) {
        // SAFETY: `destroy` 只调用一次，`this` 来自 `Box::into_raw`。
        drop(unsafe { Box::from_raw(this.cast::<EchoInst>()) });
    }

    static RECORDING_LOADER: ZLoaderVTable = ZLoaderVTable {
        size: std::mem::size_of::<ZLoaderVTable>(),
        load: recording_load,
    };

    static STUB_LOADER: ZLoaderVTable = ZLoaderVTable {
        size: std::mem::size_of::<ZLoaderVTable>(),
        load: stub_load,
    };

    static IDLE_VTABLE: ZInstanceVTable = ZInstanceVTable {
        size: std::mem::size_of::<ZInstanceVTable>(),
        init: idle_init,
        start: echo_start,
        stop: echo_stop,
        invoke: echo_invoke,
        cancel: echo_cancel,
        stream_open: echo_stream_open,
        stream_frame: echo_stream_frame,
        stream_grant: echo_stream_grant,
        destroy: echo_destroy,
        update_grants: None,
    };

    static ECHO_VTABLE: ZInstanceVTable = ZInstanceVTable {
        size: std::mem::size_of::<ZInstanceVTable>(),
        init: echo_init,
        start: echo_start,
        stop: echo_stop,
        invoke: echo_invoke,
        cancel: echo_cancel,
        stream_open: echo_stream_open,
        stream_frame: echo_stream_frame,
        stream_grant: echo_stream_grant,
        destroy: echo_destroy,
        update_grants: None,
    };

    #[tokio::test]
    async fn dependents_of_a_rejected_plugin_fail_with_an_unsatisfied_dependency() {
        let app = App::new();
        // b 缺目标被拒绝；a 硬依赖 b；c 无关
        app.write_native("b", "test.b", "1.0.0", "", FAKE_TARGET);
        app.write_contract_only(
            "a",
            "test.a",
            "1.0.0",
            "[dependencies]\n\"test.b\" = \"^1\"",
        );
        app.write_contract_only("c", "test.c", "1.0.0", "");
        app.write_profile(
            "\"test.a\" = { version = \"^1\" }\n\"test.c\" = { version = \"^1\" }",
            "",
        );
        let kernel = app.boot().build().unwrap();
        kernel.start().await.unwrap();
        // b 在目录里存在，所以 a 能解析、b 作为 a 的硬依赖被引入；随后 b 因缺目标被拒绝、不进入依赖图，
        // a 在启动第一阶段因“硬依赖不在应用中”失败（不是 blocked_by 跳过）
        assert_eq!(status_of(&kernel, "test.b").state, PluginState::Failed);
        assert_eq!(status_of(&kernel, "test.a").state, PluginState::Failed);
        let reason = reason_of(&kernel, "test.a");
        assert!(
            reason.contains("硬依赖") && reason.contains("test.b"),
            "{reason}"
        );
        assert_eq!(status_of(&kernel, "test.c").state, PluginState::Active);
        kernel.shutdown().await;
    }

    // ---------------- 静态插件 ----------------

    unsafe extern "C" fn failing_create(_host: *const ZHostApi, _out: *mut ZInstance) -> u32 {
        status::INTERNAL
    }

    /// `create` 总是失败的静态插件：启动时一定 `Failed`，所以“启动后是 Failed 还是 Active”
    /// 能区分出被选中的是静态插件还是同名的目录插件。
    fn static_plugin(manifest: String) -> &'static StaticPlugin {
        Box::leak(Box::new(StaticPlugin {
            manifest: Box::leak(manifest.into_boxed_str()),
            entry: ZPluginEntry {
                size: std::mem::size_of::<ZPluginEntry>(),
                abi_major: ABI_MAJOR,
                abi_minor: ABI_MINOR,
                _pad: 0,
                create: failing_create,
            },
        }))
    }

    #[tokio::test]
    async fn static_plugin_wins_over_a_directory_plugin_with_the_same_version() {
        let app = App::new();
        // 目录里同名同版本的包没有代码，如果它胜出，启动后会是 Active
        app.write_contract_only("a", "test.a", "1.0.0", "");
        app.write_profile("\"test.a\" = { version = \"^1\" }", "");
        let plugin = static_plugin(manifest_toml("test.a", "1.0.0", ""));
        let kernel = app.boot().static_plugin(plugin).build().unwrap();
        assert_eq!(kernel.status().len(), 1);
        kernel.start().await.unwrap();
        assert_eq!(
            status_of(&kernel, "test.a").state,
            PluginState::Failed,
            "静态插件应当胜出（它的 create 总是失败）"
        );
        assert!(reason_of(&kernel, "test.a").contains("create"));
        kernel.shutdown().await;
    }

    #[tokio::test]
    async fn higher_version_directory_plugin_beats_the_static_plugin() {
        let app = App::new();
        app.write_contract_only("a", "test.a", "1.1.0", "");
        app.write_profile("\"test.a\" = { version = \"^1\" }", "");
        let plugin = static_plugin(manifest_toml("test.a", "1.0.0", ""));
        let kernel = app.boot().static_plugin(plugin).build().unwrap();
        kernel.start().await.unwrap();
        assert_eq!(status_of(&kernel, "test.a").state, PluginState::Active);
        kernel.shutdown().await;
    }

    #[tokio::test]
    async fn static_plugin_is_only_started_when_requested() {
        let app = App::new();
        app.write_profile("", "");
        let plugin = static_plugin(manifest_toml("test.a", "1.0.0", ""));
        let kernel = app.boot().static_plugin(plugin).build().unwrap();
        assert!(kernel.status().is_empty(), "{:?}", kernel.status());
    }

    #[test]
    fn static_plugin_with_invalid_manifest_is_rejected_with_a_placeholder_name() {
        let app = App::new();
        app.write_profile("", "");
        let plugin = static_plugin("schema = = 1".to_string());
        let kernel = app.boot().static_plugin(plugin).build().unwrap();
        let status = &kernel.status()[0];
        assert_eq!(status.state, PluginState::Failed);
        assert!(status.name.contains("静态插件"), "{status:?}");
    }

    // ---------------- 其他 ----------------

    #[test]
    fn config_table_is_serialized_to_toml_text() {
        let mut table = toml::Table::new();
        table.insert("max_turns".into(), toml::Value::Integer(32));
        let plugin = ResolvedPlugin {
            root: None,
            manifest: Manifest::parse(&manifest_toml("test.a", "1.0.0", ""), "t").unwrap(),
            config: Some(table),
            loader_override: None,
            explicit: true,
        };
        let bytes = config_bytes(&plugin).unwrap();
        let parsed: toml::Table = toml::from_str(std::str::from_utf8(&bytes).unwrap()).unwrap();
        assert_eq!(parsed["max_turns"].as_integer(), Some(32));

        let plugin = ResolvedPlugin {
            config: None,
            ..plugin
        };
        assert!(config_bytes(&plugin).unwrap().is_empty());
    }

    #[tokio::test]
    async fn into_builder_lets_the_caller_add_more_plugins() {
        let app = App::new();
        app.write_contract_only("a", "test.a", "1.0.0", "");
        app.write_profile("\"test.a\" = { version = \"^1\" }", "");
        let extra = Manifest::parse(&manifest_toml("test.extra", "1.0.0", ""), "t")
            .map(|mut m| {
                m.runtime.loader = LoaderKind::ContractOnly;
                m
            })
            .unwrap();
        let kernel = app
            .boot()
            .into_builder()
            .unwrap()
            .plugin(PluginSpec::contract_only(extra))
            .build()
            .unwrap();
        kernel.start().await.unwrap();
        assert_eq!(status_of(&kernel, "test.a").state, PluginState::Active);
        assert_eq!(status_of(&kernel, "test.extra").state, PluginState::Active);
        kernel.shutdown().await;
    }

    // ---------------- 契约指纹校验 ----------------

    const FINGERPRINT: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    /// 在 `init` 里带着指纹与类型树注册 `test.echo/echo@1.0.0` 的提供者。
    fn contract_provider() -> PluginSpec {
        let manifest = Manifest::parse(
            &manifest_toml(
                "test.echo",
                "1.0.0",
                "[[provides]]\ninterface = \"test.echo/echo@1.0.0\"",
            ),
            "t.toml",
        )
        .unwrap();
        let hook: InitHook = std::sync::Arc::new(|host| {
            host.register(
                "test.echo/echo@1.0.0",
                &[
                    ("zpf.fingerprint", FINGERPRINT),
                    ("zpf.contract-tree", "{\"types\":[]}"),
                ],
            )
            .map(|_| ())
        });
        let factory = MockFactory::new(MockInstance::new("test.echo")).with_init(hook);
        PluginSpec::new(manifest, std::sync::Arc::new(factory))
    }

    #[tokio::test]
    async fn boot_contracts_are_consulted_when_a_provider_registers() {
        for verdict in [
            ContractVerdict::Identical,
            ContractVerdict::MinorCompatible,
            ContractVerdict::Unknown,
        ] {
            let app = App::new();
            app.write_profile("", "");
            let contracts = FakeContracts::new(verdict.clone());
            let kernel = app
                .boot()
                .contracts(contracts.clone())
                .into_builder()
                .unwrap()
                .plugin(contract_provider())
                .build()
                .unwrap();
            kernel.start().await.unwrap();
            assert_eq!(
                status_of(&kernel, "test.echo").state,
                PluginState::Active,
                "{verdict:?}: {:?}",
                kernel.status()
            );
            {
                let calls = contracts.calls.lock().unwrap();
                assert_eq!(calls.len(), 1, "{verdict:?}");
                assert_eq!(calls[0].0.to_string(), "test.echo/echo@1.0.0");
                assert_eq!(calls[0].1.fingerprint, FINGERPRINT);
                assert_eq!(calls[0].1.tree_json.as_deref(), Some("{\"types\":[]}"));
            }
            let entries = kernel.registry().list();
            assert_eq!(entries.len(), 1, "{verdict:?}");
            assert!(
                entries[0].attrs.keys().all(|k| k == "zpf.provider"),
                "契约属性不应进入注册表: {:?}",
                entries[0].attrs
            );
            kernel.shutdown().await;
        }
    }

    #[tokio::test]
    async fn boot_incompatible_provider_fails_without_leaving_a_registration() {
        let app = App::new();
        app.write_profile("", "");
        let contracts = FakeContracts::new(ContractVerdict::Incompatible("字段 `x` 被删除".into()));
        let kernel = app
            .boot()
            .contracts(contracts.clone())
            .into_builder()
            .unwrap()
            .plugin(contract_provider())
            .build()
            .unwrap();
        kernel.start().await.unwrap();
        let status = status_of(&kernel, "test.echo");
        assert_eq!(status.state, PluginState::Failed);
        let reason = status.reason.unwrap();
        assert!(reason.contains("Incompatible"), "{reason}");
        assert!(reason.contains("test.echo/echo@1.0.0"), "{reason}");
        assert!(reason.contains(FINGERPRINT), "{reason}");
        assert!(reason.contains("字段 `x` 被删除"), "{reason}");
        assert!(kernel.registry().list().is_empty());
        assert_eq!(kernel.registry().pending_count(), 0, "不留下半成品注册");
        kernel.shutdown().await;
    }

    #[tokio::test]
    async fn boot_without_contracts_does_not_check() {
        let app = App::new();
        app.write_profile("", "");
        let kernel = app
            .boot()
            .into_builder()
            .unwrap()
            .plugin(contract_provider())
            .build()
            .unwrap();
        kernel.start().await.unwrap();
        assert_eq!(status_of(&kernel, "test.echo").state, PluginState::Active);
        kernel.shutdown().await;
    }

    fn proc_loader_spec() -> (PluginSpec, Arc<NativeLoaderFactory>) {
        let loader = Arc::new(NativeLoaderFactory {
            kind: "proc",
            ctrl: Some(Arc::new(LoaderCtrl {
                path: Mutex::new(None),
                permissions: Mutex::new(None),
                options: Mutex::new(None),
                idle: true,
            })),
            host: Mutex::new(None),
        });
        let extra = "[[provides]]\ninterface = \"zpf.kernel/loader@1.0.0\"\n\
                     attributes = { kind = \"proc\" }\n";
        let manifest =
            Manifest::parse(&manifest_toml("test.proc-loader", "1.0.0", extra), "t.toml").unwrap();
        (PluginSpec::new(manifest, loader.clone()), loader)
    }

    #[tokio::test]
    async fn native_plugin_overridden_to_proc_resolves_target_artifact() {
        let app = App::new();
        let target_line = format!("\"{HOST_TARGET}\" = \"artifacts/libguest.so\"");
        app.write_native("guest", "test.guest", "1.0.0", "", &target_line);
        let artifact = app.plugins_dir().join("guest/artifacts/libguest.so");
        fs::create_dir_all(artifact.parent().unwrap()).unwrap();
        fs::write(&artifact, b"stub").unwrap();
        app.write_profile(
            "\"test.guest\" = { version = \"^1\", loader_override = \"proc\" }",
            "",
        );

        let (loader_spec, loader) = proc_loader_spec();
        let kernel = app
            .boot()
            .into_builder()
            .unwrap()
            .plugin(loader_spec)
            .build()
            .unwrap();
        kernel.start().await.unwrap();
        let loaded_path = loader
            .ctrl
            .as_ref()
            .unwrap()
            .path
            .lock()
            .unwrap()
            .clone()
            .expect("proc load 应被调用");
        assert!(
            loaded_path.ends_with("artifacts/libguest.so"),
            "proc 加载器应收到目标动态库绝对路径: {loaded_path}"
        );
        assert!(Path::new(&loaded_path).is_absolute());
        assert_eq!(status_of(&kernel, "test.guest").state, PluginState::Active);
        kernel.shutdown().await;
    }

    #[tokio::test]
    async fn proc_manifest_with_explicit_entry_prefers_entry() {
        let app = App::new();
        let root = app.plugins_dir().join("guest");
        fs::create_dir_all(root.join("artifacts")).unwrap();
        let text = manifest_toml(
            "test.guest",
            "1.0.0",
            "entry = \"artifacts/explicit.so\"\n\
             [runtime.native.targets]\n\
             \"other-unknown-none\" = \"artifacts/ignored.so\"\n",
        )
        .replace("loader = \"native\"", "loader = \"proc\"");
        fs::write(root.join("zpf.toml"), text).unwrap();
        fs::write(root.join("artifacts/explicit.so"), b"stub").unwrap();
        app.write_profile("\"test.guest\" = { version = \"^1\" }", "");

        let (loader_spec, loader) = proc_loader_spec();
        let kernel = app
            .boot()
            .into_builder()
            .unwrap()
            .plugin(loader_spec)
            .build()
            .unwrap();
        kernel.start().await.unwrap();
        let loaded_path = loader
            .ctrl
            .as_ref()
            .unwrap()
            .path
            .lock()
            .unwrap()
            .clone()
            .expect("proc load 应被调用");
        assert!(
            loaded_path.ends_with("artifacts/explicit.so"),
            "显式 entry 应优先于 targets: {loaded_path}"
        );
        assert_eq!(status_of(&kernel, "test.guest").state, PluginState::Active);
        kernel.shutdown().await;
    }

    #[test]
    fn proc_override_without_entry_or_host_target_fails_cleanly() {
        let app = App::new();
        app.write_native("guest", "test.guest", "1.0.0", "", FAKE_TARGET);
        app.write_profile(
            "\"test.guest\" = { version = \"^1\", loader_override = \"proc\" }",
            "",
        );
        let kernel = app.boot().build().unwrap();
        assert_eq!(status_of(&kernel, "test.guest").state, PluginState::Failed);
        let reason = reason_of(&kernel, "test.guest");
        assert!(
            reason.contains(HOST_TARGET) && reason.contains("fake-unknown-none"),
            "应说明不支持当前目标并列出可用目标: {reason}"
        );
    }
}
