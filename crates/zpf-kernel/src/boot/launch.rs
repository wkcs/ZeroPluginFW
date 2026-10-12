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
//!   产物路径不合法、动态库无法装入或 ABI 不兼容、配置无法序列化、使用了 M1 不支持的 `loader_override`。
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

use super::dynamic::{artifact_path, DynamicFactory};
use super::HOST_TARGET;
use crate::contract::ContractRegistry;
use crate::error::ConfigError;
use crate::kernel::{Kernel, KernelBuilder, KernelConfig, KernelError, PluginSpec};
use crate::manifest::{LoaderKind, Manifest};
use crate::profile::{AppProfile, KernelSection, PluginRequest};
use crate::resolve::{resolve, ResolvedPlugin};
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
#[derive(Default)]
pub struct Boot {
    statics: Vec<&'static StaticPlugin>,
    profile: Option<PathBuf>,
    contracts: Option<Arc<dyn ContractRegistry>>,
}

impl Boot {
    pub fn new() -> Self {
        Self::default()
    }

    /// 登记一个静态链接的插件（`#[zpf_plugin]` 生成的 `PLUGIN`）。
    ///
    /// 静态插件和目录里的插件一样，只有应用配置的 `[plugins]` 请求到（或被依赖）时才会启动。
    /// 名称、版本、发布者都相同时静态插件优先于目录里的插件；版本更高的目录插件仍然胜出（`resolve` 选最高版本）。
    pub fn static_plugin(mut self, plugin: &'static StaticPlugin) -> Self {
        self.statics.push(plugin);
        self
    }

    /// 应用配置文件的路径。相对路径按当前工作目录解析；
    /// 配置里 `dir:` 来源和插件产物的相对路径都以配置文件所在目录为基准。
    pub fn profile(mut self, path: impl Into<PathBuf>) -> Self {
        self.profile = Some(path.into());
        self
    }

    /// 设置注册时校验契约指纹用的 [`ContractRegistry`]；不设置时不校验（见 [`crate::contract::NoContracts`]）。
    pub fn contracts(mut self, contracts: Arc<dyn ContractRegistry>) -> Self {
        self.contracts = Some(contracts);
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
        let text =
            std::fs::read_to_string(profile_path).map_err(|source| BootError::ProfileRead {
                path: profile_path.to_path_buf(),
                source,
            })?;
        let profile = AppProfile::parse(&text, &file)?;
        let config = kernel_config(&profile.kernel, &file)?;
        if let Some(lockfile) = &profile.kernel.lockfile {
            tracing::warn!("M1 忽略 [kernel] lockfile = `{lockfile}`（锁文件在 M4 实现）");
        }
        let requests = profile.plugin_requests(&file)?;

        let base = profile_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));

        let mut builder = Kernel::builder().config(config);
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
            match plugin_spec(&plugin, &static_plugins) {
                Ok(spec) => builder = builder.plugin(spec),
                Err(reason) => builder = builder.reject(name, reason),
            }
        }
        Ok(builder)
    }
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
    Ok(KernelConfig {
        drain_timeout: section.drain_timeout,
        limits: StreamLimits {
            initial_credit: section.stream_initial_credit,
            max_frame_size,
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
fn plugin_spec(
    plugin: &ResolvedPlugin,
    static_plugins: &[&'static StaticPlugin],
) -> Result<PluginSpec, String> {
    let identity = plugin.manifest.identity();
    let context = |why: String| format!("装入插件 {identity} 失败: {why}");

    if let Some(loader) = &plugin.loader_override {
        return Err(context(format!(
            "M1 不支持 loader_override = \"{loader}\"（进程外加载器在 M3）"
        )));
    }
    let config = config_bytes(plugin).map_err(context)?;

    let spec = match &plugin.root {
        // 静态插件：入口就在可执行文件里，不读目录
        None => {
            let static_plugin = static_plugins
                .iter()
                .find(|s| is_same_plugin(s, &plugin.manifest))
                .ok_or_else(|| context("内部错误: 找不到对应的静态插件".into()))?;
            PluginSpec::static_native(static_plugin).map_err(|e| context(e.to_string()))?
        }
        Some(root) => match plugin.manifest.runtime.loader {
            LoaderKind::Native => {
                // I-1：缺目标三元组在引导校验阶段就拒绝，而不是等到加载时
                let relative = plugin
                    .manifest
                    .native_artifact(HOST_TARGET)
                    .map_err(|e| context(e.to_string()))?;
                let path = artifact_path(root, relative).map_err(|e| context(e.to_string()))?;
                let factory = DynamicFactory::load(&path).map_err(|e| context(e.to_string()))?;
                PluginSpec::new(plugin.manifest.clone(), factory.into_factory())
            }
            // 没有代码的包，以及 M1 尚无加载器的 wasm/js/proc：交给内核按它的规则处理
            _ => PluginSpec::contract_only(plugin.manifest.clone()),
        },
    };
    Ok(spec.with_config(config))
}

fn is_same_plugin(plugin: &StaticPlugin, manifest: &Manifest) -> bool {
    // 清单文本在构造候选时已经解析成功过，这里再解析一次只为比较身份
    Manifest::parse(plugin.manifest, "<静态插件清单>").is_ok_and(|m| {
        m.plugin.name == manifest.plugin.name
            && m.plugin.version == manifest.plugin.version
            && m.plugin.publisher == manifest.plugin.publisher
    })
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

#[cfg(test)]
mod tests {
    use std::fs;

    use zpf_abi::{status, ZHostApi, ZInstance, ZPluginEntry, ABI_MAJOR, ABI_MINOR};

    use super::*;
    use crate::contract::ContractVerdict;
    use crate::state::PluginState;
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

    #[test]
    fn loader_override_is_rejected_explicitly() {
        let app = App::new();
        app.write_contract_only("a", "test.a", "1.0.0", "");
        app.write_profile(
            "\"test.a\" = { version = \"^1\", loader_override = \"proc\" }",
            "",
        );
        let kernel = app.boot().build().unwrap();
        assert_eq!(status_of(&kernel, "test.a").state, PluginState::Failed);
        assert!(reason_of(&kernel, "test.a").contains("loader_override"));
    }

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
}
