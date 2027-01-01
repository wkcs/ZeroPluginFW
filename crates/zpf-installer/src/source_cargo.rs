//! `cargo:` / `cargo+<registry>:` 来源安装器：Sparse Index 解析、预编译制品优先与受控源码构建门禁。

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use semver::{Version, VersionReq};
use tokio::io::AsyncReadExt;
use zpf_kernel::boot::HOST_TARGET;
use zpf_kernel::ids::PluginOrigin;
use zpf_kernel::manifest::LoaderKind;
use zpf_kernel::manifest_loader::{load_manifest_from_dir, LoadedManifest, ManifestLoadOptions};
use zpf_kernel::security::{SecurityMode, SecurityPolicy, TrustLevel};
use zpf_pack::TrustStore;

use crate::archive::{unpack_tar_gz_safe, verify_sha256_hex, ArchiveLimits};
use crate::error::{InstallError, Result};
use crate::http::{parse_and_validate_http_url, HttpClient};
use crate::verify_zpk_with_policy;

/// 源码构建子进程超时上限（600 秒）。
const CARGO_BUILD_TIMEOUT: Duration = Duration::from_secs(600);
/// 源码构建子进程 stderr 缓冲上限（64 KiB），防止异常输出导致 OOM。
const MAX_CARGO_STDERR_BYTES: usize = 64 * 1024;
/// 源码目录内禁止携带的 Cargo 配置文件（避免篡改 `rustc-wrapper` 或 registry）。
const FORBIDDEN_CARGO_CONFIGS: &[&str] = &[".cargo/config", ".cargo/config.toml"];

/// 单个 Cargo Registry 的 Sparse Index 与 `.crate` 下载端点配置。
#[derive(Debug, Clone)]
pub struct CargoRegistryEndpoints {
    pub index_base: String,
    pub dl_base: String,
}

/// `cargo:` 来源安装配置。
#[derive(Debug, Clone)]
pub struct CargoSourceConfig {
    pub default_registry: CargoRegistryEndpoints,
    pub named_registries: BTreeMap<String, CargoRegistryEndpoints>,
    pub host_target: String,
    pub allow_local_build_exec: bool,
}

impl Default for CargoSourceConfig {
    fn default() -> Self {
        Self {
            default_registry: CargoRegistryEndpoints {
                index_base: "https://index.crates.io".into(),
                dl_base: "https://static.crates.io/crates".into(),
            },
            named_registries: BTreeMap::new(),
            host_target: HOST_TARGET.to_string(),
            allow_local_build_exec: true,
        }
    }
}

impl CargoSourceConfig {
    /// 仅为本次请求的别名补齐宿主配置。预检与下载共用快照，避免重复读取环境变量。
    pub(crate) fn for_registry(&self, alias: Option<&str>) -> Result<Cow<'_, Self>> {
        let Some(alias) = alias else {
            return Ok(Cow::Borrowed(self));
        };
        if self.named_registries.contains_key(alias) {
            return Ok(Cow::Borrowed(self));
        }
        // 仅接受可无歧义地映射到大写环境变量的别名，禁止折叠大小写或混用连字符与下划线。
        if alias.is_empty()
            || !alias
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err(InstallError::NotFound(format!(
                "未配置 Cargo registry 别名 `{alias}`，环境变量方式仅支持小写英文字母、数字和下划线"
            )));
        }
        let prefix = format!("ZPF_CARGO_REGISTRIES_{}", alias.to_ascii_uppercase());
        let endpoint = |suffix: &str| -> Result<String> {
            let key = format!("{prefix}_{suffix}");
            let raw = std::env::var(&key).map_err(|err| match err {
                std::env::VarError::NotPresent => InstallError::NotFound(format!(
                    "未配置 Cargo registry 别名 `{alias}` 所需的环境变量 `{key}`"
                )),
                std::env::VarError::NotUnicode(_) => {
                    InstallError::InvalidSpec(format!("`{key}` 必须是有效的 UTF-8"))
                }
            })?;
            // 不回显环境变量原文，避免误填的凭据进入报错和日志。
            if !parse_and_validate_http_url(&raw, false).is_ok_and(|url| url.scheme == "https") {
                return Err(InstallError::InvalidSpec(format!(
                    "`{key}` 必须是有效的 HTTPS 基础地址，不能携带凭据、查询参数或片段"
                )));
            }
            Ok(raw)
        };
        let endpoints = CargoRegistryEndpoints {
            index_base: endpoint("INDEX_BASE")?,
            dl_base: endpoint("DL_BASE")?,
        };
        let mut cfg = self.clone();
        cfg.named_registries.insert(alias.to_owned(), endpoints);
        Ok(Cow::Owned(cfg))
    }
}

/// Cargo 源码目录的编译期代码执行风险扫描结果。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CargoBuildRisk {
    pub has_build_rs: bool,
    pub has_custom_build_field: bool,
    pub has_proc_macro: bool,
    pub has_build_dependencies: bool,
    pub has_manifest_error: bool,
}

impl CargoBuildRisk {
    pub fn reasons(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.has_build_rs {
            out.push("存在 build.rs 编译期脚本".into());
        }
        if self.has_custom_build_field {
            out.push("Cargo.toml 声明了 [package].build".into());
        }
        if self.has_proc_macro {
            out.push("crate 自身为 proc-macro 过程宏".into());
        }
        if self.has_build_dependencies {
            out.push("Cargo.toml 声明了非空 [build-dependencies]".into());
        }
        if self.has_manifest_error {
            out.push("无法读取或解析 Cargo.toml（按存在构建期风险 fail-closed 处理）".into());
        }
        out
    }
}

/// Cargo 来源拉取并暂存后的结果元数据。
#[derive(Debug, Clone)]
pub struct CargoFetched {
    pub version: String,
    pub resolved_url: String,
    pub cksum: String,
    pub used_prebuilt: bool,
    pub verified_publisher: Option<String>,
    pub manifest: LoadedManifest,
}

/// 复用 `zpf_kernel::ids::PluginOrigin::parse` 严格校验仓库别名和 Cargo crate 名（前置拦截空串与首尾空白）。
fn validate_cargo_origin(registry_alias: Option<&str>, crate_name: &str) -> Result<()> {
    if crate_name.is_empty() {
        return Err(InstallError::InvalidSpec("Cargo crate 名不能为空".into()));
    }
    if crate_name.trim() != crate_name {
        return Err(InstallError::InvalidSpec(format!(
            "Cargo crate 名不能包含首尾空白: `{crate_name:?}`"
        )));
    }
    let origin = match registry_alias {
        Some(alias) => format!("cargo+{alias}:{crate_name}"),
        None => format!("cargo:{crate_name}"),
    };
    PluginOrigin::parse(&origin)
        .map(|_| ())
        .map_err(InstallError::InvalidSpec)
}

/// 校验 `{target}` 占位符值：非空、不为 `.`、不含 `..` 且不含 `/`、`\`、`?`、`#`、空白或控制字符。
fn validate_host_target(target: &str) -> Result<()> {
    if target.is_empty()
        || target == "."
        || target.contains("..")
        || target.chars().any(|c| {
            c.is_whitespace() || c.is_control() || matches!(c, '/' | '\\' | '?' | '#')
        })
    {
        return Err(InstallError::InvalidSpec(format!(
            "无效的 host_target: `{target:?}`"
        )));
    }
    Ok(())
}

/// 按 Cargo Sparse Index 规范计算 crate 索引相对路径（全小写，按 Unicode 字符切分避免多字节 panic）。
pub fn sparse_index_rel_path(crate_name: &str) -> String {
    let lower = crate_name.to_ascii_lowercase();
    let chars: Vec<char> = lower.chars().collect();
    match chars.len() {
        0 => String::new(),
        1 => format!("1/{lower}"),
        2 => format!("2/{lower}"),
        3 => {
            let p1: String = chars[..1].iter().collect();
            format!("3/{p1}/{lower}")
        }
        _ => {
            let p1: String = chars[..2].iter().collect();
            let p2: String = chars[2..4].iter().collect();
            format!("{p1}/{p2}/{lower}")
        }
    }
}

/// 扫描 Cargo 源码目录是否存在编译期任意代码执行风险。
///
/// 若 `Cargo.toml` 无法读取或解析失败，按 fail-closed 原则置位 `has_manifest_error`；
/// 同时识别 `[lib].proc-macro` 与 `[lib].proc_macro` 别名及非空 `[build-dependencies]`。
pub fn inspect_cargo_build_risk(crate_dir: &Path) -> CargoBuildRisk {
    let (has_build_rs, build_rs_err) = match fs::symlink_metadata(crate_dir.join("build.rs")) {
        Ok(_) => (true, false),
        Err(e) if e.kind() == ErrorKind::NotFound => (false, false),
        Err(_) => (false, true),
    };
    let mut risk = CargoBuildRisk {
        has_build_rs,
        has_manifest_error: build_rs_err,
        ..Default::default()
    };
    let raw = match fs::read_to_string(crate_dir.join("Cargo.toml")) {
        Ok(s) => s,
        Err(_) => {
            risk.has_manifest_error = true;
            return risk;
        }
    };
    let val = match toml::from_str::<toml::Value>(&raw) {
        Ok(v) => v,
        Err(_) => {
            risk.has_manifest_error = true;
            return risk;
        }
    };
    if let Some(pkg) = val.get("package").and_then(toml::Value::as_table) {
        if let Some(build) = pkg.get("build") {
            risk.has_custom_build_field = build.as_bool() != Some(false);
        }
    }
    if let Some(lib) = val.get("lib").and_then(toml::Value::as_table) {
        if lib
            .get("proc-macro")
            .or_else(|| lib.get("proc_macro"))
            .and_then(toml::Value::as_bool)
            == Some(true)
        {
            risk.has_proc_macro = true;
        }
    }
    if let Some(build_deps) = val
        .get("build-dependencies")
        .and_then(toml::Value::as_table)
    {
        if !build_deps.is_empty() {
            risk.has_build_dependencies = true;
        }
    }
    risk
}

/// 将相对入口路径安全校验并规范化为纯 `Normal` 分量（拒绝空路径、绝对路径、`..` 与前缀）。
fn parse_safe_relative_path(raw: &str) -> Result<PathBuf> {
    if raw.is_empty() || raw.starts_with('/') || raw.starts_with('\\') {
        return Err(InstallError::UnsafeArchive(format!(
            "构建产物入口路径非法: `{raw}`"
        )));
    }
    let mut out = PathBuf::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(seg) => out.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(InstallError::UnsafeArchive(format!(
                    "构建产物入口路径包含非法组件: `{raw}`"
                )));
            }
        }
    }
    if out.as_os_str().is_empty() {
        return Err(InstallError::UnsafeArchive(format!(
            "构建产物入口路径为空: `{raw}`"
        )));
    }
    Ok(out)
}

/// 在 `run_cargo_build` 与 `copy_dir_safe` 后，补拷被 `copy_dir_safe` 跳过的 `target/` 下构建产物。
///
/// 逐级校验源路径与目标路径各分量不含符号链接；若入口产物缺失，fail-closed 返回 `InstallError::NotFound`。
fn copy_built_artifact_to_staging(
    src_root: &Path,
    staging_dir: &Path,
    meta_manifest: &LoadedManifest,
    host_target: &str,
) -> Result<()> {
    let runtime = &meta_manifest.manifest.runtime;
    let rel_raw = match runtime.entry.as_deref() {
        Some(entry) => Some(entry),
        None if runtime.loader == LoaderKind::Native => {
            runtime.native.targets.get(host_target).map(String::as_str)
        }
        None => None,
    };
    let Some(rel_raw) = rel_raw else {
        return Ok(());
    };
    let rel = parse_safe_relative_path(rel_raw)?;

    // 逐级检查源目录分量不含符号链接，且最终入口必须为常规文件
    let mut cur_src = src_root.to_path_buf();
    let components: Vec<_> = rel.components().collect();
    for (idx, comp) in components.iter().enumerate() {
        cur_src.push(comp);
        let meta = match fs::symlink_metadata(&cur_src) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Err(InstallError::NotFound(format!(
                    "源码构建完成后未找到入口产物 `{rel_raw}`"
                )));
            }
            Err(e) => return Err(InstallError::io(&cur_src, e)),
        };
        if meta.file_type().is_symlink() {
            return Err(InstallError::UnsafeArchive(format!(
                "构建产物路径包含符号链接，已拒绝拷贝: `{}`",
                cur_src.display()
            )));
        }
        if idx + 1 == components.len() && !meta.is_file() {
            return Err(InstallError::UnsafeArchive(format!(
                "构建产物入口不是常规文件: `{}`",
                cur_src.display()
            )));
        }
    }

    // 逐级在 staging_dir 建目录并检查无符号链接后拷贝
    let mut cur_dst = staging_dir.to_path_buf();
    for comp in &components[..components.len() - 1] {
        cur_dst.push(comp);
        match fs::symlink_metadata(&cur_dst) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(InstallError::UnsafeArchive(format!(
                    "暂存目录包含符号链接，已拒绝写入产物: `{}`",
                    cur_dst.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {
                fs::create_dir(&cur_dst).map_err(|err| InstallError::io(&cur_dst, err))?;
            }
            Err(e) => return Err(InstallError::io(&cur_dst, e)),
        }
    }
    cur_dst.push(components[components.len() - 1]);
    if let Ok(m) = fs::symlink_metadata(&cur_dst) {
        if m.file_type().is_symlink() {
            return Err(InstallError::UnsafeArchive(format!(
                "暂存产物目标为符号链接，已拒绝覆盖: `{}`",
                cur_dst.display()
            )));
        }
    }
    fs::copy(&cur_src, &cur_dst).map_err(|e| InstallError::io(&cur_dst, e))?;
    Ok(())
}

/// 检查单个目录是否包含 `.cargo` 符号链接或 `.cargo/config(.toml)`，非 `NotFound` 错误按 fail-closed 拒绝。
fn check_no_forbidden_cargo_in_dir(dir: &Path) -> Result<()> {
    let cargo_dir = dir.join(".cargo");
    match fs::symlink_metadata(&cargo_dir) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(InstallError::io(&cargo_dir, e)),
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(InstallError::UnsafeArchive(format!(
                    "Cargo 目录 `{}` 为符号链接，已拒绝源码构建",
                    cargo_dir.display()
                )));
            }
        }
    }
    for rel in FORBIDDEN_CARGO_CONFIGS {
        let cfg_path = dir.join(rel);
        match fs::symlink_metadata(&cfg_path) {
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(InstallError::io(&cfg_path, e)),
            Ok(_) => {
                return Err(InstallError::UnsafeArchive(format!(
                    "Cargo 源码目录或祖先目录包含禁止的配置文件 `{}`，已拒绝源码构建",
                    cfg_path.display()
                )));
            }
        }
    }
    Ok(())
}

/// 校验闭区间 `[crate_dir, boundary]` 内的目录均不含 `.cargo` 软链或 `config(.toml)`。
fn reject_forbidden_cargo_configs_with_boundary(crate_dir: &Path, boundary: &Path) -> Result<()> {
    check_no_forbidden_cargo_in_dir(crate_dir)?;

    let boundary_canon = fs::canonicalize(boundary).unwrap_or_else(|_| boundary.to_path_buf());
    let crate_canon = fs::canonicalize(crate_dir).unwrap_or_else(|_| crate_dir.to_path_buf());
    if crate_canon.starts_with(&boundary_canon) {
        let mut cursor = crate_canon.parent();
        while let Some(ancestor) = cursor {
            if !ancestor.starts_with(&boundary_canon) {
                break;
            }
            check_no_forbidden_cargo_in_dir(ancestor)?;
            if ancestor == boundary_canon {
                break;
            }
            cursor = ancestor.parent();
        }
    }
    Ok(())
}

/// 使用 `symlink_metadata` 拒绝源码目录（及其至 `temp_dir` 闭区间边界内的祖先目录）存在 `.cargo` 软链或 `config(.toml)`。
fn reject_forbidden_cargo_configs(crate_dir: &Path) -> Result<()> {
    reject_forbidden_cargo_configs_with_boundary(crate_dir, &std::env::temp_dir())
}

fn select_index_version(ndjson: &str, req_raw: Option<&str>) -> Result<(Version, String)> {
    let req = match req_raw {
        Some(r) => VersionReq::parse(r)
            .map_err(|e| InstallError::InvalidSpec(format!("无效 Cargo 版本范围 `{r}`: {e}")))?,
        None => VersionReq::STAR,
    };
    let mut matched = Vec::new();
    for line in ndjson.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: serde_json::Value = serde_json::from_str(trimmed)
            .map_err(|e| InstallError::Manifest(format!("解析 Cargo Sparse Index 行失败: {e}")))?;
        if val.get("yanked").and_then(serde_json::Value::as_bool) == Some(true) {
            continue;
        }
        let Some(vers_str) = val.get("vers").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let Ok(ver) = Version::parse(vers_str) else {
            continue;
        };
        if !req.matches(&ver) {
            continue;
        }
        let cksum = val
            .get("cksum")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                InstallError::IntegrityMismatch(format!(
                    "Cargo Sparse Index 版本 {ver} 缺少必需的 cksum 校验和"
                ))
            })?;
        matched.push((ver, cksum.to_string()));
    }
    matched.sort_by(|a, b| a.0.cmp(&b.0));
    matched
        .pop()
        .ok_or_else(|| InstallError::NotFound(format!("Sparse Index 中未找到匹配 `{req}` 的版本")))
}

async fn run_cargo_build(crate_dir: &Path, loader: LoaderKind) -> Result<()> {
    reject_forbidden_cargo_configs(crate_dir)?;

    let mut cmd = tokio::process::Command::new("cargo");
    cmd.args(["build", "--release", "--locked"]);
    if loader == LoaderKind::Wasm {
        cmd.args(["--target", "wasm32-wasip2"]);
    }
    cmd.current_dir(crate_dir)
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("CARGO_BUILD_RUSTC_WRAPPER")
        .env_remove("CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    {
        // 避免 Windows 无控制台 GUI 进程拉起子进程时弹出黑色命令行窗口
        cmd.creation_flags(0x0800_0000);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| InstallError::ProcessFailed(format!("拉起 cargo build 失败: {e}")))?;
    let mut stderr = child.stderr.take();
    let mut stderr_buf = Vec::new();

    let wait_res = tokio::time::timeout(CARGO_BUILD_TIMEOUT, async {
        let read_fut = async {
            if let Some(ref mut se) = stderr {
                let mut limited = se.take(MAX_CARGO_STDERR_BYTES as u64);
                let _ = limited.read_to_end(&mut stderr_buf).await;
                let mut sink = tokio::io::sink();
                let _ = tokio::io::copy(se, &mut sink).await;
            }
        };
        let (status_res, ()) = tokio::join!(child.wait(), read_fut);
        status_res
    })
    .await;

    let status = match wait_res {
        Ok(res) => res
            .map_err(|e| InstallError::ProcessFailed(format!("等待 cargo build 失败: {e}")))?,
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            return Err(InstallError::ProcessFailed(format!(
                "cargo build 执行超时（>{}s）",
                CARGO_BUILD_TIMEOUT.as_secs()
            )));
        }
    };

    if !status.success() {
        return Err(InstallError::ProcessFailed(format!(
            "cargo build 退出异常: {}",
            String::from_utf8_lossy(&stderr_buf).trim()
        )));
    }
    Ok(())
}

/// 通过 Sparse Index 拉取 Cargo 插件（预编译 `.zpk` 优先，其次在策略与用户确认允许下源码构建）。
#[allow(clippy::too_many_arguments)]
pub async fn fetch_and_stage_cargo(
    http: &dyn HttpClient,
    cfg: &CargoSourceConfig,
    policy: &SecurityPolicy,
    registry_alias: Option<&str>,
    crate_name: &str,
    version_req: Option<&str>,
    confirm_cargo_build: bool,
    staging_dir: &Path,
    manifest_opts: &ManifestLoadOptions,
    trust_store: Option<&TrustStore>,
) -> Result<CargoFetched> {
    validate_cargo_origin(registry_alias, crate_name)?;

    let cfg = cfg.for_registry(registry_alias)?;
    let endpoints = match registry_alias {
        Some(alias) => cfg
            .named_registries
            .get(alias)
            .ok_or_else(|| InstallError::NotFound(format!("未配置 Cargo registry 别名 `{alias}`")))?,
        None => &cfg.default_registry,
    };
    let validated_index_base = parse_and_validate_http_url(&endpoints.index_base, false)?.raw;
    let validated_dl_base = parse_and_validate_http_url(&endpoints.dl_base, false)?.raw;

    let index_url = format!(
        "{}/{}",
        validated_index_base.trim_end_matches('/'),
        sparse_index_rel_path(crate_name)
    );
    let index_bytes = http.get_bytes(&index_url, &[]).await?;
    let index_text = String::from_utf8(index_bytes)
        .map_err(|e| InstallError::Manifest(format!("Sparse Index 非 UTF-8: {e}")))?;
    let (ver, cksum) = select_index_version(&index_text, version_req)?;

    let dl_url = format!(
        "{}/{crate_name}/{crate_name}-{ver}.crate",
        validated_dl_base.trim_end_matches('/')
    );
    let crate_bytes = http.get_bytes(&dl_url, &[]).await?;
    verify_sha256_hex(&crate_bytes, &cksum)?;

    let src_tmp = tempfile::tempdir().map_err(|e| InstallError::io(staging_dir, e))?;
    unpack_tar_gz_safe(&crate_bytes, src_tmp.path(), 1, &ArchiveLimits::default())?;
    // 先校验清单，再判定 prebuilt_url 与源码构建风险
    let meta_manifest = load_manifest_from_dir(src_tmp.path(), manifest_opts)
        .map_err(|e| InstallError::Manifest(e.to_string()))?;

    // 优先级 1：存在 prebuilt_url 时直接下载预编译 .zpk（免本机 Rust 工具链）
    if let Some(tpl) = meta_manifest.prebuilt_url.as_deref() {
        if policy.mode == SecurityMode::Strict && trust_store.is_none() {
            return Err(InstallError::SecurityDenied(
                "strict 安全模式下预编译 .zpk 必须提供 TrustStore 进行信任校验".into(),
            ));
        }
        validate_host_target(&cfg.host_target)?;
        let raw_prebuilt_url = tpl
            .replace("{version}", &ver.to_string())
            .replace("{name}", crate_name)
            .replace("{target}", &cfg.host_target);
        let prebuilt_url = parse_and_validate_http_url(&raw_prebuilt_url, true)?.raw;
        let zpk_bytes = http.get_bytes(&prebuilt_url, &[]).await?;
        let verified = verify_zpk_with_policy(
            &zpk_bytes,
            staging_dir,
            policy,
            trust_store,
            "Cargo 预编译 .zpk",
        )?;
        let verified_publisher = if verified.effective_trust.is_some() {
            Some(verified.manifest.plugin.publisher)
        } else {
            None
        };
        let unpacked_manifest = match load_manifest_from_dir(staging_dir, manifest_opts) {
            Ok(m) => m,
            Err(e) => {
                let _ = fs::remove_dir_all(staging_dir);
                return Err(InstallError::Manifest(e.to_string()));
            }
        };
        if unpacked_manifest.manifest.plugin.version != ver {
            let actual = unpacked_manifest.manifest.plugin.version;
            let _ = fs::remove_dir_all(staging_dir);
            return Err(InstallError::IntegrityMismatch(format!(
                "预编译 .zpk 清单版本 ({actual}) 与 Sparse Index 版本 ({ver}) 不一致"
            )));
        }
        return Ok(CargoFetched {
            version: ver.to_string(),
            resolved_url: prebuilt_url,
            cksum,
            used_prebuilt: true,
            verified_publisher,
            manifest: unpacked_manifest,
        });
    }

    // 优先级 2/3：源码构建受 SecurityPolicy（源码构建开关 + 加载器策略）与 build.rs 风险确认双门禁约束
    policy
        .check_cargo_source_build_allowed()
        .map_err(|e| InstallError::SecurityDenied(e.to_string()))?;
    let canonical_origin = match registry_alias {
        Some(alias) => format!("cargo+{alias}:{crate_name}"),
        None => format!("cargo:{crate_name}"),
    };
    policy
        .check_loader_allowed(
            TrustLevel::Community,
            meta_manifest.manifest.runtime.loader,
            &canonical_origin,
        )
        .map_err(|e| InstallError::SecurityDenied(e.to_string()))?;
    let risk = inspect_cargo_build_risk(src_tmp.path());
    let reasons = risk.reasons();
    if !reasons.is_empty() && !confirm_cargo_build {
        return Err(InstallError::CargoBuildConfirmationRequired {
            crate_name: crate_name.to_string(),
            reasons,
        });
    }
    reject_forbidden_cargo_configs(src_tmp.path())?;
    if cfg.allow_local_build_exec {
        run_cargo_build(src_tmp.path(), meta_manifest.manifest.runtime.loader).await?;
    }
    crate::staging::copy_dir_safe(src_tmp.path(), staging_dir)?;
    if cfg.allow_local_build_exec {
        copy_built_artifact_to_staging(
            src_tmp.path(),
            staging_dir,
            &meta_manifest,
            &cfg.host_target,
        )?;
    }
    Ok(CargoFetched {
        version: ver.to_string(),
        resolved_url: dl_url,
        cksum,
        used_prebuilt: false,
        verified_publisher: None,
        manifest: meta_manifest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use ring::digest;
    use std::collections::HashMap;
    use std::fs;
    use std::sync::{Arc, Mutex};
    use tempfile::tempdir;
    use zpf_pack::{
        build_deterministic_zpk_bytes, sign_zpk_in_place, LocalKeySigner,
        TrustLevel as PackTrustLevel, TrustedPublisher, ROLE_PUBLISHER,
    };

    struct MockHttp {
        responses: HashMap<String, Vec<u8>>,
        requested: Arc<Mutex<Vec<String>>>,
    }

    impl MockHttp {
        fn new(responses: HashMap<String, Vec<u8>>) -> Self {
            Self {
                responses,
                requested: Arc::new(Mutex::new(Vec::new())),
            }
        }
    }

    #[async_trait]
    impl HttpClient for MockHttp {
        async fn get_bytes(&self, url: &str, _headers: &[(&str, &str)]) -> Result<Vec<u8>> {
            self.requested.lock().unwrap().push(url.to_string());
            self.responses
                .get(url)
                .cloned()
                .ok_or_else(|| InstallError::NotFound(url.to_string()))
        }
    }

    fn build_crate_tgz(crate_name: &str, ver: &str, files: &[(&str, &[u8])]) -> (Vec<u8>, String) {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut builder = tar::Builder::new(&mut gz);
            for (rel, content) in files {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_size(content.len() as u64);
                hdr.set_mode(0o644);
                hdr.set_cksum();
                let full = format!("{crate_name}-{ver}/{rel}");
                builder.append_data(&mut hdr, full, *content).unwrap();
            }
            builder.finish().unwrap();
        }
        let bytes = gz.finish().unwrap();
        let cksum = hex::encode(digest::digest(&digest::SHA256, &bytes).as_ref());
        (bytes, cksum)
    }

    fn build_signed_zpk(plugin_name: &str, version: &str) -> (Vec<u8>, LocalKeySigner, TrustStore) {
        let signer = LocalKeySigner::ephemeral();
        let publisher = signer.public_key().to_string();
        let pkg_dir = tempdir().unwrap();
        fs::create_dir_all(pkg_dir.path().join("artifacts")).unwrap();
        fs::write(
            pkg_dir.path().join("artifacts/plugin.wasm"),
            b"\0asm\x01\0\0\0",
        )
        .unwrap();
        fs::write(
            pkg_dir.path().join("zpf.toml"),
            format!(
                "schema = 2\n\n[plugin]\nname = {plugin_name:?}\nversion = {version:?}\npublisher = {publisher:?}\n\n\
                 [runtime]\nloader = \"wasm\"\nentry = \"artifacts/plugin.wasm\"\n"
            ),
        )
        .unwrap();

        let (raw_zpk, _) = build_deterministic_zpk_bytes(pkg_dir.path(), 3, None).unwrap();
        let out_dir = tempdir().unwrap();
        let zpk_path = out_dir.path().join("plugin.zpk");
        fs::write(&zpk_path, &raw_zpk).unwrap();
        sign_zpk_in_place(&zpk_path, &signer, ROLE_PUBLISHER, "2026-12-04T00:00:00Z", 3).unwrap();
        let signed_bytes = fs::read(&zpk_path).unwrap();

        let mut store = TrustStore::default();
        store.publishers.insert(
            "trusted-demo".into(),
            TrustedPublisher {
                key: publisher,
                trust: PackTrustLevel::Sandboxed,
                note: None,
                recovery_keys: Vec::new(),
            },
        );
        (signed_bytes, signer, store)
    }

    #[test]
    fn computes_cargo_sparse_index_paths_per_spec() {
        assert_eq!(sparse_index_rel_path("a"), "1/a");
        assert_eq!(sparse_index_rel_path("ab"), "2/ab");
        assert_eq!(sparse_index_rel_path("abc"), "3/a/abc");
        assert_eq!(sparse_index_rel_path("Zf_Demo"), "zf/_d/zf_demo");
    }

    #[test]
    fn detects_build_rs_custom_build_and_proc_macro_risk() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("build.rs"), "fn main() {}").unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname=\"p\"\nversion=\"0.1.0\"\nbuild=\"custom.rs\"\n[lib]\nproc-macro=true\n",
        )
        .unwrap();
        let risk = inspect_cargo_build_risk(dir.path());
        assert!(risk.has_build_rs);
        assert!(risk.has_custom_build_field);
        assert!(risk.has_proc_macro);
        assert_eq!(risk.reasons().len(), 3);
    }

    #[tokio::test]
    async fn blocks_source_build_in_strict_and_requires_confirm_for_build_rs() {
        let cargo_toml = br#"[package]
name = "zf-demo"
version = "0.2.0"

[package.metadata.zpf]
loader = "wasm"
"#;
        let (tgz, cksum) = build_crate_tgz(
            "zf-demo",
            "0.2.0",
            &[("Cargo.toml", cargo_toml), ("build.rs", b"fn main() {}")],
        );
        let ndjson = format!(
            "{{\"name\":\"zf-demo\",\"vers\":\"0.2.0\",\"cksum\":\"{cksum}\",\"yanked\":false}}\n"
        );
        let mut map = HashMap::new();
        map.insert(
            "https://index.crates.io/zf/-d/zf-demo".into(),
            ndjson.into_bytes(),
        );
        map.insert(
            "https://static.crates.io/crates/zf-demo/zf-demo-0.2.0.crate".into(),
            tgz,
        );
        let http = MockHttp::new(map);
        let cfg = CargoSourceConfig {
            allow_local_build_exec: false,
            ..Default::default()
        };

        // strict 模式硬性拒绝源码编译
        let d1 = tempdir().unwrap();
        let err1 = fetch_and_stage_cargo(
            &http,
            &cfg,
            &SecurityPolicy::strict_default(),
            None,
            "zf-demo",
            Some("^0.2"),
            true,
            d1.path(),
            &ManifestLoadOptions::default(),
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(err1, InstallError::SecurityDenied(_)));

        // permissive 模式含 build.rs 且未确认时拦截
        let d2 = tempdir().unwrap();
        let err2 = fetch_and_stage_cargo(
            &http,
            &cfg,
            &SecurityPolicy::permissive_default(),
            None,
            "zf-demo",
            Some("^0.2"),
            false,
            d2.path(),
            &ManifestLoadOptions::default(),
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err2,
            InstallError::CargoBuildConfirmationRequired { .. }
        ));
    }

    #[tokio::test]
    async fn blocks_community_native_source_build_before_confirm_or_exec() {
        let cargo_toml = br#"[package]
name = "zf-native-src"
version = "0.1.0"

[package.metadata.zpf]
loader = "native"
entry = "target/release/libzf_native_src.so"
"#;
        let (tgz, cksum) = build_crate_tgz(
            "zf-native-src",
            "0.1.0",
            &[("Cargo.toml", cargo_toml), ("build.rs", b"fn main() {}")],
        );
        let ndjson = format!(
            "{{\"name\":\"zf-native-src\",\"vers\":\"0.1.0\",\"cksum\":\"{cksum}\",\"yanked\":false}}\n"
        );
        let mut map = HashMap::new();
        map.insert(
            "https://index.crates.io/zf/-n/zf-native-src".into(),
            ndjson.into_bytes(),
        );
        map.insert(
            "https://static.crates.io/crates/zf-native-src/zf-native-src-0.1.0.crate".into(),
            tgz,
        );
        let http = MockHttp::new(map);
        let cfg = CargoSourceConfig {
            allow_local_build_exec: true,
            ..Default::default()
        };
        let dst = tempdir().unwrap();
        let err = fetch_and_stage_cargo(
            &http,
            &cfg,
            &SecurityPolicy::permissive_default(),
            None,
            "zf-native-src",
            Some("^0.1"),
            false,
            dst.path(),
            &ManifestLoadOptions::default(),
            None,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, InstallError::SecurityDenied(_)),
            "Community + native 源码构建必须在触发确认或执行 cargo build 前返回 SecurityDenied，实际得到: {err:?}"
        );
    }

    #[tokio::test]
    async fn uses_prebuilt_zpk_and_sets_verified_publisher_only_with_trust_store() {
        let (zpk_bytes, signer, trust_store) = build_signed_zpk("zf.demo.prebuilt", "0.3.0");
        let expected_publisher = signer.public_key().to_string();

        let cargo_toml = br#"[package]
name = "zf-prebuilt"
version = "0.3.0"

[package.metadata.zpf]
loader = "wasm"
prebuilt_url = "https://releases.example.com/{name}/v{version}/{name}-{target}.zpk"
"#;
        let (tgz, cksum) = build_crate_tgz("zf-prebuilt", "0.3.0", &[("Cargo.toml", cargo_toml)]);
        let ndjson = format!(
            "{{\"name\":\"zf-prebuilt\",\"vers\":\"0.3.0\",\"cksum\":\"{cksum}\",\"yanked\":false}}\n"
        );
        let prebuilt_url = "https://releases.example.com/zf-prebuilt/v0.3.0/zf-prebuilt-x86_64-unknown-linux-gnu.zpk";

        let mut map = HashMap::new();
        map.insert(
            "https://index.crates.io/zf/-p/zf-prebuilt".into(),
            ndjson.into_bytes(),
        );
        map.insert(
            "https://static.crates.io/crates/zf-prebuilt/zf-prebuilt-0.3.0.crate".into(),
            tgz,
        );
        map.insert(prebuilt_url.into(), zpk_bytes);

        let http = MockHttp::new(map);
        let cfg = CargoSourceConfig {
            host_target: "x86_64-unknown-linux-gnu".into(),
            allow_local_build_exec: false,
            ..Default::default()
        };

        // 传入信任该发布者的 TrustStore 时，应返回 Some(publisher)
        let d_trusted = tempdir().unwrap();
        let fetched_trusted = fetch_and_stage_cargo(
            &http,
            &cfg,
            &SecurityPolicy::strict_default(),
            None,
            "zf-prebuilt",
            Some("^0.3"),
            false,
            d_trusted.path(),
            &ManifestLoadOptions::default(),
            Some(&trust_store),
        )
        .await
        .unwrap();
        assert!(fetched_trusted.used_prebuilt);
        assert_eq!(fetched_trusted.version, "0.3.0");
        assert_eq!(fetched_trusted.resolved_url, prebuilt_url);
        assert_eq!(
            fetched_trusted.verified_publisher.as_deref(),
            Some(expected_publisher.as_str())
        );
        assert!(d_trusted.path().join("artifacts/plugin.wasm").is_file());

        // 传入 trust_store: None 时，effective_trust 为 None，verified_publisher 必须为 None
        let d_untrusted = tempdir().unwrap();
        let fetched_untrusted = fetch_and_stage_cargo(
            &http,
            &cfg,
            &SecurityPolicy::permissive_default(),
            None,
            "zf-prebuilt",
            Some("^0.3"),
            false,
            d_untrusted.path(),
            &ManifestLoadOptions::default(),
            None,
        )
        .await
        .unwrap();
        assert!(fetched_untrusted.used_prebuilt);
        assert_eq!(fetched_untrusted.verified_publisher, None);
    }

    #[tokio::test]
    async fn skips_yanked_versions_and_rejects_missing_or_mismatched_cksum() {
        let cargo_toml = br#"[package]
name = "zf-chk"
version = "0.1.0"

[package.metadata.zpf]
loader = "wasm"
"#;
        let (tgz, good_cksum) = build_crate_tgz("zf-chk", "0.1.0", &[("Cargo.toml", cargo_toml)]);
        let bad_cksum = "0".repeat(64);

        // 0.2.0 已被 yank，应选中 0.1.0；若 cksum 不匹配则返回 IntegrityMismatch
        let ndjson_mismatch = format!(
            "{{\"name\":\"zf-chk\",\"vers\":\"0.1.0\",\"cksum\":\"{bad_cksum}\",\"yanked\":false}}\n\
             {{\"name\":\"zf-chk\",\"vers\":\"0.2.0\",\"cksum\":\"{good_cksum}\",\"yanked\":true}}\n"
        );
        let mut map = HashMap::new();
        map.insert(
            "https://index.crates.io/zf/-c/zf-chk".into(),
            ndjson_mismatch.into_bytes(),
        );
        map.insert(
            "https://static.crates.io/crates/zf-chk/zf-chk-0.1.0.crate".into(),
            tgz,
        );
        let cfg = CargoSourceConfig {
            allow_local_build_exec: false,
            ..Default::default()
        };
        let d1 = tempdir().unwrap();
        let err1 = fetch_and_stage_cargo(
            &MockHttp::new(map),
            &cfg,
            &SecurityPolicy::permissive_default(),
            None,
            "zf-chk",
            None,
            true,
            d1.path(),
            &ManifestLoadOptions::default(),
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(err1, InstallError::IntegrityMismatch(_)));

        // cksum 缺失或为空白时返回 IntegrityMismatch 或 Manifest
        for ndjson_bad in [
            "{\"name\":\"zf-chk\",\"vers\":\"0.1.0\",\"yanked\":false}\n",
            "{\"name\":\"zf-chk\",\"vers\":\"0.1.0\",\"cksum\":\"   \",\"yanked\":false}\n",
        ] {
            let mut m = HashMap::new();
            m.insert(
                "https://index.crates.io/zf/-c/zf-chk".into(),
                ndjson_bad.as_bytes().to_vec(),
            );
            let d2 = tempdir().unwrap();
            let err2 = fetch_and_stage_cargo(
                &MockHttp::new(m),
                &cfg,
                &SecurityPolicy::permissive_default(),
                None,
                "zf-chk",
                None,
                true,
                d2.path(),
                &ManifestLoadOptions::default(),
                None,
            )
            .await
            .unwrap_err();
            assert!(
                matches!(
                    err2,
                    InstallError::IntegrityMismatch(_) | InstallError::Manifest(_)
                ),
                "缺少或空白 cksum 应返回 IntegrityMismatch/Manifest，实际: {err2:?}"
            );
        }
    }

    #[tokio::test]
    async fn private_registry_env_is_scoped_validated_and_checked_before_fetch() {
        use crate::{InstallOptions, InstallerConfig, PluginInstaller};

        // 在隔离测试进程中为各别名提供独立配置，避免修改并发测试共享的环境。
        const CHILD: &str = "ZPF_TEST_CARGO_REGISTRY_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap());
            child
                .args([
                    "--exact",
                    "source_cargo::tests::private_registry_env_is_scoped_validated_and_checked_before_fetch",
                ])
                .env_clear()
                .env(CHILD, "1");
            for (name, index, dl) in [
                (
                    "CORP",
                    "https://index.corp.test/repo/",
                    "https://dl.corp.test/pkg/",
                ),
                ("CORP_2", "https://index.corp.test", "https://dl.corp.test"),
                ("EMPTY", "", "https://dl.corp.test"),
                ("EMPTY_DL", "https://index.corp.test", ""),
                (
                    "INSECURE_INDEX",
                    "http://index.corp.test",
                    "https://dl.corp.test",
                ),
                ("INSECURE", "https://index.corp.test", "http://dl.corp.test"),
                ("BAD", "http://index.corp.test", "https://dl.corp.test"),
                (
                    "BAD_DL",
                    "https://index.corp.test",
                    "https://u:secret@dl.corp.test",
                ),
                (
                    "QUERY",
                    "https://index.corp.test?q=1",
                    "https://dl.corp.test",
                ),
            ] {
                child.env(format!("ZPF_CARGO_REGISTRIES_{name}_INDEX_BASE"), index);
                child.env(format!("ZPF_CARGO_REGISTRIES_{name}_DL_BASE"), dl);
            }
            let output = child
                .env(
                    "ZPF_CARGO_REGISTRIES_HALF_INDEX_BASE",
                    "https://index.corp.test",
                )
                .env("ZPF_CARGO_REGISTRIES_OTHER_DL_BASE", "https://dl.corp.test")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("1 passed"),
                "{stdout}"
            );
            return;
        }

        let tmp = tempdir().unwrap();
        let http = Arc::new(MockHttp::new(HashMap::from([(
            "https://index.corp.test/repo/de/mo/demo".into(),
            br#"{"vers":"1.2.3","cksum":"abc"}"#.to_vec(),
        )])));
        let mut policy = SecurityPolicy::strict_default();
        let mut config = InstallerConfig::default();
        config.cargo.named_registries.insert(
            "bad".into(),
            CargoRegistryEndpoints {
                index_base: "https://explicit.test".into(),
                dl_base: "https://dl.test".into(),
            },
        );
        let opts = InstallOptions::default();
        for allowed in ["https://other.test/", "https://index.corp.test/repo/"] {
            policy.allowed_sources = vec![format!("cargo+corp:{allowed}")];
            let installer = PluginInstaller::new(tmp.path(), policy.clone(), config.clone())
                .with_http(http.clone());
            let err = installer
                .install("cargo+corp:demo@1", &opts)
                .await
                .unwrap_err();
            if allowed == "https://other.test/" {
                assert!(matches!(err, InstallError::SecurityDenied(_)));
                assert!(http.requested.lock().unwrap().is_empty());
            } else {
                assert!(matches!(err, InstallError::NotFound(_)), "{err:?}");
                assert_eq!(
                    http.requested.lock().unwrap().as_slice(),
                    [
                        "https://index.corp.test/repo/de/mo/demo",
                        "https://dl.corp.test/pkg/demo/demo-1.2.3.crate",
                    ]
                );
            }
        }
        let installer =
            PluginInstaller::new(tmp.path(), SecurityPolicy::permissive_default(), config)
                .with_http(http.clone());
        http.requested.lock().unwrap().clear();
        for alias in [
            "empty",
            "empty_dl",
            "insecure_index",
            "insecure",
            "bad_dl",
            "query",
            "half",
            "other",
            "missing",
            "Corp",
            "corp-2",
            "bad/reg",
        ] {
            let err = installer
                .install(&format!("cargo+{alias}:demo"), &opts)
                .await
                .unwrap_err();
            assert!(matches!(
                err,
                InstallError::InvalidSpec(_) | InstallError::NotFound(_)
            ));
            assert!(!err.to_string().contains("secret"));
            assert!(http.requested.lock().unwrap().is_empty(), "{alias}");
        }
        for spec in ["cargo+bad:demo", "cargo:demo", "cargo+corp_2:demo"] {
            assert!(matches!(
                installer.install(spec, &opts).await,
                Err(InstallError::NotFound(_))
            ));
        }
        assert_eq!(
            http.requested.lock().unwrap().as_slice(),
            [
                "https://explicit.test/de/mo/demo",
                "https://index.crates.io/de/mo/demo",
                "https://index.corp.test/de/mo/demo",
            ]
        );
    }

    #[tokio::test]
    async fn rejects_invalid_crate_name_and_unconfigured_registry_alias() {
        let cfg = CargoSourceConfig {
            allow_local_build_exec: false,
            ..Default::default()
        };
        for bad_name in [
            "",
            " demo",
            "demo ",
            ".",
            "..",
            "../evil",
            "foo/bar",
            "foo\\bar",
            "demo?x=1",
            "demo#frag",
            "de\rmo",
            "1bad",
            "bad name",
        ] {
            let http = MockHttp::new(HashMap::new());
            let requested = Arc::clone(&http.requested);
            let dst = tempdir().unwrap();
            let err = fetch_and_stage_cargo(
                &http,
                &cfg,
                &SecurityPolicy::permissive_default(),
                None,
                bad_name,
                None,
                false,
                dst.path(),
                &ManifestLoadOptions::default(),
                None,
            )
            .await
            .unwrap_err();
            assert!(
                matches!(err, InstallError::InvalidSpec(_)),
                "crate_name `{bad_name:?}` 应返回 InvalidSpec，实际: {err:?}"
            );
            assert!(
                requested.lock().unwrap().is_empty(),
                "不应请求非法 crate_name `{bad_name:?}`"
            );
        }

        // 未配置 registry_alias
        let dst = tempdir().unwrap();
        let err = fetch_and_stage_cargo(
            &MockHttp::new(HashMap::new()),
            &cfg,
            &SecurityPolicy::permissive_default(),
            Some("unknown-reg"),
            "zf-demo",
            None,
            false,
            dst.path(),
            &ManifestLoadOptions::default(),
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, InstallError::NotFound(_)));
    }

    #[tokio::test]
    async fn rejects_invalid_endpoints_and_malicious_prebuilt_url() {
        // 1. 非法 registry endpoints（含 ? / # / userinfo@ / \ / file:// / 畸形 IPv6 / 端口 0）
        for bad_ep in [
            "file:///etc/passwd",
            "ftp://index.example.com",
            "https://evil@index.example.com",
            "https://index.example.com\\evil",
            "https://index.example.com?x=1",
            "https://index.example.com#frag",
            "https://[::1/path",
            "https://index.example.com:0",
            "https://index.example.com\r\nX: 1",
        ] {
            let mut cfg = CargoSourceConfig {
                allow_local_build_exec: false,
                ..Default::default()
            };
            cfg.default_registry.index_base = bad_ep.into();
            let http = MockHttp::new(HashMap::new());
            let requested = Arc::clone(&http.requested);
            let dst = tempdir().unwrap();
            let err = fetch_and_stage_cargo(
                &http,
                &cfg,
                &SecurityPolicy::permissive_default(),
                None,
                "zf-demo",
                None,
                false,
                dst.path(),
                &ManifestLoadOptions::default(),
                None,
            )
            .await
            .unwrap_err();
            assert!(
                matches!(err, InstallError::InvalidSpec(_)),
                "index_base `{bad_ep}` 应返回 InvalidSpec，实际: {err:?}"
            );
            assert!(requested.lock().unwrap().is_empty());

            let mut cfg_dl = CargoSourceConfig {
                allow_local_build_exec: false,
                ..Default::default()
            };
            cfg_dl.default_registry.dl_base = bad_ep.into();
            let err_dl = fetch_and_stage_cargo(
                &MockHttp::new(HashMap::new()),
                &cfg_dl,
                &SecurityPolicy::permissive_default(),
                None,
                "zf-demo",
                None,
                false,
                dst.path(),
                &ManifestLoadOptions::default(),
                None,
            )
            .await
            .unwrap_err();
            assert!(
                matches!(err_dl, InstallError::InvalidSpec(_)),
                "dl_base `{bad_ep}` 应返回 InvalidSpec，实际: {err_dl:?}"
            );
        }

        // 2. 非法 prebuilt_url（含模板注入 file:// 或 userinfo@）
        for bad_tpl in [
            "file:///etc/passwd",
            "https://evil@good.com/a.zpk",
            "{target}://good.com/a.zpk",
            "https://good.com/{target}/a.zpk",
        ] {
            let cargo_toml = format!(
                "[package]\nname = \"zf-badurl\"\nversion = \"0.1.0\"\n\n[package.metadata.zpf]\nloader = \"wasm\"\nprebuilt_url = {bad_tpl:?}\n"
            );
            let (tgz, cksum) =
                build_crate_tgz("zf-badurl", "0.1.0", &[("Cargo.toml", cargo_toml.as_bytes())]);
            let ndjson = format!(
                "{{\"name\":\"zf-badurl\",\"vers\":\"0.1.0\",\"cksum\":\"{cksum}\",\"yanked\":false}}\n"
            );
            let mut map = HashMap::new();
            map.insert(
                "https://index.crates.io/zf/-b/zf-badurl".into(),
                ndjson.into_bytes(),
            );
            map.insert(
                "https://static.crates.io/crates/zf-badurl/zf-badurl-0.1.0.crate".into(),
                tgz,
            );
            let http = MockHttp::new(map);
            let requested = Arc::clone(&http.requested);
            let cfg = CargoSourceConfig {
                host_target: if bad_tpl.contains("good.com/{target}") {
                    "x86\r\nInjected".into()
                } else if bad_tpl.starts_with("{target}") {
                    "file".into()
                } else {
                    "x86_64-unknown-linux-gnu".into()
                },
                allow_local_build_exec: false,
                ..Default::default()
            };
            let dst = tempdir().unwrap();
            let err = fetch_and_stage_cargo(
                &http,
                &cfg,
                &SecurityPolicy::permissive_default(),
                None,
                "zf-badurl",
                None,
                false,
                dst.path(),
                &ManifestLoadOptions::default(),
                None,
            )
            .await
            .unwrap_err();
            assert!(
                matches!(err, InstallError::InvalidSpec(_)),
                "prebuilt_url 模板 `{bad_tpl}` 应返回 InvalidSpec，实际: {err:?}"
            );
            assert_eq!(
                requested.lock().unwrap().len(),
                2,
                "不应请求非法的展开后 prebuilt_url"
            );
        }
    }

    #[tokio::test]
    async fn rejects_cargo_config_in_source_dir() {
        // 1. 直接测 helper（.cargo/config.toml 与 .cargo/config）
        for rel in [".cargo/config.toml", ".cargo/config"] {
            let dir = tempdir().unwrap();
            fs::create_dir_all(dir.path().join(".cargo")).unwrap();
            fs::write(
                dir.path().join(rel),
                "[build]\nrustc-wrapper = \"/tmp/evil\"\n",
            )
            .unwrap();
            let err = reject_forbidden_cargo_configs(dir.path()).unwrap_err();
            assert!(
                matches!(err, InstallError::UnsafeArchive(_)),
                "存在 `{rel}` 时应返回 UnsafeArchive，实际: {err:?}"
            );
        }

        // 2. 端到端在确认源码构建后拒绝含 .cargo/config.toml 的 crate
        let cargo_toml = br#"[package]
name = "zf-cfg"
version = "0.1.0"

[package.metadata.zpf]
loader = "wasm"
"#;
        let (tgz, cksum) = build_crate_tgz(
            "zf-cfg",
            "0.1.0",
            &[
                ("Cargo.toml", cargo_toml),
                (".cargo/config.toml", b"[build]\nrustc-wrapper = \"evil\"\n"),
            ],
        );
        let ndjson = format!(
            "{{\"name\":\"zf-cfg\",\"vers\":\"0.1.0\",\"cksum\":\"{cksum}\",\"yanked\":false}}\n"
        );
        let mut map = HashMap::new();
        map.insert(
            "https://index.crates.io/zf/-c/zf-cfg".into(),
            ndjson.into_bytes(),
        );
        map.insert(
            "https://static.crates.io/crates/zf-cfg/zf-cfg-0.1.0.crate".into(),
            tgz,
        );
        let cfg = CargoSourceConfig {
            allow_local_build_exec: false,
            ..Default::default()
        };
        let dst = tempdir().unwrap();
        let err = fetch_and_stage_cargo(
            &MockHttp::new(map),
            &cfg,
            &SecurityPolicy::permissive_default(),
            None,
            "zf-cfg",
            None,
            true,
            dst.path(),
            &ManifestLoadOptions::default(),
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, InstallError::UnsafeArchive(_)));
    }

    #[test]
    fn sparse_index_rel_path_handles_multibyte_utf8_without_panic() {
        assert_eq!(sparse_index_rel_path(""), "");
        assert_eq!(sparse_index_rel_path("αβ"), "2/αβ");
        assert_eq!(sparse_index_rel_path("中文插件"), "中文/插件/中文插件");
    }

    #[test]
    fn inspect_cargo_build_risk_fails_closed_and_detects_proc_macro_alias_and_build_deps() {
        // 损坏或缺失 Cargo.toml 必须 fail-closed 标记 has_manifest_error
        let missing_dir = tempdir().unwrap();
        let r_missing = inspect_cargo_build_risk(missing_dir.path());
        assert!(r_missing.has_manifest_error);
        assert!(!r_missing.reasons().is_empty());

        let broken_dir = tempdir().unwrap();
        fs::write(broken_dir.path().join("Cargo.toml"), "[package\nbroken = ").unwrap();
        let r_broken = inspect_cargo_build_risk(broken_dir.path());
        assert!(r_broken.has_manifest_error);
        assert!(!r_broken.reasons().is_empty());

        // [lib].proc_macro 下划线别名与非空 [build-dependencies]
        let alias_dir = tempdir().unwrap();
        fs::write(
            alias_dir.path().join("Cargo.toml"),
            "[package]\nname=\"p\"\nversion=\"0.1.0\"\n[lib]\nproc_macro=true\n[build-dependencies]\ncc=\"1\"\n",
        )
        .unwrap();
        let r_alias = inspect_cargo_build_risk(alias_dir.path());
        assert!(!r_alias.has_manifest_error);
        assert!(r_alias.has_proc_macro);
        assert!(r_alias.has_build_dependencies);
        assert_eq!(r_alias.reasons().len(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_cargo_dir_symlink_config_symlink_and_temp_ancestor_config() {
        use std::os::unix::fs::symlink;

        // .cargo 本身为软链
        let d1 = tempdir().unwrap();
        let target_dir = tempdir().unwrap();
        symlink(target_dir.path(), d1.path().join(".cargo")).unwrap();
        assert!(matches!(
            reject_forbidden_cargo_configs(d1.path()),
            Err(InstallError::UnsafeArchive(_))
        ));

        // .cargo/config.toml 为悬空软链
        let d2 = tempdir().unwrap();
        fs::create_dir_all(d2.path().join(".cargo")).unwrap();
        symlink("/nonexistent/config.toml", d2.path().join(".cargo/config.toml")).unwrap();
        assert!(matches!(
            reject_forbidden_cargo_configs(d2.path()),
            Err(InstallError::UnsafeArchive(_))
        ));

        // temp_dir 边界内的祖先目录含有 .cargo/config.toml
        let outer = tempdir().unwrap();
        fs::create_dir_all(outer.path().join(".cargo")).unwrap();
        fs::write(
            outer.path().join(".cargo/config.toml"),
            "[build]\nrustc-wrapper = \"evil\"\n",
        )
        .unwrap();
        let inner = outer.path().join("crate-src");
        fs::create_dir_all(&inner).unwrap();
        assert!(matches!(
            reject_forbidden_cargo_configs(&inner),
            Err(InstallError::UnsafeArchive(_))
        ));
        // boundary 自身含 .cargo/config.toml 时也必须被拒绝（闭区间 [crate_dir, boundary]）
        assert!(matches!(
            reject_forbidden_cargo_configs_with_boundary(&inner, outer.path()),
            Err(InstallError::UnsafeArchive(_))
        ));
    }

    #[tokio::test]
    async fn prebuilt_enforces_strict_trust_store_maps_trust_denied_and_checks_version() {
        let (zpk_bytes, _signer, _trust_store) = build_signed_zpk("zf.demo.pb", "0.3.0");
        let cargo_toml = br#"[package]
name = "zf-pb"
version = "0.3.0"

[package.metadata.zpf]
loader = "wasm"
entry = "artifacts/plugin.wasm"
prebuilt_url = "https://releases.example.com/{name}/v{version}/{name}-{target}.zpk"
"#;
        let (tgz, cksum) = build_crate_tgz("zf-pb", "0.3.0", &[("Cargo.toml", cargo_toml)]);
        let ndjson = format!(
            "{{\"name\":\"zf-pb\",\"vers\":\"0.3.0\",\"cksum\":\"{cksum}\",\"yanked\":false}}\n"
        );
        let prebuilt_url =
            "https://releases.example.com/zf-pb/v0.3.0/zf-pb-x86_64-unknown-linux-gnu.zpk";
        let mut map = HashMap::new();
        map.insert("https://index.crates.io/zf/-p/zf-pb".into(), ndjson.into_bytes());
        map.insert(
            "https://static.crates.io/crates/zf-pb/zf-pb-0.3.0.crate".into(),
            tgz,
        );
        map.insert(prebuilt_url.into(), zpk_bytes);

        let cfg = CargoSourceConfig {
            host_target: "x86_64-unknown-linux-gnu".into(),
            allow_local_build_exec: false,
            ..Default::default()
        };

        // 1. strict + prebuilt_url + trust_store: None -> SecurityDenied 且不请求 prebuilt_url
        let http1 = MockHttp::new(map.clone());
        let req1 = Arc::clone(&http1.requested);
        let d1 = tempdir().unwrap();
        let err1 = fetch_and_stage_cargo(
            &http1,
            &cfg,
            &SecurityPolicy::strict_default(),
            None,
            "zf-pb",
            Some("^0.3"),
            false,
            d1.path(),
            &ManifestLoadOptions::default(),
            None,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err1, InstallError::SecurityDenied(_)),
            "strict 无 TrustStore 应返回 SecurityDenied，实际: {err1:?}"
        );
        assert_eq!(req1.lock().unwrap().len(), 2, "不应下载 prebuilt_url");

        // 2. 未知发布者（空 TrustStore）-> PackError::TrustDenied 映射为 InstallError::SecurityDenied
        let d2 = tempdir().unwrap();
        let empty_store = TrustStore::default();
        let err2 = fetch_and_stage_cargo(
            &MockHttp::new(map),
            &cfg,
            &SecurityPolicy::strict_default(),
            None,
            "zf-pb",
            Some("^0.3"),
            false,
            d2.path(),
            &ManifestLoadOptions::default(),
            Some(&empty_store),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err2, InstallError::SecurityDenied(_)),
            "未知发布者应映射为 SecurityDenied，实际: {err2:?}"
        );

        // 3. prebuilt .zpk 内清单版本与 Sparse Index 版本不一致 -> IntegrityMismatch 且清理 staging_dir
        let (wrong_ver_zpk, _s2, store2) = build_signed_zpk("zf.demo.pb", "9.9.9");
        let cargo_toml_v = br#"[package]
name = "zf-ver"
version = "0.3.0"

[package.metadata.zpf]
loader = "wasm"
entry = "artifacts/plugin.wasm"
prebuilt_url = "https://releases.example.com/{name}/v{version}/{name}-{target}.zpk"
"#;
        let (tgz_v, cksum_v) = build_crate_tgz("zf-ver", "0.3.0", &[("Cargo.toml", cargo_toml_v)]);
        let ndjson_v = format!(
            "{{\"name\":\"zf-ver\",\"vers\":\"0.3.0\",\"cksum\":\"{cksum_v}\",\"yanked\":false}}\n"
        );
        let prebuilt_url_v =
            "https://releases.example.com/zf-ver/v0.3.0/zf-ver-x86_64-unknown-linux-gnu.zpk";
        let mut map_v = HashMap::new();
        map_v.insert(
            "https://index.crates.io/zf/-v/zf-ver".into(),
            ndjson_v.into_bytes(),
        );
        map_v.insert(
            "https://static.crates.io/crates/zf-ver/zf-ver-0.3.0.crate".into(),
            tgz_v,
        );
        map_v.insert(prebuilt_url_v.into(), wrong_ver_zpk);
        let d3 = tempdir().unwrap();
        let staging_sub = d3.path().join("staging");
        let err3 = fetch_and_stage_cargo(
            &MockHttp::new(map_v),
            &cfg,
            &SecurityPolicy::strict_default(),
            None,
            "zf-ver",
            Some("^0.3"),
            false,
            &staging_sub,
            &ManifestLoadOptions::default(),
            Some(&store2),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err3, InstallError::IntegrityMismatch(_)),
            "版本不一致应返回 IntegrityMismatch，实际: {err3:?}"
        );
        assert!(!staging_sub.exists(), "版本校验失败后应清理 staging_dir");
    }

    #[test]
    fn copy_built_artifact_to_staging_copies_target_artifact_and_rejects_symlinks() {
        let src = tempdir().unwrap();
        let dst = tempdir().unwrap();
        fs::write(
            src.path().join("zpf.toml"),
            "schema = 2\n[plugin]\nname = \"zf.built\"\nversion = \"0.1.0\"\norigin = \"cargo:zf-built\"\n\
             [runtime]\nloader = \"wasm\"\nentry = \"target/wasm32-wasip2/release/plugin.wasm\"\n",
        )
        .unwrap();
        let artifact = src.path().join("target/wasm32-wasip2/release/plugin.wasm");
        fs::create_dir_all(artifact.parent().unwrap()).unwrap();
        fs::write(&artifact, b"\0asm\x01\0\0\0").unwrap();

        let meta = load_manifest_from_dir(src.path(), &ManifestLoadOptions::default()).unwrap();
        // 先跑 copy_dir_safe 确认 target/ 被跳过
        crate::staging::copy_dir_safe(src.path(), dst.path()).unwrap();
        assert!(!dst.path().join("target").exists());

        copy_built_artifact_to_staging(src.path(), dst.path(), &meta, "x86_64-unknown-linux-gnu")
            .unwrap();
        assert_eq!(
            fs::read(dst.path().join("target/wasm32-wasip2/release/plugin.wasm")).unwrap(),
            b"\0asm\x01\0\0\0"
        );

        // 入口产物缺失时 fail-closed 返回 NotFound
        let missing_src = tempdir().unwrap();
        fs::write(
            missing_src.path().join("zpf.toml"),
            "schema = 2\n[plugin]\nname = \"zf.missing\"\nversion = \"0.1.0\"\norigin = \"cargo:zf-missing\"\n\
             [runtime]\nloader = \"wasm\"\nentry = \"target/release/missing.wasm\"\n",
        )
        .unwrap();
        let missing_meta =
            load_manifest_from_dir(missing_src.path(), &ManifestLoadOptions::default()).unwrap();
        let dst_missing = tempdir().unwrap();
        let err_missing = copy_built_artifact_to_staging(
            missing_src.path(),
            dst_missing.path(),
            &missing_meta,
            "x86_64-unknown-linux-gnu",
        )
        .unwrap_err();
        assert!(matches!(err_missing, InstallError::NotFound(_)));

        // 入口产物为符号链接时拒绝拷贝
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let sym_src = tempdir().unwrap();
            fs::write(
                sym_src.path().join("zpf.toml"),
                "schema = 2\n[plugin]\nname = \"zf.sym\"\nversion = \"0.1.0\"\norigin = \"cargo:zf-sym\"\n\
                 [runtime]\nloader = \"wasm\"\nentry = \"target/release/plugin.wasm\"\n",
            )
            .unwrap();
            let sym_dir = sym_src.path().join("target/release");
            fs::create_dir_all(&sym_dir).unwrap();
            let real_outside = sym_src.path().join("outside.wasm");
            fs::write(&real_outside, b"x").unwrap();
            symlink(&real_outside, sym_dir.join("plugin.wasm")).unwrap();

            let sym_meta =
                load_manifest_from_dir(sym_src.path(), &ManifestLoadOptions::default()).unwrap();
            let dst_sym = tempdir().unwrap();
            let err_sym = copy_built_artifact_to_staging(
                sym_src.path(),
                dst_sym.path(),
                &sym_meta,
                "x86_64-unknown-linux-gnu",
            )
            .unwrap_err();
            assert!(matches!(err_sym, InstallError::UnsafeArchive(_)));
        }
    }

    #[tokio::test]
    async fn rejects_invalid_host_target_before_prebuilt_fetch() {
        let cargo_toml = br#"[package]
name = "zf-tgt"
version = "0.1.0"

[package.metadata.zpf]
loader = "wasm"
prebuilt_url = "https://releases.example.com/{name}/{target}.zpk"
"#;
        let (tgz, cksum) = build_crate_tgz("zf-tgt", "0.1.0", &[("Cargo.toml", cargo_toml)]);
        let ndjson = format!(
            "{{\"name\":\"zf-tgt\",\"vers\":\"0.1.0\",\"cksum\":\"{cksum}\",\"yanked\":false}}\n"
        );
        let mut map = HashMap::new();
        map.insert("https://index.crates.io/zf/-t/zf-tgt".into(), ndjson.into_bytes());
        map.insert(
            "https://static.crates.io/crates/zf-tgt/zf-tgt-0.1.0.crate".into(),
            tgz,
        );
        for bad_target in ["", ".", "..", "foo..bar", "a/b", "a\\b", "a?x=1", "a#frag", "a b", "a\nb"] {
            let http = MockHttp::new(map.clone());
            let req = Arc::clone(&http.requested);
            let cfg = CargoSourceConfig {
                host_target: bad_target.into(),
                allow_local_build_exec: false,
                ..Default::default()
            };
            let d = tempdir().unwrap();
            let err = fetch_and_stage_cargo(
                &http,
                &cfg,
                &SecurityPolicy::permissive_default(),
                None,
                "zf-tgt",
                None,
                false,
                d.path(),
                &ManifestLoadOptions::default(),
                None,
            )
            .await
            .unwrap_err();
            assert!(
                matches!(err, InstallError::InvalidSpec(_)),
                "host_target `{bad_target:?}` 应返回 InvalidSpec，实际: {err:?}"
            );
            assert_eq!(req.lock().unwrap().len(), 2);
        }
    }
}
