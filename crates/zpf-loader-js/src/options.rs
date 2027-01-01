//! `zpf.loader.js` 加载器配置与 `[runtime.js]` 插件选项解析校验。

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use serde::Deserialize;
use zpf_abi::status;
use zpf_loader_proc::options::{ProcLoadError, ProcOptions, ProcTransport};

const DEFAULT_MEMORY_LIMIT: u64 = 512 * 1024 * 1024;
const MIN_MEMORY_LIMIT: u64 = 16 * 1024 * 1024;
const DEFAULT_MAX_FRAME_SIZE: u32 = 16 * 1024 * 1024;
const MIN_MAX_FRAME_SIZE: u64 = 64 * 1024;
const MAX_MAX_FRAME_SIZE: u64 = 256 * 1024 * 1024;

/// `zpf.loader.js` 自身的插件配置（`[plugins."zpf.loader.js".config]`）。
#[derive(Debug, Clone, Default, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct JsLoaderConfig {
    /// 宿主批准的 JS 引擎绝对路径，非空时禁止使用其他配置和 PATH 探测。
    #[serde(default)]
    pub approved_js_engines: Vec<PathBuf>,
    /// 显式指定 Bun 可执行文件路径（不联网下载）。
    pub bun_bin: Option<PathBuf>,
    /// 显式指定 Deno 可执行文件路径（不联网下载）。
    pub deno_bin: Option<PathBuf>,
    /// 显式指定 Node 可执行文件路径（不联网下载）。
    pub node_bin: Option<PathBuf>,
    /// 显式指定 `zpf-js-host.mjs` 入口脚本路径。
    pub js_host: Option<PathBuf>,
    /// 是否强制处于生产环境（生产环境下拒绝开启 `--inspect`）。
    #[serde(default)]
    pub production: bool,
    /// 宿主受控注入的额外虚拟 ESM 模块映射（模块名 -> 本地入口文件路径，例如 `"@zeroflow/plugin-sdk" -> ".../src/index.mjs"`）。
    ///
    /// 注意：宿主应将额外虚拟模块置于独立目录中，避免将敏感父目录一并暴露给插件只读白名单。
    #[serde(default)]
    pub extra_modules: BTreeMap<String, PathBuf>,
}

/// 剥离 Windows `std::fs::canonicalize` 产生的 verbatim 路径前缀：
/// - `\\?\UNC\host\share...`（大小写不敏感）-> `\\host\share...`
/// - `\\?\C:\...` -> `C:\...`
pub fn strip_windows_verbatim_prefix(path: &std::path::Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        if rest
            .as_bytes()
            .get(..4)
            .is_some_and(|p| p.eq_ignore_ascii_case(br"UNC\"))
        {
            return PathBuf::from(format!(r"\\{}", &rest[4..]));
        }
        return PathBuf::from(rest);
    }
    path.to_path_buf()
}

impl JsLoaderConfig {
    pub fn parse(raw: &[u8]) -> Result<Self, String> {
        if raw.is_empty() || raw.iter().all(u8::is_ascii_whitespace) {
            return Ok(Self::default());
        }
        let text = std::str::from_utf8(raw).map_err(|_| "加载器配置不是合法 UTF-8".to_string())?;
        toml::from_str(text).map_err(|e| format!("解析 zpf.loader.js 配置失败: {e}"))
    }
}

fn is_valid_package_segment(seg: &str) -> bool {
    let mut chars = seg.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_alphanumeric() {
        return false;
    }
    if seg.contains("..") {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn validate_extra_module_specifier(specifier: &str) -> Result<(), String> {
    if specifier.is_empty()
        || specifier.trim() != specifier
        || specifier.chars().any(char::is_whitespace)
        || specifier.chars().any(char::is_control)
    {
        return Err(format!(
            "extra_modules 模块名 `{specifier}` 不能为空或包含空白/控制字符"
        ));
    }
    if specifier == "@zpf/plugin-sdk" || specifier.starts_with("@zpf/plugin-sdk/") {
        return Err("extra_modules 禁止覆写受保护底座模块 `@zpf/plugin-sdk`".to_string());
    }
    if matches!(specifier, "__proto__" | "constructor" | "prototype") {
        return Err(format!(
            "extra_modules 模块名 `{specifier}` 命中受保护 JS 属性名，已拒绝"
        ));
    }
    if specifier.starts_with('.')
        || specifier.starts_with('/')
        || specifier.starts_with("file:")
        || specifier.starts_with("http:")
        || specifier.starts_with("https:")
        || specifier.starts_with("node:")
        || specifier.contains(':')
        || specifier.contains('\\')
    {
        return Err(format!(
            "extra_modules 模块名 `{specifier}` 非法（仅允许合法裸包名或 @scope/name）"
        ));
    }
    if let Some(rest) = specifier.strip_prefix('@') {
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() != 2
            || !is_valid_package_segment(parts[0])
            || !is_valid_package_segment(parts[1])
        {
            return Err(format!(
                "extra_modules 模块名 `{specifier}` 不是合法的 @scope/name 格式"
            ));
        }
        return Ok(());
    }
    if specifier.contains('@') || specifier.contains('/') || !is_valid_package_segment(specifier) {
        return Err(format!(
            "extra_modules 模块名 `{specifier}` 不是合法的裸包名"
        ));
    }
    Ok(())
}

/// 归并环境变量 `ZPF_JS_EXTRA_MODULES` 与加载器配置 `loader_cfg.extra_modules`，并对模块名与文件路径执行 fail-closed 强校验。
pub fn resolve_extra_modules(
    loader_cfg: &JsLoaderConfig,
) -> Result<BTreeMap<String, PathBuf>, ProcLoadError> {
    match std::env::var("ZPF_JS_EXTRA_MODULES") {
        Ok(raw) => resolve_extra_modules_with_env(loader_cfg, Some(&raw)),
        Err(std::env::VarError::NotPresent) => resolve_extra_modules_with_env(loader_cfg, None),
        Err(std::env::VarError::NotUnicode(_)) => Err(ProcLoadError::new(
            status::INVALID_ARGUMENT,
            "环境变量 ZPF_JS_EXTRA_MODULES 不是合法 UTF-8",
        )),
    }
}

pub(crate) fn resolve_extra_modules_with_env(
    loader_cfg: &JsLoaderConfig,
    env_raw: Option<&str>,
) -> Result<BTreeMap<String, PathBuf>, ProcLoadError> {
    let mut merged: BTreeMap<String, PathBuf> = BTreeMap::new();

    if let Some(raw) = env_raw {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let parsed: serde_json::Value = serde_json::from_str(trimmed).map_err(|e| {
                ProcLoadError::new(
                    status::INVALID_ARGUMENT,
                    format!("解析环境变量 ZPF_JS_EXTRA_MODULES JSON 失败: {e}"),
                )
            })?;
            let Some(obj) = parsed.as_object() else {
                return Err(ProcLoadError::new(
                    status::INVALID_ARGUMENT,
                    "环境变量 ZPF_JS_EXTRA_MODULES 必须是 JSON 对象",
                ));
            };
            for (k, v) in obj {
                let Some(path_str) = v.as_str() else {
                    return Err(ProcLoadError::new(
                        status::INVALID_ARGUMENT,
                        format!("环境变量 ZPF_JS_EXTRA_MODULES 键 `{k}` 的路径值必须是字符串"),
                    ));
                };
                merged.insert(k.clone(), PathBuf::from(path_str));
            }
        }
    }

    // loader_cfg 同名键优先覆盖环境变量
    for (k, v) in &loader_cfg.extra_modules {
        merged.insert(k.clone(), v.clone());
    }

    let mut resolved = BTreeMap::new();
    for (specifier, raw_path) in merged {
        validate_extra_module_specifier(&specifier)
            .map_err(|msg| ProcLoadError::new(status::INVALID_ARGUMENT, msg))?;
        if raw_path.as_os_str().is_empty() {
            return Err(ProcLoadError::new(
                status::INVALID_ARGUMENT,
                format!("extra_modules 模块 `{specifier}` 的入口文件路径不能为空"),
            ));
        }
        let canon = strip_windows_verbatim_prefix(&std::fs::canonicalize(&raw_path).map_err(|e| {
            ProcLoadError::new(
                status::INVALID_ARGUMENT,
                format!(
                    "extra_modules 模块 `{specifier}` 入口文件 `{}` 不存在或无法规范化: {e}",
                    raw_path.display()
                ),
            )
        })?);
        if !canon.is_file() {
            return Err(ProcLoadError::new(
                status::INVALID_ARGUMENT,
                format!(
                    "extra_modules 模块 `{specifier}` 入口路径 `{}` 必须是普通文件",
                    canon.display()
                ),
            ));
        }
        resolved.insert(specifier, canon);
    }

    Ok(resolved)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawJsOptions {
    engines: Option<Vec<String>>,
    host_group: Option<String>,
    memory_limit: Option<SizeVal>,
    transport: Option<ProcTransport>,
    #[serde(default, with = "humantime_serde")]
    ping_interval: Option<Duration>,
    #[serde(default, with = "humantime_serde")]
    ping_timeout: Option<Duration>,
    ping_max_misses: Option<u32>,
    #[serde(default, with = "humantime_serde")]
    shutdown_grace: Option<Duration>,
    #[serde(default, with = "humantime_serde")]
    handshake_timeout: Option<Duration>,
    max_frame_size: Option<SizeVal>,
    #[serde(default)]
    debug_inspect: bool,
    inspect_host: Option<String>,
    app_mode: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum SizeVal {
    Int(u64),
    Text(String),
}

impl SizeVal {
    fn into_bytes(self, field: &str) -> Result<u64, ProcLoadError> {
        match self {
            Self::Int(v) => Ok(v),
            Self::Text(s) => parse_size_str(&s).map_err(|why| {
                ProcLoadError::new(
                    status::INVALID_ARGUMENT,
                    format!("[runtime.js] {field} 无效: {why}"),
                )
            }),
        }
    }
}

fn parse_size_str(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (num_part, unit_part) = s.split_at(split);
    let n: u64 = num_part
        .parse()
        .map_err(|_| format!("无法解析大小数值 `{s}`"))?;
    let mult: u64 = match unit_part.trim() {
        "" | "B" => 1,
        "KiB" => 1 << 10,
        "MiB" => 1 << 20,
        "GiB" => 1 << 30,
        other => return Err(format!("不支持的大小单位 `{other}`")),
    };
    n.checked_mul(mult)
        .ok_or_else(|| format!("大小 `{s}` 溢出"))
}

/// 解析校验后的单插件 `[runtime.js]` 选项。
#[derive(Debug, Clone)]
pub struct JsRuntimeOptions {
    /// 按优先级排列的引擎版本要求，默认 `["deno>=2", "node>=22", "bun>=1"]`（安全优先）。
    pub engines: Vec<String>,
    /// 显式 opt-in：非空且非调试时，同引擎、同网络白名单的互信同组插件共享同一个 JS 守护进程；
    /// 默认空值一律走独立单进程强沙箱隔离。
    pub host_group: String,
    /// V8 堆内存上限字节数（默认 `512MiB`；注意 Bun 引擎暂未应用此参数）。
    pub memory_limit: u64,
    pub transport: ProcTransport,
    pub ping_interval: Duration,
    pub ping_timeout: Duration,
    pub ping_max_misses: u32,
    pub shutdown_grace: Duration,
    pub handshake_timeout: Duration,
    pub max_frame_size: u32,
    pub debug_inspect: bool,
}

impl Default for JsRuntimeOptions {
    fn default() -> Self {
        Self {
            engines: vec![
                "deno>=2".to_string(),
                "node>=22".to_string(),
                "bun>=1".to_string(),
            ],
            host_group: String::new(),
            memory_limit: DEFAULT_MEMORY_LIMIT,
            transport: ProcTransport::Stdio,
            ping_interval: Duration::from_secs(5),
            ping_timeout: Duration::from_secs(5),
            ping_max_misses: 3,
            shutdown_grace: Duration::from_secs(5),
            handshake_timeout: Duration::from_secs(10),
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            debug_inspect: false,
        }
    }
}

impl JsRuntimeOptions {
    pub fn parse(raw: &[u8], loader_cfg: &JsLoaderConfig) -> Result<Self, ProcLoadError> {
        let mut out = Self::default();
        if raw.is_empty() || raw.iter().all(u8::is_ascii_whitespace) {
            return Ok(out);
        }
        let text = std::str::from_utf8(raw).map_err(|_| {
            ProcLoadError::new(status::INVALID_ARGUMENT, "[runtime.js] 选项不是合法 UTF-8")
        })?;
        let parsed: RawJsOptions = toml::from_str(text).map_err(|e| {
            ProcLoadError::new(
                status::INVALID_ARGUMENT,
                format!("解析 [runtime.js] 失败: {e}"),
            )
        })?;

        if let Some(engines) = parsed.engines {
            if engines.is_empty() {
                return Err(ProcLoadError::new(
                    status::INVALID_ARGUMENT,
                    "[runtime.js] engines 不能为空列表",
                ));
            }
            out.engines = engines;
        }
        if let Some(group) = parsed.host_group {
            out.host_group = group.trim().to_owned();
        }
        if let Some(mem) = parsed.memory_limit {
            let bytes = mem.into_bytes("memory_limit")?;
            if bytes < MIN_MEMORY_LIMIT {
                return Err(ProcLoadError::new(
                    status::INVALID_ARGUMENT,
                    format!(
                        "[runtime.js] memory_limit ({bytes}) 不能小于 {MIN_MEMORY_LIMIT} (16MiB)"
                    ),
                ));
            }
            out.memory_limit = bytes;
        }
        if let Some(t) = parsed.transport {
            out.transport = t;
        }
        if let Some(d) = parsed.ping_interval {
            out.ping_interval = d;
        }
        if let Some(d) = parsed.ping_timeout {
            if d.is_zero() {
                return Err(ProcLoadError::new(
                    status::INVALID_ARGUMENT,
                    "[runtime.js] ping_timeout 必须大于 0",
                ));
            }
            out.ping_timeout = d;
        }
        if let Some(m) = parsed.ping_max_misses {
            if m == 0 {
                return Err(ProcLoadError::new(
                    status::INVALID_ARGUMENT,
                    "[runtime.js] ping_max_misses 必须大于 0",
                ));
            }
            out.ping_max_misses = m;
        }
        if let Some(d) = parsed.shutdown_grace {
            out.shutdown_grace = d;
        }
        if let Some(d) = parsed.handshake_timeout {
            if d.is_zero() {
                return Err(ProcLoadError::new(
                    status::INVALID_ARGUMENT,
                    "[runtime.js] handshake_timeout 必须大于 0",
                ));
            }
            out.handshake_timeout = d;
        }
        if let Some(sz) = parsed.max_frame_size {
            let bytes = sz.into_bytes("max_frame_size")?;
            if !(MIN_MAX_FRAME_SIZE..=MAX_MAX_FRAME_SIZE).contains(&bytes) {
                return Err(ProcLoadError::new(
                    status::INVALID_ARGUMENT,
                    format!(
                        "[runtime.js] max_frame_size ({bytes}) 必须在 {MIN_MAX_FRAME_SIZE}..={MAX_MAX_FRAME_SIZE} 范围内"
                    ),
                ));
            }
            out.max_frame_size = bytes as u32;
        }

        if let Some(host) = &parsed.inspect_host {
            if host != "127.0.0.1" {
                return Err(ProcLoadError::new(
                    status::PERMISSION_DENIED,
                    format!("[debug] inspect 只允许绑定 127.0.0.1，拒绝 `{host}`（ADR-010）"),
                ));
            }
        }
        if parsed.debug_inspect {
            let is_prod = loader_cfg.production
                || parsed
                    .app_mode
                    .as_deref()
                    .is_some_and(|m| m.eq_ignore_ascii_case("production"));
            if is_prod {
                return Err(ProcLoadError::new(
                    status::PERMISSION_DENIED,
                    "生产环境禁止开启 JS --inspect 调试端口（ADR-010）",
                ));
            }
            out.debug_inspect = true;
        }

        Ok(out)
    }

    pub fn to_proc_options(&self) -> ProcOptions {
        ProcOptions {
            transport: self.transport,
            sandbox: zpf_loader_proc::sandbox::SandboxMode::Auto,
            host_bin: None,
            ping_interval: self.ping_interval,
            ping_timeout: self.ping_timeout,
            ping_max_misses: self.ping_max_misses,
            shutdown_grace: self.shutdown_grace,
            handshake_timeout: self.handshake_timeout,
            max_frame_size: self.max_frame_size,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approved_js_engines_are_loader_only() {
        let raw = br#"approved_js_engines = ["/opt/node", "/opt/deno"]"#;
        let cfg = JsLoaderConfig::parse(raw).unwrap();
        assert_eq!(cfg.approved_js_engines.len(), 2);
        assert!(JsRuntimeOptions::parse(raw, &cfg).is_err());
    }

    #[test]
    fn parses_bun_bin_and_uses_v2_default_engines() {
        let cfg = JsLoaderConfig::parse(br#"bun_bin = "/usr/local/bin/bun""#).unwrap();
        assert_eq!(cfg.bun_bin, Some(PathBuf::from("/usr/local/bin/bun")));
        let opts = JsRuntimeOptions::default();
        assert_eq!(opts.engines, vec!["deno>=2", "node>=22", "bun>=1"]);
    }

    #[test]
    fn parses_and_validates_extra_modules_config() {
        let tmp = tempfile::tempdir().unwrap();
        let sdk_dir = tmp.path().join("sdk/src");
        std::fs::create_dir_all(&sdk_dir).unwrap();
        let sdk_entry = sdk_dir.join("index.mjs");
        std::fs::write(&sdk_entry, "export const ok = true;\n").unwrap();
        let env_entry = tmp.path().join("env_mod.mjs");
        std::fs::write(&env_entry, "export const fromEnv = true;\n").unwrap();
        let override_entry = tmp.path().join("override_mod.mjs");
        std::fs::write(&override_entry, "export const fromCfg = true;\n").unwrap();

        let toml_cfg = format!(
            "[extra_modules]\n\"@zeroflow/plugin-sdk\" = {:?}\n\"shared-mod\" = {:?}\n",
            sdk_entry.to_string_lossy(),
            override_entry.to_string_lossy()
        );
        let cfg = JsLoaderConfig::parse(toml_cfg.as_bytes()).unwrap();
        assert_eq!(cfg.extra_modules.len(), 2);

        let env_json = serde_json::json!({
            "env-only": env_entry.to_string_lossy(),
            "shared-mod": env_entry.to_string_lossy(),
        })
        .to_string();

        let resolved = resolve_extra_modules_with_env(&cfg, Some(&env_json)).unwrap();
        assert_eq!(resolved.len(), 3);
        assert_eq!(
            resolved.get("@zeroflow/plugin-sdk"),
            Some(&std::fs::canonicalize(&sdk_entry).unwrap())
        );
        assert_eq!(
            resolved.get("env-only"),
            Some(&std::fs::canonicalize(&env_entry).unwrap())
        );
        // loader_cfg 同名键优先覆盖环境变量
        assert_eq!(
            resolved.get("shared-mod"),
            Some(&std::fs::canonicalize(&override_entry).unwrap())
        );

        // 非法环境变量 JSON 必须拒绝
        let err = resolve_extra_modules_with_env(&JsLoaderConfig::default(), Some("{not-json"))
            .unwrap_err();
        assert_eq!(err.status, status::INVALID_ARGUMENT);

        // 禁止覆写 @zpf/plugin-sdk 与非法 specifier
        for bad_spec in [
            "",
            " ",
            "foo bar",
            "foo\nbar",
            "@zpf/plugin-sdk",
            "@zpf/plugin-sdk/sub",
            "./local.mjs",
            "../escape.mjs",
            "/abs/path.mjs",
            "file:///tmp/a.mjs",
            "http://example.com/a.mjs",
            "https://example.com/a.mjs",
            "node:fs",
            "__proto__",
            "constructor",
            "prototype",
            "@scope",
            "@scope/",
            "@scope/a/b",
            "a..b",
        ] {
            let mut bad_cfg = JsLoaderConfig::default();
            bad_cfg
                .extra_modules
                .insert(bad_spec.to_string(), sdk_entry.clone());
            let err = resolve_extra_modules_with_env(&bad_cfg, None).unwrap_err();
            assert_eq!(
                err.status,
                status::INVALID_ARGUMENT,
                "应拒绝非法 specifier: {bad_spec:?}"
            );
        }

        // 不存在的文件必须 fail-closed 拒绝
        let mut missing_cfg = JsLoaderConfig::default();
        missing_cfg.extra_modules.insert(
            "@zeroflow/missing".to_string(),
            tmp.path().join("does_not_exist.mjs"),
        );
        let err = resolve_extra_modules_with_env(&missing_cfg, None).unwrap_err();
        assert_eq!(err.status, status::INVALID_ARGUMENT);

        // 目录而非普通文件必须 fail-closed 拒绝
        let mut dir_cfg = JsLoaderConfig::default();
        dir_cfg
            .extra_modules
            .insert("@zeroflow/is-dir".to_string(), sdk_dir.clone());
        let err = resolve_extra_modules_with_env(&dir_cfg, None).unwrap_err();
        assert_eq!(err.status, status::INVALID_ARGUMENT);
    }

    #[test]
    fn strip_windows_verbatim_prefix_handles_drive_and_unc_paths() {
        assert_eq!(
            strip_windows_verbatim_prefix(std::path::Path::new(r"\\?\C:\foo\bar.mjs")),
            PathBuf::from(r"C:\foo\bar.mjs")
        );
        assert_eq!(
            strip_windows_verbatim_prefix(std::path::Path::new(r"\\?\UNC\srv\share\a.mjs")),
            PathBuf::from(r"\\srv\share\a.mjs")
        );
        assert_eq!(
            strip_windows_verbatim_prefix(std::path::Path::new(r"\\?\unc\srv\share\b.mjs")),
            PathBuf::from(r"\\srv\share\b.mjs")
        );
        // 含中文一级目录（盘符后紧跟多字节 UTF-8 字符）绝不得在字节下标 4 处触发 panic
        assert_eq!(
            strip_windows_verbatim_prefix(std::path::Path::new(
                r"\\?\D:\工作\ZeroFlow\index.mjs"
            )),
            PathBuf::from(r"D:\工作\ZeroFlow\index.mjs")
        );
        assert_eq!(
            strip_windows_verbatim_prefix(std::path::Path::new(r"\\?\C:\中.mjs")),
            PathBuf::from(r"C:\中.mjs")
        );
        assert_eq!(
            strip_windows_verbatim_prefix(std::path::Path::new(
                r"\\?\unc\服务器\共享\插件.mjs"
            )),
            PathBuf::from(r"\\服务器\共享\插件.mjs")
        );
        assert_eq!(
            strip_windows_verbatim_prefix(std::path::Path::new("/usr/local/sdk/index.mjs")),
            PathBuf::from("/usr/local/sdk/index.mjs")
        );
    }
}
