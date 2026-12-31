//! 本地 JS 引擎（Bun >= 1 / Deno >= 2 / Node >= 22）发现、版本校验与 `zpf-js-host.mjs` 定位。
//!
//! 严守 03 章第 5.2 节与 ADR-009：只从加载器 `config` 或宿主 `PATH` 中定位引擎，**绝不联网下载**。

#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use semver::{Version, VersionReq};
use zpf_abi::status;
use zpf_loader_proc::options::ProcLoadError;

use crate::options::JsLoaderConfig;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JsEngineKind {
    Bun,
    Deno,
    Node,
}

impl JsEngineKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bun => "bun",
            Self::Deno => "deno",
            Self::Node => "node",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedEngine {
    pub kind: JsEngineKind,
    pub binary: PathBuf,
    pub version: Version,
}

/// 解析形如 `"bun>=1"`、`"deno>=2"`、`"node>=22"`、`"deno@^2.1"` 的引擎规格字符串。
pub fn parse_engine_spec(spec: &str) -> Result<(JsEngineKind, VersionReq), ProcLoadError> {
    let s = spec.trim();
    let matched = s
        .strip_prefix("bun")
        .map(|rest| (JsEngineKind::Bun, rest))
        .or_else(|| s.strip_prefix("deno").map(|rest| (JsEngineKind::Deno, rest)))
        .or_else(|| s.strip_prefix("node").map(|rest| (JsEngineKind::Node, rest)));

    let (name, raw_req) = match matched {
        Some((name, rest))
            if rest.is_empty()
                || rest.starts_with(|c: char| {
                    c.is_whitespace()
                        || matches!(c, '@' | '>' | '<' | '=' | '^' | '~' | '*')
                        || c.is_ascii_digit()
                }) =>
        {
            (name, rest.trim())
        }
        _ => {
            return Err(ProcLoadError::new(
                status::INCOMPATIBLE,
                format!("不支持的 JS 引擎 `{s}`（官方支持 bun、deno 与 node）"),
            ));
        }
    };

    let normalized_req = if raw_req.is_empty() {
        "*".to_string()
    } else if let Some(stripped) = raw_req.strip_prefix('@') {
        stripped.trim().to_string()
    } else {
        raw_req.to_string()
    };

    let req = VersionReq::parse(&normalized_req).map_err(|e| {
        ProcLoadError::new(
            status::INVALID_ARGUMENT,
            format!("无效的引擎版本要求 `{spec}`: {e}"),
        )
    })?;
    Ok((name, req))
}

/// 从 `bun --version`、`deno --version` 或 `node --version` 的输出文本中提取 `semver::Version`。
pub fn extract_semver_from_output(kind: JsEngineKind, stdout: &str) -> Option<Version> {
    for line in stdout.lines() {
        let trimmed = line.trim();
        match kind {
            JsEngineKind::Deno => {
                if let Some(rest) = trimmed.strip_prefix("deno ") {
                    let token = rest.split_whitespace().next()?;
                    if let Ok(v) = Version::parse(token) {
                        return Some(v);
                    }
                }
            }
            JsEngineKind::Bun | JsEngineKind::Node => {
                let token = trimmed.split_whitespace().next()?;
                let raw = token.strip_prefix('v').unwrap_or(token);
                if let Ok(v) = Version::parse(raw) {
                    return Some(v);
                }
            }
        }
    }
    None
}

fn find_in_path(bin_name: &str) -> Option<PathBuf> {
    let path_os = std::env::var_os("PATH")?;
    let exe_name = format!("{bin_name}{}", std::env::consts::EXE_SUFFIX);
    for dir in std::env::split_paths(&path_os) {
        let candidate = dir.join(&exe_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn probe_engine_binary(kind: JsEngineKind, bin: &Path) -> Result<Version, String> {
    let mut cmd = Command::new(bin);
    cmd.arg("--version");
    #[cfg(windows)]
    {
        // Release 版桌面端无控制台，禁止子进程弹出黑色命令行窗口
        cmd.creation_flags(0x0800_0000);
    }
    let out = cmd
        .output()
        .map_err(|e| format!("无法执行 `{}` --version: {e}", bin.display()))?;
    if !out.status.success() {
        return Err(format!(
            "`{}` --version 退出码异常: {}",
            bin.display(),
            out.status
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    extract_semver_from_output(kind, &text).ok_or_else(|| {
        format!(
            "无法从 `{}` 输出 `{}` 解析版本号",
            bin.display(),
            text.trim()
        )
    })
}

/// 按 `specs` 顺序（默认 `["deno>=2", "node>=22", "bun>=1"]`）选择宿主上第一个可用且版本匹配的 JS 引擎。
pub fn resolve_js_engine(
    specs: &[String],
    loader_cfg: &JsLoaderConfig,
) -> Result<ResolvedEngine, ProcLoadError> {
    let mut reasons = Vec::new();
    for spec in specs {
        let (kind, req) = parse_engine_spec(spec)?;
        let candidate = match kind {
            JsEngineKind::Bun => loader_cfg.bun_bin.clone().or_else(|| find_in_path("bun")),
            JsEngineKind::Deno => loader_cfg.deno_bin.clone().or_else(|| find_in_path("deno")),
            JsEngineKind::Node => loader_cfg.node_bin.clone().or_else(|| find_in_path("node")),
        };

        let Some(bin_path) = candidate else {
            reasons.push(format!("{spec}: 未找到可执行文件"));
            continue;
        };

        match probe_engine_binary(kind, &bin_path) {
            Ok(ver) if req.matches(&ver) => {
                return Ok(ResolvedEngine {
                    kind,
                    binary: bin_path,
                    version: ver,
                });
            }
            Ok(ver) => {
                reasons.push(format!("{spec}: 发现版本 {ver} 但不满足 `{req}`"));
            }
            Err(why) => {
                reasons.push(format!("{spec}: {why}"));
            }
        }
    }

    Err(ProcLoadError::new(
        status::UNAVAILABLE,
        format!(
            "未找到满足要求的本地 JS 引擎（已尝试 {}）",
            reasons.join("；")
        ),
    ))
}

/// 定位 `@zpf/plugin-sdk` 自带的 `zpf-js-host.mjs` 托管脚本路径。
pub fn resolve_js_host_script(loader_cfg: &JsLoaderConfig) -> Result<PathBuf, ProcLoadError> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(explicit) = &loader_cfg.js_host {
        candidates.push(explicit.clone());
    }
    if let Some(env_path) = std::env::var_os("ZPF_JS_HOST") {
        candidates.push(PathBuf::from(env_path));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(bin_dir) = exe.parent() {
            candidates.push(bin_dir.join("zpf-js-host.mjs"));
            candidates.push(bin_dir.join("../share/zpf/plugin-sdk/bin/zpf-js-host.mjs"));
            candidates.push(bin_dir.join("../../packages/plugin-sdk/bin/zpf-js-host.mjs"));
        }
    }
    // 工作区源码树回退路径（开发与集成测试开箱即用）
    let ws_fallback =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packages/plugin-sdk/bin/zpf-js-host.mjs");
    candidates.push(ws_fallback);

    for path in candidates {
        if path.is_file() {
            return std::fs::canonicalize(&path).or(Ok(path));
        }
    }

    Err(ProcLoadError::new(
        status::NOT_FOUND,
        "找不到 zpf-js-host.mjs 托管脚本（可通过 zpf.loader.js config.js_host 或 ZPF_JS_HOST 指定）",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_deno_and_node_engine_specs_and_versions() {
        let (k1, r1) = parse_engine_spec("deno>=2").unwrap();
        assert_eq!(k1, JsEngineKind::Deno);
        let dv = extract_semver_from_output(
            JsEngineKind::Deno,
            "deno 2.1.4 (stable, release, x86_64-unknown-linux-gnu)\nv8 13.0\n",
        )
        .unwrap();
        assert!(r1.matches(&dv));

        let (k2, r2) = parse_engine_spec("node>=20").unwrap();
        assert_eq!(k2, JsEngineKind::Node);
        let nv = extract_semver_from_output(JsEngineKind::Node, "v22.23.5\n").unwrap();
        assert!(r2.matches(&nv));

        let (k3, r3) = parse_engine_spec("bun>=1").unwrap();
        assert_eq!(k3, JsEngineKind::Bun);
        let bv = extract_semver_from_output(JsEngineKind::Bun, "1.2.4\n").unwrap();
        assert!(r3.matches(&bv));
        assert!(parse_engine_spec("bunk>=1").is_err());
        assert!(parse_engine_spec("unknown>=1").is_err());
    }
}
