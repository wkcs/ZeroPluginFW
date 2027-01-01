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

/// 非空批准列表是唯一候选来源，版本探测本身也会执行程序，必须先筛选。
fn engine_candidates(kind: JsEngineKind, config: &JsLoaderConfig) -> Vec<PathBuf> {
    if config.approved_js_engines.is_empty() {
        let explicit = match kind {
            JsEngineKind::Bun => &config.bun_bin,
            JsEngineKind::Deno => &config.deno_bin,
            JsEngineKind::Node => &config.node_bin,
        };
        return explicit
            .clone()
            .or_else(|| find_in_path(kind.as_str()))
            .into_iter()
            .collect();
    }

    let name = kind.as_str();
    let exe = format!("{name}.exe");
    config
        .approved_js_engines
        .iter()
        .filter(|path| {
            path.is_absolute()
                && path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|file| {
                        if cfg!(windows) {
                            // Windows 会为无扩展名路径隐式追加 .exe，必须显式批准实际文件名。
                            file.eq_ignore_ascii_case(&exe)
                        } else {
                            file == name || file == exe
                        }
                    })
        })
        .cloned()
        .collect()
}

/// 按 `specs` 顺序（默认 `["deno>=2", "node>=22", "bun>=1"]`）选择宿主上第一个可用且版本匹配的 JS 引擎。
pub fn resolve_js_engine(
    specs: &[String],
    loader_cfg: &JsLoaderConfig,
) -> Result<ResolvedEngine, ProcLoadError> {
    let mut reasons = Vec::new();
    for spec in specs {
        let (kind, req) = parse_engine_spec(spec)?;
        let candidates = engine_candidates(kind, loader_cfg);
        if candidates.is_empty() {
            let reason = if loader_cfg.approved_js_engines.is_empty() {
                "未找到可执行文件"
            } else {
                "宿主未批准匹配的引擎绝对路径"
            };
            reasons.push(format!("{spec}: {reason}"));
            continue;
        }
        for bin_path in candidates {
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

    #[cfg(unix)]
    fn test_engine(root: &Path, rel: &str, version: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let bin = root.join(rel);
        std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
        std::fs::write(
            &bin,
            format!("#!/bin/sh\nprintf '%s' \"$1\" > \"$0.probe\"\necho '{version}'\n"),
        )
        .unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o700)).unwrap();
        bin
    }

    #[cfg(unix)]
    #[test]
    fn approved_js_engines_skip_unapproved_probes_and_preserve_request_order() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let excluded = test_engine(root, "excluded/node", "v24.0.0");
        let invalid = test_engine(root, "node-wrapper", "v24.0.0");
        let deno = test_engine(root, "deno", "deno 2.1.0");
        let old = test_engine(root, "old/node", "v18.0.0");
        let node = test_engine(root, "new/node", "v22.2.0");
        let cfg = JsLoaderConfig {
            node_bin: Some(excluded.clone()),
            approved_js_engines: vec![deno.clone(), invalid, old, node.clone()],
            ..Default::default()
        };
        let selected = resolve_js_engine(&["node>=22".into(), "deno>=2".into()], &cfg).unwrap();
        assert_eq!(selected.binary, node);
        assert!(root.join("old/node.probe").is_file());
        assert!(!root.join("deno.probe").exists());
        assert!(!root.join("excluded/node.probe").exists());
        assert!(!root.join("node-wrapper.probe").exists());
        let selected = resolve_js_engine(&["deno>=2".into(), "node>=22".into()], &cfg).unwrap();
        assert_eq!(selected.binary, deno);
        let legacy = JsLoaderConfig {
            node_bin: Some(excluded.clone()),
            ..Default::default()
        };
        assert_eq!(
            resolve_js_engine(&["node".into()], &legacy).unwrap().binary,
            excluded
        );
    }

    #[cfg(unix)]
    #[test]
    fn approved_js_engines_never_fall_back_when_paths_do_not_match() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let fake = test_engine(root, "excluded/node", "v22.0.0");
        let cfg = JsLoaderConfig {
            node_bin: Some(fake),
            approved_js_engines: vec![PathBuf::from("node"), root.join("missing/node")],
            ..Default::default()
        };
        assert!(resolve_js_engine(&["node".into()], &cfg).is_err());
        assert!(!root.join("excluded/node.probe").exists());
    }

    #[cfg(unix)]
    #[test]
    fn approved_js_engines_never_probe_path_when_restricted() {
        // 仅在独立的测试进程中替换 PATH，避免影响其他并行测试。
        const CHILD_ROOT: &str = "ZPF_JS_TEST_ENGINE_ROOT";
        if let Some(dir) = std::env::var_os(CHILD_ROOT) {
            let root = PathBuf::from(dir);
            let cfg = JsLoaderConfig {
                approved_js_engines: vec![root.join("missing/node"), PathBuf::from("node")],
                ..Default::default()
            };
            let specs = ["node>=22".into()];
            assert!(resolve_js_engine(&specs, &cfg).is_err());
            assert!(!root.join("node.probe").exists());
            let legacy = resolve_js_engine(&specs, &JsLoaderConfig::default()).unwrap();
            assert_eq!(legacy.binary, root.join("node"));
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        test_engine(tmp.path(), "node", "v22.0.0");
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "engine::tests::approved_js_engines_never_probe_path_when_restricted",
            ])
            .env(CHILD_ROOT, tmp.path())
            .env("PATH", tmp.path())
            .status()
            .unwrap();
        assert!(status.success());
        assert_eq!(
            std::fs::read(tmp.path().join("node.probe")).unwrap(),
            b"--version"
        );
    }

    #[cfg(unix)]
    #[test]
    fn approved_js_engines_accept_exact_exe_names() {
        let tmp = tempfile::tempdir().unwrap();
        for (spec, version) in [
            ("node", "v22.0.0"),
            ("deno", "deno 2.0.0"),
            ("bun", "1.0.0"),
        ] {
            let binary = test_engine(tmp.path(), &format!("{spec}.exe"), version);
            let cfg = JsLoaderConfig {
                approved_js_engines: vec![binary.clone()],
                ..Default::default()
            };
            assert_eq!(
                resolve_js_engine(&[spec.into()], &cfg).unwrap().binary,
                binary
            );
        }
    }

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
