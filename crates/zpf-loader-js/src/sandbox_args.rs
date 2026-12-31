//! 将生效权限映射为 Deno `--allow-*` 与 Node 20+ `--permission` 命令行参数（03 章第 5.3–5.4 节）。

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use semver::Version;
use zpf_loader_proc::env_policy::EnvPolicy;
use zpf_loader_proc::options::ProcTransport;
use zpf_zpp::ZppCodec;

use crate::engine::{JsEngineKind, ResolvedEngine};
use crate::options::JsRuntimeOptions;

/// 默认社区共享常驻进程组名称（未显式指定 `host_group` 且未申请 `process.spawn` 时启用）。
pub const DEFAULT_COMMUNITY_HOST_GROUP: &str = "zpf-community-shared";

/// 智能分池策略：未显式指定 `host_group` 且未申请 `process.spawn` 的低风险插件共享常驻进程，高敏插件独享独立进程。
pub fn resolve_effective_host_group(options: &JsRuntimeOptions, env_policy: &EnvPolicy) -> String {
    if !options.host_group.is_empty() {
        return options.host_group.clone();
    }
    if env_policy.process_spawn().is_empty() {
        DEFAULT_COMMUNITY_HOST_GROUP.to_string()
    } else {
        String::new()
    }
}

/// 推导插件包只读根目录：若 `entry` 位于 `<pkg>/artifacts/...` 之下，则允许读取整个 `<pkg>` 目录，
/// 使同包内的生成的 `bindings.ts` 或相对模块可正常 `import`。
pub fn infer_plugin_package_root(entry_path: &Path) -> PathBuf {
    for ancestor in entry_path.ancestors() {
        if ancestor.file_name().and_then(|s| s.to_str()) == Some("artifacts") {
            if let Some(pkg_root) = ancestor.parent() {
                return pkg_root.to_path_buf();
            }
        }
    }
    entry_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf()
}

/// 定位 `@zpf/plugin-sdk` 根目录（`zpf-js-host.mjs` 位于 `<sdk_root>/bin/zpf-js-host.mjs`）。
pub fn infer_sdk_root(js_host_script: &Path) -> PathBuf {
    js_host_script
        .parent()
        .and_then(Path::parent)
        .unwrap_or_else(|| js_host_script.parent().unwrap_or_else(|| Path::new(".")))
        .to_path_buf()
}

fn path_to_file_url(path: &Path) -> String {
    let raw = path.to_string_lossy();
    if raw.starts_with('/') {
        format!("file://{raw}")
    } else {
        format!("file:///{}", raw.replace('\\', "/"))
    }
}

fn canonical_or_self(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn collect_unique_paths(items: impl IntoIterator<Item = PathBuf>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for p in items {
        // 同时登记字面路径与 canonical 路径，避免 /tmp 符号链接（如 macOS /private/tmp）导致引擎误拒
        for cand in [p.clone(), canonical_or_self(&p)] {
            let s = cand.to_string_lossy().into_owned();
            if !s.is_empty() && seen.insert(s.clone()) {
                out.push(s);
            }
        }
    }
    out
}

/// 为单插件子进程构造引擎参数列表与额外受控环境变量。
pub fn build_single_plugin_args(
    engine: &ResolvedEngine,
    js_host_script: &Path,
    entry_path: &Path,
    plugin_id: &str,
    env_policy: &EnvPolicy,
    options: &JsRuntimeOptions,
    wire_codec: ZppCodec,
) -> (Vec<OsString>, Vec<(String, OsString)>) {
    let pkg_root = infer_plugin_package_root(entry_path);
    let sdk_root = infer_sdk_root(js_host_script);
    let uses_uds = options.transport == ProcTransport::Uds || !options.host_group.is_empty();

    let node_modules_dir = pkg_root.join("node_modules");
    let mut read_paths = vec![
        pkg_root,
        sdk_root.clone(),
        env_policy.plugin_data().to_path_buf(),
        engine.binary.clone(),
    ];
    if node_modules_dir.is_dir() {
        read_paths.push(node_modules_dir);
    }
    if uses_uds {
        read_paths.push(env_policy.uds_run_dir());
    }
    for r in env_policy.fs_read() {
        read_paths.push(PathBuf::from(r));
    }
    for w in env_policy.fs_write() {
        read_paths.push(PathBuf::from(w));
    }
    let read_list = collect_unique_paths(read_paths);

    let mut write_paths = vec![env_policy.plugin_data().to_path_buf()];
    if uses_uds {
        write_paths.push(env_policy.uds_run_dir());
    }
    for w in env_policy.fs_write() {
        write_paths.push(PathBuf::from(w));
    }
    let write_list = collect_unique_paths(write_paths);

    let mem_mib = (options.memory_limit / (1024 * 1024)).max(16);
    let mut args: Vec<OsString> = Vec::new();
    let mut extra_env: Vec<(String, OsString)> = vec![(
        "ZPF_ZPP_CODEC".to_string(),
        OsString::from(wire_codec.as_str()),
    )];

    match engine.kind {
        JsEngineKind::Bun => {
            args.push(OsString::from("run"));
            if options.debug_inspect {
                args.push(OsString::from("--inspect=127.0.0.1:0"));
            }
            extra_env.push((
                "ZPF_JS_NET_ALLOW".to_string(),
                OsString::from(env_policy.net().join(",")),
            ));
        }
        JsEngineKind::Deno => {
            args.push(OsString::from("run"));
            args.push(OsString::from("--no-prompt"));
            args.push(OsString::from("--cached-only"));
            let sdk_index = canonical_or_self(&sdk_root.join("src/index.mjs"));
            let import_map = serde_json::json!({
                "imports": {
                    "@zpf/plugin-sdk": path_to_file_url(&sdk_index),
                }
            });
            args.push(OsString::from(format!(
                "--import-map=data:application/json,{import_map}"
            )));
            args.push(OsString::from(format!(
                "--v8-flags=--max-old-space-size={mem_mib}"
            )));
            if options.debug_inspect {
                // ADR-010：强制仅绑定 127.0.0.1 回环地址
                args.push(OsString::from("--inspect=127.0.0.1:0"));
            }
            if !read_list.is_empty() {
                args.push(OsString::from(format!(
                    "--allow-read={}",
                    read_list.join(",")
                )));
            }
            if !write_list.is_empty() {
                args.push(OsString::from(format!(
                    "--allow-write={}",
                    write_list.join(",")
                )));
            }
            if !env_policy.net().is_empty() {
                args.push(OsString::from(format!(
                    "--allow-net={}",
                    env_policy.net().join(",")
                )));
            }
            let mut env_keys = vec!["ZPF_ZPP_CODEC".to_string(), "ZPF_JS_NET_ALLOW".to_string()];
            env_keys.extend_from_slice(env_policy.allowed_env_keys());
            args.push(OsString::from(format!(
                "--allow-env={}",
                env_keys.join(",")
            )));
            if !env_policy.process_spawn().is_empty() {
                args.push(OsString::from(format!(
                    "--allow-run={}",
                    env_policy.process_spawn().join(",")
                )));
            }
            extra_env.push((
                "ZPF_JS_NET_ALLOW".to_string(),
                OsString::from(env_policy.net().join(",")),
            ));
        }
        JsEngineKind::Node => {
            args.push(OsString::from("--no-warnings"));
            args.push(OsString::from(format!("--max-old-space-size={mem_mib}")));
            if engine.version >= Version::new(22, 6, 0) {
                args.push(OsString::from("--experimental-strip-types"));
            }
            if options.debug_inspect {
                // ADR-010：强制仅绑定 127.0.0.1 回环地址
                args.push(OsString::from("--inspect=127.0.0.1:0"));
            }
            if engine.version >= Version::new(22, 13, 0) {
                args.push(OsString::from("--permission"));
            } else {
                args.push(OsString::from("--experimental-permission"));
            }
            for p in &read_list {
                args.push(OsString::from(format!("--allow-fs-read={p}")));
            }
            for p in &write_list {
                args.push(OsString::from(format!("--allow-fs-write={p}")));
            }
            if !env_policy.process_spawn().is_empty() {
                args.push(OsString::from("--allow-child-process"));
            }
            // 03 章 5.3 节：Node 引擎无原生按域名网络沙箱，由 zpf-js-host 安装 fetch 白名单守卫
            extra_env.push((
                "ZPF_JS_NET_ALLOW".to_string(),
                OsString::from(env_policy.net().join(",")),
            ));
        }
    }

    args.push(js_host_script.as_os_str().to_owned());
    args.push(OsString::from("--plugin-id"));
    args.push(OsString::from(plugin_id));
    args.push(OsString::from("--entry"));
    args.push(entry_path.as_os_str().to_owned());
    args.push(OsString::from("--codec"));
    args.push(OsString::from(wire_codec.as_str()));

    (args, extra_env)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deno_and_node_args_enforce_permissions_and_loopback_inspect() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path().join("data/plugins/test.js");
        let perm = format!(
            "net = [\"api.example.com:443\"]\n\"fs.write\" = [\"{}\"]\nenv = [\"FOO\"]\n",
            data.display()
        );
        let policy =
            EnvPolicy::from_permissions(perm.as_bytes(), Path::new("/pkg/index.mjs")).unwrap();
        let opts = JsRuntimeOptions {
            debug_inspect: true,
            ..Default::default()
        };

        let deno_engine = ResolvedEngine {
            kind: JsEngineKind::Deno,
            binary: PathBuf::from("/usr/bin/deno"),
            version: Version::new(2, 1, 0),
        };
        let (deno_args, _) = build_single_plugin_args(
            &deno_engine,
            Path::new("/sdk/bin/zpf-js-host.mjs"),
            Path::new("/pkg/artifacts/index.mjs"),
            "test.js@1.0.0#pub",
            &policy,
            &opts,
            ZppCodec::Msgpack,
        );
        let deno_strs: Vec<String> = deno_args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(deno_strs.iter().any(|s| s == "--cached-only"));
        assert!(deno_strs.iter().any(|s| s == "--inspect=127.0.0.1:0"));
        assert!(deno_strs
            .iter()
            .any(|s| s == "--allow-net=api.example.com:443"));

        let node_engine = ResolvedEngine {
            kind: JsEngineKind::Node,
            binary: PathBuf::from("/usr/bin/node"),
            version: Version::new(22, 23, 5),
        };
        let (node_args, node_env) = build_single_plugin_args(
            &node_engine,
            Path::new("/sdk/bin/zpf-js-host.mjs"),
            Path::new("/pkg/artifacts/index.mjs"),
            "test.js@1.0.0#pub",
            &policy,
            &opts,
            ZppCodec::Msgpack,
        );
        let node_strs: Vec<String> = node_args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(node_strs.iter().any(|s| s == "--permission"));
        assert!(node_strs.iter().any(|s| s == "--inspect=127.0.0.1:0"));
        assert!(node_env
            .iter()
            .any(|(k, v)| k == "ZPF_JS_NET_ALLOW" && v == "api.example.com:443"));
    }

    #[test]
    fn allows_private_node_modules_and_auto_groups_low_risk_plugins() {
        let tmp = tempfile::tempdir().unwrap();
        let pkg_dir = tmp.path().join("my-plugin");
        let node_modules_dir = pkg_dir.join("node_modules");
        std::fs::create_dir_all(node_modules_dir.join("foo")).unwrap();
        let entry = pkg_dir.join("index.ts");
        std::fs::write(&entry, "export default {}").unwrap();

        let low_policy = EnvPolicy::from_permissions(b"", &entry).unwrap();
        let opts = JsRuntimeOptions::default();
        assert_eq!(
            resolve_effective_host_group(&opts, &low_policy),
            DEFAULT_COMMUNITY_HOST_GROUP
        );

        let high_policy =
            EnvPolicy::from_permissions(br#""process.spawn" = ["echo"]"#, &entry).unwrap();
        assert_eq!(resolve_effective_host_group(&opts, &high_policy), "");

        let bun_engine = ResolvedEngine {
            kind: JsEngineKind::Bun,
            binary: PathBuf::from("/usr/local/bin/bun"),
            version: Version::new(1, 2, 0),
        };
        let (bun_args, _) = build_single_plugin_args(
            &bun_engine,
            Path::new("/sdk/bin/zpf-js-host.mjs"),
            &entry,
            "npm:@ok/my-plugin@0.1.0",
            &low_policy,
            &opts,
            ZppCodec::Msgpack,
        );
        let strs: Vec<String> = bun_args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(strs.iter().any(|s| s == "run"));
        assert!(strs.iter().any(|s| s.ends_with("zpf-js-host.mjs")));

        // 验证 Deno 与 Node 沙箱只读白名单均显式包含私有 node_modules 目录
        let nm_str = node_modules_dir.to_string_lossy().into_owned();
        let deno_engine = ResolvedEngine {
            kind: JsEngineKind::Deno,
            binary: PathBuf::from("/usr/bin/deno"),
            version: Version::new(2, 1, 0),
        };
        let (deno_args, _) = build_single_plugin_args(
            &deno_engine,
            Path::new("/sdk/bin/zpf-js-host.mjs"),
            &entry,
            "npm:@ok/my-plugin@0.1.0",
            &low_policy,
            &opts,
            ZppCodec::Msgpack,
        );
        let deno_strs: Vec<String> = deno_args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(deno_strs
            .iter()
            .any(|s| s.starts_with("--allow-read=") && s.contains(&nm_str)));

        let node_engine = ResolvedEngine {
            kind: JsEngineKind::Node,
            binary: PathBuf::from("/usr/bin/node"),
            version: Version::new(22, 23, 5),
        };
        let (node_args, _) = build_single_plugin_args(
            &node_engine,
            Path::new("/sdk/bin/zpf-js-host.mjs"),
            &entry,
            "npm:@ok/my-plugin@0.1.0",
            &low_policy,
            &opts,
            ZppCodec::Msgpack,
        );
        let node_strs: Vec<String> = node_args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(node_strs
            .iter()
            .any(|s| s == &format!("--allow-fs-read={nm_str}")));
    }
}
