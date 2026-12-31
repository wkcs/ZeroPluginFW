//! 将生效权限映射为 Deno `--allow-*`、Node 22+ `--permission` 与 Bun 启动参数（03 章第 5.3–5.4 节）。

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use semver::Version;
use zpf_loader_proc::env_policy::EnvPolicy;
use zpf_loader_proc::options::ProcTransport;
use zpf_zpp::ZppCodec;

use crate::engine::{JsEngineKind, ResolvedEngine};
use crate::options::JsRuntimeOptions;

/// 默认社区共享常驻进程组名称（预留给未来支持启动期全组路径白名单与 Node `--permission` 的自动合池模式）。
pub const DEFAULT_COMMUNITY_HOST_GROUP: &str = "zpf-community-shared";

/// 进程分组策略（严格显式 opt-in）：
/// 默认走独立单进程强沙箱隔离，彻底消除共享进程权限倒挂风险；
/// 仅当非调试且显式配置 `host_group` 时合池共享守护进程（待共享进程支持启动期全组路径白名单与 Node `--permission` 后再默认启用自动合池）。
pub fn resolve_effective_host_group(options: &JsRuntimeOptions, _env_policy: &EnvPolicy) -> String {
    if !options.debug_inspect && !options.host_group.is_empty() {
        options.host_group.clone()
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

/// 推导额外虚拟模块入口所属的只读包根目录：
/// 若 `entry_path` 父目录名为 `src` / `dist` / `lib` / `bin` 且祖父目录存在 `package.json`，返回祖父目录；
/// 否则返回 `entry_path` 所在父目录。
pub fn infer_module_package_root(entry_path: &Path) -> PathBuf {
    let parent = entry_path.parent().unwrap_or_else(|| Path::new("."));
    let is_sub_layout = matches!(
        parent.file_name().and_then(|s| s.to_str()),
        Some("src" | "dist" | "lib" | "bin")
    );
    if is_sub_layout {
        if let Some(grandparent) = parent.parent() {
            if grandparent.join("package.json").is_file() {
                return grandparent.to_path_buf();
            }
        }
    }
    parent.to_path_buf()
}

/// 定位 `@zpf/plugin-sdk` 根目录（`zpf-js-host.mjs` 位于 `<sdk_root>/bin/zpf-js-host.mjs`）。
pub fn infer_sdk_root(js_host_script: &Path) -> PathBuf {
    js_host_script
        .parent()
        .and_then(Path::parent)
        .unwrap_or_else(|| js_host_script.parent().unwrap_or_else(|| Path::new(".")))
        .to_path_buf()
}

pub(crate) fn path_to_file_url(path: &Path) -> String {
    let raw = path.to_string_lossy();
    if raw.starts_with('/') {
        format!("file://{raw}")
    } else {
        format!("file:///{}", raw.replace('\\', "/"))
    }
}

pub(crate) fn canonical_or_self(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// 将 `extra_modules` 序列化为规范化 JSON 文本（供 `ZPF_JS_EXTRA_MODULES` 环境变量透传）。
pub(crate) fn serialize_extra_modules_env(
    extra_modules: &BTreeMap<String, PathBuf>,
) -> Option<String> {
    if extra_modules.is_empty() {
        return None;
    }
    let mut map = serde_json::Map::with_capacity(extra_modules.len());
    for (specifier, path) in extra_modules {
        let canon = canonical_or_self(path);
        map.insert(
            specifier.clone(),
            serde_json::Value::String(canon.to_string_lossy().into_owned()),
        );
    }
    serde_json::to_string(&serde_json::Value::Object(map)).ok()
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
#[allow(clippy::too_many_arguments)]
pub fn build_single_plugin_args(
    engine: &ResolvedEngine,
    js_host_script: &Path,
    entry_path: &Path,
    plugin_id: &str,
    env_policy: &EnvPolicy,
    options: &JsRuntimeOptions,
    wire_codec: ZppCodec,
    extra_modules: &BTreeMap<String, PathBuf>,
) -> (Vec<OsString>, Vec<(String, OsString)>) {
    let pkg_root = infer_plugin_package_root(entry_path);
    let sdk_root = infer_sdk_root(js_host_script);
    let uses_uds = options.transport == ProcTransport::Uds;

    let node_modules_dir = pkg_root.join("node_modules");
    let mut read_paths = vec![
        pkg_root,
        sdk_root.clone(),
        env_policy.plugin_data().to_path_buf(),
        engine.binary.clone(),
    ];
    for mod_entry in extra_modules.values() {
        read_paths.push(mod_entry.clone());
        read_paths.push(infer_module_package_root(mod_entry));
    }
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
    if let Some(extra_modules_json) = serialize_extra_modules_env(extra_modules) {
        extra_env.push((
            "ZPF_JS_EXTRA_MODULES".to_string(),
            OsString::from(extra_modules_json),
        ));
    }

    match engine.kind {
        JsEngineKind::Bun => {
            // Bun 暂不支持 V8 `--max-old-space-size` 及引擎级文件系统/网络权限沙箱，仅通过 ZPF_JS_NET_ALLOW 注入 fetch 白名单守卫；
            // 强制禁用自动安装与 .env 文件加载，保证离线与环境隔离安全边界。
            args.push(OsString::from("run"));
            args.push(OsString::from("--no-install"));
            args.push(OsString::from("--no-env-file"));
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
            let mut imports = serde_json::Map::new();
            imports.insert(
                "@zpf/plugin-sdk".to_string(),
                serde_json::Value::String(path_to_file_url(&sdk_index)),
            );
            for (specifier, entry) in extra_modules {
                if specifier != "@zpf/plugin-sdk" {
                    let canon_entry = canonical_or_self(entry);
                    imports.insert(
                        specifier.clone(),
                        serde_json::Value::String(path_to_file_url(&canon_entry)),
                    );
                }
            }
            let import_map = serde_json::json!({ "imports": imports });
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
            let mut env_keys = vec![
                "ZPF_ZPP_CODEC".to_string(),
                "ZPF_JS_NET_ALLOW".to_string(),
                "ZPF_JS_EXTRA_MODULES".to_string(),
            ];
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
        let empty_modules = BTreeMap::new();
        let (deno_args, _) = build_single_plugin_args(
            &deno_engine,
            Path::new("/sdk/bin/zpf-js-host.mjs"),
            Path::new("/pkg/artifacts/index.mjs"),
            "test.js@1.0.0#pub",
            &policy,
            &opts,
            ZppCodec::Msgpack,
            &empty_modules,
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
            &empty_modules,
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
    fn allows_private_node_modules_and_requires_explicit_host_group() {
        let tmp = tempfile::tempdir().unwrap();
        let pkg_dir = tmp.path().join("my-plugin");
        let node_modules_dir = pkg_dir.join("node_modules");
        std::fs::create_dir_all(node_modules_dir.join("foo")).unwrap();
        let entry = pkg_dir.join("index.ts");
        std::fs::write(&entry, "export default {}").unwrap();

        // 默认空 host_group 一律走独立单进程强沙箱隔离（严格显式 opt-in）
        let low_policy = EnvPolicy::from_permissions(b"", &entry).unwrap();
        let opts = JsRuntimeOptions::default();
        assert_eq!(resolve_effective_host_group(&opts, &low_policy), "");

        // 显式 host_group 且非调试时返回显式组名
        let explicit_group_opts = JsRuntimeOptions {
            host_group: DEFAULT_COMMUNITY_HOST_GROUP.to_string(),
            ..Default::default()
        };
        assert_eq!(
            resolve_effective_host_group(&explicit_group_opts, &low_policy),
            DEFAULT_COMMUNITY_HOST_GROUP
        );

        // 任何权限或 debug_inspect 在默认配置下均保持独立单进程
        let net_policy =
            EnvPolicy::from_permissions(br#"net = ["api.example.com:443"]"#, &entry).unwrap();
        assert_eq!(resolve_effective_host_group(&opts, &net_policy), "");

        let env_pol = EnvPolicy::from_permissions(br#"env = ["API_KEY"]"#, &entry).unwrap();
        assert_eq!(resolve_effective_host_group(&opts, &env_pol), "");

        let read_dir = tmp.path().join("extra-read");
        std::fs::create_dir_all(&read_dir).unwrap();
        let fs_read_policy = EnvPolicy::from_permissions(
            format!("\"fs.read\" = [\"{}\"]\n", read_dir.display()).as_bytes(),
            &entry,
        )
        .unwrap();
        assert_eq!(resolve_effective_host_group(&opts, &fs_read_policy), "");

        let write_dir = tmp.path().join("extra-write");
        let fs_write_policy = EnvPolicy::from_permissions(
            format!("\"fs.write\" = [\"{}\"]\n", write_dir.display()).as_bytes(),
            &entry,
        )
        .unwrap();
        assert_eq!(resolve_effective_host_group(&opts, &fs_write_policy), "");

        let high_policy =
            EnvPolicy::from_permissions(br#""process.spawn" = ["echo"]"#, &entry).unwrap();
        assert_eq!(resolve_effective_host_group(&opts, &high_policy), "");

        let debug_opts = JsRuntimeOptions {
            debug_inspect: true,
            ..Default::default()
        };
        assert_eq!(resolve_effective_host_group(&debug_opts, &low_policy), "");

        let explicit_group_debug_opts = JsRuntimeOptions {
            host_group: "custom-group".to_string(),
            debug_inspect: true,
            ..Default::default()
        };
        assert_eq!(
            resolve_effective_host_group(&explicit_group_debug_opts, &low_policy),
            ""
        );

        let empty_modules = BTreeMap::new();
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
            &empty_modules,
        );
        let strs: Vec<String> = bun_args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(strs.iter().any(|s| s == "run"));
        assert!(strs.iter().any(|s| s == "--no-install"));
        assert!(strs.iter().any(|s| s == "--no-env-file"));
        assert!(strs.iter().any(|s| s.ends_with("zpf-js-host.mjs")));

        // 验证 Deno（按逗号精确切分）与 Node 沙箱只读白名单均显式包含私有 node_modules 目录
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
            &empty_modules,
        );
        let deno_strs: Vec<String> = deno_args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let allow_read = deno_strs
            .iter()
            .find_map(|s| s.strip_prefix("--allow-read="))
            .expect("Deno 应包含 --allow-read");
        assert!(allow_read.split(',').any(|p| p == nm_str));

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
            &empty_modules,
        );
        let node_strs: Vec<String> = node_args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(node_strs
            .iter()
            .any(|s| s == &format!("--allow-fs-read={nm_str}")));
    }

    #[cfg(unix)]
    #[test]
    fn allows_symlinked_node_modules_with_literal_and_canonical_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let real_nm = tmp.path().join("shared-store/node_modules");
        std::fs::create_dir_all(&real_nm).unwrap();
        let pkg_dir = tmp.path().join("sym-plugin");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        let link_nm = pkg_dir.join("node_modules");
        std::os::unix::fs::symlink(&real_nm, &link_nm).unwrap();
        let entry = pkg_dir.join("index.ts");
        std::fs::write(&entry, "export default {}").unwrap();

        let policy = EnvPolicy::from_permissions(b"", &entry).unwrap();
        let opts = JsRuntimeOptions::default();
        let deno_engine = ResolvedEngine {
            kind: JsEngineKind::Deno,
            binary: PathBuf::from("/usr/bin/deno"),
            version: Version::new(2, 1, 0),
        };
        let empty_modules = BTreeMap::new();
        let (deno_args, _) = build_single_plugin_args(
            &deno_engine,
            Path::new("/sdk/bin/zpf-js-host.mjs"),
            &entry,
            "npm:@ok/sym-plugin@0.1.0",
            &policy,
            &opts,
            ZppCodec::Msgpack,
            &empty_modules,
        );
        let deno_strs: Vec<String> = deno_args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let allow_read = deno_strs
            .iter()
            .find_map(|s| s.strip_prefix("--allow-read="))
            .expect("Deno 应包含 --allow-read");
        let entries: Vec<&str> = allow_read.split(',').collect();
        let link_str = link_nm.to_string_lossy().into_owned();
        let real_str = std::fs::canonicalize(&real_nm)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert!(entries.contains(&link_str.as_str()));
        assert!(entries.contains(&real_str.as_str()));
    }

    #[test]
    fn infers_module_package_root_and_injects_extra_modules_for_all_engines() {
        let tmp = tempfile::tempdir().unwrap();
        let pkg_root = tmp.path().join("zeroflow-plugin-sdk");
        let src_dir = pkg_root.join("src");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::write(pkg_root.join("package.json"), r#"{"name":"@zeroflow/plugin-sdk"}"#)
            .unwrap();
        let sdk_entry = src_dir.join("index.mjs");
        std::fs::write(&sdk_entry, "export const x = 1;\n").unwrap();
        let canon_entry = std::fs::canonicalize(&sdk_entry).unwrap();
        let canon_pkg_root = std::fs::canonicalize(&pkg_root).unwrap();

        // src/ 下且祖父目录含 package.json 时应推导为包根
        assert_eq!(infer_module_package_root(&canon_entry), canon_pkg_root);

        // 无 package.json 的独立脚本目录应退回父目录
        let standalone_dir = tmp.path().join("standalone/src");
        std::fs::create_dir_all(&standalone_dir).unwrap();
        let standalone_entry = standalone_dir.join("mod.mjs");
        std::fs::write(&standalone_entry, "export default 1;\n").unwrap();
        assert_eq!(infer_module_package_root(&standalone_entry), standalone_dir);

        let plugin_entry = tmp.path().join("plug/index.mjs");
        std::fs::create_dir_all(plugin_entry.parent().unwrap()).unwrap();
        std::fs::write(&plugin_entry, "export default {};\n").unwrap();
        let policy = EnvPolicy::from_permissions(b"", &plugin_entry).unwrap();
        let opts = JsRuntimeOptions::default();

        let mut extra_modules = std::collections::BTreeMap::new();
        extra_modules.insert("@zeroflow/plugin-sdk".to_string(), canon_entry.clone());

        // 1. Node：--allow-fs-read 包含入口与包根，extra_env 注入 ZPF_JS_EXTRA_MODULES
        let node_engine = ResolvedEngine {
            kind: JsEngineKind::Node,
            binary: PathBuf::from("/usr/bin/node"),
            version: Version::new(23, 11, 0),
        };
        let (node_args, node_env) = build_single_plugin_args(
            &node_engine,
            Path::new("/sdk/bin/zpf-js-host.mjs"),
            &plugin_entry,
            "test.js@1.0.0#local",
            &policy,
            &opts,
            ZppCodec::Msgpack,
            &extra_modules,
        );
        let node_strs: Vec<String> = node_args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(node_strs
            .iter()
            .any(|s| s == &format!("--allow-fs-read={}", canon_entry.display())));
        assert!(node_strs
            .iter()
            .any(|s| s == &format!("--allow-fs-read={}", canon_pkg_root.display())));
        let node_extra_env = node_env
            .iter()
            .find(|(k, _)| k == "ZPF_JS_EXTRA_MODULES")
            .map(|(_, v)| v.to_string_lossy().into_owned())
            .expect("Node 应注入 ZPF_JS_EXTRA_MODULES");
        let parsed_env: serde_json::Value = serde_json::from_str(&node_extra_env).unwrap();
        assert_eq!(
            parsed_env["@zeroflow/plugin-sdk"],
            serde_json::json!(canon_entry.to_string_lossy())
        );

        // 2. Deno：--import-map 含 @zpf/plugin-sdk 与 @zeroflow/plugin-sdk，--allow-read 含包根，--allow-env 含 ZPF_JS_EXTRA_MODULES
        let deno_engine = ResolvedEngine {
            kind: JsEngineKind::Deno,
            binary: PathBuf::from("/usr/bin/deno"),
            version: Version::new(2, 1, 0),
        };
        let (deno_args, deno_env) = build_single_plugin_args(
            &deno_engine,
            Path::new("/sdk/bin/zpf-js-host.mjs"),
            &plugin_entry,
            "test.js@1.0.0#local",
            &policy,
            &opts,
            ZppCodec::Msgpack,
            &extra_modules,
        );
        let deno_strs: Vec<String> = deno_args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let import_map_raw = deno_strs
            .iter()
            .find_map(|s| s.strip_prefix("--import-map=data:application/json,"))
            .expect("Deno 应包含 --import-map");
        let import_map: serde_json::Value = serde_json::from_str(import_map_raw).unwrap();
        assert!(import_map["imports"]["@zpf/plugin-sdk"].is_string());
        assert_eq!(
            import_map["imports"]["@zeroflow/plugin-sdk"],
            serde_json::json!(path_to_file_url(&canon_entry))
        );
        let deno_allow_read = deno_strs
            .iter()
            .find_map(|s| s.strip_prefix("--allow-read="))
            .expect("Deno 应包含 --allow-read");
        assert!(deno_allow_read
            .split(',')
            .any(|p| p == canon_pkg_root.to_string_lossy()));
        let deno_allow_env = deno_strs
            .iter()
            .find_map(|s| s.strip_prefix("--allow-env="))
            .expect("Deno 应包含 --allow-env");
        assert!(deno_allow_env
            .split(',')
            .any(|k| k == "ZPF_JS_EXTRA_MODULES"));
        assert!(deno_env
            .iter()
            .any(|(k, _)| k == "ZPF_JS_EXTRA_MODULES"));

        // 3. Bun：同样注入 ZPF_JS_EXTRA_MODULES
        let bun_engine = ResolvedEngine {
            kind: JsEngineKind::Bun,
            binary: PathBuf::from("/usr/local/bin/bun"),
            version: Version::new(1, 3, 6),
        };
        let (_, bun_env) = build_single_plugin_args(
            &bun_engine,
            Path::new("/sdk/bin/zpf-js-host.mjs"),
            &plugin_entry,
            "test.js@1.0.0#local",
            &policy,
            &opts,
            ZppCodec::Msgpack,
            &extra_modules,
        );
        assert!(bun_env.iter().any(|(k, _)| k == "ZPF_JS_EXTRA_MODULES"));
    }
}
