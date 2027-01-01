//! `zpf.kernel/ext@2.0.0` 与层级 `EffectScope` 跨运行时一致性集成测试（`native` / `proc` / `js` / `wasm`）。
//!
//! 通过 `EmbeddedKernel` 同时加载 4 种真实运行时探针插件，接入同一套宿主 Hook 点与扩展点
//! （`test.cross.gate`、`test.cross.collect`、`test.cross.obs`、`test.cross.ext`），验证：
//! 1. 混合链调度顺序按 `priority` 确定性执行（含 `native` 改写 `updated_input` 传给 `proc`、`js` 阻断、`wasm` 收集）；
//! 2. `matcher` 不匹配时 `js` 与 `proc` 子进程零调用证明；
//! 3. 各运行时创建的嵌套 `scope.child("tmp")` 释放后立即撤销对应订阅与贡献，父作用域继续存活；
//! 4. 插件热卸载与 `SIGKILL` 故障隔离后，内核自动清空其全部点/订阅/贡献且邻居健康存活。

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tempfile::TempDir;
use zpf_codec::serde_support::{from_slice as cbor_from_slice, to_vec as cbor_to_vec};
use zpf_kernel::boot::HOST_TARGET;
use zpf_kernel::embedded::EmbeddedKernel;
use zpf_kernel::error::Result as KernelResult;
use zpf_kernel::ext::{
    Decision, DecisionOutcome, FailPolicy, FireContext, HookMode, HookOutcome, HookPointSpec,
};
use zpf_kernel::grants::KernelPermissions;
use zpf_kernel::security::{SecurityPolicy, TrustLevel};
use zpf_kernel::state::PluginState;
use zpf_sdk::{
    async_trait, static_plugin, BindMode, Call, Codec, Error as SdkError,
    HostContext as SdkHostContext, InvokeOpts as SdkInvokeOpts, Plugin as SdkPlugin,
    Reply as SdkReply, Result as SdkResult, StaticPlugin,
};

const JS_PROBE_MANIFEST: &str = include_str!("../plugins/js-hook-probe/zpf.toml");
const JS_PROBE_ENTRY: &str = include_str!("../plugins/js-hook-probe/index.mjs");
const WASM_PROBE_MANIFEST: &str = include_str!("../plugins/hook-probe-wasm/zpf.toml");

fn workspace_root() -> PathBuf {
    let start = Path::new(env!("CARGO_MANIFEST_DIR"));
    start
        .ancestors()
        .find(|dir| {
            fs::read_to_string(dir.join("Cargo.toml"))
                .is_ok_and(|text| text.contains("[workspace]"))
        })
        .unwrap_or_else(|| panic!("在 {} 之上找不到工作区根目录", start.display()))
        .to_path_buf()
}

fn hook_probe_cdylib_path() -> &'static Path {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT.get_or_init(|| {
        let root = workspace_root();
        let target_dir = root.join("target").join("zpf-conformance-plugins");
        let output = Command::new(env!("CARGO"))
            .current_dir(&root)
            .args(["build", "--offline", "--manifest-path"])
            .arg(root.join("Cargo.toml"))
            .arg("--target-dir")
            .arg(&target_dir)
            .args(["-p", "hook-probe", "--features", "hook-probe/zpf_export"])
            .output()
            .expect("启动 cargo build 构建 hook-probe 失败");
        assert!(
            output.status.success(),
            "构建 hook-probe cdylib 失败:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let file = format!(
            "{}hook_probe{}",
            std::env::consts::DLL_PREFIX,
            std::env::consts::DLL_SUFFIX
        );
        let path = target_dir.join("debug").join(file);
        assert!(path.is_file(), "构建后找不到 {}", path.display());
        path
    })
}

fn plugin_host_bin_path() -> &'static Path {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT.get_or_init(|| {
        let root = workspace_root();
        let target_dir = root.join("target").join("zpf-conformance-proc-host");
        let output = Command::new(env!("CARGO"))
            .current_dir(&root)
            .args(["build", "--offline", "--manifest-path"])
            .arg(root.join("Cargo.toml"))
            .arg("--target-dir")
            .arg(&target_dir)
            .args(["-p", "zpf-plugin-host"])
            .output()
            .expect("启动 cargo build 构建 zpf-plugin-host 失败");
        assert!(
            output.status.success(),
            "构建 zpf-plugin-host 失败:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let path = target_dir
            .join("debug")
            .join(format!("zpf-plugin-host{}", std::env::consts::EXE_SUFFIX));
        assert!(path.is_file(), "构建后找不到 {}", path.display());
        path
    })
}

fn hook_probe_wasm_path() -> &'static Path {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT.get_or_init(|| {
        let root = workspace_root();
        let target_dir = root.join("target").join("zpf-conformance-wasm");
        let manifest = root.join("crates/zpf-conformance/plugins/hook-probe-wasm/Cargo.toml");
        let output = Command::new(env!("CARGO"))
            .current_dir(&root)
            .env_remove("RUSTFLAGS")
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .args(["build", "--offline", "--manifest-path"])
            .arg(&manifest)
            .args(["--target", "wasm32-wasip2", "--target-dir"])
            .arg(&target_dir)
            .output()
            .expect("启动 cargo build 构建 hook-probe-wasm 失败");
        assert!(
            output.status.success(),
            "构建 hook-probe-wasm 组件失败:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let path = target_dir
            .join("wasm32-wasip2/debug")
            .join("hook_probe_wasm.wasm");
        assert!(path.is_file(), "构建后找不到 {}", path.display());
        path
    })
}

fn js_host_script_path() -> PathBuf {
    let p = workspace_root().join("packages/plugin-sdk/bin/zpf-js-host.mjs");
    assert!(p.is_file(), "找不到 zpf-js-host.mjs: {}", p.display());
    p
}

fn cbor_str_map(pairs: &[(&str, &str)]) -> Vec<u8> {
    let map: BTreeMap<&str, &str> = pairs.iter().copied().collect();
    cbor_to_vec(&map).expect("编码 CBOR Map 失败")
}

fn decode_str_map(bytes: &[u8]) -> BTreeMap<String, String> {
    cbor_from_slice(bytes).expect("解码 CBOR Map 失败")
}

fn hook_grants_table() -> toml::Table {
    toml::from_str(
        r#"
"hooks.declare" = ["test.probe.>"]
"hooks.gate" = ["test.cross.>"]
"hooks.collect" = ["test.cross.>"]
"hooks.observe" = ["test.cross.>"]
"#,
    )
    .expect("解析测试 kernel_grants 失败")
}

fn effective_perms_with_data_dir(data_dir: &Path) -> Bytes {
    fs::create_dir_all(data_dir).unwrap();
    let mut tbl = toml::Table::new();
    tbl.insert(
        "fs.write".into(),
        toml::Value::Array(vec![toml::Value::String(
            data_dir.to_string_lossy().into_owned(),
        )]),
    );
    Bytes::from(toml::to_string(&tbl).expect("序列化 effective_perms 失败"))
}

fn parse_stats(raw: &str) -> BTreeMap<String, String> {
    raw.split(';')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn stat_usize(stats: &BTreeMap<String, String>, key: &str) -> usize {
    stats
        .get(key)
        .unwrap_or_else(|| panic!("stats 缺少字段 `{key}`: {stats:?}"))
        .parse::<usize>()
        .unwrap_or_else(|e| panic!("stats 字段 `{key}` 不是整数: {e}"))
}

async fn wait_until<F>(timeout: Duration, desc: &str, mut cond: F)
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + timeout;
    loop {
        if cond() {
            return;
        }
        assert!(Instant::now() < deadline, "等待超时: {desc}");
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

// 为 4 个测试各自声明独立驱动插件类型，确保多线程并发测试不共享全局静态槽位。
macro_rules! define_driver {
    ($mod_name:ident, $plugin_name:literal) => {
        mod $mod_name {
            use super::*;

            static CTX: Mutex<Option<SdkHostContext>> = Mutex::new(None);

            pub struct Driver;

            const MANIFEST: &str = concat!(
                "schema = 2\n\n[plugin]\nname = \"",
                $plugin_name,
                "\"\nversion = \"1.0.0\"\norigin = \"local:test-cross-driver\"\n\n",
                "[runtime]\nloader = \"native\"\n\n",
                "[runtime.native.targets]\n\"placeholder-target\" = \"placeholder/libdriver\"\n\n",
                "[[requires]]\ninterface = \"test.cross.probe/ctrl@^1\"\ncardinality = \"many\"\nwhen = \"lazy\"\n"
            );

            #[async_trait]
            impl SdkPlugin for Driver {
                async fn init(ctx: &SdkHostContext) -> SdkResult<Self> {
                    *CTX.lock().unwrap() = Some(ctx.clone());
                    Ok(Self)
                }

                async fn invoke(&self, call: Call) -> SdkResult<SdkReply> {
                    Err(SdkError::invalid_argument(call.method))
                }
            }

            pub static STATIC: StaticPlugin = static_plugin::<Driver>(MANIFEST);

            pub fn take_ctx() -> SdkHostContext {
                CTX.lock().unwrap().take().expect("驱动插件尚未完成 init")
            }
        }
    };
}

define_driver!(drv_order, "test.cross.drv-order");
define_driver!(drv_matcher, "test.cross.drv-matcher");
define_driver!(drv_scope, "test.cross.drv-scope");
define_driver!(drv_fault, "test.cross.drv-fault");

struct CrossEnv {
    _tmp: TempDir,
    ek: EmbeddedKernel,
    driver: SdkHostContext,
    #[cfg_attr(not(unix), allow(dead_code))]
    proc_data_dir: PathBuf,
}

impl CrossEnv {
    async fn start(driver_static: &'static StaticPlugin, take_ctx: fn() -> SdkHostContext) -> Self {
        let tmp = tempfile::Builder::new()
            .prefix("zpf-cross-ext-")
            .tempdir()
            .expect("创建临时目录失败");

        let probe_lib = hook_probe_cdylib_path();
        let host_bin = plugin_host_bin_path();
        let probe_wasm = hook_probe_wasm_path();
        let js_host = js_host_script_path();

        let proc_loader_cfg = {
            let mut tbl = toml::Table::new();
            tbl.insert(
                "host_bin".into(),
                toml::Value::String(host_bin.to_string_lossy().into_owned()),
            );
            Bytes::from(toml::to_string(&tbl).unwrap())
        };
        let js_loader_cfg = {
            let mut tbl = toml::Table::new();
            tbl.insert(
                "js_host".into(),
                toml::Value::String(js_host.to_string_lossy().into_owned()),
            );
            Bytes::from(toml::to_string(&tbl).unwrap())
        };

        let ek = EmbeddedKernel::builder()
            .security_policy(SecurityPolicy::dev_default())
            .host_contract_package("test.cross.probe")
            .with_loader_plugin(&zpf_loader_wasm::PLUGIN)
            .with_loader_plugin_config(&zpf_loader_proc::PLUGIN, proc_loader_cfg)
            .with_loader_plugin_config(&zpf_loader_js::PLUGIN, js_loader_cfg)
            .static_core_plugin(driver_static)
            .declare_hook_point(HookPointSpec {
                id: "test.cross.gate".into(),
                mode: HookMode::Gate,
                payload_type: String::new(),
                matcher_field: Some("tool".into()),
                timeout_ms: Some(5000),
                fail: FailPolicy::Closed,
                aliases: Vec::new(),
                doc: "跨运行时门禁测试点".into(),
            })
            .declare_hook_point(HookPointSpec {
                id: "test.cross.collect".into(),
                mode: HookMode::Collect,
                payload_type: String::new(),
                matcher_field: None,
                timeout_ms: Some(5000),
                fail: FailPolicy::Closed,
                aliases: Vec::new(),
                doc: "跨运行时并发收集测试点".into(),
            })
            .declare_hook_point(HookPointSpec {
                id: "test.cross.obs".into(),
                mode: HookMode::Observe,
                payload_type: String::new(),
                matcher_field: None,
                timeout_ms: Some(5000),
                fail: FailPolicy::Open,
                aliases: Vec::new(),
                doc: "跨运行时观测事件点".into(),
            })
            .declare_extension_point("test.cross.ext", None)
            .build()
            .await
            .expect("构建四运行时 EmbeddedKernel 失败");

        let driver = take_ctx();
        let grants = hook_grants_table();
        let lib_file = probe_lib
            .file_name()
            .expect("动态库文件名存在")
            .to_string_lossy();

        // 1. 安装 native 运行时探针（priority 10，改写 updated_input）
        let native_dir = tmp.path().join("plugins/native-probe");
        fs::create_dir_all(native_dir.join("artifacts")).unwrap();
        fs::copy(probe_lib, native_dir.join("artifacts").join(&*lib_file)).unwrap();
        fs::write(
            native_dir.join("zpf.toml"),
            format!(
                r#"schema = 2

[plugin]
name = "test.probe.native"
version = "1.0.0"
origin = "local:hook-probe-native"

[runtime]
loader = "native"

[runtime.native.targets]
"{HOST_TARGET}" = "artifacts/{lib_file}"

[runtime.lifecycle]
restart = "never"

[permissions.hooks]
declare = ["test.probe.native.>"]
gate = ["test.cross.>"]
collect = ["test.cross.>"]
observe = ["test.cross.>"]

[[provides]]
interface = "test.cross.probe/ctrl@1.0.0"
"#
            ),
        )
        .unwrap();
        let native_cfg = Bytes::from_static(
            b"role=native\ngate_priority=10\ncollect_priority=10\ntmp_collect_priority=110\nrewrite_gate=true\nown_point=test.probe.native.own\n",
        );
        ek.install_dir_with_kernel_grants(
            &native_dir,
            TrustLevel::Verified,
            Bytes::new(),
            &grants,
            native_cfg,
        )
        .await
        .expect("安装 native 探针失败");

        // 2. 安装 proc 子进程探针（复用同一动态库，priority 20，matcher = "proc-hit|all"）
        let proc_dir = tmp.path().join("plugins/proc-probe");
        fs::create_dir_all(proc_dir.join("artifacts")).unwrap();
        fs::copy(probe_lib, proc_dir.join("artifacts").join(&*lib_file)).unwrap();
        fs::write(
            proc_dir.join("zpf.toml"),
            format!(
                r#"schema = 2

[plugin]
name = "test.probe.proc"
version = "1.0.0"
origin = "local:hook-probe-proc"

[runtime]
loader = "proc"
entry = "artifacts/{lib_file}"

[runtime.lifecycle]
restart = "never"

[permissions.hooks]
declare = ["test.probe.proc.>"]
gate = ["test.cross.>"]
collect = ["test.cross.>"]
observe = ["test.cross.>"]

[[provides]]
interface = "test.cross.probe/ctrl@1.0.0"
"#
            ),
        )
        .unwrap();
        let proc_data_dir = tmp.path().join("plugin-data/test.probe.proc");
        let proc_cfg = Bytes::from_static(
            b"role=proc\ngate_priority=20\ngate_matcher=proc-hit|all\ngate_decision=ask\ngate_reason=proc-checked\ncollect_priority=20\ntmp_collect_priority=120\nown_point=test.probe.proc.own\n",
        );
        ek.install_dir_with_kernel_grants(
            &proc_dir,
            TrustLevel::Verified,
            effective_perms_with_data_dir(&proc_data_dir),
            &grants,
            proc_cfg,
        )
        .await
        .expect("安装 proc 探针失败");

        // 3. 安装 js 子进程探针（零构建 ESM，priority 30，matcher = "blockme"）
        let js_dir = tmp.path().join("plugins/js-probe");
        fs::create_dir_all(&js_dir).unwrap();
        fs::write(js_dir.join("zpf.toml"), JS_PROBE_MANIFEST).unwrap();
        fs::write(js_dir.join("index.mjs"), JS_PROBE_ENTRY).unwrap();
        let js_data_dir = tmp.path().join("plugin-data/test.probe.js");
        ek.install_dir_with_kernel_grants(
            &js_dir,
            TrustLevel::Verified,
            effective_perms_with_data_dir(&js_data_dir),
            &grants,
            Bytes::new(),
        )
        .await
        .expect("安装 js 探针失败");

        // 4. 安装 wasm 组件探针（wasm32-wasip2，priority 40）
        let wasm_dir = tmp.path().join("plugins/wasm-probe");
        fs::create_dir_all(wasm_dir.join("artifacts")).unwrap();
        fs::write(wasm_dir.join("zpf.toml"), WASM_PROBE_MANIFEST).unwrap();
        fs::copy(probe_wasm, wasm_dir.join("artifacts/hook_probe_wasm.wasm")).unwrap();
        let wasm_data_dir = tmp.path().join("plugin-data/test.probe.wasm");
        ek.install_dir_with_kernel_grants(
            &wasm_dir,
            TrustLevel::Verified,
            effective_perms_with_data_dir(&wasm_data_dir),
            &grants,
            Bytes::new(),
        )
        .await
        .expect("安装 wasm 探针失败");

        Self {
            _tmp: tmp,
            ek,
            driver,
            proc_data_dir,
        }
    }

    async fn fire(
        &self,
        point: &str,
        payload: Vec<u8>,
        ctx: FireContext,
    ) -> KernelResult<HookOutcome> {
        let host = self.ek.kernel().host_context();
        self.ek
            .ext()
            .fire(
                host.caller(),
                &KernelPermissions::full_host(),
                true,
                point,
                payload,
                ctx,
                Vec::new(),
                None,
                None,
            )
            .await
    }

    async fn call_ctrl(&self, runtime: &str, method: &str, payload: &[u8]) -> SdkResult<String> {
        let sel = format!("runtime={runtime}");
        let svc = self
            .driver
            .lookup_one("test.cross.probe/ctrl@^1", &sel, BindMode::Rebindable)?;
        let res = self
            .driver
            .invoke(
                svc,
                method,
                Bytes::copy_from_slice(payload),
                Codec::Raw,
                SdkInvokeOpts::default(),
            )
            .await;
        let _ = self.driver.release(svc);
        res.map(|rep| String::from_utf8_lossy(&rep.payload).into_owned())
    }

    async fn stats(&self, runtime: &str) -> BTreeMap<String, String> {
        let raw = self
            .call_ctrl(runtime, "stats", b"")
            .await
            .unwrap_or_else(|e| panic!("读取 {runtime} 统计失败: {e}"));
        parse_stats(&raw)
    }

    async fn shutdown(self) {
        drop(self.driver);
        self.ek.shutdown().await.expect("关闭 EmbeddedKernel 失败");
    }
}

/// 场景 1：四种运行时（`native` / `proc` / `js` / `wasm`）混合链调度按 `priority` 确定性执行。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_runtime_priority_order_gate_rewrite_collect_and_observe() {
    let env = CrossEnv::start(&drv_order::STATIC, drv_order::take_ctx).await;

    // 1. Collect：4 个运行时父/子作用域共 8 条订阅并发执行，返回严格按 priority 升序拼接
    let collect_out = env
        .fire(
            "test.cross.collect",
            b"gather".to_vec(),
            FireContext::default(),
        )
        .await
        .unwrap();
    let collect_items: Vec<String> = collect_out
        .context
        .iter()
        .map(|b| String::from_utf8(b.clone()).unwrap())
        .collect();
    assert_eq!(
        collect_items,
        vec![
            "collect:native:root",
            "collect:proc:root",
            "collect:js:root",
            "collect:wasm:root",
            "collect:native:tmp",
            "collect:proc:tmp",
            "collect:js:tmp",
            "collect:wasm:tmp",
        ]
    );

    // 2. Gate（tool = "all"）：native(p10 改写) -> proc(p20 复核改写载荷并 Ask) -> [js 过滤] -> wasm(p40 Allow)
    let gate_all = env
        .fire(
            "test.cross.gate",
            cbor_str_map(&[("tool", "all"), ("arg", "v0")]),
            FireContext::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        gate_all.decision,
        Some(DecisionOutcome {
            kind: Decision::Ask,
            reason: Some("proc-checked".into()),
        })
    );
    let updated = decode_str_map(gate_all.updated_input.as_deref().unwrap());
    assert_eq!(updated.get("arg").map(String::as_str), Some("v0+native"));
    let gate_ctx: Vec<String> = gate_all
        .context
        .iter()
        .map(|b| String::from_utf8(b.clone()).unwrap())
        .collect();
    assert_eq!(gate_ctx, vec!["gate:native", "gate:proc", "gate:wasm"]);
    // 证明 proc 子进程确实收到了 native 改写后的 updated_input
    let proc_stats = env.stats("proc").await;
    assert_eq!(
        proc_stats.get("last_arg").map(String::as_str),
        Some("v0+native")
    );

    // 3. Gate（tool = "blockme"）：native(p10 Allow) -> [proc 不匹配] -> js(p30 Deny 短路下游同样匹配 blockme 的 wasm(p40))
    let wasm_gate_before_block = stat_usize(&env.stats("wasm").await, "gate");
    assert_eq!(wasm_gate_before_block, 1);
    let gate_block = env
        .fire(
            "test.cross.gate",
            cbor_str_map(&[("tool", "blockme"), ("arg", "rm")]),
            FireContext::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        gate_block.decision,
        Some(DecisionOutcome {
            kind: Decision::Deny,
            reason: Some("js-blocked".into()),
        })
    );
    let block_ctx: Vec<String> = gate_block
        .context
        .iter()
        .map(|b| String::from_utf8(b.clone()).unwrap())
        .collect();
    assert_eq!(block_ctx, vec!["gate:native", "gate:js"]);
    assert_eq!(
        stat_usize(&env.stats("wasm").await, "gate"),
        wasm_gate_before_block,
        "js(p30) 返回 Deny 后必须短路下游匹配 blockme 的 wasm(p40) 处理器"
    );

    // 4. Observe（await_observers = true）：4 种运行时全部收到观测事件
    env.fire(
        "test.cross.obs",
        b"ping".to_vec(),
        FireContext {
            attrs: Vec::new(),
            await_observers: true,
        },
    )
    .await
    .unwrap();
    for rt in ["native", "proc", "js", "wasm"] {
        let st = env.stats(rt).await;
        assert_eq!(stat_usize(&st, "obs"), 1, "运行时 {rt} 应收到 1 次 observe");
    }

    env.shutdown().await;
}

/// 场景 2：`matcher` 不匹配时 `js` 与 `proc` 子进程零调用证明。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_runtime_matcher_pushdown_zero_invocations_for_js_and_proc() {
    let env = CrossEnv::start(&drv_matcher::STATIC, drv_matcher::take_ctx).await;

    // 连续触发 3 次不匹配 proc(`proc-hit|all`)、js(`blockme`)、wasm(`all`) 的 tool="noop"
    for _ in 0..3 {
        let out = env
            .fire(
                "test.cross.gate",
                cbor_str_map(&[("tool", "noop"), ("arg", "safe")]),
                FireContext::default(),
            )
            .await
            .unwrap();
        assert_eq!(out.decision.as_ref().map(|d| d.kind), Some(Decision::Allow));
    }

    assert_eq!(stat_usize(&env.stats("native").await, "gate"), 3);
    assert_eq!(
        stat_usize(&env.stats("proc").await, "gate"),
        0,
        "matcher 不匹配时 proc 子进程调用计数必须严格为 0"
    );
    assert_eq!(
        stat_usize(&env.stats("js").await, "gate"),
        0,
        "matcher 不匹配时 js 子进程调用计数必须严格为 0"
    );
    assert_eq!(
        stat_usize(&env.stats("wasm").await, "gate"),
        0,
        "matcher 不匹配时 wasm 组件调用计数必须严格为 0"
    );

    // 仅命中 proc 的 matcher（tool = "proc-hit"）-> proc=+1，js 仍严格为 0
    let proc_only = env
        .fire(
            "test.cross.gate",
            cbor_str_map(&[("tool", "proc-hit"), ("arg", "check")]),
            FireContext::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        proc_only.decision.as_ref().map(|d| d.kind),
        Some(Decision::Ask)
    );
    assert_eq!(stat_usize(&env.stats("proc").await, "gate"), 1);
    assert_eq!(stat_usize(&env.stats("js").await, "gate"), 0);

    // 仅命中 js 的 matcher（tool = "blockme"）-> js=+1，proc 保持 1 不变
    let js_only = env
        .fire(
            "test.cross.gate",
            cbor_str_map(&[("tool", "blockme"), ("arg", "halt")]),
            FireContext::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        js_only.decision.as_ref().map(|d| d.kind),
        Some(Decision::Deny)
    );
    assert_eq!(stat_usize(&env.stats("js").await, "gate"), 1);
    assert_eq!(stat_usize(&env.stats("proc").await, "gate"), 1);

    env.shutdown().await;
}

/// 场景 3：全部 4 种运行时创建的嵌套 `scope.child("tmp")` 释放后立即撤销临时订阅与贡献，父作用域仍存活。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_runtime_nested_child_scope_revocation_preserves_parent() {
    let env = CrossEnv::start(&drv_scope::STATIC, drv_scope::take_ctx).await;

    assert_eq!(
        env.ek.ext().list_subscriptions("test.cross.collect").len(),
        8
    );
    assert_eq!(env.ek.ext().list_contributions("test.cross.ext").len(), 8);

    // 依次释放 4 种运行时的子作用域 scope.child("tmp")
    let cases = [
        ("native", "native-collect-tmp", "contrib:native:tmp", 7),
        ("proc", "proc-collect-tmp", "contrib:proc:tmp", 6),
        ("js", "js-collect-tmp", "contrib:js:tmp", 5),
        ("wasm", "wasm-collect-tmp", "contrib:wasm:tmp", 4),
    ];

    for (rt, tmp_handler, tmp_contrib, expected_remaining) in cases {
        let reply = env.call_ctrl(rt, "drop-child-scope", b"").await.unwrap();
        assert_eq!(reply, "dropped", "运行时 {rt} 释放子作用域应成功");

        wait_until(
            Duration::from_secs(3),
            &format!("等待 {rt} 子作用域撤销订阅与贡献"),
            || {
                let subs = env.ek.ext().list_subscriptions("test.cross.collect");
                let contribs = env.ek.ext().list_contributions("test.cross.ext");
                subs.len() == expected_remaining
                    && contribs.len() == expected_remaining
                    && subs.iter().all(|s| s.sub.handler != tmp_handler)
                    && contribs
                        .iter()
                        .all(|c| c.descriptor != tmp_contrib.as_bytes())
            },
        )
        .await;
    }

    // 所有 4 个运行时的父作用域订阅与贡献均保持存活
    let after = env
        .fire(
            "test.cross.collect",
            b"after-drop".to_vec(),
            FireContext::default(),
        )
        .await
        .unwrap();
    let items: Vec<String> = after
        .context
        .iter()
        .map(|b| String::from_utf8(b.clone()).unwrap())
        .collect();
    assert_eq!(
        items,
        vec![
            "collect:native:root",
            "collect:proc:root",
            "collect:js:root",
            "collect:wasm:root",
        ]
    );

    let root_contribs: Vec<String> = env
        .ek
        .ext()
        .list_contributions("test.cross.ext")
        .into_iter()
        .map(|c| String::from_utf8(c.descriptor).unwrap())
        .collect();
    assert_eq!(root_contribs.len(), 4);
    for expected in [
        "contrib:native:root",
        "contrib:proc:root",
        "contrib:js:root",
        "contrib:wasm:root",
    ] {
        assert!(
            root_contribs.iter().any(|s| s == expected),
            "父作用域贡献 {expected} 不应被误撤销: {root_contribs:?}"
        );
    }

    env.shutdown().await;
}

/// 场景 4：插件热卸载与 `SIGKILL` 故障隔离后，内核自动清空其全部点/订阅/贡献且邻居保持健康。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_runtime_hot_unload_and_sigkill_fault_isolation_cleanup() {
    let env = CrossEnv::start(&drv_fault::STATIC, drv_fault::take_ctx).await;

    // 卸载前确认各插件声明的自有点均存在
    let init_points: Vec<String> = env
        .ek
        .ext()
        .list_points(Some("test.probe."))
        .into_iter()
        .map(|p| p.id)
        .collect();
    assert_eq!(
        init_points,
        vec![
            "test.probe.js.own",
            "test.probe.native.own",
            "test.probe.proc.own",
            "test.probe.wasm.own",
        ]
    );

    // 1. 热卸载 wasm 与 js 插件：其自有 Hook 点、全部订阅、全部贡献立刻归零
    for (plugin_name, own_point) in [
        ("test.probe.wasm", "test.probe.wasm.own"),
        ("test.probe.js", "test.probe.js.own"),
    ] {
        env.ek
            .unload_plugin(plugin_name)
            .await
            .unwrap_or_else(|e| panic!("热卸载 {plugin_name} 失败: {e}"));
        assert!(
            env.ek
                .ext()
                .list_points(Some("test.probe."))
                .iter()
                .all(|p| p.id != own_point),
            "热卸载 {plugin_name} 后其声明的点 {own_point} 必须已清空"
        );
        for pt in ["test.cross.gate", "test.cross.collect", "test.cross.obs"] {
            assert!(
                env.ek
                    .ext()
                    .list_subscriptions(pt)
                    .iter()
                    .all(|s| s.subscriber != plugin_name),
                "热卸载 {plugin_name} 后在 {pt} 上不得残留订阅"
            );
        }
        assert!(
            env.ek
                .ext()
                .list_contributions("test.cross.ext")
                .iter()
                .all(|c| c.owner != plugin_name),
            "热卸载 {plugin_name} 后不得残留扩展贡献"
        );
    }

    // 2. Unix 下对正在执行 sleep 的 proc 子进程发送 SIGKILL，验证故障隔离与自动清空点/订阅/贡献
    #[cfg(unix)]
    {
        let proc_ctrl = env
            .driver
            .lookup_one("test.cross.probe/ctrl@^1", "runtime=proc", BindMode::Sticky)
            .unwrap();
        let drv_clone = env.driver.clone();
        let sleep_task = tokio::spawn(async move {
            let res = drv_clone
                .invoke(
                    proc_ctrl,
                    "sleep",
                    Bytes::from_static(b"600000"),
                    Codec::Raw,
                    SdkInvokeOpts::default(),
                )
                .await;
            let _ = drv_clone.release(proc_ctrl);
            res
        });

        // 等待 sleep 真正进入 proc 子进程处理函数
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Ok(cnt) = env.call_ctrl("proc", "sleep-started", b"").await {
                if cnt.trim() == "1" {
                    break;
                }
            }
            assert!(Instant::now() < deadline, "等待 proc 子进程进入 sleep 超时");
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        let pid = zpf_loader_proc::child_pid_for_data_dir(&env.proc_data_dir)
            .expect("应能按唯一插件数据目录查到 proc 子进程 PID");
        unsafe {
            libc::kill(pid as i32, libc::SIGKILL);
        }

        let sleep_err = tokio::time::timeout(Duration::from_secs(5), sleep_task)
            .await
            .expect("SIGKILL 后在途调用未及时返回")
            .unwrap()
            .expect_err("被强杀 proc 子进程的在途调用必须失败");
        // 按内核 I4 故障隔离不变量：下游插件故障向上游插件调用方映射为 Unavailable，不牵连上游自身状态
        assert_eq!(
            sleep_err.code,
            zpf_sdk::ErrorCode::Unavailable,
            "{sleep_err}"
        );
        assert!(
            sleep_err.message.contains("下游插件故障"),
            "错误消息应体现下游插件故障: {sleep_err}"
        );

        wait_until(
            Duration::from_secs(5),
            "等待 proc 插件状态转为 Failed 并清空其全部点/订阅/贡献",
            || {
                env.ek.kernel().state("test.probe.proc") == Some(PluginState::Failed)
                    && env
                        .ek
                        .ext()
                        .list_points(Some("test.probe."))
                        .iter()
                        .all(|p| p.id != "test.probe.proc.own")
                    && env
                        .ek
                        .ext()
                        .list_subscriptions("test.cross.gate")
                        .iter()
                        .all(|s| s.subscriber != "test.probe.proc")
                    && env
                        .ek
                        .ext()
                        .list_subscriptions("test.cross.collect")
                        .iter()
                        .all(|s| s.subscriber != "test.probe.proc")
                    && env
                        .ek
                        .ext()
                        .list_subscriptions("test.cross.obs")
                        .iter()
                        .all(|s| s.subscriber != "test.probe.proc")
                    && env
                        .ek
                        .ext()
                        .list_contributions("test.cross.ext")
                        .iter()
                        .all(|c| c.owner != "test.probe.proc")
            },
        )
        .await;
    }

    // 非 Unix 平台无 SIGKILL，显式热卸载 proc 插件并执行与 Unix 等价的全部清理断言
    #[cfg(not(unix))]
    {
        env.ek
            .unload_plugin("test.probe.proc")
            .await
            .expect("非 Unix 平台热卸载 test.probe.proc 失败");
        assert!(env
            .ek
            .ext()
            .list_points(Some("test.probe."))
            .iter()
            .all(|p| p.id != "test.probe.proc.own"));
        for pt in ["test.cross.gate", "test.cross.collect", "test.cross.obs"] {
            assert!(env
                .ek
                .ext()
                .list_subscriptions(pt)
                .iter()
                .all(|s| s.subscriber != "test.probe.proc"));
        }
        assert!(env
            .ek
            .ext()
            .list_contributions("test.cross.ext")
            .iter()
            .all(|c| c.owner != "test.probe.proc"));
    }

    // 3. 存活的 native 插件完全不受牵连，仍正常处理 Hook
    assert_eq!(
        env.ek.kernel().state("test.probe.native"),
        Some(PluginState::Active)
    );
    let survive_collect = env
        .fire(
            "test.cross.collect",
            b"still-alive".to_vec(),
            FireContext::default(),
        )
        .await
        .unwrap();
    let survive_items: Vec<String> = survive_collect
        .context
        .iter()
        .map(|b| String::from_utf8(b.clone()).unwrap())
        .collect();
    assert_eq!(
        survive_items,
        vec!["collect:native:root", "collect:native:tmp"]
    );

    let survive_gate = env
        .fire(
            "test.cross.gate",
            cbor_str_map(&[("tool", "any"), ("arg", "ok")]),
            FireContext::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        survive_gate.decision.as_ref().map(|d| d.kind),
        Some(Decision::Allow)
    );

    env.shutdown().await;
}
