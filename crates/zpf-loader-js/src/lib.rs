//! `zpf.loader.js` 官方 JS/TS 加载器插件（03 章第 5 节、ADR-009、ADR-010）。
//!
//! 在 `init` 阶段登记 `kind = js`，按 `["deno>=2", "node>=22", "bun>=1"]` 顺序发现本地引擎，
//! 映射生效权限与 `[debug] inspect = true`（强制回环且生产环境拒绝），并通过 ZPP 协议承载插件。

pub mod engine;
pub mod group;
pub mod options;
pub mod sandbox_args;

use std::ffi::c_void;
use std::mem::size_of;
use std::path::Path;

use zpf_abi::{status, ZInstance, ZLoadRequest, ZLoaderVTable};
use zpf_loader_proc::adapter::{ProcAdapter, SpawnStrategy};
use zpf_loader_proc::env_policy::EnvPolicy;
use zpf_loader_proc::host_bridge::HostSlot;
use zpf_loader_proc::load::custom_load_entry;
use zpf_loader_proc::options::ProcLoadError;
use zpf_loader_proc::process::CustomCommandSpec;
use zpf_sdk::prelude::*;
use zpf_zpp::ZppCodec;

use crate::engine::{resolve_js_engine, resolve_js_host_script, JsEngineKind};
use crate::options::{resolve_extra_modules, JsLoaderConfig, JsRuntimeOptions};
use crate::sandbox_args::{build_single_plugin_args, resolve_effective_host_group};

pub use zpf_loader_proc::{child_pid_for_data_dir, child_pid_for_plugin};

struct JsLoaderState {
    config: JsLoaderConfig,
}

static JS_LOADER_VTABLE: ZLoaderVTable = ZLoaderVTable {
    size: size_of::<ZLoaderVTable>(),
    load: js_load_entry,
};

/// `zpf.loader.js` 插件主体。
pub struct JsLoader;

#[zpf_plugin(manifest = "zpf.toml")]
#[zpf_sdk::async_trait]
impl Plugin for JsLoader {
    async fn init(ctx: &HostContext) -> Result<Self> {
        let cfg = JsLoaderConfig::parse(ctx.config()).map_err(Error::invalid_argument)?;
        let leaked: &'static JsLoaderState = Box::leak(Box::new(JsLoaderState { config: cfg }));
        let this_ptr = std::ptr::from_ref(leaked).cast_mut().cast::<c_void>();
        ctx.register_loader("js", this_ptr, &JS_LOADER_VTABLE)?;
        Ok(Self)
    }

    async fn invoke(&self, _call: Call) -> Result<Reply> {
        Err(Error::invalid_argument("js 加载器不直接接受业务调用"))
    }
}

unsafe extern "C" fn js_load_entry(
    this: *mut c_void,
    req: *const ZLoadRequest,
    out: *mut ZInstance,
) -> u32 {
    let loader_cfg = if this.is_null() {
        JsLoaderConfig::default()
    } else {
        unsafe { (&*this.cast::<JsLoaderState>()).config.clone() }
    };
    unsafe {
        custom_load_entry(
            req,
            out,
            move |entry_path, permissions, options, host| async move {
                open_js_instance(&entry_path, &permissions, &options, &loader_cfg, host).await
            },
        )
    }
}

async fn open_js_instance(
    entry_path: &Path,
    permissions: &[u8],
    options_raw: &[u8],
    loader_cfg: &JsLoaderConfig,
    host: HostSlot,
) -> std::result::Result<ProcAdapter, ProcLoadError> {
    sandbox_args::validate_plugin_entry(entry_path)?;
    let js_opts = JsRuntimeOptions::parse(options_raw, loader_cfg)?;
    let extra_modules = resolve_extra_modules(loader_cfg)?;
    let env_policy = EnvPolicy::from_permissions(permissions, entry_path)?;
    let engine = resolve_js_engine(&js_opts.engines, loader_cfg)?;
    let js_host_script = resolve_js_host_script(loader_cfg)?;
    let wire_codec = ZppCodec::from_env().map_err(|e| {
        ProcLoadError::new(status::INVALID_ARGUMENT, format!("ZPF_ZPP_CODEC 无效: {e}"))
    })?;
    let (plugin_id, _threads) = host.plugin_identity_and_threads();

    if engine.kind == JsEngineKind::Bun {
        host.log(
            3,
            &format!(
                "[js:security] 插件 {plugin_id} 运行于 Bun 引擎（暂不具备引擎级文件系统/网络权限沙箱），请确认插件来源可信"
            ),
        );
    }

    if js_opts.debug_inspect {
        host.log(
            3,
            &format!("[audit:dangerous-option] js-inspector plugin={plugin_id} addr=127.0.0.1:0"),
        );
        host.log(
            3,
            &format!(
                "[js:security] 插件 {plugin_id} 已开启 --inspect=127.0.0.1:0 调试端口（仅绑定回环地址）"
            ),
        );
    }

    let proc_opts = js_opts.to_proc_options();
    let effective_group = resolve_effective_host_group(&js_opts, &env_policy);
    let strategy = if cfg!(unix) && !effective_group.is_empty() {
        group::mount_in_group(
            &effective_group,
            &engine,
            &js_host_script,
            entry_path,
            &plugin_id,
            &env_policy,
            &js_opts,
            wire_codec,
            &extra_modules,
            host.clone(),
        )
        .await?
    } else {
        let (args, extra_env) = build_single_plugin_args(
            &engine,
            &js_host_script,
            entry_path,
            &plugin_id,
            &env_policy,
            &js_opts,
            wire_codec,
            &extra_modules,
        );
        SpawnStrategy::Command(CustomCommandSpec {
            program: engine.binary,
            args,
            extra_env,
            uds_flag: "--socket",
            log_prefix: "js",
            sandbox_profile: None,
            linux_timing: zpf_sandbox::LinuxApplyTiming::PreExec,
        })
    };

    ProcAdapter::open_custom(env_policy, proc_opts, wire_codec, host, plugin_id, strategy).await
}

/// 测试辅助：获取底层 `ZLoaderVTable`。
#[doc(hidden)]
pub fn loader_vtable_for_test() -> &'static ZLoaderVTable {
    &JS_LOADER_VTABLE
}
