//! `zpf.loader.exec` 官方通用进程外加载器插件。
//!
//! 登记 `kind = exec`：直接将插件 `runtime.entry` 指定的可执行程序作为子进程启动，
//! 供第三方语言（Python、Go、C++ 等）通过自研 ZPP 客户端库直接接入框架；
//! 完整复用 `zpf.loader.proc` 的 `env_clear` 白名单、专属 `$PLUGIN_DATA` 工作目录、
//! stderr 日志采集、在途 `origin` 防伪造校验、`$/ping` 心跳检测与宽限信号回收。

pub mod options;

use std::ffi::{c_void, OsString};
use std::mem::size_of;
use std::path::Path;
use std::ptr;

use zpf_abi::{status, ZInstance, ZLoadRequest, ZLoaderVTable};
use zpf_loader_proc::adapter::{ProcAdapter, SpawnStrategy};
use zpf_loader_proc::env_policy::EnvPolicy;
use zpf_loader_proc::host_bridge::HostSlot;
use zpf_loader_proc::load::custom_load_entry;
use zpf_loader_proc::options::ProcLoadError;
use zpf_loader_proc::process::CustomCommandSpec;
use zpf_sdk::prelude::*;
use zpf_zpp::ZppCodec;

use crate::options::ExecRuntimeOptions;

pub use zpf_loader_proc::{child_pid_for_data_dir, child_pid_for_plugin};

static EXEC_LOADER_VTABLE: ZLoaderVTable = ZLoaderVTable {
    size: size_of::<ZLoaderVTable>(),
    load: exec_load_entry,
};

/// `zpf.loader.exec` 插件主体。
pub struct ExecLoader;

#[zpf_plugin(manifest = "zpf.toml")]
#[zpf_sdk::async_trait]
impl Plugin for ExecLoader {
    async fn init(ctx: &HostContext) -> Result<Self> {
        ctx.register_loader("exec", ptr::null_mut(), &EXEC_LOADER_VTABLE)?;
        Ok(Self)
    }

    async fn invoke(&self, _call: Call) -> Result<Reply> {
        Err(Error::invalid_argument("exec 加载器不直接接受业务调用"))
    }
}

unsafe extern "C" fn exec_load_entry(
    _this: *mut c_void,
    req: *const ZLoadRequest,
    out: *mut ZInstance,
) -> u32 {
    unsafe {
        custom_load_entry(
            req,
            out,
            move |entry_path, permissions, options, host| async move {
                open_exec_instance(&entry_path, &permissions, &options, host).await
            },
        )
    }
}

async fn open_exec_instance(
    entry_path: &Path,
    permissions: &[u8],
    options_raw: &[u8],
    host: HostSlot,
) -> std::result::Result<ProcAdapter, ProcLoadError> {
    if !entry_path.is_file() {
        return Err(ProcLoadError::new(
            status::NOT_FOUND,
            format!("exec 入口可执行文件不存在: {}", entry_path.display()),
        ));
    }
    let exec_opts = ExecRuntimeOptions::parse(options_raw)?;
    let env_policy = EnvPolicy::from_permissions(permissions, entry_path)?;
    let wire_codec = ZppCodec::from_env().map_err(|e| {
        ProcLoadError::new(status::INVALID_ARGUMENT, format!("ZPF_ZPP_CODEC 无效: {e}"))
    })?;
    let (plugin_id, _threads) = host.plugin_identity_and_threads();

    let mut args: Vec<OsString> = exec_opts.args.iter().map(OsString::from).collect();
    if exec_opts.pass_standard_args {
        args.push(OsString::from("--plugin-id"));
        args.push(OsString::from(&plugin_id));
        args.push(OsString::from("--codec"));
        args.push(OsString::from(wire_codec.as_str()));
    }

    let extra_env = vec![
        ("ZPF_PLUGIN_ID".to_string(), OsString::from(&plugin_id)),
        (
            "ZPF_PLUGIN_DATA".to_string(),
            env_policy.plugin_data().as_os_str().to_owned(),
        ),
        (
            "ZPF_ZPP_CODEC".to_string(),
            OsString::from(wire_codec.as_str()),
        ),
    ];

    let spec = CustomCommandSpec {
        program: entry_path.to_path_buf(),
        args,
        extra_env,
        uds_flag: "--socket",
        log_prefix: "exec",
        sandbox_profile: None,
        linux_timing: zpf_sandbox::LinuxApplyTiming::PreExec,
    };

    ProcAdapter::open_custom(
        env_policy,
        exec_opts.to_proc_options(),
        wire_codec,
        host,
        plugin_id,
        SpawnStrategy::Command(spec),
    )
    .await
}

/// 测试辅助：获取底层 `ZLoaderVTable`。
#[doc(hidden)]
pub fn loader_vtable_for_test() -> &'static ZLoaderVTable {
    &EXEC_LOADER_VTABLE
}
