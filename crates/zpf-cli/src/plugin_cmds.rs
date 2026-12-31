//! `zpf plugin` 子命令实现（复用 `zpf-installer` 安全安装管线）。

use std::env::VarError;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Subcommand};
use zpf_installer::{InstallOptions, InstallerConfig, PluginInstaller};
use zpf_kernel::security::SecurityPolicy;
use zpf_pack::TrustStore;

use crate::format::EXIT_BOOT_FAILED;

/// `zpf plugin` 子命令参数。
#[derive(Debug, Args)]
pub struct PluginArgs {
    #[command(subcommand)]
    pub action: PluginAction,
}

/// `zpf plugin` 支持的子动作。
#[derive(Debug, Subcommand)]
pub enum PluginAction {
    /// 从 npm / Cargo / GitHub / .zpk / 本地目录安装插件
    Add {
        /// 插件来源声明（如 `npm:@scope/pkg`、`dir:./my-plugin`、`zpk:https://.../pkg.zpk`）
        spec: String,
        /// 自定义插件安装根目录（默认 `$ZPF_HOME/plugins` 或 `~/.zpf/plugins`）
        #[arg(long, value_name = "目录")]
        plugins_dir: Option<PathBuf>,
        /// 安全策略 TOML 文件路径（受 `ZPF_SECURITY_MODE` 上限约束）
        #[arg(long, value_name = "文件")]
        policy: Option<PathBuf>,
        /// 信任库 `trust.toml` 文件路径（用于签名与信任分级校验）
        #[arg(long, value_name = "文件")]
        trust_store: Option<PathBuf>,
        /// 显式批准插件声明的权限请求
        #[arg(long)]
        approve_permissions: bool,
        /// 显式确认允许从 Cargo 源码构建本地插件
        #[arg(long)]
        confirm_cargo_build: bool,
    },
    /// 移除已安装插件并更新 plugins.lock.json
    Remove {
        /// 插件 origin 键或插件名称
        target: String,
        /// 自定义插件安装根目录
        #[arg(long, value_name = "目录")]
        plugins_dir: Option<PathBuf>,
    },
    /// 列出已安装插件
    List {
        /// 自定义插件安装根目录
        #[arg(long, value_name = "目录")]
        plugins_dir: Option<PathBuf>,
    },
    /// 校验 plugins.lock.json 中全部插件目录完整性
    VerifyLock {
        /// 自定义插件安装根目录
        #[arg(long, value_name = "目录")]
        plugins_dir: Option<PathBuf>,
    },
    /// 查看当前生效安全模式
    Mode {
        /// 安全策略 TOML 文件路径（受 `ZPF_SECURITY_MODE` 上限约束）
        #[arg(long, value_name = "文件")]
        policy: Option<PathBuf>,
    },
}

fn resolve_default_plugins_dir(
    zpf_home: Option<OsString>,
    home: Option<OsString>,
    userprofile: Option<OsString>,
) -> Result<PathBuf, String> {
    if let Some(zpf) = zpf_home {
        let is_blank = zpf.is_empty() || zpf.to_str().is_some_and(|s| s.trim().is_empty());
        if !is_blank {
            return Ok(PathBuf::from(zpf).join("plugins"));
        }
    }
    if let Some(user_home) = home.or(userprofile).filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(user_home).join(".zpf").join("plugins"));
    }
    Err(
        "无法确定默认插件目录：未设置 ZPF_HOME、HOME 或 USERPROFILE，请显式传入 --plugins-dir"
            .to_string(),
    )
}

fn default_plugins_dir() -> Result<PathBuf, String> {
    resolve_default_plugins_dir(
        std::env::var_os("ZPF_HOME"),
        std::env::var_os("HOME"),
        std::env::var_os("USERPROFILE"),
    )
}

fn resolve_plugins_dir(plugins_dir: Option<PathBuf>) -> Result<PathBuf, String> {
    match plugins_dir {
        Some(dir) => Ok(dir),
        None => default_plugins_dir(),
    }
}

/// 根据 `ZPF_SECURITY_MODE` 环境变量字符串解析上层安全策略上限（fail-closed）。
fn parse_security_mode_ceiling(mode_env: Option<&str>) -> Result<SecurityPolicy, String> {
    let Some(raw) = mode_env else {
        return Ok(SecurityPolicy::permissive_default());
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(SecurityPolicy::permissive_default());
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "strict" => Ok(SecurityPolicy::strict_default()),
        "permissive" => Ok(SecurityPolicy::permissive_default()),
        "dev" => Ok(SecurityPolicy::dev_default()),
        _ => Err(format!(
            "未知的 ZPF_SECURITY_MODE 值 `{trimmed}`（仅支持 strict / permissive / dev）"
        )),
    }
}

/// 加载当前生效的安全策略：先解析环境变量 `ZPF_SECURITY_MODE` 作为上层上限，
/// 若提供策略文件则通过 `merge_ceiling` 执行单向收紧合并。
pub(crate) fn load_effective_policy(policy_file: Option<&Path>) -> Result<SecurityPolicy, String> {
    let env_val = match std::env::var("ZPF_SECURITY_MODE") {
        Ok(val) => Some(val),
        Err(VarError::NotPresent) => None,
        Err(VarError::NotUnicode(_)) => {
            return Err("环境变量 ZPF_SECURITY_MODE 包含无效的 UTF-8 字符".to_string());
        }
    };
    let mut ceiling = parse_security_mode_ceiling(env_val.as_deref())?;
    if let Some(path) = policy_file {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("读取策略文件 `{}` 失败: {e}", path.display()))?;
        let parsed = SecurityPolicy::parse_toml(&raw)?;
        let (merged, warnings) = ceiling.merge_ceiling(&parsed);
        for w in warnings {
            eprintln!("[zpf:security] {w}");
        }
        ceiling = merged;
    }
    Ok(ceiling)
}

/// 执行 `zpf plugin` 子命令。
pub fn cmd_plugin(args: PluginArgs) -> ExitCode {
    match args.action {
        PluginAction::Mode { policy } => match load_effective_policy(policy.as_deref()) {
            Ok(p) => {
                println!(
                    "mode={} require_locked={} allow_cargo_source_build={} npm_ignore_scripts={}",
                    p.mode.as_str(),
                    p.require_locked,
                    p.allow_cargo_source_build,
                    p.npm_ignore_scripts
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("错误: {e}");
                ExitCode::from(EXIT_BOOT_FAILED)
            }
        },
        PluginAction::Add {
            spec,
            plugins_dir,
            policy,
            trust_store,
            approve_permissions,
            confirm_cargo_build,
        } => {
            let effective_policy = match load_effective_policy(policy.as_deref()) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("错误: {e}");
                    return ExitCode::from(EXIT_BOOT_FAILED);
                }
            };
            let loaded_trust_store = match trust_store {
                Some(ref path) => match TrustStore::from_file(path) {
                    Ok(store) => Some(store),
                    Err(e) => {
                        eprintln!("加载信任库 `{}` 失败: {e}", path.display());
                        return ExitCode::from(EXIT_BOOT_FAILED);
                    }
                },
                None => None,
            };
            let dir = match resolve_plugins_dir(plugins_dir) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("错误: {e}");
                    return ExitCode::from(EXIT_BOOT_FAILED);
                }
            };
            let installer = PluginInstaller::new(dir, effective_policy, InstallerConfig::default());
            let opts = InstallOptions {
                approve_permissions,
                confirm_cargo_build,
                trust_store: loaded_trust_store,
            };
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("初始化异步运行时失败: {e}");
                    return ExitCode::from(EXIT_BOOT_FAILED);
                }
            };
            match rt.block_on(installer.install(&spec, &opts)) {
                Ok(entry) => {
                    println!(
                        "已安装 {}@{} (origin={}, loader={}, trust={:?})",
                        entry.name, entry.version, entry.origin, entry.loader, entry.trust_level
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("安装失败: {e}");
                    ExitCode::from(EXIT_BOOT_FAILED)
                }
            }
        }
        PluginAction::Remove {
            target,
            plugins_dir,
        } => {
            let dir = match resolve_plugins_dir(plugins_dir) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("错误: {e}");
                    return ExitCode::from(EXIT_BOOT_FAILED);
                }
            };
            let installer = PluginInstaller::new(
                dir,
                SecurityPolicy::permissive_default(),
                InstallerConfig::default(),
            );
            match installer.remove(&target) {
                Ok(true) => {
                    println!("已移除插件 `{target}`");
                    ExitCode::SUCCESS
                }
                Ok(false) => {
                    eprintln!("未找到已安装插件 `{target}`");
                    ExitCode::from(EXIT_BOOT_FAILED)
                }
                Err(e) => {
                    eprintln!("移除失败: {e}");
                    ExitCode::from(EXIT_BOOT_FAILED)
                }
            }
        }
        PluginAction::List { plugins_dir } => {
            let dir = match resolve_plugins_dir(plugins_dir) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("错误: {e}");
                    return ExitCode::from(EXIT_BOOT_FAILED);
                }
            };
            let installer = PluginInstaller::new(
                dir,
                SecurityPolicy::permissive_default(),
                InstallerConfig::default(),
            );
            match installer.list() {
                Ok(items) => {
                    for it in items {
                        println!(
                            "{}\t{}\t{}\t{}\t{:?}",
                            it.name, it.version, it.origin, it.loader, it.trust_level
                        );
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("读取插件列表失败: {e}");
                    ExitCode::from(EXIT_BOOT_FAILED)
                }
            }
        }
        PluginAction::VerifyLock { plugins_dir } => {
            let dir = match resolve_plugins_dir(plugins_dir) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("错误: {e}");
                    return ExitCode::from(EXIT_BOOT_FAILED);
                }
            };
            let installer = PluginInstaller::new(
                dir,
                SecurityPolicy::permissive_default(),
                InstallerConfig::default(),
            );
            match installer.verify_lock() {
                Ok(()) => {
                    println!("plugins.lock.json 校验通过");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("锁校验失败: {e}");
                    ExitCode::from(EXIT_BOOT_FAILED)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zpf_kernel::security::SecurityMode;

    #[test]
    fn ceiling_defaults_to_permissive_when_unset_or_blank() {
        assert_eq!(
            parse_security_mode_ceiling(None).unwrap().mode,
            SecurityMode::Permissive
        );
        assert_eq!(
            parse_security_mode_ceiling(Some("")).unwrap().mode,
            SecurityMode::Permissive
        );
        assert_eq!(
            parse_security_mode_ceiling(Some("   \t ")).unwrap().mode,
            SecurityMode::Permissive
        );
    }

    #[test]
    fn ceiling_parses_known_modes_case_insensitively() {
        assert_eq!(
            parse_security_mode_ceiling(Some(" STRICT ")).unwrap().mode,
            SecurityMode::Strict
        );
        assert_eq!(
            parse_security_mode_ceiling(Some("Permissive"))
                .unwrap()
                .mode,
            SecurityMode::Permissive
        );
        assert_eq!(
            parse_security_mode_ceiling(Some("dev")).unwrap().mode,
            SecurityMode::Dev
        );
    }

    #[test]
    fn ceiling_rejects_unknown_mode_fail_closed() {
        let err = parse_security_mode_ceiling(Some("unknown_mode")).unwrap_err();
        assert!(err.contains("未知的 ZPF_SECURITY_MODE"), "err: {err}");
    }

    #[test]
    fn default_plugins_dir_uses_env_and_fails_without_home() {
        assert_eq!(
            resolve_default_plugins_dir(Some(OsString::from("/opt/zpf")), None, None).unwrap(),
            PathBuf::from("/opt/zpf/plugins")
        );
        assert_eq!(
            resolve_default_plugins_dir(
                Some(OsString::from("   ")),
                Some(OsString::from("/home/alice")),
                None
            )
            .unwrap(),
            PathBuf::from("/home/alice/.zpf/plugins")
        );
        assert_eq!(
            resolve_default_plugins_dir(None, None, Some(OsString::from("C:\\Users\\alice")))
                .unwrap(),
            PathBuf::from("C:\\Users\\alice")
                .join(".zpf")
                .join("plugins")
        );
        let err = resolve_default_plugins_dir(None, None, None).unwrap_err();
        assert!(err.contains("ZPF_HOME"), "err: {err}");
    }
}
