//! 完整内核 ACL 矩阵判定（07 章第 4 节 & 第 5 节）。
//!
//! 覆盖 07 章第 4 节全部规则：
//! 1. `register(iface)`：`iface` 必须精确出现在本插件的 `[[provides]]` 中；
//! 2. `lookup-*(iface)`：`iface` 出现在 `[[requires]]` 中，或属于本插件 / `[dependencies]` / `[contracts]` 声明包；
//!    嵌入式宿主 `host_context()` 则只允许查找 `[host].requires` 声明的接口（及只读元契约）；
//! 3. `zpf.kernel/loader`、`zpf.kernel/source` 与 `zpf.kernel/hook-handler`：**仅限内核自身**查找与调用，任何插件或嵌入式宿主调用一律拒绝；
//! 4. `zpf.kernel/lifecycle` 的管理操作（`install`、`unload`、`upgrade`、`restart`、`update-grants`）：
//!    要求调用方生效权限包含 `kernel.manage`；
//! 5. `lifecycle.update-grants`（ADR-016）：除 `kernel.manage` 外，目标不能是调用方自身、不能涉及 `kernel.*` / `host.*` / `hooks.*` / `loopback.*`、
//!    且新授权必须是目标清单 `[permissions]` 声明的子集；
//! 6. 调用链深度上限 `MAX_CALL_DEPTH = 32`（07 章第 5 节）。

use crate::error::{ErrorCode, Result, ZpfError};
use crate::grants::KernelPermissions;
use crate::ids::{InterfaceId, InterfaceReq};
use crate::manifest::{Manifest, KERNEL_PACKAGE, SUPPORTED_SCHEMA_V2};

/// 调用链（`origin`）的最大长度，含最初的发起者（07 章第 5 节）。
pub const MAX_CALL_DEPTH: usize = 32;

/// `zpf.kernel/lifecycle` 中要求 `kernel.manage` 生效权限的管理方法名集合。
pub const LIFECYCLE_MGMT_METHODS: &[&str] =
    &["install", "unload", "upgrade", "restart", "update-grants"];

/// 仅允许内核自身调用的元契约接口名集合（07 章第 4 节）。
pub const KERNEL_INTERNAL_ONLY_INTERFACES: &[&str] = &["loader", "source", "hook-handler"];

/// 官方一次性回环回调捕获插件包名（ADR-021）。
pub const LOOPBACK_PACKAGE: &str = "zpf.loopback";
/// 官方一次性回环回调捕获接口名（ADR-021）。
pub const LOOPBACK_INTERFACE: &str = "redirect";

/// 规则 1：检查插件是否声明过要注册的接口。
pub fn check_register(manifest: &Manifest, interface: &InterfaceId) -> Result<()> {
    let declared = manifest
        .provides
        .iter()
        .any(|p| p.id().ok().as_ref() == Some(interface));
    if declared {
        Ok(())
    } else {
        Err(ZpfError::new(
            ErrorCode::PermissionDenied,
            format!(
                "插件 {} 没有在 [[provides]] 中声明接口 `{interface}`，不能注册",
                manifest.plugin.name
            ),
        ))
    }
}

/// 解析已注册接口所属契约包的拥有者公钥指纹（`zpf.kernel` 元契约为 `""`）。
pub fn resolve_interface_owner_publisher(
    manifest: &Manifest,
    interface: &InterfaceId,
) -> Result<String> {
    let pkg = interface.package.as_str();
    if pkg == KERNEL_PACKAGE {
        return Ok(String::new());
    }
    if pkg == manifest.plugin.name {
        return Ok(manifest.effective_publisher().to_string());
    }
    if let Some(spec) = manifest
        .dependencies
        .get(pkg)
        .or_else(|| manifest.contracts.get(pkg))
    {
        return Ok(manifest.dep_publisher(spec));
    }
    // schema = 2（含 package.json / Cargo.toml 三轨清单）允许直接声明宿主预置契约接口，
    // 无需冗余写入 [contracts]；此处仅放行显式出现在 [[provides]] 中的接口包，不影响 schema = 1 严格校验。
    if manifest.schema == SUPPORTED_SCHEMA_V2
        && manifest
            .provides
            .iter()
            .any(|p| p.id().ok().is_some_and(|id| id.package == pkg))
    {
        return Ok(String::new());
    }
    Err(ZpfError::new(
        ErrorCode::PermissionDenied,
        format!(
            "插件 {} 没有在 [contracts] 或 [dependencies] 中声明包 `{pkg}`，不能注册 `{interface}`",
            manifest.plugin.name
        ),
    ))
}

/// 规则 2（默认普通插件权限）：检查插件是否有权查找该接口，并把包名解析成发布者指纹。
pub fn resolve_lookup_publisher(manifest: &Manifest, req: &InterfaceReq) -> Result<String> {
    resolve_lookup_publisher_with_privilege(manifest, req, false)
}

/// 规则 2 + 规则 6：支持区分内核内部上下文（`is_kernel_internal = true`）与普通插件。
pub fn resolve_lookup_publisher_with_privilege(
    manifest: &Manifest,
    req: &InterfaceReq,
    is_kernel_internal: bool,
) -> Result<String> {
    let package = req.package.as_str();
    if package == KERNEL_PACKAGE {
        if !is_kernel_internal && KERNEL_INTERNAL_ONLY_INTERFACES.contains(&req.interface.as_str())
        {
            return Err(ZpfError::new(
                ErrorCode::PermissionDenied,
                format!(
                    "元契约接口 `{req}` 仅限内核自身调用，插件 `{}` 无权查找",
                    manifest.plugin.name
                ),
            ));
        }
        return Ok(String::new());
    }
    if package == manifest.plugin.name {
        return Ok(manifest.effective_publisher().to_string());
    }
    if let Some(spec) = manifest
        .dependencies
        .get(package)
        .or_else(|| manifest.contracts.get(package))
    {
        return Ok(manifest.dep_publisher(spec));
    }
    // schema = 2（含 package.json / Cargo.toml 三轨清单）允许直接声明宿主预置契约接口，
    // 无需冗余写入 [contracts]；此处仅放行显式出现在 [[provides]] 或 [[requires]] 中的接口包，
    // 不影响 schema = 1 的严格校验。
    if manifest.schema == SUPPORTED_SCHEMA_V2
        && (manifest
            .provides
            .iter()
            .any(|p| p.id().ok().is_some_and(|id| id.package == package))
            || manifest
                .requires
                .iter()
                .any(|r| r.req().ok().is_some_and(|rr| rr.package == package)))
    {
        return Ok(String::new());
    }
    Err(ZpfError::new(
        ErrorCode::PermissionDenied,
        format!(
            "插件 {} 没有在 [[requires]]、[contracts] 或 [dependencies] 中声明包 `{package}`，不能查找 `{req}`",
            manifest.plugin.name
        ),
    ))
}

/// 规则 2（嵌入式宿主 `[host]` 上下文）：只允许查找 `[host].requires` 声明的接口以及非内核独占的 `zpf.kernel` 接口。
pub fn resolve_host_lookup_publisher(
    host_requires: &[(String, InterfaceReq)],
    req: &InterfaceReq,
) -> Result<String> {
    if req.package == KERNEL_PACKAGE {
        if KERNEL_INTERNAL_ONLY_INTERFACES.contains(&req.interface.as_str()) {
            return Err(ZpfError::new(
                ErrorCode::PermissionDenied,
                format!("元契约接口 `{req}` 仅限内核自身调用，[host] 上下文无权查找"),
            ));
        }
        return Ok(String::new());
    }
    if let Some((pub_fp, _)) = host_requires
        .iter()
        .find(|(_, allowed)| allowed.package == req.package && allowed.interface == req.interface)
    {
        return Ok(pub_fp.clone());
    }
    Err(ZpfError::new(
        ErrorCode::PermissionDenied,
        format!("宿主未在 `[host].requires` 中声明接口 `{req}`，禁止查找"),
    ))
}

/// 规则 4 & 规则 6：在每次 `invoke` / `open_stream` 入口校验目标接口与方法级权限。
pub fn check_target_invocation(
    caller_plugin_name: &str,
    caller_perms: &KernelPermissions,
    is_kernel_internal: bool,
    target_pkg_iface: Option<&(String, String)>,
    method: &str,
) -> Result<()> {
    let Some((pkg, iface)) = target_pkg_iface else {
        return Ok(());
    };
    if pkg == KERNEL_PACKAGE && !is_kernel_internal {
        if KERNEL_INTERNAL_ONLY_INTERFACES.contains(&iface.as_str()) {
            return Err(ZpfError::new(
                ErrorCode::PermissionDenied,
                format!(
                    "元契约接口 `zpf.kernel/{iface}` 仅限内核自身调用，拒绝 `{caller_plugin_name}` 调用 `{method}`"
                ),
            ));
        }
        if iface == "lifecycle"
            && LIFECYCLE_MGMT_METHODS.contains(&method)
            && !caller_perms.kernel_manage
        {
            return Err(ZpfError::new(
                ErrorCode::PermissionDenied,
                format!(
                    "插件 `{caller_plugin_name}` 缺少生效权限 `kernel.manage`，禁止调用 `zpf.kernel/lifecycle.{method}`"
                ),
            ));
        }
        if iface == "tty" && !caller_perms.host_tty {
            return Err(ZpfError::new(
                ErrorCode::PermissionDenied,
                format!(
                    "插件 `{caller_plugin_name}` 缺少生效权限 `host.tty`，禁止调用 `zpf.kernel/tty.{method}`"
                ),
            ));
        }
    }
    if !is_kernel_internal
        && pkg == LOOPBACK_PACKAGE
        && iface == LOOPBACK_INTERFACE
        && !caller_perms.loopback_capture
    {
        return Err(ZpfError::new(
            ErrorCode::PermissionDenied,
            format!(
                "插件 `{caller_plugin_name}` 缺少生效权限 `loopback.capture`，禁止调用 `zpf.loopback/redirect.{method}`"
            ),
        ));
    }
    Ok(())
}

/// 当前宿主平台对 `proc`/`exec` 各项权限的强制执行状态（供运行期 `update-grants` 判定 `isolated` 信任约束）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcPlatformEnforcement {
    pub fs_enforced: bool,
    pub process_spawn_enforced: bool,
    pub net_enforced: bool,
}

/// 纯标准库探测当前宿主平台对 `proc` 插件的 OS 沙箱强制能力（零外部依赖，保持微内核闭包不变）。
pub fn detect_host_proc_enforcement() -> ProcPlatformEnforcement {
    #[cfg(target_os = "linux")]
    {
        let lsm = std::fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
        let has_landlock = lsm.split(',').any(|s| s.trim() == "landlock");
        let seccomp = std::fs::read_to_string("/proc/self/status")
            .ok()
            .is_some_and(|s| s.contains("Seccomp:"));
        let net_v4 = has_landlock && linux_kernel_at_least(6, 7);
        ProcPlatformEnforcement {
            fs_enforced: has_landlock,
            process_spawn_enforced: seccomp,
            net_enforced: net_v4,
        }
    }
    #[cfg(target_os = "macos")]
    {
        let ok = std::path::Path::new("/usr/bin/sandbox-exec").is_file();
        ProcPlatformEnforcement {
            fs_enforced: ok,
            process_spawn_enforced: ok,
            net_enforced: ok,
        }
    }
    #[cfg(target_os = "windows")]
    {
        // ADR-007 第二阶段（M6）：Windows 8+ 通过 AppContainer 强制隔离 `fs.*` 与空 `net` 禁网，
        // 通过 Job Object 强制限制 `process.spawn`；但非空 `net` 只能整体放行全部主机（不能按主机/端口限制），
        // 故非空 `net` 仍要求 `full` 信任级别。
        ProcPlatformEnforcement {
            fs_enforced: true,
            process_spawn_enforced: true,
            net_enforced: false,
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        ProcPlatformEnforcement {
            fs_enforced: false,
            process_spawn_enforced: false,
            net_enforced: false,
        }
    }
}

#[cfg(target_os = "linux")]
fn linux_kernel_at_least(req_major: u32, req_minor: u32) -> bool {
    let Ok(release) = std::fs::read_to_string("/proc/sys/kernel/osrelease") else {
        return false;
    };
    let mut parts = release.trim().split(['.', '-']);
    let Some(maj) = parts.next().and_then(|s| s.parse::<u32>().ok()) else {
        return false;
    };
    let Some(min) = parts.next().and_then(|s| s.parse::<u32>().ok()) else {
        return false;
    };
    (maj, min) >= (req_major, req_minor)
}

/// 规则 5（07 章第 3.4 & 4 节，ADR-016）：校验 `lifecycle.update-grants` 的完整前置 ACL。
pub fn check_update_grants(
    caller_plugin_name: &str,
    caller_perms: &KernelPermissions,
    target_manifest: &Manifest,
    new_grants: &toml::Table,
) -> Result<()> {
    check_update_grants_with_context(
        caller_plugin_name,
        caller_perms,
        target_manifest,
        new_grants,
        None,
        None,
        detect_host_proc_enforcement(),
    )
}

pub(crate) fn check_update_grants_with_context(
    caller_plugin_name: &str,
    caller_perms: &KernelPermissions,
    target_manifest: &Manifest,
    new_grants: &toml::Table,
    paths: Option<&crate::grants::Paths>,
    publisher_trust: Option<&str>,
    proc_enforcement: ProcPlatformEnforcement,
) -> Result<()> {
    if !caller_perms.kernel_manage {
        return Err(ZpfError::new(
            ErrorCode::PermissionDenied,
            format!(
                "插件 `{caller_plugin_name}` 缺少 `kernel.manage` 权限，不能执行 `update-grants`"
            ),
        ));
    }
    if caller_plugin_name == target_manifest.plugin.name {
        return Err(ZpfError::new(
            ErrorCode::PermissionDenied,
            format!("插件 `{caller_plugin_name}` 不能在运行期调整自身的权限授予"),
        ));
    }
    for (k, v) in new_grants {
        if k == "kernel"
            || k == "host"
            || k == "hooks"
            || k == "loopback"
            || k.starts_with("kernel.")
            || k.starts_with("host.")
            || k.starts_with("hooks.")
            || k.starts_with("loopback.")
        {
            return Err(ZpfError::new(
                ErrorCode::PermissionDenied,
                format!("`{k}` 属于内核/宿主/Hook/回环捕获级受控权限，只能来自应用配置与安全策略，禁止在运行期通过 `update-grants` 调整"),
            ));
        }
        check_grant_entry_within_declared(
            &target_manifest.plugin.name,
            &target_manifest.permissions,
            k,
            v,
            paths,
        )?;
    }
    if let Some(trust) = publisher_trust {
        check_trust_level_for_grants(trust, target_manifest, new_grants, proc_enforcement)?;
    }
    Ok(())
}

fn check_trust_level_for_grants(
    trust: &str,
    target_manifest: &Manifest,
    new_grants: &toml::Table,
    proc_enforcement: ProcPlatformEnforcement,
) -> Result<()> {
    use crate::manifest::LoaderKind;

    let loader = target_manifest.runtime.loader;
    let name = &target_manifest.plugin.name;
    match trust {
        "full" => Ok(()),
        "catalog" => Err(ZpfError::new(
            ErrorCode::PermissionDenied,
            format!("目标插件 `{name}` 的发布者信任级别为 `catalog`，禁止授予运行期权限"),
        )),
        "sandboxed" => match loader {
            LoaderKind::Wasm | LoaderKind::ContractOnly => Ok(()),
            LoaderKind::Js => {
                let deno_only = target_manifest
                    .runtime
                    .loader_options
                    .get("js")
                    .and_then(toml::Value::as_table)
                    .and_then(|t| t.get("engines"))
                    .and_then(toml::Value::as_array)
                    .is_some_and(|arr| {
                        !arr.is_empty()
                            && arr
                                .iter()
                                .all(|v| v.as_str().is_some_and(|s| s.starts_with("deno")))
                    });
                if deno_only {
                    Ok(())
                } else {
                    Err(ZpfError::new(
                        ErrorCode::PermissionDenied,
                        format!("目标插件 `{name}` 发布者信任级别为 `sandboxed`，JS 插件必须限定 Deno 引擎"),
                    ))
                }
            }
            _ => Err(ZpfError::new(
                ErrorCode::PermissionDenied,
                format!(
                    "目标插件 `{name}` 发布者信任级别为 `sandboxed`，不允许调整 `{}` 加载器的权限",
                    loader.as_str()
                ),
            )),
        },
        "isolated" => match loader {
            LoaderKind::Native => Err(ZpfError::new(
                ErrorCode::PermissionDenied,
                format!("目标插件 `{name}` 发布者信任级别为 `isolated`，不允许运行或调整进程内 `native` 插件权限"),
            )),
            LoaderKind::Proc | LoaderKind::Exec => {
                let non_empty_array = |key: &str| {
                    new_grants
                        .get(key)
                        .and_then(toml::Value::as_array)
                        .is_some_and(|a| !a.is_empty())
                };
                if !proc_enforcement.fs_enforced {
                    return Err(ZpfError::new(
                        ErrorCode::PermissionDenied,
                        format!(
                            "当前平台未强制执行 `proc` 的 `fs.*` 权限（处于仅声明状态），目标插件 `{name}` 发布者信任级别为 `isolated`（要求 `full`）"
                        ),
                    ));
                }
                if !proc_enforcement.process_spawn_enforced {
                    return Err(ZpfError::new(
                        ErrorCode::PermissionDenied,
                        format!(
                            "当前平台未强制执行 `proc` 的 `process.spawn` 权限，目标插件 `{name}` 发布者信任级别为 `isolated`（要求 `full`）"
                        ),
                    ));
                }
                if non_empty_array("net") && !proc_enforcement.net_enforced {
                    return Err(ZpfError::new(
                        ErrorCode::PermissionDenied,
                        format!(
                            "当前平台未强制执行 `proc` 的 `net` 权限（处于仅声明状态），目标插件 `{name}` 发布者信任级别为 `isolated`（要求 `full`）"
                        ),
                    ));
                }
                Ok(())
            }
            _ => Ok(()),
        },
        other => Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("未知的发布者信任级别 `{other}`"),
        )),
    }
}

fn check_grant_entry_within_declared(
    target_plugin: &str,
    declared: &toml::Table,
    key: &str,
    val: &toml::Value,
    paths: Option<&crate::grants::Paths>,
) -> Result<()> {
    let Some(decl_val) = declared.get(key) else {
        return Err(ZpfError::new(
            ErrorCode::PermissionDenied,
            format!(
                "新授权项 `{key}` 超出了目标插件 `{target_plugin}` 清单 `[permissions]` 的声明范围"
            ),
        ));
    };
    let is_fs_path = key.starts_with("fs.") || key == "read" || key == "write";
    match (decl_val, val) {
        (toml::Value::Array(decl_arr), toml::Value::Array(new_arr)) => {
            for item in new_arr {
                let Some(s) = item.as_str() else {
                    return Err(ZpfError::new(
                        ErrorCode::InvalidArgument,
                        format!("授权项 `{key}` 数组元素必须是字符串"),
                    ));
                };
                let s_expanded = if is_fs_path {
                    match paths {
                        Some(p) => crate::grants::expand_permission_path(s, p)?,
                        None => s.to_string(),
                    }
                } else {
                    s.to_string()
                };
                let allowed = decl_arr.iter().filter_map(toml::Value::as_str).any(|d| {
                    if is_fs_path {
                        let d_expanded = match paths {
                            Some(p) => crate::grants::expand_permission_path(d, p)
                                .unwrap_or_else(|_| d.to_string()),
                            None => d.to_string(),
                        };
                        s == d
                            || s_expanded == d_expanded
                            || std::path::Path::new(&s_expanded)
                                .starts_with(std::path::Path::new(&d_expanded))
                    } else {
                        s == d || d == "*"
                    }
                });
                if !allowed {
                    return Err(ZpfError::new(
                        ErrorCode::PermissionDenied,
                        format!(
                            "新授权 `{key}` 中的 `{s}` 超出了目标插件 `{target_plugin}` 清单声明范围"
                        ),
                    ));
                }
            }
            Ok(())
        }
        (toml::Value::Boolean(decl_b), toml::Value::Boolean(new_b)) => {
            if *new_b && !*decl_b {
                return Err(ZpfError::new(
                    ErrorCode::PermissionDenied,
                    format!("新授权 `{key} = true` 超出了目标插件 `{target_plugin}` 的声明"),
                ));
            }
            Ok(())
        }
        (toml::Value::Table(decl_sub), toml::Value::Table(new_sub)) => {
            for (sk, sv) in new_sub {
                check_grant_entry_within_declared(target_plugin, decl_sub, sk, sv, paths)?;
            }
            Ok(())
        }
        _ => Err(ZpfError::new(
            ErrorCode::PermissionDenied,
            format!("新授权 `{key}` 类型与目标插件 `{target_plugin}` 清单声明不匹配"),
        )),
    }
}

/// 校验插件是否有权声明指定的 Hook 点（自身命名空间默认放行，外部命名空间需 `hooks.declare`）。
pub fn check_hook_declare(
    plugin_name: &str,
    perms: &KernelPermissions,
    is_kernel_internal: bool,
    point_id: &str,
) -> Result<()> {
    if is_kernel_internal {
        return Ok(());
    }
    let own_ns = point_id == plugin_name || point_id.starts_with(&format!("{plugin_name}."));
    if own_ns || perms.hooks.matches_for("declare", point_id) {
        Ok(())
    } else {
        Err(ZpfError::new(
            ErrorCode::PermissionDenied,
            format!(
                "插件 `{plugin_name}` 缺少 `hooks.declare` 权限，不能声明外部命名空间 Hook 点 `{point_id}`"
            ),
        ))
    }
}

/// 校验插件是否有权按指定模式订阅目标 Hook 点（需对应 `hooks.<mode>` 权限）。
pub fn check_hook_subscribe_kind(
    plugin_name: &str,
    perms: &KernelPermissions,
    is_kernel_internal: bool,
    mode_str: &str,
    point_id: &str,
) -> Result<()> {
    if !matches!(mode_str, "observe" | "transform" | "gate" | "collect") {
        return Err(ZpfError::new(
            ErrorCode::PermissionDenied,
            format!(
                "插件 `{plugin_name}` 使用了未知的 Hook 订阅模式 `{mode_str}`（仅允许 observe/transform/gate/collect）"
            ),
        ));
    }
    if is_kernel_internal || perms.hooks.matches_for(mode_str, point_id) {
        Ok(())
    } else {
        Err(ZpfError::new(
            ErrorCode::PermissionDenied,
            format!("插件 `{plugin_name}` 缺少 `hooks.{mode_str}` 权限，不能订阅 `{point_id}`"),
        ))
    }
}

/// 校验插件是否有权触发目标 Hook 点（仅限点声明者、持有 `hooks.fire` 或内核内部上下文）。
pub fn check_hook_fire(
    plugin_name: &str,
    caller_instance: crate::slot::InstanceId,
    point_owner: crate::slot::InstanceId,
    perms: &KernelPermissions,
    is_kernel_internal: bool,
    point_id: &str,
) -> Result<()> {
    if is_kernel_internal
        || caller_instance == point_owner
        || perms.hooks.matches_for("fire", point_id)
    {
        Ok(())
    } else {
        Err(ZpfError::new(
            ErrorCode::PermissionDenied,
            format!(
                "插件 `{plugin_name}` 不是 Hook 点 `{point_id}` 的声明者，且缺少 `hooks.fire` 权限"
            ),
        ))
    }
}

/// 规则 3：调用链追加调用方之后的长度不得超过上限（32）。
pub fn check_depth(inbound_chain_len: usize) -> Result<()> {
    if inbound_chain_len + 1 > MAX_CALL_DEPTH {
        Err(ZpfError::new(
            ErrorCode::PermissionDenied,
            format!("调用链深度超过上限 {MAX_CALL_DEPTH}"),
        ))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{fp, fp2, manifest_toml};

    fn manifest(extra: &str) -> Manifest {
        Manifest::parse(&manifest_toml("test.me", "1.0.0", extra), "t.toml").unwrap()
    }

    fn req(s: &str) -> InterfaceReq {
        InterfaceReq::parse(s).unwrap()
    }

    #[test]
    fn register_requires_exact_declaration() {
        let m = manifest("[[provides]]\ninterface = \"test.me/svc@1.2.0\"");
        let ok = InterfaceId::parse("test.me/svc@1.2.0").unwrap();
        assert!(check_register(&m, &ok).is_ok());

        for other in ["test.me/svc@1.3.0", "test.me/other@1.2.0"] {
            let id = InterfaceId::parse(other).unwrap();
            let err = check_register(&m, &id).unwrap_err();
            assert_eq!(err.code, ErrorCode::PermissionDenied, "{other}");
            assert!(!err.retryable);
        }
    }

    #[test]
    fn lookup_of_own_package_resolves_to_own_publisher() {
        let m = manifest("");
        assert_eq!(
            resolve_lookup_publisher(&m, &req("test.me/svc@^1")).unwrap(),
            fp()
        );
    }

    #[test]
    fn lookup_of_declared_contract_or_dependency_resolves_publisher() {
        let extra = format!(
            "[publishers]\ndemo = \"{}\"\n[contracts]\n\"demo.llm\" = {{ version = \"^1\", publisher = \"demo\" }}\n[dependencies]\n\"demo.tool\" = \"^1\"",
            fp2()
        );
        let m = manifest(&extra);
        assert_eq!(
            resolve_lookup_publisher(&m, &req("demo.llm/chat@^1")).unwrap(),
            fp2(),
            "按别名解析成指纹"
        );
        assert_eq!(
            resolve_lookup_publisher(&m, &req("demo.tool/run@^1")).unwrap(),
            fp(),
            "省略发布者时与本插件相同"
        );
    }

    #[test]
    fn lookup_of_undeclared_package_is_denied() {
        let m = manifest("");
        let err = resolve_lookup_publisher(&m, &req("demo.llm/chat@^1")).unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied);
        assert!(err.message.contains("demo.llm"));
    }

    #[test]
    fn kernel_registry_and_lifecycle_lookup_allowed_but_loader_and_source_kernel_only() {
        let m = manifest("");
        assert_eq!(
            resolve_lookup_publisher(&m, &req("zpf.kernel/registry@^1")).unwrap(),
            ""
        );
        assert_eq!(
            resolve_lookup_publisher(&m, &req("zpf.kernel/lifecycle@^1")).unwrap(),
            ""
        );

        for internal_only in ["zpf.kernel/loader@^1", "zpf.kernel/source@^1"] {
            let err = resolve_lookup_publisher(&m, &req(internal_only)).unwrap_err();
            assert_eq!(err.code, ErrorCode::PermissionDenied);
            // 内核内部上下文允许
            assert_eq!(
                resolve_lookup_publisher_with_privilege(&m, &req(internal_only), true).unwrap(),
                ""
            );
        }
    }

    #[test]
    fn lifecycle_mgmt_and_update_grants_acl_matrix() {
        let no_perm = KernelPermissions::default();
        let with_manage = KernelPermissions {
            kernel_manage: true,
            ..Default::default()
        };
        let lifecycle_target = ("zpf.kernel".to_string(), "lifecycle".to_string());

        // status/watch/audit 只读方法不要求 kernel.manage
        for ro in ["status", "watch", "audit"] {
            assert!(check_target_invocation(
                "demo.obs",
                &no_perm,
                false,
                Some(&lifecycle_target),
                ro
            )
            .is_ok());
        }

        // install/unload/upgrade/restart/update-grants 必须持有 kernel.manage
        for mgmt in LIFECYCLE_MGMT_METHODS {
            assert_eq!(
                check_target_invocation(
                    "demo.unpriv",
                    &no_perm,
                    false,
                    Some(&lifecycle_target),
                    mgmt
                )
                .unwrap_err()
                .code,
                ErrorCode::PermissionDenied
            );
            assert!(check_target_invocation(
                "demo.admin",
                &with_manage,
                false,
                Some(&lifecycle_target),
                mgmt
            )
            .is_ok());
        }

        // update-grants 细粒度规则校验
        let target_m = manifest("[permissions]\nnet = [\"api.intra:443\"]\nenv = [\"TOKEN\"]");
        let ok_grants: toml::Table = toml::from_str("net = [\"api.intra:443\"]").unwrap();
        assert!(check_update_grants("demo.admin", &with_manage, &target_m, &ok_grants).is_ok());
        // 禁止调整自身
        assert_eq!(
            check_update_grants("test.me", &with_manage, &target_m, &ok_grants)
                .unwrap_err()
                .code,
            ErrorCode::PermissionDenied
        );
        // 禁止调整 kernel.* / host.*
        let forbidden_kernel: toml::Table = toml::from_str("kernel = [\"manage\"]").unwrap();
        assert_eq!(
            check_update_grants("demo.admin", &with_manage, &target_m, &forbidden_kernel)
                .unwrap_err()
                .code,
            ErrorCode::PermissionDenied
        );
        // 禁止超出声明子集
        let excess: toml::Table = toml::from_str("net = [\"evil.com:443\"]").unwrap();
        assert_eq!(
            check_update_grants("demo.admin", &with_manage, &target_m, &excess)
                .unwrap_err()
                .code,
            ErrorCode::PermissionDenied
        );
    }

    #[test]
    fn schema_v2_origin_only_uses_effective_publisher_and_declared_host_interfaces() {
        let toml_text = r#"schema = 2
[plugin]
name = "@comm/ext"
version = "0.2.0"
origin = "npm:@comm/ext"

[runtime]
loader = "js"
entry = "index.js"

[[provides]]
interface = "zeroflow.extension/provider@1.0.0"

[[requires]]
interface = "zeroflow.host/context@^1.0"
"#;
        let m = Manifest::parse(toml_text, "zpf.toml").unwrap();
        assert_eq!(m.effective_publisher(), "npm:@comm/ext");
        assert_eq!(m.identity().publisher, "npm:@comm/ext");
        assert_eq!(m.identity().to_string(), "@comm/ext@0.2.0#npm");

        // 无 [contracts] 的 schema = 2 插件仍可解析自身 [[provides]] 与 [[requires]] 中声明的宿主接口
        let provided = InterfaceId::parse("zeroflow.extension/provider@1.0.0").unwrap();
        assert!(check_register(&m, &provided).is_ok());
        assert_eq!(
            resolve_interface_owner_publisher(&m, &provided).unwrap(),
            ""
        );
        assert_eq!(
            resolve_lookup_publisher(&m, &req("zeroflow.host/context@^1.0")).unwrap(),
            ""
        );
        assert_eq!(
            resolve_lookup_publisher(&m, &req("zeroflow.extension/provider@^1.0")).unwrap(),
            ""
        );
        // 未声明的包仍然拒绝
        let err = resolve_lookup_publisher(&m, &req("undeclared.pkg/secret@^1.0")).unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied);
        let undeclared_id = InterfaceId::parse("undeclared.pkg/secret@1.0.0").unwrap();
        assert_eq!(
            resolve_interface_owner_publisher(&m, &undeclared_id)
                .unwrap_err()
                .code,
            ErrorCode::PermissionDenied
        );
    }

    #[test]
    fn depth_limit() {
        assert_eq!(MAX_CALL_DEPTH, 32);
        assert!(check_depth(0).is_ok());
        assert!(check_depth(MAX_CALL_DEPTH - 1).is_ok());
        let err = check_depth(MAX_CALL_DEPTH).unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied);
    }

    #[test]
    fn hook_acl_enforces_namespace_mode_and_fire_ownership() {
        let empty = KernelPermissions::default();
        // 1) 插件默认只能声明以自身名称为前缀的 hook 点
        assert!(check_hook_declare("demo.alpha", &empty, false, "demo.alpha.ready").is_ok());
        assert!(check_hook_declare("demo.alpha", &empty, false, "demo.alpha").is_ok());
        assert!(check_hook_declare("demo.alpha", &empty, false, "other.ready").is_err());
        assert!(check_hook_declare("demo.alpha", &empty, false, "demo.alpha2.ready").is_err());
        assert!(check_hook_declare("demo.alpha", &empty, true, "other.ready").is_ok());

        let mut with_declare = KernelPermissions::default();
        with_declare.hooks.declare = vec!["other.>".into()];
        assert!(check_hook_declare("demo.alpha", &with_declare, false, "other.ready").is_ok());

        // 2) 订阅不同模式校验对应 hooks.<mode> 权限
        let mut sub_perms = KernelPermissions::default();
        sub_perms.hooks.observe = vec!["demo.>".into()];
        sub_perms.hooks.gate = vec!["demo.tool.pre".into()];
        assert!(
            check_hook_subscribe_kind("demo.sub", &sub_perms, false, "observe", "demo.a.b").is_ok()
        );
        assert!(
            check_hook_subscribe_kind("demo.sub", &sub_perms, false, "gate", "demo.tool.pre")
                .is_ok()
        );
        assert!(
            check_hook_subscribe_kind("demo.sub", &sub_perms, false, "gate", "demo.tool.post")
                .is_err()
        );
        assert!(
            check_hook_subscribe_kind("demo.sub", &sub_perms, false, "transform", "demo.a")
                .is_err()
        );
        assert!(check_hook_subscribe_kind("demo.sub", &empty, true, "transform", "demo.a").is_ok());
        // 未知订阅模式（即便在内核内部上下文下）必须拒绝
        for bad_mode in ["declare", "fire", "", "unknown"] {
            for internal in [false, true] {
                let err =
                    check_hook_subscribe_kind("demo.sub", &empty, internal, bad_mode, "demo.a")
                        .unwrap_err();
                assert_eq!(
                    err.code,
                    ErrorCode::PermissionDenied,
                    "模式 `{bad_mode}` (internal={internal}) 应返回 PermissionDenied"
                );
            }
        }

        // 3) fire 仅限点声明者、持有 hooks.fire 或内核/宿主上下文
        let owner = crate::slot::InstanceId::next();
        let other = crate::slot::InstanceId::next();
        assert!(check_hook_fire("demo.p", owner, owner, &empty, false, "demo.p.ev").is_ok());
        assert!(check_hook_fire("demo.other", other, owner, &empty, false, "demo.p.ev").is_err());
        assert!(check_hook_fire("demo.other", other, owner, &empty, true, "demo.p.ev").is_ok());
        let mut with_fire = KernelPermissions::default();
        with_fire.hooks.fire = vec!["demo.p.>".into()];
        assert!(
            check_hook_fire("demo.other", other, owner, &with_fire, false, "demo.p.ev").is_ok()
        );

        // 4) hook-handler 仅限内核自身查找与调用
        let m = manifest("");
        let err = resolve_lookup_publisher(&m, &req("zpf.kernel/hook-handler@^2")).unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied);
        assert_eq!(
            resolve_lookup_publisher_with_privilege(&m, &req("zpf.kernel/hook-handler@^2"), true)
                .unwrap(),
            ""
        );
        assert_eq!(
            resolve_host_lookup_publisher(&[], &req("zpf.kernel/hook-handler@^2"))
                .unwrap_err()
                .code,
            ErrorCode::PermissionDenied
        );
        let hh_target = ("zpf.kernel".to_string(), "hook-handler".to_string());
        assert_eq!(
            check_target_invocation("demo.other", &empty, false, Some(&hh_target), "invoke")
                .unwrap_err()
                .code,
            ErrorCode::PermissionDenied
        );
        assert!(
            check_target_invocation("zpf.kernel", &empty, true, Some(&hh_target), "invoke").is_ok()
        );

        // 5) update-grants 禁止运行期调整 hooks 与 hooks.*
        let with_manage = KernelPermissions {
            kernel_manage: true,
            ..Default::default()
        };
        let target_m = manifest("[permissions]\n\"hooks.observe\" = [\"demo.>\"]");
        for forbidden in [
            "hooks = { observe = [\"demo.>\"] }",
            "\"hooks.observe\" = [\"demo.>\"]",
        ] {
            let tbl: toml::Table = toml::from_str(forbidden).unwrap();
            assert_eq!(
                check_update_grants("demo.admin", &with_manage, &target_m, &tbl)
                    .unwrap_err()
                    .code,
                ErrorCode::PermissionDenied,
                "{forbidden}"
            );
        }
    }

    #[test]
    fn loopback_redirect_requires_loopback_capture_and_forbids_runtime_update_grants() {
        let no_perm = KernelPermissions::default();
        let with_loopback = KernelPermissions {
            loopback_capture: true,
            ..Default::default()
        };
        let with_manage = KernelPermissions {
            kernel_manage: true,
            ..Default::default()
        };
        let target = (LOOPBACK_PACKAGE.to_string(), LOOPBACK_INTERFACE.to_string());

        let denied = check_target_invocation("demo.auth", &no_perm, false, Some(&target), "open")
            .unwrap_err();
        assert_eq!(denied.code, ErrorCode::PermissionDenied);
        assert!(denied.message.contains("loopback.capture"));

        assert!(
            check_target_invocation("demo.auth", &with_loopback, false, Some(&target), "open")
                .is_ok()
        );
        assert!(
            check_target_invocation("zpf.kernel", &no_perm, true, Some(&target), "open").is_ok()
        );

        let target_m = manifest("[permissions]\nloopback = [\"capture\"]\n");
        for forbidden in [
            r#"loopback = ["capture"]"#,
            r#""loopback.capture" = true"#,
            "[loopback]\ncapture = true",
        ] {
            let tbl: toml::Table = toml::from_str(forbidden).unwrap();
            let err = check_update_grants("demo.admin", &with_manage, &target_m, &tbl).unwrap_err();
            assert_eq!(err.code, ErrorCode::PermissionDenied, "{forbidden}");
        }
    }
}
