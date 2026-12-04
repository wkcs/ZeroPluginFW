//! 完整内核 ACL 矩阵判定（07 章第 4 节 & 第 5 节）。
//!
//! 覆盖 07 章第 4 节全部规则：
//! 1. `register(iface)`：`iface` 必须精确出现在本插件的 `[[provides]]` 中；
//! 2. `lookup-*(iface)`：`iface` 出现在 `[[requires]]` 中，或属于本插件 / `[dependencies]` / `[contracts]` 声明包；
//!    嵌入式宿主 `host_context()` 则只允许查找 `[host].requires` 声明的接口（及只读元契约）；
//! 3. `zpf.kernel/loader` 与 `zpf.kernel/source`：**仅限内核自身**查找与调用，任何插件或嵌入式宿主调用一律拒绝；
//! 4. `zpf.kernel/lifecycle` 的管理操作（`install`、`unload`、`upgrade`、`restart`、`update-grants`）：
//!    要求调用方生效权限包含 `kernel.manage`；
//! 5. `lifecycle.update-grants`（ADR-016）：除 `kernel.manage` 外，目标不能是调用方自身、不能涉及 `kernel.*` / `host.*`、
//!    且新授权必须是目标清单 `[permissions]` 声明的子集；
//! 6. 调用链深度上限 `MAX_CALL_DEPTH = 32`（07 章第 5 节）。

use crate::error::{ErrorCode, Result, ZpfError};
use crate::grants::KernelPermissions;
use crate::ids::{InterfaceId, InterfaceReq};
use crate::manifest::{Manifest, KERNEL_PACKAGE};

/// 调用链（`origin`）的最大长度，含最初的发起者（07 章第 5 节）。
pub const MAX_CALL_DEPTH: usize = 32;

/// `zpf.kernel/lifecycle` 中要求 `kernel.manage` 生效权限的管理方法名集合。
pub const LIFECYCLE_MGMT_METHODS: &[&str] =
    &["install", "unload", "upgrade", "restart", "update-grants"];

/// 仅允许内核自身调用的元契约接口名集合（07 章第 4 节）。
pub const KERNEL_INTERNAL_ONLY_INTERFACES: &[&str] = &["loader", "source"];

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
        return Ok(manifest.plugin.publisher.clone());
    }
    if let Some(spec) = manifest
        .dependencies
        .get(pkg)
        .or_else(|| manifest.contracts.get(pkg))
    {
        return Ok(manifest.dep_publisher(spec));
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
        return Ok(manifest.plugin.publisher.clone());
    }
    if let Some(spec) = manifest
        .dependencies
        .get(package)
        .or_else(|| manifest.contracts.get(package))
    {
        return Ok(manifest.dep_publisher(spec));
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
    caller_perms: KernelPermissions,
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
    }
    Ok(())
}

/// 规则 5（07 章第 3.4 & 4 节，ADR-016）：校验 `lifecycle.update-grants` 的完整前置 ACL。
pub fn check_update_grants(
    caller_plugin_name: &str,
    caller_perms: KernelPermissions,
    target_manifest: &Manifest,
    new_grants: &toml::Table,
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
        if k == "kernel" || k == "host" || k.starts_with("kernel.") || k.starts_with("host.") {
            return Err(ZpfError::new(
                ErrorCode::PermissionDenied,
                format!("`{k}` 属于内核/宿主级权限，只能来自应用配置，禁止在运行期通过 `update-grants` 调整"),
            ));
        }
        check_grant_entry_within_declared(
            &target_manifest.plugin.name,
            &target_manifest.permissions,
            k,
            v,
        )?;
    }
    Ok(())
}

fn check_grant_entry_within_declared(
    target_plugin: &str,
    declared: &toml::Table,
    key: &str,
    val: &toml::Value,
) -> Result<()> {
    let Some(decl_val) = declared.get(key) else {
        return Err(ZpfError::new(
            ErrorCode::PermissionDenied,
            format!(
                "新授权项 `{key}` 超出了目标插件 `{target_plugin}` 清单 `[permissions]` 的声明范围"
            ),
        ));
    };
    match (decl_val, val) {
        (toml::Value::Array(decl_arr), toml::Value::Array(new_arr)) => {
            for item in new_arr {
                let Some(s) = item.as_str() else {
                    return Err(ZpfError::new(
                        ErrorCode::InvalidArgument,
                        format!("授权项 `{key}` 数组元素必须是字符串"),
                    ));
                };
                let allowed = decl_arr.iter().filter_map(toml::Value::as_str).any(|d| {
                    if key.starts_with("fs.") || key == "read" || key == "write" {
                        s == d || std::path::Path::new(s).starts_with(std::path::Path::new(d))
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
                check_grant_entry_within_declared(target_plugin, decl_sub, sk, sv)?;
            }
            Ok(())
        }
        _ => Err(ZpfError::new(
            ErrorCode::PermissionDenied,
            format!("新授权 `{key}` 类型与目标插件 `{target_plugin}` 清单声明不匹配"),
        )),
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
                no_perm,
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
                    no_perm,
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
                with_manage,
                false,
                Some(&lifecycle_target),
                mgmt
            )
            .is_ok());
        }

        // update-grants 细粒度规则校验
        let target_m = manifest("[permissions]\nnet = [\"api.intra:443\"]\nenv = [\"TOKEN\"]");
        let ok_grants: toml::Table = toml::from_str("net = [\"api.intra:443\"]").unwrap();
        assert!(check_update_grants("demo.admin", with_manage, &target_m, &ok_grants).is_ok());
        // 禁止调整自身
        assert_eq!(
            check_update_grants("test.me", with_manage, &target_m, &ok_grants)
                .unwrap_err()
                .code,
            ErrorCode::PermissionDenied
        );
        // 禁止调整 kernel.* / host.*
        let forbidden_kernel: toml::Table = toml::from_str("kernel = [\"manage\"]").unwrap();
        assert_eq!(
            check_update_grants("demo.admin", with_manage, &target_m, &forbidden_kernel)
                .unwrap_err()
                .code,
            ErrorCode::PermissionDenied
        );
        // 禁止超出声明子集
        let excess: toml::Table = toml::from_str("net = [\"evil.com:443\"]").unwrap();
        assert_eq!(
            check_update_grants("demo.admin", with_manage, &target_m, &excess)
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
}
