//! 基础 ACL（M1）：只依据清单中的声明判定，完整的权限与资源限额在 M4。
//!
//! 三条规则：
//! 1. **注册**：插件只能注册自己 `[[provides]]` 中声明过的接口（精确到版本），否则 `PermissionDenied`；
//! 2. **查找**：插件只能查找自己声明过的包下的接口，声明位置是 `[contracts]`、`[dependencies]`、
//!    自身包名或内核元契约 `zpf.kernel`；
//! 3. **调用链深度**：`origin` 链超过上限时拒绝，防止无限递归调用。

use crate::error::{ErrorCode, Result, ZpfError};
use crate::ids::{InterfaceId, InterfaceReq};
use crate::manifest::{Manifest, KERNEL_PACKAGE};

/// 调用链（`origin`）的最大长度，含最初的发起者。
pub const MAX_CALL_DEPTH: usize = 16;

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

/// 规则 2：检查插件是否有权查找该接口，并把包名解析成发布者指纹。
///
/// 内核元契约 `zpf.kernel` 的发布者是空串：它不属于任何插件发布者，M1 中也没有实现它的提供者。
pub fn resolve_lookup_publisher(manifest: &Manifest, req: &InterfaceReq) -> Result<String> {
    let package = req.package.as_str();
    if package == KERNEL_PACKAGE {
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
            "插件 {} 没有在 [contracts] 或 [dependencies] 中声明包 `{package}`，不能查找 `{req}`",
            manifest.plugin.name
        ),
    ))
}

/// 规则 3：调用链追加调用方之后的长度不得超过上限。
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
            "[publishers]\nzero = \"{}\"\n[contracts]\n\"zero.llm\" = {{ version = \"^1\", publisher = \"zero\" }}\n[dependencies]\n\"zero.tool\" = \"^1\"",
            fp2()
        );
        let m = manifest(&extra);
        assert_eq!(
            resolve_lookup_publisher(&m, &req("zero.llm/chat@^1")).unwrap(),
            fp2(),
            "按别名解析成指纹"
        );
        assert_eq!(
            resolve_lookup_publisher(&m, &req("zero.tool/run@^1")).unwrap(),
            fp(),
            "省略发布者时与本插件相同"
        );
    }

    #[test]
    fn lookup_of_undeclared_package_is_denied() {
        let m = manifest("");
        let err = resolve_lookup_publisher(&m, &req("zero.llm/chat@^1")).unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied);
        assert!(err.message.contains("zero.llm"));
    }

    #[test]
    fn kernel_meta_contracts_are_always_allowed() {
        let m = manifest("");
        assert_eq!(
            resolve_lookup_publisher(&m, &req("zpf.kernel/registry@^1")).unwrap(),
            ""
        );
    }

    #[test]
    fn depth_limit() {
        assert!(check_depth(0).is_ok());
        assert!(check_depth(MAX_CALL_DEPTH - 1).is_ok());
        let err = check_depth(MAX_CALL_DEPTH).unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied);
    }
}
