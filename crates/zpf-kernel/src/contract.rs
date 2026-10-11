//! 契约指纹校验的内核侧接口（M2 设计第 8 节，05 章第 5 节）。
//!
//! 提供者在 `init` 阶段通过 [`HostCtx::register`](crate::host::HostCtx::register) 注册接口时，
//! 可以附带两个保留属性：
//!
//! - `zpf.fingerprint`：提供者构建时所用契约的结构指纹，64 位小写十六进制；
//! - `zpf.contract-tree`：该契约类型树的 JSON（可能很大），用于在指纹不同时判断是否 minor 兼容。
//!
//! 内核把它们交给 [`ContractRegistry::check`]，按 [`ContractVerdict`] 决定注册是否继续。
//! 这两个属性只在注册路径上被消费，**不会**进入注册表条目，也不会出现在查找结果的属性里。
//!
//! 内核本身不理解契约：不设置 [`ContractRegistry`] 时用 [`NoContracts`]（总是 `Unknown`，即不校验）；
//! 基于契约目录的实现在 `zpf-contract-kernel`。

use crate::ids::InterfaceId;

/// 提供者注册时携带的契约信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderContract {
    /// 结构指纹，64 位小写十六进制（`zpf.fingerprint`）。
    pub fingerprint: String,
    /// 契约类型树的 JSON（`zpf.contract-tree`），提供者没有附带时为 `None`。
    pub tree_json: Option<String>,
}

/// 一次校验的结论。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContractVerdict {
    /// 与当前契约完全相同。
    Identical,
    /// 只有新增（minor 兼容）。
    MinorCompatible,
    /// 不兼容，附带原因（例如第一个不兼容的结构差异点）。注册会以 `Incompatible` 失败。
    Incompatible(String),
    /// 注册表不认识这个契约，无法判断。放行。
    Unknown,
}

/// 契约注册表：回答“提供者构建时用的契约，与当前契约是否兼容”。
///
/// `check` 在提供者**注册之前**同步调用，所以实现不应当阻塞，也不应当回调内核。
pub trait ContractRegistry: Send + Sync {
    /// 提供者注册 `interface`（清单 `[[provides]]` 声明的那个接口，含精确版本）时，
    /// 对比它构建时使用的契约。
    fn check(&self, interface: &InterfaceId, provider: &ProviderContract) -> ContractVerdict;
}

/// 空实现：不认识任何契约，总是返回 [`ContractVerdict::Unknown`]（即不校验）。
#[derive(Debug, Clone, Copy, Default)]
pub struct NoContracts;

impl ContractRegistry for NoContracts {
    fn check(&self, _interface: &InterfaceId, _provider: &ProviderContract) -> ContractVerdict {
        ContractVerdict::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_contracts_is_always_unknown() {
        let id = InterfaceId::parse("test.echo/echo@1.0.0").unwrap();
        let provider = ProviderContract {
            fingerprint: "0".repeat(64),
            tree_json: Some("{}".into()),
        };
        assert_eq!(NoContracts.check(&id, &provider), ContractVerdict::Unknown);
    }
}
