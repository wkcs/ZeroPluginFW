//! zpf 契约工具链的核心：把 WIT 解析为与 `wit-parser` 内部 id 无关的类型树。
//!
//! 本 crate 不依赖内核、ABI 与 SDK。解析入口是 [`parse_str`] 与 [`parse_dir`]，
//! 产物是 [`Contract`]；解析阶段会拒绝 zpf 不支持的类型（`future`、
//! `option<option<T>>`、含句柄的 `stream<T>` 等），错误信息带逻辑路径。
//!
//! [`Contract::expand_interface`] 把接口展开成不含引用的 [`ExpandedInterface`]，
//! 其规范化 JSON（[`ExpandedInterface::to_canonical_json`]）与结构指纹
//! （[`ExpandedInterface::fingerprint`]）是契约兼容校验的依据，格式一经发布不得改变。

pub mod canonical;
pub mod error;
pub mod evolve;
pub mod expand;
pub mod model;
pub mod parse;

pub use error::{ContractError, Result};
pub use evolve::{classify, is_minor_compatible_subset, Change};
pub use expand::{ExpandedFunction, ExpandedInterface, ExpandedTypeDef, XDef, XType};
pub use model::{
    Case, Contract, Field, FuncKind, Function, Interface, MethodTimeout, Package, Param, Type,
    TypeDef, TypeDefKind, TypeRef,
};
pub use parse::{parse_dir, parse_str};
