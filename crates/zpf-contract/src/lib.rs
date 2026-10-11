//! zpf 契约工具链的核心：把 WIT 解析为与 `wit-parser` 内部 id 无关的类型树。
//!
//! 本 crate 不依赖内核、ABI 与 SDK。解析入口是 [`parse_str`] 与 [`parse_dir`]，
//! 产物是 [`Contract`]；解析阶段会拒绝 zpf 不支持的类型（`future`、
//! `option<option<T>>`、含句柄的 `stream<T>` 等），错误信息带逻辑路径。

pub mod error;
pub mod model;
pub mod parse;

pub use error::{ContractError, Result};
pub use model::{
    Case, Contract, Field, FuncKind, Function, Interface, Package, Param, Type, TypeDef,
    TypeDefKind, TypeRef,
};
pub use parse::{parse_dir, parse_str};
