//! 展开形式：把 [`Contract`] 中的某个接口展开成不含引用的 [`ExpandedInterface`]。
//!
//! 展开后，所有对命名类型的引用（包括通过 `use` 引入的、来自其他接口或其他包的类型）
//! 都被内联为完整定义，因此指纹与演进规则只需要看这一个结构，不再依赖包与接口之间的
//! 引用关系，也与 `wit-parser` 的内部 id 无关。

use crate::error::{ContractError, Result};
use crate::model::{Contract, FuncKind, Type, TypeDef, TypeDefKind, TypeRef};

/// 展开后的接口。
#[derive(Debug, Clone, PartialEq)]
pub struct ExpandedInterface {
    /// 接口名。
    pub name: String,
    /// 本接口自己声明的类型（按声明顺序），定义内联展开。
    pub types: Vec<ExpandedTypeDef>,
    /// 本接口声明的 resource 名。
    pub resources: Vec<String>,
    /// 函数（含 resource 的构造函数、方法与静态函数）。
    pub functions: Vec<ExpandedFunction>,
}

/// 展开后的命名类型声明。
#[derive(Debug, Clone, PartialEq)]
pub struct ExpandedTypeDef {
    /// 类型名。
    pub name: String,
    /// 展开后的定义。
    pub def: XDef,
}

/// 展开后的命名类型定义。
#[derive(Debug, Clone, PartialEq)]
pub enum XDef {
    /// 记录，字段按声明顺序。
    Record(Vec<(String, XType)>),
    /// 变体，分支按声明顺序。
    Variant(Vec<(String, Option<XType>)>),
    /// 枚举。
    Enum(Vec<String>),
    /// 标志集合。
    Flags(Vec<String>),
    /// 类型别名。
    Alias(XType),
    /// 标注了 `@open` 的开放类型（ADR-015）。内层只会是 [`XDef::Variant`]、[`XDef::Enum`]
    /// 或 [`XDef::Flags`]，不会嵌套 `Open`。
    Open(Box<XDef>),
}

impl XDef {
    /// 是否是开放类型。
    pub fn is_open(&self) -> bool {
        matches!(self, XDef::Open(_))
    }

    /// 剥掉 `Open` 包装，返回内层定义与是否开放。
    pub fn peel(&self) -> (&XDef, bool) {
        match self {
            XDef::Open(inner) => (inner, true),
            other => (other, false),
        }
    }
}

/// 展开后的类型表达式，不含任何对命名类型的引用。
#[derive(Debug, Clone, PartialEq)]
pub enum XType {
    /// `bool`
    Bool,
    /// `u8`
    U8,
    /// `u16`
    U16,
    /// `u32`
    U32,
    /// `u64`
    U64,
    /// `s8`
    S8,
    /// `s16`
    S16,
    /// `s32`
    S32,
    /// `s64`
    S64,
    /// `f32`
    F32,
    /// `f64`
    F64,
    /// `char`
    Char,
    /// `string`
    String,
    /// `list<T>`
    List(Box<XType>),
    /// `tuple<...>`
    Tuple(Vec<XType>),
    /// `option<T>`
    Option(Box<XType>),
    /// `result<T, E>`，`None` 表示 `_` 或省略。
    Result {
        /// 成功类型。
        ok: Option<Box<XType>>,
        /// 失败类型。
        err: Option<Box<XType>>,
    },
    /// `own<R>`
    Own(String),
    /// `borrow<R>`
    Borrow(String),
    /// `stream<T>`
    Stream(Box<XType>),
    /// 被引用的命名类型，定义内联展开。
    Named {
        /// 类型名。
        name: String,
        /// 展开后的定义。
        def: Box<XDef>,
    },
}

/// 展开后的函数。
#[derive(Debug, Clone, PartialEq)]
pub struct ExpandedFunction {
    /// 函数名（resource 的方法只保留方法名）。
    pub name: String,
    /// 函数种类。
    pub kind: FuncKind,
    /// 参数，按声明顺序。
    pub params: Vec<(String, XType)>,
    /// 返回类型。
    pub result: Option<XType>,
    /// 是否标注了 `@idempotent`。
    pub idempotent: bool,
    /// 可选的方法级 `@timeout(...)` 注解。
    pub timeout: Option<crate::model::MethodTimeout>,
}

impl Contract {
    /// 展开 `package`（形如 `ns:name`，不含版本）里的 `interface`。
    ///
    /// 包或接口不存在、引用的类型找不到、类型定义出现环时返回错误。
    pub fn expand_interface(&self, package: &str, interface: &str) -> Result<ExpandedInterface> {
        let pkg = self
            .package(package)
            .ok_or_else(|| ContractError::new(package, format!("找不到包 `{package}`")))?;
        let iface = pkg.interface(interface).ok_or_else(|| {
            ContractError::new(
                format!("{package}.{interface}"),
                format!("包 `{package}` 中找不到接口 `{interface}`"),
            )
        })?;
        let package_ver = format!("{}@{}", pkg.name, pkg.version);
        let mut ex = Expander {
            contract: self,
            stack: Vec::new(),
        };

        let mut types = Vec::with_capacity(iface.types.len());
        for t in &iface.types {
            let path = format!("{interface}.{}", t.name);
            // 把正在展开的声明本身也放进栈里，这样经由自身的环也能被发现。
            ex.stack.push(TypeRef {
                package: package_ver.clone(),
                interface: interface.to_string(),
                name: t.name.clone(),
            });
            let def = ex.def(t, &path);
            ex.stack.pop();
            types.push(ExpandedTypeDef {
                name: t.name.clone(),
                def: def?,
            });
        }

        let mut functions = Vec::with_capacity(iface.functions.len());
        for f in &iface.functions {
            let fpath = format!("{interface}.{}", f.name);
            let mut params = Vec::with_capacity(f.params.len());
            for p in &f.params {
                let ppath = format!("{fpath}.{}", p.name);
                params.push((p.name.clone(), ex.ty(&p.ty, &ppath)?));
            }
            let result = match &f.result {
                Some(t) => Some(ex.ty(t, &format!("{fpath}.result"))?),
                None => None,
            };
            functions.push(ExpandedFunction {
                name: f.name.clone(),
                kind: f.kind.clone(),
                params,
                result,
                idempotent: f.idempotent,
                timeout: f.timeout,
            });
        }

        Ok(ExpandedInterface {
            name: iface.name.clone(),
            types,
            resources: iface.resources.clone(),
            functions,
        })
    }
}

/// 展开器；`stack` 是“正在展开”的命名类型，用来发现环。
struct Expander<'a> {
    contract: &'a Contract,
    stack: Vec<TypeRef>,
}

impl Expander<'_> {
    fn def(&mut self, td: &TypeDef, path: &str) -> Result<XDef> {
        let inner = self.kind(&td.kind, path)?;
        if !td.open {
            return Ok(inner);
        }
        match inner {
            XDef::Variant(_) | XDef::Enum(_) | XDef::Flags(_) => Ok(XDef::Open(Box::new(inner))),
            _ => Err(ContractError::new(
                path,
                "`@open` 只能标注在 variant、enum、flags 上",
            )),
        }
    }

    fn kind(&mut self, kind: &TypeDefKind, path: &str) -> Result<XDef> {
        Ok(match kind {
            TypeDefKind::Record(fields) => XDef::Record(
                fields
                    .iter()
                    .map(|f| {
                        Ok((
                            f.name.clone(),
                            self.ty(&f.ty, &format!("{path}.{}", f.name))?,
                        ))
                    })
                    .collect::<Result<_>>()?,
            ),
            TypeDefKind::Variant(cases) => XDef::Variant(
                cases
                    .iter()
                    .map(|c| {
                        let ty = match &c.ty {
                            Some(t) => Some(self.ty(t, &format!("{path}.{}", c.name))?),
                            None => None,
                        };
                        Ok((c.name.clone(), ty))
                    })
                    .collect::<Result<_>>()?,
            ),
            TypeDefKind::Enum(names) => XDef::Enum(names.clone()),
            TypeDefKind::Flags(names) => XDef::Flags(names.clone()),
            TypeDefKind::Alias(t) => XDef::Alias(self.ty(t, path)?),
        })
    }

    fn boxed(&mut self, t: &Type, path: &str) -> Result<Box<XType>> {
        Ok(Box::new(self.ty(t, path)?))
    }

    fn ty(&mut self, t: &Type, path: &str) -> Result<XType> {
        Ok(match t {
            Type::Bool => XType::Bool,
            Type::U8 => XType::U8,
            Type::U16 => XType::U16,
            Type::U32 => XType::U32,
            Type::U64 => XType::U64,
            Type::S8 => XType::S8,
            Type::S16 => XType::S16,
            Type::S32 => XType::S32,
            Type::S64 => XType::S64,
            Type::F32 => XType::F32,
            Type::F64 => XType::F64,
            Type::Char => XType::Char,
            Type::String => XType::String,
            Type::List(inner) => XType::List(self.boxed(inner, path)?),
            Type::Option(inner) => XType::Option(self.boxed(inner, path)?),
            Type::Stream(inner) => XType::Stream(self.boxed(inner, path)?),
            Type::Tuple(items) => XType::Tuple(
                items
                    .iter()
                    .enumerate()
                    .map(|(i, t)| self.ty(t, &format!("{path}.{i}")))
                    .collect::<Result<_>>()?,
            ),
            Type::Result { ok, err } => XType::Result {
                ok: match ok {
                    Some(t) => Some(self.boxed(t, &format!("{path}.ok"))?),
                    None => None,
                },
                err: match err {
                    Some(t) => Some(self.boxed(t, &format!("{path}.err"))?),
                    None => None,
                },
            },
            Type::Own(r) => XType::Own(r.clone()),
            Type::Borrow(r) => XType::Borrow(r.clone()),
            Type::Named(r) => {
                if self.stack.contains(r) {
                    return Err(ContractError::new(
                        path,
                        format!("类型 `{}` 的定义出现循环引用", r.name),
                    ));
                }
                let contract = self.contract;
                let def = contract.resolve_ref(r).ok_or_else(|| {
                    ContractError::new(
                        path,
                        format!(
                            "找不到被引用的类型 `{}`（{}/{}）",
                            r.name, r.package, r.interface
                        ),
                    )
                })?;
                self.stack.push(r.clone());
                let inner = self.def(def, &format!("{path}<{}>", r.name));
                self.stack.pop();
                XType::Named {
                    name: r.name.clone(),
                    def: Box::new(inner?),
                }
            }
        })
    }
}
