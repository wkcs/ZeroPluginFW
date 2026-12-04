//! WIT 到 [`Contract`] 的转换层：把 `wit-parser` 的解析结果转换成与内部 id 无关的类型树。

use std::collections::HashSet;
use std::path::Path;

use wit_parser as wp;

use crate::error::{ContractError, Result};
use crate::model::{
    Case, Contract, Field, FuncKind, Function, Interface, MethodTimeout, Package, Param, Type,
    TypeDef, TypeDefKind, TypeRef,
};

/// 解析一段 WIT 文本。`file_name` 只用于错误信息。
pub fn parse_str(file_name: &str, text: &str) -> Result<Contract> {
    let mut resolve = wp::Resolve::default();
    resolve
        .push_str(file_name, text)
        .map_err(|e| ContractError::new("", format!("{e:#}")).in_file(file_name))?;
    convert(&resolve).map_err(|e| attach_file(e, file_name))
}

/// 解析一个目录（主包文件在目录下，依赖包放在 `deps/` 子目录）。
pub fn parse_dir(dir: &Path) -> Result<Contract> {
    let name = dir.display().to_string();
    let mut resolve = wp::Resolve::default();
    resolve
        .push_dir(dir)
        .map_err(|e| ContractError::new("", format!("{e:#}")).in_file(name.clone()))?;
    convert(&resolve).map_err(|e| attach_file(e, &name))
}

fn attach_file(e: ContractError, file: &str) -> ContractError {
    if e.file.is_some() {
        e
    } else {
        e.in_file(file)
    }
}

fn convert(resolve: &wp::Resolve) -> Result<Contract> {
    let cx = Cx { resolve };
    // 拓扑顺序：依赖在前，主包在后。
    let packages = resolve
        .topological_packages()
        .into_iter()
        .map(|id| cx.package(&resolve.packages[id]))
        .collect::<Result<Vec<_>>>()?;
    Ok(Contract { packages })
}

struct Cx<'a> {
    resolve: &'a wp::Resolve,
}

impl Cx<'_> {
    fn package(&self, pkg: &wp::Package) -> Result<Package> {
        let name = format!("{}:{}", pkg.name.namespace, pkg.name.name);
        let version = self.package_version(&pkg.name)?;
        let interfaces = pkg
            .interfaces
            .iter()
            .map(|(iname, id)| self.interface(iname, &self.resolve.interfaces[*id]))
            .collect::<Result<Vec<_>>>()?;
        Ok(Package {
            name,
            version,
            interfaces,
        })
    }

    fn package_version(&self, name: &wp::PackageName) -> Result<semver::Version> {
        let full = format!("{}:{}", name.namespace, name.name);
        let v = name
            .version
            .as_ref()
            .ok_or_else(|| ContractError::new(full.clone(), "package 必须带版本（如 `@1.0.0`）"))?;
        semver::Version::parse(&v.to_string())
            .map_err(|e| ContractError::new(full, format!("无法解析版本号 `{v}`：{e}")))
    }

    fn interface(&self, name: &str, iface: &wp::Interface) -> Result<Interface> {
        let docs = docs_text(&iface.docs);
        reject_open(&docs, name, "接口")?;
        reject_timeout(&docs, name, "接口")?;
        let mut types = Vec::new();
        let mut resources = Vec::new();
        for (tname, tid) in &iface.types {
            let td = &self.resolve.types[*tid];
            let path = format!("{name}.{tname}");
            let tdocs = docs_text(&td.docs);
            reject_timeout(&tdocs, &path, "类型或资源")?;
            match &td.kind {
                wp::TypeDefKind::Resource => {
                    reject_open(&tdocs, &path, " resource ")?;
                    resources.push(tname.clone());
                }
                // `use` 进来的类型：是指向另一个接口里原类型的别名，不属于本接口。
                wp::TypeDefKind::Type(wp::Type::Id(origin)) if self.is_use_alias(*tid, *origin) => {
                }
                wp::TypeDefKind::Record(r) => {
                    reject_open(&tdocs, &path, " record ")?;
                    let fields = r
                        .fields
                        .iter()
                        .map(|f| {
                            Ok(Field {
                                name: f.name.clone(),
                                ty: self.ty(&f.ty, &format!("{path}.{}", f.name))?,
                            })
                        })
                        .collect::<Result<Vec<_>>>()?;
                    types.push(typedef(tname, td, TypeDefKind::Record(fields)));
                }
                wp::TypeDefKind::Variant(v) => {
                    let cases = v
                        .cases
                        .iter()
                        .map(|c| {
                            Ok(Case {
                                name: c.name.clone(),
                                ty: c
                                    .ty
                                    .as_ref()
                                    .map(|t| self.ty(t, &format!("{path}.{}", c.name)))
                                    .transpose()?,
                            })
                        })
                        .collect::<Result<Vec<_>>>()?;
                    types.push(typedef(tname, td, TypeDefKind::Variant(cases)));
                }
                wp::TypeDefKind::Enum(e) => {
                    let cases = e.cases.iter().map(|c| c.name.clone()).collect();
                    types.push(typedef(tname, td, TypeDefKind::Enum(cases)));
                }
                wp::TypeDefKind::Flags(f) => {
                    let flags = f.flags.iter().map(|c| c.name.clone()).collect();
                    types.push(typedef(tname, td, TypeDefKind::Flags(flags)));
                }
                // 其余（`type x = list<u8>` 之类）都是别名。
                other => {
                    reject_open(&tdocs, &path, "类型别名")?;
                    let ty = self.structural(other, &path)?;
                    types.push(typedef(tname, td, TypeDefKind::Alias(ty)));
                }
            }
        }

        let functions = iface
            .functions
            .values()
            .map(|f| self.function(name, f))
            .collect::<Result<Vec<_>>>()?;

        Ok(Interface {
            name: name.to_string(),
            docs,
            types,
            resources,
            functions,
        })
    }

    /// `id` 是不是一个把 `origin` 从另一个接口 `use` 进来的别名。
    fn is_use_alias(&self, id: wp::TypeId, origin: wp::TypeId) -> bool {
        let a = &self.resolve.types[id].owner;
        let b = &self.resolve.types[origin].owner;
        match (a, b) {
            (wp::TypeOwner::Interface(x), wp::TypeOwner::Interface(y)) => x != y,
            _ => false,
        }
    }

    fn function(&self, iface: &str, f: &wp::Function) -> Result<Function> {
        let item = f.item_name().to_string();
        let kind = match &f.kind {
            wp::FunctionKind::Freestanding => FuncKind::Free,
            wp::FunctionKind::Constructor(r) => FuncKind::Constructor(self.resource_name(*r)),
            wp::FunctionKind::Method(r) => FuncKind::Method(self.resource_name(*r)),
            wp::FunctionKind::Static(r) => FuncKind::Static(self.resource_name(*r)),
            other => {
                return Err(ContractError::new(
                    format!("{iface}.{}", f.name),
                    format!("不支持的函数种类 {other:?}（异步函数与属性访问器暂不支持）"),
                ))
            }
        };
        let path = match &kind {
            FuncKind::Free => format!("{iface}.{item}"),
            FuncKind::Constructor(r) | FuncKind::Method(r) | FuncKind::Static(r) => {
                format!("{iface}.{r}.{item}")
            }
        };
        if item.starts_with('$') {
            return Err(ContractError::new(
                path,
                "函数名不能以 `$` 开头（`$` 前缀保留给协议内部使用）",
            ));
        }

        let mut raw_params = f.params.iter();
        if matches!(kind, FuncKind::Method(_)) {
            match raw_params.next() {
                Some(p) if p.name == "self" => {}
                _ => {
                    return Err(ContractError::new(
                        path,
                        "resource 方法的第一个参数应是 `self`",
                    ))
                }
            }
        }
        let params = raw_params
            .map(|p| {
                Ok(Param {
                    name: p.name.clone(),
                    ty: self.ty(&p.ty, &format!("{path}.{}", p.name))?,
                })
            })
            .collect::<Result<Vec<_>>>()?;

        let result = if matches!(kind, FuncKind::Constructor(_)) {
            // 构造函数的返回值（own<R>）由 FuncKind 表达。
            None
        } else {
            f.result
                .as_ref()
                .map(|t| self.ty(t, &format!("{path}.result")))
                .transpose()?
        };

        let docs = docs_text(&f.docs);
        reject_open(&docs, &path, "函数")?;
        let idempotent = is_idempotent(&docs);
        let timeout = parse_timeout(&docs, &path)?;
        Ok(Function {
            name: item,
            docs,
            kind,
            params,
            result,
            idempotent,
            timeout,
        })
    }

    /// resource 的名字；通过 `use` 引入的 resource 取原 resource 的名字。
    fn resource_name(&self, id: wp::TypeId) -> String {
        let mut id = id;
        loop {
            let td = &self.resolve.types[id];
            match &td.kind {
                wp::TypeDefKind::Type(wp::Type::Id(next)) => id = *next,
                _ => return td.name.clone().unwrap_or_default(),
            }
        }
    }

    fn ty(&self, ty: &wp::Type, path: &str) -> Result<Type> {
        Ok(match ty {
            wp::Type::Bool => Type::Bool,
            wp::Type::U8 => Type::U8,
            wp::Type::U16 => Type::U16,
            wp::Type::U32 => Type::U32,
            wp::Type::U64 => Type::U64,
            wp::Type::S8 => Type::S8,
            wp::Type::S16 => Type::S16,
            wp::Type::S32 => Type::S32,
            wp::Type::S64 => Type::S64,
            wp::Type::F32 => Type::F32,
            wp::Type::F64 => Type::F64,
            wp::Type::Char => Type::Char,
            wp::Type::String => Type::String,
            wp::Type::ErrorContext => {
                return Err(ContractError::new(path, "不支持 error-context 类型"))
            }
            wp::Type::Id(id) => self.type_id(*id, path)?,
        })
    }

    fn type_id(&self, id: wp::TypeId, path: &str) -> Result<Type> {
        let td = &self.resolve.types[id];
        // `use` 进来的别名：直接指向原类型。
        if let wp::TypeDefKind::Type(wp::Type::Id(origin)) = &td.kind {
            if self.is_use_alias(id, *origin) {
                return self.type_id(*origin, path);
            }
        }
        if let (Some(name), wp::TypeOwner::Interface(iid)) = (&td.name, &td.owner) {
            if !matches!(td.kind, wp::TypeDefKind::Resource) {
                return Ok(Type::Named(self.type_ref(*iid, name, path)?));
            }
        }
        self.structural(&td.kind, path)
    }

    fn type_ref(&self, iid: wp::InterfaceId, name: &str, path: &str) -> Result<TypeRef> {
        let iface = &self.resolve.interfaces[iid];
        let (Some(iname), Some(pid)) = (&iface.name, iface.package) else {
            return Err(ContractError::new(
                path,
                "类型所属的接口没有名字或不属于任何包",
            ));
        };
        let pkg = &self.resolve.packages[pid];
        let version = self.package_version(&pkg.name)?;
        Ok(TypeRef {
            package: format!("{}:{}@{version}", pkg.name.namespace, pkg.name.name),
            interface: iname.clone(),
            name: name.to_string(),
        })
    }

    /// 转换不带名字的结构类型（或别名的右侧）。
    fn structural(&self, kind: &wp::TypeDefKind, path: &str) -> Result<Type> {
        Ok(match kind {
            wp::TypeDefKind::List(t) => Type::List(Box::new(self.ty(t, path)?)),
            wp::TypeDefKind::Tuple(t) => Type::Tuple(
                t.types
                    .iter()
                    .map(|t| self.ty(t, path))
                    .collect::<Result<Vec<_>>>()?,
            ),
            wp::TypeDefKind::Option(t) => {
                if self.peels_to_option(t) {
                    return Err(ContractError::new(
                        path,
                        "不支持 option<option<T>>：CBOR 无法无歧义地表达嵌套的 option",
                    ));
                }
                Type::Option(Box::new(self.ty(t, path)?))
            }
            wp::TypeDefKind::Result(r) => Type::Result {
                ok: r
                    .ok
                    .as_ref()
                    .map(|t| self.ty(t, path).map(Box::new))
                    .transpose()?,
                err: r
                    .err
                    .as_ref()
                    .map(|t| self.ty(t, path).map(Box::new))
                    .transpose()?,
            },
            wp::TypeDefKind::Handle(wp::Handle::Own(r)) => Type::Own(self.resource_name(*r)),
            wp::TypeDefKind::Handle(wp::Handle::Borrow(r)) => Type::Borrow(self.resource_name(*r)),
            wp::TypeDefKind::Resource => {
                // 直接把 resource 名当作类型使用，等价于 own<R>。
                return Err(ContractError::new(
                    path,
                    "不应直接出现未包装的 resource 类型",
                ));
            }
            wp::TypeDefKind::Stream(Some(t)) => {
                if self.contains_handle(t, &mut HashSet::new()) {
                    return Err(ContractError::new(
                        path,
                        "不支持 stream<T> 中的 T 含句柄（own<R> 或 borrow<R>）",
                    ));
                }
                Type::Stream(Box::new(self.ty(t, path)?))
            }
            wp::TypeDefKind::Stream(None) => {
                return Err(ContractError::new(path, "不支持不带元素类型的 stream"))
            }
            wp::TypeDefKind::Future(_) => return Err(ContractError::new(path, "不支持 future<T>")),
            wp::TypeDefKind::Map(..) => return Err(ContractError::new(path, "不支持 map 类型")),
            wp::TypeDefKind::FixedLengthList(..) => {
                return Err(ContractError::new(path, "不支持定长列表"))
            }
            wp::TypeDefKind::Type(t) => self.ty(t, path)?,
            wp::TypeDefKind::Record(_)
            | wp::TypeDefKind::Variant(_)
            | wp::TypeDefKind::Enum(_)
            | wp::TypeDefKind::Flags(_)
            | wp::TypeDefKind::Unknown => {
                return Err(ContractError::new(path, "意外的未命名类型定义"))
            }
        })
    }

    /// 沿别名链走到底，判断是否是 `option<_>`。
    fn peels_to_option(&self, ty: &wp::Type) -> bool {
        let mut ty = *ty;
        loop {
            let wp::Type::Id(id) = ty else { return false };
            match &self.resolve.types[id].kind {
                wp::TypeDefKind::Type(t) => ty = *t,
                wp::TypeDefKind::Option(_) => return true,
                _ => return false,
            }
        }
    }

    /// 类型里（递归地，穿过命名类型）是否含有句柄。
    fn contains_handle(&self, ty: &wp::Type, seen: &mut HashSet<wp::TypeId>) -> bool {
        let wp::Type::Id(id) = ty else { return false };
        if !seen.insert(*id) {
            return false;
        }
        match &self.resolve.types[*id].kind {
            wp::TypeDefKind::Handle(_) | wp::TypeDefKind::Resource => true,
            wp::TypeDefKind::Record(r) => {
                r.fields.iter().any(|f| self.contains_handle(&f.ty, seen))
            }
            wp::TypeDefKind::Variant(v) => v
                .cases
                .iter()
                .any(|c| c.ty.as_ref().is_some_and(|t| self.contains_handle(t, seen))),
            wp::TypeDefKind::Tuple(t) => t.types.iter().any(|t| self.contains_handle(t, seen)),
            wp::TypeDefKind::Result(r) => {
                r.ok.as_ref().is_some_and(|t| self.contains_handle(t, seen))
                    || r.err
                        .as_ref()
                        .is_some_and(|t| self.contains_handle(t, seen))
            }
            wp::TypeDefKind::Option(t)
            | wp::TypeDefKind::List(t)
            | wp::TypeDefKind::Type(t)
            | wp::TypeDefKind::FixedLengthList(t, _) => self.contains_handle(t, seen),
            wp::TypeDefKind::Map(k, v) => {
                self.contains_handle(k, seen) || self.contains_handle(v, seen)
            }
            wp::TypeDefKind::Stream(t) | wp::TypeDefKind::Future(t) => {
                t.as_ref().is_some_and(|t| self.contains_handle(t, seen))
            }
            wp::TypeDefKind::Enum(_) | wp::TypeDefKind::Flags(_) | wp::TypeDefKind::Unknown => {
                false
            }
        }
    }
}

fn typedef(name: &str, td: &wp::TypeDef, kind: TypeDefKind) -> TypeDef {
    let docs = docs_text(&td.docs);
    let open = has_annotation(&docs, OPEN);
    TypeDef {
        name: name.to_string(),
        docs,
        kind,
        open,
    }
}

fn docs_text(docs: &wp::Docs) -> String {
    docs.contents.clone().unwrap_or_default()
}

/// 开放变体注解（ADR-015）。
const OPEN: &str = "@open";
/// 幂等函数注解。
const IDEMPOTENT: &str = "@idempotent";

/// 文档里有以 `@idempotent` 开头的一行（忽略前导空白与 `///`）。
fn is_idempotent(docs: &str) -> bool {
    has_annotation(docs, IDEMPOTENT)
}

/// 文档里有以 `annotation` 开头的一行（忽略前导空白与 `///`），且注解后为空或空白。
fn has_annotation(docs: &str, annotation: &str) -> bool {
    docs.lines().any(|line| {
        let line = line.trim_start();
        let line = line.strip_prefix("///").unwrap_or(line).trim_start();
        match line.strip_prefix(annotation) {
            Some(rest) => rest.is_empty() || rest.starts_with(char::is_whitespace),
            None => false,
        }
    })
}

/// `@open` 只能标注在 variant、enum、flags 上；出现在其他位置时报错。
fn reject_open(docs: &str, path: &str, what: &str) -> Result<()> {
    if has_annotation(docs, OPEN) {
        return Err(ContractError::new(
            path,
            format!("`@open` 只能标注在 variant、enum、flags 上，不能标注在{what}上"),
        ));
    }
    Ok(())
}

/// 方法级超时注解。
const TIMEOUT: &str = "@timeout";

/// `@timeout` 只能标注在函数上；出现在其他位置时报错。
fn reject_timeout(docs: &str, path: &str, what: &str) -> Result<()> {
    let found = docs.lines().any(|line| {
        let line = line.trim_start();
        let line = line.strip_prefix("///").unwrap_or(line).trim_start();
        match line.strip_prefix(TIMEOUT) {
            Some(rest) => {
                rest.is_empty() || rest.starts_with('(') || rest.starts_with(char::is_whitespace)
            }
            None => false,
        }
    });
    if found {
        return Err(ContractError::new(
            path,
            format!("`@timeout` 只能标注在函数上，不能标注在{what}上"),
        ));
    }
    Ok(())
}

/// 解析函数文档中的 `@timeout(none)` 或 `@timeout(<duration>)`（亦兼容 `@timeout(duration = "...")`）。
fn parse_timeout(docs: &str, path: &str) -> Result<Option<MethodTimeout>> {
    let mut result: Option<MethodTimeout> = None;
    for raw_line in docs.lines() {
        let line = raw_line.trim_start();
        let line = line.strip_prefix("///").unwrap_or(line).trim_start();
        let Some(rest) = line.strip_prefix(TIMEOUT) else {
            continue;
        };
        if !rest.is_empty() && !rest.starts_with('(') && !rest.starts_with(char::is_whitespace) {
            // 例如 `@timeout_other` 不是 `@timeout` 注解。
            continue;
        }
        if result.is_some() {
            return Err(ContractError::new(
                path,
                "同一个函数不能重复标注 `@timeout`",
            ));
        }
        let rest = rest.trim_start();
        let Some(after_open) = rest.strip_prefix('(') else {
            return Err(ContractError::new(
                path,
                "`@timeout` 必须带括号参数，例如 `@timeout(30s)` 或 `@timeout(none)`",
            ));
        };
        let Some((inside, tail)) = after_open.split_once(')') else {
            return Err(ContractError::new(path, "`@timeout(...)` 缺少右括号 `)`"));
        };
        let _ = tail; // 右括号后的说明文字忽略（与 `@idempotent 说明` 一致）
        let mut arg = inside.trim();
        if let Some(kv_val) = arg.strip_prefix("duration") {
            let kv_val = kv_val.trim_start();
            let Some(rhs) = kv_val.strip_prefix('=') else {
                return Err(ContractError::new(path, "无效的 `@timeout` 参数语法"));
            };
            arg = rhs.trim();
        }
        if let Some(stripped) = arg.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
            arg = stripped.trim();
        }
        let parsed = if arg == "none" {
            MethodTimeout::None
        } else {
            let ms = parse_duration_ms(arg).map_err(|msg| ContractError::new(path, msg))?;
            MethodTimeout::DurationMs(ms)
        };
        result = Some(parsed);
    }
    Ok(result)
}

fn parse_duration_ms(s: &str) -> std::result::Result<u64, String> {
    if s.is_empty() {
        return Err("`@timeout` 参数不能为空".into());
    }
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (num_str, unit) = s.split_at(split);
    if num_str.is_empty() {
        return Err(format!("无效的 `@timeout` 时长 `{s}`"));
    }
    let n: u64 = num_str
        .parse()
        .map_err(|_| format!("无效的 `@timeout` 数值 `{s}`"))?;
    if n == 0 {
        return Err("`@timeout` 时长必须大于 0，若需禁用默认超时请写 `@timeout(none)`".into());
    }
    let factor: u64 = match unit.trim() {
        "ms" => 1,
        "s" => 1_000,
        "m" | "min" => 60_000,
        "h" => 3_600_000,
        other => {
            return Err(format!(
                "未知的 `@timeout` 单位 `{other}`，支持 `ms`、`s`、`m`、`h` 或 `none`"
            ))
        }
    };
    let ms = n
        .checked_mul(factor)
        .ok_or_else(|| format!("`@timeout({s})` 毫秒数溢出"))?;
    if ms == u64::MAX {
        return Err(format!("`@timeout({s})` 超出最大可表示毫秒数"));
    }
    Ok(ms)
}
