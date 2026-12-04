//! 契约演进规则判定：把“旧 → 新”两份 [`ExpandedInterface`] 归类为 [`Change`]。
//!
//! 规则对应 08 章第 6 节与 ADR-015 第 4 小节（开放类型），**没有列出的变更一律按 Major 处理**。判定在每个层级取最大值：
//! 接口的结果是所有函数、类型、resource 变化中最大的那个；被引用的命名类型
//! “同名、内部按同一套规则演进”时，按内部的结果算。
//!
//! 文档注释不在展开形式里，所以只改文档注释在结构上等同 [`Change::Identical`]
//! （即 08 章所说的 patch 级别）。

use std::collections::{BTreeSet, HashMap};

use crate::expand::{ExpandedFunction, ExpandedInterface, ExpandedTypeDef, XDef, XType};
use crate::model::FuncKind;

/// 一次演进的级别，按严重程度递增排序，因此可以直接用 `max` 合并多处变更。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Change {
    /// 结构上完全相同（只改文档注释也属于此类）。
    Identical,
    /// 向后兼容的追加式变更。
    Minor,
    /// 不兼容的变更。
    Major,
}

/// 判定从 `old` 演进到 `new` 的变更级别（旧 -> 新）。
///
/// 文档注释的改动不在展开形式里，所以结构上等同 `Identical`
/// （08 章第 6 节的 patch 级别由此自然满足）。
pub fn classify(old: &ExpandedInterface, new: &ExpandedInterface) -> Change {
    // 接口改名没有对应的兼容规则，按“重命名”处理。
    if old.name != new.name {
        return Change::Major;
    }
    let mut result = Change::Identical;

    // resource：按名字配对，旧有新无为 Major，新有旧无为 Minor。
    let old_res: BTreeSet<&str> = old.resources.iter().map(String::as_str).collect();
    let new_res: BTreeSet<&str> = new.resources.iter().map(String::as_str).collect();
    if old_res.difference(&new_res).next().is_some() {
        return Change::Major;
    }
    if new_res.difference(&old_res).next().is_some() {
        result = Change::Minor;
    }

    // 类型：按名字配对。
    let new_types: HashMap<&str, &ExpandedTypeDef> =
        new.types.iter().map(|t| (t.name.as_str(), t)).collect();
    let old_type_names: BTreeSet<&str> = old.types.iter().map(|t| t.name.as_str()).collect();
    for t in &old.types {
        match new_types.get(t.name.as_str()) {
            None => return Change::Major,
            Some(n) => result = result.max(classify_def(&t.def, &n.def)),
        }
        if result == Change::Major {
            return Change::Major;
        }
    }
    if new
        .types
        .iter()
        .any(|t| !old_type_names.contains(t.name.as_str()))
    {
        result = result.max(Change::Minor);
    }

    // 函数：按（所属 resource、名字、是否构造函数）配对。
    let new_funcs: HashMap<FuncKey<'_>, &ExpandedFunction> =
        new.functions.iter().map(|f| (func_key(f), f)).collect();
    let old_keys: BTreeSet<FuncKey<'_>> = old.functions.iter().map(func_key).collect();
    for f in &old.functions {
        match new_funcs.get(&func_key(f)) {
            None => return Change::Major,
            Some(n) => result = result.max(classify_function(f, n)),
        }
        if result == Change::Major {
            return Change::Major;
        }
    }
    for f in &new.functions {
        if old_keys.contains(&func_key(f)) {
            continue;
        }
        // 新增函数、方法、静态函数为 Minor；给已有 resource 追加构造函数不在规则表里，
        // 按 Major 处理（新增 resource 自带的构造函数不受此限）。
        let added_ctor_to_existing =
            matches!(&f.kind, FuncKind::Constructor(r) if old_res.contains(r.as_str()));
        if added_ctor_to_existing {
            return Change::Major;
        }
        result = result.max(Change::Minor);
    }
    result
}

/// 提供者构建时的契约是否是当前契约的 minor 兼容子集：`classify(provider, current) <= Minor`。
pub fn is_minor_compatible_subset(
    provider: &ExpandedInterface,
    current: &ExpandedInterface,
) -> bool {
    classify(provider, current) <= Change::Minor
}

/// 函数的配对键：所属 resource（自由函数为 `None`）、名字、是否构造函数。
type FuncKey<'a> = (Option<&'a str>, &'a str, bool);

fn func_key(f: &ExpandedFunction) -> FuncKey<'_> {
    match &f.kind {
        FuncKind::Free => (None, f.name.as_str(), false),
        FuncKind::Constructor(r) => (Some(r.as_str()), f.name.as_str(), true),
        FuncKind::Method(r) | FuncKind::Static(r) => (Some(r.as_str()), f.name.as_str(), false),
    }
}

fn classify_function(old: &ExpandedFunction, new: &ExpandedFunction) -> Change {
    if old.kind != new.kind || old.idempotent != new.idempotent {
        return Change::Major;
    }
    // 参数是位置语义：旧参数与新参数逐位置比较，名字不同即 Major。
    if new.params.len() < old.params.len() {
        return Change::Major;
    }
    let mut result = if old.timeout != new.timeout {
        Change::Minor
    } else {
        Change::Identical
    };
    for ((old_name, old_ty), (new_name, new_ty)) in old.params.iter().zip(&new.params) {
        if old_name != new_name {
            return Change::Major;
        }
        result = result.max(classify_type(old_ty, new_ty));
        if result == Change::Major {
            return Change::Major;
        }
    }
    // 多出的尾部参数必须全部是 option。
    for (_, ty) in &new.params[old.params.len()..] {
        if !matches!(ty, XType::Option(_)) {
            return Change::Major;
        }
        result = result.max(Change::Minor);
    }
    match (&old.result, &new.result) {
        (None, None) => result,
        (Some(o), Some(n)) => result.max(classify_type(o, n)),
        _ => Change::Major,
    }
}

fn classify_type(old: &XType, new: &XType) -> Change {
    if old == new {
        return Change::Identical;
    }
    match (old, new) {
        (
            XType::Named {
                name: old_name,
                def: old_def,
            },
            XType::Named {
                name: new_name,
                def: new_def,
            },
        ) if old_name == new_name => classify_def(old_def, new_def),
        (XType::List(o), XType::List(n))
        | (XType::Option(o), XType::Option(n))
        | (XType::Stream(o), XType::Stream(n)) => classify_type(o, n),
        (XType::Tuple(o), XType::Tuple(n)) if o.len() == n.len() => o
            .iter()
            .zip(n)
            .map(|(o, n)| classify_type(o, n))
            .max()
            .unwrap_or(Change::Identical),
        (
            XType::Result {
                ok: o_ok,
                err: o_err,
            },
            XType::Result {
                ok: n_ok,
                err: n_err,
            },
        ) => classify_opt(o_ok.as_deref(), n_ok.as_deref())
            .max(classify_opt(o_err.as_deref(), n_err.as_deref())),
        // 其余不同一律 Major：基本类型互换、option<T> 与 T 互换、名字不同的命名类型等。
        _ => Change::Major,
    }
}

/// 可空类型位置（`result` 的 ok/err、variant 载荷）的比较：有无不同即 Major。
fn classify_opt(old: Option<&XType>, new: Option<&XType>) -> Change {
    match (old, new) {
        (None, None) => Change::Identical,
        (Some(o), Some(n)) => classify_type(o, n),
        _ => Change::Major,
    }
}

fn classify_def(old: &XDef, new: &XDef) -> Change {
    match (old, new) {
        (XDef::Record(o), XDef::Record(n)) => classify_record(o, n),
        (XDef::Alias(o), XDef::Alias(n)) => classify_type(o, n),
        // 开放类型（ADR-015 第 4 小节）。
        (XDef::Open(o), XDef::Open(n)) => classify_choice(o, n, true),
        // 封闭改开放：分支集合不变时为 minor（同时新增分支仍按封闭规则为 major）。
        (o, XDef::Open(n)) => classify_choice(o, n, false).max(Change::Minor),
        // 开放改封闭：已存在的未知分支会让新消费者解码失败。
        (XDef::Open(_), _) => Change::Major,
        (o, n) => classify_choice(o, n, false),
    }
}

/// variant、enum、flags 的比较。`open` 为真时按开放类型的规则：新增分支为 minor
/// （但新增分支的载荷含句柄时为 major：旧端无法以未知分支的形式接收句柄），删除分支为 major。
/// 封闭类型分支集合不同（含新增）一律 major。分支按名字配对，顺序不比较。
fn classify_choice(old: &XDef, new: &XDef, open: bool) -> Change {
    match (old, new) {
        (XDef::Variant(o), XDef::Variant(n)) => {
            let new_cases: HashMap<&str, &Option<XType>> =
                n.iter().map(|(k, t)| (k.as_str(), t)).collect();
            let old_names: BTreeSet<&str> = o.iter().map(|(k, _)| k.as_str()).collect();
            let mut result = Change::Identical;
            for (name, old_ty) in o {
                match new_cases.get(name.as_str()) {
                    None => return Change::Major,
                    Some(new_ty) => {
                        result = result.max(classify_opt(old_ty.as_ref(), new_ty.as_ref()));
                    }
                }
            }
            for (name, ty) in n {
                if old_names.contains(name.as_str()) {
                    continue;
                }
                if !open || ty.as_ref().is_some_and(has_handle) {
                    return Change::Major;
                }
                result = result.max(Change::Minor);
            }
            result
        }
        (XDef::Enum(o), XDef::Enum(n)) | (XDef::Flags(o), XDef::Flags(n)) => {
            let o: BTreeSet<&String> = o.iter().collect();
            let n: BTreeSet<&String> = n.iter().collect();
            if o == n {
                Change::Identical
            } else if open && o.is_subset(&n) {
                Change::Minor
            } else {
                Change::Major
            }
        }
        _ => Change::Major,
    }
}

/// 类型里（递归地，穿过命名类型）是否含有句柄（`own<R>` 或 `borrow<R>`）。
fn has_handle(t: &XType) -> bool {
    match t {
        XType::Own(_) | XType::Borrow(_) => true,
        XType::List(i) | XType::Option(i) | XType::Stream(i) => has_handle(i),
        XType::Tuple(items) => items.iter().any(has_handle),
        XType::Result { ok, err } => {
            ok.as_deref().is_some_and(has_handle) || err.as_deref().is_some_and(has_handle)
        }
        XType::Named { def, .. } => def_has_handle(def),
        _ => false,
    }
}

fn def_has_handle(d: &XDef) -> bool {
    match d {
        XDef::Record(fields) => fields.iter().any(|(_, t)| has_handle(t)),
        XDef::Variant(cases) => cases
            .iter()
            .any(|(_, t)| t.as_ref().is_some_and(has_handle)),
        XDef::Enum(_) | XDef::Flags(_) => false,
        XDef::Alias(t) => has_handle(t),
        XDef::Open(inner) => def_has_handle(inner),
    }
}

/// record 的字段按名字比较，不比较声明顺序（CBOR 按名字编码）。
fn classify_record(old: &[(String, XType)], new: &[(String, XType)]) -> Change {
    let new_fields: HashMap<&str, &XType> = new.iter().map(|(k, t)| (k.as_str(), t)).collect();
    let old_names: BTreeSet<&str> = old.iter().map(|(k, _)| k.as_str()).collect();
    let mut result = Change::Identical;
    for (name, old_ty) in old {
        match new_fields.get(name.as_str()) {
            None => return Change::Major,
            Some(new_ty) => result = result.max(classify_type(old_ty, new_ty)),
        }
        if result == Change::Major {
            return Change::Major;
        }
    }
    for (name, ty) in new {
        if old_names.contains(name.as_str()) {
            continue;
        }
        if matches!(ty, XType::Option(_)) {
            result = result.max(Change::Minor);
        } else {
            return Change::Major;
        }
    }
    result
}
