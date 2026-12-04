//! zpf 契约的 TypeScript 绑定生成器（`--lang ts`）。
//!
//! 输出单个标准 ESM TypeScript 文件（`bindings.ts`），同时兼容：
//! - TypeScript `strict: true` 编译与类型检查；
//! - Deno >= 2 原生 TypeScript 执行；
//! - Node >= 22 `--experimental-strip-types` 无构建直接执行（不使用 `namespace` / `enum` / 参数属性）。

use std::collections::BTreeMap;
use std::path::PathBuf;

use zpf_contract::{
    Contract, FuncKind, Function, Interface, MethodTimeout, Package, Type, TypeDef, TypeDefKind,
    TypeRef,
};

use crate::emit::{from_contract, full_name, func_path, load, requirement, TYPES_INTERFACE};
use crate::naming::{camel_raw, snake_raw, ts_camel, ts_pascal, ts_snake, Names};
use crate::writer::Writer;
use crate::{BindgenError, Side, TsOptions};

/// JSON/JS 字符串字面量转义（零外部依赖）。
fn js_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// 写出 JSDoc 注释。
fn emit_jsdoc(out: &mut Writer, docs: &str, extra: &[String]) {
    let mut lines: Vec<String> = docs
        .lines()
        .map(|l| {
            l.trim_end()
                .strip_prefix(' ')
                .unwrap_or(l.trim_end())
                .to_string()
        })
        .collect();
    while lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    if !extra.is_empty() {
        if !lines.is_empty() {
            lines.push(String::new());
        }
        lines.extend(extra.iter().cloned());
    }
    if lines.is_empty() {
        return;
    }
    if lines.len() == 1 {
        out.line(format!("/** {} */", lines[0].replace("*/", "*\\/")));
        return;
    }
    out.line("/**");
    for l in lines {
        if l.is_empty() {
            out.line(" *");
        } else {
            out.line(format!(" * {}", l.replace("*/", "*\\/")));
        }
    }
    out.line(" */");
}

#[derive(Clone, Debug)]
enum TsCallShape {
    Unary {
        ret_ts: String,
        ret_desc: String,
    },
    ServerStream {
        elem_ts: String,
        elem_desc: String,
    },
    ServerStreamResult {
        elem_ts: String,
        elem_desc: String,
        err_ts: String,
        err_desc: String,
    },
    ClientStream {
        in_ts: String,
        in_desc: String,
        ret_ts: String,
        ret_desc: String,
    },
    Duplex {
        in_ts: String,
        in_desc: String,
        elem_ts: String,
        elem_desc: String,
    },
    DuplexResult {
        in_ts: String,
        in_desc: String,
        elem_ts: String,
        elem_desc: String,
        err_ts: String,
        err_desc: String,
    },
}

struct TsParam {
    wit_name: String,
    js_name: String,
    ts_ty: String,
    desc_expr: String,
    optional: bool,
}

struct TsMethod {
    js_name: String,
    kernel_name: String,
    params: Vec<TsParam>,
    shape: TsCallShape,
    timeout: Option<MethodTimeout>,
    idempotent: bool,
    docs: String,
}

/// 全局符号规划表：确保单文件内多包、多接口不会发生 TypeScript 顶层标识符冲突，
/// 同时在无冲突时提供符合直觉的短名字（如 `ChatRequest`、`ProviderClient`、`implementProvider`）。
struct SymbolTable {
    /// `(pkg_full, iface_name, wit_type_or_res_name)` -> TS 类型/类名
    type_names: BTreeMap<(String, String, String), String>,
    /// `(pkg_full, iface_name, wit_type_or_res_name)` -> 运行时描述符变量名 `_td_...`
    desc_names: BTreeMap<(String, String, String), String>,
    /// `(pkg_full, iface_name)` -> `(ClientName, HandlerName, serveFnName, implementFnName, ifacePrefix)`
    iface_syms: BTreeMap<(String, String), IfaceSyms>,
    /// `pkg_full` -> TS 导出包常量名（如 `zero_llm`）
    pkg_mods: BTreeMap<String, String>,
}

#[derive(Clone)]
struct IfaceSyms {
    client_class: String,
    handler_iface: String,
    serve_fn: String,
    implement_fn: String,
    const_prefix: String,
    short_aliases: bool,
}

pub(crate) fn generate(options: &TsOptions) -> Result<String, BindgenError> {
    let base = &options.base;
    let contract = load(&base.contract)?;
    let selected: Vec<&Package> = match &base.package {
        Some(name) => vec![contract.package(name).ok_or_else(|| BindgenError {
            file: Some(base.contract.clone()),
            path: name.clone(),
            message: format!("契约中找不到包 `{name}`（应写成 `ns:name`，不含版本）"),
        })?],
        None => contract.packages.iter().collect(),
    };

    let gen = TsGen::build(&contract, base.contract.clone(), &selected, base.side)?;
    let mut out = Writer::new();
    out.line("// 由 zpf-bindgen (--lang ts) 自动生成，请勿手工修改。");
    out.line(format!(
        "import * as __zpf from {};",
        js_str(&options.sdk_import)
    ));

    for pkg in &selected {
        gen.emit_package_decls(&mut out, pkg)?;
    }

    for pkg in &selected {
        out.sep();
        gen.emit_package_object(&mut out, pkg);
    }

    Ok(out.finish())
}

struct TsGen<'a> {
    contract: &'a Contract,
    file: PathBuf,
    selected: Vec<&'a Package>,
    side: Side,
    syms: SymbolTable,
}

impl<'a> TsGen<'a> {
    fn build(
        contract: &'a Contract,
        file: PathBuf,
        selected: &[&'a Package],
        side: Side,
    ) -> Result<Self, BindgenError> {
        let mut pkg_names = Names::default();
        let mut pkg_mods = BTreeMap::new();
        for pkg in selected {
            let full = full_name(pkg);
            let m = ts_snake(&pkg.name.replace(':', "-"));
            pkg_names.insert(&m, &full).map_err(|prev| BindgenError {
                file: Some(file.clone()),
                path: pkg.name.clone(),
                message: format!("包 `{full}` 与 `{prev}` 生成的导出名都是 `{m}`"),
            })?;
            pkg_mods.insert(full, m);
        }

        // 统计短名字频次以决定是否可以直接用短名
        let mut short_type_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut short_iface_counts: BTreeMap<String, usize> = BTreeMap::new();

        for pkg in selected {
            let mut iface_seen = Names::default();
            for iface in &pkg.interfaces {
                let im = ts_camel(&iface.name);
                iface_seen
                    .insert(&im, &iface.name)
                    .map_err(|prev| BindgenError {
                        file: Some(file.clone()),
                        path: iface.name.clone(),
                        message: format!(
                            "接口 `{}` 与 `{prev}` 生成的属性名都是 `{im}`",
                            iface.name
                        ),
                    })?;
                if iface.name != TYPES_INTERFACE {
                    *short_iface_counts
                        .entry(ts_pascal(&iface.name))
                        .or_insert(0) += 1;
                }

                let mut local_types = Names::default();
                for name in iface
                    .types
                    .iter()
                    .map(|t| t.name.as_str())
                    .chain(iface.resources.iter().map(String::as_str))
                {
                    let pas = ts_pascal(name);
                    local_types
                        .insert(&pas, name)
                        .map_err(|prev| BindgenError {
                            file: Some(file.clone()),
                            path: format!("{}.{name}", iface.name),
                            message: format!(
                                "类型或资源 `{name}` 与 `{prev}` 生成的 TypeScript 名字都是 `{pas}`"
                            ),
                        })?;
                    *short_type_counts.entry(pas).or_insert(0) += 1;
                }
            }
        }

        let mut type_names = BTreeMap::new();
        let mut desc_names = BTreeMap::new();
        let mut iface_syms = BTreeMap::new();

        for pkg in selected {
            let full = full_name(pkg);
            let pkg_pas = ts_pascal(&pkg.name.replace(':', "-"));
            let pkg_snk = snake_raw(&pkg.name.replace(':', "-"));
            for iface in &pkg.interfaces {
                let iface_pas = ts_pascal(&iface.name);
                let iface_snk = snake_raw(&iface.name);
                let qualified_prefix = format!("{pkg_pas}{iface_pas}");

                for name in iface
                    .types
                    .iter()
                    .map(|t| t.name.as_str())
                    .chain(iface.resources.iter().map(String::as_str))
                {
                    let short = ts_pascal(name);
                    let chosen = if short_type_counts.get(&short).copied().unwrap_or(0) == 1
                        && (iface.name == TYPES_INTERFACE
                            || short_iface_counts.get(&short).copied().unwrap_or(0) == 0)
                    {
                        short
                    } else {
                        format!("{qualified_prefix}{short}")
                    };
                    let desc = format!("_td_{pkg_snk}_{iface_snk}_{}", snake_raw(name));
                    type_names.insert((full.clone(), iface.name.clone(), name.to_string()), chosen);
                    desc_names.insert((full.clone(), iface.name.clone(), name.to_string()), desc);
                }

                if iface.name != TYPES_INTERFACE {
                    let unique_iface =
                        short_iface_counts.get(&iface_pas).copied().unwrap_or(0) == 1;
                    let base_pas = if unique_iface {
                        iface_pas.clone()
                    } else {
                        qualified_prefix.clone()
                    };
                    let syms = IfaceSyms {
                        client_class: format!("{base_pas}Client"),
                        handler_iface: format!("{base_pas}Handler"),
                        serve_fn: format!("serve{base_pas}"),
                        implement_fn: format!("implement{base_pas}"),
                        const_prefix: format!(
                            "{}_{}",
                            pkg_snk.to_ascii_uppercase(),
                            iface_snk.to_ascii_uppercase()
                        ),
                        short_aliases: unique_iface
                            && selected.len() == 1
                            && pkg
                                .interfaces
                                .iter()
                                .filter(|i| i.name != TYPES_INTERFACE)
                                .count()
                                == 1,
                    };
                    iface_syms.insert((full.clone(), iface.name.clone()), syms);
                }
            }
        }

        let gen = Self {
            contract,
            file,
            selected: selected.to_vec(),
            side,
            syms: SymbolTable {
                type_names,
                desc_names,
                iface_syms,
                pkg_mods,
            },
        };
        gen.validate_all()?;
        Ok(gen)
    }

    fn err(&self, path: impl Into<String>, message: impl Into<String>) -> BindgenError {
        BindgenError {
            file: Some(self.file.clone()),
            path: path.into(),
            message: message.into(),
        }
    }

    fn validate_all(&self) -> Result<(), BindgenError> {
        for pkg in &self.selected {
            let full = full_name(pkg);
            for iface in &pkg.interfaces {
                // 校验展开合法性（同时计算指纹所需信息）
                self.contract
                    .expand_interface(&pkg.name, &iface.name)
                    .map_err(|e| from_contract(e, &self.file))?;

                // 校验类型中的外部引用与嵌套 stream
                for t in &iface.types {
                    let path = format!("{}.{}", iface.name, t.name);
                    match &t.kind {
                        TypeDefKind::Record(fields) => {
                            let mut fnames = Names::default();
                            for f in fields {
                                let jn = ts_camel(&f.name);
                                fnames.insert(&jn, &f.name).map_err(|prev| {
                                    self.err(
                                        format!("{path}.{}", f.name),
                                        format!(
                                            "字段 `{}` 与 `{prev}` 生成的 TypeScript 属性名都是 `{jn}`",
                                            f.name
                                        ),
                                    )
                                })?;
                                self.check_type_refs(
                                    pkg,
                                    &full,
                                    iface,
                                    &f.ty,
                                    &format!("{path}.{}", f.name),
                                )?;
                            }
                        }
                        TypeDefKind::Variant(cases) => {
                            let mut cnames = Names::default();
                            for c in cases {
                                let jn = camel_raw(&c.name);
                                cnames.insert(&jn, &c.name).map_err(|prev| {
                                    self.err(
                                        format!("{path}.{}", c.name),
                                        format!(
                                            "变体分支 `{}` 与 `{prev}` 生成的 tag 名都是 `{jn}`",
                                            c.name
                                        ),
                                    )
                                })?;
                                if let Some(ty) = &c.ty {
                                    self.check_type_refs(
                                        pkg,
                                        &full,
                                        iface,
                                        ty,
                                        &format!("{path}.{}", c.name),
                                    )?;
                                }
                            }
                        }
                        TypeDefKind::Alias(ty) => {
                            self.check_type_refs(pkg, &full, iface, ty, &path)?;
                        }
                        TypeDefKind::Enum(_) | TypeDefKind::Flags(_) => {}
                    }
                }

                // 校验函数签名、流规则、名字冲突与流内禁带句柄
                let mut iface_methods = Names::default();
                let mut res_methods: BTreeMap<&str, Names> = BTreeMap::new();

                for f in &iface.functions {
                    let fpath = func_path(&iface.name, f);
                    let (scope, js_name, what) = match &f.kind {
                        FuncKind::Free => (
                            &mut iface_methods,
                            ts_camel(&f.name),
                            format!("函数 `{}`", f.name),
                        ),
                        FuncKind::Constructor(r) => (
                            &mut iface_methods,
                            ts_camel(&format!("{r}-new")),
                            format!("资源 `{r}` 的构造函数"),
                        ),
                        FuncKind::Method(r) => {
                            if f.name == "new" {
                                return Err(self.err(
                                    &fpath,
                                    format!(
                                        "resource 的方法与静态函数不能命名为 `new`：构造函数的内核方法名是 `{r}.new`"
                                    ),
                                ));
                            }
                            (
                                res_methods.entry(r.as_str()).or_default(),
                                ts_camel(&f.name),
                                format!("资源 `{r}` 的方法 `{}`", f.name),
                            )
                        }
                        FuncKind::Static(r) => {
                            if f.name == "new" {
                                return Err(self.err(
                                    &fpath,
                                    format!(
                                        "resource 的方法与静态函数不能命名为 `new`：构造函数的内核方法名是 `{r}.new`"
                                    ),
                                ));
                            }
                            (
                                &mut iface_methods,
                                ts_camel(&format!("{r}-{}", f.name)),
                                format!("资源 `{r}` 的静态函数 `{}`", f.name),
                            )
                        }
                    };

                    if matches!(
                        js_name.as_str(),
                        "lookup"
                            | "withService"
                            | "service"
                            | "local"
                            | "handle"
                            | "dispose"
                            | "onRelease"
                    ) {
                        return Err(self.err(
                            &fpath,
                            format!("{what}生成的名字 `{js_name}` 与绑定内置方法重名"),
                        ));
                    }

                    scope.insert(&js_name, &what).map_err(|prev| {
                        self.err(&fpath, format!("{what}与{prev}生成的名字都是 `{js_name}`"))
                    })?;

                    let mut stream_count = 0usize;
                    let mut pnames = Names::default();
                    for p in &f.params {
                        let pjs = ts_camel(&p.name);
                        pnames.insert(&pjs, &p.name).map_err(|prev| {
                            self.err(
                                format!("{fpath}.{}", p.name),
                                format!("参数 `{}` 与 `{prev}` 生成的名字都是 `{pjs}`", p.name),
                            )
                        })?;
                        match &p.ty {
                            Type::Stream(inner) => {
                                stream_count += 1;
                                self.check_type_refs(
                                    pkg,
                                    &full,
                                    iface,
                                    inner,
                                    &format!("{fpath}.{}", p.name),
                                )?;
                                if self.has_handle(inner) {
                                    return Err(self.err(
                                        format!("{fpath}.{}", p.name),
                                        "stream 元素类型中不能携带资源句柄（ADR-018）",
                                    ));
                                }
                            }
                            other => {
                                self.check_type_refs(
                                    pkg,
                                    &full,
                                    iface,
                                    other,
                                    &format!("{fpath}.{}", p.name),
                                )?;
                            }
                        }
                    }
                    if stream_count > 1 {
                        return Err(self.err(
                            &fpath,
                            format!("参数里至多一个 stream（客户端流），实际有 {stream_count} 个"),
                        ));
                    }

                    let rpath = format!("{fpath}.result");
                    match &f.result {
                        None => {}
                        Some(Type::Stream(inner)) => {
                            self.check_type_refs(pkg, &full, iface, inner, &rpath)?;
                            if self.has_handle(inner) {
                                return Err(self
                                    .err(&rpath, "stream 元素类型中不能携带资源句柄（ADR-018）"));
                            }
                        }
                        Some(Type::Result { ok, err }) => {
                            if let Some(ok_ty) = ok.as_deref() {
                                match ok_ty {
                                    Type::Stream(inner) => {
                                        self.check_type_refs(pkg, &full, iface, inner, &rpath)?;
                                        if self.has_handle(inner) {
                                            return Err(self.err(
                                                &rpath,
                                                "stream 元素类型中不能携带资源句柄（ADR-018）",
                                            ));
                                        }
                                    }
                                    other => {
                                        self.check_type_refs(pkg, &full, iface, other, &rpath)?;
                                    }
                                }
                            }
                            if let Some(err_ty) = err.as_deref() {
                                self.check_type_refs(pkg, &full, iface, err_ty, &rpath)?;
                            }
                        }
                        Some(other) => {
                            self.check_type_refs(pkg, &full, iface, other, &rpath)?;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn check_type_refs(
        &self,
        pkg: &'a Package,
        pkg_full: &str,
        iface: &'a Interface,
        ty: &'a Type,
        path: &str,
    ) -> Result<(), BindgenError> {
        match ty {
            Type::Bool
            | Type::U8
            | Type::U16
            | Type::U32
            | Type::U64
            | Type::S8
            | Type::S16
            | Type::S32
            | Type::S64
            | Type::F32
            | Type::F64
            | Type::Char
            | Type::String => Ok(()),
            Type::List(inner) | Type::Option(inner) => {
                self.check_type_refs(pkg, pkg_full, iface, inner, path)
            }
            Type::Tuple(items) => items
                .iter()
                .try_for_each(|t| self.check_type_refs(pkg, pkg_full, iface, t, path)),
            Type::Result { ok, err } => ok
                .iter()
                .chain(err)
                .try_for_each(|t| self.check_type_refs(pkg, pkg_full, iface, t, path)),
            Type::Named(r) => {
                if !self.syms.pkg_mods.contains_key(&r.package) {
                    return Err(self.err(
                        path,
                        format!(
                            "契约引用了未包含在本次生成中的外部包 `{}`（`{}.{}`），请去掉 --package 或一并生成依赖包",
                            r.package, r.interface, r.name
                        ),
                    ));
                }
                if !self
                    .syms
                    .type_names
                    .contains_key(&(r.package.clone(), r.interface.clone(), r.name.clone()))
                {
                    return Err(self.err(
                        path,
                        format!("找不到命名类型 `{}/{}.{}`", r.package, r.interface, r.name),
                    ));
                }
                Ok(())
            }
            Type::Own(r) | Type::Borrow(r) => {
                self.locate_resource_key(pkg, pkg_full, iface, r, path)?;
                Ok(())
            }
            Type::Stream(_) => Err(self.err(
                path,
                "stream 只能直接作为函数的参数或返回值（返回值也可以是 result<stream<T>, E>），不能出现在嵌套位置",
            )),
        }
    }

    fn locate_resource_key(
        &self,
        pkg: &'a Package,
        pkg_full: &str,
        iface: &'a Interface,
        res_name: &str,
        path: &str,
    ) -> Result<(String, String, String), BindgenError> {
        if iface.resources.iter().any(|r| r == res_name) {
            return Ok((
                pkg_full.to_string(),
                iface.name.clone(),
                res_name.to_string(),
            ));
        }
        let same_pkg: Vec<&Interface> = pkg
            .interfaces
            .iter()
            .filter(|i| i.resources.iter().any(|r| r == res_name))
            .collect();
        if let [one] = same_pkg.as_slice() {
            return Ok((pkg_full.to_string(), one.name.clone(), res_name.to_string()));
        }
        if same_pkg.len() > 1 {
            return Err(self.err(path, format!("资源 `{res_name}` 在同包多个接口中重复声明")));
        }
        let cross: Vec<(&Package, &Interface)> = self
            .selected
            .iter()
            .copied()
            .filter(|p| !std::ptr::eq(*p, pkg))
            .flat_map(|p| {
                p.interfaces
                    .iter()
                    .filter(|i| i.resources.iter().any(|r| r == res_name))
                    .map(move |i| (p, i))
            })
            .collect();
        match cross.as_slice() {
            [(p, i)] => Ok((full_name(p), i.name.clone(), res_name.to_string())),
            [] => Err(self.err(path, format!("找不到资源 `{res_name}` 的声明"))),
            _ => Err(self.err(
                path,
                format!("资源 `{res_name}` 在多个包中都有声明，存在歧义"),
            )),
        }
    }

    fn has_handle(&self, ty: &Type) -> bool {
        match ty {
            Type::Own(_) | Type::Borrow(_) => true,
            Type::List(t) | Type::Option(t) | Type::Stream(t) => self.has_handle(t),
            Type::Tuple(items) => items.iter().any(|t| self.has_handle(t)),
            Type::Result { ok, err } => ok.iter().chain(err).any(|t| self.has_handle(t)),
            Type::Named(r) => match self.contract.resolve_ref(r).map(|d| &d.kind) {
                Some(TypeDefKind::Record(fields)) => fields.iter().any(|f| self.has_handle(&f.ty)),
                Some(TypeDefKind::Variant(cases)) => cases
                    .iter()
                    .any(|c| c.ty.as_ref().is_some_and(|t| self.has_handle(t))),
                Some(TypeDefKind::Alias(t)) => self.has_handle(t),
                _ => false,
            },
            _ => false,
        }
    }

    fn is_option(&self, ty: &Type) -> bool {
        match ty {
            Type::Option(_) => true,
            Type::Named(r) => match self.contract.resolve_ref(r).map(|d| &d.kind) {
                Some(TypeDefKind::Alias(inner)) => self.is_option(inner),
                _ => false,
            },
            _ => false,
        }
    }

    fn ts_type(&self, pkg: &'a Package, pkg_full: &str, iface: &'a Interface, ty: &Type) -> String {
        match ty {
            Type::Bool => "boolean".into(),
            Type::U8
            | Type::U16
            | Type::U32
            | Type::S8
            | Type::S16
            | Type::S32
            | Type::F32
            | Type::F64 => "number".into(),
            Type::U64 | Type::S64 => "bigint".into(),
            Type::Char | Type::String => "string".into(),
            Type::List(inner) if **inner == Type::U8 => "Uint8Array".into(),
            Type::List(inner) => format!("Array<{}>", self.ts_type(pkg, pkg_full, iface, inner)),
            Type::Option(inner) => format!("{} | null", self.ts_type(pkg, pkg_full, iface, inner)),
            Type::Tuple(items) => {
                let parts: Vec<String> = items
                    .iter()
                    .map(|t| self.ts_type(pkg, pkg_full, iface, t))
                    .collect();
                format!("[{}]", parts.join(", "))
            }
            Type::Result { ok, err } => {
                let ok_s = ok
                    .as_deref()
                    .map_or_else(|| "null".into(), |t| self.ts_type(pkg, pkg_full, iface, t));
                let err_s = err
                    .as_deref()
                    .map_or_else(|| "null".into(), |t| self.ts_type(pkg, pkg_full, iface, t));
                format!("__zpf.WitResult<{ok_s}, {err_s}>")
            }
            Type::Named(TypeRef {
                package,
                interface,
                name,
            }) => self.syms.type_names[&(package.clone(), interface.clone(), name.clone())].clone(),
            Type::Own(r) | Type::Borrow(r) => {
                let key = self
                    .locate_resource_key(pkg, pkg_full, iface, r, "")
                    .expect("已在校验阶段确认资源存在");
                self.syms.type_names[&key].clone()
            }
            Type::Stream(_) => unreachable!("嵌套 stream 已在校验阶段拒绝"),
        }
    }

    fn desc_expr(
        &self,
        pkg: &'a Package,
        pkg_full: &str,
        iface: &'a Interface,
        ty: &Type,
    ) -> String {
        match ty {
            Type::Bool => "{ k: \"bool\" }".into(),
            Type::U8 => "{ k: \"u8\" }".into(),
            Type::U16 => "{ k: \"u16\" }".into(),
            Type::U32 => "{ k: \"u32\" }".into(),
            Type::U64 => "{ k: \"u64\" }".into(),
            Type::S8 => "{ k: \"s8\" }".into(),
            Type::S16 => "{ k: \"s16\" }".into(),
            Type::S32 => "{ k: \"s32\" }".into(),
            Type::S64 => "{ k: \"s64\" }".into(),
            Type::F32 => "{ k: \"f32\" }".into(),
            Type::F64 => "{ k: \"f64\" }".into(),
            Type::Char => "{ k: \"char\" }".into(),
            Type::String => "{ k: \"string\" }".into(),
            Type::List(inner) if **inner == Type::U8 => "{ k: \"bytes\" }".into(),
            Type::List(inner) => format!(
                "{{ k: \"list\", elem: {} }}",
                self.desc_expr(pkg, pkg_full, iface, inner)
            ),
            Type::Option(inner) => format!(
                "{{ k: \"option\", inner: {} }}",
                self.desc_expr(pkg, pkg_full, iface, inner)
            ),
            Type::Tuple(items) => {
                let elems: Vec<String> = items
                    .iter()
                    .map(|t| self.desc_expr(pkg, pkg_full, iface, t))
                    .collect();
                format!("{{ k: \"tuple\", items: [{}] }}", elems.join(", "))
            }
            Type::Result { ok, err } => {
                let ok_d = ok.as_deref().map_or_else(
                    || "null".into(),
                    |t| self.desc_expr(pkg, pkg_full, iface, t),
                );
                let err_d = err.as_deref().map_or_else(
                    || "null".into(),
                    |t| self.desc_expr(pkg, pkg_full, iface, t),
                );
                format!("{{ k: \"result\", ok: {ok_d}, err: {err_d} }}")
            }
            Type::Named(TypeRef {
                package,
                interface,
                name,
            }) => {
                let var =
                    &self.syms.desc_names[&(package.clone(), interface.clone(), name.clone())];
                format!("{{ k: \"ref\", get: () => {var} }}")
            }
            Type::Own(r) => {
                let key = self
                    .locate_resource_key(pkg, pkg_full, iface, r, "")
                    .expect("资源已校验");
                let cls = &self.syms.type_names[&key];
                format!(
                    "{{ k: \"own\", resource: {}, wrap: (ctx, h) => {cls}._fromRemote(ctx, h) }}",
                    js_str(r)
                )
            }
            Type::Borrow(r) => {
                let key = self
                    .locate_resource_key(pkg, pkg_full, iface, r, "")
                    .expect("资源已校验");
                let cls = &self.syms.type_names[&key];
                format!(
                    "{{ k: \"borrow\", resource: {}, wrap: (ctx, h) => {cls}._fromBorrowed(ctx, h) }}",
                    js_str(r)
                )
            }
            Type::Stream(_) => unreachable!("嵌套 stream 已在校验阶段拒绝"),
        }
    }

    fn emit_package_decls(&self, out: &mut Writer, pkg: &'a Package) -> Result<(), BindgenError> {
        let full = full_name(pkg);
        for iface in &pkg.interfaces {
            let expanded = self
                .contract
                .expand_interface(&pkg.name, &iface.name)
                .map_err(|e| from_contract(e, &self.file))?;

            // 1. 类型声明与运行时 TypeDesc
            for td in &iface.types {
                out.sep();
                self.emit_typedef(out, pkg, &full, iface, td);
            }

            // 2. 资源类与资源 Handler 接口
            for res in &iface.resources {
                out.sep();
                self.emit_resource(out, pkg, &full, iface, res);
            }

            // 3. 可调用接口常量、Client 与 Server
            if iface.name != TYPES_INTERFACE {
                let syms = &self.syms.iface_syms[&(full.clone(), iface.name.clone())];
                let kernel_pkg = pkg.name.replace(':', ".");
                let iface_base = format!("{kernel_pkg}/{}", iface.name);
                let iface_id = format!("{iface_base}@{}", pkg.version);
                let req_str = format!("{iface_base}@{}", requirement(&pkg.version));
                let fp = expanded.fingerprint();
                let tree = expanded.to_canonical_json();

                out.sep();
                emit_jsdoc(
                    out,
                    &iface.docs,
                    &[format!("接口 `{full}/{}`。", iface.name)],
                );
                out.line(format!(
                    "export const {}_INTERFACE = {};",
                    syms.const_prefix,
                    js_str(&iface_id)
                ));
                out.line(format!(
                    "export const {}_REQUIREMENT = {};",
                    syms.const_prefix,
                    js_str(&req_str)
                ));
                out.line(format!(
                    "export const {}_FINGERPRINT = {};",
                    syms.const_prefix,
                    js_str(&fp)
                ));
                out.line(format!(
                    "export const {}_CONTRACT_TREE = {};",
                    syms.const_prefix,
                    js_str(&tree)
                ));
                out.open(format!(
                    "export function {}_registerAttributes(): Record<string, string> {{",
                    syms.const_prefix
                ));
                out.line(format!(
                    "return {{ \"zpf.fingerprint\": {}_FINGERPRINT, \"zpf.contract-tree\": {}_CONTRACT_TREE }};",
                    syms.const_prefix, syms.const_prefix
                ));
                out.close("}");

                if syms.short_aliases {
                    out.line(format!(
                        "export const INTERFACE = {}_INTERFACE;",
                        syms.const_prefix
                    ));
                    out.line(format!(
                        "export const REQUIREMENT = {}_REQUIREMENT;",
                        syms.const_prefix
                    ));
                    out.line(format!(
                        "export const FINGERPRINT = {}_FINGERPRINT;",
                        syms.const_prefix
                    ));
                    out.line(format!(
                        "export const CONTRACT_TREE = {}_CONTRACT_TREE;",
                        syms.const_prefix
                    ));
                    out.line(format!(
                        "export const registerAttributes = {}_registerAttributes;",
                        syms.const_prefix
                    ));
                }

                let iface_funcs: Vec<TsMethod> = iface
                    .functions
                    .iter()
                    .filter(|f| {
                        matches!(
                            f.kind,
                            FuncKind::Free | FuncKind::Constructor(_) | FuncKind::Static(_)
                        )
                    })
                    .map(|f| self.prepare_method(pkg, &full, iface, f))
                    .collect();

                if matches!(self.side, Side::Client | Side::Both) {
                    out.sep();
                    self.emit_client_class(out, syms, &iface_funcs);
                }
                if matches!(self.side, Side::Server | Side::Both) {
                    out.sep();
                    self.emit_server_bindings(out, pkg, &full, iface, syms, &iface_funcs);
                }
            }
        }
        Ok(())
    }

    fn emit_typedef(
        &self,
        out: &mut Writer,
        pkg: &'a Package,
        pkg_full: &str,
        iface: &'a Interface,
        td: &TypeDef,
    ) {
        let key = (pkg_full.to_string(), iface.name.clone(), td.name.clone());
        let ts_name = &self.syms.type_names[&key];
        let desc_name = &self.syms.desc_names[&key];

        emit_jsdoc(out, &td.docs, &[]);
        match &td.kind {
            TypeDefKind::Record(fields) => {
                out.open(format!("export interface {ts_name} {{"));
                let mut desc_fields = Vec::with_capacity(fields.len());
                for f in fields {
                    let jn = ts_camel(&f.name);
                    let opt = self.is_option(&f.ty);
                    let fty = self.ts_type(pkg, pkg_full, iface, &f.ty);
                    if opt {
                        out.line(format!("{jn}?: {fty} | undefined;"));
                    } else {
                        out.line(format!("{jn}: {fty};"));
                    }
                    desc_fields.push(format!(
                        "{{ wit: {}, js: {}, ty: {}, optional: {} }}",
                        js_str(&f.name),
                        js_str(&jn),
                        self.desc_expr(pkg, pkg_full, iface, &f.ty),
                        opt
                    ));
                }
                out.close("}");
                out.line(format!(
                    "const {desc_name}: __zpf.WitTypeDesc = {{ k: \"record\", fields: [{}] }};",
                    desc_fields.join(", ")
                ));
            }
            TypeDefKind::Enum(cases) => {
                let mut union_parts: Vec<String> = cases.iter().map(|c| js_str(c)).collect();
                if td.open {
                    union_parts.push("{ readonly $unknown: string }".into());
                }
                if union_parts.is_empty() {
                    out.line(format!("export type {ts_name} = never;"));
                } else {
                    out.line(format!(
                        "export type {ts_name} = {};",
                        union_parts.join(" | ")
                    ));
                }
                let cases_js: Vec<String> = cases.iter().map(|c| js_str(c)).collect();
                out.line(format!(
                    "const {desc_name}: __zpf.WitTypeDesc = {{ k: \"enum\", open: {}, cases: [{}] }};",
                    td.open,
                    cases_js.join(", ")
                ));
            }
            TypeDefKind::Variant(cases) => {
                let mut union_parts: Vec<String> = Vec::new();
                let mut desc_cases: Vec<String> = Vec::new();
                for c in cases {
                    let tag = camel_raw(&c.name);
                    match &c.ty {
                        Some(ty) => {
                            let pty = self.ts_type(pkg, pkg_full, iface, ty);
                            union_parts.push(format!(
                                "{{ readonly tag: {}; readonly val: {pty} }}",
                                js_str(&tag)
                            ));
                            desc_cases.push(format!(
                                "{{ wit: {}, js: {}, ty: {} }}",
                                js_str(&c.name),
                                js_str(&tag),
                                self.desc_expr(pkg, pkg_full, iface, ty)
                            ));
                        }
                        None => {
                            union_parts.push(format!("{{ readonly tag: {} }}", js_str(&tag)));
                            desc_cases.push(format!(
                                "{{ wit: {}, js: {}, ty: null }}",
                                js_str(&c.name),
                                js_str(&tag)
                            ));
                        }
                    }
                }
                if td.open {
                    union_parts.push(
                        "{ readonly $unknown: string; readonly payload?: Uint8Array }".into(),
                    );
                }
                if union_parts.is_empty() {
                    out.line(format!("export type {ts_name} = never;"));
                } else {
                    out.line(format!(
                        "export type {ts_name} = {};",
                        union_parts.join(" | ")
                    ));
                }
                out.line(format!(
                    "const {desc_name}: __zpf.WitTypeDesc = {{ k: \"variant\", open: {}, cases: [{}] }};",
                    td.open,
                    desc_cases.join(", ")
                ));
            }
            TypeDefKind::Flags(flags) => {
                let flag_union = if flags.is_empty() {
                    "never".to_string()
                } else {
                    flags
                        .iter()
                        .map(|f| js_str(f))
                        .collect::<Vec<_>>()
                        .join(" | ")
                };
                if td.open {
                    out.open(format!("export interface {ts_name} {{"));
                    out.line(format!("flags: Array<{flag_union}>;"));
                    out.line("$unknown?: string[];");
                    out.close("}");
                } else {
                    out.line(format!("export type {ts_name} = Array<{flag_union}>;"));
                }
                let flags_js: Vec<String> = flags.iter().map(|f| js_str(f)).collect();
                out.line(format!(
                    "const {desc_name}: __zpf.WitTypeDesc = {{ k: \"flags\", open: {}, flags: [{}] }};",
                    td.open,
                    flags_js.join(", ")
                ));
            }
            TypeDefKind::Alias(target) => {
                let tty = self.ts_type(pkg, pkg_full, iface, target);
                out.line(format!("export type {ts_name} = {tty};"));
                out.line(format!(
                    "const {desc_name}: __zpf.WitTypeDesc = {};",
                    self.desc_expr(pkg, pkg_full, iface, target)
                ));
            }
        }
    }

    fn prepare_method(
        &self,
        pkg: &'a Package,
        pkg_full: &str,
        iface: &'a Interface,
        f: &'a Function,
    ) -> TsMethod {
        let (js_name, kernel_name) = match &f.kind {
            FuncKind::Free => (ts_camel(&f.name), f.name.clone()),
            FuncKind::Constructor(r) => (ts_camel(&format!("{r}-new")), format!("{r}.new")),
            FuncKind::Method(r) => (ts_camel(&f.name), format!("{r}.{}", f.name)),
            FuncKind::Static(r) => (
                ts_camel(&format!("{r}-{}", f.name)),
                format!("{r}.{}", f.name),
            ),
        };

        let mut stream_in: Option<(String, String)> = None;
        let mut params = Vec::new();
        for p in &f.params {
            if let Type::Stream(inner) = &p.ty {
                stream_in = Some((
                    self.ts_type(pkg, pkg_full, iface, inner),
                    self.desc_expr(pkg, pkg_full, iface, inner),
                ));
            } else {
                params.push(TsParam {
                    wit_name: p.name.clone(),
                    js_name: ts_camel(&p.name),
                    ts_ty: self.ts_type(pkg, pkg_full, iface, &p.ty),
                    desc_expr: self.desc_expr(pkg, pkg_full, iface, &p.ty),
                    optional: self.is_option(&p.ty),
                });
            }
        }

        let shape = if let FuncKind::Constructor(r) = &f.kind {
            let key = self
                .locate_resource_key(pkg, pkg_full, iface, r, "")
                .expect("资源已校验");
            let cls = self.syms.type_names[&key].clone();
            let desc = format!(
                "{{ k: \"own\", resource: {}, wrap: (ctx, h) => {cls}._fromRemote(ctx, h) }}",
                js_str(r)
            );
            TsCallShape::Unary {
                ret_ts: cls,
                ret_desc: desc,
            }
        } else {
            match &f.result {
                None => match stream_in {
                    Some((in_ts, in_desc)) => TsCallShape::ClientStream {
                        in_ts,
                        in_desc,
                        ret_ts: "void".into(),
                        ret_desc: "null".into(),
                    },
                    None => TsCallShape::Unary {
                        ret_ts: "void".into(),
                        ret_desc: "null".into(),
                    },
                },
                Some(Type::Stream(inner)) => {
                    let elem_ts = self.ts_type(pkg, pkg_full, iface, inner);
                    let elem_desc = self.desc_expr(pkg, pkg_full, iface, inner);
                    match stream_in {
                        Some((in_ts, in_desc)) => TsCallShape::Duplex {
                            in_ts,
                            in_desc,
                            elem_ts,
                            elem_desc,
                        },
                        None => TsCallShape::ServerStream { elem_ts, elem_desc },
                    }
                }
                Some(Type::Result { ok, err })
                    if matches!(ok.as_deref(), Some(Type::Stream(_))) =>
                {
                    let Some(Type::Stream(inner)) = ok.as_deref() else {
                        unreachable!()
                    };
                    let elem_ts = self.ts_type(pkg, pkg_full, iface, inner);
                    let elem_desc = self.desc_expr(pkg, pkg_full, iface, inner);
                    let err_ts = err
                        .as_deref()
                        .map_or_else(|| "null".into(), |t| self.ts_type(pkg, pkg_full, iface, t));
                    let err_desc = err.as_deref().map_or_else(
                        || "null".into(),
                        |t| self.desc_expr(pkg, pkg_full, iface, t),
                    );
                    match stream_in {
                        Some((in_ts, in_desc)) => TsCallShape::DuplexResult {
                            in_ts,
                            in_desc,
                            elem_ts,
                            elem_desc,
                            err_ts,
                            err_desc,
                        },
                        None => TsCallShape::ServerStreamResult {
                            elem_ts,
                            elem_desc,
                            err_ts,
                            err_desc,
                        },
                    }
                }
                Some(other) => {
                    let ret_ts = self.ts_type(pkg, pkg_full, iface, other);
                    let ret_desc = self.desc_expr(pkg, pkg_full, iface, other);
                    match stream_in {
                        Some((in_ts, in_desc)) => TsCallShape::ClientStream {
                            in_ts,
                            in_desc,
                            ret_ts,
                            ret_desc,
                        },
                        None => TsCallShape::Unary { ret_ts, ret_desc },
                    }
                }
            }
        };

        TsMethod {
            js_name,
            kernel_name,
            params,
            shape,
            timeout: f.timeout,
            idempotent: f.idempotent,
            docs: f.docs.clone(),
        }
    }

    fn emit_resource(
        &self,
        out: &mut Writer,
        pkg: &'a Package,
        pkg_full: &str,
        iface: &'a Interface,
        res_name: &str,
    ) {
        let key = (
            pkg_full.to_string(),
            iface.name.clone(),
            res_name.to_string(),
        );
        let cls = &self.syms.type_names[&key];
        let handler_name = format!("{cls}Resource");
        let methods: Vec<TsMethod> = iface
            .functions
            .iter()
            .filter(|f| matches!(&f.kind, FuncKind::Method(r) if r == res_name))
            .map(|f| self.prepare_method(pkg, pkg_full, iface, f))
            .collect();

        out.open(format!("export interface {handler_name} {{"));
        for m in &methods {
            self.emit_handler_method_sig(out, m);
        }
        out.line("onRelease?(): void | Promise<void>;");
        out.close("}");

        out.sep();
        out.open(format!(
            "export class {cls} extends __zpf.ContractResource<{handler_name}> {{"
        ));
        out.open(format!("static local(impl: {handler_name}): {cls} {{"));
        out.line(format!(
            "return new {cls}({{ kind: \"local\", resource: {}, impl }});",
            js_str(res_name)
        ));
        out.close("}");
        out.open(format!(
            "static _fromRemote(ctx: __zpf.HostContext, handle: __zpf.Handle): {cls} {{"
        ));
        out.line(format!(
            "return new {cls}({{ kind: \"remote\", resource: {}, ctx, handle, borrowed: false }});",
            js_str(res_name)
        ));
        out.close("}");
        out.open(format!(
            "static _fromBorrowed(ctx: __zpf.HostContext, handle: __zpf.Handle): {cls} {{"
        ));
        out.line(format!(
            "return new {cls}({{ kind: \"remote\", resource: {}, ctx, handle, borrowed: true }});",
            js_str(res_name)
        ));
        out.close("}");

        for m in &methods {
            out.sep();
            self.emit_client_method(out, m, true);
        }
        out.close("}");
    }

    fn emit_client_class(&self, out: &mut Writer, syms: &IfaceSyms, methods: &[TsMethod]) {
        out.open(format!("export class {} {{", syms.client_class));
        out.line("readonly #ctx: __zpf.HostContext;");
        out.line("readonly #svc: __zpf.ServiceRef;");
        out.open("constructor(ctx: __zpf.HostContext, svc: __zpf.ServiceRef) {");
        out.line("this.#ctx = ctx;");
        out.line("this.#svc = svc;");
        out.close("}");

        out.open(format!(
            "static async lookup(ctx: __zpf.HostContext, selector?: string): Promise<{}> {{",
            syms.client_class
        ));
        out.line(format!(
            "const svc = await ctx.lookupOne({}_REQUIREMENT, selector ?? \"\", \"rebindable\");",
            syms.const_prefix
        ));
        out.line(format!("return new {}(ctx, svc);", syms.client_class));
        out.close("}");

        out.open(format!(
            "static withService(ctx: __zpf.HostContext, svc: __zpf.ServiceRef): {} {{",
            syms.client_class
        ));
        out.line(format!("return new {}(ctx, svc);", syms.client_class));
        out.close("}");

        out.open("service(): __zpf.ServiceRef {");
        out.line("return this.#svc;");
        out.close("}");

        for m in methods {
            out.sep();
            self.emit_client_method(out, m, false);
        }
        out.close("}");
    }

    fn timeout_meta(timeout: Option<MethodTimeout>) -> String {
        match timeout {
            None => "undefined".into(),
            Some(MethodTimeout::None) => "{ kind: \"none\" as const }".into(),
            Some(MethodTimeout::DurationMs(ms)) => format!("{{ kind: \"ms\" as const, ms: {ms} }}"),
        }
    }

    fn params_desc_array(params: &[TsParam]) -> String {
        let items: Vec<String> = params
            .iter()
            .map(|p| {
                format!(
                    "{{ wit: {}, js: {}, ty: {}, optional: {} }}",
                    js_str(&p.wit_name),
                    js_str(&p.js_name),
                    p.desc_expr,
                    p.optional
                )
            })
            .collect();
        format!("[{}]", items.join(", "))
    }

    fn params_value_obj(params: &[TsParam]) -> String {
        if params.is_empty() {
            "{}".into()
        } else {
            let fields: Vec<String> = params.iter().map(|p| p.js_name.clone()).collect();
            format!("{{ {} }}", fields.join(", "))
        }
    }

    fn emit_client_method(&self, out: &mut Writer, m: &TsMethod, on_resource: bool) {
        let mut doc_extra = Vec::new();
        if m.idempotent {
            doc_extra.push("@idempotent 幂等调用".into());
        }
        match m.timeout {
            Some(MethodTimeout::DurationMs(ms)) => {
                doc_extra.push(format!("@timeout 默认超时 {ms} ms"));
            }
            Some(MethodTimeout::None) => {
                doc_extra.push("@timeout(none) 默认无超时限制".into());
            }
            None => {}
        }
        emit_jsdoc(out, &m.docs, &doc_extra);

        let mut sig_params: Vec<String> = m
            .params
            .iter()
            .map(|p| format!("{}: {}", p.js_name, p.ts_ty))
            .collect();

        let p_desc = Self::params_desc_array(&m.params);
        let p_obj = Self::params_value_obj(&m.params);
        let t_meta = Self::timeout_meta(m.timeout);
        let k_name = js_str(&m.kernel_name);

        let caller_prefix = if on_resource {
            "this._callTarget()"
        } else {
            "{ ctx: this.#ctx, svc: this.#svc }"
        };

        match &m.shape {
            TsCallShape::Unary { ret_ts, ret_desc } => {
                sig_params.push("opts?: __zpf.InvokeOpts".into());
                out.open(format!(
                    "async {}({}): Promise<{ret_ts}> {{",
                    m.js_name,
                    sig_params.join(", ")
                ));
                if on_resource {
                    let arg_list: Vec<String> =
                        m.params.iter().map(|p| p.js_name.clone()).collect();
                    out.open("if (this._localImpl !== null) {");
                    out.line(format!(
                        "return await this._localImpl.{}({});",
                        m.js_name,
                        arg_list.join(", ")
                    ));
                    out.close("}");
                }
                out.line(format!(
                    "return await __zpf.contract.callUnary({caller_prefix}, {k_name}, {p_desc}, {p_obj}, {ret_desc}, opts, {t_meta});"
                ));
                out.close("}");
            }
            TsCallShape::ServerStream { elem_ts, elem_desc } => {
                sig_params.push("opts?: __zpf.InvokeOpts".into());
                out.open(format!(
                    "async {}({}): Promise<AsyncIterable<{elem_ts}>> {{",
                    m.js_name,
                    sig_params.join(", ")
                ));
                if on_resource {
                    let arg_list: Vec<String> =
                        m.params.iter().map(|p| p.js_name.clone()).collect();
                    out.open("if (this._localImpl !== null) {");
                    out.line(format!(
                        "return __zpf.contract.localServerStream((out) => this._localImpl!.{}({}{}));",
                        m.js_name,
                        arg_list.join(", "),
                        if arg_list.is_empty() { "out" } else { ", out" }
                    ));
                    out.close("}");
                }
                out.line(format!(
                    "return await __zpf.contract.openServerStream({caller_prefix}, {k_name}, {p_desc}, {p_obj}, {elem_desc}, opts, {t_meta});"
                ));
                out.close("}");
            }
            TsCallShape::ServerStreamResult {
                elem_ts,
                elem_desc,
                err_ts,
                err_desc,
            } => {
                sig_params.push("opts?: __zpf.InvokeOpts".into());
                out.open(format!(
                    "async {}({}): Promise<__zpf.WitResult<AsyncIterable<{elem_ts}>, {err_ts}>> {{",
                    m.js_name,
                    sig_params.join(", ")
                ));
                out.line(format!(
                    "return await __zpf.contract.openServerStreamResult({caller_prefix}, {k_name}, {p_desc}, {p_obj}, {elem_desc}, {err_desc}, opts, {t_meta});"
                ));
                out.close("}");
            }
            TsCallShape::ClientStream {
                in_ts,
                in_desc,
                ret_ts,
                ret_desc,
            } => {
                sig_params.push("opts?: __zpf.InvokeOpts".into());
                out.open(format!(
                    "async {}({}): Promise<__zpf.ClientStream<{in_ts}, {ret_ts}>> {{",
                    m.js_name,
                    sig_params.join(", ")
                ));
                out.line(format!(
                    "return await __zpf.contract.openClientStream({caller_prefix}, {k_name}, {p_desc}, {p_obj}, {in_desc}, {ret_desc}, opts, {t_meta});"
                ));
                out.close("}");
            }
            TsCallShape::Duplex {
                in_ts,
                in_desc,
                elem_ts,
                elem_desc,
            } => {
                sig_params.push("opts?: __zpf.InvokeOpts".into());
                out.open(format!(
                    "async {}({}): Promise<[__zpf.TypedSender<{in_ts}>, AsyncIterable<{elem_ts}>]> {{",
                    m.js_name,
                    sig_params.join(", ")
                ));
                out.line(format!(
                    "return await __zpf.contract.openDuplexStream({caller_prefix}, {k_name}, {p_desc}, {p_obj}, {in_desc}, {elem_desc}, opts, {t_meta});"
                ));
                out.close("}");
            }
            TsCallShape::DuplexResult {
                in_ts,
                in_desc,
                elem_ts,
                elem_desc,
                err_ts,
                err_desc,
            } => {
                sig_params.push("opts?: __zpf.InvokeOpts".into());
                out.open(format!(
                    "async {}({}): Promise<[__zpf.TypedSender<{in_ts}>, __zpf.PendingStream<{elem_ts}, {err_ts}>]> {{",
                    m.js_name,
                    sig_params.join(", ")
                ));
                out.line(format!(
                    "return await __zpf.contract.openDuplexStreamResult({caller_prefix}, {k_name}, {p_desc}, {p_obj}, {in_desc}, {elem_desc}, {err_desc}, opts, {t_meta});"
                ));
                out.close("}");
            }
        }
    }

    fn emit_handler_method_sig(&self, out: &mut Writer, m: &TsMethod) {
        let mut sig_params: Vec<String> = m
            .params
            .iter()
            .map(|p| format!("{}: {}", p.js_name, p.ts_ty))
            .collect();
        match &m.shape {
            TsCallShape::Unary { ret_ts, .. } => {
                out.line(format!(
                    "{}({}): Promise<{ret_ts}> | {ret_ts};",
                    m.js_name,
                    sig_params.join(", ")
                ));
            }
            TsCallShape::ServerStream { elem_ts, .. } => {
                let mut with_sender = sig_params.clone();
                with_sender.push(format!("out?: __zpf.TypedSender<{elem_ts}>"));
                out.line(format!(
                    "{}({}): AsyncIterable<{elem_ts}> | Promise<void>;",
                    m.js_name,
                    with_sender.join(", ")
                ));
            }
            TsCallShape::ServerStreamResult {
                elem_ts, err_ts, ..
            } => {
                let mut with_sender = sig_params.clone();
                with_sender.push(format!("out?: __zpf.TypedSender<{elem_ts}>"));
                out.line(format!(
                    "{}({}): AsyncIterable<{elem_ts}> | Promise<__zpf.WitResult<void, {err_ts}>>;",
                    m.js_name,
                    with_sender.join(", ")
                ));
            }
            TsCallShape::ClientStream { in_ts, ret_ts, .. } => {
                sig_params.push(format!("input: AsyncIterable<{in_ts}>"));
                out.line(format!(
                    "{}({}): Promise<{ret_ts}>;",
                    m.js_name,
                    sig_params.join(", ")
                ));
            }
            TsCallShape::Duplex { in_ts, elem_ts, .. } => {
                sig_params.push(format!("input: AsyncIterable<{in_ts}>"));
                sig_params.push(format!("out?: __zpf.TypedSender<{elem_ts}>"));
                out.line(format!(
                    "{}({}): AsyncIterable<{elem_ts}> | Promise<void>;",
                    m.js_name,
                    sig_params.join(", ")
                ));
            }
            TsCallShape::DuplexResult {
                in_ts,
                elem_ts,
                err_ts,
                ..
            } => {
                sig_params.push(format!("input: AsyncIterable<{in_ts}>"));
                sig_params.push(format!("out?: __zpf.TypedSender<{elem_ts}>"));
                out.line(format!(
                    "{}({}): AsyncIterable<{elem_ts}> | Promise<__zpf.WitResult<void, {err_ts}>>;",
                    m.js_name,
                    sig_params.join(", ")
                ));
            }
        }
    }

    fn method_spec_expr(m: &TsMethod) -> String {
        let p_desc = Self::params_desc_array(&m.params);
        let k_name = js_str(&m.kernel_name);
        let j_name = js_str(&m.js_name);
        match &m.shape {
            TsCallShape::Unary { ret_desc, .. } => format!(
                "{{ kind: \"unary\", kernel: {k_name}, js: {j_name}, params: {p_desc}, ret: {ret_desc} }}"
            ),
            TsCallShape::ServerStream { elem_desc, .. } => format!(
                "{{ kind: \"serverStream\", kernel: {k_name}, js: {j_name}, params: {p_desc}, elem: {elem_desc} }}"
            ),
            TsCallShape::ServerStreamResult {
                elem_desc,
                err_desc,
                ..
            } => format!(
                "{{ kind: \"serverStreamResult\", kernel: {k_name}, js: {j_name}, params: {p_desc}, elem: {elem_desc}, err: {err_desc} }}"
            ),
            TsCallShape::ClientStream {
                in_desc, ret_desc, ..
            } => format!(
                "{{ kind: \"clientStream\", kernel: {k_name}, js: {j_name}, params: {p_desc}, input: {in_desc}, ret: {ret_desc} }}"
            ),
            TsCallShape::Duplex {
                in_desc, elem_desc, ..
            } => format!(
                "{{ kind: \"duplex\", kernel: {k_name}, js: {j_name}, params: {p_desc}, input: {in_desc}, elem: {elem_desc} }}"
            ),
            TsCallShape::DuplexResult {
                in_desc,
                elem_desc,
                err_desc,
                ..
            } => format!(
                "{{ kind: \"duplexResult\", kernel: {k_name}, js: {j_name}, params: {p_desc}, input: {in_desc}, elem: {elem_desc}, err: {err_desc} }}"
            ),
        }
    }

    fn emit_server_bindings(
        &self,
        out: &mut Writer,
        pkg: &'a Package,
        pkg_full: &str,
        iface: &'a Interface,
        syms: &IfaceSyms,
        iface_funcs: &[TsMethod],
    ) {
        out.open(format!("export interface {} {{", syms.handler_iface));
        for m in iface_funcs {
            self.emit_handler_method_sig(out, m);
        }
        out.close("}");

        let spec_const = format!("_spec_{}", syms.const_prefix.to_ascii_lowercase());
        let iface_method_specs: Vec<String> =
            iface_funcs.iter().map(Self::method_spec_expr).collect();

        let mut res_specs: Vec<String> = Vec::new();
        for res in &iface.resources {
            let r_methods: Vec<String> = iface
                .functions
                .iter()
                .filter(|f| matches!(&f.kind, FuncKind::Method(r) if r == res))
                .map(|f| Self::method_spec_expr(&self.prepare_method(pkg, pkg_full, iface, f)))
                .collect();
            res_specs.push(format!(
                "{{ resource: {}, methods: [{}] }}",
                js_str(res),
                r_methods.join(", ")
            ));
        }

        out.sep();
        out.line(format!(
            "const {spec_const}: __zpf.ServiceSpec = {{ interfaceId: {}_INTERFACE, attributes: {}_registerAttributes(), methods: [{}], resources: [{}] }};",
            syms.const_prefix,
            syms.const_prefix,
            iface_method_specs.join(", "),
            res_specs.join(", ")
        ));

        out.sep();
        out.open(format!(
            "export function {}(ctx: __zpf.HostContext, impl: {}): __zpf.ContractServer {{",
            syms.serve_fn, syms.handler_iface
        ));
        out.line(format!(
            "return __zpf.contract.createServer(ctx, {spec_const}, impl);"
        ));
        out.close("}");

        out.sep();
        out.open(format!(
            "export function {}(impl: {}): __zpf.BoundService {{",
            syms.implement_fn, syms.handler_iface
        ));
        out.line(format!(
            "return __zpf.contract.bindService({spec_const}, impl);"
        ));
        out.close("}");
    }

    fn emit_package_object(&self, out: &mut Writer, pkg: &'a Package) {
        let full = full_name(pkg);
        let mod_name = &self.syms.pkg_mods[&full];
        emit_jsdoc(out, "", &[format!("契约包 `{full}` 聚合导出对象。")]);
        out.open(format!("export const {mod_name} = {{"));
        for iface in &pkg.interfaces {
            let prop = ts_camel(&iface.name);
            out.open(format!("{prop}: {{"));
            for res in &iface.resources {
                let key = (full.clone(), iface.name.clone(), res.clone());
                let cls = &self.syms.type_names[&key];
                out.line(format!("{}: {cls},", ts_pascal(res)));
            }
            if iface.name != TYPES_INTERFACE {
                let syms = &self.syms.iface_syms[&(full.clone(), iface.name.clone())];
                out.line(format!("INTERFACE: {}_INTERFACE,", syms.const_prefix));
                out.line(format!("REQUIREMENT: {}_REQUIREMENT,", syms.const_prefix));
                out.line(format!("FINGERPRINT: {}_FINGERPRINT,", syms.const_prefix));
                out.line(format!(
                    "CONTRACT_TREE: {}_CONTRACT_TREE,",
                    syms.const_prefix
                ));
                out.line(format!(
                    "registerAttributes: {}_registerAttributes,",
                    syms.const_prefix
                ));
                if matches!(self.side, Side::Client | Side::Both) {
                    out.line(format!(
                        "{}Client: {},",
                        ts_pascal(&iface.name),
                        syms.client_class
                    ));
                }
                if matches!(self.side, Side::Server | Side::Both) {
                    out.line(format!(
                        "serve{}: {},",
                        ts_pascal(&iface.name),
                        syms.serve_fn
                    ));
                    out.line(format!(
                        "implement{}: {},",
                        ts_pascal(&iface.name),
                        syms.implement_fn
                    ));
                }
            }
            out.close("},");
        }
        out.close("} as const;");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Options;

    fn gen_wit(wit: &str, side: Side) -> Result<String, BindgenError> {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let file = std::env::temp_dir().join(format!(
            "zpf_bindgen_ts_test_{}_{}.wit",
            std::process::id(),
            id
        ));
        std::fs::write(&file, wit).unwrap();
        let res = super::super::generate_ts(&Options {
            contract: file.clone(),
            package: None,
            side,
        });
        let _ = std::fs::remove_file(&file);
        res
    }

    #[test]
    fn generates_open_types_with_dollar_unknown_and_timeout_metadata() {
        let wit = r#"
package demo:chat@1.2.0;

interface types {
  /// @open
  enum role { user, assistant }

  /// @open
  variant chunk {
    text-delta(string),
    done,
  }

  /// @open
  flags perms { read, write }

  record req {
    role: role,
    max-tokens: option<u32>,
    perms: perms,
  }
}

interface api {
  use types.{req, chunk};

  resource session {
    constructor(title: string);
    /// @timeout(30s)
    send: func(r: req) -> result<stream<chunk>, string>;
  }

  /// @idempotent
  /// @timeout(none)
  ping: func(count: u64) -> u64;
}
"#;
        let code = gen_wit(wit, Side::Both).expect("TS 绑定生成应成功");
        // ADR-015 $unknown 成员
        assert!(
            code.contains("{ readonly $unknown: string }"),
            "open enum 必须含 $unknown: {code}"
        );
        assert!(
            code.contains("{ readonly $unknown: string; readonly payload?: Uint8Array }"),
            "open variant 必须含 $unknown: {code}"
        );
        assert!(
            code.contains("$unknown?: string[];"),
            "open flags 必须含 $unknown: {code}"
        );
        // u64 -> bigint
        assert!(
            code.contains("async ping(count: bigint, opts?: __zpf.InvokeOpts): Promise<bigint>"),
            "u64 应映射为 bigint: {code}"
        );
        // @timeout(30s) -> 30000 ms, @timeout(none) -> kind: "none"
        assert!(
            code.contains("ms: 30000"),
            "应注入 30000ms 默认超时: {code}"
        );
        assert!(
            code.contains("{ kind: \"none\" as const }"),
            "应注入 @timeout(none): {code}"
        );
        // Client + Server + Resource
        assert!(code.contains("export class ApiClient"));
        assert!(code.contains("export function implementApi"));
        assert!(code.contains("export function serveApi"));
        assert!(
            code.contains("export class Session extends __zpf.ContractResource<SessionResource>")
        );
        assert!(code.contains("export const demo_chat = {"));
    }

    #[test]
    fn deterministic_output_and_rejects_stream_with_handles() {
        let ok_wit = "package t:a@1.0.0;\ninterface x { echo: func(s: string) -> string; }\n";
        let first = gen_wit(ok_wit, Side::Both).unwrap();
        let second = gen_wit(ok_wit, Side::Both).unwrap();
        assert_eq!(
            first, second,
            "相同输入必须生成逐字节一致的 TypeScript 源码"
        );

        let bad_wit = "package t:bad@1.0.0;\ninterface x { resource r { p: func(); } s: func() -> stream<own<r>>; }\n";
        let err = gen_wit(bad_wit, Side::Both).expect_err("stream<own<r>> 必须拒绝");
        assert!(
            err.message.contains("句柄"),
            "错误应指出流元素禁止携带句柄: {err}"
        );
    }
}
