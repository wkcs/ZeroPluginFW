//! 生成器的骨架：读入契约、选包、模块结构、引入（`pub use`）、常量与校验。
//!
//! 先校验、后写出：写出阶段遇到的不支持形态（例如嵌套的 `stream`）都已经在校验阶段报错，
//! 写出代码里对应的分支用 `unreachable!` 标明。

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use zpf_contract::{
    Contract, ContractError, FuncKind, Function, Interface, Package, Type, TypeDefKind, TypeRef,
};

use crate::naming::{escape, pascal, snake, snake_raw, Names};
use crate::writer::{raw_str, Writer};
use crate::{BindgenError, Options, Side};

/// 包模块上的 lint 豁免：生成代码的命名与形状来自契约，不受使用者的 lint 配置约束。
const ALLOW: &str = "#[allow(dead_code, missing_docs, unused_imports, unused_qualifications, clippy::all, clippy::pedantic, clippy::nursery)]";

/// 不可调用的共享类型接口（08 章 2.2 节）：只生成类型，不生成常量。
pub(crate) const TYPES_INTERFACE: &str = "types";

pub(crate) fn generate(options: &Options) -> Result<String, BindgenError> {
    let contract = load(&options.contract)?;
    let mut gen = Gen {
        contract: &contract,
        file: options.contract.clone(),
        modules: BTreeMap::new(),
        side: options.side,
    };

    let selected: Vec<&Package> = match &options.package {
        Some(name) => vec![contract.package(name).ok_or_else(|| {
            gen.err(
                name.as_str(),
                format!("契约中找不到包 `{name}`（应写成 `ns:name`，不含版本）"),
            )
        })?],
        None => contract.packages.iter().collect(),
    };
    let mut names = Names::default();
    for pkg in &selected {
        let full = full_name(pkg);
        let module = escape(snake_raw(&pkg.name.replace(':', "-")));
        names.insert(&module, &full).map_err(|prev| {
            gen.err(
                pkg.name.as_str(),
                format!("包 `{full}` 与 `{prev}` 生成的模块名都是 `{module}`"),
            )
        })?;
        gen.modules.insert(full, module);
    }

    let mut out = Writer::new();
    out.line("// 由 zpf-bindgen 生成，请勿手工修改。");
    // 服务端同样引用 zpf-sdk（trait、ObjectTable、流辅助）。
    out.line("// 依赖 `zpf-codec`（`default-features = false` 即可）与 `zpf-sdk`。");
    for pkg in &selected {
        out.sep();
        gen.package(&mut out, pkg)?;
    }
    Ok(out.finish())
}

/// 读入契约：目录用 `parse_dir`（含 `deps/`），文件用 `parse_str`。
pub(crate) fn load(path: &Path) -> Result<Contract, BindgenError> {
    if path.is_dir() {
        return zpf_contract::parse_dir(path).map_err(|e| from_contract(e, path));
    }
    let text = std::fs::read_to_string(path).map_err(|e| BindgenError {
        file: Some(path.to_path_buf()),
        path: String::new(),
        message: format!("无法读取契约文件：{e}"),
    })?;
    zpf_contract::parse_str(&path.display().to_string(), &text).map_err(|e| from_contract(e, path))
}

/// `zpf-contract` 的错误原样透传；没有文件名时补上契约路径。
pub(crate) fn from_contract(e: ContractError, file: &Path) -> BindgenError {
    BindgenError {
        file: Some(e.file.map_or_else(|| file.to_path_buf(), PathBuf::from)),
        path: e.path,
        message: e.message,
    }
}

/// 带版本的包名，与 [`TypeRef::package`] 的形式相同（`ns:name@1.2.0`）。
pub(crate) fn full_name(pkg: &Package) -> String {
    format!("{}@{}", pkg.name, pkg.version)
}

/// 查找用的版本要求：主版本 ≥1 时 `^MAJOR.MINOR`，0.x 时 `^0.MINOR`；预发布版本写全。
pub(crate) fn requirement(v: &semver::Version) -> String {
    if !v.pre.is_empty() {
        format!("^{v}")
    } else {
        format!("^{}.{}", v.major, v.minor)
    }
}

/// 函数在错误信息里的逻辑路径（与 `zpf-contract` 一致）。
pub(crate) fn func_path(iface: &str, f: &Function) -> String {
    match &f.kind {
        FuncKind::Free => format!("{iface}.{}", f.name),
        FuncKind::Constructor(r) | FuncKind::Method(r) | FuncKind::Static(r) => {
            format!("{iface}.{r}.{}", f.name)
        }
    }
}

pub(crate) struct Gen<'a> {
    pub(crate) contract: &'a Contract,
    /// 契约路径，错误信息用
    file: PathBuf,
    /// 本次生成的包：带版本的包名 → 模块名
    modules: BTreeMap<String, String>,
    pub(crate) side: Side,
}

/// 正在生成的接口。
pub(crate) struct Cx<'a> {
    pub(crate) pkg: &'a Package,
    pub(crate) iface: &'a Interface,
    /// 带版本的包名
    pub(crate) full: String,
}

/// 类型表达式里引用的外部名字。
enum Ref<'a> {
    Type(&'a TypeRef),
    Resource(&'a str),
}

impl<'a> Gen<'a> {
    pub(crate) fn err(&self, path: impl Into<String>, message: impl Into<String>) -> BindgenError {
        BindgenError {
            file: Some(self.file.clone()),
            path: path.into(),
            message: message.into(),
        }
    }

    fn package(&self, out: &mut Writer, pkg: &'a Package) -> Result<(), BindgenError> {
        let full = full_name(pkg);
        let mut names = Names::default();
        let mut modules = Vec::with_capacity(pkg.interfaces.len());
        for iface in &pkg.interfaces {
            let module = snake(&iface.name);
            names.insert(&module, &iface.name).map_err(|prev| {
                self.err(
                    iface.name.as_str(),
                    format!(
                        "接口 `{}` 与 `{prev}` 生成的模块名都是 `{module}`",
                        iface.name
                    ),
                )
            })?;
            modules.push(module);
        }

        out.line(format!("/// 契约包 `{full}`。"));
        out.line(ALLOW);
        out.open(format!("pub mod {} {{", self.modules[&full]));
        for (iface, module) in pkg.interfaces.iter().zip(&modules) {
            out.sep();
            let cx = Cx {
                pkg,
                iface,
                full: full.clone(),
            };
            self.interface(out, &cx, module)?;
        }
        out.close("}");
        Ok(())
    }

    fn interface(&self, out: &mut Writer, cx: &Cx<'a>, module: &str) -> Result<(), BindgenError> {
        let iface = cx.iface;
        let expanded = self
            .contract
            .expand_interface(&cx.pkg.name, &iface.name)
            .map_err(|e| from_contract(e, &self.file))?;
        self.check_functions(cx)?;
        let imports = self.imports(cx)?;

        if iface.docs.trim().is_empty() {
            out.line(format!("/// 接口 `{}/{}`。", cx.full, iface.name));
        } else {
            out.docs(&iface.docs);
        }
        out.open(format!("pub mod {module} {{"));
        let derives = iface
            .types
            .iter()
            .any(|t| !matches!(t.kind, TypeDefKind::Alias(_)));
        let runtime = matches!(self.side, Side::Client | Side::Server | Side::Both);
        // 参数结构体与资源代理的 Serialize 要用到 serde；只有类型别名时原来不会引入。
        let needs_serde = derives
            || (runtime && !iface.resources.is_empty())
            || (runtime && iface.name != TYPES_INTERFACE && !iface.functions.is_empty());
        if needs_serde {
            out.line("use ::zpf_codec::serde as __serde;");
        }
        if !imports.is_empty() {
            out.sep();
            for path in imports.values() {
                out.line(format!("pub use {path};"));
            }
        }

        if iface.name != TYPES_INTERFACE {
            let kernel_pkg = cx.pkg.name.replace(':', ".");
            let name = format!("{kernel_pkg}/{}", iface.name);
            out.sep();
            out.line("/// 注册用的接口标识（精确版本）。");
            out.line(format!(
                "pub const INTERFACE: &str = \"{name}@{}\";",
                cx.pkg.version
            ));
            out.line("/// 查找用的接口要求。");
            out.line(format!(
                "pub const REQUIREMENT: &str = \"{name}@{}\";",
                requirement(&cx.pkg.version)
            ));
            out.line("/// 接口的结构指纹（规范化契约树的 BLAKE3）。");
            out.line(format!(
                "pub const FINGERPRINT: &str = \"{}\";",
                expanded.fingerprint()
            ));
            out.line("/// 接口的规范化契约树（JSON）。");
            out.line(format!(
                "pub const CONTRACT_TREE: &str = {};",
                raw_str(&expanded.to_canonical_json())
            ));
            out.sep();
            out.line(
                "/// 注册接口时附带的属性：`ctx.register(INTERFACE, &register_attributes())`。",
            );
            out.open("pub fn register_attributes() -> [(&'static str, &'static str); 2] {");
            out.line(
                "[(\"zpf.fingerprint\", FINGERPRINT), (\"zpf.contract-tree\", CONTRACT_TREE)]",
            );
            out.close("}");
        }

        for t in &iface.types {
            out.sep();
            self.typedef(out, cx, t)?;
        }
        if matches!(self.side, Side::Client | Side::Both) {
            self.emit_runtime(out, cx)?;
        }
        if matches!(self.side, Side::Server | Side::Both) {
            self.emit_server(out, cx)?;
        }
        out.close("}");
        Ok(())
    }

    // -----------------------------------------------------------------------
    // 引入
    // -----------------------------------------------------------------------

    /// 本接口引用的其他接口的类型与资源：Rust 名 → `pub use` 的路径。
    ///
    /// 同时检查：本地名字的冲突、引入名与本地名的冲突、被引用的包是否在本次生成的集合里、
    /// `stream` 只出现在函数签名的顶层。
    fn imports(&self, cx: &Cx<'a>) -> Result<BTreeMap<String, String>, BindgenError> {
        let iface = cx.iface;
        let mut locals = Names::default();
        let local_names = iface
            .types
            .iter()
            .map(|t| t.name.as_str())
            .chain(iface.resources.iter().map(String::as_str));
        for name in local_names {
            locals.insert(&pascal(name), name).map_err(|prev| {
                self.err(
                    format!("{}.{name}", iface.name),
                    format!(
                        "类型 `{name}` 与 `{prev}` 生成的 Rust 名字都是 `{}`",
                        pascal(name)
                    ),
                )
            })?;
        }

        let mut refs: Vec<(Ref<'a>, String)> = Vec::new();
        for t in &iface.types {
            let path = format!("{}.{}", iface.name, t.name);
            match &t.kind {
                TypeDefKind::Record(fields) => {
                    for f in fields {
                        self.visit(&f.ty, &format!("{path}.{}", f.name), &mut refs)?;
                    }
                }
                TypeDefKind::Variant(cases) => {
                    for c in cases {
                        if let Some(ty) = &c.ty {
                            self.visit(ty, &format!("{path}.{}", c.name), &mut refs)?;
                        }
                    }
                }
                TypeDefKind::Alias(ty) => self.visit(ty, &path, &mut refs)?,
                TypeDefKind::Enum(_) | TypeDefKind::Flags(_) => {}
            }
        }
        for f in &iface.functions {
            let fpath = func_path(&iface.name, f);
            for p in &f.params {
                let ty = match &p.ty {
                    Type::Stream(inner) => inner,
                    ty => ty,
                };
                self.visit(ty, &format!("{fpath}.{}", p.name), &mut refs)?;
            }
            let rpath = format!("{fpath}.result");
            match &f.result {
                None => {}
                Some(Type::Stream(inner)) => self.visit(inner, &rpath, &mut refs)?,
                Some(Type::Result { ok, err }) => {
                    let ok = match ok.as_deref() {
                        Some(Type::Stream(inner)) => Some(&**inner),
                        ok => ok,
                    };
                    for ty in ok.into_iter().chain(err.as_deref()) {
                        self.visit(ty, &rpath, &mut refs)?;
                    }
                }
                Some(ty) => self.visit(ty, &rpath, &mut refs)?,
            }
        }

        // Rust 名 → (路径, 来源说明)
        let mut imports: BTreeMap<String, (String, String)> = BTreeMap::new();
        for (r, path) in refs {
            let (pkg_full, iface_name, wit_name) = match r {
                Ref::Type(t) => {
                    if t.package == cx.full && t.interface == iface.name {
                        continue;
                    }
                    (t.package.clone(), t.interface.clone(), t.name.clone())
                }
                Ref::Resource(name) => {
                    if iface.resources.iter().any(|r| r == name) {
                        continue;
                    }
                    let (pkg, owner) = self.locate_resource(cx, name, &path)?;
                    (full_name(pkg), owner.name.clone(), name.to_string())
                }
            };
            let rust = pascal(&wit_name);
            let origin = format!("{pkg_full}/{iface_name}.{wit_name}");
            let module_path = self.module_path(cx, &pkg_full, &iface_name, &wit_name, &path)?;
            let full_path = format!("{module_path}::{rust}");
            if let Err(prev) = locals.insert(&rust, &wit_name) {
                if !imports.contains_key(&rust) {
                    return Err(self.err(
                        path,
                        format!(
                            "引入的 `{origin}` 与本接口的类型 `{prev}` 生成的 Rust 名字都是 `{rust}`"
                        ),
                    ));
                }
            }
            match imports.get(&rust) {
                Some((existing, prev_origin)) if *existing != full_path => {
                    return Err(self.err(
                        path,
                        format!(
                            "引入的 `{origin}` 与 `{prev_origin}` 生成的 Rust 名字都是 `{rust}`"
                        ),
                    ));
                }
                Some(_) => {}
                None => {
                    imports.insert(rust, (full_path, origin));
                }
            }
        }
        Ok(imports.into_iter().map(|(k, (p, _))| (k, p)).collect())
    }

    /// 被引用的接口在生成代码里的模块路径（相对于当前接口模块）。
    fn module_path(
        &self,
        cx: &Cx<'a>,
        pkg_full: &str,
        iface_name: &str,
        what: &str,
        path: &str,
    ) -> Result<String, BindgenError> {
        let iface_mod = snake(iface_name);
        if pkg_full == cx.full {
            return Ok(format!("super::{iface_mod}"));
        }
        let module = self.modules.get(pkg_full).ok_or_else(|| {
            self.err(
                path,
                format!(
                    "契约引用了未声明的外部包 `{pkg_full}`（`{iface_name}.{what}`），需要把该包一并生成"
                ),
            )
        })?;
        Ok(format!("super::super::{module}::{iface_mod}"))
    }

    /// 找到声明资源 `name` 的接口：先找同包的其他接口，再找其他包；有多个候选时报错。
    fn locate_resource(
        &self,
        cx: &Cx<'a>,
        name: &str,
        path: &str,
    ) -> Result<(&'a Package, &'a Interface), BindgenError> {
        let declares = |i: &&Interface| i.resources.iter().any(|r| r == name);
        let mut found: Vec<(&'a Package, &'a Interface)> = cx
            .pkg
            .interfaces
            .iter()
            .filter(declares)
            .map(|i| (cx.pkg, i))
            .collect();
        if found.is_empty() {
            found = self
                .contract
                .packages
                .iter()
                .filter(|p| !std::ptr::eq(*p, cx.pkg))
                .flat_map(|p| p.interfaces.iter().filter(declares).map(move |i| (p, i)))
                .collect();
        }
        match found.as_slice() {
            [one] => Ok(*one),
            [] => Err(self.err(path, format!("找不到资源 `{name}` 的声明"))),
            many => {
                let list: Vec<String> = many
                    .iter()
                    .map(|(p, i)| format!("{}/{}", full_name(p), i.name))
                    .collect();
                Err(self.err(
                    path,
                    format!(
                        "资源 `{name}` 在多个接口里都有声明（{}），无法确定引用的是哪一个",
                        list.join("、")
                    ),
                ))
            }
        }
    }

    /// 收集类型表达式里的外部引用；`stream` 在这里出现即是嵌套位置，报错。
    fn visit(
        &self,
        ty: &'a Type,
        path: &str,
        refs: &mut Vec<(Ref<'a>, String)>,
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
            Type::List(inner) | Type::Option(inner) => self.visit(inner, path, refs),
            Type::Tuple(items) => items.iter().try_for_each(|t| self.visit(t, path, refs)),
            Type::Result { ok, err } => ok
                .iter()
                .chain(err)
                .try_for_each(|t| self.visit(t, path, refs)),
            Type::Named(r) => {
                refs.push((Ref::Type(r), path.to_string()));
                Ok(())
            }
            Type::Own(r) | Type::Borrow(r) => {
                refs.push((Ref::Resource(r), path.to_string()));
                Ok(())
            }
            Type::Stream(_) => Err(self.err(
                path,
                "stream 只能直接作为函数的参数或返回值（返回值也可以是 result<stream<T>, E>），不能出现在类型定义或容器里",
            )),
        }
    }

    // -----------------------------------------------------------------------
    // 函数的校验
    // -----------------------------------------------------------------------

    /// 函数层面的校验：`new` 方法名、参数里的多个 `stream`、生成的方法名与参数名冲突。
    fn check_functions(&self, cx: &Cx<'a>) -> Result<(), BindgenError> {
        let iface = cx.iface;
        // 接口上的方法：自由函数、`<r>_new`、`<r>_<static>`
        let mut callables = Names::default();
        // 每个资源上的方法
        let mut methods: BTreeMap<&str, Names> = BTreeMap::new();
        for f in &iface.functions {
            let fpath = func_path(&iface.name, f);
            let (scope, rust, what) = match &f.kind {
                FuncKind::Free => (&mut callables, snake(&f.name), format!("函数 `{}`", f.name)),
                FuncKind::Constructor(r) => (
                    &mut callables,
                    escape(format!("{}_new", snake_raw(r))),
                    format!("资源 `{r}` 的构造函数"),
                ),
                FuncKind::Method(r) | FuncKind::Static(r) => {
                    if f.name == "new" {
                        return Err(self.err(
                            fpath,
                            format!(
                                "resource 的方法与静态函数不能命名为 `new`：构造函数的内核方法名是 `{r}.new`"
                            ),
                        ));
                    }
                    if matches!(f.kind, FuncKind::Method(_)) {
                        (
                            methods.entry(r.as_str()).or_default(),
                            snake(&f.name),
                            format!("资源 `{r}` 的方法 `{}`", f.name),
                        )
                    } else {
                        (
                            &mut callables,
                            escape(format!("{}_{}", snake_raw(r), snake_raw(&f.name))),
                            format!("资源 `{r}` 的静态函数 `{}`", f.name),
                        )
                    }
                }
            };
            if matches!(
                rust.as_str(),
                "lookup"
                    | "with_service"
                    | "service"
                    | "local"
                    | "handle"
                    | "on_release"
                    | "borrowed_proxy"
                    | "transferred_proxy"
                    | "as_resource"
                    | "dispatch"
                    | "dispatch_stream"
            ) {
                return Err(self.err(
                    fpath.as_str(),
                    format!(
                        "{what}生成的 Rust 名字 `{rust}` 与绑定自带的方法重名，不能再定义同名方法"
                    ),
                ));
            }
            let on_interface = matches!(
                f.kind,
                FuncKind::Free | FuncKind::Constructor(_) | FuncKind::Static(_)
            );
            if on_interface
                && matches!(self.side, Side::Server | Side::Both)
                && iface.name != TYPES_INTERFACE
            {
                let serve = escape(format!("serve_{}", snake_raw(&iface.name)));
                if rust == serve {
                    return Err(self.err(
                        fpath.as_str(),
                        format!(
                            "{what}生成的 Rust 名字 `{rust}` 与绑定自带的函数重名，不能再定义同名函数"
                        ),
                    ));
                }
            }
            scope.insert(&rust, &what).map_err(|prev| {
                self.err(
                    fpath.as_str(),
                    format!("{what}与{prev}生成的 Rust 名字都是 `{rust}`"),
                )
            })?;

            let streams = f
                .params
                .iter()
                .filter(|p| matches!(p.ty, Type::Stream(_)))
                .count();
            if streams > 1 {
                return Err(self.err(
                    fpath.as_str(),
                    format!("参数里至多一个 stream（客户端流），实际有 {streams} 个"),
                ));
            }

            let mut params = Names::default();
            for p in &f.params {
                params.insert(&snake(&p.name), &p.name).map_err(|prev| {
                    self.err(
                        format!("{fpath}.{}", p.name),
                        format!(
                            "参数 `{}` 与 `{prev}` 生成的 Rust 名字都是 `{}`",
                            p.name,
                            snake(&p.name)
                        ),
                    )
                })?;
            }
        }
        Ok(())
    }
}
