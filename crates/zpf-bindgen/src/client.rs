//! 客户端与资源代理。
//!
//! 调用形状一律走 `zpf_sdk::contract`（`call` / `open_*` / `Resource`），不在生成代码里重写
//! 句柄作用域。服务端 trait、`serve_xxx` 与 `dispatch` 留给后续任务。
//!
//! 运行时做不到的两件事在这里显式处理，而不是假装能生成：
//! - 流的打开请求与数据帧不能带句柄（`open_stream` 与流帧都不传递 handles），生成直接报错；
//! - 本地对象上的流方法、以及含 `borrow` 参数的方法，代理只转发远端调用。进程内没有流端点，
//!   引用也还原不成拥有的资源。

use std::collections::BTreeMap;

use zpf_contract::{FuncKind, Function, Type, TypeDefKind, TypeRef};

use crate::emit::{func_path, Cx, Gen};
use crate::naming::{escape, pascal, snake, snake_raw, Names};
use crate::writer::Writer;
use crate::BindgenError;

const SERDE_CRATE: &str = "#[serde(crate = \"::zpf_codec::serde\")]";

const F32_WITH: &str = "::zpf_codec::serde_support::f32_shortest";
const F64_WITH: &str = "::zpf_codec::serde_support::f64_shortest";
const BYTES_WITH: &str = "::zpf_codec::serde_support::serde_bytes";

/// 一次调用在运行时里的形状。
enum CallShape {
    /// 一元调用，`ret` 是应答的 Rust 类型（无返回值是 `()`）。
    Unary { ret: String },
    /// `-> stream<T>`
    Open { elem: String },
    /// `-> result<stream<T>, E>`
    OpenResult { elem: String, err: String },
    /// `(input: stream<I>) -> R`
    ClientStream { input: String, ret: String },
    /// `(input: stream<I>) -> stream<T>`
    Duplex { input: String, elem: String },
    /// `(input: stream<I>) -> result<stream<T>, E>`。
    ///
    /// 运行时返回 `PendingReceiver`：必须先把输入发送端交出去，再读首帧，否则双方互相等待。
    DuplexResult {
        input: String,
        elem: String,
        err: String,
    },
}

struct PreparedParam {
    /// snake_case，已经处理关键字
    rust: String,
    /// WIT 原名，serde rename 用
    wit: String,
    method_ty: String,
    field_ty: String,
    with: Option<&'static str>,
    default: bool,
    /// 由方法参数构造字段值的表达式
    init: String,
    lifetime: bool,
}

struct PreparedFn {
    rust_name: String,
    kernel: String,
    args_name: String,
    params: Vec<PreparedParam>,
    shape: CallShape,
    lifetime: bool,
    /// 本地对象可以直接转发给 trait（一元、且参数里没有 borrow）
    forward_local: bool,
}

impl Gen<'_> {
    /// 生成资源代理与（非 `types` 接口的）客户端。没有可生成的内容时什么也不写。
    pub(crate) fn emit_runtime(&self, out: &mut Writer, cx: &Cx<'_>) -> Result<(), BindgenError> {
        let iface = cx.iface;
        let emit_client = iface.name != super::emit::TYPES_INTERFACE;
        let emit_resources = !iface.resources.is_empty();
        if !emit_client && !emit_resources {
            return Ok(());
        }
        self.check_runtime_names(cx, emit_client)?;
        for f in &iface.functions {
            let on_client = matches!(
                f.kind,
                FuncKind::Free | FuncKind::Constructor(_) | FuncKind::Static(_)
            );
            if on_client && !emit_client {
                continue;
            }
            if matches!(f.kind, FuncKind::Method(_)) && !emit_resources {
                continue;
            }
            self.reject_stream_handles(cx, f)?;
        }

        let sers = self.ser_types(cx)?;
        for (rust, ty) in &sers {
            out.sep();
            self.emit_ser(out, cx, rust, ty)?;
        }
        if emit_resources {
            for resource in &iface.resources {
                out.sep();
                self.emit_resource(out, cx, resource)?;
            }
        }
        if emit_client {
            out.sep();
            self.emit_client(out, cx)?;
        }
        Ok(())
    }

    fn check_runtime_names(&self, cx: &Cx<'_>, emit_client: bool) -> Result<(), BindgenError> {
        let iface = cx.iface;
        let mut names = Names::default();
        for t in &iface.types {
            let rust = pascal(&t.name);
            names.insert(&rust, &t.name).map_err(|prev| {
                self.err(
                    format!("{}.{}", iface.name, t.name),
                    format!(
                        "类型 `{}` 与 `{prev}` 生成的 Rust 名字都是 `{rust}`",
                        t.name
                    ),
                )
            })?;
        }
        for r in &iface.resources {
            let rust = pascal(r);
            names.insert(&rust, r).map_err(|prev| {
                self.err(
                    format!("{}.{r}", iface.name),
                    format!("资源 `{r}` 与 `{prev}` 生成的 Rust 名字都是 `{rust}`"),
                )
            })?;
        }
        for r in &iface.resources {
            let trait_name = format!("{}Resource", pascal(r));
            names.insert(&trait_name, r).map_err(|prev| {
                self.err(
                    format!("{}.{r}", iface.name),
                    format!("资源 trait `{trait_name}` 与 `{prev}` 生成的 Rust 名字冲突"),
                )
            })?;
        }
        if emit_client {
            let client = format!("{}Client", pascal(&iface.name));
            names.insert(&client, &iface.name).map_err(|prev| {
                self.err(
                    iface.name.as_str(),
                    format!("客户端 `{client}` 与 `{prev}` 生成的 Rust 名字冲突"),
                )
            })?;
        }
        Ok(())
    }

    /// 流的打开载荷与数据帧带不了句柄。校验阶段允许这种 WIT，这里拒绝生成调用。
    fn reject_stream_handles(&self, cx: &Cx<'_>, f: &Function) -> Result<(), BindgenError> {
        if !self.is_stream_call(f) {
            return Ok(());
        }
        let path = func_path(&cx.iface.name, f);
        for p in &f.params {
            if matches!(p.ty, Type::Stream(_)) {
                continue;
            }
            if self.has_handle(&p.ty) {
                return Err(self.err(
                    path,
                    "流的打开请求和数据帧不能携带句柄（运行时不在 open_stream 与流帧上传递 handles）",
                ));
            }
        }
        let frame_has_handle = match &f.result {
            Some(Type::Result { ok, err }) if matches!(ok.as_deref(), Some(Type::Stream(_))) => {
                err.as_ref().is_some_and(|t| self.has_handle(t))
            }
            Some(Type::Stream(_)) => false,
            Some(ty) if self.stream_param(f).is_some() => self.has_handle(ty),
            _ => false,
        };
        if frame_has_handle {
            return Err(self.err(
                path,
                "流的打开请求和数据帧不能携带句柄（运行时不在 open_stream 与流帧上传递 handles）",
            ));
        }
        Ok(())
    }

    fn is_stream_call(&self, f: &Function) -> bool {
        self.stream_param(f).is_some() || self.stream_result(f).is_some()
    }

    fn stream_param<'a>(&self, f: &'a Function) -> Option<&'a Type> {
        f.params.iter().find_map(|p| match &p.ty {
            Type::Stream(inner) => Some(inner.as_ref()),
            _ => None,
        })
    }

    /// 返回类型顶层的 `stream<T>`，包括 `result<stream<T>, E>` 的成功侧。
    fn stream_result<'a>(&self, f: &'a Function) -> Option<&'a Type> {
        match &f.result {
            Some(Type::Stream(inner)) => Some(inner),
            Some(Type::Result { ok, .. }) => match ok.as_deref() {
                Some(Type::Stream(inner)) => Some(inner),
                _ => None,
            },
            _ => None,
        }
    }

    fn ser_types(&self, cx: &Cx<'_>) -> Result<BTreeMap<String, TypeRef>, BindgenError> {
        let mut out = BTreeMap::new();
        for f in &cx.iface.functions {
            for p in &f.params {
                if !matches!(p.ty, Type::Stream(_)) {
                    self.collect_ser(&p.ty, &mut out)?;
                }
            }
        }
        Ok(out)
    }

    fn collect_ser(
        &self,
        ty: &Type,
        out: &mut BTreeMap<String, TypeRef>,
    ) -> Result<(), BindgenError> {
        match ty {
            Type::List(inner) | Type::Option(inner) => self.collect_ser(inner, out),
            Type::Tuple(items) => items.iter().try_for_each(|t| self.collect_ser(t, out)),
            Type::Result { ok, err } => ok
                .iter()
                .chain(err.iter())
                .try_for_each(|t| self.collect_ser(t, out)),
            Type::Named(r) => {
                let Some(def) = self.contract.resolve_ref(r) else {
                    return Ok(());
                };
                match &def.kind {
                    TypeDefKind::Alias(inner) => self.collect_ser(inner, out),
                    TypeDefKind::Record(_) | TypeDefKind::Variant(_)
                        if self.contains_borrow(ty) =>
                    {
                        let rust = pascal(&r.name);
                        if let Some(prev) = out.get(&rust) {
                            if prev != r {
                                return Err(self.err(
                                    format!("{}.{}", r.interface, r.name),
                                    format!(
                                        "借用参数的序列化类型 `{rust}` 对应了两个不同的 WIT 类型"
                                    ),
                                ));
                            }
                        } else {
                            out.insert(rust, r.clone());
                        }
                        match &def.kind {
                            TypeDefKind::Record(fields) => {
                                fields
                                    .iter()
                                    .try_for_each(|f| self.collect_ser(&f.ty, out))?;
                            }
                            TypeDefKind::Variant(cases) => {
                                for c in cases {
                                    if let Some(t) = &c.ty {
                                        self.collect_ser(t, out)?;
                                    }
                                }
                            }
                            _ => {}
                        }
                        Ok(())
                    }
                    _ => Ok(()),
                }
            }
            _ => Ok(()),
        }
    }

    fn emit_ser(
        &self,
        out: &mut Writer,
        _cx: &Cx<'_>,
        rust: &str,
        ty: &TypeRef,
    ) -> Result<(), BindgenError> {
        let def = self.contract.resolve_ref(ty).ok_or_else(|| {
            self.err(
                format!("{}.{}", ty.interface, ty.name),
                format!("找不到类型 `{}` 的定义", ty.name),
            )
        })?;
        let name = format!("__Ser{rust}");
        out.line(format!(
            "/// `{}.{}` 的客户端参数形式：`borrow` 按借出序列化，不转移句柄。",
            ty.interface, ty.name
        ));
        out.line("#[derive(Debug, __serde::Serialize)]");
        out.line(SERDE_CRATE);
        match &def.kind {
            TypeDefKind::Record(fields) => {
                let mut sorted: Vec<_> = fields.iter().collect();
                sorted.sort_by(|a, b| {
                    (a.name.len(), a.name.as_bytes()).cmp(&(b.name.len(), b.name.as_bytes()))
                });
                if sorted.is_empty() {
                    unreachable!("空 record 不含 borrow，不会生成借用序列化类型");
                }
                out.open(format!("struct {name}<'a> {{"));
                for f in sorted {
                    let field_ty = self.ref_ty(&f.ty, true);
                    out.line(format!(
                        "#[serde({})]",
                        self.field_attr(&f.name, &f.ty, &field_ty)
                    ));
                    out.line(format!("{}: {field_ty},", snake(&f.name)));
                }
                out.close("}");
            }
            TypeDefKind::Variant(cases) => {
                if cases.is_empty() {
                    unreachable!("空 variant 不含 borrow，不会生成借用序列化类型");
                }
                out.open(format!("enum {name}<'a> {{"));
                for c in cases {
                    out.line(format!("#[serde(rename = \"{}\")]", c.name));
                    match &c.ty {
                        Some(t) => {
                            out.line(format!("{}({}),", pascal(&c.name), self.ref_ty(t, false)))
                        }
                        None => out.line(format!("{},", pascal(&c.name))),
                    }
                }
                out.close("}");
            }
            _ => unreachable!("只有含 borrow 的 record 与 variant 会生成借用序列化类型"),
        }
        Ok(())
    }

    fn emit_resource(
        &self,
        out: &mut Writer,
        cx: &Cx<'_>,
        resource: &str,
    ) -> Result<(), BindgenError> {
        let rust = pascal(resource);
        let trait_name = format!("{rust}Resource");
        let methods: Vec<&Function> = cx
            .iface
            .functions
            .iter()
            .filter(|f| matches!(&f.kind, FuncKind::Method(r) if r == resource))
            .collect();

        out.line(format!(
            "/// 资源 `{resource}`：远端代理或本地对象。远端句柄在丢弃时自动释放。"
        ));
        out.line("#[derive(Debug)]");
        out.open(format!("pub struct {rust} {{"));
        out.line(format!(
            "inner: ::zpf_sdk::contract::Resource<dyn {trait_name}>,"
        ));
        out.close("}");

        out.sep();
        out.open(format!("impl {rust} {{"));
        out.line("/// 把本地对象包成资源。服务端把它放进返回值，由框架登记为匿名服务。");
        out.open(format!("pub fn local(obj: impl {trait_name}) -> Self {{"));
        out.line(format!(
            "let object: ::std::sync::Arc<dyn {trait_name}> = ::std::sync::Arc::new(obj);"
        ));
        out.line(format!(
            "Self {{ inner: ::zpf_sdk::contract::Resource::local(\"{resource}\", object) }}"
        ));
        out.close("}");
        out.sep();
        out.line("/// 远端句柄。本地对象或句柄已经转移时为 `None`。");
        out.open("pub fn handle(&self) -> ::std::option::Option<&::zpf_sdk::Handle> {");
        out.line("self.inner.handle()");
        out.close("}");
        out.sep();
        out.line("/// 远端对象的调用目标。本地对象或句柄已经转移时为 `None`。");
        out.open("pub fn service(&self) -> ::std::option::Option<::zpf_sdk::ServiceRef> {");
        out.line("self.inner.service()");
        out.close("}");
        out.close("}");

        out.sep();
        out.open(format!(
            "impl ::zpf_sdk::contract::AsResource for {rust} {{"
        ));
        out.line(format!("type Object = dyn {trait_name};"));
        out.sep();
        out.open("fn as_resource(&self) -> &::zpf_sdk::contract::Resource<Self::Object> {");
        out.line("&self.inner");
        out.close("}");
        out.close("}");

        out.sep();
        out.open(format!("impl __serde::Serialize for {rust} {{"));
        out.open(
            "fn serialize<S: __serde::Serializer>(&self, serializer: S) -> ::std::result::Result<S::Ok, S::Error> {",
        );
        out.line("__serde::Serialize::serialize(&self.inner, serializer)");
        out.close("}");
        out.close("}");

        out.sep();
        out.open(format!("impl<'de> __serde::Deserialize<'de> for {rust} {{"));
        out.open(
            "fn deserialize<D: __serde::Deserializer<'de>>(deserializer: D) -> ::std::result::Result<Self, D::Error> {",
        );
        out.line(format!(
            "let inner = <::zpf_sdk::contract::Resource<dyn {trait_name}> as __serde::Deserialize>::deserialize(deserializer)?;"
        ));
        out.line("Ok(Self { inner })");
        out.close("}");
        out.close("}");

        out.sep();
        out.line(format!("/// 资源 `{resource}` 的本地对象。"));
        out.line("#[::zpf_sdk::async_trait]");
        out.open(format!(
            "pub trait {trait_name}: ::std::marker::Send + ::std::marker::Sync + 'static {{"
        ));
        let mut prepared = Vec::with_capacity(methods.len());
        for f in &methods {
            let prep = self.prepare_fn(cx, f)?;
            self.emit_docs(out, f, trait_extra(&prep.shape));
            out.line(format!("{};", self.trait_sig(f, &prep)));
            prepared.push(prep);
        }
        out.line("/// 对象被释放时调用。默认什么也不做。");
        out.line("async fn on_release(&self) {}");
        out.close("}");

        if !prepared.is_empty() {
            for prep in &prepared {
                out.sep();
                self.emit_args_struct(out, prep);
            }
            out.sep();
            out.open(format!("impl {rust} {{"));
            for (i, prep) in prepared.iter().enumerate() {
                if i > 0 {
                    out.sep();
                }
                let f = methods[i];
                self.emit_docs(out, f, call_extra(&prep.shape));
                self.emit_fn(out, prep, FnTarget::Resource);
            }
            out.close("}");
        }
        Ok(())
    }

    fn emit_client(&self, out: &mut Writer, cx: &Cx<'_>) -> Result<(), BindgenError> {
        let iface = cx.iface;
        let client = format!("{}Client", pascal(&iface.name));
        let funcs: Vec<&Function> = iface
            .functions
            .iter()
            .filter(|f| {
                matches!(
                    f.kind,
                    FuncKind::Free | FuncKind::Constructor(_) | FuncKind::Static(_)
                )
            })
            .collect();
        let mut prepared = Vec::with_capacity(funcs.len());
        for f in &funcs {
            prepared.push(self.prepare_fn(cx, f)?);
        }

        out.line(format!("/// 接口 `{}` 的客户端。", iface.name));
        out.open(format!("pub struct {client} {{"));
        out.line("ctx: ::zpf_sdk::HostContext,");
        out.line("svc: ::zpf_sdk::ServiceRef,");
        out.close("}");

        for prep in &prepared {
            out.sep();
            self.emit_args_struct(out, prep);
        }

        out.sep();
        out.open(format!("impl {client} {{"));
        out.line("/// 按 [`REQUIREMENT`] 查找一个可重绑定的提供者。");
        out.line("///");
        out.line("/// `selector` 为 `None` 或空字符串时不加属性筛选。");
        out.open(
            "pub fn lookup(ctx: &::zpf_sdk::HostContext, selector: ::std::option::Option<&str>) -> ::zpf_sdk::Result<Self> {",
        );
        out.line("let svc = ctx.lookup_one(REQUIREMENT, selector.unwrap_or(\"\"), ::zpf_sdk::BindMode::Rebindable)?;");
        out.line("Ok(Self { ctx: ctx.clone(), svc })");
        out.close("}");
        out.sep();
        out.line("/// 绑定已经拿到的服务句柄。");
        out.open(
            "pub fn with_service(ctx: &::zpf_sdk::HostContext, svc: ::zpf_sdk::ServiceRef) -> Self {",
        );
        out.line("Self { ctx: ctx.clone(), svc }");
        out.close("}");
        out.sep();
        out.line("/// 当前绑定的服务句柄。");
        out.open("pub fn service(&self) -> ::zpf_sdk::ServiceRef {");
        out.line("self.svc");
        out.close("}");

        for (i, prep) in prepared.iter().enumerate() {
            out.sep();
            self.emit_docs(out, funcs[i], call_extra(&prep.shape));
            self.emit_fn(out, prep, FnTarget::Client);
        }
        out.close("}");
        Ok(())
    }

    fn prepare_fn(&self, cx: &Cx<'_>, f: &Function) -> Result<PreparedFn, BindgenError> {
        let shape = self.call_shape(f);
        let params: Vec<PreparedParam> = f
            .params
            .iter()
            .filter(|p| !matches!(p.ty, Type::Stream(_)))
            .map(|p| self.prepare_param(&p.name, &p.ty))
            .collect();
        let lifetime = params.iter().any(|p| p.lifetime);
        // 流方法的两端对不上，含 borrow 的参数又只有引用，都不能直接转发给本地 trait。
        let forward_local = matches!(shape, CallShape::Unary { .. })
            && f.params
                .iter()
                .all(|p| !matches!(p.ty, Type::Stream(_)) && !self.contains_borrow(&p.ty));
        Ok(PreparedFn {
            rust_name: rust_fn(f),
            kernel: kernel_method(f),
            args_name: args_struct_name(&cx.iface.name, f),
            params,
            shape,
            lifetime,
            forward_local,
        })
    }

    fn prepare_param(&self, wit: &str, ty: &Type) -> PreparedParam {
        let rust = snake(wit);
        if let Some(name) = self.borrow_name(ty) {
            return PreparedParam {
                rust,
                wit: wit.to_string(),
                method_ty: format!("&'a {name}"),
                field_ty: format!("::zpf_sdk::contract::Borrowed<'a, {name}>"),
                with: None,
                default: false,
                init: format!("::zpf_sdk::contract::Borrowed({})", snake(wit)),
                lifetime: true,
            };
        }
        if self.refs_borrow_container(ty) {
            let public = self.rust_type(ty);
            let field_ty = self.ref_ty(ty, true);
            let init = self.ref_expr(ty, &snake(wit), true, 0);
            let default = self.is_option(ty) && !field_ty.starts_with('&');
            return PreparedParam {
                rust,
                wit: wit.to_string(),
                method_ty: format!("&'a {public}"),
                field_ty,
                with: None,
                default,
                init,
                lifetime: true,
            };
        }
        let (field_ty, with) = self.owned_ty(ty, true);
        let lifetime = self.contains_borrow(ty);
        PreparedParam {
            rust,
            wit: wit.to_string(),
            method_ty: field_ty.clone(),
            field_ty,
            with,
            default: self.is_option(ty),
            init: snake(wit),
            lifetime,
        }
    }

    fn call_shape(&self, f: &Function) -> CallShape {
        if let FuncKind::Constructor(r) = &f.kind {
            return CallShape::Unary { ret: pascal(r) };
        }
        let input = self.stream_param(f).map(|t| self.rust_type(t));
        match &f.result {
            None => CallShape::Unary { ret: "()".into() },
            Some(Type::Stream(inner)) => {
                let elem = self.rust_type(inner);
                match input {
                    Some(input) => CallShape::Duplex { input, elem },
                    None => CallShape::Open { elem },
                }
            }
            Some(Type::Result { ok, err }) => {
                if matches!(err.as_deref(), Some(Type::Stream(_))) {
                    unreachable!("result 的错误侧是 stream 时已在校验阶段拒绝");
                }
                let err_ty = match err {
                    Some(t) => self.rust_type(t),
                    None => "()".into(),
                };
                if let Some(Type::Stream(inner)) = ok.as_deref() {
                    let elem = self.rust_type(inner);
                    return match input {
                        Some(input) => CallShape::DuplexResult {
                            input,
                            elem,
                            err: err_ty,
                        },
                        None => CallShape::OpenResult { elem, err: err_ty },
                    };
                }
                let ret = self.rust_type(&Type::Result {
                    ok: ok.clone(),
                    err: err.clone(),
                });
                match input {
                    Some(input) => CallShape::ClientStream { input, ret },
                    None => CallShape::Unary { ret },
                }
            }
            Some(ty) => {
                let ret = self.rust_type(ty);
                match input {
                    Some(input) => CallShape::ClientStream { input, ret },
                    None => CallShape::Unary { ret },
                }
            }
        }
    }

    fn emit_args_struct(&self, out: &mut Writer, f: &PreparedFn) {
        let lt = if f.lifetime { "<'a>" } else { "" };
        out.line("#[derive(Debug, __serde::Serialize)]");
        out.line(SERDE_CRATE);
        if f.params.is_empty() {
            out.line(format!("struct {}{lt} {{}}", f.args_name));
            return;
        }
        let mut params = f.params.iter().collect::<Vec<_>>();
        params
            .sort_by(|a, b| (a.wit.len(), a.wit.as_bytes()).cmp(&(b.wit.len(), b.wit.as_bytes())));
        out.open(format!("struct {}{lt} {{", f.args_name));
        for p in params {
            out.line(format!("#[serde({})]", self.param_attr(p)));
            out.line(format!("{}: {},", p.rust, p.field_ty));
        }
        out.close("}");
    }

    fn param_attr(&self, p: &PreparedParam) -> String {
        let mut attr = format!("rename = \"{}\"", p.wit);
        if let Some(with) = p.with {
            attr.push_str(&format!(", with = \"{with}\""));
        }
        if p.default {
            attr.push_str(", default");
        }
        attr
    }

    fn field_attr(&self, wit: &str, ty: &Type, field_ty: &str) -> String {
        let mut attr = format!("rename = \"{wit}\"");
        if let Some((_, with)) = self.field_special(ty) {
            attr.push_str(&format!(", with = \"{with}\""));
        }
        if self.is_option(ty) && !field_ty.starts_with('&') {
            attr.push_str(", default");
        }
        attr
    }

    fn emit_fn(&self, out: &mut Writer, f: &PreparedFn, target: FnTarget) {
        let lt = if f.lifetime { "<'a>" } else { "" };
        let sig = self.fn_params(f);
        let ret = ret_ty(&f.shape);
        out.open(format!(
            "pub async fn {}{lt}(&self, {sig}) -> {ret} {{",
            f.rust_name
        ));
        match target {
            FnTarget::Client => {
                self.emit_args_init(out, f);
                out.line(self.call_expr(&f.shape, "&self.ctx", "self.svc", &f.kernel));
            }
            FnTarget::Resource => {
                out.open("if let ::std::option::Option::Some(remote) = self.inner.as_remote() {");
                out.line("let svc = remote.service()?;");
                self.emit_args_init(out, f);
                out.line(format!(
                    "return {};",
                    self.call_expr(&f.shape, "remote.ctx()", "svc", &f.kernel)
                ));
                out.close("}");
                if f.forward_local {
                    out.line(
                        "let object = self.inner.as_local().expect(\"资源要么是远端代理，要么是本地对象\");",
                    );
                    let args = f
                        .params
                        .iter()
                        .map(|p| p.rust.as_str())
                        .collect::<Vec<_>>()
                        .join(", ");
                    out.line(format!("object.{}({args}).await", f.rust_name));
                } else if matches!(f.shape, CallShape::Unary { .. }) {
                    out.line(
                        "Err(::zpf_sdk::Error::internal(\"本地对象上含 borrow 参数的方法不能从代理直接转发：引用还原不成拥有的资源\"))",
                    );
                } else {
                    out.line(
                        "Err(::zpf_sdk::Error::internal(\"本地对象的流方法不能从代理发起：运行时没有进程内的流端点\"))",
                    );
                }
            }
        }
        out.close("}");
    }

    fn fn_params(&self, f: &PreparedFn) -> String {
        let mut parts: Vec<String> = f
            .params
            .iter()
            .map(|p| format!("{}: {}", p.rust, p.method_ty))
            .collect();
        parts.push("opts: ::zpf_sdk::InvokeOpts".into());
        parts.join(", ")
    }

    fn emit_args_init(&self, out: &mut Writer, f: &PreparedFn) {
        if f.params.is_empty() {
            out.line(format!("let args = {} {{}};", f.args_name));
            return;
        }
        let mut params = f.params.iter().collect::<Vec<_>>();
        params
            .sort_by(|a, b| (a.wit.len(), a.wit.as_bytes()).cmp(&(b.wit.len(), b.wit.as_bytes())));
        out.open(format!("let args = {} {{", f.args_name));
        for p in params {
            out.line(format!("{}: {},", p.rust, p.init));
        }
        out.close("};");
    }

    fn call_expr(&self, shape: &CallShape, ctx: &str, svc: &str, kernel: &str) -> String {
        let target = format!("{ctx}, {svc}, \"{kernel}\", &args, opts");
        match shape {
            CallShape::Unary { ret } => {
                format!("::zpf_sdk::contract::call::<_, {ret}>({target}).await")
            }
            CallShape::Open { elem } => {
                format!("::zpf_sdk::contract::open::<_, {elem}>({target}).await")
            }
            CallShape::OpenResult { elem, err } => {
                format!("::zpf_sdk::contract::open_result::<_, {elem}, {err}>({target}).await")
            }
            CallShape::ClientStream { input, ret } => format!(
                "::zpf_sdk::contract::open_client_stream::<_, {input}, {ret}>({target}).await"
            ),
            CallShape::Duplex { input, elem } => {
                format!("::zpf_sdk::contract::open_duplex::<_, {input}, {elem}>({target}).await")
            }
            CallShape::DuplexResult { input, elem, err } => format!(
                "::zpf_sdk::contract::open_duplex_result::<_, {input}, {elem}, {err}>({target}).await"
            ),
        }
    }

    fn trait_sig(&self, f: &Function, prep: &PreparedFn) -> String {
        let mut parts: Vec<String> = f
            .params
            .iter()
            .filter(|p| !matches!(p.ty, Type::Stream(_)))
            .map(|p| format!("{}: {}", snake(&p.name), self.server_ty(&p.ty)))
            .collect();
        if let Some(inner) = self.stream_param(f) {
            parts.push(format!(
                "input: ::zpf_sdk::contract::TypedReceiver<{}>",
                self.rust_type(inner)
            ));
        }
        if self.stream_result(f).is_some() {
            let elem = self.stream_result(f).expect("上面刚刚判断过");
            parts.push(format!(
                "out: ::zpf_sdk::contract::TypedSender<{}>",
                self.rust_type(elem)
            ));
        }
        let ret = trait_ret(&prep.shape);
        if parts.is_empty() {
            format!("async fn {}(&self) -> {ret}", prep.rust_name)
        } else {
            format!(
                "async fn {}(&self, {}) -> {ret}",
                prep.rust_name,
                parts.join(", ")
            )
        }
    }

    /// 服务端 trait 的参数：record 字段规则，`borrow` 收到拥有的 `R`。
    fn server_ty(&self, ty: &Type) -> String {
        self.field_type(ty).0
    }

    fn emit_docs(&self, out: &mut Writer, f: &Function, extra: Option<&str>) {
        let has = !f.docs.trim().is_empty();
        if has {
            out.docs(&f.docs);
        }
        if f.idempotent {
            if has {
                out.line("///");
            }
            out.line(
                "/// 标注了 `@idempotent`：重复调用与调用一次的效果相同。本绑定不会自动重试。",
            );
        }
        if let Some(extra) = extra {
            if has || f.idempotent {
                out.line("///");
            }
            out.line(format!("/// {extra}"));
        }
    }

    /// 顶层（或别名到）`borrow<R>` 时，返回方法参数要写的 Rust 类型名。
    fn borrow_name(&self, ty: &Type) -> Option<String> {
        let mut current = ty;
        let mut alias_name = None;
        loop {
            match current {
                Type::Borrow(r) => return Some(alias_name.unwrap_or_else(|| pascal(r))),
                Type::Named(r) => match self.contract.resolve_ref(r).map(|d| &d.kind) {
                    Some(TypeDefKind::Alias(inner)) => {
                        alias_name = Some(pascal(&r.name));
                        current = inner;
                    }
                    _ => return None,
                },
                _ => return None,
            }
        }
    }

    /// 类型树里有「含 borrow 的 record / variant」（别名展开后）。这种参数按引用传入，再转成借用序列化类型。
    fn refs_borrow_container(&self, ty: &Type) -> bool {
        match ty {
            Type::Named(r) => match self.contract.resolve_ref(r).map(|d| &d.kind) {
                Some(TypeDefKind::Alias(inner)) => self.refs_borrow_container(inner),
                Some(TypeDefKind::Record(_) | TypeDefKind::Variant(_)) => self.contains_borrow(ty),
                _ => false,
            },
            Type::List(t) | Type::Option(t) => self.refs_borrow_container(t),
            Type::Tuple(items) => items.iter().any(|t| self.refs_borrow_container(t)),
            Type::Result { ok, err } => ok.iter().chain(err).any(|t| self.refs_borrow_container(t)),
            _ => false,
        }
    }

    /// 按值传递的线路类型。`field_pos` 为真时套用 record 字段的 f32 / list<u8> 规则。
    fn owned_ty(&self, ty: &Type, field_pos: bool) -> (String, Option<&'static str>) {
        if field_pos {
            if let Some((ty, with)) = self.field_special(ty) {
                return (ty, Some(with));
            }
        }
        if !self.contains_borrow(ty) {
            return (self.rust_type(ty), None);
        }
        let ty = self.peel_alias(ty);
        match ty {
            Type::Borrow(r) => (
                format!("::zpf_sdk::contract::Borrowed<'a, {}>", pascal(r)),
                None,
            ),
            Type::List(inner) => (
                format!("::std::vec::Vec<{}>", self.owned_ty(inner, false).0),
                None,
            ),
            Type::Option(inner) => (
                format!("::std::option::Option<{}>", self.owned_ty(inner, false).0),
                None,
            ),
            Type::Tuple(items) => {
                let parts: Vec<String> = items.iter().map(|t| self.owned_ty(t, false).0).collect();
                let rendered = match parts.as_slice() {
                    [one] => format!("({one},)"),
                    many => format!("({})", many.join(", ")),
                };
                (rendered, None)
            }
            Type::Result { ok, err } => {
                let side = |t: &Option<Box<Type>>| match t {
                    Some(t) => self.owned_ty(t, false).0,
                    None => "()".into(),
                };
                (
                    format!("::zpf_codec::WitResult<{}, {}>", side(ok), side(err)),
                    None,
                )
            }
            Type::Named(_) => {
                unreachable!("含 borrow 的命名 record/variant 走引用参数，不应出现在按值线路类型里")
            }
            Type::Stream(_) => unreachable!("嵌套位置的 stream 已在校验阶段拒绝"),
            _ => unreachable!("类型含 borrow，但没有对应的按值线路类型"),
        }
    }

    /// 从 `&公共类型` 构造出的线路类型（命名 record/variant 里的 borrow 用它）。
    fn ref_ty(&self, ty: &Type, field_pos: bool) -> String {
        if field_pos {
            if let Some((ty, _)) = self.field_special(ty) {
                return ty;
            }
        }
        if !self.contains_borrow(ty) {
            return format!("&'a {}", self.value_ty(ty, field_pos));
        }
        let ty = self.peel_alias(ty);
        match ty {
            Type::Borrow(r) => format!("::zpf_sdk::contract::Borrowed<'a, {}>", pascal(r)),
            Type::Named(r) => format!("__Ser{}<'a>", pascal(&r.name)),
            Type::List(inner) => format!("::std::vec::Vec<{}>", self.ref_ty(inner, false)),
            Type::Option(inner) => {
                format!("::std::option::Option<{}>", self.ref_ty(inner, false))
            }
            Type::Tuple(items) => {
                let parts: Vec<String> = items.iter().map(|t| self.ref_ty(t, false)).collect();
                match parts.as_slice() {
                    [one] => format!("({one},)"),
                    many => format!("({})", many.join(", ")),
                }
            }
            Type::Result { ok, err } => {
                let side = |t: &Option<Box<Type>>| match t {
                    Some(t) => self.ref_ty(t, false),
                    None => "&'a ()".into(),
                };
                format!("::zpf_codec::WitResult<{}, {}>", side(ok), side(err))
            }
            Type::Stream(_) => unreachable!("嵌套位置的 stream 已在校验阶段拒绝"),
            _ => unreachable!("类型含 borrow，但没有对应的引用线路类型"),
        }
    }

    /// `place` 的类型是 `&公共类型`。返回构造线路值的表达式。
    fn ref_expr(&self, ty: &Type, place: &str, field_pos: bool, depth: usize) -> String {
        if field_pos {
            match ty {
                Type::F32 | Type::F64 => return format!("*({place})"),
                Type::List(inner) if **inner == Type::U8 => return format!("({place}).clone()"),
                _ => {}
            }
        }
        if !self.contains_borrow(ty) {
            return place.to_string();
        }
        let peeled = self.peel_alias(ty);
        match peeled {
            Type::Borrow(_) => format!("::zpf_sdk::contract::Borrowed({place})"),
            Type::Named(r) => {
                let Some(def) = self.contract.resolve_ref(r) else {
                    unreachable!("引用的类型在收集阶段已经确认存在");
                };
                let ser = format!("__Ser{}", pascal(&r.name));
                match &def.kind {
                    TypeDefKind::Record(fields) => {
                        let mut sorted: Vec<_> = fields.iter().collect();
                        sorted.sort_by(|a, b| {
                            (a.name.len(), a.name.as_bytes())
                                .cmp(&(b.name.len(), b.name.as_bytes()))
                        });
                        let inits: Vec<String> = sorted
                            .iter()
                            .map(|f| {
                                let field_place = format!("&({place}).{}", snake(&f.name));
                                let expr = self.ref_expr(&f.ty, &field_place, true, depth);
                                format!("{}: {expr}", snake(&f.name))
                            })
                            .collect();
                        format!("{ser} {{ {} }}", inits.join(", "))
                    }
                    TypeDefKind::Variant(cases) => {
                        let enum_name = pascal(&r.name);
                        let bind = format!("__p{depth}");
                        let arms: Vec<String> = cases
                            .iter()
                            .map(|c| match &c.ty {
                                None => format!(
                                    "{enum_name}::{} => {ser}::{}",
                                    pascal(&c.name),
                                    pascal(&c.name)
                                ),
                                Some(t) => {
                                    let expr = self.ref_expr(t, &bind, false, depth + 1);
                                    format!(
                                        "{enum_name}::{}({bind}) => {ser}::{}({expr})",
                                        pascal(&c.name),
                                        pascal(&c.name)
                                    )
                                }
                            })
                            .collect();
                        format!("match {place} {{ {} }}", arms.join(", "))
                    }
                    _ => unreachable!("含 borrow 的命名类型在这里只能是 record 或 variant"),
                }
            }
            Type::List(inner) => {
                let v = format!("__v{depth}");
                let expr = self.ref_expr(inner, &v, false, depth + 1);
                format!("({place}).iter().map(|{v}| {expr}).collect::<::std::vec::Vec<_>>()")
            }
            Type::Option(inner) => {
                let v = format!("__v{depth}");
                let expr = self.ref_expr(inner, &v, false, depth + 1);
                format!("({place}).as_ref().map(|{v}| {expr})")
            }
            Type::Tuple(items) => {
                let parts: Vec<String> = items
                    .iter()
                    .enumerate()
                    .map(|(i, t)| {
                        let item_place = format!("&({place}).{i}");
                        self.ref_expr(t, &item_place, false, depth)
                    })
                    .collect();
                match parts.as_slice() {
                    [one] => format!("({one},)"),
                    many => format!("({})", many.join(", ")),
                }
            }
            Type::Result { ok, err } => {
                let ok_bind = format!("__ok{depth}");
                let err_bind = format!("__err{depth}");
                let ok_expr = match ok {
                    Some(t) => self.ref_expr(t, &ok_bind, false, depth + 1),
                    None => ok_bind.clone(),
                };
                let err_expr = match err {
                    Some(t) => self.ref_expr(t, &err_bind, false, depth + 1),
                    None => err_bind.clone(),
                };
                format!(
                    "match {place} {{ ::zpf_codec::WitResult::Ok({ok_bind}) => ::zpf_codec::WitResult::Ok({ok_expr}), ::zpf_codec::WitResult::Err({err_bind}) => ::zpf_codec::WitResult::Err({err_expr}) }}"
                )
            }
            Type::Stream(_) => unreachable!("嵌套位置的 stream 已在校验阶段拒绝"),
            _ => unreachable!("类型含 borrow，但没有对应的引用构造表达式"),
        }
    }

    fn value_ty(&self, ty: &Type, field_pos: bool) -> String {
        if field_pos {
            if let Some((ty, _)) = self.field_special(ty) {
                return ty;
            }
        }
        self.rust_type(ty)
    }

    fn field_special(&self, ty: &Type) -> Option<(String, &'static str)> {
        match ty {
            Type::F32 => Some(("f32".into(), F32_WITH)),
            Type::F64 => Some(("f64".into(), F64_WITH)),
            Type::List(inner) if **inner == Type::U8 => {
                Some(("::std::vec::Vec<u8>".into(), BYTES_WITH))
            }
            _ => None,
        }
    }

    fn peel_alias<'a>(&'a self, ty: &'a Type) -> &'a Type {
        let mut current = ty;
        while let Type::Named(r) = current {
            match self.contract.resolve_ref(r).map(|d| &d.kind) {
                Some(TypeDefKind::Alias(inner)) => current = inner,
                _ => break,
            }
        }
        current
    }
}

enum FnTarget {
    Client,
    Resource,
}

fn rust_fn(f: &Function) -> String {
    match &f.kind {
        FuncKind::Free | FuncKind::Method(_) => snake(&f.name),
        FuncKind::Constructor(r) => escape(format!("{}_new", snake_raw(r))),
        FuncKind::Static(r) => escape(format!("{}_{}", snake_raw(r), snake_raw(&f.name))),
    }
}

fn kernel_method(f: &Function) -> String {
    match &f.kind {
        FuncKind::Free => f.name.clone(),
        FuncKind::Constructor(r) => format!("{r}.new"),
        FuncKind::Method(r) | FuncKind::Static(r) => format!("{r}.{}", f.name),
    }
}

fn args_struct_name(iface: &str, f: &Function) -> String {
    match &f.kind {
        FuncKind::Free => format!("__{}{}Args", pascal(iface), pascal(&f.name)),
        FuncKind::Constructor(r) => format!("__{}{}NewArgs", pascal(iface), pascal(r)),
        FuncKind::Static(r) => format!("__{}{}{}Args", pascal(iface), pascal(r), pascal(&f.name)),
        FuncKind::Method(r) => format!("__{}{}Args", pascal(r), pascal(&f.name)),
    }
}

fn ret_ty(shape: &CallShape) -> String {
    match shape {
        CallShape::Unary { ret } => format!("::zpf_sdk::Result<{ret}>"),
        CallShape::Open { elem } => {
            format!("::zpf_sdk::Result<::zpf_sdk::contract::TypedReceiver<{elem}>>")
        }
        CallShape::OpenResult { elem, err } => format!(
            "::zpf_sdk::Result<::std::result::Result<::zpf_sdk::contract::TypedReceiver<{elem}>, {err}>>"
        ),
        CallShape::ClientStream { input, ret } => {
            format!("::zpf_sdk::Result<::zpf_sdk::contract::ClientStream<{input}, {ret}>>")
        }
        CallShape::Duplex { input, elem } => format!(
            "::zpf_sdk::Result<(::zpf_sdk::contract::TypedSender<{input}>, ::zpf_sdk::contract::TypedReceiver<{elem}>)>"
        ),
        CallShape::DuplexResult { input, elem, err } => format!(
            "::zpf_sdk::Result<(::zpf_sdk::contract::TypedSender<{input}>, ::zpf_sdk::contract::PendingReceiver<{elem}, {err}>)>"
        ),
    }
}

fn trait_ret(shape: &CallShape) -> String {
    match shape {
        CallShape::Unary { ret } | CallShape::ClientStream { ret, .. } => {
            format!("::zpf_sdk::Result<{ret}>")
        }
        CallShape::Open { .. } | CallShape::Duplex { .. } => "::zpf_sdk::Result<()>".into(),
        CallShape::OpenResult { err, .. } | CallShape::DuplexResult { err, .. } => {
            format!("::zpf_sdk::Result<::std::result::Result<(), {err}>>")
        }
    }
}

fn call_extra(shape: &CallShape) -> Option<&'static str> {
    match shape {
        CallShape::DuplexResult { .. } => Some(
            "返回值是 `result<stream<T>, E>` 的双向流：先拿到输入发送端，再调用 `PendingReceiver::ready` 读取首帧，避免双方互相等待。",
        ),
        _ => None,
    }
}

fn trait_extra(shape: &CallShape) -> Option<&'static str> {
    match shape {
        CallShape::OpenResult { .. } | CallShape::DuplexResult { .. } => Some(
            "第一次 `send` 前由框架补发首帧 `{\"ok\": null}`；尚未发送就返回 `Ok(Err(e))` 时框架发 `{\"err\": e}`。",
        ),
        _ => None,
    }
}
