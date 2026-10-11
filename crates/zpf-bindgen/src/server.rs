//! 服务端 trait、`serve_xxx` 与分发。
//!
//! 对象表、本地对象登记与回滚、入站解码、流的首帧和最后一帧都走 `zpf_sdk::contract`，
//! 不在生成代码里再写一套协议。`Side::Client` 不经过这里。

use zpf_contract::{FuncKind, Function, Type};

use crate::client::{args_struct_name, trait_extra, CallShape, PreparedFn};
use crate::emit::{Cx, Gen, TYPES_INTERFACE};
use crate::naming::{escape, pascal, snake, snake_raw};
use crate::writer::Writer;
use crate::{BindgenError, Side};

const SERDE_CRATE: &str = "#[serde(crate = \"::zpf_codec::serde\")]";

struct Bound<'a> {
    iface: &'a str,
    func: &'a Function,
    prep: PreparedFn,
}

impl Gen<'_> {
    /// 生成接口 trait、`serve_xxx`、`XxxServer`、`dispatch` 与 `dispatch_stream`。
    /// `types` 接口只含共享类型，不生成服务端。
    pub(crate) fn emit_server(&self, out: &mut Writer, cx: &Cx<'_>) -> Result<(), BindgenError> {
        if cx.iface.name == TYPES_INTERFACE {
            return Ok(());
        }
        if self.side == Side::Server {
            self.emit_server_resources(out, cx)?;
        }
        self.emit_server_items(out, cx)
    }

    fn emit_server_items(&self, out: &mut Writer, cx: &Cx<'_>) -> Result<(), BindgenError> {
        let iface = cx.iface;
        let trait_name = pascal(&iface.name);
        let server = format!("{trait_name}Server");
        let serve = escape(format!("serve_{}", snake_raw(&iface.name)));

        let mut interface: Vec<Bound<'_>> = Vec::new();
        let mut methods: Vec<(&str, Vec<Bound<'_>>)> = Vec::new();
        for resource in &iface.resources {
            methods.push((resource.as_str(), Vec::new()));
        }
        for f in &iface.functions {
            let prep = self.prepare_fn(cx, f)?;
            let bound = Bound {
                iface: iface.name.as_str(),
                func: f,
                prep,
            };
            match &f.kind {
                FuncKind::Method(resource) => {
                    if let Some((_, list)) = methods.iter_mut().find(|(name, _)| *name == resource)
                    {
                        list.push(bound);
                    }
                }
                FuncKind::Free | FuncKind::Constructor(_) | FuncKind::Static(_) => {
                    interface.push(bound);
                }
            }
        }

        out.sep();
        for f in interface
            .iter()
            .chain(methods.iter().flat_map(|(_, list)| list))
        {
            self.emit_in_struct(out, &cx.iface.name, f.func);
            out.sep();
        }

        out.line(format!("/// 接口 `{}` 的服务端。", iface.name));
        out.line("#[::zpf_sdk::async_trait]");
        out.open(format!(
            "pub trait {trait_name}: ::std::marker::Send + ::std::marker::Sync + 'static {{"
        ));
        for bound in &interface {
            self.emit_docs(out, bound.func, trait_extra(&bound.prep.shape));
            out.line(format!("{};", self.trait_sig(bound.func, &bound.prep)));
        }
        out.close("}");

        out.sep();
        out.line(format!(
            "/// `{trait_name}` 的服务端对象。持有实现、宿主上下文，以及 token 从 1 递增的对象表。"
        ));
        out.open(format!("pub struct {server}<T> {{"));
        out.line("ctx: ::zpf_sdk::HostContext,");
        out.line("imp: T,");
        out.line("objects: ::zpf_sdk::contract::ObjectTable,");
        out.close("}");

        out.sep();
        out.line(format!(
            "/// 用 `imp` 提供接口 `{trait_name}`。返回值里的本地对象在应答编码时登记进对象表。"
        ));
        out.open(format!(
            "pub fn {serve}<T: {trait_name}>(ctx: &::zpf_sdk::HostContext, imp: T) -> {server}<T> {{"
        ));
        out.open(format!("{server} {{"));
        out.line("ctx: ctx.clone(),");
        out.line("imp,");
        out.line("objects: ::zpf_sdk::contract::ObjectTable::new(ctx),");
        out.close("}");
        out.close("}");

        out.sep();
        out.open(format!("impl<T: {trait_name}> {server}<T> {{"));
        self.emit_dispatch(out, &interface, &methods)?;
        out.sep();
        self.emit_dispatch_stream(out, &interface, &methods)?;
        if !iface.resources.is_empty() {
            out.sep();
            self.emit_release_object(out, cx);
        }
        out.close("}");
        Ok(())
    }

    /// 入站参数：按值反序列化。`borrow` 收到拥有的远端代理，与客户端的 `Borrowed` 不是同一个结构体。
    fn emit_in_struct(&self, out: &mut Writer, iface: &str, f: &Function) {
        let name = dec_args_name(iface, f);
        let mut params: Vec<&zpf_contract::Param> = f
            .params
            .iter()
            .filter(|p| !matches!(p.ty, Type::Stream(_)))
            .collect();
        out.line("#[derive(Debug, __serde::Deserialize)]");
        out.line(SERDE_CRATE);
        if params.is_empty() {
            out.line(format!("struct {name} {{}}"));
            return;
        }
        params.sort_by(|a, b| {
            (a.name.len(), a.name.as_bytes()).cmp(&(b.name.len(), b.name.as_bytes()))
        });
        out.open(format!("struct {name} {{"));
        for p in params {
            let (field_ty, _) = self.field_type(&p.ty);
            out.line(format!("#[serde({})]", self.in_attr(&p.name, &p.ty)));
            out.line(format!("{}: {field_ty},", snake(&p.name)));
        }
        out.close("}");
    }

    fn in_attr(&self, wit: &str, ty: &Type) -> String {
        let (field_ty, with) = self.field_type(ty);
        let mut attr = format!("rename = \"{wit}\"");
        if let Some(with) = with {
            attr.push_str(&format!(", with = \"{with}\""));
        }
        if self.is_option(ty) && !field_ty.starts_with('&') {
            attr.push_str(", default");
        }
        attr
    }

    fn emit_dispatch(
        &self,
        out: &mut Writer,
        interface: &[Bound<'_>],
        methods: &[(&str, Vec<Bound<'_>>)],
    ) -> Result<(), BindgenError> {
        let unary: Vec<&Bound<'_>> = interface.iter().filter(|b| is_unary(&b.prep)).collect();
        let mutable = needs_decode(&unary, methods, false);
        out.line("/// 分发一元调用，包括 `$release`。");
        out.open(format!(
            "pub async fn dispatch(&self, {mutable}call: ::zpf_sdk::Call) -> ::zpf_sdk::Result<::zpf_sdk::Reply> {{"
        ));
        self.emit_release_arm(out, !methods.is_empty());
        out.line("let method = call.method.clone();");
        out.open("if call.object_id == 0 {");
        self.emit_name_match(out, &unary, "self.imp", false);
        out.close("}");
        out.open("else {");
        self.emit_object_match(out, methods, false);
        out.close("}");
        out.close("}");
        Ok(())
    }

    fn emit_dispatch_stream(
        &self,
        out: &mut Writer,
        interface: &[Bound<'_>],
        methods: &[(&str, Vec<Bound<'_>>)],
    ) -> Result<(), BindgenError> {
        let streams: Vec<&Bound<'_>> = interface.iter().filter(|b| !is_unary(&b.prep)).collect();
        let mutable = needs_decode(&streams, methods, true);
        out.line("/// 分发流打开请求。返回 `Ok` 后由 SDK 补发 `End`。");
        out.open(format!(
            "pub async fn dispatch_stream(&self, {mutable}call: ::zpf_sdk::Call, end: ::zpf_sdk::StreamEnd) -> ::zpf_sdk::Result<()> {{"
        ));
        out.line("let method = call.method.clone();");
        out.line("let ::zpf_sdk::StreamEnd { tx, rx } = end;");
        out.open("if call.object_id == 0 {");
        self.emit_name_match(out, &streams, "self.imp", true);
        out.close("}");
        out.open("else {");
        self.emit_object_match(out, methods, true);
        out.close("}");
        out.close("}");
        Ok(())
    }

    /// `$release` 且 `object_id != 0`：移出对象表并调用 `on_release`。不存在的 token 忽略并记 debug。
    fn emit_release_arm(&self, out: &mut Writer, has_resources: bool) {
        out.open("if call.method == \"$release\" && call.object_id != 0 {");
        out.open("match self.objects.remove(call.object_id) {");
        out.open("::std::option::Option::Some(obj) => {");
        if has_resources {
            out.line("self.release_object(obj).await;");
        } else {
            out.line("::std::mem::drop(obj);");
        }
        out.close("}");
        out.open("::std::option::Option::None => {");
        out.line(
            "self.ctx.log(::zpf_sdk::LogLevel::Debug, &format!(\"忽略不存在的对象释放：{}\", call.object_id));",
        );
        out.close("}");
        out.close("}");
        out.line("return ::zpf_sdk::contract::reply(&());");
        out.close("}");
    }

    fn emit_release_object(&self, out: &mut Writer, cx: &Cx<'_>) {
        out.line("/// 按资源名还原对象并调用 `on_release`。锁已经放开，这里只持有克隆出的 `Arc`。");
        out.open("async fn release_object(&self, obj: ::zpf_sdk::contract::LocalObject) {");
        out.open("match obj.resource() {");
        for resource in &cx.iface.resources {
            let trait_name = format!("{}Resource", pascal(resource));
            out.open(format!("\"{resource}\" => {{"));
            out.open(format!(
                "if let ::std::option::Option::Some(obj) = obj.downcast::<dyn {trait_name}>() {{"
            ));
            out.line("obj.on_release().await;");
            out.close("}");
            out.close("}");
        }
        out.line("_ => {}");
        out.close("}");
        out.close("}");
    }

    fn emit_name_match(&self, out: &mut Writer, fns: &[&Bound<'_>], recv: &str, stream: bool) {
        out.open("match method.as_str() {");
        for bound in fns {
            out.open(format!("\"{}\" => {{", bound.prep.kernel));
            if stream {
                self.emit_stream_body(out, bound, recv);
            } else {
                self.emit_unary_body(out, bound, recv);
            }
            out.close("}");
        }
        if stream {
            out.open("other => {");
            out.line("::std::mem::drop(tx);");
            out.line("::std::mem::drop(rx);");
            out.line(
                "::zpf_sdk::Result::Err(::zpf_sdk::Error::invalid_argument(format!(\"方法不存在: {other}\")))",
            );
            out.close("}");
        } else {
            out.line(
                "other => ::zpf_sdk::Result::Err(::zpf_sdk::Error::invalid_argument(format!(\"方法不存在: {other}\"))),",
            );
        }
        out.close("}");
    }

    fn emit_object_match(
        &self,
        out: &mut Writer,
        methods: &[(&str, Vec<Bound<'_>>)],
        stream: bool,
    ) {
        let any = methods
            .iter()
            .any(|(_, list)| list.iter().any(|b| is_unary(&b.prep) != stream));
        out.line("let obj = self.objects.get(call.object_id).ok_or_else(|| ::zpf_sdk::Error::invalid_argument(\"对象不存在\"))?;");
        if !any {
            out.line("::std::mem::drop(obj);");
            if stream {
                out.line("::std::mem::drop(tx);");
                out.line("::std::mem::drop(rx);");
            }
            out.line(
                "::zpf_sdk::Result::Err(::zpf_sdk::Error::invalid_argument(format!(\"方法不存在: {method}\")))",
            );
            return;
        }
        // `resource()` 返回 `'static`，先取出来，臂里才能再 `downcast`（克隆 Arc，不持有表锁）。
        out.line("let resource = obj.resource();");
        out.open("match (resource, method.as_str()) {");
        for (resource, list) in methods {
            let trait_name = format!("{}Resource", pascal(resource));
            for bound in list.iter().filter(|b| is_unary(&b.prep) != stream) {
                out.open(format!("(\"{resource}\", \"{}\") => {{", bound.prep.kernel));
                out.line(format!(
                    "let obj = obj.downcast::<dyn {trait_name}>().ok_or_else(|| ::zpf_sdk::Error::invalid_argument(\"对象不存在\"))?;"
                ));
                if stream {
                    self.emit_stream_body(out, bound, "obj");
                } else {
                    self.emit_unary_body(out, bound, "obj");
                }
                out.close("}");
            }
        }
        if stream {
            out.open("_ => {");
            out.line("::std::mem::drop(tx);");
            out.line("::std::mem::drop(rx);");
            out.line(
                "::zpf_sdk::Result::Err(::zpf_sdk::Error::invalid_argument(format!(\"方法不存在: {method}\")))",
            );
            out.close("}");
        } else {
            out.line(
                "_ => ::zpf_sdk::Result::Err(::zpf_sdk::Error::invalid_argument(format!(\"方法不存在: {method}\"))),",
            );
        }
        out.close("}");
    }

    fn emit_unary_body(&self, out: &mut Writer, bound: &Bound<'_>, recv: &str) {
        self.emit_decode(out, bound);
        let call = self.invoke(bound, recv, &[]);
        out.line(format!("let __value = {call}.await?;"));
        out.line("::zpf_sdk::contract::reply_with(&__value, &self.objects)");
    }

    fn emit_stream_body(&self, out: &mut Writer, bound: &Bound<'_>, recv: &str) {
        self.emit_decode(out, bound);
        let method = &bound.prep.kernel;
        match &bound.prep.shape {
            CallShape::Open { .. } => {
                out.line("::std::mem::drop(rx);");
                out.line(format!(
                    "let out = ::zpf_sdk::contract::TypedSender::new(tx, \"{method}\");"
                ));
                out.line(format!("{}.await", self.invoke(bound, recv, &["out"])));
            }
            CallShape::OpenResult { elem, err, .. } => {
                out.line("::std::mem::drop(rx);");
                out.line(format!(
                    "let (out, __finisher) = ::zpf_sdk::contract::result_stream::<{elem}, {err}>(tx, \"{method}\");"
                ));
                out.line(format!(
                    "let __outcome = {}.await;",
                    self.invoke(bound, recv, &["out"])
                ));
                out.line("__finisher.finish(__outcome).await");
            }
            CallShape::ClientStream { .. } => {
                out.line(format!(
                    "let input = ::zpf_sdk::contract::TypedReceiver::new(rx, \"{method}\");"
                ));
                out.line(format!(
                    "let __outcome = {}.await;",
                    self.invoke(bound, recv, &["input"])
                ));
                out.line(format!(
                    "::zpf_sdk::contract::finish_with_value(&tx, \"{method}\", __outcome).await"
                ));
            }
            CallShape::Duplex { .. } => {
                out.line(format!(
                    "let input = ::zpf_sdk::contract::TypedReceiver::new(rx, \"{method}\");"
                ));
                out.line(format!(
                    "let out = ::zpf_sdk::contract::TypedSender::new(tx, \"{method}\");"
                ));
                out.line(format!(
                    "{}.await",
                    self.invoke(bound, recv, &["input", "out"])
                ));
            }
            CallShape::DuplexResult { elem, err, .. } => {
                out.line(format!(
                    "let input = ::zpf_sdk::contract::TypedReceiver::new(rx, \"{method}\");"
                ));
                out.line(format!(
                    "let (out, __finisher) = ::zpf_sdk::contract::result_stream::<{elem}, {err}>(tx, \"{method}\");"
                ));
                out.line(format!(
                    "let __outcome = {}.await;",
                    self.invoke(bound, recv, &["input", "out"])
                ));
                out.line("__finisher.finish(__outcome).await");
            }
            CallShape::Unary { .. } => {
                unreachable!("一元调用不会进入 dispatch_stream");
            }
        }
    }

    fn emit_decode(&self, out: &mut Writer, bound: &Bound<'_>) {
        let name = dec_args_name(bound.iface, bound.func);
        let used = bound
            .func
            .params
            .iter()
            .any(|p| !matches!(p.ty, Type::Stream(_)));
        let binding = if used { "args" } else { "_args" };
        out.line(format!(
            "let {binding}: {name} = ::zpf_sdk::contract::decode_args(&self.ctx, &mut call)?;"
        ));
    }

    /// `extra` 是流端点，接在非流参数后面，顺序与 trait 方法一致。
    fn invoke(&self, bound: &Bound<'_>, recv: &str, extra: &[&str]) -> String {
        let mut args: Vec<String> = bound
            .func
            .params
            .iter()
            .filter(|p| !matches!(p.ty, Type::Stream(_)))
            .map(|p| format!("args.{}", snake(&p.name)))
            .collect();
        args.extend(extra.iter().map(|s| (*s).to_string()));
        format!("{recv}.{}({})", bound.prep.rust_name, args.join(", "))
    }
}

fn is_unary(prep: &PreparedFn) -> bool {
    matches!(prep.shape, CallShape::Unary { .. })
}

/// 这一侧至少有一个函数要 `decode_args` 时，`call` 才需要 `mut`。
fn needs_decode(
    fns: &[&Bound<'_>],
    methods: &[(&str, Vec<Bound<'_>>)],
    stream: bool,
) -> &'static str {
    let objects = methods
        .iter()
        .any(|(_, list)| list.iter().any(|b| is_unary(&b.prep) != stream));
    if fns.is_empty() && !objects {
        ""
    } else {
        "mut "
    }
}

fn dec_args_name(iface: &str, f: &Function) -> String {
    let base = args_struct_name(iface, f);
    format!("__Dec{}", base.trim_start_matches('_'))
}
