//! `#[zpf_plugin]` 的展开逻辑。
//!
//! 与 `proc_macro` 的类型解耦（只用 `proc_macro2`），这样可以直接在单元测试里调用。

use proc_macro2::TokenStream;
use quote::{quote, quote_spanned};
use syn::spanned::Spanned;
use syn::{Item, ItemImpl, LitStr};

/// 默认的清单路径。
const DEFAULT_MANIFEST: &str = "zpf.toml";

/// 属性参数。
struct Args {
    /// `manifest = "..."`；`None` 表示用默认路径。
    manifest: Option<LitStr>,
}

/// 展开入口：成功时返回“原 impl + 生成项”；失败时返回“原项 + `compile_error!`”，
/// 保留原项是为了避免因为 impl 消失而产生一连串无关的后续错误。
pub(crate) fn expand(args: TokenStream, item: TokenStream) -> TokenStream {
    match try_expand(args, item.clone()) {
        Ok(tokens) => tokens,
        Err(err) => {
            let err = err.to_compile_error();
            quote! { #item #err }
        }
    }
}

fn try_expand(args: TokenStream, item: TokenStream) -> syn::Result<TokenStream> {
    let args = parse_args(args)?;
    let item: Item = syn::parse2(item)?;
    let Item::Impl(imp) = item else {
        return Err(syn::Error::new(
            item_span(&item),
            "`#[zpf_plugin]` 只能标注在 `impl Plugin for 类型` 上，不能标注在其它项上",
        ));
    };
    check_plugin_impl(&imp)?;
    Ok(generate(&imp, &args))
}

/// 取一个项最能说明问题的位置（稳定版 Rust 上 `span()` 只会落在项的第一个记号上）。
fn item_span(item: &Item) -> proc_macro2::Span {
    item.span()
}

fn parse_args(args: TokenStream) -> syn::Result<Args> {
    let mut manifest: Option<LitStr> = None;
    let parser = syn::meta::parser(|meta| {
        if !meta.path.is_ident("manifest") {
            return Err(meta.error(
                "未知的属性参数；`#[zpf_plugin]` 只支持 `manifest = \"相对 CARGO_MANIFEST_DIR 的路径\"`",
            ));
        }
        if manifest.is_some() {
            return Err(meta.error("`manifest` 参数重复"));
        }
        let name_span = meta.path.span();
        let value = meta.value().map_err(|_| {
            syn::Error::new(
                name_span,
                "`manifest` 参数的格式应为 `manifest = \"zpf.toml\"`",
            )
        })?;
        let lit: LitStr = value.parse().map_err(|e: syn::Error| {
            syn::Error::new(
                e.span(),
                "`manifest` 的值必须是字符串字面量，例如 `manifest = \"zpf.toml\"`",
            )
        })?;
        validate_manifest_path(&lit)?;
        manifest = Some(lit);
        Ok(())
    });
    syn::parse::Parser::parse2(parser, args)?;
    Ok(Args { manifest })
}

/// 清单路径必须是非空的相对路径：它会被拼在 `CARGO_MANIFEST_DIR` 后面。
fn validate_manifest_path(lit: &LitStr) -> syn::Result<()> {
    let path = lit.value();
    if path.trim().is_empty() {
        return Err(syn::Error::new(lit.span(), "`manifest` 路径不能为空"));
    }
    if path.starts_with('/') || path.starts_with('\\') || std::path::Path::new(&path).is_absolute()
    {
        return Err(syn::Error::new(
            lit.span(),
            "`manifest` 必须是相对于 `CARGO_MANIFEST_DIR` 的相对路径，不能是绝对路径",
        ));
    }
    Ok(())
}

/// 判断是不是 `impl Plugin for X`：只看 `trait_` 存在且最后一段是 `Plugin`。
fn check_plugin_impl(imp: &ItemImpl) -> syn::Result<()> {
    let Some((bang, path, _)) = &imp.trait_ else {
        return Err(syn::Error::new(
            imp.impl_token.span,
            "`#[zpf_plugin]` 只能标注在 `impl Plugin for 类型` 上，这是一个固有 `impl`（没有 trait）",
        ));
    };
    let last = path.segments.last().expect("trait 路径至少有一段");
    if last.ident != "Plugin" {
        return Err(syn::Error::new(
            path.span(),
            format!(
                "`#[zpf_plugin]` 只能标注在 `impl Plugin for 类型` 上，这里实现的 trait 是 `{}`",
                last.ident
            ),
        ));
    }
    if let Some(bang) = bang {
        return Err(syn::Error::new(
            bang.span(),
            "`#[zpf_plugin]` 不支持否定 impl（`impl !Plugin for ...`）",
        ));
    }
    if !imp.generics.params.is_empty() || imp.generics.where_clause.is_some() {
        return Err(syn::Error::new(
            imp.generics.span(),
            "`#[zpf_plugin]` 不支持带泛型参数或 where 子句的 `impl`：入口函数需要一个具体的插件类型",
        ));
    }
    Ok(())
}

fn generate(imp: &ItemImpl, args: &Args) -> TokenStream {
    let self_ty = &imp.self_ty;
    // 清单路径的位置：用户写了字面量就用它的 span，include_str! 找不到文件时错误会指向它
    let (manifest, manifest_span) = match &args.manifest {
        Some(lit) => (lit.clone(), lit.span()),
        None => (
            LitStr::new(DEFAULT_MANIFEST, proc_macro2::Span::call_site()),
            proc_macro2::Span::call_site(),
        ),
    };
    let include = quote_spanned! { manifest_span =>
        ::core::include_str!(::core::concat!(::core::env!("CARGO_MANIFEST_DIR"), "/", #manifest))
    };
    quote! {
        #imp

        /// 由 `#[zpf_plugin]` 生成：本插件的静态描述（清单文本加入口）。
        pub static PLUGIN: ::zpf_sdk::StaticPlugin = ::zpf_sdk::static_plugin::<#self_ty>(#include);

        /// 由 `#[zpf_plugin]` 生成：动态库入口，仅在 `zpf_export` 特性开启时导出。
        #[cfg(feature = "zpf_export")]
        #[no_mangle]
        pub unsafe extern "C" fn zpf_plugin_entry_v1(out: *mut ::zpf_sdk::abi::ZPluginEntry) -> u32 {
            // SAFETY: 调用约定与 `entry_v1` 一致，`out` 的有效性由加载方保证
            unsafe { ::zpf_sdk::entry_v1::<#self_ty>(out) }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(args: &str, item: &str) -> Result<String, String> {
        try_expand(args.parse().unwrap(), item.parse().unwrap())
            .map(|t| t.to_string())
            .map_err(|e| e.to_string())
    }

    #[test]
    fn 默认清单路径是_zpf_toml() {
        let out = run("", "impl Plugin for Echo {}").unwrap();
        assert!(out.contains("\"zpf.toml\""), "{out}");
        assert!(out.contains("static_plugin :: < Echo >"), "{out}");
        assert!(out.contains("entry_v1 :: < Echo >"), "{out}");
    }

    #[test]
    fn 自定义清单路径() {
        let out = run("manifest = \"sub/dir/zpf.toml\"", "impl Plugin for Echo {}").unwrap();
        assert!(out.contains("\"sub/dir/zpf.toml\""), "{out}");
        assert!(!out.contains("\"zpf.toml\""), "{out}");
    }

    #[test]
    fn 支持各种_plugin_路径写法() {
        for path in [
            "Plugin",
            "::zpf_sdk::Plugin",
            "zpf_sdk::prelude::Plugin",
            "crate::Plugin",
        ] {
            run("", &format!("impl {path} for Echo {{}}"))
                .unwrap_or_else(|e| panic!("{path}: {e}"));
        }
    }

    #[test]
    fn 带模块路径的自身类型原样使用() {
        let out = run("", "impl Plugin for crate::a::Echo {}").unwrap();
        assert!(
            out.contains("static_plugin :: < crate :: a :: Echo >"),
            "{out}"
        );
    }

    #[test]
    fn 原_impl_原样保留() {
        let out = run("", "impl Plugin for Echo { fn marker() {} }").unwrap();
        assert!(
            out.starts_with("impl Plugin for Echo { fn marker () { } }"),
            "{out}"
        );
    }

    #[test]
    fn 拒绝非_impl_项() {
        assert!(run("", "struct Echo;")
            .unwrap_err()
            .contains("只能标注在 `impl Plugin for"));
        assert!(run("", "fn f() {}").unwrap_err().contains("只能标注在"));
    }

    #[test]
    fn 拒绝固有_impl() {
        assert!(run("", "impl Echo {}").unwrap_err().contains("固有 `impl`"));
    }

    #[test]
    fn 拒绝其它_trait() {
        let err = run("", "impl Drop for Echo { fn drop(&mut self) {} }").unwrap_err();
        assert!(err.contains("`Drop`"), "{err}");
    }

    #[test]
    fn 拒绝否定_impl_与泛型() {
        // 否定 impl 的语法 syn 能解析；先检查 trait 名再检查否定
        assert!(run("", "impl !Plugin for Echo {}")
            .unwrap_err()
            .contains("否定"));
        assert!(run("", "impl<T> Plugin for Echo<T> {}")
            .unwrap_err()
            .contains("泛型"));
    }

    #[test]
    fn 参数错误() {
        assert!(run("unknown = \"x\"", "impl Plugin for E {}")
            .unwrap_err()
            .contains("未知的属性参数"));
        assert!(run("manifest", "impl Plugin for E {}")
            .unwrap_err()
            .contains("格式应为"));
        assert!(run("manifest = 1", "impl Plugin for E {}")
            .unwrap_err()
            .contains("字符串字面量"));
        assert!(run("manifest = \"\"", "impl Plugin for E {}")
            .unwrap_err()
            .contains("不能为空"));
        assert!(run("manifest = \"/abs/zpf.toml\"", "impl Plugin for E {}")
            .unwrap_err()
            .contains("相对路径"));
        assert!(
            run("manifest = \"a\", manifest = \"b\"", "impl Plugin for E {}")
                .unwrap_err()
                .contains("重复")
        );
    }
}
