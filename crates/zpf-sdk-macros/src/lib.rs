//! zpf-sdk 的过程宏。通常不直接依赖本 crate：`zpf-sdk` 已经重新导出了 [`zpf_plugin`]，
//! 用 `use zpf_sdk::prelude::*;` 或 `zpf_sdk::zpf_plugin` 即可。

mod expand;

use proc_macro::TokenStream;

/// 把 `impl Plugin for X` 变成一个可以被内核加载的 zpf 插件。
///
/// 标注在 `impl Plugin for X { ... }` 上，原样保留这段 `impl`，并在同一作用域额外生成两项：
///
/// 1. 静态插件描述（清单文本加入口），供静态链接的内核直接引用：
///
///    ```ignore
///    pub static PLUGIN: ::zpf_sdk::StaticPlugin = ::zpf_sdk::static_plugin::<X>(
///        ::core::include_str!(::core::concat!(::core::env!("CARGO_MANIFEST_DIR"), "/", "zpf.toml")),
///    );
///    ```
///
/// 2. 动态库入口符号（**仅在 `zpf_export` 特性开启时生成**），供 `dlopen` 加载：
///
///    ```ignore
///    #[cfg(feature = "zpf_export")]
///    #[no_mangle]
///    pub unsafe extern "C" fn zpf_plugin_entry_v1(out: *mut ::zpf_sdk::abi::ZPluginEntry) -> u32 {
///        unsafe { ::zpf_sdk::entry_v1::<X>(out) }
///    }
///    ```
///
/// # 用法
///
/// ```ignore
/// use zpf_sdk::prelude::*;
///
/// struct Echo;
///
/// #[zpf_plugin]
/// #[async_trait::async_trait]
/// impl Plugin for Echo {
///     async fn init(_ctx: &HostContext) -> Result<Self> { Ok(Echo) }
///     async fn invoke(&self, call: Call) -> Result<Reply> {
///         Ok(Reply::new(call.payload, call.codec))
///     }
/// }
/// ```
///
/// `#[zpf_plugin]` 与 `#[async_trait]` 的先后顺序都可以。
/// 路径写法 `impl ::zpf_sdk::Plugin for X`、`impl zpf_sdk::prelude::Plugin for X` 同样支持：
/// 判断依据只是“这是一个 trait impl，且 trait 路径的最后一段是 `Plugin`”。
///
/// # 参数
///
/// - `manifest = "路径"`（可选）：插件清单 `zpf.toml` 的位置，**相对于使用宏的 crate 的 `CARGO_MANIFEST_DIR`**，
///   默认 `"zpf.toml"`。路径必须是非空的相对路径（不能以 `/` 开头），清单在编译期用 `include_str!` 嵌入；
///   文件不存在时编译失败，错误指向这个字符串字面量。
///
///   ```ignore
///   #[zpf_plugin(manifest = "plugin/zpf.toml")]
///   impl Plugin for Echo { /* ... */ }
///   ```
///
/// # `zpf_export` 特性约定
///
/// - **使用宏的 crate 必须在自己的 `Cargo.toml` 里声明该特性**，否则生成代码里的
///   `cfg(feature = "zpf_export")` 会触发 `unexpected_cfgs` 告警：
///
///   ```toml
///   [features]
///   zpf_export = []
///   ```
///
/// - 该特性默认关闭。**静态链接多个插件时不要开**：每个插件都导出同名的 `zpf_plugin_entry_v1` 会造成符号冲突，
///   而 `PLUGIN` 是各 crate 自己命名空间里的静态项，互不影响。
/// - 构建动态库（`crate-type = ["cdylib"]`）时用 `--features zpf_export` 打开，库里才会有内核 `dlsym` 要找的入口符号。
///
/// # 限制
///
/// - **一个 crate（同一模块）里只能使用一次**：生成的 `PLUGIN` 与 `zpf_plugin_entry_v1` 重名，第二次使用会编译失败。
///   同一个 crate 里的不同模块可以各用一次 `PLUGIN` 不冲突，但同时开 `zpf_export` 时导出符号仍会重复，所以一个 crate 只放一个插件。
/// - 不支持带泛型的 `impl`（`impl<T> Plugin for X<T>`）：入口函数需要具体类型。
/// - 生成的 `#[no_mangle]` 写法适用于 edition 2018/2021；edition 2024 起该属性必须写成 `#[unsafe(no_mangle)]`，
///   目前工作区使用 edition 2021。
/// - 生成代码包含 `unsafe extern "C"` 与 `no_mangle`，使用了 `#![forbid(unsafe_code)]` 的 crate 无法使用本宏。
///
/// # 编译错误
///
/// 标注在非 `impl Plugin for X` 的项上（结构体、函数、固有 `impl`、其它 trait 的 `impl`），
/// 或参数未知、格式不对时，编译器会给出中文错误并指向出问题的位置。
#[proc_macro_attribute]
pub fn zpf_plugin(args: TokenStream, item: TokenStream) -> TokenStream {
    expand::expand(args.into(), item.into()).into()
}
