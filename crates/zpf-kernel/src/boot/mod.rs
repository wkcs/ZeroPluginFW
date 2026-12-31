//! 引导：把静态链接与动态加载（dlopen）的插件变成内核的 [`PluginSpec`]。
//!
//! 与 [`crate::native`] 一样，C ABI 类型只出现在本模块和 `native` 里，内核核心不依赖 `zpf_abi`。
//!
//! - [`dynamic`]：[`DynamicFactory`]（`dlopen` 装入）与产物路径的安全检查 [`artifact_path`]；
//! - [`Boot`]：从应用配置启动内核（见 `launch.rs` 的模块文档，其中写明了失败语义）；
//! - 本文件：[`PluginSpec::static_native`] 与 [`HOST_TARGET`]。

use std::sync::Arc;

mod deferred;
pub mod dynamic;
pub mod factory;
pub(crate) mod launch;

pub use deferred::DeferredLoaderFactory;
pub use dynamic::{artifact_path, DynamicFactory};
pub use launch::{Boot, BootError};

use zpf_abi::{check_entry, StaticPlugin, ZPluginEntry};

use crate::error::{ErrorCode, Result, ZpfError};
use crate::kernel::PluginSpec;
use crate::manifest::{LoaderKind, Manifest};
use crate::native::NativeFactory;

/// 宿主的目标三元组（编译 `zpf-kernel` 时的 `TARGET`，由 `build.rs` 通过 `ZPF_HOST_TARGET` 传入）。
///
/// 动态插件清单的 `[runtime.native.targets]` 以它为键选出要装入的动态库。
pub const HOST_TARGET: &str = env!("ZPF_HOST_TARGET");

/// 静态插件的清单没有文件名，错误信息里用这个占位。
const STATIC_MANIFEST_FILE: &str = "<静态插件清单>";

impl PluginSpec {
    /// 由静态链接的插件（`#[zpf_plugin]` 生成的 `PLUGIN`）构造 [`PluginSpec`]。
    ///
    /// - 解析并校验 `plugin.manifest`，失败时返回 `InvalidArgument`，消息里带文件占位名与字段路径；
    /// - 清单的 `loader` 必须是 `native`（静态插件带着代码，其他加载器没有意义）；
    /// - 用 `check_entry` 做 ABI 版本协商，不兼容返回 `Incompatible`；
    /// - 静态插件的代码就在可执行文件里，不需要 `keepalive`。
    ///
    /// `ZPluginEntry` 没有实现 `Clone`，这里按字段复制：它只含整数和一个函数指针。
    pub fn static_native(plugin: &'static StaticPlugin) -> Result<PluginSpec> {
        let manifest = Manifest::parse(plugin.manifest, STATIC_MANIFEST_FILE)
            .map_err(|e| ZpfError::new(ErrorCode::InvalidArgument, e.to_string()))?;
        if manifest.runtime.loader != LoaderKind::Native {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                format!(
                    "{STATIC_MANIFEST_FILE}: 字段 `runtime.loader`: 静态插件 {} 的加载器必须是 native，实际是 {}",
                    manifest.plugin.name,
                    manifest.runtime.loader.as_str()
                ),
            ));
        }
        check_entry(&plugin.entry).map_err(|reason| {
            ZpfError::new(
                ErrorCode::Incompatible,
                format!("静态插件 {} 不兼容: {reason}", manifest.plugin.name),
            )
        })?;
        let factory = NativeFactory::new(copy_entry(&plugin.entry), None);
        Ok(PluginSpec::new(manifest, Arc::new(factory)))
    }
}

/// 按字段复制入口描述（`ZPluginEntry` 不是 `Clone`）。
fn copy_entry(entry: &ZPluginEntry) -> ZPluginEntry {
    ZPluginEntry {
        size: entry.size,
        abi_major: entry.abi_major,
        abi_minor: entry.abi_minor,
        _pad: entry._pad,
        create: entry.create,
    }
}

#[cfg(test)]
mod tests {
    use zpf_abi::{status, ZHostApi, ZInstance, ABI_MAJOR, ABI_MINOR};

    use super::*;

    #[test]
    fn host_target_is_a_target_triple() {
        // 形如 `aarch64-apple-darwin`：至少三段，由字母数字、`_`、`.` 与 `-` 组成
        assert!(HOST_TARGET.split('-').count() >= 3, "{HOST_TARGET}");
        assert!(HOST_TARGET
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')));
    }

    use crate::testutil::{fp, manifest_toml};

    unsafe extern "C" fn dummy_create(_host: *const ZHostApi, _out: *mut ZInstance) -> u32 {
        status::INTERNAL
    }

    const fn entry(abi_major: u16, size: usize) -> ZPluginEntry {
        ZPluginEntry {
            size,
            abi_major,
            abi_minor: ABI_MINOR,
            _pad: 0,
            create: dummy_create,
        }
    }

    const OK_SIZE: usize = std::mem::size_of::<ZPluginEntry>();

    // 清单是运行期拼出来的，静态项只能放常量文本，所以用 `Box::leak` 得到 `'static` 的描述
    fn leak(manifest: String, entry: ZPluginEntry) -> &'static StaticPlugin {
        Box::leak(Box::new(StaticPlugin {
            manifest: Box::leak(manifest.into_boxed_str()),
            entry,
        }))
    }

    #[test]
    fn valid_static_plugin_becomes_a_spec() {
        let manifest = manifest_toml("test.static", "1.2.3", "");
        let spec = PluginSpec::static_native(leak(manifest, entry(ABI_MAJOR, OK_SIZE))).unwrap();
        assert_eq!(spec.manifest.plugin.name, "test.static");
        assert_eq!(spec.manifest.plugin.publisher, fp());
        assert!(spec.factory.is_some());
        assert!(spec.config.is_empty());
    }

    #[test]
    fn invalid_manifest_is_invalid_argument_with_the_field_path() {
        let manifest = manifest_toml("Bad.Name", "1.0.0", "");
        let err = PluginSpec::static_native(leak(manifest, entry(ABI_MAJOR, OK_SIZE)))
            .err()
            .expect("应当拒绝");
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert!(err.message.contains("plugin.name"), "{err}");
        assert!(err.message.contains(STATIC_MANIFEST_FILE), "{err}");
    }

    #[test]
    fn syntax_error_in_the_manifest_is_invalid_argument() {
        let err = PluginSpec::static_native(leak("schema = = 1".into(), entry(ABI_MAJOR, OK_SIZE)))
            .err()
            .expect("应当拒绝");
        assert_eq!(err.code, ErrorCode::InvalidArgument);
    }

    #[test]
    fn non_native_loader_is_rejected() {
        let manifest = manifest_toml("test.static", "1.0.0", "")
            .replace("loader = \"native\"", "loader = \"wasm\"");
        let err = PluginSpec::static_native(leak(manifest, entry(ABI_MAJOR, OK_SIZE)))
            .err()
            .expect("应当拒绝");
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert!(err.message.contains("runtime.loader"), "{err}");
    }

    #[test]
    fn abi_mismatch_is_incompatible() {
        let manifest = manifest_toml("test.static", "1.0.0", "");
        let err = PluginSpec::static_native(leak(manifest.clone(), entry(ABI_MAJOR + 1, OK_SIZE)))
            .err()
            .expect("主版本不一致应当拒绝");
        assert_eq!(err.code, ErrorCode::Incompatible);
        assert!(err.message.contains("test.static"), "{err}");

        let err = PluginSpec::static_native(leak(manifest, entry(ABI_MAJOR, OK_SIZE - 1)))
            .err()
            .expect("size 过小应当拒绝");
        assert_eq!(err.code, ErrorCode::Incompatible);
    }
}
