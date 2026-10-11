//! 测试用的清单文本，以及用同一份入口、另一份清单装出第二个 provider 的辅助函数。

use std::sync::Arc;

use zpf_abi::{StaticPlugin, ZPluginEntry};
use zpf_kernel::kernel::PluginSpec;
use zpf_kernel::manifest::Manifest;
use zpf_kernel::native::NativeFactory;

/// 所有测试插件共用的发布者指纹。必须与两个插件 `zpf.toml` 里的 `publisher` 一致（单元测试会检查）。
pub const PUBLISHER: &str = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k";

/// 驱动插件的清单。
///
/// 驱动插件本身不提供任何能力，只声明要用到的契约；`when = "lazy"` 的 `[[requires]]`
/// 不产生启动顺序依赖，测试代码在内核启动完成之后才使用它的 `HostCtx`。
pub fn driver_manifest() -> String {
    format!(
        r#"schema = 1

[plugin]
name = "test.driver"
version = "1.0.0"
publisher = "{PUBLISHER}"

[runtime]
loader = "native"

[contracts]
"test.echo" = "^1"
"test.consumer" = "^1"

[[requires]]
interface = "test.echo/echo@^1"
when = "lazy"

[[requires]]
interface = "test.consumer/relay@^1"
when = "lazy"
"#
    )
}

/// 由 echo-provider 的清单（`test.echo`）派生第二份清单：插件名改成 `test.echo2`，
/// 并通过 `[contracts] "test.echo"` 声明实现同一个接口 `test.echo/echo@1.0.0`。
///
/// 两份清单、同一份代码：两个实例各自独立，回显前缀不同（取自各自的插件名）。
/// 动态加载测试（C6）用同一个函数得到第二份清单，再把 `[runtime.native.targets]` 改成真实产物路径。
pub fn echo2_manifest(base: &str) -> String {
    let renamed = base.replace("name = \"test.echo\"", "name = \"test.echo2\"");
    assert_ne!(
        renamed, base,
        "echo-provider 的清单里没有找到 name = \"test.echo\""
    );
    format!("{renamed}\n[contracts]\n\"test.echo\" = \"^1\"\n")
}

/// 用 `plugin` 的入口与 `manifest_text` 这份（可以与 `plugin.manifest` 不同的）清单构造 [`PluginSpec`]。
///
/// `PluginSpec::static_native` 只会用插件自带的清单，装不出“同一份代码的第二个插件”，所以这里自己拼：
/// 解析清单，按字段复制入口（`ZPluginEntry` 不是 `Clone`），交给 `NativeFactory`。静态插件不需要 `keepalive`。
pub fn static_spec_with_manifest(plugin: &'static StaticPlugin, manifest_text: &str) -> PluginSpec {
    let manifest = Manifest::parse(manifest_text, "<派生清单>")
        .unwrap_or_else(|e| panic!("派生清单无效: {e}"));
    let entry = ZPluginEntry {
        size: plugin.entry.size,
        abi_major: plugin.entry.abi_major,
        abi_minor: plugin.entry.abi_minor,
        _pad: plugin.entry._pad,
        create: plugin.entry.create,
    };
    PluginSpec::new(manifest, Arc::new(NativeFactory::new(entry, None)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Manifest {
        Manifest::parse(text, "t.toml").unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn all_test_plugins_share_the_publisher() {
        for text in [
            echo_provider::PLUGIN.manifest,
            echo_consumer::PLUGIN.manifest,
            &driver_manifest(),
            &echo2_manifest(echo_provider::PLUGIN.manifest),
        ] {
            assert_eq!(parse(text).plugin.publisher, PUBLISHER);
        }
    }

    #[test]
    fn plugin_names_and_interfaces_match_the_design() {
        let provider = parse(echo_provider::PLUGIN.manifest);
        assert_eq!(provider.plugin.name, "test.echo");
        assert_eq!(provider.provides[0].interface, "test.echo/echo@1.0.0");

        let consumer = parse(echo_consumer::PLUGIN.manifest);
        assert_eq!(consumer.plugin.name, "test.consumer");
        assert_eq!(consumer.provides[0].interface, "test.consumer/relay@1.0.0");
        assert_eq!(consumer.requires.len(), 1);
    }

    #[test]
    fn second_provider_manifest_implements_the_same_interface() {
        let second = parse(&echo2_manifest(echo_provider::PLUGIN.manifest));
        assert_eq!(second.plugin.name, "test.echo2");
        assert_eq!(second.provides[0].interface, "test.echo/echo@1.0.0");
        assert!(second.contracts.contains_key("test.echo"));
    }
}
