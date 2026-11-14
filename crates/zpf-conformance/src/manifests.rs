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

[[provides]]
interface = "test.driver/probe@1.0.0"
"#
    )
}

/// 由 echo-provider 的清单（`test.echo`）派生第二份清单：插件名改成 `test.echo2`，
/// 并通过 `[contracts] "test.echo"` 声明实现同一个接口 `test.echo/echo@1.0.0`。
///
/// 两份清单、同一份代码：两个实例各自独立，回显前缀不同（取自各自的插件名）。
/// 动态加载测试（C6）与 wasm 测试都用同一个函数得到第二份清单。
pub fn echo2_manifest(base: &str) -> String {
    let renamed = base.replace("name = \"test.echo\"", "name = \"test.echo2\"");
    assert_ne!(
        renamed, base,
        "echo-provider 的清单里没有找到 name = \"test.echo\""
    );
    if renamed.contains("\n[contracts]\n") {
        renamed.replacen(
            "\n[contracts]\n",
            "\n[contracts]\n\"test.echo\" = \"^1\"\n",
            1,
        )
    } else {
        format!("{renamed}\n[contracts]\n\"test.echo\" = \"^1\"\n")
    }
}

/// 测试插件清单里占位目标三元组的名字（见各插件 `zpf.toml` 里 `[runtime.native.targets]` 的注释）。
pub const PLACEHOLDER_TARGET: &str = "placeholder-target";

/// 把清单里的占位目标 `"placeholder-target" = "..."` 换成 `target` 到 `artifact`（相对插件根目录）的真实映射。
/// 动态加载测试用它让清单指向临时目录里摆好的动态库。
///
/// 清单里没有占位行，或者有多行时 panic：说明插件的 `zpf.toml` 与约定不一致。
pub fn with_native_target(manifest: &str, target: &str, artifact: &str) -> String {
    let marker = format!("\"{PLACEHOLDER_TARGET}\"");
    let mut replaced = 0;
    let lines: Vec<String> = manifest
        .lines()
        .map(|line| {
            if line.trim_start().starts_with(&marker) {
                replaced += 1;
                format!("\"{target}\" = \"{artifact}\"")
            } else {
                line.to_string()
            }
        })
        .collect();
    assert_eq!(
        replaced, 1,
        "清单里应当恰好有一行 {marker} 占位目标，实际 {replaced} 行"
    );
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

/// 一份最小的 native 插件清单：没有提供也不依赖任何能力，只有一个目标三元组到产物的映射。
/// 用于 `bad-abi`、`no-entry` 这类只测加载器行为的动态库。
pub fn bare_native_manifest(name: &str, target: &str, artifact: &str) -> String {
    format!(
        r#"schema = 1

[plugin]
name = "{name}"
version = "1.0.0"
publisher = "{PUBLISHER}"

[runtime]
loader = "native"

[runtime.native.targets]
"{target}" = "{artifact}"
"#
    )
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
    fn placeholder_target_is_replaced_in_every_test_plugin_manifest() {
        for text in [
            echo_provider::PLUGIN.manifest,
            echo_consumer::PLUGIN.manifest,
        ] {
            let rewritten =
                with_native_target(text, "x86_64-unknown-linux-gnu", "artifacts/libx.so");
            let manifest = parse(&rewritten);
            assert_eq!(
                manifest
                    .runtime
                    .native
                    .targets
                    .get("x86_64-unknown-linux-gnu"),
                Some(&"artifacts/libx.so".to_string())
            );
            assert!(!manifest
                .runtime
                .native
                .targets
                .contains_key(PLACEHOLDER_TARGET));
            assert_eq!(manifest.runtime.native.targets.len(), 1);
        }
    }

    #[test]
    #[should_panic(expected = "占位目标")]
    fn rewriting_a_manifest_without_the_placeholder_panics() {
        with_native_target(&bare_native_manifest("test.x", "t", "a"), "u", "b");
    }

    #[test]
    fn bare_manifest_is_valid() {
        let m = parse(&bare_native_manifest("test.bare", "some-target", "a/b.so"));
        assert_eq!(m.plugin.name, "test.bare");
        assert_eq!(m.native_artifact("some-target").unwrap(), "a/b.so");
    }

    #[test]
    fn second_provider_manifest_implements_the_same_interface() {
        let second = parse(&echo2_manifest(echo_provider::PLUGIN.manifest));
        assert_eq!(second.plugin.name, "test.echo2");
        assert_eq!(second.provides[0].interface, "test.echo/echo@1.0.0");
        assert!(second.contracts.contains_key("test.echo"));

        let wasm_base = include_str!("../plugins/echo-provider-wasm/zpf.toml");
        let wasm_second = parse(&echo2_manifest(wasm_base));
        assert_eq!(wasm_second.plugin.name, "test.echo2");
        assert_eq!(wasm_second.plugin.publisher, PUBLISHER);
        assert_eq!(wasm_second.provides[0].interface, "test.echo/echo@1.0.0");
        assert!(wasm_second.contracts.contains_key("test.echo"));
        assert!(wasm_second.contracts.contains_key("test.driver"));
    }
}
