//! 仅供单元测试使用的辅助函数。

use std::fs;
use std::path::Path;

/// 测试用发布者指纹 1，短指纹是 `7q3kx2ab`
pub fn fp() -> String {
    format!("ed25519:{}7q3k", "7q3kx2ab".repeat(6))
}

/// 测试用发布者指纹 2，短指纹是 `m4n5pq67`
pub fn fp2() -> String {
    format!("ed25519:{}m4n5", "m4n5pq67".repeat(6))
}

/// 生成一份最小的合法清单文本，`extra` 追加在 `[runtime]` 之后。
pub fn manifest_toml(name: &str, version: &str, extra: &str) -> String {
    format!(
        "schema = 1\n\n[plugin]\nname = \"{name}\"\nversion = \"{version}\"\npublisher = \"{}\"\n\n[runtime]\nloader = \"native\"\n\n{extra}\n",
        fp()
    )
}

/// 在 `dir/folder/zpf.toml` 写入一个插件清单。
// 本任务暂未使用，后续任务（本地目录来源等）的测试会用到
#[allow(dead_code)]
pub fn write_plugin(dir: &Path, folder: &str, name: &str, version: &str, extra: &str) {
    let root = dir.join(folder);
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("zpf.toml"), manifest_toml(name, version, extra)).unwrap();
}
