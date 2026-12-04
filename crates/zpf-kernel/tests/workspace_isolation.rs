//! ADR-017 工作区物理隔离与禁止反向引用守卫测试。
//!
//! 锁定以下架构红线：
//! 1. 根 `Cargo.toml` 必须在 `[workspace].exclude` 中排除 `examples/zero-agent`，且 `members` 不得包含 `examples/`；
//! 2. 框架目录（`crates/`、`plugins/`、`packages/`）中的代码、清单与契约文件绝不得反向引用 `examples/zero-agent`，
//!    且任何 `.wit` 契约文件不得定义或引用领域示例包 `zero:`（测试文件 `workspace_isolation.rs` 自身除外）。

use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("zpf-kernel 位于 <repo>/crates/zpf-kernel")
        .to_path_buf()
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if matches!(name_str.as_ref(), "target" | "node_modules" | ".git") {
            continue;
        }
        if path.is_dir() {
            collect_files(&path, out);
        } else if path.is_file() {
            out.push(path);
        }
    }
}

#[test]
fn 根工作区排除示例且框架代码无反向依赖() {
    let root = repo_root();
    let cargo_toml_text =
        std::fs::read_to_string(root.join("Cargo.toml")).expect("读取根 Cargo.toml");
    let parsed: toml::Table = toml::from_str(&cargo_toml_text).expect("解析根 Cargo.toml");
    let workspace = parsed
        .get("workspace")
        .and_then(toml::Value::as_table)
        .expect("[workspace] 表存在");

    let members = workspace
        .get("members")
        .and_then(toml::Value::as_array)
        .expect("workspace.members 存在");
    for member in members {
        let m = member.as_str().unwrap_or_default();
        assert!(
            !m.starts_with("examples/"),
            "根工作区 members 不得包含示例路径: {m}"
        );
    }

    let excludes: Vec<&str> = workspace
        .get("exclude")
        .and_then(toml::Value::as_array)
        .expect("workspace.exclude 必须配置")
        .iter()
        .filter_map(toml::Value::as_str)
        .collect();
    assert!(
        excludes.contains(&"examples/zero-agent"),
        "workspace.exclude 必须包含 examples/zero-agent，当前: {excludes:?}"
    );

    let self_file = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("workspace_isolation.rs");
    let mut files = Vec::new();
    for top in ["crates", "plugins", "packages"] {
        collect_files(&root.join(top), &mut files);
    }

    let forbidden_path_needle = ["examples", "zero-agent"].join("/");
    let zero_wit_pkg_needle = ["zero", ":"].concat();

    for file in files {
        if file == self_file {
            continue;
        }
        let ext = file
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        if !matches!(ext, "rs" | "toml" | "wit" | "ts" | "js" | "json") {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(&file) else {
            continue;
        };
        let rel = file.strip_prefix(&root).unwrap_or(&file);
        assert!(
            !content.contains(&forbidden_path_needle),
            "框架文件 {} 不得反向引用 `{}`（ADR-017）",
            rel.display(),
            forbidden_path_needle
        );
        if ext == "wit" {
            assert!(
                !content.contains(&zero_wit_pkg_needle),
                "框架 WIT 契约文件 {} 不得包含领域示例包 `{}`（ADR-017）",
                rel.display(),
                zero_wit_pkg_needle
            );
        }
    }
}
