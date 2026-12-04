//! 把 `contracts/` 下的两份契约生成到 `OUT_DIR`，供 `src/lib.rs` `include!`。

use std::fs;
use std::path::{Path, PathBuf};

use zpf_bindgen::{generate, Options, Side};

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    for (file, rel) in [
        ("types_only.rs", "contracts/types-only"),
        ("session.rs", "contracts/session"),
        ("open_v1.rs", "contracts/open-v1"),
        ("open_v2.rs", "contracts/open-v2"),
    ] {
        let contract = manifest.join(rel);
        watch(&contract);
        let src = generate(&Options {
            contract: contract.clone(),
            package: None,
            side: Side::Both,
        })
        .unwrap_or_else(|e| panic!("生成 {} 失败：{e}", contract.display()));
        let dest = out_dir.join(file);
        fs::write(&dest, src).unwrap_or_else(|e| panic!("写入 {} 失败：{e}", dest.display()));
    }
}

/// 目录本身和其中每个文件都登记，改契约内容会重新生成。
fn watch(path: &Path) {
    println!("cargo:rerun-if-changed={}", path.display());
    if !path.is_dir() {
        return;
    }
    let entries =
        fs::read_dir(path).unwrap_or_else(|e| panic!("读取 {} 失败：{e}", path.display()));
    for entry in entries {
        let entry = entry.unwrap_or_else(|e| panic!("读取目录项失败：{e}"));
        watch(&entry.path());
    }
}
