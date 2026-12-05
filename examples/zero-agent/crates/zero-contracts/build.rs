use std::path::PathBuf;

use zpf_bindgen::{generate, Options, Side};

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let wit_file = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("examples/zero-agent 根目录")
        .join("contracts")
        .join("zero.wit");
    println!("cargo:rerun-if-changed={}", wit_file.display());

    let src = generate(&Options {
        contract: wit_file,
        package: None,
        side: Side::Both,
    })
    .expect("从 contracts/zero.wit 生成 Rust 强类型绑定失败");

    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("bindings.rs");
    std::fs::write(&out, src).expect("写入 OUT_DIR/bindings.rs 失败");
}
