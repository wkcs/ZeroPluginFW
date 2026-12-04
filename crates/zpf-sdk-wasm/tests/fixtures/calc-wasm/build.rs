use std::path::PathBuf;

use zpf_bindgen::{generate, Options, Side};

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let contract = manifest.join("../../contracts/calc.wit");
    println!("cargo:rerun-if-changed={}", contract.display());
    let src = generate(&Options {
        contract,
        package: None,
        side: Side::Both,
    })
    .expect("zpf-bindgen 生成 calc.wit 绑定失败");
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("bindings.rs");
    std::fs::write(out, src).expect("写入 bindings.rs 失败");
}
