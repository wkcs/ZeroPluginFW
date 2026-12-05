use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let contract = manifest_dir.join("../../crates/zpf-contract-kernel/contracts/kernel.wit");
    println!("cargo:rerun-if-changed={}", contract.display());
    let src = zpf_bindgen::generate(&zpf_bindgen::Options {
        contract,
        package: Some("zpf:kernel".to_string()),
        side: zpf_bindgen::Side::Both,
    })
    .expect("生成 zpf:kernel 绑定");
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("bindings.rs");
    std::fs::write(&out, src).expect("写入 bindings.rs");
}
