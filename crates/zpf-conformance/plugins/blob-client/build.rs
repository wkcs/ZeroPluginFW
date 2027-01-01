use std::fs;
use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let driver_wit = manifest_dir.join("contracts/driver.wit");
    let blob_wit = manifest_dir.join("../../../../plugins/zpf.blob/contracts/blob.wit");

    println!("cargo:rerun-if-changed={}", driver_wit.display());
    println!("cargo:rerun-if-changed={}", blob_wit.display());

    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let wit_root = out_dir.join("wit");
    let deps_dir = wit_root.join("deps/zpf-blob");
    fs::create_dir_all(&deps_dir).expect("创建临时 wit deps 目录失败");
    fs::copy(&blob_wit, deps_dir.join("blob.wit")).expect("复制 blob.wit 失败");
    fs::copy(&driver_wit, wit_root.join("driver.wit")).expect("复制 driver.wit 失败");

    let src = zpf_bindgen::generate(&zpf_bindgen::Options {
        contract: wit_root,
        package: None,
        side: zpf_bindgen::Side::Both,
    })
    .expect("生成 test:blobclient 跨包绑定失败");
    fs::write(out_dir.join("bindings.rs"), src).expect("写入 bindings.rs 失败");
}
