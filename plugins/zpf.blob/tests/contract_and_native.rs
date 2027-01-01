//! `zpf.blob` 契约合法性、指纹、TS 绑定与 native 端到端集成测试。

use std::path::PathBuf;

use zpf_blob::bindings::zpf_blob::store::{
    register_attributes, BlobError, BlobMeta, GcReport, FINGERPRINT, INTERFACE, REQUIREMENT,
};
use zpf_contract::{parse_str, MethodTimeout};

#[test]
fn blob_contract_parses_with_open_error_timeouts_and_ts_bindings() {
    let wit_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("contracts/blob.wit");
    let text = std::fs::read_to_string(&wit_path).expect("读取 contracts/blob.wit");
    let contract = parse_str("blob.wit", &text).expect("解析 zpf:blob@1.0.0 失败");

    let pkg = contract.package("zpf:blob").expect("应包含 zpf:blob 包");
    assert_eq!(pkg.version.to_string(), "1.0.0");
    let iface = pkg
        .interfaces
        .iter()
        .find(|i| i.name == "store")
        .expect("应包含 store 接口");

    assert_eq!(
        iface.resources,
        vec!["blob".to_string(), "writer".to_string()]
    );
    let err_td = iface
        .types
        .iter()
        .find(|t| t.name == "blob-error")
        .expect("应定义 blob-error");
    assert!(err_td.open, "blob-error 必须标注 @open（ADR-015）");

    let read_fn = iface
        .functions
        .iter()
        .find(|f| f.name == "read")
        .expect("应定义 blob.read");
    assert_eq!(read_fn.timeout, Some(MethodTimeout::None));

    let finish_fn = iface
        .functions
        .iter()
        .find(|f| f.name == "finish")
        .expect("应定义 writer.finish");
    assert_eq!(finish_fn.timeout, Some(MethodTimeout::None));

    let gc_fn = iface
        .functions
        .iter()
        .find(|f| f.name == "gc")
        .expect("应定义 store.gc");
    assert_eq!(gc_fn.timeout, Some(MethodTimeout::None));

    // 核对 Rust 绑定生成常量与类型
    assert_eq!(INTERFACE, "zpf.blob/store@1.0.0");
    assert_eq!(REQUIREMENT, "zpf.blob/store@^1.0");
    assert_eq!(FINGERPRINT.len(), 64);
    assert_eq!(register_attributes().len(), 2);

    let _meta = BlobMeta {
        hash: "0".repeat(64),
        size: 128,
        mime: "application/octet-stream".to_string(),
        compressed_size: 64,
        created_at_ms: 1,
        pin_count: 0,
    };
    let _report = GcReport {
        removed_blobs: 1,
        reclaimed_bytes: 64,
    };
    let _err = BlobError::WriterClosed;

    // 验证 TypeScript 绑定也可无错生成
    let ts = zpf_bindgen::generate_ts(&zpf_bindgen::Options {
        contract: wit_path,
        package: Some("zpf:blob".to_string()),
        side: zpf_bindgen::Side::Both,
    })
    .expect("生成 TypeScript 绑定失败");
    assert!(ts.contains("zpf.blob/store@1.0.0"));
}
