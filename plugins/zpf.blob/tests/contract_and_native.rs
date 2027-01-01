//! `zpf.blob` 契约合法性、指纹、TS 绑定与 native 端到端集成测试。

use std::collections::BTreeSet;
use std::path::PathBuf;

use zpf_blob::bindings::zpf_blob::store::{
    register_attributes, BlobError, BlobMeta, GcReport, CONTRACT_TREE, FINGERPRINT, INTERFACE,
    REQUIREMENT,
};
use zpf_contract::{parse_str, MethodTimeout};
use zpf_kernel::manifest::Manifest;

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

    // 断言 9 个 @idempotent 方法与 6 个非幂等方法标记准确
    let expected_idempotent: BTreeSet<&str> = [
        "hash",
        "size",
        "mime",
        "meta",
        "written-bytes",
        "abort",
        "stat",
        "pin",
        "unpin",
    ]
    .into_iter()
    .collect();
    let expected_non_idempotent: BTreeSet<&str> =
        ["read", "write", "finish", "create", "open", "gc"]
            .into_iter()
            .collect();
    let actual_idempotent: BTreeSet<&str> = iface
        .functions
        .iter()
        .filter(|f| f.idempotent)
        .map(|f| f.name.as_str())
        .collect();
    let actual_non_idempotent: BTreeSet<&str> = iface
        .functions
        .iter()
        .filter(|f| !f.idempotent)
        .map(|f| f.name.as_str())
        .collect();
    assert_eq!(actual_idempotent, expected_idempotent);
    assert_eq!(actual_non_idempotent, expected_non_idempotent);
    assert_eq!(iface.functions.len(), 15);

    // 核对 Rust 绑定生成常量、64 位小写十六进制指纹与注册属性
    assert_eq!(INTERFACE, "zpf.blob/store@1.0.0");
    assert_eq!(REQUIREMENT, "zpf.blob/store@^1.0");
    assert_eq!(FINGERPRINT.len(), 64);
    assert!(
        FINGERPRINT
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "FINGERPRINT 必须为 64 位小写十六进制: {FINGERPRINT}"
    );
    let attrs = register_attributes();
    assert_eq!(attrs.len(), 2);
    assert!(attrs.contains(&("zpf.fingerprint", FINGERPRINT)));
    assert!(attrs.contains(&("zpf.contract-tree", CONTRACT_TREE)));

    // 校验 plugins/zpf.blob/zpf.toml 可通过内核 Manifest::parse 解析
    let manifest_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("zpf.toml");
    let manifest_text = std::fs::read_to_string(&manifest_path).expect("读取 zpf.toml");
    let manifest =
        Manifest::parse(&manifest_text, "plugins/zpf.blob/zpf.toml").expect("zpf.toml 校验失败");
    assert_eq!(manifest.plugin.name, "zpf.blob");
    assert_eq!(manifest.plugin.version.to_string(), "1.0.0");
    assert_eq!(
        manifest.runtime.lifecycle.upgrade.as_deref(),
        Some("stateful")
    );
    assert_eq!(manifest.provides.len(), 1);
    assert_eq!(manifest.provides[0].interface, "zpf.blob/store@1.0.0");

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

mod native_e2e {
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::time::{Duration, Instant};

    use bytes::Bytes;
    use zpf_blob::bindings::zpf_blob::store::{BlobError, StoreClient};
    use zpf_blob::config::RECOMMENDED_WRITE_CHUNK_SIZE;
    use zpf_blob::PLUGIN;
    use zpf_codec::WitResult;
    use zpf_contract_kernel::DirContractRegistry;
    use zpf_kernel::ids::InterfaceReq;
    use zpf_kernel::kernel::{Kernel, KernelConfig, PluginSpec};
    use zpf_kernel::stream::StreamLimits;
    use zpf_sdk::prelude::*;

    const PUB_OFFICIAL: &str = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k";

    fn harness_table() -> &'static Mutex<HashMap<String, HostContext>> {
        static TABLE: OnceLock<Mutex<HashMap<String, HostContext>>> = OnceLock::new();
        TABLE.get_or_init(|| Mutex::new(HashMap::new()))
    }

    struct HarnessPlugin;

    #[zpf_sdk::async_trait]
    impl Plugin for HarnessPlugin {
        async fn init(ctx: &HostContext) -> Result<Self> {
            let token = String::from_utf8_lossy(ctx.config()).trim().to_string();
            harness_table().lock().unwrap().insert(token, ctx.clone());
            Ok(Self)
        }

        async fn invoke(&self, _call: Call) -> Result<Reply> {
            Err(Error::invalid_argument("测试辅助插件不提供服务端方法"))
        }
    }

    static HARNESS_PLUGIN: StaticPlugin = static_plugin::<HarnessPlugin>(
        r#"
schema = 1

[plugin]
name = "demo.harness"
version = "1.0.0"
publisher = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k"

[runtime]
loader = "native"

[contracts]
"zpf.blob" = "^1.0"

[[requires]]
interface = "zpf.blob/store@^1"
"#,
    );

    static GUEST_PLUGIN: StaticPlugin = static_plugin::<HarnessPlugin>(
        r#"
schema = 1

[plugin]
name = "demo.guest"
version = "1.0.0"
publisher = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k"

[runtime]
loader = "native"

[contracts]
"zpf.blob" = "^1.0"

[[requires]]
interface = "zpf.blob/store@^1"
"#,
    );

    static UNDECLARED_PLUGIN: StaticPlugin = static_plugin::<HarnessPlugin>(
        r#"
schema = 1

[plugin]
name = "demo.undeclared"
version = "1.0.0"
publisher = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k"

[runtime]
loader = "native"
"#,
    );

    fn take_harness_ctx(token: &str) -> HostContext {
        harness_table()
            .lock()
            .unwrap()
            .remove(token)
            .expect("应已捕获测试辅助插件 HostContext")
    }

    fn prepare_contracts_dir(base: &Path) -> std::path::PathBuf {
        let contracts_dir = base.join("contracts");
        std::fs::create_dir_all(&contracts_dir).unwrap();
        std::fs::copy(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("contracts/blob.wit"),
            contracts_dir.join("blob.wit"),
        )
        .unwrap();
        contracts_dir
    }

    fn make_pattern(seed: u8, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        let mut x = u64::from(seed).wrapping_add(0x9e37_79b9_7f4a_7c15);
        for chunk in out.chunks_mut(8) {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let bytes = x.to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        out
    }

    async fn read_all_chunks(
        blob: &zpf_blob::bindings::zpf_blob::store::Blob,
        offset: u64,
        len: Option<u64>,
    ) -> std::result::Result<Vec<u8>, BlobError> {
        let mut rx = blob
            .read(offset, len, InvokeOpts::default())
            .await
            .expect("read 传输层不应失败")?;
        let mut out = Vec::new();
        while let Some(frame) = rx.recv().await {
            out.extend_from_slice(&frame.expect("流数据帧解码应成功"));
        }
        Ok(out)
    }

    fn build_blob_v2_static() -> &'static StaticPlugin {
        let v2_manifest = PLUGIN
            .manifest
            .replace("version = \"1.0.0\"", "version = \"1.1.0\"");
        Box::leak(Box::new(StaticPlugin {
            manifest: Box::leak(v2_manifest.into_boxed_str()),
            entry: zpf_sdk::abi::ZPluginEntry {
                size: PLUGIN.entry.size,
                abi_major: PLUGIN.entry.abi_major,
                abi_minor: PLUGIN.entry.abi_minor,
                _pad: PLUGIN.entry._pad,
                create: PLUGIN.entry.create,
            },
        }))
    }

    /// 构造一个会完整执行 `BlobStore::open` 随后在 `ctx.register` 阶段失败回滚的 v2 测试包。
    fn build_blob_v2_fail_after_open_static() -> &'static StaticPlugin {
        let v2_manifest = PLUGIN
            .manifest
            .replace("version = \"1.0.0\"", "version = \"1.1.0\"")
            .replace(
                "[[provides]]\ninterface = \"zpf.blob/store@1.0.0\"",
                "[[provides]]\ninterface = \"zpf.blob/other@1.0.0\"",
            );
        Box::leak(Box::new(StaticPlugin {
            manifest: Box::leak(v2_manifest.into_boxed_str()),
            entry: zpf_sdk::abi::ZPluginEntry {
                size: PLUGIN.entry.size,
                abi_major: PLUGIN.entry.abi_major,
                abi_minor: PLUGIN.entry.abi_minor,
                _pad: PLUGIN.entry._pad,
                create: PLUGIN.entry.create,
            },
        }))
    }

    fn collect_tmp_files(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect_tmp_files(&path, out);
            } else if path.extension().and_then(|s| s.to_str()) == Some("tmp") {
                out.push(path);
            }
        }
    }

    fn list_tmp_files(tmp_root: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        collect_tmp_files(tmp_root, &mut out);
        out
    }

    async fn wait_until(timeout: Duration, mut cond: impl FnMut() -> bool, msg: &str) {
        let deadline = Instant::now() + timeout;
        loop {
            if cond() {
                return;
            }
            assert!(Instant::now() < deadline, "等待超时：{msg}");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn chunked_20mib_write_oversize_rejection_dedup_range_read_cancel_release_gc_and_upgrade()
    {
        let tmp = tempfile::tempdir().unwrap();
        let blob_dir = tmp.path().join("blobs");
        let v2_init_dir = tmp.path().join("v2-init-blobs");
        let contracts_dir = prepare_contracts_dir(tmp.path());

        let blob_cfg = format!(
            "storage_dir = {:?}\nmanagers = [\"demo.harness\"]\nread_chunk_size = 65536\n",
            blob_dir
        );
        let token = "native-20mib-case";

        let kernel = Kernel::builder()
            .config(KernelConfig {
                limits: StreamLimits {
                    initial_credit: 16,
                    // 故意设置 32 KiB 帧上限，验证 blob.read 自动按 max_frame_size - 16 钳制分帧
                    max_frame_size: 32 * 1024,
                },
                ..KernelConfig::default()
            })
            .contracts(Arc::new(DirContractRegistry::open(&contracts_dir)))
            .with_host_requires(vec![(
                PUB_OFFICIAL.to_string(),
                InterfaceReq::parse("zpf.blob/store@^1").unwrap(),
            )])
            .plugin(
                PluginSpec::static_native(&PLUGIN)
                    .unwrap()
                    .with_config(Bytes::from(blob_cfg)),
            )
            .plugin(
                PluginSpec::static_native(&HARNESS_PLUGIN)
                    .unwrap()
                    .with_config(Bytes::from_static(token.as_bytes())),
            )
            .build()
            .unwrap();

        kernel.start().await.unwrap();
        let ctx = take_harness_ctx(token);
        let client = StoreClient::lookup(&ctx, None).unwrap();

        // 1) 单次写入 > 16 MiB（默认 max_payload_size）必须被内核以 ResourceExhausted 直接拦截
        let WitResult::Ok(oversize_writer) = client.create(InvokeOpts::default()).await.unwrap()
        else {
            panic!("create 应成功");
        };
        let huge_chunk = vec![0xABu8; 16 * 1024 * 1024 + 4096];
        let err = oversize_writer
            .write(huge_chunk, InvokeOpts::default())
            .await
            .expect_err("单次超过 16 MiB 的一元请求应被内核拒绝");
        assert_eq!(err.code, ErrorCode::ResourceExhausted);
        // 直接丢弃未完成 writer：触发 $release 并自动清理实例临时目录中的 .tmp 文件
        drop(oversize_writer);
        wait_until(
            Duration::from_secs(2),
            || list_tmp_files(&blob_dir.join("tmp")).is_empty(),
            "丢弃未完成 writer 后 tmp 目录下应无残留 .tmp 文件",
        )
        .await;

        // 2) 分块写入 20 MiB 不可压缩伪随机载荷（突破 16 MiB 一元调用限制）
        let big_data = make_pattern(42, 20 * 1024 * 1024);
        let expected_hash = blake3::hash(&big_data).to_hex().to_string();

        let WitResult::Ok(writer) = client.create(InvokeOpts::default()).await.unwrap() else {
            panic!("create 应成功");
        };
        for chunk in big_data.chunks(RECOMMENDED_WRITE_CHUNK_SIZE) {
            let res = writer
                .write(chunk.to_vec(), InvokeOpts::default())
                .await
                .unwrap();
            assert_eq!(res, WitResult::Ok(()));
        }
        assert_eq!(
            writer.written_bytes(InvokeOpts::default()).await.unwrap(),
            big_data.len() as u64
        );
        let WitResult::Ok(blob) = writer
            .finish("application/octet-stream".into(), InvokeOpts::default())
            .await
            .unwrap()
        else {
            panic!("finish 应成功");
        };
        // finish 之后再次写入返回 WriterClosed
        assert_eq!(
            writer
                .write(vec![1, 2, 3], InvokeOpts::default())
                .await
                .unwrap(),
            WitResult::Err(BlobError::WriterClosed)
        );
        drop(writer);

        assert_eq!(
            blob.hash(InvokeOpts::default()).await.unwrap(),
            expected_hash
        );
        assert_eq!(
            blob.size(InvokeOpts::default()).await.unwrap(),
            big_data.len() as u64
        );
        assert_eq!(
            blob.mime(InvokeOpts::default()).await.unwrap(),
            "application/octet-stream"
        );

        // 3) 内容寻址去重：重复写入相同小对象，哈希一致且保留首次 MIME
        let dedup_data = b"dedup-payload-native-e2e".to_vec();
        let dedup_hash = blake3::hash(&dedup_data).to_hex().to_string();
        let WitResult::Ok(dw1) = client.create(InvokeOpts::default()).await.unwrap() else {
            panic!("create 应成功");
        };
        assert_eq!(
            dw1.write(dedup_data.clone(), InvokeOpts::default())
                .await
                .unwrap(),
            WitResult::Ok(())
        );
        let WitResult::Ok(db1) = dw1
            .finish("text/plain".into(), InvokeOpts::default())
            .await
            .unwrap()
        else {
            panic!("finish 应成功");
        };
        let WitResult::Ok(dw2) = client.create(InvokeOpts::default()).await.unwrap() else {
            panic!("create 应成功");
        };
        assert_eq!(
            dw2.write(dedup_data, InvokeOpts::default()).await.unwrap(),
            WitResult::Ok(())
        );
        let WitResult::Ok(db2) = dw2
            .finish("application/json".into(), InvokeOpts::default())
            .await
            .unwrap()
        else {
            panic!("finish 应成功");
        };
        assert_eq!(db1.hash(InvokeOpts::default()).await.unwrap(), dedup_hash);
        assert_eq!(db2.hash(InvokeOpts::default()).await.unwrap(), dedup_hash);
        assert_eq!(db2.mime(InvokeOpts::default()).await.unwrap(), "text/plain");
        drop(dw1);
        drop(dw2);
        drop(db1);
        drop(db2);

        // 4) 区间流式读取、空区间、越界错误与消费者提前取消流
        let slice = read_all_chunks(&blob, 1024 * 1024, Some(100_000))
            .await
            .unwrap();
        assert_eq!(slice, &big_data[1024 * 1024..1024 * 1024 + 100_000]);

        let empty_slice = read_all_chunks(&blob, big_data.len() as u64, Some(10))
            .await
            .unwrap();
        assert!(empty_slice.is_empty());

        let oob = read_all_chunks(&blob, big_data.len() as u64 + 1, Some(10))
            .await
            .unwrap_err();
        assert!(matches!(oob, BlobError::InvalidArgument(_)));

        // 消费者读完首帧后提前丢弃流接收端，服务端必须安全退出且不影响后续读取
        {
            let mut rx = blob
                .read(0, None, InvokeOpts::default())
                .await
                .unwrap()
                .unwrap();
            let first = rx.recv().await.expect("应收到首帧").expect("首帧应成功");
            assert!(first.len() <= 32 * 1024 - 16);
            drop(rx);
        }

        // 全量流式读取（受 32 KiB 帧上限自动分帧）
        let full = read_all_chunks(&blob, 0, None).await.unwrap();
        assert_eq!(full.len(), big_data.len());
        assert_eq!(blake3::hash(&full).to_hex().as_str(), expected_hash);

        // 5) 持有 own<blob> 句柄期间未 pin 也不会被 gc 误删（但已释放的去重对象会被回收）
        let WitResult::Ok(rep_held) = client.gc(InvokeOpts::default()).await.unwrap() else {
            panic!("gc 应成功");
        };
        assert_eq!(rep_held.removed_blobs, 1, "仅应回收已释放句柄的去重对象");
        assert!(matches!(
            client
                .stat(dedup_hash, InvokeOpts::default())
                .await
                .unwrap(),
            WitResult::Err(BlobError::NotFound(_))
        ));
        assert!(matches!(
            client
                .stat(expected_hash.clone(), InvokeOpts::default())
                .await
                .unwrap(),
            WitResult::Ok(_)
        ));

        // 6) pin -> 释放句柄 -> 有状态蓝绿升级（1.0.0 -> 1.1.0）-> 验证状态通过 export/import 承接
        assert_eq!(
            client
                .pin(
                    expected_hash.clone(),
                    "session-1".into(),
                    InvokeOpts::default()
                )
                .await
                .unwrap(),
            WitResult::Ok(())
        );
        drop(blob);

        let v2_static = build_blob_v2_static();
        let v2_cfg = format!("storage_dir = {:?}\n", v2_init_dir);
        kernel
            .upgrade_with_spec(
                "zpf.blob",
                PluginSpec::static_native(v2_static)
                    .unwrap()
                    .with_config(Bytes::from(v2_cfg)),
            )
            .await
            .unwrap();

        let WitResult::Ok(stat_after) = client
            .stat(expected_hash.clone(), InvokeOpts::default())
            .await
            .unwrap()
        else {
            panic!("升级后 stat 应命中既有 Blob");
        };
        assert_eq!(stat_after.pin_count, 1);
        assert_eq!(stat_after.size, big_data.len() as u64);

        // unpin 后执行 gc，20 MiB 对象被彻底回收
        assert_eq!(
            client
                .unpin(
                    expected_hash.clone(),
                    "session-1".into(),
                    InvokeOpts::default()
                )
                .await
                .unwrap(),
            WitResult::Ok(())
        );
        let WitResult::Ok(rep_freed) = client.gc(InvokeOpts::default()).await.unwrap() else {
            panic!("gc 应成功");
        };
        assert_eq!(rep_freed.removed_blobs, 1);
        assert!(rep_freed.reclaimed_bytes > 0);
        assert!(matches!(
            client
                .open(expected_hash, InvokeOpts::default())
                .await
                .unwrap(),
            WitResult::Err(BlobError::NotFound(_))
        ));

        kernel.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn acl_isolation_pin_namespace_and_crash_recovery() {
        let tmp = tempfile::tempdir().unwrap();
        let blob_dir = tmp.path().join("blobs");
        let contracts_dir = prepare_contracts_dir(tmp.path());
        let blob_cfg = format!(
            "storage_dir = {:?}\nmanagers = [\"demo.harness\"]\n",
            blob_dir
        );
        let payload = b"recovery-and-acl-payload".to_vec();
        let expected_hash = blake3::hash(&payload).to_hex().to_string();

        // 第一轮启动：写入、pin 命名空间隔离、gc 权限校验、未声明依赖插件被内核 ACL 拦截
        {
            let kernel = Kernel::builder()
                .contracts(Arc::new(DirContractRegistry::open(&contracts_dir)))
                .with_host_requires(vec![(
                    PUB_OFFICIAL.to_string(),
                    InterfaceReq::parse("zpf.blob/store@^1").unwrap(),
                )])
                .plugin(
                    PluginSpec::static_native(&PLUGIN)
                        .unwrap()
                        .with_config(Bytes::from(blob_cfg.clone())),
                )
                .plugin(
                    PluginSpec::static_native(&HARNESS_PLUGIN)
                        .unwrap()
                        .with_config(Bytes::from_static(b"acl-harness-1")),
                )
                .plugin(
                    PluginSpec::static_native(&GUEST_PLUGIN)
                        .unwrap()
                        .with_config(Bytes::from_static(b"acl-guest-1")),
                )
                .plugin(
                    PluginSpec::static_native(&UNDECLARED_PLUGIN)
                        .unwrap()
                        .with_config(Bytes::from_static(b"acl-undeclared-1")),
                )
                .build()
                .unwrap();

            kernel.start().await.unwrap();
            let harness_ctx = take_harness_ctx("acl-harness-1");
            let guest_ctx = take_harness_ctx("acl-guest-1");
            let undeclared_ctx = take_harness_ctx("acl-undeclared-1");

            // 未在清单声明 zpf.blob/store 的插件被内核 ACL 直接拒绝
            let lookup_err = StoreClient::lookup(&undeclared_ctx, None)
                .err()
                .expect("未声明依赖的插件必须被内核拒绝查找 zpf.blob/store");
            assert_eq!(lookup_err.code, ErrorCode::PermissionDenied);

            let harness = StoreClient::lookup(&harness_ctx, None).unwrap();
            let guest = StoreClient::lookup(&guest_ctx, None).unwrap();

            let WitResult::Ok(w) = harness.create(InvokeOpts::default()).await.unwrap() else {
                panic!("create 应成功");
            };
            assert_eq!(
                w.write(payload.clone(), InvokeOpts::default())
                    .await
                    .unwrap(),
                WitResult::Ok(())
            );
            let WitResult::Ok(blob) = w
                .finish("text/plain".into(), InvokeOpts::default())
                .await
                .unwrap()
            else {
                panic!("finish 应成功");
            };
            drop(w);
            drop(blob);

            // 两个插件使用相同 owner 各自 pin：命名空间彼此独立
            assert_eq!(
                harness
                    .pin(
                        expected_hash.clone(),
                        "shared".into(),
                        InvokeOpts::default()
                    )
                    .await
                    .unwrap(),
                WitResult::Ok(())
            );
            assert_eq!(
                guest
                    .pin(
                        expected_hash.clone(),
                        "shared".into(),
                        InvokeOpts::default()
                    )
                    .await
                    .unwrap(),
                WitResult::Ok(())
            );
            let WitResult::Ok(meta2) = harness
                .stat(expected_hash.clone(), InvokeOpts::default())
                .await
                .unwrap()
            else {
                panic!("stat 应成功");
            };
            assert_eq!(meta2.pin_count, 2);

            // 非授权插件调用 gc 必须返回 PermissionDenied
            assert!(matches!(
                guest.gc(InvokeOpts::default()).await.unwrap(),
                WitResult::Err(BlobError::PermissionDenied(_))
            ));

            // guest unpin("shared") 不能移除 harness 的 pin
            assert_eq!(
                guest
                    .unpin(
                        expected_hash.clone(),
                        "shared".into(),
                        InvokeOpts::default()
                    )
                    .await
                    .unwrap(),
                WitResult::Ok(())
            );
            let WitResult::Ok(meta1) = harness
                .stat(expected_hash.clone(), InvokeOpts::default())
                .await
                .unwrap()
            else {
                panic!("stat 应成功");
            };
            assert_eq!(meta1.pin_count, 1);

            // 授权插件执行 gc 也不应回收仍被 pin 的对象
            let WitResult::Ok(rep) = harness.gc(InvokeOpts::default()).await.unwrap() else {
                panic!("授权插件 gc 应成功");
            };
            assert_eq!(rep.removed_blobs, 0);

            // 宿主上下文（host@1.0.0# 空 tag）直接触发 gc 也应获准成功
            let host_ctx = kernel.host_context();
            let host_svc = host_ctx
                .lookup_one(
                    "zpf.blob/store@^1",
                    None,
                    zpf_kernel::router::BindMode::Rebindable,
                )
                .expect("宿主应能按 [host].requires 查找 zpf.blob/store");
            let host_reply = host_ctx
                .invoke(
                    host_svc,
                    "gc",
                    Bytes::from_static(&[0xa0]),
                    zpf_kernel::instance::Codec::Cbor,
                    zpf_kernel::router::InvokeOpts::default(),
                )
                .await
                .expect("宿主直接调用 gc 传输层不应失败");
            let host_gc: WitResult<zpf_blob::bindings::zpf_blob::store::GcReport, BlobError> =
                zpf_codec::serde_support::from_slice(&host_reply.payload)
                    .expect("解析宿主 gc 返回值");
            assert_eq!(
                host_gc,
                WitResult::Ok(zpf_blob::bindings::zpf_blob::store::GcReport {
                    removed_blobs: 0,
                    reclaimed_bytes: 0,
                })
            );

            kernel.shutdown().await;
        }

        // 模拟异常崩溃遗留 tmp 临时文件
        let stale_tmp = blob_dir.join("tmp").join("crashed-writer.tmp");
        std::fs::write(&stale_tmp, b"incomplete-crash-data").unwrap();

        // 第二轮启动：验证崩溃恢复自动清理 tmp 并完整保留 Blob 与 pin
        {
            let kernel = Kernel::builder()
                .contracts(Arc::new(DirContractRegistry::open(&contracts_dir)))
                .plugin(
                    PluginSpec::static_native(&PLUGIN)
                        .unwrap()
                        .with_config(Bytes::from(blob_cfg)),
                )
                .plugin(
                    PluginSpec::static_native(&HARNESS_PLUGIN)
                        .unwrap()
                        .with_config(Bytes::from_static(b"acl-harness-2")),
                )
                .build()
                .unwrap();

            kernel.start().await.unwrap();
            let harness_ctx = take_harness_ctx("acl-harness-2");
            let harness = StoreClient::lookup(&harness_ctx, None).unwrap();

            assert!(!stale_tmp.exists(), "重启恢复应自动清理残留 tmp 文件");
            let WitResult::Ok(blob) = harness
                .open(expected_hash.clone(), InvokeOpts::default())
                .await
                .unwrap()
            else {
                panic!("重启恢复后应能打开持久化 Blob");
            };
            let meta = blob.meta(InvokeOpts::default()).await.unwrap();
            assert_eq!(meta.pin_count, 1);
            assert_eq!(read_all_chunks(&blob, 0, None).await.unwrap(), payload);

            drop(blob);
            kernel.shutdown().await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn same_storage_dir_stateful_upgrade_preserves_inflight_writer_tmp_files() {
        let tmp = tempfile::tempdir().unwrap();
        let blob_dir = tmp.path().join("blobs");
        let contracts_dir = prepare_contracts_dir(tmp.path());
        let blob_cfg = format!(
            "storage_dir = {:?}\nmanagers = [\"demo.harness\"]\n",
            blob_dir
        );
        let token = "native-same-dir-upgrade";

        let kernel = Kernel::builder()
            .contracts(Arc::new(DirContractRegistry::open(&contracts_dir)))
            .plugin(
                PluginSpec::static_native(&PLUGIN)
                    .unwrap()
                    .with_config(Bytes::from(blob_cfg.clone())),
            )
            .plugin(
                PluginSpec::static_native(&HARNESS_PLUGIN)
                    .unwrap()
                    .with_config(Bytes::from_static(token.as_bytes())),
            )
            .build()
            .unwrap();

        kernel.start().await.unwrap();
        let ctx = take_harness_ctx(token);
        let client = StoreClient::lookup(&ctx, None).unwrap();

        // 1) v1 先提交一个既有对象
        let existing = b"existing-before-same-dir-upgrade".to_vec();
        let existing_hash = blake3::hash(&existing).to_hex().to_string();
        let WitResult::Ok(ew) = client.create(InvokeOpts::default()).await.unwrap() else {
            panic!("create 应成功");
        };
        assert_eq!(
            ew.write(existing.clone(), InvokeOpts::default())
                .await
                .unwrap(),
            WitResult::Ok(())
        );
        drop(
            match ew
                .finish("text/plain".into(), InvokeOpts::default())
                .await
                .unwrap()
            {
                WitResult::Ok(b) => b,
                other => panic!("finish 应成功: {other:?}"),
            },
        );
        drop(ew);

        // 2) v1 打开在途 writer 并写入第一段分块（不 finish）
        let part1 = b"inflight-part-1-".to_vec();
        let part2 = b"inflight-part-2".to_vec();
        let mut combined = part1.clone();
        combined.extend_from_slice(&part2);
        let combined_hash = blake3::hash(&combined).to_hex().to_string();

        let WitResult::Ok(inflight) = client.create(InvokeOpts::default()).await.unwrap() else {
            panic!("create 在途 writer 应成功");
        };
        assert_eq!(
            inflight.write(part1, InvokeOpts::default()).await.unwrap(),
            WitResult::Ok(())
        );
        let before_tmp = list_tmp_files(&blob_dir.join("tmp"));
        assert_eq!(before_tmp.len(), 1, "应存在 1 个在途 write-*.tmp 文件");
        let inflight_file = before_tmp[0].clone();

        // 3) 触发同 storage_dir 的 v2.init()（会在 BlobStore::open 之后因 register 失败而回滚）
        let v2_fail = build_blob_v2_fail_after_open_static();
        let upgrade_err = kernel
            .upgrade_with_spec(
                "zpf.blob",
                PluginSpec::static_native(v2_fail)
                    .unwrap()
                    .with_config(Bytes::from(blob_cfg.clone())),
            )
            .await;
        assert!(upgrade_err.is_err(), "注册错误接口的 v2 应回滚");
        assert!(
            inflight_file.exists(),
            "同目录 v2.init() 绝不能删除活跃 v1 的在途临时文件: {}",
            inflight_file.display()
        );

        // 4) v1 在途写入继续追加并正常 finish
        assert_eq!(
            inflight.write(part2, InvokeOpts::default()).await.unwrap(),
            WitResult::Ok(())
        );
        let WitResult::Ok(combined_blob) = inflight
            .finish("application/octet-stream".into(), InvokeOpts::default())
            .await
            .unwrap()
        else {
            panic!("在途 writer 在同目录 v2.init() 后仍应正常 finish");
        };
        assert_eq!(
            combined_blob.hash(InvokeOpts::default()).await.unwrap(),
            combined_hash
        );
        drop(combined_blob);
        drop(inflight);

        // 5) 执行正式同目录有状态蓝绿升级，验证 v2 可读取升级前对象与在途完成对象，并可继续写入
        let v2_ok = build_blob_v2_static();
        kernel
            .upgrade_with_spec(
                "zpf.blob",
                PluginSpec::static_native(v2_ok)
                    .unwrap()
                    .with_config(Bytes::from(blob_cfg)),
            )
            .await
            .unwrap();

        let WitResult::Ok(b_old) = client
            .open(existing_hash, InvokeOpts::default())
            .await
            .unwrap()
        else {
            panic!("v2 应读到既有对象");
        };
        assert_eq!(read_all_chunks(&b_old, 0, None).await.unwrap(), existing);
        drop(b_old);

        let WitResult::Ok(b_inflight) = client
            .open(combined_hash, InvokeOpts::default())
            .await
            .unwrap()
        else {
            panic!("v2 应读到在途完成对象");
        };
        assert_eq!(
            read_all_chunks(&b_inflight, 0, None).await.unwrap(),
            combined
        );
        drop(b_inflight);

        let after_data = b"written-on-v2".to_vec();
        let WitResult::Ok(w2) = client.create(InvokeOpts::default()).await.unwrap() else {
            panic!("v2 create 应成功");
        };
        assert_eq!(
            w2.write(after_data.clone(), InvokeOpts::default())
                .await
                .unwrap(),
            WitResult::Ok(())
        );
        let WitResult::Ok(b_new) = w2
            .finish("text/plain".into(), InvokeOpts::default())
            .await
            .unwrap()
        else {
            panic!("v2 finish 应成功");
        };
        assert_eq!(read_all_chunks(&b_new, 0, None).await.unwrap(), after_data);
        drop(b_new);
        drop(w2);

        kernel.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn corrupted_and_missing_disk_files_report_expected_error_layers() {
        let tmp = tempfile::tempdir().unwrap();
        let blob_dir = tmp.path().join("blobs");
        let contracts_dir = prepare_contracts_dir(tmp.path());
        let token = "native-corrupt-case";

        let kernel = Kernel::builder()
            .contracts(Arc::new(DirContractRegistry::open(&contracts_dir)))
            .plugin(
                PluginSpec::static_native(&PLUGIN)
                    .unwrap()
                    .with_config(Bytes::from(format!(
                        "storage_dir = {:?}\nread_chunk_size = 1024\n",
                        blob_dir
                    ))),
            )
            .plugin(
                PluginSpec::static_native(&HARNESS_PLUGIN)
                    .unwrap()
                    .with_config(Bytes::from_static(token.as_bytes())),
            )
            .build()
            .unwrap();

        kernel.start().await.unwrap();
        let ctx = take_harness_ctx(token);
        let client = StoreClient::lookup(&ctx, None).unwrap();

        // 准备小对象（单块 <= 1024）与大对象（多块 = 4096 > 1024）
        let small_data = b"integrity-test-payload".to_vec();
        let WitResult::Ok(ws) = client.create(InvokeOpts::default()).await.unwrap() else {
            panic!("create 应成功");
        };
        ws.write(small_data.clone(), InvokeOpts::default())
            .await
            .unwrap();
        let WitResult::Ok(small_blob) = ws
            .finish("text/plain".into(), InvokeOpts::default())
            .await
            .unwrap()
        else {
            panic!("finish 应成功");
        };
        let small_hash = small_blob.hash(InvokeOpts::default()).await.unwrap();
        let small_zst_path = blob_dir
            .join("objects")
            .join(&small_hash[0..2])
            .join(&small_hash[2..4])
            .join(format!("{small_hash}.zst"));
        drop(ws);

        let multi_data = make_pattern(77, 4096);
        let WitResult::Ok(wm) = client.create(InvokeOpts::default()).await.unwrap() else {
            panic!("create 应成功");
        };
        wm.write(multi_data.clone(), InvokeOpts::default())
            .await
            .unwrap();
        let WitResult::Ok(multi_blob) = wm
            .finish("application/octet-stream".into(), InvokeOpts::default())
            .await
            .unwrap()
        else {
            panic!("finish 应成功");
        };
        let multi_hash = multi_blob.hash(InvokeOpts::default()).await.unwrap();
        let multi_zst_path = blob_dir
            .join("objects")
            .join(&multi_hash[0..2])
            .join(&multi_hash[2..4])
            .join(format!("{multi_hash}.zst"));
        drop(wm);

        // 1) 空文件：首帧前业务错误 BlobError::Corrupted
        std::fs::write(&small_zst_path, b"").unwrap();
        let empty_err = small_blob
            .read(0, None, InvokeOpts::default())
            .await
            .expect("首帧前空文件不应上升为传输层故障")
            .expect_err("应返回 Corrupted");
        assert!(
            matches!(empty_err, BlobError::Corrupted(_)),
            "空文件期望 Corrupted，实际: {empty_err:?}"
        );

        // 2) 坏魔数文件：首帧前业务错误 BlobError::Corrupted
        std::fs::write(&small_zst_path, b"not-a-valid-zstd-frame").unwrap();
        let bad_magic_err = small_blob
            .read(0, None, InvokeOpts::default())
            .await
            .expect("首帧前坏魔数不应上升为传输层故障")
            .expect_err("应返回 Corrupted");
        assert!(
            matches!(bad_magic_err, BlobError::Corrupted(_)),
            "坏魔数期望 Corrupted，实际: {bad_magic_err:?}"
        );

        // 3) offset > 0 前缀损坏（截断合法帧）：首帧前业务错误 BlobError::Corrupted
        let valid_multi_zst = std::fs::read(&multi_zst_path).unwrap();
        std::fs::write(&small_zst_path, &valid_multi_zst[..2]).unwrap();
        let prefix_err = small_blob
            .read(8, None, InvokeOpts::default())
            .await
            .expect("offset > 0 前缀损坏不应上升为传输层故障")
            .expect_err("应返回 Corrupted");
        assert!(
            matches!(prefix_err, BlobError::Corrupted(_)),
            "前缀损坏期望 Corrupted，实际: {prefix_err:?}"
        );

        // 4) 单块全量读取等长篡改：发首帧前即完成尾部与 BLAKE3 校验，返回 BlobError::Corrupted
        let small_tampered = zstd::stream::encode_all(&b"TAMPERED-test-payload!"[..], 3).unwrap();
        std::fs::write(&small_zst_path, small_tampered).unwrap();
        let single_tamper_err = small_blob
            .read(0, None, InvokeOpts::default())
            .await
            .expect("单块篡改应在首帧前检出并返回业务错误")
            .expect_err("应返回 Corrupted");
        assert!(
            matches!(single_tamper_err, BlobError::Corrupted(ref msg) if msg.contains("BLAKE3")),
            "单块篡改期望含 BLAKE3 的 Corrupted，实际: {single_tamper_err:?}"
        );

        // 5) 多块全量读取尾部篡改：首块已发送，中途/尾部校验失败返回传输层 ErrorCode::Internal
        let mut multi_tampered_raw = multi_data.clone();
        *multi_tampered_raw.last_mut().unwrap() ^= 0xFF;
        let multi_tampered_zst = zstd::stream::encode_all(&multi_tampered_raw[..], 3).unwrap();
        std::fs::write(&multi_zst_path, multi_tampered_zst).unwrap();

        let mut rx = multi_blob
            .read(0, None, InvokeOpts::default())
            .await
            .expect("多块流首块有效时应成功打开")
            .expect("首帧应为 ok");
        let mut saw_err = false;
        while let Some(frame) = rx.recv().await {
            if let Err(err) = frame {
                assert_eq!(err.code, ErrorCode::Internal);
                assert!(
                    err.message.contains("BLAKE3"),
                    "错误消息应指明 BLAKE3 校验失败: {err}"
                );
                saw_err = true;
                break;
            }
        }
        assert!(saw_err, "多块磁盘内容被篡改时全量流式读取必须报错终止");

        // 6) 底层文件在首帧前缺失（含空区间 to_read == 0），必须通过首帧返回业务错误 BlobError::Corrupted
        std::fs::remove_file(&small_zst_path).unwrap();
        let missing_err = small_blob
            .read(0, None, InvokeOpts::default())
            .await
            .expect("首帧前文件缺失不应上升为传输层故障")
            .expect_err("应返回 BlobError::Corrupted");
        assert!(
            matches!(missing_err, BlobError::Corrupted(_)),
            "期望 Corrupted，实际: {missing_err:?}"
        );
        let missing_empty_err = small_blob
            .read(small_data.len() as u64, Some(0), InvokeOpts::default())
            .await
            .expect("空区间底层文件缺失不应上升为传输层故障")
            .expect_err("空区间底层文件缺失也应返回 BlobError::Corrupted");
        assert!(
            matches!(missing_empty_err, BlobError::Corrupted(_)),
            "空区间缺失期望 Corrupted，实际: {missing_empty_err:?}"
        );

        drop(small_blob);
        drop(multi_blob);
        kernel.shutdown().await;
    }
}
