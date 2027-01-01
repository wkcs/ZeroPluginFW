//! `zpf.blob` 跨运行时一致性测试（`native` ↔ `proc` 三组合矩阵）。
//!
//! 复用同一份未修改的 `zpf.blob` 与 `test.blobclient` cdylib，通过 `loader_override = "proc"` 验证：
//! 1. `native_provider_native_consumer`（基线）
//! 2. `native_provider_proc_consumer`（进程外消费者经 ZPP 读写 20 MiB Blob、传递句柄与流式读取）
//! 3. `proc_provider_native_consumer`（`zpf.blob` 运行在进程外 OS 沙箱内落盘 `$DATA/blobs` 并服务 native 消费者）

mod common;

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use blob_client::bindings::test_blobclient::driver::DriverClient;
use blob_client::bindings::zpf_blob::store::{BlobError, StoreClient};
use bytes::Bytes;
use common::dynamic::{plugin_host_bin_path, workspace_root, App};
use zpf_codec::WitResult;
use zpf_conformance::manifests::PUBLISHER;
use zpf_kernel::kernel::{Kernel, PluginSpec};
use zpf_kernel::state::PluginState;
use zpf_sdk::prelude::*;

fn blob_plugin_target_dir() -> PathBuf {
    workspace_root()
        .join("target")
        .join("zpf-conformance-blob-plugins")
}

fn build_blob_cdylibs_once() -> &'static Path {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT.get_or_init(|| {
        let root = workspace_root();
        let target_dir = blob_plugin_target_dir();
        let output = Command::new(env!("CARGO"))
            .current_dir(&root)
            .arg("build")
            .arg("--manifest-path")
            .arg(root.join("Cargo.toml"))
            .arg("--target-dir")
            .arg(&target_dir)
            .arg("--offline")
            .arg("--features")
            .arg("zpf-blob/zpf_export,blob-client/zpf_export")
            .arg("-p")
            .arg("zpf-blob")
            .arg("-p")
            .arg("blob-client")
            .output()
            .expect("启动 cargo build 构建 zpf-blob 与 blob-client 失败");
        assert!(
            output.status.success(),
            "构建 zpf-blob / blob-client cdylib 失败（{}）:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        target_dir.join("debug")
    })
}

fn cdylib_path(crate_name: &str) -> PathBuf {
    let file = format!(
        "{}{}{}",
        std::env::consts::DLL_PREFIX,
        crate_name.replace('-', "_"),
        std::env::consts::DLL_SUFFIX
    );
    let p = build_blob_cdylibs_once().join(file);
    assert!(p.is_file(), "找不到动态库产物 {}", p.display());
    p
}

fn harness_ctxs() -> &'static Mutex<HashMap<String, HostContext>> {
    static TABLE: OnceLock<Mutex<HashMap<String, HostContext>>> = OnceLock::new();
    TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

struct CrossHarness;

#[zpf_sdk::async_trait]
impl Plugin for CrossHarness {
    async fn init(ctx: &HostContext) -> Result<Self> {
        let token = String::from_utf8_lossy(ctx.config()).trim().to_string();
        harness_ctxs().lock().unwrap().insert(token, ctx.clone());
        Ok(Self)
    }

    async fn invoke(&self, _call: Call) -> Result<Reply> {
        Err(Error::invalid_argument("demo.harness 不提供服务端方法"))
    }
}

static CROSS_HARNESS: StaticPlugin = static_plugin::<CrossHarness>(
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
"test.blobclient" = "^1.0"

[[requires]]
interface = "zpf.blob/store@^1"

[[requires]]
interface = "test.blobclient/driver@^1"
"#,
);

fn expected_pattern_range_hash(seed: u8, offset: u64, len: u64) -> String {
    let mut hasher = blake3::Hasher::new();
    let mut done = 0u64;
    let mut buf = vec![0u8; 64 * 1024];
    while done < len {
        let take = usize::try_from(len - done)
            .unwrap_or(buf.len())
            .min(buf.len());
        for (i, b) in buf[..take].iter_mut().enumerate() {
            let pos = offset + done + i as u64;
            let mixed = pos
                .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                .wrapping_add(u64::from(seed));
            *b = ((mixed >> 24) ^ mixed) as u8;
        }
        hasher.update(&buf[..take]);
        done += take as u64;
    }
    hasher.finalize().to_hex().to_string()
}

/// 递归收集 `tmp/`（含各实例专属子目录 `inst-<pid>-<seq>/`）下所有 `.tmp` 临时文件，
/// 跳过存活实例锁文件 `.alive`。
fn collect_tmp_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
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

#[derive(Clone, Copy)]
enum BlobTopology {
    NativeNative,
    NativeProc,
    ProcNative,
}

async fn run_cross_runtime_suite(topology: BlobTopology, case_token: &str) {
    let app = App::new();
    let blob_lib = cdylib_path("zpf-blob");
    let client_lib = cdylib_path("blob-client");
    let host_bin = plugin_host_bin_path();

    app.install("zpf-blob", zpf_blob::PLUGIN.manifest, &blob_lib);
    app.install("blob-client", blob_client::PLUGIN.manifest, &client_lib);

    // 预先创建 $DATA/blobs 目录，保证 Linux Landlock（add_path_rule_if_exists）与 macOS SBPL 沙箱能准确绑定规则
    let data_blobs = app.path().join(".zpf/blobs");
    fs::create_dir_all(&data_blobs).unwrap();

    let (blob_loader_opt, client_loader_opt) = match topology {
        BlobTopology::NativeNative => ("", ""),
        BlobTopology::NativeProc => ("", ", loader_override = \"proc\""),
        BlobTopology::ProcNative => (", loader_override = \"proc\"", ""),
    };

    // 刻意设置流单帧上限 max_frame_size = "32KiB"（小于 zpf.blob 默认 read_chunk_size = 64 KiB），
    // 验证全量与区间流式读取在三种拓扑下均自动按 max_frame_size - 16 自适应分帧。
    let profile = format!(
        r#"schema = 1

[app]
name = "blob-cross-runtime"

[publishers]
official = {{ key = "{PUBLISHER}" }}

[sources]
catalogs = ["dir:./plugins"]

[kernel]
max_frame_size = "32KiB"

[plugins]
"zpf.loader.proc" = {{ version = "^1", config = {{ host_bin = {host_bin:?} }} }}
"zpf.blob" = {{ version = "^1"{blob_loader_opt}, config = {{ storage_dir = {storage:?}, managers = ["demo.harness"] }} }}
"test.blobclient" = {{ version = "^1"{client_loader_opt} }}

[grants."zpf.blob"]
"fs.read" = ["$DATA/blobs"]
"fs.write" = ["$DATA/blobs"]
"#,
        storage = data_blobs.display().to_string(),
    );
    fs::write(app.profile_path(), profile).unwrap();

    let harness_spec = PluginSpec::static_native(&CROSS_HARNESS)
        .unwrap()
        .with_config(Bytes::from(case_token.to_string()));

    let kernel: Kernel = app
        .boot()
        .static_plugin(&zpf_loader_proc::PLUGIN)
        .into_builder()
        .expect("Boot 解析配置失败")
        .plugin(harness_spec)
        .build()
        .expect("构建内核失败");

    kernel.start().await.expect("启动内核失败");
    for name in ["zpf.blob", "test.blobclient", "demo.harness"] {
        assert_eq!(
            kernel.state(name),
            Some(PluginState::Active),
            "插件 {name} 状态异常: {:?}",
            kernel.status()
        );
    }

    let ctx = harness_ctxs()
        .lock()
        .unwrap()
        .remove(case_token)
        .expect("应已获取 demo.harness HostContext");
    let store = StoreClient::lookup(&ctx, None).unwrap();
    let driver = DriverClient::lookup(&ctx, None).unwrap();

    // 1) 分块写入 20 MiB（跨越 16 MiB max_payload_size 上限，5 × 4 MiB）
    let total_bytes: u64 = 20 * 1024 * 1024;
    let chunk_size: u64 = 4 * 1024 * 1024;
    let seed = 7u8;
    let expected_full_hash = expected_pattern_range_hash(seed, 0, total_bytes);

    let WitResult::Ok((hash, size)) = driver
        .write_pattern(
            seed,
            total_bytes,
            chunk_size,
            "application/octet-stream".into(),
            InvokeOpts::default(),
        )
        .await
        .expect("跨运行时分块写入传输层应成功")
    else {
        panic!("write_pattern 业务结果应为 Ok");
    };
    assert_eq!(size, total_bytes);
    assert_eq!(hash, expected_full_hash);

    // 验证已实际落盘到 $DATA/blobs/objects/<h[0..2]>/<h[2..4]>/<hash>.zst
    let zst_file = data_blobs
        .join("objects")
        .join(&hash[0..2])
        .join(&hash[2..4])
        .join(format!("{hash}.zst"));
    assert!(
        zst_file.is_file(),
        "Blob 压缩文件应落盘在 {}",
        zst_file.display()
    );

    // 2) 内容寻址去重：重复写入相同内容（不同 MIME），返回相同哈希且保留首次不可变元信息
    let dedup_len: u64 = 128 * 1024;
    let dedup_seed = 19u8;
    let expected_dedup_hash = expected_pattern_range_hash(dedup_seed, 0, dedup_len);
    let WitResult::Ok((dedup_h1, dedup_s1)) = driver
        .write_pattern(
            dedup_seed,
            dedup_len,
            64 * 1024,
            "text/plain".into(),
            InvokeOpts::default(),
        )
        .await
        .unwrap()
    else {
        panic!("首次去重写入应成功");
    };
    let WitResult::Ok((dedup_h2, dedup_s2)) = driver
        .write_pattern(
            dedup_seed,
            dedup_len,
            64 * 1024,
            "application/json".into(),
            InvokeOpts::default(),
        )
        .await
        .unwrap()
    else {
        panic!("二次去重写入应成功");
    };
    assert_eq!(dedup_h1, expected_dedup_hash);
    assert_eq!(dedup_h2, expected_dedup_hash);
    assert_eq!(dedup_s1, dedup_len);
    assert_eq!(dedup_s2, dedup_len);
    let WitResult::Ok(dedup_meta) = store
        .stat(expected_dedup_hash.clone(), InvokeOpts::default())
        .await
        .unwrap()
    else {
        panic!("stat 去重对象应成功");
    };
    assert_eq!(
        dedup_meta.mime, "text/plain",
        "内容寻址去重应保留首次写入时的 MIME"
    );

    // 3a) 9 MiB（超出服务端默认 8 MiB 写块上限、未超 16 MiB 传输帧）：三拓扑全部一致返回 biz:ChunkTooLarge
    let chunk_limit_res = driver
        .probe_oversize_write(9 * 1024 * 1024, InvokeOpts::default())
        .await
        .expect("9 MiB 块探测应返回业务错误描述");
    assert!(
        chunk_limit_res.starts_with("biz:ChunkTooLarge(8388608)"),
        "超过服务端 8 MiB 单块上限应返回 ChunkTooLarge，实际: {chunk_limit_res}"
    );

    // 3b) 16 MiB + 4 KiB（超出内核 max_payload_size 与 ZPP 默认 max_frame_size）：
    // - native 消费者路径由内核 Router 直接返回 ResourceExhausted；
    // - proc 消费者路径由 zpf-zpp 发帧前拦截（不断连，当前 zpf-plugin-host 映射为 Unavailable，
    //   未来对齐 ZPF-A 后映射为 ResourceExhausted）。
    let oversize_res = driver
        .probe_oversize_write(16 * 1024 * 1024 + 4096, InvokeOpts::default())
        .await
        .expect("超 16 MiB 探测调用本身应返回结果描述");
    match topology {
        BlobTopology::NativeNative | BlobTopology::ProcNative => {
            assert!(
                oversize_res.starts_with("transport:ResourceExhausted:"),
                "native 消费者超 16 MiB 应由内核返回 ResourceExhausted，实际: {oversize_res}"
            );
        }
        BlobTopology::NativeProc => {
            assert!(
                oversize_res.starts_with("transport:ResourceExhausted:")
                    || oversize_res.starts_with("transport:Unavailable:"),
                "proc 消费者超 16 MiB 应由 ZPP 发帧检查拦截且不断连，实际: {oversize_res}"
            );
        }
    }

    // 4) 跨运行时区间流式读取（受 32 KiB max_frame_size 自动分帧）并核对 BLAKE3
    let range_offset = 5 * 1024 * 1024 + 123;
    let range_len = 512 * 1024 + 77;
    let expected_range_hash = expected_pattern_range_hash(seed, range_offset, range_len);
    let WitResult::Ok((got_len, got_range_hash)) = driver
        .read_range_hash(
            hash.clone(),
            range_offset,
            Some(range_len),
            InvokeOpts::default(),
        )
        .await
        .unwrap()
    else {
        panic!("read_range_hash 应成功");
    };
    assert_eq!(got_len, range_len);
    assert_eq!(got_range_hash, expected_range_hash);

    // 5) 跨运行时能力对象零拷贝透传：open_and_return(own) -> inspect_borrowed(borrow) -> relay_owned(own) -> consume_owned(own)
    let WitResult::Ok(owned_blob) = driver
        .open_and_return(hash.clone(), InvokeOpts::default())
        .await
        .unwrap()
    else {
        panic!("open_and_return 应返回 own<blob>");
    };

    let WitResult::Ok((b_hash, b_size, b_mime)) = driver
        .inspect_borrowed(&owned_blob, InvokeOpts::default())
        .await
        .unwrap()
    else {
        panic!("inspect_borrowed 应成功");
    };
    assert_eq!(b_hash, hash);
    assert_eq!(b_size, total_bytes);
    assert_eq!(b_mime, "application/octet-stream");

    // 借用后原 own<blob> 依然有效，将其零拷贝中继过 test.blobclient 再交给最终消费（全量 20 MiB 32 KiB 自适应分帧）
    let relayed_blob = driver
        .relay_owned(owned_blob, InvokeOpts::default())
        .await
        .expect("relay_owned 透传 own<blob> 应成功");
    let WitResult::Ok((consumed_len, consumed_hash)) = driver
        .consume_owned(relayed_blob, InvokeOpts::default())
        .await
        .unwrap()
    else {
        panic!("consume_owned 应成功");
    };
    assert_eq!(consumed_len, total_bytes);
    assert_eq!(consumed_hash, expected_full_hash);

    // 6) 跨运行时遗弃 writer：验证 $release 清理实例临时目录中的所有 .tmp 文件
    let WitResult::Ok(()) = driver
        .abandon_writer(16 * 1024, InvokeOpts::default())
        .await
        .unwrap()
    else {
        panic!("abandon_writer 应成功");
    };
    let mut tmp_clean = false;
    for _ in 0..40 {
        if list_tmp_files(&data_blobs.join("tmp")).is_empty() {
            tmp_clean = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        tmp_clean,
        "跨运行时丢弃未完成 writer 后 tmp 目录下应无残留 .tmp 文件，实际残留: {:?}",
        list_tmp_files(&data_blobs.join("tmp"))
    );

    // 7) 跨运行时 live_handles 保护、命名空间 pin / unpin 与 gc 权限隔离联合验证
    // 7a) 持有 20 MiB 对象的活跃 own<blob> 句柄（未 pin），此时 gc 仅应回收已无句柄的去重小对象
    let WitResult::Ok(live_guard_blob) = driver
        .open_and_return(hash.clone(), InvokeOpts::default())
        .await
        .unwrap()
    else {
        panic!("open_and_return 应返回受 live_handles 保护的 own<blob>");
    };
    let mut dedup_reclaimed = 0u64;
    for _ in 0..40 {
        let WitResult::Ok(rep) = store.gc(InvokeOpts::default()).await.unwrap() else {
            panic!("授权管理端调 gc 应成功");
        };
        if rep.removed_blobs > 0 {
            dedup_reclaimed = rep.removed_blobs;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(dedup_reclaimed, 1, "仅应回收已释放句柄的去重测试对象");
    assert!(matches!(
        store
            .stat(expected_dedup_hash, InvokeOpts::default())
            .await
            .unwrap(),
        WitResult::Err(BlobError::NotFound(_))
    ));
    let WitResult::Ok(rep_held) = store.gc(InvokeOpts::default()).await.unwrap() else {
        panic!("授权管理端调 gc 应成功");
    };
    assert_eq!(
        rep_held.removed_blobs, 0,
        "持有活跃 own<blob> 句柄期间未 pin 也不得被 gc 误删"
    );

    // 7b) 由 test.blobclient 加 pin 后释放 live_guard_blob
    assert_eq!(
        driver
            .pin_blob(hash.clone(), "owner-x".into(), InvokeOpts::default())
            .await
            .unwrap(),
        WitResult::Ok(())
    );
    drop(live_guard_blob);

    // 普通插件（未列在 managers）调 gc 必须被拒绝
    let gc_denied = driver.try_gc(InvokeOpts::default()).await.unwrap();
    assert!(
        matches!(gc_denied, WitResult::Err(ref msg) if msg.contains("PermissionDenied")),
        "未授权插件调用 gc 应被拒绝，实际: {gc_denied:?}"
    );

    // demo.harness 试图 unpin 属于 test.blobclient 的 owner-x 不得解除对方 pin
    assert_eq!(
        store
            .unpin(hash.clone(), "owner-x".into(), InvokeOpts::default())
            .await
            .unwrap(),
        WitResult::Ok(())
    );
    let WitResult::Ok(meta_after_foreign_unpin) = store
        .stat(hash.clone(), InvokeOpts::default())
        .await
        .unwrap()
    else {
        panic!("跨命名空间 unpin 后 stat 应成功");
    };
    assert_eq!(
        meta_after_foreign_unpin.pin_count, 1,
        "demo.harness 跨命名空间 unpin 不得影响 test.blobclient 的 pin 计数"
    );
    let WitResult::Ok(rep_pinned) = store.gc(InvokeOpts::default()).await.unwrap() else {
        panic!("授权管理端调 gc 应成功");
    };
    assert_eq!(
        rep_pinned.removed_blobs, 0,
        "对方命名空间仍持有 pin，不应被回收"
    );

    // 由 test.blobclient 自己 unpin 后，等待 $release 落定，gc 彻底回收
    assert_eq!(
        driver
            .unpin_blob(hash.clone(), "owner-x".into(), InvokeOpts::default())
            .await
            .unwrap(),
        WitResult::Ok(())
    );
    let mut removed = 0u64;
    for _ in 0..40 {
        let WitResult::Ok(rep) = store.gc(InvokeOpts::default()).await.unwrap() else {
            panic!("gc 应成功");
        };
        if rep.removed_blobs > 0 {
            removed = rep.removed_blobs;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(removed, 1, "unpin 且释放全部句柄后 gc 应回收该 Blob");
    assert!(matches!(
        store.stat(hash, InvokeOpts::default()).await.unwrap(),
        WitResult::Err(BlobError::NotFound(_))
    ));

    kernel.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_provider_native_consumer() {
    run_cross_runtime_suite(BlobTopology::NativeNative, "blob-xrt-native-native").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_provider_proc_consumer() {
    run_cross_runtime_suite(BlobTopology::NativeProc, "blob-xrt-native-proc").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proc_provider_native_consumer() {
    run_cross_runtime_suite(BlobTopology::ProcNative, "blob-xrt-proc-native").await;
}
