//! Wasm 组件预编译落盘缓存与双引擎（按需 `fuel`）集成测试。

mod common;

use std::fs;
use std::time::Duration;

use tempfile::TempDir;
use zpf_abi::status;
use zpf_loader_wasm::{wasm_cache_stats, TestInstance};

use common::{permissions_for, probe_wasm};

#[tokio::test]
async fn precompiled_cache_hits_across_plugins_separates_fuel_and_recovers_from_corruption() {
    let wasm = probe_wasm();
    let temp = TempDir::new().expect("创建临时目录");
    let cache_dir = temp.path().join(".zpf/cache/wasm");

    // 1. 首次装入（无 fuel）：应触发 cache miss 并在 `.zpf/cache/wasm/` 下生成 `.cwasm`
    let (hits0, misses0) = wasm_cache_stats();
    let perms_a = permissions_for(&temp, "demo-a");
    let inst_a = TestInstance::open(&wasm, perms_a.as_bytes(), None, None)
        .await
        .expect("首次装入 demo-a");
    assert_eq!(inst_a.begin_init().recv().unwrap(), status::OK);
    assert_eq!(inst_a.begin_start().recv().unwrap(), status::OK);
    let code_a = inst_a
        .begin_call(1, "slot-ping", b"one")
        .recv_timeout(Duration::from_secs(2))
        .unwrap();
    assert_eq!(code_a, status::OK);
    inst_a.destroy();

    let (hits1, misses1) = wasm_cache_stats();
    assert!(misses1 > misses0, "首次装入必须产生缓存未命中");
    assert!(
        cache_dir.is_dir(),
        "应当在 $DATA/cache/wasm 创建共享缓存目录"
    );
    let entries_after_first: Vec<_> = fs::read_dir(&cache_dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("cwasm"))
        .collect();
    assert_eq!(entries_after_first.len(), 1);

    // 2. 同一应用数据根下的第二个插件（无 fuel）：直接命中共享 `.cwasm` 缓存
    let perms_b = permissions_for(&temp, "demo-b");
    let inst_b = TestInstance::open(&wasm, perms_b.as_bytes(), None, None)
        .await
        .expect("二次装入 demo-b 命中缓存");
    assert_eq!(inst_b.begin_init().recv().unwrap(), status::OK);
    assert_eq!(inst_b.begin_start().recv().unwrap(), status::OK);
    inst_b.destroy();

    let (hits2, misses2) = wasm_cache_stats();
    assert_eq!(hits2, hits1 + 1, "同内容无 fuel 二次装入应命中预编译缓存");
    assert_eq!(misses2, misses1, "不应重新编译");

    // 3. 开启 `fuel = 100000`：使用独立 fuel 引擎与独立缓存键，生成第 2 个 `.cwasm`
    let perms_fuel = permissions_for(&temp, "demo-fuel");
    let inst_fuel1 = TestInstance::open_with_options(
        &wasm,
        perms_fuel.as_bytes(),
        b"fuel = 100000\n",
        0,
        None,
        None,
    )
    .await
    .expect("装入带 fuel 的组件");
    assert_eq!(inst_fuel1.begin_init().recv().unwrap(), status::OK);
    assert_eq!(inst_fuel1.begin_start().recv().unwrap(), status::OK);
    inst_fuel1.destroy();

    let entries_after_fuel: Vec<_> = fs::read_dir(&cache_dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("cwasm"))
        .collect();
    assert_eq!(
        entries_after_fuel.len(),
        2,
        "开启 fuel 与未开启 fuel 必须使用不同的缓存文件"
    );

    // 再次装入带 fuel 的组件应命中缓存
    let (hits3, _) = wasm_cache_stats();
    let inst_fuel2 = TestInstance::open_with_options(
        &wasm,
        perms_fuel.as_bytes(),
        b"fuel = 50000\n",
        0,
        None,
        None,
    )
    .await
    .expect("二次装入带 fuel 的组件");
    inst_fuel2.destroy();
    let (hits4, _) = wasm_cache_stats();
    assert_eq!(hits4, hits3 + 1);

    // 4. 破坏全部 `.cwasm` 文件：加载器应自动删除坏文件、回退重新编译并重新落盘有效缓存
    for entry in &entries_after_fuel {
        fs::write(entry.path(), b"corrupted-cwasm-payload").unwrap();
    }
    let (_, misses_before_corrupt) = wasm_cache_stats();
    let inst_recovered = TestInstance::open(&wasm, perms_a.as_bytes(), None, None)
        .await
        .expect("损坏缓存应自动回退重编成功");
    assert_eq!(inst_recovered.begin_init().recv().unwrap(), status::OK);
    assert_eq!(inst_recovered.begin_start().recv().unwrap(), status::OK);
    inst_recovered.destroy();
    let (_, misses_after_corrupt) = wasm_cache_stats();
    assert_eq!(misses_after_corrupt, misses_before_corrupt + 1);
    let _ = hits0;
}
