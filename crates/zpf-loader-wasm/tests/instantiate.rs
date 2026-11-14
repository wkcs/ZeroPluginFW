//! 装入 `echo-provider-wasm` 并做一次一元调用。
//!
//! guest 不在工作区成员里，所以这里自己调用 `cargo build`。
//! 权限 TOML 的最后一项 `fs.write` 指向临时目录，避免在源码树里创建 `.zpf`。

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use zpf_abi::status;
use zpf_loader_wasm::{HoldGate, TestInstance};

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("工作区根目录")
}

fn target_installed() -> bool {
    let output = Command::new("rustc")
        .args(["--print", "sysroot"])
        .output()
        .expect("运行 rustc");
    if !output.status.success() {
        return false;
    }
    let sysroot = PathBuf::from(String::from_utf8_lossy(&output.stdout).trim());
    sysroot.join("lib/rustlib/wasm32-wasip2").is_dir()
}

fn guest_artifact(root: &Path) -> PathBuf {
    let target = std::env::var_os("CARGO_TARGET_DIR").map_or_else(
        || root.join("crates/zpf-conformance/plugins/echo-provider-wasm/target"),
        PathBuf::from,
    );
    target.join("wasm32-wasip2/debug/echo_provider_wasm.wasm")
}

fn build_guest(root: &Path) -> PathBuf {
    static BUILD: Mutex<()> = Mutex::new(());
    let _guard = BUILD.lock().unwrap_or_else(|err| err.into_inner());
    if !target_installed() {
        panic!("缺少 wasm32-wasip2 目标，请先执行 rustup target add wasm32-wasip2");
    }
    let manifest = root.join("crates/zpf-conformance/plugins/echo-provider-wasm/Cargo.toml");
    let output = Command::new("cargo")
        .args([
            "build",
            "--manifest-path",
            manifest.to_str().expect("清单路径是 UTF-8"),
            "--target",
            "wasm32-wasip2",
            "--offline",
        ])
        .current_dir(root)
        .output()
        .expect("启动 cargo 构建 guest");
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if !output.status.success() {
        if combined.contains("can't find crate")
            || combined.contains("target may not be installed")
            || combined.contains("is not installed")
        {
            panic!("构建 wasm guest 失败。请执行 rustup target add wasm32-wasip2\n{combined}");
        }
        panic!("构建 wasm guest 失败:\n{combined}");
    }
    let artifact = guest_artifact(root);
    assert!(
        artifact.is_file(),
        "找不到组件产物 {}。构建输出:\n{combined}",
        artifact.display()
    );
    artifact
}

fn wasm_path() -> PathBuf {
    static WASM: OnceLock<PathBuf> = OnceLock::new();
    WASM.get_or_init(|| build_guest(&workspace_root())).clone()
}

/// `"fs.write"` 是带点的键，最后一项才是要自动创建的数据根目录。
fn permissions(data: &Path) -> String {
    format!("\"fs.write\" = [{:?}]\n", data.display().to_string())
}

fn permissions_with_decoy(decoy: &Path, data: &Path) -> String {
    format!(
        "\"fs.write\" = [{:?}, {:?}]\n",
        decoy.display().to_string(),
        data.display().to_string()
    )
}

fn temp_pair(name: &str) -> (PathBuf, PathBuf) {
    let root = std::env::temp_dir().join(format!(
        "zpf-loader-wasm-{}-{}-{}",
        name,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("时钟")
            .as_nanos()
    ));
    let decoy = root.join("plugins").join("logs");
    let data = root.join("plugin-data");
    (decoy, data)
}

#[tokio::test]
async fn 回显载荷带有_guest_标记() {
    let wasm = wasm_path();
    let (decoy, data) = temp_pair("echo");
    let bad_perms = permissions_with_decoy(&decoy, &data);
    let err = zpf_loader_wasm::load_for_test(&wasm, bad_perms.as_bytes(), None)
        .await
        .err()
        .expect("非最后一项的缺失路径必须拒绝装入");
    assert!(err.contains(&decoy.display().to_string()), "{err}");
    assert!(
        !decoy.exists(),
        "含 /plugins/ 但不是最后一项的路径不应被创建"
    );

    let perms = permissions(&data);
    let loaded = zpf_loader_wasm::load_for_test(&wasm, perms.as_bytes(), None)
        .await
        .expect("装入组件");
    assert!(data.is_dir(), "fs.write 的最后一项应被创建");
    let got = loaded.invoke(b"hi").await.expect("一元调用");
    assert_eq!(got, b"hi|zpf-guest");
}

#[tokio::test]
async fn 销毁前等待阻塞的宿主导入() {
    let wasm = wasm_path();
    let (_decoy, data) = temp_pair("destroy");
    let perms = permissions(&data);
    let gate = HoldGate::new();
    let inst = TestInstance::open(&wasm, perms.as_bytes(), Some(gate.clone()), None)
        .await
        .expect("装入组件");
    assert!(data.is_dir(), "测试不应落到 crate 目录下的 .zpf");
    let done = inst.begin_hold(7, b"block");
    gate.wait_entered();
    assert!(
        !gate.has_exited(),
        "调用还停在宿主导入里，destroy 之前不应退出"
    );

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        inst.destroy();
        let _ = tx.send(());
    });
    rx.recv_timeout(Duration::from_secs(10))
        .expect("destroy 没有在在途调用结束后返回");
    assert!(gate.has_exited(), "destroy 返回时阻塞的宿主导入还没退出");
    assert_eq!(
        done.recv_timeout(Duration::from_secs(1))
            .expect("完成回调没有被调用"),
        status::CANCELLED
    );
}

#[tokio::test]
async fn cancel_让阻塞调用以_cancelled_结束() {
    let wasm = wasm_path();
    let (_decoy, data) = temp_pair("cancel");
    let perms = permissions(&data);
    let gate = HoldGate::new();
    let inst = TestInstance::open(&wasm, perms.as_bytes(), Some(gate.clone()), None)
        .await
        .expect("装入组件");
    let done = inst.begin_hold(9, b"block");
    gate.wait_entered();
    inst.cancel(9);
    assert_eq!(
        done.recv_timeout(Duration::from_secs(10))
            .expect("cancel 之后完成回调没有被调用"),
        status::CANCELLED
    );
    assert!(gate.has_exited(), "cancel 之后宿主导入仍未退出");
    inst.destroy();
}
