//! 快照测试：生成输出与 `tests/snapshots/*.rs.txt` 逐字节比较。
//!
//! 修改生成器之后用 `ZPF_UPDATE_SNAPSHOTS=1 cargo test -p zpf-bindgen --test snapshot` 重写快照，
//! 再人工检查 diff。`types.rs.txt` 同时被 `tests/roundtrip.rs` 以 `include!` 编译并做往返测试
//! （`Side::Server` 会带上 catalog 的服务端，所以往返测试还依赖 `zpf-sdk`）。

use std::path::{Path, PathBuf};

use zpf_bindgen::{generate, Options, Side};

fn manifest_dir() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn check_snapshot(name: &str, actual: &str) {
    let path: PathBuf = manifest_dir().join("tests/snapshots").join(name);
    if std::env::var("ZPF_UPDATE_SNAPSHOTS").as_deref() == Ok("1") {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, actual).unwrap();
        return;
    }
    let expected = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "读取快照 {} 失败（{e}）；新快照请用 ZPF_UPDATE_SNAPSHOTS=1 生成",
            path.display()
        )
    });
    if expected != actual {
        let line = expected
            .lines()
            .zip(actual.lines())
            .position(|(a, b)| a != b)
            .unwrap_or_else(|| expected.lines().count().min(actual.lines().count()));
        panic!(
            "生成输出与快照 {} 不同，第一处差异在第 {} 行：\n期望：{:?}\n实际：{:?}\n确认改动无误后用 ZPF_UPDATE_SNAPSHOTS=1 重写快照",
            path.display(),
            line + 1,
            expected.lines().nth(line),
            actual.lines().nth(line),
        );
    }
}

#[test]
fn 全部类型映射的快照() {
    // 类型快照用服务端：不含客户端。catalog 会带上服务端分发。
    // 客户端代码见 `客户端与资源代理的快照`，服务端见 `服务端_trait_与分发的快照`。
    let out = generate(&Options {
        contract: manifest_dir().join("tests/contracts/types-only"),
        package: None,
        side: Side::Server,
    })
    .unwrap();
    check_snapshot("types.rs.txt", &out);
}

#[test]
fn 客户端与资源代理的快照() {
    let out = generate(&Options {
        contract: manifest_dir().join("tests/contracts/client"),
        package: None,
        side: Side::Client,
    })
    .unwrap();
    check_snapshot("client.rs.txt", &out);
}

#[test]
fn 服务端_trait_与分发的快照() {
    let out = generate(&Options {
        contract: manifest_dir().join("tests/contracts/client"),
        package: None,
        side: Side::Server,
    })
    .unwrap();
    check_snapshot("server.rs.txt", &out);
}

#[test]
fn 客户端与服务端都生成的快照() {
    let out = generate(&Options {
        contract: manifest_dir().join("tests/contracts/client"),
        package: None,
        side: Side::Both,
    })
    .unwrap();
    check_snapshot("both.rs.txt", &out);
}
