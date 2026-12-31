//! `zpf plugin` 子命令端到端测试（覆盖生命周期、篡改校验、策略上限不可降级与 fail-closed）。

use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::tempdir;

fn create_demo_plugin(dir: &Path, name: &str) {
    fs::create_dir_all(dir).unwrap();
    fs::write(
        dir.join("package.json"),
        format!(r#"{{"name":"{name}","version":"0.1.0","main":"index.ts","zpf":{{"loader":"js"}}}}"#),
    )
    .unwrap();
    fs::write(dir.join("index.ts"), "export default {}").unwrap();
}

#[test]
fn zpf_plugin_cli_lifecycle_and_tamper_detection() {
    let tmp = tempdir().unwrap();
    let src = tmp.path().join("demo-plugin");
    create_demo_plugin(&src, "@cli/demo");
    let plugins_dir = tmp.path().join("plugins");
    let bin = env!("CARGO_BIN_EXE_zpf");

    // 1. 默认 permissive 模式安装成功
    let add = Command::new(bin)
        .env_remove("ZPF_SECURITY_MODE")
        .args([
            "plugin",
            "add",
            &format!("dir:{}", src.display()),
            "--plugins-dir",
            &plugins_dir.display().to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        add.status.success(),
        "add stderr: {}",
        String::from_utf8_lossy(&add.stderr)
    );

    // 2. list 含 @cli/demo
    let list = Command::new(bin)
        .env_remove("ZPF_SECURITY_MODE")
        .args([
            "plugin",
            "list",
            "--plugins-dir",
            &plugins_dir.display().to_string(),
        ])
        .output()
        .unwrap();
    assert!(list.status.success());
    assert!(
        String::from_utf8_lossy(&list.stdout).contains("@cli/demo"),
        "list stdout: {}",
        String::from_utf8_lossy(&list.stdout)
    );

    // 3. verify-lock 通过
    let verify_ok = Command::new(bin)
        .env_remove("ZPF_SECURITY_MODE")
        .args([
            "plugin",
            "verify-lock",
            "--plugins-dir",
            &plugins_dir.display().to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        verify_ok.status.success(),
        "verify-lock stderr: {}",
        String::from_utf8_lossy(&verify_ok.stderr)
    );

    // 4. 篡改已安装插件文件，verify-lock 必须失败（非 0 退出码）
    let installed_index = fs::read_dir(&plugins_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path().join("index.ts"))
        .find(|p| p.is_file())
        .expect("应存在已安装的 index.ts 文件");
    fs::write(&installed_index, "export default { tampered: true }").unwrap();

    let verify_fail = Command::new(bin)
        .env_remove("ZPF_SECURITY_MODE")
        .args([
            "plugin",
            "verify-lock",
            "--plugins-dir",
            &plugins_dir.display().to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        !verify_fail.status.success(),
        "篡改文件后 verify-lock 应返回非 0 退出码"
    );

    // 5. remove 清理完成，且 list 不再含 @cli/demo
    let rm = Command::new(bin)
        .env_remove("ZPF_SECURITY_MODE")
        .args([
            "plugin",
            "remove",
            "@cli/demo",
            "--plugins-dir",
            &plugins_dir.display().to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        rm.status.success(),
        "remove stderr: {}",
        String::from_utf8_lossy(&rm.stderr)
    );

    let list_after = Command::new(bin)
        .env_remove("ZPF_SECURITY_MODE")
        .args([
            "plugin",
            "list",
            "--plugins-dir",
            &plugins_dir.display().to_string(),
        ])
        .output()
        .unwrap();
    assert!(list_after.status.success());
    assert!(
        !String::from_utf8_lossy(&list_after.stdout).contains("@cli/demo"),
        "remove 后 list 不应再含 @cli/demo，实际输出: {}",
        String::from_utf8_lossy(&list_after.stdout)
    );
}

#[test]
fn zpf_plugin_strict_policy_and_ceiling_cannot_be_downgraded() {
    let tmp = tempdir().unwrap();
    let src = tmp.path().join("demo-plugin");
    create_demo_plugin(&src, "@cli/demo");
    let bin = env!("CARGO_BIN_EXE_zpf");

    // 1. --policy strict.toml 拒绝未签名 dir: 插件
    let strict_policy = tmp.path().join("strict.toml");
    fs::write(&strict_policy, "mode = \"strict\"\n").unwrap();
    let deny = Command::new(bin)
        .env_remove("ZPF_SECURITY_MODE")
        .args([
            "plugin",
            "add",
            &format!("dir:{}", src.display()),
            "--plugins-dir",
            &tmp.path().join("strict-plugins").display().to_string(),
            "--policy",
            &strict_policy.display().to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        !deny.status.success(),
        "strict.toml 应拒绝未签名 dir: 插件"
    );

    // 2. ZPF_SECURITY_MODE=strict + --policy permissive.toml 仍锁定为 strict（Policy Ceiling 不可降级）
    let permissive_policy = tmp.path().join("permissive.toml");
    fs::write(&permissive_policy, "mode = \"permissive\"\n").unwrap();

    let mode_out = Command::new(bin)
        .env("ZPF_SECURITY_MODE", "strict")
        .args([
            "plugin",
            "mode",
            "--policy",
            &permissive_policy.display().to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        mode_out.status.success(),
        "mode stderr: {}",
        String::from_utf8_lossy(&mode_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&mode_out.stdout);
    assert!(
        stdout.contains("mode=strict"),
        "Policy Ceiling 应锁定 mode=strict，实际输出: {stdout}"
    );

    let deny_ceiling = Command::new(bin)
        .env("ZPF_SECURITY_MODE", "strict")
        .args([
            "plugin",
            "add",
            &format!("dir:{}", src.display()),
            "--plugins-dir",
            &tmp.path().join("ceiling-plugins").display().to_string(),
            "--policy",
            &permissive_policy.display().to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        !deny_ceiling.status.success(),
        "ZPF_SECURITY_MODE=strict + --policy permissive.toml 仍应拒绝未签名 dir: 插件"
    );
}

#[test]
fn zpf_plugin_unknown_security_mode_fails_closed() {
    let tmp = tempdir().unwrap();
    let src = tmp.path().join("demo-plugin");
    create_demo_plugin(&src, "@cli/demo");
    let bin = env!("CARGO_BIN_EXE_zpf");

    // 未知 ZPF_SECURITY_MODE=unknown_mode 必须 fail-closed 返回非 0 退出码
    let mode_out = Command::new(bin)
        .env("ZPF_SECURITY_MODE", "unknown_mode")
        .args(["plugin", "mode"])
        .output()
        .unwrap();
    assert!(
        !mode_out.status.success(),
        "未知 ZPF_SECURITY_MODE=unknown_mode 必须返回非 0 退出码"
    );
    let mode_err = String::from_utf8_lossy(&mode_out.stderr);
    assert!(
        mode_err.contains("未知的 ZPF_SECURITY_MODE"),
        "mode stderr 应包含未知模式错误信息，实际: {mode_err}"
    );

    let add_out = Command::new(bin)
        .env("ZPF_SECURITY_MODE", "unknown_mode")
        .args([
            "plugin",
            "add",
            &format!("dir:{}", src.display()),
            "--plugins-dir",
            &tmp.path().join("plugins").display().to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        !add_out.status.success(),
        "未知 ZPF_SECURITY_MODE 下 plugin add 也必须 fail-closed"
    );
    let add_err = String::from_utf8_lossy(&add_out.stderr);
    assert!(
        add_err.contains("未知的 ZPF_SECURITY_MODE"),
        "add stderr 应包含未知模式错误信息，实际: {add_err}"
    );
}

#[test]
fn zpf_plugin_invalid_trust_store_fails_closed() {
    let tmp = tempdir().unwrap();
    let src = tmp.path().join("demo-plugin");
    create_demo_plugin(&src, "@cli/demo");
    let bad_trust = tmp.path().join("bad-trust.toml");
    fs::write(&bad_trust, "not = [valid toml").unwrap();
    let bin = env!("CARGO_BIN_EXE_zpf");

    let out = Command::new(bin)
        .env_remove("ZPF_SECURITY_MODE")
        .args([
            "plugin",
            "add",
            &format!("dir:{}", src.display()),
            "--plugins-dir",
            &tmp.path().join("plugins").display().to_string(),
            "--trust-store",
            &bad_trust.display().to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "无效的 --trust-store 文件必须返回非 0 退出码"
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("加载信任库"),
        "stderr 应包含信任库加载错误信息，实际: {err}"
    );
}

#[test]
fn zpf_plugin_missing_trust_store_fails_closed() {
    let tmp = tempdir().unwrap();
    let src = tmp.path().join("demo-plugin");
    create_demo_plugin(&src, "@cli/demo");
    let missing_trust = tmp.path().join("does-not-exist-trust.toml");
    let bin = env!("CARGO_BIN_EXE_zpf");

    let out = Command::new(bin)
        .env_remove("ZPF_SECURITY_MODE")
        .args([
            "plugin",
            "add",
            &format!("dir:{}", src.display()),
            "--plugins-dir",
            &tmp.path().join("plugins").display().to_string(),
            "--trust-store",
            &missing_trust.display().to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "不存在的 --trust-store 文件必须返回非 0 退出码"
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("加载信任库"),
        "stderr 应包含信任库加载错误信息，实际: {err}"
    );
}
