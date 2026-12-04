//! M4 端到端命令行集成测试：`keygen` -> `pack`（含 `--contract-only`）-> `sign` -> `trust` -> `verify` -> `inspect`
//! -> `catalog build/sign` -> `lock`（含 `--update`）-> `bundle` -> `gc`。

use std::fs;
use std::path::Path;
use std::process::Command;

fn run_zpf(zpf_home: &Path, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_zpf"))
        .args(args)
        .env("ZPF_HOME", zpf_home)
        .env("ZPF_KEY_PASSPHRASE", "test-pass-m4")
        .output()
        .expect("执行 zpf 失败");
    let code = out.status.code().unwrap_or(-1);
    (
        code,
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

#[test]
fn full_m4_cli_packaging_catalog_lock_bundle_and_gc_workflow() {
    let tmp = tempfile::tempdir().unwrap();
    let zpf_home = tmp.path().join("zpf_home");

    // 1. 生成发布者、审计方与目录维护者密钥
    let (c1, pub_stdout, e1) = run_zpf(&zpf_home, &["keygen", "publisher"]);
    assert_eq!(c1, 0, "{e1}");
    let pub_key = pub_stdout.trim().to_string();
    assert!(pub_key.starts_with("ed25519:"));

    let (c2, aud_stdout, e2) = run_zpf(&zpf_home, &["keygen", "auditor"]);
    assert_eq!(c2, 0, "{e2}");
    let aud_key = aud_stdout.trim().to_string();

    let pub_keyfile = zpf_home.join("keys/publisher.zpfkey");
    let aud_keyfile = zpf_home.join("keys/auditor.zpfkey");

    // 2. 配置用户信任库
    let (tc1, _, te1) = run_zpf(
        &zpf_home,
        &["trust", "add", "acme", &pub_key, "--level", "sandboxed"],
    );
    assert_eq!(tc1, 0, "{te1}");
    let (tc2, _, te2) = run_zpf(&zpf_home, &["trust", "add-auditor", "sec", &aud_key]);
    assert_eq!(tc2, 0, "{te2}");
    let (tc3, tlist, _) = run_zpf(&zpf_home, &["trust", "list"]);
    assert_eq!(tc3, 0);
    assert!(tlist.contains("alias=acme") && tlist.contains("alias=sec"));

    // 3. 打包契约包（`--contract-only`）与两个版本的插件包
    let spec_src = tmp.path().join("spec_pkg");
    fs::create_dir_all(spec_src.join("contracts")).unwrap();
    fs::write(
        spec_src.join("contracts/api.wit"),
        "package demo:calc@1.0.0;\ninterface ops { add: func(a: u32, b: u32) -> u32; }\n",
    )
    .unwrap();
    fs::write(
        spec_src.join("zpf.toml"),
        format!(
            "schema = 1\n[plugin]\nname = \"demo.spec\"\nversion = \"1.0.0\"\npublisher = {pub_key:?}\n\
             [runtime]\nloader = \"none\"\n[contract]\nwit_package = \"demo:calc\"\n"
        ),
    )
    .unwrap();

    let repo_zpks = tmp.path().join("repo_zpks");
    fs::create_dir_all(&repo_zpks).unwrap();
    let spec_zpk = repo_zpks.join("demo.spec-1.0.0.zpk");
    let (pc0, _, pe0) = run_zpf(
        &zpf_home,
        &[
            "pack",
            spec_src.to_str().unwrap(),
            "--contract-only",
            "-o",
            spec_zpk.to_str().unwrap(),
            "--key",
            pub_keyfile.to_str().unwrap(),
        ],
    );
    assert_eq!(pc0, 0, "{pe0}");

    for ver in ["1.0.0", "1.1.0"] {
        let impl_src = tmp.path().join(format!("impl_{ver}"));
        fs::create_dir_all(impl_src.join("artifacts")).unwrap();
        fs::write(
            impl_src.join("artifacts/mod.wasm"),
            format!("\0asm\x01\0\0\0{ver}"),
        )
        .unwrap();
        fs::write(
            impl_src.join("zpf.toml"),
            format!(
                "schema = 1\n[plugin]\nname = \"demo.worker\"\nversion = {ver:?}\npublisher = {pub_key:?}\n\
                 [runtime]\nloader = \"wasm\"\nentry = \"artifacts/mod.wasm\"\n\
                 [contracts]\n\"demo.spec\" = \"^1.0\"\n"
            ),
        )
        .unwrap();
        let out_zpk = repo_zpks.join(format!("demo.worker-{ver}.zpk"));
        let (pc, pout, pe) = run_zpf(
            &zpf_home,
            &[
                "pack",
                impl_src.to_str().unwrap(),
                "-o",
                out_zpk.to_str().unwrap(),
            ],
        );
        assert_eq!(pc, 0, "{pe}");
        let initial_hash = pout
            .split_whitespace()
            .find_map(|kv| kv.strip_prefix("hash="))
            .unwrap()
            .to_string();

        // 追加 publisher 与 auditor 签名，验证包哈希不变
        let (sc1, sout1, se1) = run_zpf(
            &zpf_home,
            &[
                "sign",
                out_zpk.to_str().unwrap(),
                "--key",
                pub_keyfile.to_str().unwrap(),
            ],
        );
        assert_eq!(sc1, 0, "{se1}");
        assert!(sout1.contains(&initial_hash));

        let (sc2, sout2, se2) = run_zpf(
            &zpf_home,
            &[
                "sign",
                out_zpk.to_str().unwrap(),
                "--key",
                aud_keyfile.to_str().unwrap(),
                "--role",
                "auditor",
            ],
        );
        assert_eq!(sc2, 0, "{se2}");
        assert!(sout2.contains(&initial_hash));

        // 校验与检视
        let (vc, vout, ve) = run_zpf(&zpf_home, &["verify", out_zpk.to_str().unwrap()]);
        assert_eq!(vc, 0, "{ve}");
        assert!(vout.contains("trust=sandboxed") && vout.contains("signatures=2"));

        let (ic, iout, ie) = run_zpf(&zpf_home, &["inspect", out_zpk.to_str().unwrap()]);
        assert_eq!(ic, 0, "{ie}");
        assert!(iout.contains("demo.worker") && iout.contains("role=auditor"));
    }

    // 4. 先用只有 1.0.0 的镜像目录生成签名 catalog 与 zpf.lock，随后加入 1.1.0 测试 `--update`
    let stage1_dir = tmp.path().join("stage1");
    fs::create_dir_all(&stage1_dir).unwrap();
    fs::copy(
        repo_zpks.join("demo.spec-1.0.0.zpk"),
        stage1_dir.join("demo.spec-1.0.0.zpk"),
    )
    .unwrap();
    fs::copy(
        repo_zpks.join("demo.worker-1.0.0.zpk"),
        stage1_dir.join("demo.worker-1.0.0.zpk"),
    )
    .unwrap();

    let (cbc1, _, cbe1) = run_zpf(
        &zpf_home,
        &[
            "catalog",
            "build",
            stage1_dir.to_str().unwrap(),
            "--maintainer",
            &pub_key,
        ],
    );
    assert_eq!(cbc1, 0, "{cbe1}");
    let (csc1, _, cse1) = run_zpf(
        &zpf_home,
        &[
            "catalog",
            "sign",
            stage1_dir.join("catalog.toml").to_str().unwrap(),
            "--key",
            pub_keyfile.to_str().unwrap(),
        ],
    );
    assert_eq!(csc1, 0, "{cse1}");

    let app_dir = tmp.path().join("app");
    fs::create_dir_all(&app_dir).unwrap();
    let app_toml = app_dir.join("zpf.app.toml");
    fs::write(
        &app_toml,
        format!(
            "schema = 1\n[app]\nname = \"m4-app\"\n\
             [publishers.acme]\nkey = {pub_key:?}\n\
             [sources]\ncatalogs = [\"dir:{}\"]\n\
             [plugins.\"demo.worker\"]\nversion = \"^1.0\"\npublisher = \"acme\"\n",
            stage1_dir.display()
        ),
    )
    .unwrap();

    let (lc1, _, le1) = run_zpf(&zpf_home, &["lock", app_toml.to_str().unwrap()]);
    assert_eq!(lc1, 0, "{le1}");
    let lock_text_1 = fs::read_to_string(app_dir.join("zpf.lock")).unwrap();
    assert!(lock_text_1.contains("version = \"1.0.0\""), "{lock_text_1}");

    // 把 1.1.0 放入镜像并重签 catalog：不带 `--update` 时保持锁定在 1.0.0；带 `--update demo.worker` 后升级到 1.1.0
    fs::copy(
        repo_zpks.join("demo.worker-1.1.0.zpk"),
        stage1_dir.join("demo.worker-1.1.0.zpk"),
    )
    .unwrap();
    assert_eq!(
        run_zpf(
            &zpf_home,
            &[
                "catalog",
                "build",
                stage1_dir.to_str().unwrap(),
                "--maintainer",
                &pub_key,
            ]
        )
        .0,
        0
    );
    assert_eq!(
        run_zpf(
            &zpf_home,
            &[
                "catalog",
                "sign",
                stage1_dir.join("catalog.toml").to_str().unwrap(),
                "--key",
                pub_keyfile.to_str().unwrap(),
            ]
        )
        .0,
        0
    );

    let (lc_keep, _, _) = run_zpf(&zpf_home, &["lock", app_toml.to_str().unwrap()]);
    assert_eq!(lc_keep, 0);
    assert!(
        fs::read_to_string(app_dir.join("zpf.lock"))
            .unwrap()
            .contains("1.0.0"),
        "未指定 --update 时应保留锁定的 1.0.0"
    );

    let (lc_upd, _, le_upd) = run_zpf(
        &zpf_home,
        &[
            "lock",
            app_toml.to_str().unwrap(),
            "--update",
            "demo.worker",
        ],
    );
    assert_eq!(lc_upd, 0, "{le_upd}");
    assert!(
        fs::read_to_string(app_dir.join("zpf.lock"))
            .unwrap()
            .contains("1.1.0"),
        "--update demo.worker 后应升级为 1.1.0"
    );

    // 5. 执行离线 `zpf bundle` 导出，验证生成了 `.zpk` 与 `catalog.toml`
    let bundle_dir = tmp.path().join("offline_bundle");
    let (bc, bout, be) = run_zpf(
        &zpf_home,
        &[
            "bundle",
            app_toml.to_str().unwrap(),
            "-o",
            bundle_dir.to_str().unwrap(),
        ],
    );
    assert_eq!(bc, 0, "{be}");
    assert!(bout.contains("packages=2"), "{bout}");
    assert!(bundle_dir.join("catalog.toml").is_file());
    assert!(bundle_dir.join("demo.worker-1.1.0.zpk").is_file());
    assert!(bundle_dir.join("demo.spec-1.0.0.zpk").is_file());

    // 6. 测试 CAS 存储与 `zpf gc`：把 1.0.0（已被 `zpf.lock` 淘汰）和 1.1.0（当前锁定）都入库，然后运行 `zpf gc`
    let cas = zpf_pack::CasStore::open(&zpf_home);
    let bytes_100 = fs::read(repo_zpks.join("demo.worker-1.0.0.zpk")).unwrap();
    let bytes_110 = fs::read(repo_zpks.join("demo.worker-1.1.0.zpk")).unwrap();
    let (_, ver_100) = cas
        .ingest_zpk(&bytes_100, &zpf_pack::UnpackLimits::default(), None)
        .unwrap();
    let (_, ver_110) = cas
        .ingest_zpk(&bytes_110, &zpf_pack::UnpackLimits::default(), None)
        .unwrap();

    let (gcc, gcout, gce) = run_zpf(&zpf_home, &["gc"]);
    assert_eq!(gcc, 0, "{gce}");
    assert!(
        gcout.contains("removed=1") && gcout.contains("kept=1"),
        "未被引用的 1.0.0 应被回收，锁文件引用的 1.1.0 应保留: {gcout}"
    );
    assert!(!cas.has_package(&ver_100.pkg_hash));
    assert!(cas.has_package(&ver_110.pkg_hash));

    // 恢复临时目录只读权限以便 TempDir Drop 干净清理
    let _ = zpf_pack::force_remove_dir_all(&zpf_home);
}
