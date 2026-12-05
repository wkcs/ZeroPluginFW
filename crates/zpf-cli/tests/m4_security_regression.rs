//! M4 安全回归测试套件：恶意 `.zpk` 包样例集、签名与发布者冒名顶替、分级信任与吊销拦截、
//! 分层配置“只收紧不放宽”拦截以及 `zpf run --locked` 防篡改校验（06 章 & 07 章）。

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::Command;

use zpf_pack::keys::revoke_statement_message;
use zpf_pack::{
    pack_dir_to_zpk, sign_zpk_in_place, verify_and_unpack_zpk, KeyStatement, LocalKeySigner,
    RuntimeTrustContext, Signer, TrustLevel, TrustStore, TrustedAuditor, TrustedPublisher,
    UnpackLimits, CHECKSUMS_FILE, ROLE_AUDITOR, ROLE_PUBLISHER,
};
use zpf_plan::load_layered_profile;

fn run_zpf(zpf_home: &Path, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_zpf"))
        .args(args)
        .env("ZPF_HOME", zpf_home)
        .env("ZPF_KEY_PASSPHRASE", "sec-reg-pass")
        .output()
        .expect("启动 zpf CLI 失败");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

/// 辅助构造任意原始 tar 条目并经 zstd 压缩成恶意 `.zpk` 字节流。
fn craft_raw_zpk(entries: &[(&str, tar::EntryType, &[u8], Option<&str>)]) -> Vec<u8> {
    let mut tar_buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_buf);
        for (raw_path, kind, body, link_target) in entries {
            let mut header = tar::Header::new_ustar();
            header.set_entry_type(*kind);
            header.set_mode(0o644);
            header.set_mtime(0);
            header.set_uid(0);
            header.set_gid(0);
            if *kind == tar::EntryType::Symlink {
                header.set_size(0);
            } else {
                header.set_size(body.len() as u64);
            }
            // 直接把原始路径写入 header 字节以绕过 tar::Builder 自身的安全校验，真实模拟攻击者手搓归档
            {
                let h_bytes = header.as_mut_bytes();
                let p_bytes = raw_path.as_bytes();
                let copy_len = p_bytes.len().min(100);
                h_bytes[..100].fill(0);
                h_bytes[..copy_len].copy_from_slice(&p_bytes[..copy_len]);
                if let Some(target) = link_target {
                    let t_bytes = target.as_bytes();
                    let t_len = t_bytes.len().min(100);
                    h_bytes[157..257].fill(0);
                    h_bytes[157..157 + t_len].copy_from_slice(&t_bytes[..t_len]);
                }
            }
            header.set_cksum();
            builder.append(&header, *body).unwrap();
        }
        builder.finish().unwrap();
    }
    let mut compressed = Vec::new();
    let mut enc = zstd::stream::write::Encoder::new(&mut compressed, 3).unwrap();
    enc.write_all(&tar_buf).unwrap();
    enc.finish().unwrap();
    compressed
}

#[test]
fn malicious_zpk_corpus_is_100_percent_rejected_with_no_side_effects() {
    let tmp = tempfile::tempdir().unwrap();
    let zpf_home = tmp.path().join("zpf_home");

    // 样例 1：路径穿越 `../escaped_pwn.txt`
    let traversal_zpk = tmp.path().join("traversal.zpk");
    fs::write(
        &traversal_zpk,
        craft_raw_zpk(&[(
            "../escaped_pwn.txt",
            tar::EntryType::Regular,
            b"pwned",
            None,
        )]),
    )
    .unwrap();
    let (c1, _, e1) = run_zpf(&zpf_home, &["verify", traversal_zpk.to_str().unwrap()]);
    assert_ne!(c1, 0, "路径穿越恶意包必须被拒绝");
    assert!(
        !tmp.path().join("escaped_pwn.txt").exists(),
        "不得写出任何穿越文件"
    );
    assert!(
        e1.contains("..") || e1.contains("路径") || e1.contains("非法"),
        "{e1}"
    );

    // 样例 2：绝对路径 `/tmp/zpf_abs_escape`
    let abs_zpk = tmp.path().join("abs.zpk");
    fs::write(
        &abs_zpk,
        craft_raw_zpk(&[(
            "/tmp/zpf_abs_escape",
            tar::EntryType::Regular,
            b"pwned",
            None,
        )]),
    )
    .unwrap();
    let (c2, _, _) = run_zpf(&zpf_home, &["verify", abs_zpk.to_str().unwrap()]);
    assert_ne!(c2, 0, "绝对路径恶意包必须被拒绝");

    // 样例 3：符号链接条目
    let symlink_zpk = tmp.path().join("symlink.zpk");
    fs::write(
        &symlink_zpk,
        craft_raw_zpk(&[(
            "evil_link",
            tar::EntryType::Symlink,
            b"",
            Some("/etc/passwd"),
        )]),
    )
    .unwrap();
    let (c3, _, _) = run_zpf(&zpf_home, &["verify", symlink_zpk.to_str().unwrap()]);
    assert_ne!(c3, 0, "含符号链接的恶意包必须被拒绝");

    // 样例 4：zstd 高压缩比炸弹（解压后超过 UnpackLimits）
    let zeros = vec![0u8; 2 * 1024 * 1024]; // 2 MiB 全零压缩后仅数百字节
    let bomb_bytes = craft_raw_zpk(&[("bomb.bin", tar::EntryType::Regular, &zeros, None)]);
    assert!(bomb_bytes.len() < 4096);
    let bomb_dest = tmp.path().join("bomb_unpack");
    let tight_limits = UnpackLimits {
        max_total_bytes: 256 * 1024,
        max_file_bytes: 128 * 1024,
    };
    let bomb_err = verify_and_unpack_zpk(&bomb_bytes, &bomb_dest, &tight_limits, None).unwrap_err();
    assert!(
        bomb_err.to_string().contains("上限") || bomb_err.to_string().contains("大小"),
        "{bomb_err}"
    );
    assert!(!bomb_dest.exists(), "解包失败必须自动清理残留目录");
}

#[test]
fn rejects_tampered_checksums_impersonator_signature_untrusted_native_and_revoked_keys() {
    let tmp = tempfile::tempdir().unwrap();
    let zpf_home = tmp.path().join("zpf_home");

    let pub_signer = LocalKeySigner::ephemeral();
    let imposter_signer = LocalKeySigner::ephemeral();
    let aud_signer = LocalKeySigner::ephemeral();
    let pub_fp = pub_signer.public_key().to_string();
    let imposter_fp = imposter_signer.public_key().to_string();
    let aud_fp = aud_signer.public_key().to_string();
    assert_ne!(pub_fp, imposter_fp);

    // 样例 5：冒名签署（zpf.toml 写 pub_fp，但用 imposter_signer 签署）
    let src_dir = tmp.path().join("pkg_src");
    fs::create_dir_all(src_dir.join("artifacts")).unwrap();
    fs::write(src_dir.join("artifacts/mod.wasm"), b"\0asm\x01\0\0\0").unwrap();
    fs::write(
        src_dir.join("zpf.toml"),
        format!(
            "schema = 1\n[plugin]\nname = \"demo.victim\"\nversion = \"1.0.0\"\npublisher = {pub_fp:?}\n\
             [runtime]\nloader = \"wasm\"\nentry = \"artifacts/mod.wasm\"\n"
        ),
    )
    .unwrap();

    let imposter_zpk = tmp.path().join("imposter.zpk");
    pack_dir_to_zpk(&src_dir, &imposter_zpk, 3, None).unwrap();
    sign_zpk_in_place(
        &imposter_zpk,
        &imposter_signer,
        ROLE_PUBLISHER,
        "2026-06-01T00:00:00Z",
        3,
    )
    .unwrap();

    let (vc_imp, _, ve_imp) = run_zpf(&zpf_home, &["verify", imposter_zpk.to_str().unwrap()]);
    assert_ne!(
        vc_imp, 0,
        "公钥与清单 publisher 不一致的冒名签名包必须被拒绝"
    );
    assert!(
        ve_imp.contains("publisher") || ve_imp.contains("签名") || ve_imp.contains("不一致"),
        "{ve_imp}"
    );

    // 样例 6：篡改已签名包内产物字节（CHECKSUMS 不一致）
    let valid_zpk = tmp.path().join("valid.zpk");
    pack_dir_to_zpk(&src_dir, &valid_zpk, 3, None).unwrap();
    sign_zpk_in_place(
        &valid_zpk,
        &pub_signer,
        ROLE_PUBLISHER,
        "2026-06-01T00:00:00Z",
        3,
    )
    .unwrap();
    let unpacked_tamper = tmp.path().join("unpacked_tamper");
    zpf_pack::unpack_zpk_bytes(
        &fs::read(&valid_zpk).unwrap(),
        &unpacked_tamper,
        &UnpackLimits::default(),
    )
    .unwrap();
    let checksums_raw = fs::read_to_string(unpacked_tamper.join(CHECKSUMS_FILE)).unwrap();
    let sig_raw = fs::read_to_string(unpacked_tamper.join("SIGNATURE")).unwrap();
    let manifest_raw = fs::read_to_string(unpacked_tamper.join("zpf.toml")).unwrap();
    let tampered_bytes = craft_raw_zpk(&[
        (
            CHECKSUMS_FILE,
            tar::EntryType::Regular,
            checksums_raw.as_bytes(),
            None,
        ),
        (
            "SIGNATURE",
            tar::EntryType::Regular,
            sig_raw.as_bytes(),
            None,
        ),
        (
            "artifacts/mod.wasm",
            tar::EntryType::Regular,
            b"\0asm\x01\0\0\0EVIL",
            None,
        ),
        (
            "zpf.toml",
            tar::EntryType::Regular,
            manifest_raw.as_bytes(),
            None,
        ),
    ]);
    let tampered_zpk = tmp.path().join("tampered.zpk");
    fs::write(&tampered_zpk, &tampered_bytes).unwrap();
    let (vc_tamper, _, _) = run_zpf(&zpf_home, &["verify", tampered_zpk.to_str().unwrap()]);
    assert_ne!(vc_tamper, 0, "篡改产物字节后的 .zpk 必须被 CHECKSUMS 拦截");

    // 样例 7a：信任降级 min(Sandboxed, Full) = Sandboxed 拦截 Native 插件；
    // 样例 7b：Full 信任但开启 native_requires_auditor 时缺少受信任 auditor 背书被拒绝，补上 auditor 签名后放行
    let native_dir = tmp.path().join("native_pkg");
    fs::create_dir_all(native_dir.join("artifacts")).unwrap();
    fs::write(native_dir.join("artifacts/libdemo.so"), b"ELF-mock").unwrap();
    fs::write(
        native_dir.join("zpf.toml"),
        format!(
            "schema = 1\n[plugin]\nname = \"demo.nat\"\nversion = \"1.0.0\"\npublisher = {pub_fp:?}\n\
             [runtime]\nloader = \"native\"\n[runtime.native.targets]\n\"x86_64-unknown-linux-gnu\" = \"artifacts/libdemo.so\"\n"
        ),
    )
    .unwrap();
    let native_zpk = tmp.path().join("native.zpk");
    pack_dir_to_zpk(&native_dir, &native_zpk, 3, None).unwrap();
    sign_zpk_in_place(
        &native_zpk,
        &pub_signer,
        ROLE_PUBLISHER,
        "2026-06-01T00:00:00Z",
        3,
    )
    .unwrap();

    let mut store = TrustStore::default();
    store.publishers.insert(
        "vendor".into(),
        TrustedPublisher {
            key: pub_fp.clone(),
            trust: TrustLevel::Sandboxed,
            note: None,
            recovery_keys: Vec::new(),
        },
    );
    store.auditors.insert(
        "sec-team".into(),
        TrustedAuditor {
            key: aud_fp.clone(),
            note: None,
        },
    );

    // 7a: 信任库为 Sandboxed，即使应用配置请求 Full，effective = min(Sandboxed, Full) = Sandboxed -> 拒绝 Native
    let dest1 = tmp.path().join("nat_check_1");
    let nat_err1 = verify_and_unpack_zpk(
        &fs::read(&native_zpk).unwrap(),
        &dest1,
        &UnpackLimits::default(),
        Some((
            &store,
            Some(TrustLevel::Full),
            false,
            RuntimeTrustContext::default(),
        )),
    )
    .unwrap_err();
    assert!(
        nat_err1.to_string().contains("sandboxed") || nat_err1.to_string().contains("Native"),
        "{nat_err1}"
    );

    // 7b: 信任库升级为 Full，但开启 native_requires_auditor -> 无 auditor 拒绝，追加受信 auditor 签名后通过
    store.publishers.get_mut("vendor").unwrap().trust = TrustLevel::Full;
    store.policy.native_requires_auditor = true;
    let dest2 = tmp.path().join("nat_check_2");
    let nat_err2 = verify_and_unpack_zpk(
        &fs::read(&native_zpk).unwrap(),
        &dest2,
        &UnpackLimits::default(),
        Some((
            &store,
            Some(TrustLevel::Full),
            false,
            RuntimeTrustContext::default(),
        )),
    )
    .unwrap_err();
    assert!(nat_err2.to_string().contains("auditor"), "{nat_err2}");

    sign_zpk_in_place(
        &native_zpk,
        &aud_signer,
        ROLE_AUDITOR,
        "2026-06-02T00:00:00Z",
        3,
    )
    .unwrap();
    let dest3 = tmp.path().join("nat_check_3");
    let verified = verify_and_unpack_zpk(
        &fs::read(&native_zpk).unwrap(),
        &dest3,
        &UnpackLimits::default(),
        Some((
            &store,
            Some(TrustLevel::Full),
            false,
            RuntimeTrustContext::default(),
        )),
    )
    .unwrap();
    assert_eq!(verified.effective_trust, Some(TrustLevel::Full));

    // 样例 8：吊销声明生效后签署的新包被拒绝，而吊销前签署的旧包继续有效
    let since = "2026-07-01T00:00:00Z";
    let reason = "key compromised";
    let (_, rev_sig) = pub_signer
        .sign(&revoke_statement_message(&pub_fp, since, reason))
        .unwrap();
    store
        .apply_statement(&KeyStatement::Revoke {
            key: pub_fp.clone(),
            since: since.to_string(),
            reason: reason.to_string(),
            sig: rev_sig,
            signer: None,
        })
        .unwrap();

    let dest_before = tmp.path().join("rev_before");
    assert!(
        verify_and_unpack_zpk(
            &fs::read(&valid_zpk).unwrap(),
            &dest_before,
            &UnpackLimits::default(),
            Some((&store, None, false, RuntimeTrustContext::default())),
        )
        .is_ok(),
        "吊销时间点（2026-07-01）之前签署的 2026-06-01 旧包应继续有效"
    );

    let post_revoke_zpk = tmp.path().join("post_revoke.zpk");
    pack_dir_to_zpk(&src_dir, &post_revoke_zpk, 3, None).unwrap();
    sign_zpk_in_place(
        &post_revoke_zpk,
        &pub_signer,
        ROLE_PUBLISHER,
        "2026-08-01T00:00:00Z",
        3,
    )
    .unwrap();
    let dest_after = tmp.path().join("rev_after");
    let rev_err = verify_and_unpack_zpk(
        &fs::read(&post_revoke_zpk).unwrap(),
        &dest_after,
        &UnpackLimits::default(),
        Some((&store, None, false, RuntimeTrustContext::default())),
    )
    .unwrap_err();
    assert!(
        rev_err.to_string().contains("吊销") || rev_err.to_string().contains("revok"),
        "{rev_err}"
    );
}

#[test]
fn overlay_widening_and_locked_run_tampering_are_strictly_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let zpf_home = tmp.path().join("zpf_home");

    let (c_kg, pub_out, _) = run_zpf(&zpf_home, &["keygen", "pub"]);
    assert_eq!(c_kg, 0);
    let pub_key = pub_out.trim().to_string();
    let pub_keyfile = zpf_home.join("keys/pub.zpfkey");
    let (c_tr, _, _) = run_zpf(
        &zpf_home,
        &["trust", "add", "acme", &pub_key, "--level", "full"],
    );
    assert_eq!(c_tr, 0);

    // 1. 分层配置测试：上层试图放宽信任（sandboxed -> full）或扩大权限（新增 net 主机）均被拒绝
    let base_profile = tmp.path().join("base.toml");
    fs::write(
        &base_profile,
        format!(
            "schema = 1\n[app]\nname = \"sec-app\"\n[publishers]\nacme = {{ key = {pub_key:?}, trust = \"sandboxed\" }}\n\
             [grants.\"demo.nop\"]\nnet = [\"api.allowed.intra:443\"]\n"
        ),
    )
    .unwrap();

    let widen_trust = tmp.path().join("widen_trust.toml");
    fs::write(
        &widen_trust,
        format!(
            "schema = 1\ninclude = [\"base.toml\"]\n[app]\nname = \"sec-app\"\n\
             [publishers]\nacme = {{ key = {pub_key:?}, trust = \"full\" }}\n"
        ),
    )
    .unwrap();
    assert!(
        load_layered_profile(&widen_trust).is_err(),
        "分层配置放宽信任级别必须被拒绝"
    );

    let widen_grant = tmp.path().join("widen_grant.toml");
    fs::write(
        &widen_grant,
        "schema = 1\ninclude = [\"base.toml\"]\n[app]\nname = \"sec-app\"\n\
         [grants.\"demo.nop\"]\nnet = [\"api.allowed.intra:443\", \"evil.exfil.io:443\"]\n",
    )
    .unwrap();
    assert!(
        load_layered_profile(&widen_grant).is_err(),
        "分层配置扩大授予权限必须被拒绝"
    );

    // 2. `zpf run --locked` 防篡改端到端测试
    let pkg_src = tmp.path().join("contract_pkg");
    fs::create_dir_all(pkg_src.join("contracts")).unwrap();
    fs::write(
        pkg_src.join("contracts/a.wit"),
        "package demo:sec@1.0.0;\ninterface ping { ok: func() -> bool; }\n",
    )
    .unwrap();
    fs::write(
        pkg_src.join("zpf.toml"),
        format!(
            "schema = 1\n[plugin]\nname = \"demo.sec\"\nversion = \"1.0.0\"\npublisher = {pub_key:?}\n\
             [runtime]\nloader = \"none\"\n[contract]\nwit_package = \"demo:sec\"\n"
        ),
    )
    .unwrap();

    let repo_dir = tmp.path().join("catalog_repo");
    fs::create_dir_all(&repo_dir).unwrap();
    let zpk_path = repo_dir.join("demo.sec-1.0.0.zpk");
    let (cp, _, ep) = run_zpf(
        &zpf_home,
        &[
            "pack",
            pkg_src.to_str().unwrap(),
            "--contract-only",
            "-o",
            zpk_path.to_str().unwrap(),
            "--key",
            pub_keyfile.to_str().unwrap(),
        ],
    );
    assert_eq!(cp, 0, "{ep}");
    let (cc, _, ec) = run_zpf(
        &zpf_home,
        &[
            "catalog",
            "build",
            "--maintainer",
            &pub_key,
            repo_dir.to_str().unwrap(),
        ],
    );
    assert_eq!(cc, 0, "{ec}");
    let cat_toml = repo_dir.join("catalog.toml");
    let (cs, _, es) = run_zpf(
        &zpf_home,
        &[
            "catalog",
            "sign",
            cat_toml.to_str().unwrap(),
            "--key",
            pub_keyfile.to_str().unwrap(),
        ],
    );
    assert_eq!(cs, 0, "{es}");

    let app_toml = tmp.path().join("zpf.app.toml");
    let app_body = format!(
        "schema = 1\n[app]\nname = \"locked-demo\"\n[publishers]\nacme = {{ key = {pub_key:?}, trust = \"full\" }}\n\
         [sources]\ncatalogs = [\"dir:{}\"]\n[plugins]\n\"demo.sec\" = {{ version = \"^1.0\" }}\n\
         [kernel]\nlockfile = \"zpf.lock\"\n",
        repo_dir.display()
    );
    fs::write(&app_toml, &app_body).unwrap();

    let (cl, _, el) = run_zpf(&zpf_home, &["lock", app_toml.to_str().unwrap()]);
    assert_eq!(cl, 0, "{el}");

    // 篡改场景 A：修改 zpf.app.toml 但不更新 zpf.lock -> `zpf run --locked` 必须拒绝
    fs::write(
        &app_toml,
        app_body.replace("locked-demo", "locked-demo-tampered"),
    )
    .unwrap();
    let (cr_bad_prof, _, er_bad_prof) =
        run_zpf(&zpf_home, &["run", "--locked", app_toml.to_str().unwrap()]);
    assert_ne!(cr_bad_prof, 0, "--locked 模式下配置哈希漂移必须拒绝启动");
    assert!(
        er_bad_prof.contains("profile_hash")
            || er_bad_prof.contains("锁文件")
            || er_bad_prof.contains("漂移")
            || er_bad_prof.contains("不一致"),
        "{er_bad_prof}"
    );

    // 恢复配置，篡改场景 B：篡改 zpf.lock 中记录的包哈希 -> `zpf run --locked` 必须拒绝
    fs::write(&app_toml, &app_body).unwrap();
    let lock_path = tmp.path().join("zpf.lock");
    let orig_lock = fs::read_to_string(&lock_path).unwrap();
    let bad_hash = format!("blake3:{}", "f".repeat(64));
    let mut patched_lines = Vec::new();
    for line in orig_lock.lines() {
        if line.trim_start().starts_with("hash = ") {
            patched_lines.push(format!("hash = {bad_hash:?}"));
        } else {
            patched_lines.push(line.to_string());
        }
    }
    fs::write(&lock_path, patched_lines.join("\n") + "\n").unwrap();

    let (cr_bad_hash, _, er_bad_hash) =
        run_zpf(&zpf_home, &["run", "--locked", app_toml.to_str().unwrap()]);
    assert_ne!(
        cr_bad_hash, 0,
        "--locked 模式下锁文件包哈希不匹配必须拒绝启动"
    );
    assert!(
        er_bad_hash.contains("哈希")
            || er_bad_hash.contains("hash")
            || er_bad_hash.contains("篡改")
            || er_bad_hash.contains("不一致"),
        "{er_bad_hash}"
    );
}
