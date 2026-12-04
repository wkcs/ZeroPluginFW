//! `zpf-pack`：确定性 `.zpk` 打包与防御性解包、Ed25519 多角色签名、本地密钥加密与分级信任库（06 章 & 07 章）。

pub mod archive;
pub mod base32;
pub mod catalog;
pub mod error;
pub mod keys;
pub mod signature;
pub mod store;
pub mod trust;
pub mod validate;

use std::fs;
use std::path::Path;

use zpf_kernel::manifest::Manifest;

pub use archive::{
    build_deterministic_zpk_bytes, generate_checksums_and_pkg_hash, pack_dir_to_zpk,
    peek_zpk_pkg_hash, unpack_zpk_bytes, verify_unpacked_checksums, UnpackLimits, CHECKSUMS_FILE,
    SIGNATURE_FILE,
};
pub use base32::{decode_ed25519_pubkey, encode_ed25519_pubkey};
pub use catalog::{
    sign_catalog_bytes, verify_catalog_bytes, Catalog, CatalogEntry, CatalogProvide,
    CatalogSigFile, SUPPORTED_CATALOG_VERSION,
};
pub use error::{PackError, Result};
pub use keys::{
    catalog_signing_message, generate_keyfile, generate_keyfile_with_params, verify_ed25519,
    zpk_signing_message, EncryptedKeyFile, ExternalCmdSigner, LocalKeySigner, Signer,
};
pub use signature::{
    sign_zpk_in_place, SignatureEntry, SignatureFile, ROLE_AUDITOR, ROLE_PUBLISHER,
};
pub use store::{force_remove_dir_all, CasStore, GcReport};
pub use trust::{
    KeyStatement, RuntimeTrustContext, TrustLevel, TrustPolicy, TrustStore, TrustedAuditor,
    TrustedPublisher,
};
pub use validate::{
    check_cargo_panic_unwind, check_contract_evolution, validate_package_dir, PackValidationOptions,
};

/// 完整 06 章第 2.3 节校验通过后的结果。
#[derive(Debug, Clone)]
pub struct VerifiedPackage {
    pub manifest: Manifest,
    pub pkg_hash: String,
    pub signatures: SignatureFile,
    pub effective_trust: Option<TrustLevel>,
}

/// 对 `.zpk` 字节执行 06 章第 2.3 节完整校验流水线（解包到 `dest_dir` -> 比对 `CHECKSUMS.blake3` ->
/// 计算包哈希 -> 校验 `SIGNATURE` 与 `[plugin].publisher` 一致性 -> 可选对照 `TrustStore` 判定信任级别）。
///
/// 若任一步失败，自动清理 `dest_dir`。
pub fn verify_and_unpack_zpk(
    zpk_bytes: &[u8],
    dest_dir: &Path,
    limits: &UnpackLimits,
    trust_check: Option<(&TrustStore, Option<TrustLevel>, bool, RuntimeTrustContext)>,
) -> Result<VerifiedPackage> {
    let outcome = verify_inner(zpk_bytes, dest_dir, limits, trust_check);
    if outcome.is_err() {
        let _ = fs::remove_dir_all(dest_dir);
    }
    outcome
}

fn verify_inner(
    zpk_bytes: &[u8],
    dest_dir: &Path,
    limits: &UnpackLimits,
    trust_check: Option<(&TrustStore, Option<TrustLevel>, bool, RuntimeTrustContext)>,
) -> Result<VerifiedPackage> {
    unpack_zpk_bytes(zpk_bytes, dest_dir, limits)?;
    let pkg_hash = verify_unpacked_checksums(dest_dir)?;

    let manifest_path = dest_dir.join("zpf.toml");
    let manifest_raw = fs::read_to_string(&manifest_path)
        .map_err(|_| PackError::Validation("解包后缺少必需的 `zpf.toml`".to_string()))?;
    let manifest = Manifest::parse(&manifest_raw, "zpf.toml")
        .map_err(|e| PackError::Validation(format!("包内清单无效: {e}")))?;

    let sig_path = dest_dir.join(SIGNATURE_FILE);
    let sig_raw = fs::read_to_string(&sig_path)
        .map_err(|_| PackError::Signature("包中缺少必需的 `SIGNATURE` 签名文件".to_string()))?;
    let sig_file = SignatureFile::parse(&sig_raw)?;
    let pub_sig = sig_file.verify_all(&pkg_hash, &manifest.plugin.publisher)?;

    let effective_trust = match trust_check {
        Some((store, prof_trust, accept_prof, rt_ctx)) => Some(store.evaluate_package(
            &manifest.plugin.publisher,
            &pub_sig.signed_at,
            manifest.runtime.loader,
            &sig_file,
            prof_trust,
            accept_prof,
            rt_ctx,
        )?),
        None => None,
    };

    Ok(VerifiedPackage {
        manifest,
        pkg_hash,
        signatures: sig_file,
        effective_trust,
    })
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use proptest::prelude::*;
    use zpf_kernel::ids::validate_publisher;

    use super::*;

    fn write_minimal_pkg(dir: &Path, publisher: &str, extra_manifest: &str) {
        fs::create_dir_all(dir.join("artifacts")).unwrap();
        fs::write(dir.join("artifacts/plugin.wasm"), b"\0asm\x01\0\0\0").unwrap();
        fs::write(
            dir.join("zpf.toml"),
            format!(
                "schema = 1\n\n[plugin]\nname = \"demo.pkg\"\nversion = \"1.0.0\"\npublisher = {publisher:?}\n\n\
                 [runtime]\nloader = \"wasm\"\nentry = \"artifacts/plugin.wasm\"\n{extra_manifest}"
            ),
        )
        .unwrap();
    }

    #[test]
    fn base32_pubkey_roundtrips_and_passes_kernel_validation() {
        let signer = LocalKeySigner::ephemeral();
        assert!(validate_publisher(signer.public_key()).is_ok());
        let raw = decode_ed25519_pubkey(signer.public_key()).unwrap();
        assert_eq!(encode_ed25519_pubkey(&raw), signer.public_key());
    }

    #[test]
    fn deterministic_archive_and_auditor_endorsement_preserve_pkg_hash() {
        let pub_signer = LocalKeySigner::ephemeral();
        let aud_signer = LocalKeySigner::ephemeral();
        let src = tempfile::tempdir().unwrap();
        write_minimal_pkg(src.path(), pub_signer.public_key(), "");

        // 同一目录打包两次，字节完全相同
        let (bytes1, hash1) = build_deterministic_zpk_bytes(src.path(), 3, None).unwrap();
        let (bytes2, hash2) = build_deterministic_zpk_bytes(src.path(), 3, None).unwrap();
        assert_eq!(bytes1, bytes2);
        assert_eq!(hash1, hash2);

        // 更换 zstd 压缩级别，包哈希保持不变
        let (_bytes_lv9, hash_lv9) = build_deterministic_zpk_bytes(src.path(), 9, None).unwrap();
        assert_eq!(hash1, hash_lv9);

        // 写入临时文件，追加 publisher 与 auditor 签名，包哈希不变
        let out_dir = tempfile::tempdir().unwrap();
        let zpk_file = out_dir.path().join("demo.zpk");
        fs::write(&zpk_file, &bytes1).unwrap();

        let h_after_pub = sign_zpk_in_place(
            &zpk_file,
            &pub_signer,
            ROLE_PUBLISHER,
            "2026-12-04T00:00:00Z",
            3,
        )
        .unwrap();
        assert_eq!(h_after_pub, hash1);

        let h_after_aud = sign_zpk_in_place(
            &zpk_file,
            &aud_signer,
            ROLE_AUDITOR,
            "2026-12-04T01:00:00Z",
            3,
        )
        .unwrap();
        assert_eq!(h_after_aud, hash1);

        let mut store = TrustStore::default();
        store.publishers.insert(
            "demo".into(),
            TrustedPublisher {
                key: pub_signer.public_key().to_string(),
                trust: TrustLevel::Sandboxed,
                note: None,
                recovery_keys: Vec::new(),
            },
        );
        let unpack_dest = out_dir.path().join("unpacked");
        let signed_bytes = fs::read(&zpk_file).unwrap();
        let verified = verify_and_unpack_zpk(
            &signed_bytes,
            &unpack_dest,
            &UnpackLimits::default(),
            Some((&store, None, false, RuntimeTrustContext::default())),
        )
        .unwrap();
        assert_eq!(verified.pkg_hash, hash1);
        assert_eq!(verified.effective_trust, Some(TrustLevel::Sandboxed));
        assert_eq!(verified.signatures.signatures.len(), 2);
    }

    #[test]
    fn keyfile_encryption_and_external_signer_cmd_work() {
        let tmp = tempfile::tempdir().unwrap();
        let key_path = tmp.path().join("pub.zpfkey");
        let pubkey = generate_keyfile_with_params(&key_path, b"secret-pass", 1024, 1, 1).unwrap();
        assert!(validate_publisher(&pubkey).is_ok());

        // 错误口令必须解密失败
        assert!(LocalKeySigner::from_keyfile(&key_path, b"wrong-pass").is_err());

        let loaded = LocalKeySigner::from_keyfile(&key_path, b"secret-pass").unwrap();
        assert_eq!(loaded.public_key(), pubkey);
        let (pk, sig) = loaded.sign(b"hello-msg").unwrap();
        verify_ed25519(&pk, b"hello-msg", &sig).unwrap();

        // 验证 --signer-cmd 协议：外部脚本输出公钥与预签名
        #[cfg(unix)]
        {
            let cmd = format!("cat >/dev/null && printf '%s\\n%s\\n' {pk:?} {sig:?}");
            let ext = ExternalCmdSigner::new(cmd);
            let (pk2, sig2) = ext.sign(b"hello-msg").unwrap();
            assert_eq!(pk2, pk);
            assert_eq!(sig2, sig);
        }
    }

    #[test]
    fn trust_store_rotation_revocation_and_m3_short_fp_deduplication() {
        let old_signer = LocalKeySigner::ephemeral();
        let new_signer = LocalKeySigner::ephemeral();
        let mut store = TrustStore::default();

        // M-3：两个不同别名指向同一个公钥时，按短指纹解析应去重成功而不报错
        store.publishers.insert(
            "alias_a".into(),
            TrustedPublisher {
                key: old_signer.public_key().to_string(),
                trust: TrustLevel::Isolated,
                note: None,
                recovery_keys: Vec::new(),
            },
        );
        store.publishers.insert(
            "alias_b".into(),
            TrustedPublisher {
                key: old_signer.public_key().to_string(),
                trust: TrustLevel::Full,
                note: None,
                recovery_keys: Vec::new(),
            },
        );
        let sfp = zpf_kernel::ids::short_fingerprint(old_signer.public_key());
        assert_eq!(
            store.resolve_short_fingerprint(sfp).unwrap(),
            old_signer.public_key()
        );

        // 轮换声明：旧密钥签署后，信任自动迁移到新密钥
        let rot_msg = keys::rotate_statement_message(
            old_signer.public_key(),
            new_signer.public_key(),
            "2026-12-01T00:00:00Z",
        );
        let (_, rot_sig) = old_signer.sign(&rot_msg).unwrap();
        store
            .apply_statement(&KeyStatement::Rotate {
                old: old_signer.public_key().to_string(),
                new: new_signer.public_key().to_string(),
                at: "2026-12-01T00:00:00Z".into(),
                sig: rot_sig,
            })
            .unwrap();
        assert_eq!(
            store
                .effective_trust(new_signer.public_key(), Some(TrustLevel::Isolated), false)
                .unwrap(),
            TrustLevel::Isolated,
            "应用配置请求 Isolated 应把信任库 Full 收紧为 Isolated"
        );

        // 吊销声明：since 之后的包被拒绝，since 之前的包仍允许
        let rev_msg = keys::revoke_statement_message(
            new_signer.public_key(),
            "2026-12-05T00:00:00Z",
            "key leaked",
        );
        let (_, rev_sig) = new_signer.sign(&rev_msg).unwrap();
        store
            .apply_statement(&KeyStatement::Revoke {
                key: new_signer.public_key().to_string(),
                since: "2026-12-05T00:00:00Z".into(),
                reason: "key leaked".into(),
                sig: rev_sig,
                signer: None,
            })
            .unwrap();

        let empty_sigs = SignatureFile::default();
        assert!(store
            .evaluate_package(
                new_signer.public_key(),
                "2026-12-04T23:59:59Z",
                zpf_kernel::manifest::LoaderKind::Wasm,
                &empty_sigs,
                None,
                false,
                RuntimeTrustContext::default(),
            )
            .is_ok());
        assert!(store
            .evaluate_package(
                new_signer.public_key(),
                "2026-12-05T00:00:00Z",
                zpf_kernel::manifest::LoaderKind::Wasm,
                &empty_sigs,
                None,
                false,
                RuntimeTrustContext::default(),
            )
            .is_err());
    }

    #[test]
    fn malicious_zpk_traversal_symlink_and_bomb_are_rejected() {
        let dest = tempfile::tempdir().unwrap();

        // 1. 构造含符号链接的恶意 tar+zstd
        let mut sym_tar = Vec::new();
        {
            let mut b = tar::Builder::new(&mut sym_tar);
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Symlink);
            h.set_size(0);
            let _ = h.set_link_name("/etc/passwd");
            h.set_cksum();
            b.append_data(&mut h, "evil_link", Cursor::new(&[]))
                .unwrap();
            b.finish().unwrap();
        }
        let sym_zpk = zstd::stream::encode_all(Cursor::new(&sym_tar), 1).unwrap();
        assert!(matches!(
            unpack_zpk_bytes(&sym_zpk, &dest.path().join("s1"), &UnpackLimits::default()),
            Err(PackError::InvalidArchive(_))
        ));

        // 2. 构造含 `..` 路径穿越原始字节的恶意 tar+zstd（绕过 tar builder 的安全检查直接改头部路径）
        let mut trav_tar = Vec::new();
        {
            let mut b = tar::Builder::new(&mut trav_tar);
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Regular);
            h.set_size(4);
            h.set_mode(0o644);
            h.set_cksum();
            b.append_data(&mut h, "aa/bb", Cursor::new(b"evil"))
                .unwrap();
            b.finish().unwrap();
        }
        // 将头部开头的 "aa/bb" 篡改为 "../bb" 并重算 tar 头校验和
        trav_tar[0..5].copy_from_slice(b"../bb");
        trav_tar[148..156].fill(b' ');
        let sum: u32 = trav_tar[0..512].iter().map(|&x| u32::from(x)).sum();
        let oct = format!("{sum:06o}\0 ");
        trav_tar[148..156].copy_from_slice(oct.as_bytes());
        let trav_zpk = zstd::stream::encode_all(Cursor::new(&trav_tar), 1).unwrap();
        assert!(matches!(
            unpack_zpk_bytes(&trav_zpk, &dest.path().join("s2"), &UnpackLimits::default()),
            Err(PackError::InvalidArchive(_))
        ));

        // 3. 构造压缩炸弹（全 0 高压缩比流超过限制）
        let mut bomb_tar = Vec::new();
        {
            let mut b = tar::Builder::new(&mut bomb_tar);
            let big = vec![0u8; 256 * 1024];
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Regular);
            h.set_size(big.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            b.append_data(&mut h, "zero.bin", Cursor::new(&big))
                .unwrap();
            b.finish().unwrap();
        }
        let bomb_zpk = zstd::stream::encode_all(Cursor::new(&bomb_tar), 19).unwrap();
        let tight_limits = UnpackLimits {
            max_total_bytes: 64 * 1024,
            max_file_bytes: 32 * 1024,
        };
        assert!(matches!(
            unpack_zpk_bytes(&bomb_zpk, &dest.path().join("s3"), &tight_limits),
            Err(PackError::InvalidArchive(_))
        ));
    }

    #[test]
    fn pack_validation_checks_panic_unwind_node_addon_and_contract_evolution() {
        let tmp = tempfile::tempdir().unwrap();
        let bad_cargo = tmp.path().join("Cargo.toml");
        fs::write(
            &bad_cargo,
            "[package]\nname=\"x\"\nversion=\"0.1.0\"\n[profile.release]\npanic = \"abort\"\n",
        )
        .unwrap();
        assert!(matches!(
            check_cargo_panic_unwind(&bad_cargo),
            Err(PackError::Validation(_))
        ));

        // JS 包出现 .node 原生扩展默认被拒绝
        let js_dir = tmp.path().join("js_pkg");
        fs::create_dir_all(js_dir.join("artifacts")).unwrap();
        fs::write(js_dir.join("artifacts/index.mjs"), "export default {};").unwrap();
        fs::write(js_dir.join("artifacts/addon.node"), b"native").unwrap();
        let pub_str = LocalKeySigner::ephemeral().public_key().to_string();
        fs::write(
            js_dir.join("zpf.toml"),
            format!(
                "schema = 1\n[plugin]\nname = \"demo.js\"\nversion = \"1.0.0\"\npublisher = {pub_str:?}\n\
                 [runtime]\nloader = \"js\"\nentry = \"artifacts/index.mjs\"\n"
            ),
        )
        .unwrap();
        assert!(matches!(
            validate_package_dir(&js_dir, &PackValidationOptions::default()),
            Err(PackError::Validation(_))
        ));

        // 契约破坏性变更未升 major 版本号被拒绝，升 major 后通过
        let old_c = zpf_contract::parse_str(
            "old.wit",
            "package demo:api@1.0.0;\ninterface svc { ping: func(a: u32) -> u32; }\n",
        )
        .unwrap();
        let new_breaking = zpf_contract::parse_str(
            "new.wit",
            "package demo:api@1.1.0;\ninterface svc { ping: func(a: string) -> u32; }\n",
        )
        .unwrap();
        assert!(matches!(
            check_contract_evolution(
                &old_c,
                &new_breaking,
                &semver::Version::new(1, 0, 0),
                &semver::Version::new(1, 1, 0),
            ),
            Err(PackError::Validation(_))
        ));
        assert!(check_contract_evolution(
            &old_c,
            &new_breaking,
            &semver::Version::new(1, 0, 0),
            &semver::Version::new(2, 0, 0),
        )
        .is_ok());
    }

    proptest! {
        #[test]
        fn fuzz_unpack_never_panics_on_arbitrary_bytes(data in proptest::collection::vec(any::<u8>(), 0..4096)) {
            let tmp = tempfile::tempdir().unwrap();
            let limits = UnpackLimits {
                max_total_bytes: 64 * 1024,
                max_file_bytes: 32 * 1024,
            };
            let _ = unpack_zpk_bytes(&data, tmp.path(), &limits);
        }
    }
}
