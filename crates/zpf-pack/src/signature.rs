//! `SIGNATURE` 多角色签名文件解析、生成与追加背书（06 章第 3 节）。

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::archive::{
    pack_dir_to_zpk, unpack_zpk_bytes, verify_unpacked_checksums, UnpackLimits, SIGNATURE_FILE,
};
use crate::error::{PackError, Result};
use crate::keys::{verify_ed25519, zpk_signing_message, Signer};

pub const ROLE_PUBLISHER: &str = "publisher";
pub const ROLE_AUDITOR: &str = "auditor";

/// `SIGNATURE` 中的单条签名记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureEntry {
    pub role: String,
    pub key: String,
    pub sig: String,
    pub signed_at: String,
}

/// `SIGNATURE` 文件整体结构。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureFile {
    #[serde(rename = "signature", default)]
    pub signatures: Vec<SignatureEntry>,
}

impl SignatureFile {
    pub fn parse(raw: &str) -> Result<Self> {
        toml::from_str(raw)
            .map_err(|e| PackError::Signature(format!("解析 SIGNATURE 文件失败: {e}")))
    }

    pub fn to_toml_bytes(&self) -> Result<Vec<u8>> {
        toml::to_string_pretty(self)
            .map(String::into_bytes)
            .map_err(|e| PackError::Signature(format!("序列化 SIGNATURE 文件失败: {e}")))
    }

    /// 添加或替换相同 `(role, key)` 的签名（`role == "publisher"` 时只允许唯一一条发布者签名）。
    pub fn upsert(&mut self, entry: SignatureEntry) -> Result<()> {
        if entry.role == ROLE_PUBLISHER {
            self.signatures.retain(|s| s.role != ROLE_PUBLISHER);
        } else {
            self.signatures
                .retain(|s| !(s.role == entry.role && s.key == entry.key));
        }
        self.signatures.push(entry);
        Ok(())
    }

    /// 校验全部签名的密码学有效性，并确保存在唯一一个与 `expected_publisher` 匹配的 `publisher` 签名。
    pub fn verify_all<'a>(
        &'a self,
        pkg_hash: &str,
        expected_publisher: &str,
    ) -> Result<&'a SignatureEntry> {
        let mut pub_sigs = Vec::new();
        for s in &self.signatures {
            let msg = zpk_signing_message(pkg_hash, &s.role);
            verify_ed25519(&s.key, &msg, &s.sig)?;
            if s.role == ROLE_PUBLISHER {
                pub_sigs.push(s);
            }
        }
        if pub_sigs.len() != 1 {
            return Err(PackError::Signature(format!(
                "SIGNATURE 必须有且仅有一个 role = \"publisher\" 的签名，实际 {} 个",
                pub_sigs.len()
            )));
        }
        let pub_sig = pub_sigs[0];
        if pub_sig.key != expected_publisher {
            return Err(PackError::Signature(format!(
                "发布者签名密钥 `{}` 与清单 [plugin].publisher `{expected_publisher}` 不一致",
                pub_sig.key
            )));
        }
        Ok(pub_sig)
    }
}

/// 为已生成的 `.zpk` 包签署或追加签名（例如审计方追加 `role = "auditor"`），保持包内容哈希 `pkg_hash` 完全不变。
pub fn sign_zpk_in_place(
    zpk_path: &Path,
    signer: &dyn Signer,
    role: &str,
    signed_at: &str,
    zstd_level: i32,
) -> Result<String> {
    let raw_bytes = fs::read(zpk_path).map_err(|source| PackError::Io {
        path: zpk_path.to_path_buf(),
        source,
    })?;
    let tmp = tempfile::tempdir().map_err(|source| PackError::Io {
        path: zpk_path.to_path_buf(),
        source,
    })?;
    unpack_zpk_bytes(&raw_bytes, tmp.path(), &UnpackLimits::default())?;
    let pkg_hash = verify_unpacked_checksums(tmp.path())?;

    let sig_path = tmp.path().join(SIGNATURE_FILE);
    let mut sig_file = if sig_path.is_file() {
        let text = fs::read_to_string(&sig_path).map_err(|source| PackError::Io {
            path: sig_path,
            source,
        })?;
        SignatureFile::parse(&text)?
    } else {
        SignatureFile::default()
    };

    let msg = zpk_signing_message(&pkg_hash, role);
    let (pubkey, sig) = signer.sign(&msg)?;
    sig_file.upsert(SignatureEntry {
        role: role.to_string(),
        key: pubkey,
        sig,
        signed_at: signed_at.to_string(),
    })?;

    let sig_bytes = sig_file.to_toml_bytes()?;
    let new_hash = pack_dir_to_zpk(tmp.path(), zpk_path, zstd_level, Some(&sig_bytes))?;
    debug_assert_eq!(pkg_hash, new_hash);
    Ok(new_hash)
}
