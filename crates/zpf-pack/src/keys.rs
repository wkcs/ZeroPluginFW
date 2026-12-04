//! 发布者密钥文件（Argon2id + XChaCha20-Poly1305）与可插拔签名后端（ADR-008）。

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::base32::{decode_ed25519_pubkey, encode_ed25519_pubkey};
use crate::error::{PackError, Result};

pub const BASE64_PREFIX: &str = "base64:";

/// 构造 `.zpk` 包签名消息（06 章第 3.1 节）：`"zpf-zpk-sig-v1\n" || pkg_hash || "\n" || role`。
pub fn zpk_signing_message(pkg_hash: &str, role: &str) -> Vec<u8> {
    format!("zpf-zpk-sig-v1\n{pkg_hash}\n{role}").into_bytes()
}

/// 构造目录清单签名消息：`"zpf-catalog-sig-v1\n" || catalog_blake3_hex`。
pub fn catalog_signing_message(catalog_bytes: &[u8]) -> Vec<u8> {
    let h = blake3::hash(catalog_bytes);
    format!("zpf-catalog-sig-v1\nblake3:{}", h.to_hex()).into_bytes()
}

/// 构造密钥轮换声明待签名消息（用旧密钥签署）。
pub fn rotate_statement_message(old_key: &str, new_key: &str, at: &str) -> Vec<u8> {
    format!("zpf-key-rotate-v1\n{old_key}\n{new_key}\n{at}").into_bytes()
}

/// 构造密钥吊销声明待签名消息（用被吊销密钥自身或恢复密钥签署）。
pub fn revoke_statement_message(key: &str, since: &str, reason: &str) -> Vec<u8> {
    format!("zpf-key-revoke-v1\n{key}\n{since}\n{reason}").into_bytes()
}

pub fn encode_b64_prefixed(bytes: &[u8]) -> String {
    format!("{BASE64_PREFIX}{}", B64.encode(bytes))
}

pub fn decode_b64_prefixed(s: &str, field: &str) -> Result<Vec<u8>> {
    let raw = s.strip_prefix(BASE64_PREFIX).ok_or_else(|| {
        PackError::Signature(format!("字段 `{field}` 必须以 `{BASE64_PREFIX}` 开头"))
    })?;
    B64.decode(raw)
        .map_err(|e| PackError::Signature(format!("字段 `{field}` base64 解码失败: {e}")))
}

/// 验证一条 Ed25519 签名（公钥形如 `ed25519:...`，签名形如 `base64:...`）。
pub fn verify_ed25519(pubkey_str: &str, message: &[u8], sig_str: &str) -> Result<()> {
    let pub_bytes = decode_ed25519_pubkey(pubkey_str)?;
    let sig_bytes = decode_b64_prefixed(sig_str, "sig")?;
    let verifier = UnparsedPublicKey::new(&ED25519, &pub_bytes);
    verifier
        .verify(message, &sig_bytes)
        .map_err(|_| PackError::Signature(format!("公钥 `{pubkey_str}` 的 Ed25519 签名验证失败")))
}

/// 落盘加密密钥文件结构（`.zpfkey`，ADR-008）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedKeyFile {
    pub version: u32,
    pub public_key: String,
    pub kdf: String,
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt: String,
    pub cipher: String,
    pub nonce: String,
    pub ciphertext: String,
}

fn derive_aead_key(
    passphrase: &[u8],
    salt: &[u8],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(m_cost_kib, t_cost, p_cost, Some(32))
        .map_err(|e| PackError::Signature(format!("Argon2id 参数无效: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase, salt, key.as_mut())
        .map_err(|e| PackError::Signature(format!("Argon2id 密钥派生失败: {e}")))?;
    Ok(key)
}

/// 生成新的 Ed25519 密钥对并以 Argon2id + XChaCha20-Poly1305 加密写入 `path`（Unix 下权限设为 `0600`）。
/// 返回 `ed25519:<52位base32>` 公钥字符串。
pub fn generate_keyfile(path: &Path, passphrase: &[u8]) -> Result<String> {
    generate_keyfile_with_params(path, passphrase, 19_456, 2, 1)
}

/// 支持自定义 Argon2id 参数的密钥生成入口（测试可使用轻量参数加速，生产默认 OWASP 推荐 `19 MiB, t=2, p=1`）。
pub fn generate_keyfile_with_params(
    path: &Path,
    passphrase: &[u8],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<String> {
    if passphrase.is_empty() {
        return Err(PackError::Signature("密钥保护口令不能为空".to_string()));
    }
    let rng = SystemRandom::new();
    let pkcs8_doc = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| PackError::Signature("生成 Ed25519 密钥对失败".to_string()))?;
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8_doc.as_ref())
        .map_err(|_| PackError::Signature("解析生成的 PKCS#8 密钥失败".to_string()))?;
    let pub_slice: [u8; 32] = pair
        .public_key()
        .as_ref()
        .try_into()
        .expect("Ed25519 公钥固定 32 字节");
    let pub_str = encode_ed25519_pubkey(&pub_slice);

    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 24];
    rng.fill(&mut salt)
        .map_err(|_| PackError::Signature("生成随机盐失败".to_string()))?;
    rng.fill(&mut nonce)
        .map_err(|_| PackError::Signature("生成随机 Nonce 失败".to_string()))?;

    let derived = derive_aead_key(passphrase, &salt, m_cost_kib, t_cost, p_cost)?;
    let cipher = XChaCha20Poly1305::new(Key::from_slice(derived.as_ref()));
    let ciphertext = cipher
        .encrypt(XNonce::from_slice(&nonce), pkcs8_doc.as_ref())
        .map_err(|_| PackError::Signature("XChaCha20-Poly1305 加密私钥失败".to_string()))?;

    let kf = EncryptedKeyFile {
        version: 1,
        public_key: pub_str.clone(),
        kdf: "argon2id".to_string(),
        m_cost_kib,
        t_cost,
        p_cost,
        salt: encode_b64_prefixed(&salt),
        cipher: "xchacha20-poly1305".to_string(),
        nonce: encode_b64_prefixed(&nonce),
        ciphertext: encode_b64_prefixed(&ciphertext),
    };
    let text = toml::to_string_pretty(&kf)
        .map_err(|e| PackError::Signature(format!("序列化密钥文件失败: {e}")))?;

    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|source| PackError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    write_private_file(path, text.as_bytes())?;
    Ok(pub_str)
}

fn write_private_file(path: &Path, content: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .map_err(|source| PackError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        f.write_all(content).map_err(|source| PackError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::write(path, content).map_err(|source| PackError::Io {
            path: path.to_path_buf(),
            source,
        })
    }
}

/// 抽象签名器（本地密钥文件或 `--signer-cmd` 外部 KMS/硬件密钥后端）。
pub trait Signer: Send + Sync {
    /// 对 `message` 签名，返回 `(ed25519:<pubkey>, base64:<sig>)`。
    fn sign(&self, message: &[u8]) -> Result<(String, String)>;
}

/// 基于解密后的本地 `.zpfkey` 内存签名器。
pub struct LocalKeySigner {
    pubkey: String,
    keypair: Ed25519KeyPair,
}

impl LocalKeySigner {
    /// 从 `.zpfkey` 文件用口令解密加载。
    pub fn from_keyfile(path: &Path, passphrase: &[u8]) -> Result<Self> {
        let raw = fs::read_to_string(path).map_err(|source| PackError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let kf: EncryptedKeyFile = toml::from_str(&raw).map_err(|e| {
            PackError::Signature(format!("解析密钥文件 {} 失败: {e}", path.display()))
        })?;
        if kf.version != 1 || kf.kdf != "argon2id" || kf.cipher != "xchacha20-poly1305" {
            return Err(PackError::Signature(format!(
                "不支持的密钥文件版本或算法: v={} kdf={} cipher={}",
                kf.version, kf.kdf, kf.cipher
            )));
        }
        let salt = decode_b64_prefixed(&kf.salt, "salt")?;
        let nonce = decode_b64_prefixed(&kf.nonce, "nonce")?;
        if nonce.len() != 24 {
            return Err(PackError::Signature(
                "XChaCha20 Nonce 长度必须为 24 字节".into(),
            ));
        }
        let ciphertext = decode_b64_prefixed(&kf.ciphertext, "ciphertext")?;
        let derived = derive_aead_key(passphrase, &salt, kf.m_cost_kib, kf.t_cost, kf.p_cost)?;
        let cipher = XChaCha20Poly1305::new(Key::from_slice(derived.as_ref()));
        let pkcs8 = Zeroizing::new(
            cipher
                .decrypt(XNonce::from_slice(&nonce), ciphertext.as_slice())
                .map_err(|_| PackError::Signature("解密密钥文件失败：口令错误或密文损坏".into()))?,
        );
        let keypair = Ed25519KeyPair::from_pkcs8(&pkcs8)
            .map_err(|_| PackError::Signature("密钥文件中的 PKCS#8 数据损坏".into()))?;
        let pub_bytes: [u8; 32] = keypair.public_key().as_ref().try_into().expect("32 bytes");
        let actual_pub = encode_ed25519_pubkey(&pub_bytes);
        if actual_pub != kf.public_key {
            return Err(PackError::Signature("密钥文件中的公钥与私钥不匹配".into()));
        }
        Ok(Self {
            pubkey: actual_pub,
            keypair,
        })
    }

    /// 生成一个纯内存临时签名器（供测试快速构造包与目录清单）。
    pub fn ephemeral() -> Self {
        let rng = SystemRandom::new();
        let doc = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let keypair = Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap();
        let pub_bytes: [u8; 32] = keypair.public_key().as_ref().try_into().unwrap();
        Self {
            pubkey: encode_ed25519_pubkey(&pub_bytes),
            keypair,
        }
    }

    pub fn public_key(&self) -> &str {
        &self.pubkey
    }
}

impl Signer for LocalKeySigner {
    fn sign(&self, message: &[u8]) -> Result<(String, String)> {
        let sig = self.keypair.sign(message);
        Ok((self.pubkey.clone(), encode_b64_prefixed(sig.as_ref())))
    }
}

/// ADR-008 `--signer-cmd` 外部签名后端：
/// 向子进程 `stdin` 写入待签名消息，从 `stdout` 读取两行 `ed25519:<公钥>` 与 `base64:<签名>`，并立即验签确认有效。
pub struct ExternalCmdSigner {
    command_line: String,
}

impl ExternalCmdSigner {
    pub fn new(command_line: impl Into<String>) -> Self {
        Self {
            command_line: command_line.into(),
        }
    }
}

impl Signer for ExternalCmdSigner {
    fn sign(&self, message: &[u8]) -> Result<(String, String)> {
        let mut child = if cfg!(windows) {
            let mut c = Command::new("cmd");
            c.args(["/C", &self.command_line]);
            c
        } else {
            let mut c = Command::new("sh");
            c.args(["-c", &self.command_line]);
            c
        }
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            PackError::Signature(format!("无法启动外部签名程序 `{}`: {e}", self.command_line))
        })?;

        if let Some(mut stdin) = child.stdin.take() {
            if let Err(e) = stdin.write_all(message) {
                if e.kind() != std::io::ErrorKind::BrokenPipe {
                    return Err(PackError::Signature(format!(
                        "写入外部签名程序 stdin 失败: {e}"
                    )));
                }
            }
        }
        let out = child
            .wait_with_output()
            .map_err(|e| PackError::Signature(format!("等待外部签名程序结束失败: {e}")))?;
        if !out.status.success() {
            return Err(PackError::Signature(format!(
                "外部签名程序返回非零状态 {}: {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        let stdout_str = String::from_utf8(out.stdout)
            .map_err(|e| PackError::Signature(format!("外部签名程序输出非 UTF-8: {e}")))?;
        let mut lines = stdout_str.lines().map(str::trim).filter(|l| !l.is_empty());
        let pubkey = lines
            .next()
            .ok_or_else(|| PackError::Signature("外部签名程序未输出第一行公钥".into()))?
            .to_string();
        let sig = lines
            .next()
            .ok_or_else(|| PackError::Signature("外部签名程序未输出第二行签名".into()))?
            .to_string();
        verify_ed25519(&pubkey, message, &sig)?;
        Ok((pubkey, sig))
    }
}
