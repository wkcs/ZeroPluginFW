//! Ed25519 公钥的 `ed25519:<52位小写base32>` 编解码（对齐 `zpf_kernel::ids::validate_publisher`）。

use crate::error::{PackError, Result};

const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
pub const ED25519_PREFIX: &str = "ed25519:";
pub const BASE32_PUBKEY_LEN: usize = 52;

/// 将 32 字节 Ed25519 公钥编码为 `ed25519:<52位小写base32>`。
pub fn encode_ed25519_pubkey(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(ED25519_PREFIX.len() + BASE32_PUBKEY_LEN);
    out.push_str(ED25519_PREFIX);

    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((acc >> bits) & 0x1f) as usize;
            out.push(ALPHABET[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((acc << (5 - bits)) & 0x1f) as usize;
        out.push(ALPHABET[idx] as char);
    }
    debug_assert_eq!(out.len(), ED25519_PREFIX.len() + BASE32_PUBKEY_LEN);
    out
}

/// 将 `ed25519:<52位小写base32>` 解码为 32 字节 Ed25519 公钥。
pub fn decode_ed25519_pubkey(text: &str) -> Result<[u8; 32]> {
    let Some(raw) = text.strip_prefix(ED25519_PREFIX) else {
        return Err(PackError::Signature(format!(
            "公钥 `{text}` 必须以 `{ED25519_PREFIX}` 开头"
        )));
    };
    if raw.len() != BASE32_PUBKEY_LEN {
        return Err(PackError::Signature(format!(
            "公钥长度必须为 {BASE32_PUBKEY_LEN} 个 base32 字符，实际 {}",
            raw.len()
        )));
    }

    let mut out = [0u8; 32];
    let mut out_idx = 0usize;
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;

    for ch in raw.bytes() {
        let val: u32 = match ch {
            b'a'..=b'z' => u32::from(ch - b'a'),
            b'2'..=b'7' => u32::from(ch - b'2') + 26,
            _ => {
                return Err(PackError::Signature(format!(
                    "公钥 `{text}` 含非法 base32 字符 `{}`",
                    ch as char
                )))
            }
        };
        acc = (acc << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            if out_idx < 32 {
                out[out_idx] = ((acc >> bits) & 0xff) as u8;
                out_idx += 1;
            }
        }
    }
    // 52 * 5 = 260 bits = 256 bits + 4 trailing zero bits
    if out_idx != 32 || (acc & ((1 << bits) - 1)) != 0 {
        return Err(PackError::Signature(format!(
            "公钥 `{text}` 末尾填充位非零"
        )));
    }
    Ok(out)
}
