//! 订阅者信封加密契约：**订阅者公钥加密、订阅者私钥解密**。
//!
//! 发送方（`wist-cred`）在发布资源条目时生成一次性数据密钥（CEK）：
//!
//! 1. 用 CEK + XChaCha20-Poly1305 加密明文（AAD 绑定条目身份）；
//! 2. 对每个订阅者生成一次性 X25519 密钥，与订阅者公钥做 ECDH → HKDF-SHA256 派生
//!    封装密钥，再用它加密 CEK；
//! 3. 信封里只保留密文与每个订阅者各自的 `wrapped_cek`，**不出现明文也不出现 CEK**。
//!
//! 订阅者用自己的 X25519 私钥解开属于自己的那份 `wrapped_cek`，再用 CEK 解密密文。
//! 非目标订阅者即使拿到整份信封也解不开（没有它的私钥）。
//!
//! ## 签名（可选）
//!
//! 信封本身不含签名。需要防篡改/防回滚时，发送方用 `wist_auth::signing::sign_message`
//! 对 [`canonical_secret_bytes`]（或删除时的 [`canonical_secret_delete_bytes`]）签名，
//! 验证方按同样的规范字节验签。
//!
//! ## 版本
//!
//! `v = 1`、`alg = "x25519-xchacha20poly1305-v1"`。变更算法/字段时必须递增 `v`，
//! 旧验证方遇到不认识的版本直接拒绝。

use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

/// 信封格式版本。
pub const ENVELOPE_VERSION: u32 = 1;
/// 信封算法标识（`v = 1` 固定）。
pub const ENVELOPE_ALGORITHM: &str = "x25519-xchacha20poly1305-v1";
/// X25519 公私钥字节长度。
pub const X25519_KEY_LEN: usize = 32;
/// XChaCha20-Poly1305 nonce 长度。
pub const NONCE_LEN: usize = 24;

const CEK_LEN: usize = 32;
const SIG_PREFIX: &str = "wist-secret-sig-v1";
const DELETE_SIG_PREFIX: &str = "wist-secret-delete-sig-v1";
const WRAP_INFO_PREFIX: &str = "wist-envelope-v1|key|";
const WRAP_AAD_PREFIX: &str = "wist-envelope-v1|wrap";

/// 一个订阅者的 X25519 私钥。`Debug` 不打印内容，`Drop` 清零。
pub struct SecretKey([u8; X25519_KEY_LEN]);

impl SecretKey {
    /// 从 32 字节原始私钥构造。
    pub fn from_bytes(bytes: [u8; X25519_KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// 生成一把新的 X25519 私钥（OS 随机源）。
    pub fn generate() -> Result<Self, String> {
        let mut bytes = [0u8; X25519_KEY_LEN];
        getrandom::fill(&mut bytes).map_err(|err| format!("OS entropy unavailable: {err}"))?;
        Ok(Self(bytes))
    }

    /// 原始私钥字节（调用方负责不落日志）。
    pub fn to_bytes(&self) -> [u8; X25519_KEY_LEN] {
        self.0
    }

    /// 从私钥导出公钥（32 字节）。
    pub fn public_key(&self) -> [u8; X25519_KEY_LEN] {
        let secret = StaticSecret::from(self.0);
        PublicKey::from(&secret).to_bytes()
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey(<redacted>)")
    }
}

/// 一个收件人：`kid` 标识订阅者密钥版本，`public_key` 是 X25519 公钥（32 字节）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipientKey {
    pub kid: String,
    pub public_key: [u8; X25519_KEY_LEN],
}

impl RecipientKey {
    pub fn new(kid: impl Into<String>, public_key: [u8; X25519_KEY_LEN]) -> Self {
        Self {
            kid: kid.into(),
            public_key,
        }
    }
}

/// 信封里的单个收件人封装。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvelopeRecipient {
    /// 收件人密钥标识（与发送方登记的订阅者公钥 `kid` 一致）。
    pub kid: String,
    /// 一次性 X25519 公钥（hex，32 字节）。
    pub ephemeral_public_key: String,
    /// 封装 CEK 用的 XChaCha20-Poly1305 nonce（hex，24 字节）。
    pub nonce: String,
    /// 被封装的数据密钥 CEK（hex）。
    pub wrapped_cek: String,
}

/// 密文信封：一份明文按一组收件人公钥分别封装 CEK。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub v: u32,
    pub alg: String,
    /// 绑定标识（发送方给的 AAD 原文）；解密方必须提供相同的期望值。
    pub aad: String,
    /// 载荷 XChaCha20-Poly1305 nonce（hex，24 字节）。
    pub nonce: String,
    /// 载荷密文（hex）。
    pub ciphertext: String,
    pub recipients: Vec<EnvelopeRecipient>,
}

impl Envelope {
    /// 当前信封里的收件人 `kid` 列表。
    pub fn recipient_kids(&self) -> Vec<&str> {
        self.recipients
            .iter()
            .map(|item| item.kid.as_str())
            .collect()
    }

    /// 基础形状校验（版本 / 算法 / 长度 / 收件人非空且 kid 不重复）。
    pub fn validate(&self) -> Result<(), String> {
        if self.v != ENVELOPE_VERSION {
            return Err(format!(
                "unsupported envelope version {}, expected {ENVELOPE_VERSION}",
                self.v
            ));
        }
        if self.alg != ENVELOPE_ALGORITHM {
            return Err(format!(
                "unsupported envelope algorithm {:?}, expected {ENVELOPE_ALGORITHM:?}",
                self.alg
            ));
        }
        if self.recipients.is_empty() {
            return Err("envelope has no recipients".into());
        }
        if decode_hex_exact(&self.nonce, NONCE_LEN).is_none() {
            return Err("envelope nonce must be 24 hex-encoded bytes".into());
        }
        if decode_hex(&self.ciphertext).is_none() {
            return Err("envelope ciphertext must be hex".into());
        }
        let mut seen = std::collections::BTreeSet::new();
        for recipient in &self.recipients {
            if recipient.kid.trim().is_empty() {
                return Err("envelope recipient kid must not be empty".into());
            }
            if !seen.insert(recipient.kid.as_str()) {
                return Err(format!(
                    "envelope lists recipient kid {:?} twice",
                    recipient.kid
                ));
            }
            if decode_hex_exact(&recipient.ephemeral_public_key, X25519_KEY_LEN).is_none() {
                return Err(format!(
                    "recipient {:?} ephemeral public key must be 32 hex-encoded bytes",
                    recipient.kid
                ));
            }
            if decode_hex_exact(&recipient.nonce, NONCE_LEN).is_none() {
                return Err(format!(
                    "recipient {:?} nonce must be 24 hex-encoded bytes",
                    recipient.kid
                ));
            }
            if decode_hex(&recipient.wrapped_cek).is_none() {
                return Err(format!(
                    "recipient {:?} wrapped_cek must be hex",
                    recipient.kid
                ));
            }
        }
        Ok(())
    }
}

/// 给一组收件人公钥加密明文，生成信封。
///
/// `aad` 是绑定标识（例如 `collection/key/cek_id`）：加密与解密必须一致，否则解不开。
/// 调用方**不得**把同一个 `cek_id` 复用于不同明文。
pub fn encrypt(
    plaintext: &[u8],
    aad: &str,
    recipients: &[RecipientKey],
) -> Result<Envelope, String> {
    if recipients.is_empty() {
        return Err("at least one recipient is required".into());
    }
    if aad.trim().is_empty() {
        return Err("aad must not be empty".into());
    }
    let mut seen = std::collections::BTreeSet::new();
    for recipient in recipients {
        if recipient.kid.trim().is_empty() {
            return Err("recipient kid must not be empty".into());
        }
        if !seen.insert(recipient.kid.as_str()) {
            return Err(format!("recipient kid {:?} listed twice", recipient.kid));
        }
    }

    let mut cek = [0u8; CEK_LEN];
    let mut payload_nonce_bytes = [0u8; NONCE_LEN];
    random_bytes(&mut cek)?;
    random_bytes(&mut payload_nonce_bytes)?;

    let payload_cipher =
        XChaCha20Poly1305::new_from_slice(&cek).map_err(|_| "invalid CEK length".to_string())?;
    let ciphertext = payload_cipher
        .encrypt(
            &XNonce::from(payload_nonce_bytes),
            Payload {
                msg: plaintext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| "failed to encrypt payload".to_string())?;

    let mut wrapped_recipients = Vec::with_capacity(recipients.len());
    for recipient in recipients {
        wrapped_recipients.push(wrap_for_recipient_with_cek(aad, recipient, &cek)?);
    }
    cek.zeroize();

    Ok(Envelope {
        v: ENVELOPE_VERSION,
        alg: ENVELOPE_ALGORITHM.to_string(),
        aad: aad.to_string(),
        nonce: encode_hex(&payload_nonce_bytes),
        ciphertext: encode_hex(&ciphertext),
        recipients: wrapped_recipients,
    })
}

/// 用收件人公钥封装 CEK。
fn wrap_for_recipient_with_cek(
    aad: &str,
    recipient: &RecipientKey,
    cek: &[u8; CEK_LEN],
) -> Result<EnvelopeRecipient, String> {
    let mut ephemeral_bytes = [0u8; X25519_KEY_LEN];
    random_bytes(&mut ephemeral_bytes)?;
    let ephemeral_secret = StaticSecret::from(ephemeral_bytes);
    ephemeral_bytes.zeroize();
    let ephemeral_public = PublicKey::from(&ephemeral_secret).to_bytes();

    let recipient_public = PublicKey::from(recipient.public_key);
    let shared = ephemeral_secret.diffie_hellman(&recipient_public);
    if !shared.was_contributory() {
        return Err(format!(
            "recipient {:?} public key is not contributory",
            recipient.kid
        ));
    }

    let mut wrap_key = [0u8; 32];
    let mut salt = [0u8; X25519_KEY_LEN * 2];
    salt[..X25519_KEY_LEN].copy_from_slice(&ephemeral_public);
    salt[X25519_KEY_LEN..].copy_from_slice(&recipient.public_key);
    let hkdf = Hkdf::<Sha256>::new(Some(&salt), shared.as_bytes());
    let info = format!("{WRAP_INFO_PREFIX}{}", recipient.kid);
    hkdf.expand(info.as_bytes(), &mut wrap_key)
        .map_err(|_| "failed to derive wrap key".to_string())?;

    let mut nonce_bytes = [0u8; NONCE_LEN];
    random_bytes(&mut nonce_bytes)?;
    let wrap_cipher = XChaCha20Poly1305::new_from_slice(&wrap_key)
        .map_err(|_| "invalid wrap key length".to_string())?;
    wrap_key.zeroize();
    let binding = wrap_aad(aad, &recipient.kid);
    let wrapped_cek = wrap_cipher
        .encrypt(
            &XNonce::from(nonce_bytes),
            Payload {
                msg: cek,
                aad: binding.as_bytes(),
            },
        )
        .map_err(|_| "failed to wrap CEK".to_string())?;

    Ok(EnvelopeRecipient {
        kid: recipient.kid.clone(),
        ephemeral_public_key: encode_hex(&ephemeral_public),
        nonce: encode_hex(&nonce_bytes),
        wrapped_cek: encode_hex(&wrapped_cek),
    })
}

/// 用订阅者私钥解开信封，返回明文。
///
/// `expected_aad` 必须与发送方加密时使用的 AAD 相同；不一致直接失败。
pub fn decrypt(
    envelope: &Envelope,
    expected_aad: &str,
    kid: &str,
    secret_key: &SecretKey,
) -> Result<Vec<u8>, String> {
    envelope.validate()?;
    if envelope.aad != expected_aad {
        return Err("envelope aad does not match the expected binding".into());
    }
    let recipient = envelope
        .recipients
        .iter()
        .find(|item| item.kid == kid)
        .ok_or_else(|| format!("envelope has no recipient {kid:?}"))?;

    let ephemeral_public_bytes = decode_hex_exact(&recipient.ephemeral_public_key, X25519_KEY_LEN)
        .ok_or_else(|| "recipient ephemeral public key is malformed".to_string())?;
    let mut ephemeral_public = [0u8; X25519_KEY_LEN];
    ephemeral_public.copy_from_slice(&ephemeral_public_bytes);

    let secret = StaticSecret::from(secret_key.to_bytes());
    let shared = secret.diffie_hellman(&PublicKey::from(ephemeral_public));
    if !shared.was_contributory() {
        return Err("ephemeral public key is not contributory".into());
    }

    let mut wrap_key = [0u8; 32];
    let mut salt = [0u8; X25519_KEY_LEN * 2];
    salt[..X25519_KEY_LEN].copy_from_slice(&ephemeral_public);
    salt[X25519_KEY_LEN..].copy_from_slice(&secret_key.public_key());
    let hkdf = Hkdf::<Sha256>::new(Some(&salt), shared.as_bytes());
    let info = format!("{WRAP_INFO_PREFIX}{}", recipient.kid);
    hkdf.expand(info.as_bytes(), &mut wrap_key)
        .map_err(|_| "failed to derive wrap key".to_string())?;

    let wrap_nonce = decode_hex_exact(&recipient.nonce, NONCE_LEN)
        .ok_or_else(|| "recipient nonce is malformed".to_string())?;
    let mut wrap_nonce_array = [0u8; NONCE_LEN];
    wrap_nonce_array.copy_from_slice(&wrap_nonce);
    let wrapped_cek = decode_hex(&recipient.wrapped_cek)
        .ok_or_else(|| "recipient wrapped_cek is malformed".to_string())?;
    let wrap_cipher = XChaCha20Poly1305::new_from_slice(&wrap_key)
        .map_err(|_| "invalid wrap key length".to_string())?;
    wrap_key.zeroize();
    let binding = wrap_aad(expected_aad, &recipient.kid);
    let mut cek = wrap_cipher
        .decrypt(
            &XNonce::from(wrap_nonce_array),
            Payload {
                msg: &wrapped_cek,
                aad: binding.as_bytes(),
            },
        )
        .map_err(|_| {
            "failed to unwrap CEK (wrong recipient key or tampered envelope)".to_string()
        })?;
    if cek.len() != CEK_LEN {
        cek.zeroize();
        return Err("unwrapped CEK has wrong length".into());
    }

    let payload_nonce = decode_hex_exact(&envelope.nonce, NONCE_LEN)
        .ok_or_else(|| "envelope nonce is malformed".to_string())?;
    let mut payload_nonce_array = [0u8; NONCE_LEN];
    payload_nonce_array.copy_from_slice(&payload_nonce);
    let ciphertext = decode_hex(&envelope.ciphertext)
        .ok_or_else(|| "envelope ciphertext is malformed".to_string())?;
    let payload_cipher =
        XChaCha20Poly1305::new_from_slice(&cek).map_err(|_| "invalid CEK length".to_string())?;
    cek.zeroize();
    payload_cipher
        .decrypt(
            &XNonce::from(payload_nonce_array),
            Payload {
                msg: &ciphertext,
                aad: expected_aad.as_bytes(),
            },
        )
        .map_err(|_| "failed to decrypt payload (tampered envelope or wrong aad)".to_string())
}

/// 由订阅者公钥推导的稳定密钥标识（`x25519-<sha256 前 16 hex>`）。
///
/// 发送方与订阅者都能自己算出同一个 `kid`，不需要额外分配。
pub fn key_id(public_key: &[u8; X25519_KEY_LEN]) -> String {
    let digest = Sha256::digest(public_key);
    let hex = encode_hex(&digest);
    format!("x25519-{}", &hex[..16])
}

/// 集合名 / 条目名（也是 URL path 段）的合法字符：`[A-Za-z0-9._-]`，1..=128。
pub fn validate_secret_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 128 {
        return Err(format!("name {name:?} must be 1..=128 characters"));
    }
    if name == "." || name == ".." {
        return Err(format!("name {name:?} is not allowed"));
    }
    if let Some(bad) = name
        .chars()
        .find(|ch| !(ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.')))
    {
        return Err(format!(
            "name {name:?} contains unsupported character {bad:?} (allowed: A-Z a-z 0-9 . _ -)"
        ));
    }
    Ok(())
}

/// 资源条目的绑定 AAD（加密与解密必须一致）：`collection/key/cek_id`。
pub fn secret_aad(collection: &str, key: &str, cek_id: &str) -> String {
    format!("wist-secret-v1|{collection}|{key}|{cek_id}")
}

fn wrap_aad(aad: &str, kid: &str) -> String {
    format!("{WRAP_AAD_PREFIX}|{ENVELOPE_VERSION}|{ENVELOPE_ALGORITHM}|{kid}|{aad}")
}

/// 信封推送的规范签名字节（长度前缀，避免字段拼接歧义）。
pub fn canonical_secret_bytes(
    audience: &str,
    collection: &str,
    key: &str,
    revision: u64,
    cek_id: &str,
    envelope: &Envelope,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    field(&mut out, SIG_PREFIX.as_bytes());
    field(&mut out, audience.as_bytes());
    field(&mut out, collection.as_bytes());
    field(&mut out, key.as_bytes());
    field(&mut out, revision.to_string().as_bytes());
    field(&mut out, cek_id.as_bytes());
    field(&mut out, envelope.v.to_string().as_bytes());
    field(&mut out, envelope.alg.as_bytes());
    field(&mut out, envelope.aad.as_bytes());
    field(&mut out, envelope.nonce.as_bytes());
    field(&mut out, envelope.ciphertext.as_bytes());
    let mut recipients: Vec<&EnvelopeRecipient> = envelope.recipients.iter().collect();
    recipients.sort_by(|left, right| left.kid.cmp(&right.kid));
    field(&mut out, recipients.len().to_string().as_bytes());
    for recipient in recipients {
        field(&mut out, recipient.kid.as_bytes());
        field(&mut out, recipient.ephemeral_public_key.as_bytes());
        field(&mut out, recipient.nonce.as_bytes());
        field(&mut out, recipient.wrapped_cek.as_bytes());
    }
    out
}

/// 删除推送的规范签名字节。
pub fn canonical_secret_delete_bytes(
    audience: &str,
    collection: &str,
    key: &str,
    revision: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    field(&mut out, DELETE_SIG_PREFIX.as_bytes());
    field(&mut out, audience.as_bytes());
    field(&mut out, collection.as_bytes());
    field(&mut out, key.as_bytes());
    field(&mut out, revision.to_string().as_bytes());
    out
}

fn field(out: &mut Vec<u8>, content: &[u8]) {
    out.extend_from_slice(content.len().to_string().as_bytes());
    out.push(b':');
    out.extend_from_slice(content);
    out.push(b'\n');
}

fn random_bytes(buffer: &mut [u8]) -> Result<(), String> {
    getrandom::fill(buffer).map_err(|err| format!("OS entropy unavailable: {err}"))
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        let hi = hex_value(pair[0])?;
        let lo = hex_value(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn decode_hex_exact(text: &str, length: usize) -> Option<Vec<u8>> {
    let bytes = decode_hex(text)?;
    (bytes.len() == length).then_some(bytes)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recipients(keys: &[(&str, &SecretKey)]) -> Vec<RecipientKey> {
        keys.iter()
            .map(|(kid, key)| RecipientKey::new(*kid, key.public_key()))
            .collect()
    }

    #[test]
    fn round_trips_for_each_recipient() {
        let alice = SecretKey::generate().unwrap();
        let bob = SecretKey::generate().unwrap();
        let envelope = encrypt(
            b"wmg_secret",
            "gateway/X4/maintenance",
            &recipients(&[("alice-1", &alice), ("bob-1", &bob)]),
        )
        .unwrap();
        assert_eq!(
            decrypt(&envelope, "gateway/X4/maintenance", "alice-1", &alice).unwrap(),
            b"wmg_secret"
        );
        assert_eq!(
            decrypt(&envelope, "gateway/X4/maintenance", "bob-1", &bob).unwrap(),
            b"wmg_secret"
        );
    }

    #[test]
    fn stranger_cannot_decrypt() {
        let alice = SecretKey::generate().unwrap();
        let stranger = SecretKey::generate().unwrap();
        let envelope = encrypt(
            b"wmg_secret",
            "gateway/X4/maintenance",
            &recipients(&[("alice-1", &alice)]),
        )
        .unwrap();
        assert!(decrypt(&envelope, "gateway/X4/maintenance", "alice-1", &stranger).is_err());
        assert!(decrypt(&envelope, "gateway/X4/maintenance", "stranger-1", &stranger).is_err());
    }

    #[test]
    fn wrong_aad_or_tampering_fails() {
        let alice = SecretKey::generate().unwrap();
        let mut envelope = encrypt(
            b"wmg_secret",
            "gateway/X4/maintenance",
            &recipients(&[("alice-1", &alice)]),
        )
        .unwrap();
        assert!(decrypt(&envelope, "gateway/X5/maintenance", "alice-1", &alice).is_err());

        let mut ciphertext = decode_hex(&envelope.ciphertext).unwrap();
        ciphertext[0] ^= 0x01;
        envelope.ciphertext = encode_hex(&ciphertext);
        assert!(decrypt(&envelope, "gateway/X4/maintenance", "alice-1", &alice).is_err());
    }

    #[test]
    fn canonical_bytes_are_order_independent_for_recipients() {
        let alice = SecretKey::generate().unwrap();
        let bob = SecretKey::generate().unwrap();
        let envelope = encrypt(
            b"x",
            "aad",
            &recipients(&[("alice-1", &alice), ("bob-1", &bob)]),
        )
        .unwrap();
        let mut reordered = envelope.clone();
        reordered.recipients.reverse();
        assert_eq!(
            canonical_secret_bytes("svc", "c", "k", 1, "cek", &envelope),
            canonical_secret_bytes("svc", "c", "k", 1, "cek", &reordered)
        );
    }
}
