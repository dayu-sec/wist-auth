//! 签名契约（Ed25519 / ECDSA P-384 SHA-384）。
//!
//! 谁签：签发方（`wist-cred`）。谁验：验证方（X）。签的是**内容本身**：
//! 授权记录（凭据指纹、主体、角色、资源、受众、有效期、版本号、撤销状态）
//! 和 trust bundle（见 [`crate::trust_bundle`]）。
//!
//! ## 规范字节（唯一契约）
//!
//! 签发与验证必须用同一份字节。为了避免字段里出现分隔符导致歧义，每个字段都写成
//! `<长度>:<内容>\n`；角色与资源按确定顺序排列（排序 + 去重）。
//!
//! - Ed25519 记录继续用 `wist-cred-sig-v1`（字节不变，兼容旧验证方）；
//! - P-384 记录/新算法用 `wist-cred-sig-v2`（消息里带算法标识，避免算法混淆）。
//!
//! ## 公钥编码
//!
//! - Ed25519：32 字节裸公钥（小写 hex，64 字符）；
//! - ECDSA P-384：**未压缩点 97 字节**（`0x04 || X || Y`，小写 hex，194 字符）。
//!
//! ## 它挡不住什么
//!
//! **回放**：把一份旧的、签名仍然有效的记录（比如撤销前的版本）恢复回来，签名能过。
//! 处置靠「撤销墓碑 + 单调 revision」：撤销记录不删；验证方只接受更高 revision 的推送。

use std::fmt;
use std::str::FromStr;

use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P384_SHA384_FIXED, ECDSA_P384_SHA384_FIXED_SIGNING, ED25519, EcdsaKeyPair,
    Ed25519KeyPair, KeyPair, UnparsedPublicKey,
};

#[cfg(feature = "credential")]
use crate::credential::CredentialEntry;

/// 规范串的版本前缀（Ed25519 记录旧契约，字节不能变）。
pub const SIGNATURE_VERSION: &str = "wist-cred-sig-v1";
/// 新算法（含 P-384）记录使用的版本前缀。
pub const SIGNATURE_VERSION_V2: &str = "wist-cred-sig-v2";

pub const ED25519_ALG: &str = "ed25519";
pub const ECDSA_P384_SHA384_ALG: &str = "ecdsa-p384-sha384";
pub const ED25519_SIGNATURE_LEN: usize = 64;
pub const ECDSA_P384_SIGNATURE_LEN: usize = 96;
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;
pub const ECDSA_P384_PUBLIC_KEY_LEN: usize = 97;

/// 签名算法。序列化为稳定文案（`ed25519` / `ecdsa-p384-sha384`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum SignatureAlgorithm {
    #[cfg_attr(feature = "serde", serde(rename = "ed25519"))]
    Ed25519,
    #[cfg_attr(feature = "serde", serde(rename = "ecdsa-p384-sha384"))]
    EcdsaP384Sha384,
}

impl SignatureAlgorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => ED25519_ALG,
            Self::EcdsaP384Sha384 => ECDSA_P384_SHA384_ALG,
        }
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        match text.trim() {
            ED25519_ALG => Ok(Self::Ed25519),
            ECDSA_P384_SHA384_ALG => Ok(Self::EcdsaP384Sha384),
            other => Err(format!("unsupported signature algorithm {other:?}")),
        }
    }

    pub fn signature_len(self) -> usize {
        match self {
            Self::Ed25519 => ED25519_SIGNATURE_LEN,
            Self::EcdsaP384Sha384 => ECDSA_P384_SIGNATURE_LEN,
        }
    }

    pub fn public_key_len(self) -> usize {
        match self {
            Self::Ed25519 => ED25519_PUBLIC_KEY_LEN,
            Self::EcdsaP384Sha384 => ECDSA_P384_PUBLIC_KEY_LEN,
        }
    }
}

impl fmt::Display for SignatureAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SignatureAlgorithm {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text)
    }
}

/// 可验证公钥（带算法）。轮换期可同时放多把/多算法。
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct VerifierKey {
    pub alg: SignatureAlgorithm,
    /// Ed25519: 32 字节；P-384: 97 字节未压缩点（`0x04 || X || Y`）。
    #[cfg_attr(feature = "serde", serde(with = "hex_bytes"))]
    pub key: Vec<u8>,
}

impl VerifierKey {
    pub fn new(alg: SignatureAlgorithm, key: impl Into<Vec<u8>>) -> Result<Self, String> {
        let key = key.into();
        validate_public_key(alg, &key)?;
        Ok(Self { alg, key })
    }

    pub fn ed25519(key: impl Into<Vec<u8>>) -> Result<Self, String> {
        Self::new(SignatureAlgorithm::Ed25519, key)
    }

    pub fn ecdsa_p384(key: impl Into<Vec<u8>>) -> Result<Self, String> {
        Self::new(SignatureAlgorithm::EcdsaP384Sha384, key)
    }

    pub fn public_key_hex(&self) -> String {
        encode_hex(&self.key)
    }
}

#[cfg(feature = "serde")]
mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&super::encode_hex(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(deserializer)?;
        super::decode_hex(&text).ok_or_else(|| serde::de::Error::custom("public key must be hex"))
    }
}

fn validate_public_key(alg: SignatureAlgorithm, key: &[u8]) -> Result<(), String> {
    if key.len() != alg.public_key_len() {
        return Err(format!(
            "{} public key must be {} bytes, got {}",
            alg.as_str(),
            alg.public_key_len(),
            key.len()
        ));
    }
    if alg == SignatureAlgorithm::EcdsaP384Sha384 && key.first() != Some(&0x04) {
        return Err(format!(
            "{} public key must be an uncompressed point (0x04...), got prefix {:?}",
            alg.as_str(),
            key.first()
        ));
    }
    Ok(())
}

/// 把一条授权记录折成**可签名的规范字节**（Ed25519 旧契约 v1）。
///
/// 不含 `signature` 字段本身（避免自引用），也不含任何展示字段。
#[cfg(feature = "credential")]
pub fn canonical_message(entry: &CredentialEntry) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    field(&mut out, SIGNATURE_VERSION.as_bytes());
    append_entry_fields(&mut out, entry);
    out
}

/// 按算法返回授权记录的规范字节：
/// Ed25519 沿用 v1（兼容旧记录），其它算法用 v2（消息含算法标识）。
#[cfg(feature = "credential")]
pub fn canonical_message_for(entry: &CredentialEntry, alg: SignatureAlgorithm) -> Vec<u8> {
    match alg {
        SignatureAlgorithm::Ed25519 => canonical_message(entry),
        _ => {
            let mut out = Vec::with_capacity(256);
            field(&mut out, SIGNATURE_VERSION_V2.as_bytes());
            field(&mut out, alg.as_str().as_bytes());
            append_entry_fields(&mut out, entry);
            out
        }
    }
}

#[cfg(feature = "credential")]
fn append_entry_fields(out: &mut Vec<u8>, entry: &CredentialEntry) {
    field(out, entry.credential_id.as_bytes());
    field(out, normalize_digest(&entry.digest).as_bytes());
    field(out, entry.subject.as_bytes());
    field(out, entry.audience.as_bytes());
    field(out, entry.issued_at.to_string().as_bytes());
    field(out, entry.expires_at.to_string().as_bytes());
    field(out, entry.revision.to_string().as_bytes());
    match entry.revoked_at {
        Some(at) => field(out, at.to_string().as_bytes()),
        None => field(out, b"-"),
    }

    let mut roles = entry.roles.clone();
    roles.sort_unstable();
    roles.dedup();
    field(out, roles.len().to_string().as_bytes());
    for role in &roles {
        field(out, role.as_bytes());
    }

    // `BTreeMap` 的键本身有序；每个值再排序，避免推送方顺序不同导致签名不匹配。
    field(out, entry.resources.len().to_string().as_bytes());
    for (kind, values) in &entry.resources {
        field(out, kind.as_bytes());
        let mut values = values.clone();
        values.sort_unstable();
        values.dedup();
        field(out, values.len().to_string().as_bytes());
        for value in &values {
            field(out, value.as_bytes());
        }
    }
}

/// 用 PKCS#8 私钥（PEM/DER 的 DER 部分）签一条记录（Ed25519 旧 API，等价于 `sign_entry(..., Ed25519, ...)`）。
#[cfg(feature = "credential")]
pub fn sign(entry: &CredentialEntry, private_key_pkcs8: &[u8]) -> Result<String, String> {
    sign_entry(entry, SignatureAlgorithm::Ed25519, private_key_pkcs8)
}

/// 按算法给授权记录签名。
#[cfg(feature = "credential")]
pub fn sign_entry(
    entry: &CredentialEntry,
    alg: SignatureAlgorithm,
    private_key_pkcs8: &[u8],
) -> Result<String, String> {
    let message = canonical_message_for(entry, alg);
    sign_message(&message, alg, private_key_pkcs8)
}

/// 对任意消息签名，返回小写 hex。
pub fn sign_message(
    message: &[u8],
    alg: SignatureAlgorithm,
    private_key_pkcs8: &[u8],
) -> Result<String, String> {
    match alg {
        SignatureAlgorithm::Ed25519 => {
            // OpenSSL `genpkey -algorithm ed25519` 产出 PKCS#8 **v1**（不含公钥）；
            // ring 的 `from_pkcs8` 只收 v2，所以这里用 v1/v2 都收的入口。
            let pair = Ed25519KeyPair::from_pkcs8_maybe_unchecked(private_key_pkcs8)
                .map_err(|err| format!("invalid Ed25519 private key: {err}"))?;
            Ok(encode_hex(pair.sign(message).as_ref()))
        }
        SignatureAlgorithm::EcdsaP384Sha384 => {
            let rng = SystemRandom::new();
            let pair =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, private_key_pkcs8, &rng)
                    .map_err(|err| format!("invalid P-384 private key: {err}"))?;
            let signature = pair
                .sign(&rng, message)
                .map_err(|err| format!("P-384 sign failed: {err}"))?;
            if signature.as_ref().len() != ECDSA_P384_SIGNATURE_LEN {
                return Err(format!(
                    "P-384 signature must be {} bytes, got {}",
                    ECDSA_P384_SIGNATURE_LEN,
                    signature.as_ref().len()
                ));
            }
            Ok(encode_hex(signature.as_ref()))
        }
    }
}

/// 验任意消息。只按声明的 `alg` 选同 alg 公钥，不跨算法、不回落。
pub fn verify_message(
    message: &[u8],
    signature_hex: &str,
    alg: SignatureAlgorithm,
    public_keys: &[VerifierKey],
) -> bool {
    let Some(signature) = decode_hex(signature_hex) else {
        return false;
    };
    if signature.len() != alg.signature_len() || public_keys.is_empty() {
        return false;
    }
    public_keys.iter().any(|key| {
        key.alg == alg
            && validate_public_key(key.alg, &key.key).is_ok()
            && match key.alg {
                SignatureAlgorithm::Ed25519 => UnparsedPublicKey::new(&ED25519, &key.key)
                    .verify(message, &signature)
                    .is_ok(),
                SignatureAlgorithm::EcdsaP384Sha384 => {
                    UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, &key.key)
                        .verify(message, &signature)
                        .is_ok()
                }
            }
    })
}

/// 取一条授权记录的算法（缺省 `ed25519`）。
#[cfg(feature = "credential")]
pub fn entry_algorithm(entry: &CredentialEntry) -> Result<SignatureAlgorithm, String> {
    match entry.signature_algorithm.as_deref().map(str::trim) {
        None | Some("") => Ok(SignatureAlgorithm::Ed25519),
        Some(other) => SignatureAlgorithm::parse(other),
    }
}

/// 验一条记录（Ed25519 旧 API：公钥是裸 32 字节）。
///
/// **失败即视为不可信**：调用方应当拒收（register）或丢弃（加载）。
#[cfg(feature = "credential")]
pub fn verify(entry: &CredentialEntry, signature_hex: &str, public_keys: &[Vec<u8>]) -> bool {
    let keys: Vec<VerifierKey> = public_keys
        .iter()
        .filter_map(|key| VerifierKey::ed25519(key.clone()).ok())
        .collect();
    let message = canonical_message(entry);
    verify_message(&message, signature_hex, SignatureAlgorithm::Ed25519, &keys)
}

/// 验一条记录：按记录声明的算法，从 `VerifierKey` 列表里选钥。
#[cfg(feature = "credential")]
pub fn verify_entry(
    entry: &CredentialEntry,
    signature_hex: &str,
    public_keys: &[VerifierKey],
) -> bool {
    let Ok(alg) = entry_algorithm(entry) else {
        return false;
    };
    let message = canonical_message_for(entry, alg);
    verify_message(&message, signature_hex, alg, public_keys)
}

/// 从 PKCS#8 私钥导出公钥（裸字节：Ed25519 32 字节，P-384 97 字节未压缩点）。
pub fn public_key_from_pkcs8_with_alg(
    alg: SignatureAlgorithm,
    private_key_pkcs8: &[u8],
) -> Result<Vec<u8>, String> {
    match alg {
        SignatureAlgorithm::Ed25519 => public_key_from_pkcs8(private_key_pkcs8),
        SignatureAlgorithm::EcdsaP384Sha384 => {
            let rng = SystemRandom::new();
            let pair =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, private_key_pkcs8, &rng)
                    .map_err(|err| format!("invalid P-384 private key: {err}"))?;
            let public = pair.public_key().as_ref().to_vec();
            validate_public_key(alg, &public)?;
            Ok(public)
        }
    }
}

/// 从 PKCS#8 私钥导出 Ed25519 裸公钥（32 字节），用于随接入包分发给验证方。
pub fn public_key_from_pkcs8(private_key_pkcs8: &[u8]) -> Result<Vec<u8>, String> {
    let pair = Ed25519KeyPair::from_pkcs8_maybe_unchecked(private_key_pkcs8)
        .map_err(|err| format!("invalid Ed25519 private key: {err}"))?;
    Ok(pair.public_key().as_ref().to_vec())
}

/// 生成新签名钥：返回 `(PKCS#8 DER, 公钥原始字节)`。
pub fn generate_signing_key(alg: SignatureAlgorithm) -> Result<(Vec<u8>, Vec<u8>), String> {
    let rng = SystemRandom::new();
    match alg {
        SignatureAlgorithm::Ed25519 => {
            let document = Ed25519KeyPair::generate_pkcs8(&rng)
                .map_err(|err| format!("generate Ed25519 key failed: {err}"))?;
            let pkcs8 = document.as_ref().to_vec();
            let public = public_key_from_pkcs8_with_alg(alg, &pkcs8)?;
            Ok((pkcs8, public))
        }
        SignatureAlgorithm::EcdsaP384Sha384 => {
            let document = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &rng)
                .map_err(|err| format!("generate P-384 key failed: {err}"))?;
            let pkcs8 = document.as_ref().to_vec();
            let public = public_key_from_pkcs8_with_alg(alg, &pkcs8)?;
            Ok((pkcs8, public))
        }
    }
}

/// 旧公钥文件格式：32 字节裸公钥的小写 hex（Ed25519，允许前后空白）。
pub fn parse_public_key_hex(text: &str) -> Result<Vec<u8>, String> {
    let key = decode_hex(text.trim()).ok_or_else(|| "public key must be hex".to_string())?;
    if key.len() != ED25519_PUBLIC_KEY_LEN {
        return Err(format!(
            "Ed25519 public key must be {} bytes, got {}",
            ED25519_PUBLIC_KEY_LEN,
            key.len()
        ));
    }
    Ok(key)
}

/// 公钥文件的一行：
/// - 裸 64 hex = `ed25519`（旧格式兼容）；
/// - `ecdsa-p384-sha384:<194 hex>`（97 字节未压缩点）；
/// - `<alg>:<hex>` 通用形式。
pub fn parse_verifier_key_line(line: &str) -> Result<VerifierKey, String> {
    let line = line.trim();
    if line.is_empty() {
        return Err("public key line is empty".to_string());
    }
    if let Some((alg_text, key_hex)) = line.split_once(':') {
        let alg = SignatureAlgorithm::parse(alg_text)?;
        let key =
            decode_hex(key_hex).ok_or_else(|| format!("{} public key is not hex", alg.as_str()))?;
        VerifierKey::new(alg, key)
    } else {
        let key = decode_hex(line).ok_or_else(|| "public key must be hex".to_string())?;
        VerifierKey::ed25519(key)
    }
}

/// 解析公钥文件全文（每行一把；空行/`#` 注释跳过）。支持旧裸 hex 行、新带 alg 行、多把轮换。
pub fn parse_verifier_keys(text: &str) -> Result<Vec<VerifierKey>, String> {
    let mut keys = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let key =
            parse_verifier_key_line(line).map_err(|err| format!("line {}: {err}", index + 1))?;
        keys.push(key);
    }
    Ok(keys)
}

pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

pub fn decode_hex(text: &str) -> Option<Vec<u8>> {
    let text = text.trim();
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let high = hex_value(bytes[index])?;
        let low = hex_value(bytes[index + 1])?;
        out.push((high << 4) | low);
        index += 2;
    }
    Some(out)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn field(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(value.len().to_string().as_bytes());
    out.push(b':');
    out.extend_from_slice(value);
    out.push(b'\n');
}

fn normalize_digest(raw: &str) -> String {
    raw.trim()
        .strip_prefix("sha256:")
        .unwrap_or(raw.trim())
        .to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p384_sign_and_verify_round_trip() {
        let (pkcs8, public) = generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384).unwrap();
        assert_eq!(public.len(), ECDSA_P384_PUBLIC_KEY_LEN);
        assert_eq!(public[0], 0x04);
        let signature =
            sign_message(b"hello", SignatureAlgorithm::EcdsaP384Sha384, &pkcs8).unwrap();
        assert_eq!(
            decode_hex(&signature).unwrap().len(),
            ECDSA_P384_SIGNATURE_LEN
        );
        let keys = vec![VerifierKey::ecdsa_p384(public).unwrap()];
        assert!(verify_message(
            b"hello",
            &signature,
            SignatureAlgorithm::EcdsaP384Sha384,
            &keys
        ));
        assert!(!verify_message(
            b"other",
            &signature,
            SignatureAlgorithm::EcdsaP384Sha384,
            &keys
        ));
    }

    #[test]
    fn algorithm_is_not_confusable() {
        let (ed_pkcs8, ed_public) = generate_signing_key(SignatureAlgorithm::Ed25519).unwrap();
        let (p384_pkcs8, p384_public) =
            generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384).unwrap();
        let ed_sig = sign_message(b"msg", SignatureAlgorithm::Ed25519, &ed_pkcs8).unwrap();
        let p384_sig =
            sign_message(b"msg", SignatureAlgorithm::EcdsaP384Sha384, &p384_pkcs8).unwrap();
        let ed_keys = vec![VerifierKey::ed25519(ed_public).unwrap()];
        let p384_keys = vec![VerifierKey::ecdsa_p384(p384_public).unwrap()];
        // 用声明 alg 去验另一算法的签名必须失败，且不会跨列表尝试。
        assert!(!verify_message(
            b"msg",
            &p384_sig,
            SignatureAlgorithm::Ed25519,
            &ed_keys
        ));
        assert!(!verify_message(
            b"msg",
            &ed_sig,
            SignatureAlgorithm::EcdsaP384Sha384,
            &p384_keys
        ));
        assert!(!verify_message(
            b"msg",
            &p384_sig,
            SignatureAlgorithm::EcdsaP384Sha384,
            &ed_keys
        ));
    }

    #[test]
    fn parses_legacy_and_p384_public_key_lines() {
        let ed = [7u8; 32];
        let mut p384 = vec![0u8; 97];
        p384[0] = 0x04;
        let text = format!(
            "# comment\n{}\necdsa-p384-sha384:{}\n",
            encode_hex(&ed),
            encode_hex(&p384)
        );
        let keys = parse_verifier_keys(&text).unwrap();
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0].alg, SignatureAlgorithm::Ed25519);
        assert_eq!(keys[0].key, ed);
        assert_eq!(keys[1].alg, SignatureAlgorithm::EcdsaP384Sha384);
        assert_eq!(keys[1].key, p384);
    }

    #[test]
    fn rejects_wrong_length_or_prefix_public_keys() {
        assert!(VerifierKey::ecdsa_p384(vec![0u8; 96]).is_err());
        let mut bad = vec![0u8; 97];
        bad[0] = 0x02;
        assert!(VerifierKey::ecdsa_p384(bad).is_err());
        assert!(parse_verifier_key_line("unknown-alg:abcd").is_err());
    }
}
