//! Trust bundle 契约：线类型、规范字节（canonical）、P-384/Ed25519 验签与证书元数据校验。
//!
//! 唯一实现：cred 生成与签名、cred-peer / field-api 验签都用这一份。
//! 规范字节沿用 `signing.rs` 的 `<长度>:<内容>\n` 编码；`signatures` 不参与 payload，
//! 每条签名单独做域分离（`wist-trust-bundle-sig-v2 || alg || kid || payload`）。

use std::collections::BTreeSet;
use std::fmt;

use chrono::DateTime;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::{FromDer, X509Certificate};
use x509_parser::public_key::PublicKey;

use crate::signing::{self, SignatureAlgorithm, VerifierKey, decode_hex, encode_hex};

pub const BUNDLE_VERSION: u32 = 1;
pub const BUNDLE_ISSUER: &str = "wist-cred";
pub const CANONICAL_VERSION: &str = "wist-trust-bundle-v1";
pub const SIGNATURE_VERSION: &str = "wist-trust-bundle-sig-v2";
pub const KEYSET_CANONICAL_VERSION: &str = "wist-issuer-keyset-v1";
pub const KEYSET_CANONICAL_VERSION_V2: &str = "wist-issuer-keyset-v2";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AnchorKind {
    Ca,
    Leaf,
}

impl AnchorKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ca => "ca",
            Self::Leaf => "leaf",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AnchorSource {
    #[serde(rename = "manual")]
    Manual,
    #[serde(rename = "cred-issued")]
    CredIssued,
    #[serde(rename = "peer")]
    Peer,
}

impl AnchorSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::CredIssued => "cred-issued",
            Self::Peer => "peer",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum KeyPurpose {
    #[serde(rename = "credential")]
    Credential,
    #[serde(rename = "trust-bundle")]
    TrustBundle,
}

impl KeyPurpose {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Credential => "credential",
            Self::TrustBundle => "trust-bundle",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyStatus {
    Next,
    Active,
    Retired,
}

impl KeyStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Next => "next",
            Self::Active => "active",
            Self::Retired => "retired",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureEntry {
    pub alg: SignatureAlgorithm,
    pub kid: String,
    /// 小写 hex；Ed25519 64 字节 / P-384 96 字节。
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuerPublicKey {
    pub kid: String,
    pub alg: SignatureAlgorithm,
    pub purpose: Vec<KeyPurpose>,
    /// 公钥 hex：Ed25519 32B（64 hex）/ P-384 97B 未压缩点（194 hex）。
    pub public_key: String,
    pub status: KeyStatus,
    pub not_before: String,
    pub not_after: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuerRootKey {
    pub kid: String,
    pub alg: SignatureAlgorithm,
    /// 公钥 hex：Ed25519 32B / P-384 97B 未压缩点。
    pub public_key: String,
}

/// 验证方持久化的“已接受 root 集合”状态（由前一版 root 签过的 keyset 推导而来）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuerRootState {
    pub generation: u64,
    /// 公钥行（每行一把，格式同 `issuer-root.pub`）。
    pub roots: Vec<String>,
}

impl IssuerRootState {
    pub fn from_verifier_keys(generation: u64, keys: &[VerifierKey]) -> Self {
        Self {
            generation,
            roots: keys.iter().map(verifier_key_line).collect(),
        }
    }

    pub fn verifier_keys(&self) -> Result<Vec<VerifierKey>, String> {
        signing::parse_verifier_keys(&self.roots.join("\n"))
    }
}

pub fn verifier_key_line(key: &VerifierKey) -> String {
    if key.alg == SignatureAlgorithm::Ed25519 {
        key.public_key_hex()
    } else {
        format!("{}:{}", key.alg.as_str(), key.public_key_hex())
    }
}

/// 验证方持久化 root 状态的文件路径（与 trust bundle / keyset sidecar 同目录）。
pub fn issuer_root_state_path(bundle_path: &std::path::Path) -> std::path::PathBuf {
    bundle_path.with_extension("issuer-roots.json")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuerKeySet {
    pub generation: u64,
    pub keys: Vec<IssuerPublicKey>,
    /// root 轮换期由旧 root 签名授权的 root 公钥集合；为空 = 沿用验证方本地 pin。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roots: Vec<IssuerRootKey>,
    pub signatures: Vec<SignatureEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleAnchor {
    pub id: String,
    pub kind: AnchorKind,
    pub service: String,
    #[serde(default)]
    pub hosts: Vec<String>,
    pub pem: String,
    pub sha256: String,
    pub subject: String,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    pub source: AnchorSource,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustBundle {
    pub bundle_version: u32,
    pub revision: u64,
    pub generated_at: String,
    pub issuer: String,
    pub anchors: Vec<BundleAnchor>,
    #[serde(default)]
    pub issuer_keys: Option<IssuerKeySet>,
    #[serde(default)]
    pub signatures: Vec<SignatureEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BundleError {
    VersionUnsupported(u32),
    Malformed(String),
    PrivateKeyRejected,
    VerifyFailed,
    KeysetVerifyFailed,
}

impl BundleError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::VersionUnsupported(_) => "trust_bundle_version_unsupported",
            Self::Malformed(_) => "trust_bundle_malformed",
            Self::PrivateKeyRejected => "trust_bundle_private_key_rejected",
            Self::VerifyFailed => "trust_bundle_verify_failed",
            Self::KeysetVerifyFailed => "trust_bundle_keyset_verify_failed",
        }
    }
}

impl fmt::Display for BundleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::VersionUnsupported(version) => {
                write!(f, "unsupported trust bundle version {version}")
            }
            Self::Malformed(reason) => write!(f, "malformed trust bundle: {reason}"),
            Self::PrivateKeyRejected => {
                write!(f, "trust bundle must not contain private key material")
            }
            Self::VerifyFailed => write!(f, "trust bundle signature verification failed"),
            Self::KeysetVerifyFailed => write!(
                f,
                "bundle issuer_keyset failed root verification or has no usable trust-bundle key"
            ),
        }
    }
}

impl std::error::Error for BundleError {}

/// 生成 bundle 的规范 payload（不含 `signatures`）。
pub fn canonical_payload(bundle: &TrustBundle) -> Vec<u8> {
    let mut out = Vec::with_capacity(1024);
    field(&mut out, CANONICAL_VERSION.as_bytes());
    field(&mut out, bundle.bundle_version.to_string().as_bytes());
    field(&mut out, bundle.revision.to_string().as_bytes());
    field(&mut out, bundle.generated_at.as_bytes());
    field(&mut out, bundle.issuer.as_bytes());

    let mut anchors: Vec<&BundleAnchor> = bundle.anchors.iter().collect();
    anchors.sort_by(|left, right| left.id.cmp(&right.id));
    field(&mut out, anchors.len().to_string().as_bytes());
    for anchor in anchors {
        field(&mut out, anchor.id.as_bytes());
        field(&mut out, anchor.kind.as_str().as_bytes());
        field(&mut out, anchor.service.as_bytes());
        let mut hosts: Vec<&str> = anchor.hosts.iter().map(String::as_str).collect();
        hosts.sort_unstable();
        hosts.dedup();
        field(&mut out, hosts.len().to_string().as_bytes());
        for host in hosts {
            field(&mut out, host.as_bytes());
        }
        field(&mut out, anchor.sha256.as_bytes());
        field(&mut out, anchor.subject.as_bytes());
        field(&mut out, anchor.issuer.as_bytes());
        field(&mut out, anchor.not_before.as_bytes());
        field(&mut out, anchor.not_after.as_bytes());
        field(&mut out, anchor.source.as_str().as_bytes());
    }

    match &bundle.issuer_keys {
        None => field(&mut out, b"0"),
        Some(keys) => {
            field(&mut out, b"1");
            field(&mut out, keys.generation.to_string().as_bytes());
            let mut sorted: Vec<&IssuerPublicKey> = keys.keys.iter().collect();
            sorted.sort_by(|left, right| left.kid.cmp(&right.kid));
            field(&mut out, sorted.len().to_string().as_bytes());
            for key in sorted {
                field(&mut out, key.kid.as_bytes());
                field(&mut out, key.alg.as_str().as_bytes());
                let mut purposes: Vec<&str> =
                    key.purpose.iter().map(|purpose| purpose.as_str()).collect();
                purposes.sort_unstable();
                purposes.dedup();
                field(&mut out, purposes.join(",").as_bytes());
                field(&mut out, key.public_key.as_bytes());
                field(&mut out, key.status.as_str().as_bytes());
                field(&mut out, key.not_before.as_bytes());
                field(&mut out, key.not_after.as_bytes());
            }
            if !keys.roots.is_empty() {
                let mut roots: Vec<&IssuerRootKey> = keys.roots.iter().collect();
                roots.sort_by(|left, right| left.kid.cmp(&right.kid));
                field(&mut out, roots.len().to_string().as_bytes());
                for root in roots {
                    field(&mut out, root.kid.as_bytes());
                    field(&mut out, root.alg.as_str().as_bytes());
                    field(&mut out, root.public_key.as_bytes());
                }
            }
        }
    }
    out
}

/// 单条签名的域分离消息。
pub fn signature_message(payload: &[u8], alg: SignatureAlgorithm, kid: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 128);
    field(&mut out, SIGNATURE_VERSION.as_bytes());
    field(&mut out, alg.as_str().as_bytes());
    field(&mut out, kid.as_bytes());
    field(&mut out, payload);
    out
}

/// issuer keyset 的规范 payload（不含 `signatures`）。
///
/// `roots` 为空时保持 v1 字节不变（旧 keyset 仍可验证）；带 root 轮换元数据时用 v2
/// （额外覆盖排序后的 `roots` 列表）。
pub fn canonical_keyset(keyset: &IssuerKeySet) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    let version = if keyset.roots.is_empty() {
        KEYSET_CANONICAL_VERSION
    } else {
        KEYSET_CANONICAL_VERSION_V2
    };
    field(&mut out, version.as_bytes());
    field(&mut out, keyset.generation.to_string().as_bytes());
    let mut keys: Vec<&IssuerPublicKey> = keyset.keys.iter().collect();
    keys.sort_by(|left, right| left.kid.cmp(&right.kid));
    field(&mut out, keys.len().to_string().as_bytes());
    for key in keys {
        field(&mut out, key.kid.as_bytes());
        field(&mut out, key.alg.as_str().as_bytes());
        let mut purposes: Vec<&str> = key.purpose.iter().map(|purpose| purpose.as_str()).collect();
        purposes.sort_unstable();
        purposes.dedup();
        field(&mut out, purposes.join(",").as_bytes());
        field(&mut out, key.public_key.as_bytes());
        field(&mut out, key.status.as_str().as_bytes());
        field(&mut out, key.not_before.as_bytes());
        field(&mut out, key.not_after.as_bytes());
    }
    if !keyset.roots.is_empty() {
        let mut roots: Vec<&IssuerRootKey> = keyset.roots.iter().collect();
        roots.sort_by(|left, right| left.kid.cmp(&right.kid));
        field(&mut out, roots.len().to_string().as_bytes());
        for root in roots {
            field(&mut out, root.kid.as_bytes());
            field(&mut out, root.alg.as_str().as_bytes());
            field(&mut out, root.public_key.as_bytes());
        }
    }
    out
}

/// 为 keyset 生成一条签名（hex）。
pub fn sign_keyset(
    keyset: &IssuerKeySet,
    alg: SignatureAlgorithm,
    kid: &str,
    private_key_pkcs8: &[u8],
) -> Result<String, String> {
    let payload = canonical_keyset(keyset);
    let message = signature_message(&payload, alg, kid);
    signing::sign_message(&message, alg, private_key_pkcs8)
}

/// 验 keyset：至少一条签名能用 pinned root 公钥验过，且公钥/数量/root 元数据合法。
pub fn verify_keyset(keyset: &IssuerKeySet, root_keys: &[VerifierKey]) -> bool {
    if keyset.signatures.is_empty() || root_keys.is_empty() || keyset.keys.len() > 32 {
        return false;
    }
    for key in &keyset.keys {
        if key.kid.trim().is_empty() {
            return false;
        }
        let Some(bytes) = decode_hex(&key.public_key) else {
            return false;
        };
        if VerifierKey::new(key.alg, bytes).is_err() {
            return false;
        }
    }
    {
        let mut kids = BTreeSet::new();
        for key in &keyset.keys {
            if !kids.insert(key.kid.as_str()) {
                return false;
            }
        }
    }
    if validate_keyset_roots(keyset).is_err() {
        return false;
    }
    let payload = canonical_keyset(keyset);
    keyset.signatures.iter().any(|entry| {
        let message = signature_message(&payload, entry.alg, &entry.kid);
        signing::verify_message(&message, &entry.value, entry.alg, root_keys)
    })
}

fn validate_keyset_roots(keyset: &IssuerKeySet) -> Result<(), BundleError> {
    if keyset.roots.is_empty() {
        return Ok(());
    }
    if keyset.roots.len() > 16 {
        return Err(BundleError::Malformed("too many issuer roots".into()));
    }
    let mut kids = BTreeSet::new();
    for root in &keyset.roots {
        if root.kid.trim().is_empty() {
            return Err(BundleError::Malformed("issuer root kid is empty".into()));
        }
        if !kids.insert(root.kid.as_str()) {
            return Err(BundleError::Malformed(format!(
                "duplicate issuer root kid {:?}",
                root.kid
            )));
        }
        let bytes = decode_hex(&root.public_key).ok_or_else(|| {
            BundleError::Malformed(format!("issuer root {:?} public_key is not hex", root.kid))
        })?;
        VerifierKey::new(root.alg, bytes)
            .map_err(|err| BundleError::Malformed(format!("issuer root {:?}: {err}", root.kid)))?;
    }
    Ok(())
}

/// 从已验证的 keyset 取出新的 root 公钥集合（空 = 未携带 root 元数据，不更新）。
pub fn keyset_root_keys(keyset: &IssuerKeySet) -> Result<Vec<VerifierKey>, BundleError> {
    validate_keyset_roots(keyset)?;
    let mut roots = Vec::with_capacity(keyset.roots.len());
    for root in &keyset.roots {
        let bytes = decode_hex(&root.public_key).ok_or_else(|| {
            BundleError::Malformed(format!("issuer root {:?} public_key is not hex", root.kid))
        })?;
        let verifier = VerifierKey::new(root.alg, bytes)
            .map_err(|err| BundleError::Malformed(format!("issuer root {:?}: {err}", root.kid)))?;
        roots.push(verifier);
    }
    Ok(roots)
}

/// 为 bundle 生成一条签名（hex）。调用方填入 `bundle.signatures`。
pub fn sign_bundle(
    bundle: &TrustBundle,
    alg: SignatureAlgorithm,
    kid: &str,
    private_key_pkcs8: &[u8],
) -> Result<String, String> {
    let payload = canonical_payload(bundle);
    let message = signature_message(&payload, alg, kid);
    signing::sign_message(&message, alg, private_key_pkcs8)
}

/// 校验证书 PEM 的结构与元数据一致性，返回解析值（供 cred 建锚复用）。
/// 元组：`(sha256, subject, issuer, not_before, not_after, is_ca)`。
pub fn inspect_bundle_pem(
    pem_text: &str,
) -> Result<(String, String, String, String, String, bool), BundleError> {
    reject_private_key(pem_text)?;
    let blocks = pem::parse_many(pem_text)
        .map_err(|err| BundleError::Malformed(format!("invalid PEM: {err}")))?;
    if blocks.len() != 1 || blocks[0].tag() != "CERTIFICATE" {
        return Err(BundleError::Malformed(
            "PEM must contain exactly one CERTIFICATE block".into(),
        ));
    }
    let der = blocks[0].contents();
    let (_, certificate) = X509Certificate::from_der(der)
        .map_err(|err| BundleError::Malformed(format!("invalid certificate: {err}")))?;
    let signature_oid = certificate.signature_algorithm.algorithm.to_string();
    if matches!(
        signature_oid.as_str(),
        "1.2.840.113549.1.1.2" // md2WithRSA
            | "1.2.840.113549.1.1.4" // md5WithRSA
            | "1.2.840.113549.1.1.5" // sha1WithRSA
            | "1.2.840.10045.4.1" // ecdsa-with-SHA1
            | "1.2.840.10040.4.3" // dsa-with-SHA1
    ) {
        return Err(BundleError::Malformed(format!(
            "unsupported weak certificate signature algorithm {signature_oid}"
        )));
    }
    let validity = certificate.validity();
    if validity.not_before.timestamp() >= validity.not_after.timestamp() {
        return Err(BundleError::Malformed(
            "certificate not_before must be earlier than not_after".into(),
        ));
    }
    if let Ok(public_key) = certificate.public_key().parsed()
        && let PublicKey::RSA(rsa) = public_key
        && rsa.key_size() < 2048
    {
        return Err(BundleError::Malformed(format!(
            "certificate public key algorithm is too weak: RSA {} bits (< 2048)",
            rsa.key_size()
        )));
    }
    Ok((
        encode_hex(&Sha256::digest(der)),
        certificate.subject().to_string(),
        certificate.issuer().to_string(),
        rfc3339(validity.not_before.timestamp()),
        rfc3339(validity.not_after.timestamp()),
        certificate.is_ca(),
    ))
}

/// 取证书 `subjectAltName` 里的 DNS 名（小写）。服务侧上报锚时用来核对证书 SAN（禁止回填）。
pub fn certificate_dns_names(pem_text: &str) -> Result<Vec<String>, BundleError> {
    reject_private_key(pem_text)?;
    let blocks = pem::parse_many(pem_text)
        .map_err(|err| BundleError::Malformed(format!("invalid PEM: {err}")))?;
    if blocks.len() != 1 || blocks[0].tag() != "CERTIFICATE" {
        return Err(BundleError::Malformed(
            "PEM must contain exactly one CERTIFICATE block".into(),
        ));
    }
    let (_, certificate) = X509Certificate::from_der(blocks[0].contents())
        .map_err(|err| BundleError::Malformed(format!("invalid certificate: {err}")))?;
    let mut names = Vec::new();
    for extension in certificate.extensions() {
        if let ParsedExtension::SubjectAlternativeName(san) = extension.parsed_extension() {
            for name in &san.general_names {
                if let GeneralName::DNSName(dns) = name {
                    let dns = dns.to_ascii_lowercase();
                    if !names.contains(&dns) {
                        names.push(dns);
                    }
                }
            }
        }
    }
    Ok(names)
}

/// 验 bundle：
/// 1. 版本 == 1；
/// 2. 每个锚 PEM 恰好一张证书、无 `PRIVATE KEY`、元数据与声明一致；
/// 3. 每条签名按声明 alg 选同 alg 信任钥；至少一条通过；
/// 4. 校验 `issuer_keys` 结构（不替代调用方对 keyset root 签名的校验）。
///
/// 过期锚不在本函数拒绝，调用方按 `not_after` 过滤。
///
/// 注意：这是**旧路径**（bundle 不带 keyset 或调用方已持有可信 keyset 中的钥）。
/// 长期路径请用 [`verify_bundle_with_keysets`]。
pub fn verify_bundle(
    bundle: &TrustBundle,
    trusted_keys: &[VerifierKey],
    _now_unix: i64,
) -> Result<(), BundleError> {
    validate_bundle_contents(bundle)?;
    if bundle.signatures.is_empty() || trusted_keys.is_empty() {
        return Err(BundleError::VerifyFailed);
    }
    let payload = canonical_payload(bundle);
    let mut verified_any = false;
    for entry in &bundle.signatures {
        let message = signature_message(&payload, entry.alg, &entry.kid);
        if signing::verify_message(&message, &entry.value, entry.alg, trusted_keys) {
            verified_any = true;
        }
    }
    if verified_any {
        Ok(())
    } else {
        Err(BundleError::VerifyFailed)
    }
}

/// 长期路径：bundle 自带 root 签名的 `issuer_keys` 时，**先**用接入时 pin 的 root 公钥
/// 验证 keyset，再只用 keyset 中满足 `trust-bundle` 用途、未 retired、在有效期内的
/// `kid + alg` 对应公钥验 bundle 外层签名；bundle 不带 keyset 时回退到旧的 `legacy_keys`。
///
/// 返回值：`Some(keyset)` 表示本次 bundle 携带了已验证的 keyset，调用方可据此更新本地
/// keyset（调用方负责 `generation` 单调性）；`None` 表示走了兼容旧路径。
pub fn verify_bundle_with_keysets(
    bundle: &TrustBundle,
    root_keys: &[VerifierKey],
    legacy_keys: &[VerifierKey],
    now_unix: i64,
) -> Result<Option<IssuerKeySet>, BundleError> {
    validate_bundle_contents(bundle)?;
    let payload = canonical_payload(bundle);
    if let Some(keyset) = &bundle.issuer_keys {
        if root_keys.is_empty() || !verify_keyset(keyset, root_keys) {
            return Err(BundleError::KeysetVerifyFailed);
        }
        let mut trusted: Vec<(&IssuerPublicKey, VerifierKey)> = Vec::new();
        for key in &keyset.keys {
            if !key.purpose.iter().any(|p| *p == KeyPurpose::TrustBundle) {
                continue;
            }
            if key.status == KeyStatus::Retired || !key_valid_at(key, now_unix) {
                continue;
            }
            let Some(bytes) = decode_hex(&key.public_key) else {
                continue;
            };
            if let Ok(verifier) = VerifierKey::new(key.alg, bytes) {
                trusted.push((key, verifier));
            }
        }
        if trusted.is_empty() || bundle.signatures.is_empty() {
            return Err(BundleError::KeysetVerifyFailed);
        }
        for entry in &bundle.signatures {
            let Some((_, verifier)) = trusted
                .iter()
                .find(|(key, _)| key.kid == entry.kid && key.alg == entry.alg)
            else {
                continue;
            };
            let message = signature_message(&payload, entry.alg, &entry.kid);
            if signing::verify_message(
                &message,
                &entry.value,
                entry.alg,
                std::slice::from_ref(verifier),
            ) {
                return Ok(Some(keyset.clone()));
            }
        }
        return Err(BundleError::VerifyFailed);
    }
    if bundle.signatures.is_empty() || legacy_keys.is_empty() {
        return Err(BundleError::VerifyFailed);
    }
    for entry in &bundle.signatures {
        let message = signature_message(&payload, entry.alg, &entry.kid);
        if signing::verify_message(&message, &entry.value, entry.alg, legacy_keys) {
            return Ok(None);
        }
    }
    Err(BundleError::VerifyFailed)
}

fn key_valid_at(key: &IssuerPublicKey, now_unix: i64) -> bool {
    let Ok(not_before) = DateTime::parse_from_rfc3339(&key.not_before) else {
        return false;
    };
    let Ok(not_after) = DateTime::parse_from_rfc3339(&key.not_after) else {
        return false;
    };
    not_before.timestamp() <= now_unix && now_unix < not_after.timestamp()
}

/// 结构/锚/keyset 形状校验（不验任何签名）。
fn validate_bundle_contents(bundle: &TrustBundle) -> Result<(), BundleError> {
    if bundle.bundle_version != BUNDLE_VERSION {
        return Err(BundleError::VersionUnsupported(bundle.bundle_version));
    }
    if bundle.anchors.len() > 256 {
        return Err(BundleError::Malformed("too many anchors".into()));
    }
    if bundle
        .anchors
        .iter()
        .any(|anchor| anchor.pem.len() > 64 * 1024)
    {
        return Err(BundleError::Malformed("anchor PEM exceeds 64 KiB".into()));
    }
    let mut anchor_ids = BTreeSet::new();
    for anchor in &bundle.anchors {
        if anchor.id.trim().is_empty() {
            return Err(BundleError::Malformed("anchor id is empty".into()));
        }
        if !anchor_ids.insert(anchor.id.as_str()) {
            return Err(BundleError::Malformed(format!(
                "duplicate anchor id {:?}",
                anchor.id
            )));
        }
        if anchor.service.trim().is_empty() {
            return Err(BundleError::Malformed(format!(
                "anchor {:?} has an empty service",
                anchor.id
            )));
        }
        if anchor.hosts.len() > 64 {
            return Err(BundleError::Malformed(format!(
                "anchor {:?} has too many hosts",
                anchor.id
            )));
        }
        if anchor.hosts.iter().any(|host| {
            host.trim().is_empty() || host.contains('*') || host.chars().any(char::is_whitespace)
        }) {
            return Err(BundleError::Malformed(format!(
                "anchor {:?} has an invalid host entry",
                anchor.id
            )));
        }
        let (sha256, subject, issuer, not_before, not_after, is_ca) =
            inspect_bundle_pem(&anchor.pem)?;
        if (anchor.kind == AnchorKind::Ca) != is_ca {
            return Err(BundleError::Malformed(format!(
                "anchor {:?} kind does not match certificate basicConstraints",
                anchor.id
            )));
        }
        if anchor.sha256.to_ascii_lowercase() != sha256
            || anchor.subject != subject
            || anchor.issuer != issuer
            || anchor.not_before != not_before
            || anchor.not_after != not_after
        {
            return Err(BundleError::Malformed(format!(
                "anchor {:?} metadata does not match its PEM certificate",
                anchor.id
            )));
        }
    }
    if let Some(keys) = &bundle.issuer_keys {
        if keys.keys.len() > 32 {
            return Err(BundleError::Malformed("too many issuer keys".into()));
        }
        validate_keyset_roots(keys)?;
        let mut kids = BTreeSet::new();
        for key in &keys.keys {
            if key.kid.trim().is_empty() {
                return Err(BundleError::Malformed("issuer key kid is empty".into()));
            }
            if !kids.insert(key.kid.as_str()) {
                return Err(BundleError::Malformed(format!(
                    "duplicate issuer key kid {:?}",
                    key.kid
                )));
            }
            let bytes = decode_hex(&key.public_key).ok_or_else(|| {
                BundleError::Malformed(format!("issuer key {:?} public_key is not hex", key.kid))
            })?;
            VerifierKey::new(key.alg, bytes).map_err(|err| {
                BundleError::Malformed(format!("issuer key {:?}: {err}", key.kid))
            })?;
        }
    }
    Ok(())
}

/// 仅检查文本是否含私钥标记（大小写不敏感）。
pub fn reject_private_key(pem_text: &str) -> Result<(), BundleError> {
    let upper = pem_text.to_ascii_uppercase();
    if upper.contains("PRIVATE KEY") {
        return Err(BundleError::PrivateKeyRejected);
    }
    Ok(())
}

fn rfc3339(seconds: i64) -> String {
    DateTime::from_timestamp(seconds, 0)
        .map(|dt| dt.to_rfc3339())
        .unwrap_or_else(|| seconds.to_string())
}

fn field(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(value.len().to_string().as_bytes());
    out.push(b':');
    out.extend_from_slice(value);
    out.push(b'\n');
}

/// 辅助：从 anchors 里筛出 `hosts` 匹配/`service` 在允许列表里的锚（消费方使用）。
pub fn select_anchors<'a>(
    bundle: &'a TrustBundle,
    services: &BTreeSet<String>,
    hosts: &BTreeSet<String>,
    now_unix: i64,
) -> Vec<&'a BundleAnchor> {
    bundle
        .anchors
        .iter()
        .filter(|anchor| {
            !anchor_expired(anchor, now_unix)
                && (services.contains(&anchor.service)
                    || anchor.hosts.iter().any(|host| {
                        hosts
                            .iter()
                            .any(|allowed| allowed.eq_ignore_ascii_case(host))
                    }))
        })
        .collect()
}

pub fn anchor_expired(anchor: &BundleAnchor, now_unix: i64) -> bool {
    timestamp_expired(&anchor.not_after, now_unix)
}

pub fn timestamp_expired(rfc3339: &str, now_unix: i64) -> bool {
    chrono::DateTime::parse_from_rfc3339(rfc3339)
        .map(|parsed| parsed.timestamp() <= now_unix)
        .unwrap_or(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signing::generate_signing_key;

    fn self_signed_pem() -> String {
        let mut params = rcgen::CertificateParams::new(vec!["example.test".to_string()]).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = rcgen::KeyPair::generate().unwrap();
        params.self_signed(&key).unwrap().pem()
    }

    fn bundle_with_anchor(pem: &str) -> TrustBundle {
        let (sha256, subject, issuer, not_before, not_after, _) = inspect_bundle_pem(pem).unwrap();
        TrustBundle {
            bundle_version: BUNDLE_VERSION,
            revision: 1,
            generated_at: "2026-12-18T00:00:00+00:00".to_string(),
            issuer: BUNDLE_ISSUER.to_string(),
            anchors: vec![BundleAnchor {
                id: "center-ca".to_string(),
                kind: AnchorKind::Ca,
                service: "wist-center".to_string(),
                hosts: vec!["example.test".to_string()],
                pem: pem.to_string(),
                sha256,
                subject,
                issuer,
                not_before,
                not_after,
                source: AnchorSource::Manual,
            }],
            issuer_keys: None,
            signatures: Vec::new(),
        }
    }

    #[test]
    fn p384_bundle_sign_and_verify_round_trip() {
        let (private, public) = generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384).unwrap();
        let pem = self_signed_pem();
        let mut bundle = bundle_with_anchor(&pem);
        let value = sign_bundle(
            &bundle,
            SignatureAlgorithm::EcdsaP384Sha384,
            "bundle-1",
            &private,
        )
        .unwrap();
        bundle.signatures.push(SignatureEntry {
            alg: SignatureAlgorithm::EcdsaP384Sha384,
            kid: "bundle-1".to_string(),
            value,
        });
        let keys = vec![VerifierKey::ecdsa_p384(public).unwrap()];
        verify_bundle(&bundle, &keys, 0).expect("valid bundle");
    }

    fn signed_keyset(
        root_pkcs8: &[u8],
        online_public: &[u8],
        status: KeyStatus,
        purpose: KeyPurpose,
        not_after: &str,
    ) -> IssuerKeySet {
        let mut keyset = IssuerKeySet {
            generation: 1,
            keys: vec![IssuerPublicKey {
                kid: "bundle-1".to_string(),
                alg: SignatureAlgorithm::EcdsaP384Sha384,
                purpose: vec![purpose],
                public_key: encode_hex(online_public),
                status,
                not_before: "2026-01-01T00:00:00+00:00".to_string(),
                not_after: not_after.to_string(),
            }],
            roots: Vec::new(),
            signatures: Vec::new(),
        };
        let value = sign_keyset(
            &keyset,
            SignatureAlgorithm::EcdsaP384Sha384,
            "root-1",
            root_pkcs8,
        )
        .unwrap();
        keyset.signatures.push(SignatureEntry {
            alg: SignatureAlgorithm::EcdsaP384Sha384,
            kid: "root-1".to_string(),
            value,
        });
        keyset
    }

    #[test]
    fn keyset_roots_metadata_is_signed_and_verifiable_by_pinned_root() {
        let (root1_priv, root1_pub) =
            generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384).unwrap();
        let (root2_priv, root2_pub) =
            generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384).unwrap();
        let (online_priv, online_pub) =
            generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384).unwrap();
        let root1 = VerifierKey::ecdsa_p384(root1_pub.clone()).unwrap();
        let root2 = VerifierKey::ecdsa_p384(root2_pub.clone()).unwrap();
        let mut keyset = IssuerKeySet {
            generation: 2,
            keys: vec![IssuerPublicKey {
                kid: "online-1".to_string(),
                alg: SignatureAlgorithm::EcdsaP384Sha384,
                purpose: vec![KeyPurpose::TrustBundle],
                public_key: encode_hex(&online_pub),
                status: KeyStatus::Active,
                not_before: "2020-01-01T00:00:00+00:00".to_string(),
                not_after: "2099-01-01T00:00:00+00:00".to_string(),
            }],
            roots: vec![
                IssuerRootKey {
                    kid: "root-1".to_string(),
                    alg: SignatureAlgorithm::EcdsaP384Sha384,
                    public_key: encode_hex(&root1_pub),
                },
                IssuerRootKey {
                    kid: "root-2".to_string(),
                    alg: SignatureAlgorithm::EcdsaP384Sha384,
                    public_key: encode_hex(&root2_pub),
                },
            ],
            signatures: Vec::new(),
        };
        let sig = sign_keyset(
            &keyset,
            SignatureAlgorithm::EcdsaP384Sha384,
            "root-1",
            &root1_priv,
        )
        .unwrap();
        keyset.signatures.push(SignatureEntry {
            alg: SignatureAlgorithm::EcdsaP384Sha384,
            kid: "root-1".to_string(),
            value: sig,
        });
        assert!(verify_keyset(&keyset, std::slice::from_ref(&root1)));
        assert!(!verify_keyset(&keyset, std::slice::from_ref(&root2)));
        let roots = keyset_root_keys(&keyset).expect("roots");
        assert_eq!(roots, vec![root1.clone(), root2.clone()]);
        let state = IssuerRootState::from_verifier_keys(2, &roots);
        assert_eq!(state.generation, 2);
        assert_eq!(state.verifier_keys().unwrap(), roots);
        let state_path = issuer_root_state_path(std::path::Path::new("/tmp/trust-bundle.json"));
        assert_eq!(
            state_path.to_string_lossy(),
            "/tmp/trust-bundle.issuer-roots.json"
        );

        // roots 元数据被算进 canonical：篡改后旧签名失效。
        let mut tampered = keyset.clone();
        tampered.roots[1].kid = "root-evil".to_string();
        assert!(!verify_keyset(&tampered, std::slice::from_ref(&root1)));
        // 用 root2 单独签一份（旧 root1 pin 下必须失败，但双签后任一可验）。
        let mut second_sig = keyset.clone();
        second_sig.signatures.clear();
        let value = sign_keyset(
            &second_sig,
            SignatureAlgorithm::EcdsaP384Sha384,
            "root-2",
            &root2_priv,
        )
        .unwrap();
        second_sig.signatures.push(SignatureEntry {
            alg: SignatureAlgorithm::EcdsaP384Sha384,
            kid: "root-2".to_string(),
            value,
        });
        assert!(!verify_keyset(&second_sig, std::slice::from_ref(&root1)));
        assert!(verify_keyset(&second_sig, std::slice::from_ref(&root2)));
        let _ = online_priv;
    }

    #[test]
    fn embedded_keyset_is_verified_root_first_and_kid_bound() {
        let (root_private, root_public) =
            generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384).unwrap();
        let (online_private, online_public) =
            generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384).unwrap();
        let roots = vec![VerifierKey::ecdsa_p384(root_public).unwrap()];
        let pem = self_signed_pem();
        let mut bundle = bundle_with_anchor(&pem);
        bundle.issuer_keys = Some(signed_keyset(
            &root_private,
            &online_public,
            KeyStatus::Active,
            KeyPurpose::TrustBundle,
            "2027-01-01T00:00:00+00:00",
        ));
        let sig = sign_bundle(
            &bundle,
            SignatureAlgorithm::EcdsaP384Sha384,
            "bundle-1",
            &online_private,
        )
        .unwrap();
        bundle.signatures.push(SignatureEntry {
            alg: SignatureAlgorithm::EcdsaP384Sha384,
            kid: "bundle-1".to_string(),
            value: sig,
        });
        let now = 1_780_000_000; // 2026-05-27 左右
        let verified = verify_bundle_with_keysets(&bundle, &roots, &[], now)
            .expect("root verifies keyset and keyset key verifies bundle")
            .expect("returns keyset");
        assert_eq!(verified.generation, 1);

        // 根不对 → keyset 验不过
        let (_, other_root) = generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384).unwrap();
        assert_eq!(
            verify_bundle_with_keysets(
                &bundle,
                &[VerifierKey::ecdsa_p384(other_root).unwrap()],
                &[],
                now
            )
            .unwrap_err(),
            BundleError::KeysetVerifyFailed
        );

        // kid 不匹配不能验过
        let mut bad_kid = bundle.clone();
        bad_kid.signatures[0].kid = "other-kid".to_string();
        assert_eq!(
            verify_bundle_with_keysets(&bad_kid, &roots, &[], now).unwrap_err(),
            BundleError::VerifyFailed
        );

        // 非 trust-bundle 用途、已 retired、已过期的 key 都不能验 bundle
        for keyset in [
            signed_keyset(
                &root_private,
                &online_public,
                KeyStatus::Active,
                KeyPurpose::Credential,
                "2027-01-01T00:00:00+00:00",
            ),
            signed_keyset(
                &root_private,
                &online_public,
                KeyStatus::Retired,
                KeyPurpose::TrustBundle,
                "2027-01-01T00:00:00+00:00",
            ),
            signed_keyset(
                &root_private,
                &online_public,
                KeyStatus::Active,
                KeyPurpose::TrustBundle,
                "2020-01-01T00:00:00+00:00",
            ),
        ] {
            let mut rejected = bundle.clone();
            rejected.issuer_keys = Some(keyset);
            // keyset 变了，外层签名也要重签，确保失败来自 key 过滤而不是旧签名。
            let sig = sign_bundle(
                &rejected,
                SignatureAlgorithm::EcdsaP384Sha384,
                "bundle-1",
                &online_private,
            )
            .unwrap();
            rejected.signatures[0].value = sig;
            assert!(verify_bundle_with_keysets(&rejected, &roots, &[], now).is_err());
        }
    }

    #[test]
    fn tampering_with_bundle_or_anchor_is_rejected() {
        let (private, public) = generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384).unwrap();
        let pem = self_signed_pem();
        let mut bundle = bundle_with_anchor(&pem);
        let value = sign_bundle(
            &bundle,
            SignatureAlgorithm::EcdsaP384Sha384,
            "bundle-1",
            &private,
        )
        .unwrap();
        bundle.signatures.push(SignatureEntry {
            alg: SignatureAlgorithm::EcdsaP384Sha384,
            kid: "bundle-1".to_string(),
            value,
        });
        let keys = vec![VerifierKey::ecdsa_p384(public).unwrap()];
        let mut tampered = bundle.clone();
        tampered.revision = 2;
        assert_eq!(
            verify_bundle(&tampered, &keys, 0).unwrap_err(),
            BundleError::VerifyFailed
        );
        let mut metadata = bundle.clone();
        metadata.anchors[0].hosts.push("evil.test".to_string());
        assert_eq!(
            verify_bundle(&metadata, &keys, 0).unwrap_err(),
            BundleError::VerifyFailed
        );
    }

    #[test]
    fn private_key_and_mismatched_metadata_are_rejected() {
        let pem = self_signed_pem();
        let mut bundle = bundle_with_anchor(&pem);
        bundle.anchors[0].pem =
            format!("-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n{pem}");
        assert_eq!(
            verify_bundle(&bundle, &[], 0).unwrap_err(),
            BundleError::PrivateKeyRejected
        );

        let mut bad = bundle_with_anchor(&pem);
        bad.anchors[0].sha256 = "00".repeat(32);
        assert!(matches!(
            verify_bundle(&bad, &[], 0).unwrap_err(),
            BundleError::Malformed(_)
        ));
    }

    #[test]
    fn duplicate_anchor_ids_and_issuer_kids_are_rejected() {
        let pem = self_signed_pem();
        let mut bundle = bundle_with_anchor(&pem);
        let duplicate = bundle.anchors[0].clone();
        bundle.anchors.push(duplicate);
        assert!(matches!(
            verify_bundle(&bundle, &[], 0).unwrap_err(),
            BundleError::Malformed(_)
        ));

        let mut bundle = bundle_with_anchor(&pem);
        let (_, public) = generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384).unwrap();
        let key = IssuerPublicKey {
            kid: "same-kid".to_string(),
            alg: SignatureAlgorithm::EcdsaP384Sha384,
            purpose: vec![KeyPurpose::TrustBundle],
            public_key: encode_hex(&public),
            status: KeyStatus::Active,
            not_before: "2026-01-01T00:00:00+00:00".to_string(),
            not_after: "2027-01-01T00:00:00+00:00".to_string(),
        };
        bundle.issuer_keys = Some(IssuerKeySet {
            generation: 1,
            keys: vec![key.clone(), key.clone()],
            roots: Vec::new(),
            signatures: Vec::new(),
        });
        assert!(matches!(
            verify_bundle(&bundle, &[], 0).unwrap_err(),
            BundleError::Malformed(_)
        ));

        let (private, root_public) =
            generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384).unwrap();
        let root = VerifierKey::ecdsa_p384(root_public).unwrap();
        let mut keyset = IssuerKeySet {
            generation: 1,
            keys: vec![key.clone(), key],
            roots: Vec::new(),
            signatures: Vec::new(),
        };
        let signature = sign_keyset(
            &keyset,
            SignatureAlgorithm::EcdsaP384Sha384,
            "root-1",
            &private,
        )
        .unwrap();
        keyset.signatures.push(SignatureEntry {
            alg: SignatureAlgorithm::EcdsaP384Sha384,
            kid: "root-1".to_string(),
            value: signature,
        });
        assert!(!verify_keyset(&keyset, &[root]));
    }

    #[test]
    fn unsupported_version_is_rejected() {
        let pem = self_signed_pem();
        let mut bundle = bundle_with_anchor(&pem);
        bundle.bundle_version = 99;
        assert_eq!(
            verify_bundle(&bundle, &[], 0).unwrap_err(),
            BundleError::VersionUnsupported(99)
        );
    }

    #[test]
    fn empty_anchor_id_or_service_is_rejected() {
        let pem = self_signed_pem();
        let mut bundle = bundle_with_anchor(&pem);
        bundle.anchors[0].id = "  ".to_string();
        assert!(matches!(
            verify_bundle(&bundle, &[], 0).unwrap_err(),
            BundleError::Malformed(_)
        ));
        let mut bundle = bundle_with_anchor(&pem);
        bundle.anchors[0].service = String::new();
        assert!(matches!(
            verify_bundle(&bundle, &[], 0).unwrap_err(),
            BundleError::Malformed(_)
        ));
        let mut bundle = bundle_with_anchor(&pem);
        bundle.anchors[0].kind = AnchorKind::Leaf;
        assert!(matches!(
            verify_bundle(&bundle, &[], 0).unwrap_err(),
            BundleError::Malformed(_)
        ));
    }

    #[test]
    fn keyset_signature_is_root_verified_and_retired_keys_still_parse() {
        let (root_private, root_public) =
            generate_signing_key(SignatureAlgorithm::Ed25519).unwrap();
        let (online_private, online_public) =
            generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384).unwrap();
        let mut keyset = IssuerKeySet {
            generation: 1,
            keys: vec![IssuerPublicKey {
                kid: "bundle-1".to_string(),
                alg: SignatureAlgorithm::EcdsaP384Sha384,
                purpose: vec![KeyPurpose::TrustBundle],
                public_key: encode_hex(&online_public),
                status: KeyStatus::Active,
                not_before: "2026-01-01T00:00:00+00:00".to_string(),
                not_after: "2027-01-01T00:00:00+00:00".to_string(),
            }],
            roots: Vec::new(),
            signatures: Vec::new(),
        };
        assert!(!verify_keyset(&keyset, &[]));
        let value = sign_keyset(
            &keyset,
            SignatureAlgorithm::Ed25519,
            "root-1",
            &root_private,
        )
        .unwrap();
        keyset.signatures.push(SignatureEntry {
            alg: SignatureAlgorithm::Ed25519,
            kid: "root-1".to_string(),
            value,
        });
        let roots = vec![VerifierKey::ed25519(root_public).unwrap()];
        assert!(verify_keyset(&keyset, &roots));

        // 篡改内容后根签名失效。
        let mut tampered = keyset.clone();
        tampered.generation = 2;
        assert!(!verify_keyset(&tampered, &roots));

        // 非法公钥在 keyset 校验时被拒。
        let mut bad_key = keyset.clone();
        bad_key.keys[0].public_key = "00".repeat(10);
        assert!(!verify_keyset(&bad_key, &roots));

        // 用 keyset 公钥签的 bundle 能验过。
        let pem = self_signed_pem();
        let mut bundle = bundle_with_anchor(&pem);
        let sig = sign_bundle(
            &bundle,
            SignatureAlgorithm::EcdsaP384Sha384,
            "bundle-1",
            &online_private,
        )
        .unwrap();
        bundle.signatures.push(SignatureEntry {
            alg: SignatureAlgorithm::EcdsaP384Sha384,
            kid: "bundle-1".to_string(),
            value: sig,
        });
        let online_keys = vec![VerifierKey::ecdsa_p384(online_public).unwrap()];
        verify_bundle(&bundle, &online_keys, 0).expect("bundle under keyset key");
    }

    #[test]
    fn ed25519_bundle_still_verifies() {
        let (private, public) = generate_signing_key(SignatureAlgorithm::Ed25519).unwrap();
        let pem = self_signed_pem();
        let mut bundle = bundle_with_anchor(&pem);
        let sig = sign_bundle(&bundle, SignatureAlgorithm::Ed25519, "k", &private).unwrap();
        bundle.signatures.push(SignatureEntry {
            alg: SignatureAlgorithm::Ed25519,
            kid: "k".to_string(),
            value: sig,
        });
        let keys = vec![VerifierKey::ed25519(public).unwrap()];
        verify_bundle(&bundle, &keys, 0).expect("legacy ed25519 bundle");
    }

    #[test]
    fn select_anchors_filters_service_hosts_and_expiry() {
        let pem = self_signed_pem();
        let mut bundle = bundle_with_anchor(&pem);
        bundle.anchors.push(BundleAnchor {
            id: "other".to_string(),
            kind: AnchorKind::Leaf,
            service: "wist-ingest".to_string(),
            hosts: vec!["Other.Test".to_string()],
            pem: pem.clone(),
            sha256: bundle.anchors[0].sha256.clone(),
            subject: bundle.anchors[0].subject.clone(),
            issuer: bundle.anchors[0].issuer.clone(),
            not_before: bundle.anchors[0].not_before.clone(),
            not_after: "2000-01-01T00:00:00+00:00".to_string(),
            source: AnchorSource::Manual,
        });
        let mut services = BTreeSet::new();
        services.insert("wist-center".to_string());
        let mut hosts = BTreeSet::new();
        hosts.insert("example.test".to_string());
        let selected = select_anchors(&bundle, &services, &hosts, 0);
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].id, "center-ca");

        // 过期锚不能选；host 大小写不敏感。
        let mut expired = bundle_with_anchor(&pem);
        expired.anchors[0].not_after = "2000-01-01T00:00:00+00:00".to_string();
        let selected = select_anchors(&expired, &services, &hosts, 1_700_000_000);
        assert!(selected.is_empty());
        let selected = select_anchors(&bundle, &BTreeSet::new(), &hosts, 0);
        assert_eq!(selected.len(), 1);
        let upper = BTreeSet::from(["WST-CENTER".to_string()]);
        let selected = select_anchors(&bundle, &upper, &BTreeSet::new(), 0);
        assert!(selected.is_empty());
    }
}
