//! 签名适配：`SigningKey` / `Signer` / `KeyProvider`（rustls 0.24）。
//!
//! 0.24 的签名 trait 位于 `rustls::crypto`（0.23 在 `rustls::sign`）：
//! - `KeyProvider::load_private_key()` 返回 `Box<dyn SigningKey>`；
//! - `Signer::sign(self: Box<Self>, ...)` 消费签名器；
//! - `SigningKey::public_key()` 是必填方法；`Credentials::new` 在它返回
//!   `None` 时以 `InconsistentKeys::Unknown` 拒绝 `with_single_cert`。
//!
//! 因此本模块为 P-256 / P-384 / Ed25519 / RSA 全部生成 SPKI。ECDSA 的
//! 公钥派生需要 core 的盲化标量乘（可能消耗 OS 熵），构造时失败则
//! `public_key()` 为 `None`，由 `KeyProvider` 在装载时显式报错而不是
//! 静默通过。

use rustls::Error as RustlsError;
use rustls::crypto::{KeyProvider, SignatureScheme, Signer, SigningKey, public_key_to_spki};
use rustls::pki_types::{PrivateKeyDer, SubjectPublicKeyInfoDer, alg_id};

use ferritls_core::sign::{ecdsa, ed25519, rsa};

/// P-256/SHA-256 签名密钥。
pub struct EcdsaP256Key {
    key: ecdsa::p256::SigningKey,
    spki: Option<SubjectPublicKeyInfoDer<'static>>,
}

/// P-384/SHA-384 签名密钥。
pub struct EcdsaP384Key {
    key: ecdsa::p384::SigningKey,
    spki: Option<SubjectPublicKeyInfoDer<'static>>,
}

/// Ed25519 签名密钥（非批准）。
pub struct Ed25519Key {
    key: ed25519::SigningKey,
    spki: SubjectPublicKeyInfoDer<'static>,
}

/// RSA 签名密钥（PSS 与 PKCS#1 v1.5，按对端 offer 选择）。
pub struct RsaKey {
    key: rsa::SigningKey,
    spki: SubjectPublicKeyInfoDer<'static>,
}

impl std::fmt::Debug for EcdsaP256Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EcdsaP256Key")
    }
}

impl std::fmt::Debug for EcdsaP384Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EcdsaP384Key")
    }
}

impl std::fmt::Debug for Ed25519Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Ed25519Key")
    }
}

impl std::fmt::Debug for RsaKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RsaKey")
    }
}

fn spki_ec(
    alg: rustls::pki_types::AlgorithmIdentifier,
    point: &[u8],
) -> SubjectPublicKeyInfoDer<'static> {
    public_key_to_spki(&alg, point)
}

impl EcdsaP256Key {
    /// 由 32 字节标量构造。
    ///
    /// SPKI 派生需要 core 的盲化标量乘；若 OS 熵不可用则 `public_key()`
    /// 返回 `None`。`KeyProvider` 装载路径会拒绝这种密钥。
    pub fn new(d: &[u8; 32]) -> Self {
        let key = ecdsa::p256::SigningKey::from_seed(*d);
        let spki = key
            .public_key_sec1()
            .ok()
            .map(|pk| spki_ec(alg_id::ECDSA_P256, &pk));
        Self { key, spki }
    }

    fn has_spki(&self) -> bool {
        self.spki.is_some()
    }
}

impl EcdsaP384Key {
    /// 由 48 字节标量构造。
    pub fn new(d: &[u8; 48]) -> Self {
        let key = ecdsa::p384::SigningKey::from_seed(*d);
        let spki = key
            .public_key_sec1()
            .ok()
            .map(|pk| spki_ec(alg_id::ECDSA_P384, &pk));
        Self { key, spki }
    }

    fn has_spki(&self) -> bool {
        self.spki.is_some()
    }
}

impl Ed25519Key {
    /// 由 32 字节种子构造。
    pub fn new(seed: &[u8; 32]) -> Self {
        let key = ed25519::SigningKey::from_seed(*seed);
        let spki = public_key_to_spki(&alg_id::ED25519, key.public_key());
        Self { key, spki }
    }
}

impl RsaKey {
    /// 由 PKCS#1 RSAPrivateKey DER 构造（含结构一致性校验）。
    pub fn from_pkcs1_der(der: &[u8]) -> Result<Self, RustlsError> {
        let key = rsa::SigningKey::from_pkcs1_der(der)
            .map_err(|_| RustlsError::General("invalid RSA private key".into()))?;
        let pkcs1 = key.public_key_pkcs1_der();
        let spki = public_key_to_spki(&alg_id::RSA_ENCRYPTION, &pkcs1);
        Ok(Self { key, spki })
    }

    /// 由 PKCS#8 PrivateKeyInfo DER 构造。
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, RustlsError> {
        let key = rsa::SigningKey::from_pkcs8_der(der)
            .map_err(|_| RustlsError::General("invalid RSA private key".into()))?;
        let pkcs1 = key.public_key_pkcs1_der();
        let spki = public_key_to_spki(&alg_id::RSA_ENCRYPTION, &pkcs1);
        Ok(Self { key, spki })
    }
}

impl SigningKey for EcdsaP256Key {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        if offered.contains(&SignatureScheme::ECDSA_NISTP256_SHA256) {
            Some(Box::new(EcdsaP256Signer(self.key.clone())))
        } else {
            None
        }
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        self.spki
            .as_ref()
            .map(|spki| SubjectPublicKeyInfoDer::from(spki.as_ref()))
    }
}

impl SigningKey for EcdsaP384Key {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        if offered.contains(&SignatureScheme::ECDSA_NISTP384_SHA384) {
            Some(Box::new(EcdsaP384Signer(self.key.clone())))
        } else {
            None
        }
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        self.spki
            .as_ref()
            .map(|spki| SubjectPublicKeyInfoDer::from(spki.as_ref()))
    }
}

impl SigningKey for Ed25519Key {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        if offered.contains(&SignatureScheme::ED25519) {
            Some(Box::new(Ed25519Signer(self.key.clone())))
        } else {
            None
        }
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(self.spki.as_ref()))
    }
}

impl SigningKey for RsaKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        // 优先级：TLS 1.3 首选 PSS（SHA-256/384/512），随后 v1.5
        const PREFERRED: [SignatureScheme; 6] = [
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
        ];
        PREFERRED.iter().find_map(|s| {
            if offered.contains(s) {
                Some(Box::new(RsaSigner {
                    scheme: *s,
                    key: self.key.clone(),
                }) as Box<dyn Signer>)
            } else {
                None
            }
        })
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(self.spki.as_ref()))
    }
}

/// ECDSA P-256/SHA-256 签名器（`choose_scheme` 的产物）。
pub struct EcdsaP256Signer(ecdsa::p256::SigningKey);

/// ECDSA P-384/SHA-384 签名器。
pub struct EcdsaP384Signer(ecdsa::p384::SigningKey);

/// Ed25519 签名器。
pub struct Ed25519Signer(ed25519::SigningKey);

/// RSA（PSS / PKCS#1 × SHA-2 按 scheme 变化）签名器。
pub struct RsaSigner {
    /// 目标签名方案。
    pub scheme: SignatureScheme,
    key: rsa::SigningKey,
}

impl std::fmt::Debug for EcdsaP256Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EcdsaP256Signer")
    }
}

impl std::fmt::Debug for EcdsaP384Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EcdsaP384Signer")
    }
}

impl std::fmt::Debug for Ed25519Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Ed25519Signer")
    }
}

impl std::fmt::Debug for RsaSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RsaSigner")
    }
}

fn map_sign_err(_: ferritls_core::Error) -> RustlsError {
    RustlsError::General("signing failed".into())
}

impl Signer for EcdsaP256Signer {
    fn sign(self: Box<Self>, message: &[u8]) -> Result<Vec<u8>, RustlsError> {
        self.0.sign(message).map_err(map_sign_err)
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP256_SHA256
    }
}

impl Signer for EcdsaP384Signer {
    fn sign(self: Box<Self>, message: &[u8]) -> Result<Vec<u8>, RustlsError> {
        self.0.sign(message).map_err(map_sign_err)
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP384_SHA384
    }
}

impl Signer for Ed25519Signer {
    fn sign(self: Box<Self>, message: &[u8]) -> Result<Vec<u8>, RustlsError> {
        Ok(self.0.sign(message).to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

impl Signer for RsaSigner {
    fn sign(self: Box<Self>, message: &[u8]) -> Result<Vec<u8>, RustlsError> {
        let bits = match self.scheme {
            SignatureScheme::RSA_PSS_SHA256 | SignatureScheme::RSA_PKCS1_SHA256 => 256,
            SignatureScheme::RSA_PSS_SHA384 | SignatureScheme::RSA_PKCS1_SHA384 => 384,
            SignatureScheme::RSA_PSS_SHA512 | SignatureScheme::RSA_PKCS1_SHA512 => 512,
            _ => return Err(RustlsError::General("unsupported RSA scheme".into())),
        };
        let pss = matches!(
            self.scheme,
            SignatureScheme::RSA_PSS_SHA256
                | SignatureScheme::RSA_PSS_SHA384
                | SignatureScheme::RSA_PSS_SHA512
        );
        let result = if pss {
            self.key.sign_pss(bits, message)
        } else {
            self.key.sign_pkcs1v15(bits, message)
        };
        result.map_err(map_sign_err)
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

/// PKCS#8 解析结果（保留具体类型以支持 `any_ecdsa_type` 过滤）。
enum KeyKind {
    P256(EcdsaP256Key),
    P384(EcdsaP384Key),
    Ed25519(Ed25519Key),
    Rsa(Box<RsaKey>),
    #[cfg(all(feature = "sm", not(feature = "fips")))]
    Sm2(Box<crate::sm::Sm2Key>),
}

impl KeyKind {
    fn into_box(self) -> Result<Box<dyn SigningKey>, RustlsError> {
        match self {
            Self::P256(key) if key.has_spki() => Ok(Box::new(key)),
            Self::P384(key) if key.has_spki() => Ok(Box::new(key)),
            Self::Ed25519(key) => Ok(Box::new(key)),
            Self::Rsa(key) => Ok(key),
            #[cfg(all(feature = "sm", not(feature = "fips")))]
            Self::Sm2(key) => Ok(key),
            Self::P256(_) | Self::P384(_) => Err(RustlsError::General(
                "failed to derive ECDSA public key".into(),
            )),
        }
    }
}

fn parse_pkcs8(der: &[u8]) -> Result<KeyKind, RustlsError> {
    let parsed = ferritls_core::der::parse_pkcs8_private_key(der)
        .map_err(|_| RustlsError::General("invalid private key".into()))?;
    match parsed {
        ferritls_core::der::ParsedPrivateKey::P256 { scalar, .. } => {
            Ok(KeyKind::P256(EcdsaP256Key::new(&scalar)))
        }
        ferritls_core::der::ParsedPrivateKey::P384 { scalar, .. } => {
            Ok(KeyKind::P384(EcdsaP384Key::new(&scalar)))
        }
        ferritls_core::der::ParsedPrivateKey::RsaPkcs1(pkcs1) => {
            Ok(KeyKind::Rsa(Box::new(RsaKey::from_pkcs1_der(&pkcs1)?)))
        }
        ferritls_core::der::ParsedPrivateKey::Ed25519(seed) => {
            // 显式错误而非 expect：长度不变式虽由 der 层保证，
            // 跨 crate 依赖不宜落在 panic 上（密钥文件是攻击者
            // 可控输入路径）
            let seed: [u8; 32] = seed
                .as_slice()
                .try_into()
                .map_err(|_| RustlsError::General("invalid Ed25519 seed length".into()))?;
            Ok(KeyKind::Ed25519(Ed25519Key::new(&seed)))
        }
        ferritls_core::der::ParsedPrivateKey::Sm2 { scalar, .. } => {
            // M9.4：sm 开且 fips 关时真实装配（RFC 8998 sm2sig_sm3）；
            // 其余 feature 组合显式错误（SM2 密码学 sm 门控）。
            #[cfg(all(feature = "sm", not(feature = "fips")))]
            {
                crate::sm::Sm2Key::new(&scalar).map(|k| KeyKind::Sm2(Box::new(k)))
            }
            #[cfg(not(all(feature = "sm", not(feature = "fips"))))]
            {
                let _ = scalar;
                Err(RustlsError::General(
                    "SM2 keys require the sm feature (non-fips build)".into(),
                ))
            }
        }
    }
}

/// rustls `CryptoProvider::key_provider` 字段的实现：把
/// `PrivateKeyDer`（PKCS#8/SEC1/PKCS#1）分派到对应签名密钥类型。
#[derive(Debug)]
pub struct KeyLoader;

impl KeyLoader {
    /// PKCS#8 通用分派（对 `any_supported_type` 与本 trait 共用）。
    pub fn from_pkcs8(der: &[u8]) -> Result<Box<dyn SigningKey>, RustlsError> {
        parse_pkcs8(der)?.into_box()
    }
}

impl KeyProvider for KeyLoader {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Box<dyn SigningKey>, RustlsError> {
        any_supported_type(&key_der)
    }

    fn fips(&self) -> rustls::pki_types::FipsStatus {
        // 认证前恒 Unvalidated（lib.rs“fips() 语义”）。
        rustls::pki_types::FipsStatus::Unvalidated
    }
}

/// 兼容任意支持类型的密钥加载（ECDSA → Ed25519 → RSA 依次尝试）。
pub fn any_supported_type(der: &PrivateKeyDer<'_>) -> Result<Box<dyn SigningKey>, RustlsError> {
    let der_bytes = der.secret_der();
    // PKCS#8 优先（四种算法统一入口）
    if let Ok(key) = KeyLoader::from_pkcs8(der_bytes) {
        return Ok(key);
    }
    // PKCS#1 RSA
    if let Ok(key) = RsaKey::from_pkcs1_der(der_bytes) {
        return Ok(Box::new(key));
    }
    Err(RustlsError::General(
        "unsupported private key format or algorithm".into(),
    ))
}

/// 仅接受 ECDSA（P-256/P-384）密钥。
pub fn any_ecdsa_type(der: &PrivateKeyDer<'_>) -> Result<Box<dyn SigningKey>, RustlsError> {
    match parse_pkcs8(der.secret_der())? {
        KeyKind::P256(key) if key.has_spki() => Ok(Box::new(key)),
        KeyKind::P384(key) if key.has_spki() => Ok(Box::new(key)),
        KeyKind::P256(_) | KeyKind::P384(_) => Err(RustlsError::General(
            "failed to derive ECDSA public key".into(),
        )),
        KeyKind::Ed25519(_) | KeyKind::Rsa(_) => {
            Err(RustlsError::General("not an ECDSA key".into()))
        }
        #[cfg(all(feature = "sm", not(feature = "fips")))]
        KeyKind::Sm2(_) => Err(RustlsError::General("not an ECDSA key".into())),
    }
}

/// `KeyProvider` 单例（填入 `CryptoProvider::key_provider`）。
pub static KEY_LOADER: &dyn KeyProvider = &KeyLoader;
