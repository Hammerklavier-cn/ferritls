//! TLS 1.3 密码套件装配（M6；QUIC 接线 M8.5）。
//!
//! HKDF 复用 rustls 内建 [`rustls::crypto::tls13::HkdfUsingHmac`]，包装
//! 本 crate 实现的 [`rustls::crypto::hmac::Hmac`]（不在边界内重写密钥
//! 调度）；AEAD 为 ferritls-core 的 GCM/CCM/ChaCha20-Poly1305 适配。
//!
//! QUIC：AES-128-GCM / AES-256-GCM / ChaCha20-Poly1305 三套件经
//! [`crate::quic`] 的 `quic::Algorithm` 参与 QUIC 包保护；CCM（含
//! CCM_8）保持 `None`（RFC 9001 §5.1 以 AES-GCM 为强制基准，
//! `ConnectionTrafficSecrets` 亦无 CCM 变体）。
//!
//! 套件面（5）：批准模式 3 套件（GCM×2 + CCM，无 ChaCha/CCM_8）；
//! 默认模式另含 ChaCha20-Poly1305 与 `TLS_AES_128_CCM_8_SHA256`
//! （8 字节标签不在 SP 800-52r2 TLS 批准套件面，见 [`ferritls_core::policy`]）。

use rustls::crypto::CipherSuite;
use rustls::crypto::CipherSuiteCommon;
use rustls::crypto::HashAlgorithm;
use rustls::crypto::cipher::{
    AeadKey, InboundOpaque, Iv, Nonce, OutboundPlain, Record, RecordDecrypter, RecordEncrypter,
    Tls13AeadAlgorithm, UnsupportedOperationError, encode_record_header, make_tls13_aad,
};
use rustls::crypto::hash::{Context, Hash, Output};
use rustls::crypto::hmac::{self, Hmac, Key};
use rustls::crypto::tls13::HkdfUsingHmac;
use rustls::enums::ContentType;
use rustls::pki_types::FipsStatus;
use rustls::{ConnectionTrafficSecrets, Error, Tls13CipherSuite};

use ferritls_core::chacha20poly1305::ChaCha20Poly1305;
use ferritls_core::gcm::{Aes128Gcm, Aes256Gcm};

use ferritls_core::ccm::Aes128CcmAny;

/// 套件清单（顺序即偏好）。同时被 `tests/api.rs` 断言，防止清单与
/// 文档漂移。CCM_8 仅默认模式（批准模式清单见 `fips_tls13_suites`）。
pub const TLS13_SUITE_NAMES: &[&str] = &[
    "TLS_AES_128_GCM_SHA256",
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
    "TLS_AES_128_CCM_SHA256",
    "TLS_AES_128_CCM_8_SHA256",
];

// ---------------------------------------------------------------------------
// Hash 适配（SHA-256 / SHA-384）
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct Sha256Hash;

struct Sha256Ctx(ferritls_core::sha2::Sha256);

impl Context for Sha256Ctx {
    fn fork_finish(&self) -> Output {
        Output::new(&self.0.clone().finalize())
    }

    fn fork(&self) -> Box<dyn Context> {
        Box::new(Self(self.0.clone()))
    }

    fn finish(self: Box<Self>) -> Output {
        Output::new(&self.0.finalize())
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
}

impl Hash for Sha256Hash {
    fn start(&self) -> Box<dyn Context> {
        Box::new(Sha256Ctx(ferritls_core::sha2::Sha256::new()))
    }

    fn hash(&self, data: &[u8]) -> Output {
        Output::new(&ferritls_core::sha2::Sha256::one_shot(data))
    }

    fn output_len(&self) -> usize {
        32
    }

    fn algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::SHA256
    }
}

#[derive(Debug)]
struct Sha384Hash;

struct Sha384Ctx(ferritls_core::sha2::Sha384);

impl Context for Sha384Ctx {
    fn fork_finish(&self) -> Output {
        Output::new(&self.0.clone().finalize())
    }

    fn fork(&self) -> Box<dyn Context> {
        Box::new(Self(self.0.clone()))
    }

    fn finish(self: Box<Self>) -> Output {
        Output::new(&self.0.finalize())
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
}

impl Hash for Sha384Hash {
    fn start(&self) -> Box<dyn Context> {
        Box::new(Sha384Ctx(ferritls_core::sha2::Sha384::new()))
    }

    fn hash(&self, data: &[u8]) -> Output {
        Output::new(&ferritls_core::sha2::Sha384::one_shot(data))
    }

    fn output_len(&self) -> usize {
        48
    }

    fn algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::SHA384
    }
}

pub(crate) static SHA256_HASH: &dyn Hash = &Sha256Hash;
pub(crate) static SHA384_HASH: &dyn Hash = &Sha384Hash;

// ---------------------------------------------------------------------------
// Hmac 适配（rustls::crypto::hmac；供 HkdfUsingHmac 复用）
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub(crate) struct HmacSha256Impl;

#[derive(Debug)]
struct HmacSha256Key(Vec<u8>);

impl Key for HmacSha256Key {
    fn sign_concat(&self, first: &[u8], middle: &[&[u8]], last: &[u8]) -> hmac::Tag {
        let mut buf = Vec::with_capacity(first.len() + 16 * middle.len() + last.len());
        buf.extend_from_slice(first);
        for m in middle {
            buf.extend_from_slice(m);
        }
        buf.extend_from_slice(last);
        hmac::Tag::new(&ferritls_core::hmac::HmacSha256::one_shot(&self.0, &buf))
    }

    fn tag_len(&self) -> usize {
        32
    }
}

impl Hmac for HmacSha256Impl {
    fn with_key(&self, key: &[u8]) -> Box<dyn Key> {
        Box::new(HmacSha256Key(key.to_vec()))
    }

    fn hash_output_len(&self) -> usize {
        32
    }
}

#[derive(Debug)]
pub(crate) struct HmacSha384Impl;

#[derive(Debug)]
struct HmacSha384Key(Vec<u8>);

impl Key for HmacSha384Key {
    fn sign_concat(&self, first: &[u8], middle: &[&[u8]], last: &[u8]) -> hmac::Tag {
        let mut buf = Vec::with_capacity(first.len() + 16 * middle.len() + last.len());
        buf.extend_from_slice(first);
        for m in middle {
            buf.extend_from_slice(m);
        }
        buf.extend_from_slice(last);
        hmac::Tag::new(&ferritls_core::hmac::HmacSha384::one_shot(&self.0, &buf))
    }

    fn tag_len(&self) -> usize {
        48
    }
}

impl Hmac for HmacSha384Impl {
    fn with_key(&self, key: &[u8]) -> Box<dyn Key> {
        Box::new(HmacSha384Key(key.to_vec()))
    }

    fn hash_output_len(&self) -> usize {
        48
    }
}

pub(crate) static HMAC_SHA256_IMPL: HmacSha256Impl = HmacSha256Impl;
pub(crate) static HMAC_SHA384_IMPL: HmacSha384Impl = HmacSha384Impl;
static HKDF_USING_HMAC_SHA256: HkdfUsingHmac<'static> = HkdfUsingHmac(&HMAC_SHA256_IMPL);
static HKDF_USING_HMAC_SHA384: HkdfUsingHmac<'static> = HkdfUsingHmac(&HMAC_SHA384_IMPL);

pub(crate) static HKDF_SHA256_PROVIDER: &dyn rustls::crypto::tls13::Hkdf = &HKDF_USING_HMAC_SHA256;
pub(crate) static HKDF_SHA384_PROVIDER: &dyn rustls::crypto::tls13::Hkdf = &HKDF_USING_HMAC_SHA384;

// ---------------------------------------------------------------------------
// AEAD 适配：GCM / ChaCha20-Poly1305 / AES-CCM（记录层）
// ---------------------------------------------------------------------------

const TAG_LEN: usize = 16;

/// 从 `AeadKey` 提取定长密钥字节。
///
/// 生产路径中 rustls 经 `AeadKey::with_length(enc_key_len)` 构造
/// `used` 恰为套件密钥长度的键；测试代码只能用公开的
/// `From<[u8; 32]>`，故按前 `N` 字节截取（与 `with_length` 语义
/// 一致）。短于 `N` 仍是 provider 内部不变式破坏，显式 panic。
pub(crate) fn key_bytes<const N: usize>(key: &AeadKey) -> [u8; N] {
    let key = key.as_ref();
    assert!(key.len() >= N, "AeadKey shorter than the suite key length");
    let mut out = [0u8; N];
    out.copy_from_slice(&key[..N]);
    out
}

/// TLS 1.3 记录层需要的 AEAD 最小接口。
trait Aead: Send + Sync {
    fn seal(&self, nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error>;
    fn open(&self, nonce: &[u8; 12], aad: &[u8], ct_and_tag: &[u8]) -> Result<Vec<u8>, Error>;
    fn tag_len(&self) -> usize;
}

/// GCM 实例（按密钥长度选择 AES-128/256）。
pub(crate) enum GcmInstance {
    Aes128(Aes128Gcm),
    Aes256(Aes256Gcm),
}

impl GcmInstance {
    /// TLS 1.2 记录层需要的就地密封（返回 16 字节标签）。
    pub(crate) fn seal_in_place(&self, nonce: &[u8; 12], aad: &[u8], buf: &mut [u8]) -> [u8; 16] {
        match self {
            GcmInstance::Aes128(g) => g.seal_in_place(nonce, aad, buf),
            GcmInstance::Aes256(g) => g.seal_in_place(nonce, aad, buf),
        }
    }

    /// TLS 1.2 记录层需要的就地打开（先验后出）。
    pub(crate) fn open_in_place(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Error> {
        match self {
            GcmInstance::Aes128(g) => g.open_in_place(nonce, aad, buf, tag),
            GcmInstance::Aes256(g) => g.open_in_place(nonce, aad, buf, tag),
        }
        .map_err(|_| Error::DecryptError)
    }
}

impl Aead for GcmInstance {
    fn seal(&self, nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(match self {
            Self::Aes128(g) => g.seal(nonce, aad, plaintext),
            Self::Aes256(g) => g.seal(nonce, aad, plaintext),
        })
    }

    fn open(&self, nonce: &[u8; 12], aad: &[u8], ct_and_tag: &[u8]) -> Result<Vec<u8>, Error> {
        match self {
            Self::Aes128(g) => g.open(nonce, aad, ct_and_tag),
            Self::Aes256(g) => g.open(nonce, aad, ct_and_tag),
        }
        .map_err(|_| Error::DecryptError)
    }

    fn tag_len(&self) -> usize {
        TAG_LEN
    }
}

impl Aead for ChaCha20Poly1305 {
    fn seal(&self, nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(ChaCha20Poly1305::seal(self, nonce, aad, plaintext))
    }

    fn open(&self, nonce: &[u8; 12], aad: &[u8], ct_and_tag: &[u8]) -> Result<Vec<u8>, Error> {
        ChaCha20Poly1305::open(self, nonce, aad, ct_and_tag).map_err(|_| Error::DecryptError)
    }

    fn tag_len(&self) -> usize {
        TAG_LEN
    }
}

/// CCM 引擎按编译期 M 参数化；`Aes128CcmAny` 的 tag_len 是运行时值，
/// 适配层用 const 泛型重新固定，避免把 `M` 从公共 API 泄漏出去。
struct CcmAead<const M: usize>(Aes128CcmAny);

impl<const M: usize> Aead for CcmAead<M> {
    fn seal(&self, nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        self.0
            .seal(nonce, aad, plaintext)
            .map_err(|_| Error::EncryptError)
    }

    fn open(&self, nonce: &[u8; 12], aad: &[u8], ct_and_tag: &[u8]) -> Result<Vec<u8>, Error> {
        self.0
            .open(nonce, aad, ct_and_tag)
            .map_err(|_| Error::DecryptError)
    }

    fn tag_len(&self) -> usize {
        M
    }
}

pub(crate) fn gcm_of<const N: usize>(key: &AeadKey) -> GcmInstance {
    // 套件宏只以 16/32 实例化；编译期拦截未来错误的新增档位——
    // 此前的 else 分支会把任意 N≠32 静默按 AES-128 处理。
    const {
        assert!(
            N == 16 || N == 32,
            "GCM supports AES-128/256 key sizes only"
        );
    }
    if N == 32 {
        GcmInstance::Aes256(Aes256Gcm::new(&key_bytes::<32>(key)))
    } else {
        GcmInstance::Aes128(Aes128Gcm::new(&key_bytes::<16>(key)))
    }
}

fn ccm_engine<const M: usize>(key: &AeadKey) -> CcmAead<M> {
    // M 为编译期常量，构造必不失败
    CcmAead(Aes128CcmAny::new(&key_bytes::<16>(key), M).expect("fixed tag length"))
}

/// 0.24 的 `RecordEncrypter` + `RecordDecrypter` 共用同一个 AEAD 实例。
struct RecordCrypter<A> {
    aead: A,
    iv: Iv,
}

impl<A: Aead> RecordCrypter<A> {
    fn encrypt_record(
        &mut self,
        record: Record<OutboundPlain<'_>>,
        seq: u64,
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        let total_len = record.payload.len() + 1 + self.aead.tag_len();
        let total_len_u16 = u16::try_from(total_len).map_err(|_| Error::EncryptError)?;
        let typ = ContentType::ApplicationData;
        let header = encode_record_header(typ, record.version, total_len_u16);
        let base = out.len();
        out.reserve(header.len() + total_len);
        out.extend_from_slice(&header);

        let nonce: [u8; 12] = Nonce::new(&self.iv, seq).to_array()?;
        let aad = make_tls13_aad(typ, record.version.encode(), total_len);

        let start = out.len();
        record.payload.copy_to_vec(out);
        out.extend_from_slice(&record.typ.to_array());
        match self.aead.seal(&nonce, &aad, &out[start..]) {
            Ok(sealed) => {
                debug_assert_eq!(sealed.len(), total_len);
                out.truncate(start);
                out.extend_from_slice(&sealed);
                Ok(())
            }
            Err(e) => {
                out.truncate(base);
                Err(e)
            }
        }
    }

    fn decrypt_record<'a>(
        &mut self,
        mut record: Record<InboundOpaque<'a>>,
        seq: u64,
    ) -> Result<Record<&'a [u8]>, Error> {
        let payload = &mut record.payload;
        if payload.len() < self.aead.tag_len() {
            return Err(Error::DecryptError);
        }

        let nonce: [u8; 12] = Nonce::new(&self.iv, seq).to_array()?;
        let aad = make_tls13_aad(record.typ, record.version.version(), payload.len());
        let plain = self.aead.open(&nonce, &aad, &payload[..])?;
        let plain_len = plain.len();
        payload[..plain_len].copy_from_slice(&plain);
        payload.truncate(plain_len);
        record.into_tls13_unpadded_record()
    }
}

impl<A: Aead> RecordEncrypter for RecordCrypter<A> {
    fn encrypt(
        &mut self,
        record: Record<OutboundPlain<'_>>,
        seq: u64,
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        self.encrypt_record(record, seq, out)
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + self.aead.tag_len()
    }
}

impl<A: Aead> RecordDecrypter for RecordCrypter<A> {
    fn decrypt<'a>(
        &mut self,
        record: Record<InboundOpaque<'a>>,
        seq: u64,
    ) -> Result<Record<&'a [u8]>, Error> {
        self.decrypt_record(record, seq)
    }
}

macro_rules! gcm_aead {
    ($name:ident, $key_len:expr, $secret:ident, $doc:expr) => {
        #[doc = $doc]
        #[derive(Debug)]
        pub struct $name;

        impl Tls13AeadAlgorithm for $name {
            fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn RecordEncrypter> {
                Box::new(RecordCrypter {
                    aead: gcm_of::<$key_len>(&key),
                    iv,
                })
            }

            fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn RecordDecrypter> {
                Box::new(RecordCrypter {
                    aead: gcm_of::<$key_len>(&key),
                    iv,
                })
            }

            fn key_len(&self) -> usize {
                $key_len
            }

            fn extract_keys(
                &self,
                key: AeadKey,
                iv: Iv,
            ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
                Ok(ConnectionTrafficSecrets::$secret { key, iv })
            }

            fn fips(&self) -> FipsStatus {
                FipsStatus::Unvalidated
            }
        }
    };
}

gcm_aead!(Gcm128Aead, 16, Aes128Gcm, "AES-128-GCM AEAD 适配（批准）。");
gcm_aead!(Gcm256Aead, 32, Aes256Gcm, "AES-256-GCM AEAD 适配（批准）。");

// ---------------------------------------------------------------------------
// AEAD 适配：ChaCha20-Poly1305（非批准，仅默认模式）
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct Chacha20Poly1305Aead;

impl Tls13AeadAlgorithm for Chacha20Poly1305Aead {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn RecordEncrypter> {
        Box::new(RecordCrypter {
            aead: ChaCha20Poly1305::new(&key_bytes::<32>(&key)),
            iv,
        })
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn RecordDecrypter> {
        Box::new(RecordCrypter {
            aead: ChaCha20Poly1305::new(&key_bytes::<32>(&key)),
            iv,
        })
    }

    fn key_len(&self) -> usize {
        32
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv })
    }

    fn fips(&self) -> FipsStatus {
        FipsStatus::Unvalidated
    }
}

// ---------------------------------------------------------------------------
// AEAD 适配：AES-128-CCM（TLS 1.3 两档标签长度：M=16 / M=8，
// nonce 12 / L=3；标签长度为编译期常量、内核为 core 的运行时引擎）
// ---------------------------------------------------------------------------

/// CCM AEAD 适配（M=16，`TLS_AES_128_CCM_SHA256`，批准）。
#[derive(Debug)]
pub struct Ccm128Aead;

/// CCM AEAD 适配（M=8，`TLS_AES_128_CCM_8_SHA256`；8 字节标签不在
/// SP 800-52r2 TLS 批准套件面，仅默认模式装配）。
#[derive(Debug)]
pub struct Ccm8TlsAead;

macro_rules! ccm_aead_impl {
    ($name:ident, $tag_len:expr) => {
        impl Tls13AeadAlgorithm for $name {
            fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn RecordEncrypter> {
                Box::new(RecordCrypter {
                    aead: ccm_engine::<$tag_len>(&key),
                    iv,
                })
            }

            fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn RecordDecrypter> {
                Box::new(RecordCrypter {
                    aead: ccm_engine::<$tag_len>(&key),
                    iv,
                })
            }

            fn key_len(&self) -> usize {
                16
            }

            fn extract_keys(
                &self,
                _key: AeadKey,
                _iv: Iv,
            ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
                // ConnectionTrafficSecrets 无 CCM 变体：导出 traffic secrets
                // （key exporter / key log）对 CCM 套件不可用——与
                // AGENTS.md §4 记载一致。
                Err(UnsupportedOperationError)
            }

            fn fips(&self) -> FipsStatus {
                FipsStatus::Unvalidated
            }
        }
    };
}

ccm_aead_impl!(Ccm128Aead, 16);
ccm_aead_impl!(Ccm8TlsAead, 8);

// ---------------------------------------------------------------------------
// 套件静态表与装配
// ---------------------------------------------------------------------------

pub(crate) static GCM128_AEAD: Gcm128Aead = Gcm128Aead;
pub(crate) static GCM256_AEAD: Gcm256Aead = Gcm256Aead;
pub(crate) static CHACHA_AEAD: Chacha20Poly1305Aead = Chacha20Poly1305Aead;
static CCM128_AEAD: Ccm128Aead = Ccm128Aead;
static CCM8_AEAD: Ccm8TlsAead = Ccm8TlsAead;

pub(crate) static TLS13_AES_128_GCM_SHA256: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
        hash_provider: SHA256_HASH,
        // draft-irtf-aead-limits-08 §5.1.1（与 rustls ring provider 一致）
        confidentiality_limit: 1 << 24,
    },
    protocol_version: rustls::version::TLS13_VERSION,
    hkdf_provider: HKDF_SHA256_PROVIDER,
    aead_alg: &GCM128_AEAD,
    quic: Some(&crate::quic::QUIC_AES_128_GCM),
};

pub(crate) static TLS13_AES_256_GCM_SHA384: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_AES_256_GCM_SHA384,
        hash_provider: SHA384_HASH,
        confidentiality_limit: 1 << 24,
    },
    protocol_version: rustls::version::TLS13_VERSION,
    hkdf_provider: HKDF_SHA384_PROVIDER,
    aead_alg: &GCM256_AEAD,
    quic: Some(&crate::quic::QUIC_AES_256_GCM),
};

pub(crate) static TLS13_CHACHA20_POLY1305_SHA256: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        hash_provider: SHA256_HASH,
        // draft-irtf-aead-limits-08 §5.2.1
        confidentiality_limit: u64::MAX,
    },
    protocol_version: rustls::version::TLS13_VERSION,
    hkdf_provider: HKDF_SHA256_PROVIDER,
    aead_alg: &CHACHA_AEAD,
    quic: Some(&crate::quic::QUIC_CHACHA20_POLY1305),
};

static TLS13_AES_128_CCM_SHA256: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_AES_128_CCM_SHA256,
        hash_provider: SHA256_HASH,
        confidentiality_limit: 1 << 23,
    },
    protocol_version: rustls::version::TLS13_VERSION,
    hkdf_provider: HKDF_SHA256_PROVIDER,
    aead_alg: &CCM128_AEAD,
    // CCM 不参与 QUIC：RFC 9001 §5.1 以 AES-GCM 为强制基准（ring 同），
    // ConnectionTrafficSecrets 亦无 CCM 变体。
    quic: None,
};

static TLS13_AES_128_CCM_8_SHA256: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_AES_128_CCM_8_SHA256,
        hash_provider: SHA256_HASH,
        // 与 AES_128_CCM 同源（draft-irtf-aead-limits-08 §5.3）
        confidentiality_limit: 1 << 23,
    },
    protocol_version: rustls::version::TLS13_VERSION,
    hkdf_provider: HKDF_SHA256_PROVIDER,
    aead_alg: &CCM8_AEAD,
    // CCM（含 CCM_8）不参与 QUIC，理由同上。
    quic: None,
};

/// `TLS_AES_128_GCM_SHA256`（批准）。
pub fn tls13_aes_128_gcm_sha256() -> &'static Tls13CipherSuite {
    &TLS13_AES_128_GCM_SHA256
}

/// `TLS_AES_256_GCM_SHA384`（批准）。
pub fn tls13_aes_256_gcm_sha384() -> &'static Tls13CipherSuite {
    &TLS13_AES_256_GCM_SHA384
}

/// `TLS_CHACHA20_POLY1305_SHA256`（非批准，仅默认模式）。
pub fn tls13_chacha20_poly1305_sha256() -> &'static Tls13CipherSuite {
    &TLS13_CHACHA20_POLY1305_SHA256
}

/// `TLS_AES_128_CCM_SHA256`（批准，SP 800-52r2 面向受限环境）。
pub fn tls13_aes_128_ccm_sha256() -> &'static Tls13CipherSuite {
    &TLS13_AES_128_CCM_SHA256
}

/// `TLS_AES_128_CCM_8_SHA256`（非批准 TLS 套件面：8 字节标签不在
/// SP 800-52r2 批准清单，仅默认模式装配）。
pub fn tls13_aes_128_ccm_8_sha256() -> &'static Tls13CipherSuite {
    &TLS13_AES_128_CCM_8_SHA256
}

/// 默认模式全部套件（偏好序；0.24 `CryptoProvider` 的 TLS 1.3 列表）。
pub static ALL_TLS13_SUITES: &[&Tls13CipherSuite] = &[
    &TLS13_AES_128_GCM_SHA256,
    &TLS13_AES_256_GCM_SHA384,
    &TLS13_CHACHA20_POLY1305_SHA256,
    &TLS13_AES_128_CCM_SHA256,
    &TLS13_AES_128_CCM_8_SHA256,
];

/// 批准模式套件（无 ChaCha20-Poly1305）。
pub static FIPS_TLS13_SUITES: &[&Tls13CipherSuite] = &[
    &TLS13_AES_128_GCM_SHA256,
    &TLS13_AES_256_GCM_SHA384,
    &TLS13_AES_128_CCM_SHA256,
];

/// 默认模式全部套件（偏好序）。
pub fn all_tls13_suites() -> &'static [&'static Tls13CipherSuite] {
    ALL_TLS13_SUITES
}

/// 批准模式套件（无 ChaCha20-Poly1305）。
pub fn fips_tls13_suites() -> &'static [&'static Tls13CipherSuite] {
    FIPS_TLS13_SUITES
}

// ---------------------------------------------------------------------------
// 0.24 RecordEncrypter/RecordDecrypter 锚定：完整 wire record（含 5 字节
// 头）、inner content type、短记录/标签篡改、CES 套件 M=8/16。
// ---------------------------------------------------------------------------
#[cfg(test)]
mod record_layer_tests {
    use super::*;
    use rustls::crypto::cipher::{
        EncodableVersion, InboundOpaque, OutboundPlain, Record, Tls13AeadAlgorithm,
    };
    use rustls::enums::ProtocolVersion;

    fn check_suite(aead: &'static dyn Tls13AeadAlgorithm, key_len: usize, tag_len: usize) {
        let key = || {
            if key_len == 16 {
                AeadKey::from([0x11u8; 16])
            } else {
                AeadKey::from([0x11u8; 32])
            }
        };
        let mut enc = aead.encrypter(key(), Iv::from([0x42u8; 12]));
        let mut dec = aead.decrypter(key(), Iv::from([0x42u8; 12]));

        for (seq, payload_len) in [0usize, 1, 1350, 16384].into_iter().enumerate() {
            let payload = vec![0x5au8; payload_len];
            let mut wire = Vec::new();
            let record = Record::new(
                ContentType::ApplicationData,
                EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
                OutboundPlain::Single(&payload),
            );
            enc.encrypt(record, seq as u64, &mut wire)
                .expect("record encrypt");

            let total = payload.len() + 1 + tag_len;
            assert_eq!(wire.len(), 5 + total);
            assert_eq!(wire[0], u8::from(ContentType::ApplicationData));
            assert_eq!(&wire[1..3], &[0x03, 0x03]);
            assert_eq!(
                u16::from_be_bytes([wire[3], wire[4]]) as usize,
                total,
                "record header length = inner type + payload + tag"
            );
            assert_eq!(enc.encrypted_payload_len(payload.len()), total);

            let mut body = wire[5..].to_vec();
            let record = Record::new(
                ContentType::ApplicationData,
                EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
                InboundOpaque(&mut body),
            );
            let plain = dec.decrypt(record, seq as u64).expect("record decrypt");
            assert_eq!(plain.payload, payload.as_slice());
            assert_eq!(plain.typ, ContentType::ApplicationData);

            // 标签篡改
            let mut bad = wire.clone();
            let last = bad.len() - 1;
            bad[last] ^= 1;
            let mut body = bad[5..].to_vec();
            let record = Record::new(
                ContentType::ApplicationData,
                EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
                InboundOpaque(&mut body),
            );
            assert!(
                dec.decrypt(record, seq as u64).is_err(),
                "tampered tag must fail"
            );
        }

        // 短记录（少于 tag 长度）
        let mut short = vec![0u8; tag_len];
        let record = Record::new(
            ContentType::ApplicationData,
            EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
            InboundOpaque(&mut short[..tag_len - 1]),
        );
        assert!(dec.decrypt(record, 0).is_err(), "short record must fail");
    }

    #[test]
    fn record_roundtrip_and_tamper_all_suites() {
        check_suite(&GCM128_AEAD, 16, 16);
        check_suite(&GCM256_AEAD, 32, 16);
        check_suite(&CHACHA_AEAD, 32, 16);
        check_suite(&CCM128_AEAD, 16, 16);
        check_suite(&CCM8_AEAD, 16, 8);
    }
}

// ---------------------------------------------------------------------------
// extract_keys 锚定（key log / secrets 导出路径，AGENTS §4）：GCM/ChaCha
// 映射到对应 `ConnectionTrafficSecrets` 变体且密钥材料逐字节保真；CCM
// 无公开变体恒 Err（`ConnectionTrafficSecrets` 无 CCM 变体，QUIC 亦不
// 走此路径）。
// ---------------------------------------------------------------------------
#[cfg(test)]
mod extract_keys_tests {
    use super::*;
    use rustls::ConnectionTrafficSecrets;
    use rustls::crypto::cipher::Tls13AeadAlgorithm;

    // AeadKey 的公开构造（From<[u8; 32]>）恒 used = 32；extract_keys
    // 对 key/iv 是恒等透传（截取只发生在 encrypter/decrypter 的
    // key_bytes）。生产路径中 rustls 经 pub(crate) 的
    // `with_length(key_len)` 构造 AeadKey（GCM-128 used = 16），故
    // 导出物在真实使用中的形状即套件密钥长度——此处锚定的是「透传
    // 不改写」契约与变体/IV 映射。
    #[test]
    fn extract_keys_roundtrips_key_material() {
        let key32: [u8; 32] = core::array::from_fn(|i| i as u8);
        let iv12: [u8; 12] = core::array::from_fn(|i| 0xa0u8.wrapping_add(i as u8));

        let secrets = GCM128_AEAD
            .extract_keys(AeadKey::from(key32), Iv::from(iv12))
            .expect("gcm128 extract_keys");
        match secrets {
            ConnectionTrafficSecrets::Aes128Gcm { key, iv } => {
                assert_eq!(key.as_ref(), &key32, "extract_keys 恒等透传 AeadKey");
                assert_eq!(iv.as_ref(), &iv12);
            }
            _ => panic!("GCM-128 必须映射 Aes128Gcm 变体"),
        }

        let secrets = GCM256_AEAD
            .extract_keys(AeadKey::from(key32), Iv::from(iv12))
            .expect("gcm256 extract_keys");
        match secrets {
            ConnectionTrafficSecrets::Aes256Gcm { key, iv } => {
                assert_eq!(key.as_ref(), &key32);
                assert_eq!(iv.as_ref(), &iv12);
            }
            _ => panic!("GCM-256 必须映射 Aes256Gcm 变体"),
        }

        let secrets = CHACHA_AEAD
            .extract_keys(AeadKey::from(key32), Iv::from(iv12))
            .expect("chacha extract_keys");
        match secrets {
            ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => {
                assert_eq!(key.as_ref(), &key32);
                assert_eq!(iv.as_ref(), &iv12);
            }
            _ => panic!("ChaCha 必须映射 Chacha20Poly1305 变体"),
        }

        assert!(
            CCM128_AEAD
                .extract_keys(AeadKey::from(key32), Iv::from(iv12))
                .is_err(),
            "CCM 恒不支持 secrets 导出"
        );
        assert!(
            CCM8_AEAD
                .extract_keys(AeadKey::from(key32), Iv::from(iv12))
                .is_err(),
            "CCM_8 恒不支持 secrets 导出"
        );
    }
}

// ---------------------------------------------------------------------------
// Hash / Hmac 适配测试：HMAC 为私有适配类型（`HmacSha256Impl` 等），
// 只能在本模块内经 rustls trait 面（`Hmac::with_key` / `Key::
// sign_concat`）测试；KAT 为 RFC 4231 官方向量（Test Case 1/2，已与
// RFC 原文逐字节核对）。Hash 侧锚定 SHA-256/384("abc")（NIST FIPS
// 180-4 示例）与 Context fork/fork_finish 语义。
// ---------------------------------------------------------------------------
#[cfg(test)]
mod hmac_hash_tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        assert!(s.len().is_multiple_of(2));
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    /// RFC 4231 Test Case 1（key = 0x0b × 20，data = "Hi There"）与
    /// Test Case 2（key = "Jefe"，data = "what do ya want for
    /// nothing?"）的 HMAC-SHA-256/384 官方摘要。
    #[test]
    fn hmac_rfc4231_tc1_tc2_known_answers() {
        // TC1
        let key = [0x0bu8; 20];
        let data = b"Hi There".as_slice();
        let tag = HMAC_SHA256_IMPL.with_key(&key).sign_concat(&[], &[], data);
        assert_eq!(
            tag.as_ref(),
            &hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")[..],
            "RFC 4231 TC1 HMAC-SHA-256"
        );
        assert_eq!(tag.as_ref().len(), 32, "tag_len = 哈希输出长");

        let tag = HMAC_SHA384_IMPL.with_key(&key).sign_concat(&[], &[], data);
        assert_eq!(
            tag.as_ref(),
            &hex(
                "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59c\
                 faea9ea9076ede7f4af152e8b2fa9cb6"
            )[..],
            "RFC 4231 TC1 HMAC-SHA-384"
        );
        assert_eq!(tag.as_ref().len(), 48);

        // TC2
        let key = b"Jefe".as_slice();
        let data = b"what do ya want for nothing?".as_slice();
        let tag = HMAC_SHA256_IMPL.with_key(key).sign_concat(&[], &[], data);
        assert_eq!(
            tag.as_ref(),
            &hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")[..],
            "RFC 4231 TC2 HMAC-SHA-256"
        );
        let tag = HMAC_SHA384_IMPL.with_key(key).sign_concat(&[], &[], data);
        assert_eq!(
            tag.as_ref(),
            &hex(
                "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e\
                 8e2240ca5e69e2c78b3239ecfab21649"
            )[..],
            "RFC 4231 TC2 HMAC-SHA-384"
        );
    }

    /// `sign_concat` 的拼接契约：HMAC 的输入 = first ‖ middle... ‖
    /// last（HkdfUsingHmac 的 TLS 密钥调度依赖此语义），与 core
    /// `one_shot` 对显式拼接输入的结果一致。
    #[test]
    fn hmac_sign_concat_matches_explicit_concatenation() {
        let key = [0x0bu8; 20];
        let expected = ferritls_core::hmac::HmacSha256::one_shot(
            &key,
            b"tls13 outer prefixkey part-1key part-2",
        );
        let tag = HMAC_SHA256_IMPL.with_key(&key).sign_concat(
            b"tls13 outer prefix",
            &[b"key part-1", b"key part-2"],
            b"",
        );
        assert_eq!(tag.as_ref(), &expected[..]);

        let expected = ferritls_core::hmac::HmacSha384::one_shot(&key, b"firstmid-1mid-2last");
        let tag =
            HMAC_SHA384_IMPL
                .with_key(&key)
                .sign_concat(b"first", &[b"mid-1", b"mid-2"], b"last");
        assert_eq!(tag.as_ref(), &expected[..]);
    }

    /// `hash_output_len` 与各 Key 的 `tag_len` 契约。
    #[test]
    fn hmac_lengths() {
        assert_eq!(HMAC_SHA256_IMPL.hash_output_len(), 32);
        assert_eq!(HMAC_SHA384_IMPL.hash_output_len(), 48);
        assert_eq!(HMAC_SHA256_IMPL.with_key(&[0u8; 1]).tag_len(), 32);
        assert_eq!(HMAC_SHA384_IMPL.with_key(&[0u8; 1]).tag_len(), 48);
    }

    /// SHA-256/384("abc") 官方值（NIST FIPS 180-4 示例，与 openssl
    /// `dgst` 交叉核对）+ Context 增量/fork/fork_finish 语义：
    /// 增量 = 一次性；fork 快照独立；fork_finish 不消费原上下文。
    #[test]
    fn hash_context_fork_and_incremental_match_one_shot() {
        let abc256 = hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        let abc384 = hex(
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed\
             8086072ba1e7cc2358baeca134c825a7",
        );

        // 一次性 == 官方值
        assert_eq!(SHA256_HASH.hash(b"abc").as_ref(), &abc256[..]);
        assert_eq!(SHA384_HASH.hash(b"abc").as_ref(), &abc384[..]);

        // 增量 == 一次性（跨 update 边界切分）
        for (hash, expected) in [(&SHA256_HASH, &abc256[..]), (&SHA384_HASH, &abc384[..])] {
            let mut ctx = hash.start();
            ctx.update(b"ab");
            ctx.update(b"c");
            assert_eq!(ctx.finish().as_ref(), expected, "增量 == 一次性");

            // fork：中途快照独立推进
            let mut ctx = hash.start();
            ctx.update(b"a");
            let mut forked = ctx.fork();
            ctx.update(b"bc");
            assert_eq!(ctx.finish().as_ref(), expected);
            forked.update(b"b");
            assert_eq!(
                forked.finish().as_ref(),
                hash.hash(b"ab").as_ref(),
                "fork 快照止于快照点输入"
            );

            // fork_finish：快照终止且不影响原上下文
            let mut ctx = hash.start();
            ctx.update(b"abc");
            assert_eq!(ctx.fork_finish().as_ref(), expected);
            ctx.update(b"extra");
            assert_eq!(
                ctx.finish().as_ref(),
                hash.hash(b"abcextra").as_ref(),
                "fork_finish 后原上下文仍可继续 update"
            );
        }
    }

    /// `output_len` / `algorithm()` 契约（rustls 套件装配依赖）。
    #[test]
    fn hash_output_len_and_algorithm() {
        assert_eq!(SHA256_HASH.output_len(), 32);
        assert_eq!(SHA256_HASH.algorithm(), HashAlgorithm::SHA256);
        assert_eq!(SHA384_HASH.output_len(), 48);
        assert_eq!(SHA384_HASH.algorithm(), HashAlgorithm::SHA384);
    }
}
