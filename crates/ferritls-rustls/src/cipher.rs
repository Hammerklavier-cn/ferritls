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

use rustls::crypto::CipherSuiteCommon;
use rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, MessageDecrypter, MessageEncrypter,
    Nonce, PrefixedPayload, Tls13AeadAlgorithm, UnsupportedOperationError, make_tls13_aad,
};
use rustls::crypto::hash::{Context, Hash, HashAlgorithm, Output};
use rustls::crypto::hmac::{self, Hmac, Key};
use rustls::crypto::tls13::HkdfUsingHmac;
use rustls::{
    ConnectionTrafficSecrets, ContentType, Error, ProtocolVersion, SupportedCipherSuite,
    Tls13CipherSuite,
};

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
// AEAD 适配：GCM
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

/// GCM 实例（按密钥长度选择 AES-128/256）。
pub(crate) enum GcmInstance {
    Aes128(Aes128Gcm),
    Aes256(Aes256Gcm),
}

impl GcmInstance {
    pub(crate) fn seal_in_place(&self, nonce: &Nonce, aad: &[u8], buf: &mut [u8]) -> [u8; 16] {
        match self {
            GcmInstance::Aes128(g) => g.seal_in_place(&nonce.0, aad, buf),
            GcmInstance::Aes256(g) => g.seal_in_place(&nonce.0, aad, buf),
        }
    }

    pub(crate) fn open_in_place(
        &self,
        nonce: &Nonce,
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Error> {
        match self {
            GcmInstance::Aes128(g) => g.open_in_place(&nonce.0, aad, buf, tag),
            GcmInstance::Aes256(g) => g.open_in_place(&nonce.0, aad, buf, tag),
        }
        .map_err(|_| Error::DecryptError)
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

struct GcmEncrypter<const N: usize> {
    gcm: GcmInstance,
    iv: Iv,
    _n: std::marker::PhantomData<[u8; N]>,
}

struct GcmDecrypter<const N: usize> {
    gcm: GcmInstance,
    iv: Iv,
    _n: std::marker::PhantomData<[u8; N]>,
}

impl<const N: usize> MessageEncrypter for GcmEncrypter<N> {
    fn encrypt(
        &mut self,
        msg: rustls::crypto::cipher::OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<rustls::crypto::cipher::OutboundOpaqueMessage, Error> {
        let total_len = self.encrypted_payload_len(msg.payload.len());
        let nonce = Nonce::new(&self.iv, seq);
        let aad = make_tls13_aad(total_len);

        // 内层明文 = payload || content type（1 B）：一次拷入记录
        // 缓冲后就地密封，标签追加在末尾（零中间 Vec）。
        let mut payload = PrefixedPayload::with_capacity(total_len);
        payload.extend_from_chunks(&msg.payload);
        payload.extend_from_slice(&msg.typ.to_array());
        let tag = self.gcm.seal_in_place(&nonce, &aad, payload.as_mut());
        payload.extend_from_slice(&tag);
        Ok(rustls::crypto::cipher::OutboundOpaqueMessage::new(
            ContentType::ApplicationData,
            // RFC 8446 §5.1：TLS 1.3 应用数据记录沿用 legacy 版本 0x0303
            ProtocolVersion::TLSv1_2,
            payload,
        ))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + TAG_LEN
    }
}

impl<const N: usize> MessageDecrypter for GcmDecrypter<N> {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let payload = &mut msg.payload;
        if payload.len() < TAG_LEN + 1 {
            return Err(Error::DecryptError);
        }
        let nonce = Nonce::new(&self.iv, seq);
        let aad = make_tls13_aad(payload.len());
        let plain_len = payload.len() - TAG_LEN;
        let (ct, tag) = payload.split_at_mut(plain_len);
        self.gcm.open_in_place(&nonce, &aad, ct, tag)?;
        payload.truncate(plain_len);
        msg.into_tls13_unpadded_message()
    }
}

macro_rules! gcm_aead {
    ($name:ident, $key_len:expr, $secret:ident, $doc:expr) => {
        #[doc = $doc]
        #[derive(Debug)]
        pub struct $name;

        impl Tls13AeadAlgorithm for $name {
            fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
                Box::new(GcmEncrypter::<$key_len> {
                    gcm: gcm_of::<$key_len>(&key),
                    iv,
                    _n: std::marker::PhantomData,
                })
            }

            fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
                Box::new(GcmDecrypter::<$key_len> {
                    gcm: gcm_of::<$key_len>(&key),
                    iv,
                    _n: std::marker::PhantomData,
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

struct ChachaEncrypter {
    aead: ChaCha20Poly1305,
    iv: Iv,
}

struct ChachaDecrypter {
    aead: ChaCha20Poly1305,
    iv: Iv,
}

impl MessageEncrypter for ChachaEncrypter {
    fn encrypt(
        &mut self,
        msg: rustls::crypto::cipher::OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<rustls::crypto::cipher::OutboundOpaqueMessage, Error> {
        let total_len = self.encrypted_payload_len(msg.payload.len());
        let nonce = Nonce::new(&self.iv, seq);
        let aad = make_tls13_aad(total_len);

        let mut payload = PrefixedPayload::with_capacity(total_len);
        payload.extend_from_chunks(&msg.payload);
        payload.extend_from_slice(&msg.typ.to_array());
        let tag = self.aead.seal_in_place(&nonce.0, &aad, payload.as_mut());
        payload.extend_from_slice(&tag);
        Ok(rustls::crypto::cipher::OutboundOpaqueMessage::new(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            payload,
        ))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + TAG_LEN
    }
}

impl MessageDecrypter for ChachaDecrypter {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let payload = &mut msg.payload;
        if payload.len() < TAG_LEN + 1 {
            return Err(Error::DecryptError);
        }
        let nonce = Nonce::new(&self.iv, seq);
        let aad = make_tls13_aad(payload.len());
        let plain_len = payload.len() - TAG_LEN;
        let (ct, tag) = payload.split_at_mut(plain_len);
        self.aead
            .open_in_place(&nonce.0, &aad, ct, tag)
            .map_err(|_| Error::DecryptError)?;
        payload.truncate(plain_len);
        msg.into_tls13_unpadded_message()
    }
}

impl Tls13AeadAlgorithm for Chacha20Poly1305Aead {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        Box::new(ChachaEncrypter {
            aead: ChaCha20Poly1305::new(&key_bytes::<32>(&key)),
            iv,
        })
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        Box::new(ChachaDecrypter {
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

fn ccm_engine<const M: usize>(key: &AeadKey) -> Aes128CcmAny {
    // M 为编译期常量，构造必不失败
    Aes128CcmAny::new(&key_bytes::<16>(key), M).expect("fixed tag length")
}

struct CcmEncrypter<const M: usize> {
    ccm: Aes128CcmAny,
    iv: Iv,
}

struct CcmDecrypter<const M: usize> {
    ccm: Aes128CcmAny,
    iv: Iv,
}

impl<const M: usize> MessageEncrypter for CcmEncrypter<M> {
    fn encrypt(
        &mut self,
        msg: rustls::crypto::cipher::OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<rustls::crypto::cipher::OutboundOpaqueMessage, Error> {
        let total_len = self.encrypted_payload_len(msg.payload.len());
        let nonce = Nonce::new(&self.iv, seq);
        let aad = make_tls13_aad(total_len);

        let mut payload = PrefixedPayload::with_capacity(total_len);
        payload.extend_from_chunks(&msg.payload);
        payload.extend_from_slice(&msg.typ.to_array());
        let mut tag = [0u8; M];
        self.ccm
            .seal_in_place(&nonce.0, &aad, payload.as_mut(), &mut tag)
            .map_err(|_| Error::EncryptError)?;
        payload.extend_from_slice(&tag);
        Ok(rustls::crypto::cipher::OutboundOpaqueMessage::new(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            payload,
        ))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + M
    }
}

impl<const M: usize> MessageDecrypter for CcmDecrypter<M> {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let payload = &mut msg.payload;
        if payload.len() < M + 1 {
            return Err(Error::DecryptError);
        }
        let nonce = Nonce::new(&self.iv, seq);
        let aad = make_tls13_aad(payload.len());
        let plain_len = payload.len() - M;
        let (ct, tag) = payload.split_at_mut(plain_len);
        self.ccm
            .open_in_place(&nonce.0, &aad, ct, tag)
            .map_err(|_| Error::DecryptError)?;
        payload.truncate(plain_len);
        msg.into_tls13_unpadded_message()
    }
}

/// 两档标签长度的 `Tls13AeadAlgorithm` 完全同构，仅 M 常量不同。
macro_rules! ccm_aead_impl {
    ($name:ident, $tag_len:expr) => {
        impl Tls13AeadAlgorithm for $name {
            fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
                Box::new(CcmEncrypter::<$tag_len> {
                    ccm: ccm_engine::<$tag_len>(&key),
                    iv,
                })
            }

            fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
                Box::new(CcmDecrypter::<$tag_len> {
                    ccm: ccm_engine::<$tag_len>(&key),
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
                // ConnectionTrafficSecrets 无 CCM 变体：导出 traffic secrets（key
                // exporter / key log）对 CCM 套件不可用——与 AGENTS.md §4 记载一致
                Err(UnsupportedOperationError)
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
        suite: rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
        hash_provider: SHA256_HASH,
        // draft-irtf-aead-limits-08 §5.1.1（与 rustls ring provider 一致）
        confidentiality_limit: 1 << 24,
    },
    hkdf_provider: HKDF_SHA256_PROVIDER,
    aead_alg: &GCM128_AEAD,
    quic: Some(&crate::quic::QUIC_AES_128_GCM),
};

pub(crate) static TLS13_AES_256_GCM_SHA384: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
        hash_provider: SHA384_HASH,
        confidentiality_limit: 1 << 24,
    },
    hkdf_provider: HKDF_SHA384_PROVIDER,
    aead_alg: &GCM256_AEAD,
    quic: Some(&crate::quic::QUIC_AES_256_GCM),
};

pub(crate) static TLS13_CHACHA20_POLY1305_SHA256: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        hash_provider: SHA256_HASH,
        // draft-irtf-aead-limits-08 §5.2.1
        confidentiality_limit: u64::MAX,
    },
    hkdf_provider: HKDF_SHA256_PROVIDER,
    aead_alg: &CHACHA_AEAD,
    quic: Some(&crate::quic::QUIC_CHACHA20_POLY1305),
};

static TLS13_AES_128_CCM_SHA256: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: rustls::CipherSuite::TLS13_AES_128_CCM_SHA256,
        hash_provider: SHA256_HASH,
        confidentiality_limit: 1 << 23,
    },
    hkdf_provider: HKDF_SHA256_PROVIDER,
    aead_alg: &CCM128_AEAD,
    // CCM 不参与 QUIC：RFC 9001 §5.1 以 AES-GCM 为强制基准（ring 同），
    // ConnectionTrafficSecrets 亦无 CCM 变体。
    quic: None,
};

static TLS13_AES_128_CCM_8_SHA256: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: rustls::CipherSuite::TLS13_AES_128_CCM_8_SHA256,
        hash_provider: SHA256_HASH,
        // 与 AES_128_CCM 同源（draft-irtf-aead-limits-08 §5.3）
        confidentiality_limit: 1 << 23,
    },
    hkdf_provider: HKDF_SHA256_PROVIDER,
    aead_alg: &CCM8_AEAD,
    // CCM（含 CCM_8）不参与 QUIC，理由同上。
    quic: None,
};

/// `TLS_AES_128_GCM_SHA256`（批准）。
pub fn tls13_aes_128_gcm_sha256() -> SupportedCipherSuite {
    SupportedCipherSuite::Tls13(&TLS13_AES_128_GCM_SHA256)
}

/// `TLS_AES_256_GCM_SHA384`（批准）。
pub fn tls13_aes_256_gcm_sha384() -> SupportedCipherSuite {
    SupportedCipherSuite::Tls13(&TLS13_AES_256_GCM_SHA384)
}

/// `TLS_CHACHA20_POLY1305_SHA256`（非批准，仅默认模式）。
pub fn tls13_chacha20_poly1305_sha256() -> SupportedCipherSuite {
    SupportedCipherSuite::Tls13(&TLS13_CHACHA20_POLY1305_SHA256)
}

/// `TLS_AES_128_CCM_SHA256`（批准，SP 800-52r2 面向受限环境）。
pub fn tls13_aes_128_ccm_sha256() -> SupportedCipherSuite {
    SupportedCipherSuite::Tls13(&TLS13_AES_128_CCM_SHA256)
}

/// `TLS_AES_128_CCM_8_SHA256`（非批准 TLS 套件面：8 字节标签不在
/// SP 800-52r2 批准清单，仅默认模式装配）。
pub fn tls13_aes_128_ccm_8_sha256() -> SupportedCipherSuite {
    SupportedCipherSuite::Tls13(&TLS13_AES_128_CCM_8_SHA256)
}

/// 默认模式全部套件（偏好序）。
pub fn all_tls13_suites() -> Vec<SupportedCipherSuite> {
    vec![
        tls13_aes_128_gcm_sha256(),
        tls13_aes_256_gcm_sha384(),
        tls13_chacha20_poly1305_sha256(),
        tls13_aes_128_ccm_sha256(),
        tls13_aes_128_ccm_8_sha256(),
    ]
}

/// 批准模式套件（无 ChaCha20-Poly1305）。
pub fn fips_tls13_suites() -> Vec<SupportedCipherSuite> {
    vec![
        tls13_aes_128_gcm_sha256(),
        tls13_aes_256_gcm_sha384(),
        tls13_aes_128_ccm_sha256(),
    ]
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
        use rustls::crypto::hash::HashAlgorithm;
        assert_eq!(SHA256_HASH.output_len(), 32);
        assert_eq!(SHA256_HASH.algorithm(), HashAlgorithm::SHA256);
        assert_eq!(SHA384_HASH.output_len(), 48);
        assert_eq!(SHA384_HASH.algorithm(), HashAlgorithm::SHA384);
    }
}
