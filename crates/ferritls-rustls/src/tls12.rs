//! TLS 1.2 密码套件适配（M8.6；rustls 0.24 Record* 层）。
//!
//! 由 `tls12` cargo feature 门控（本 crate 自带门控；rustls 0.24 不再
//! 提供 `tls12` cargo feature）。PRF 复用 rustls 内建
//! [`rustls::crypto::tls12::PrfUsingHmac`]，包装 crate 已有的
//! HMAC-SHA256/384 适配；EMS（RFC 7627）、重协商、key block 派生与
//! 会话恢复全部留在 rustls 内部，本模块只供 PRF 与 AEAD。
//!
//! 套件面（10，全部 ECDHE + AEAD）：
//!
//! - GCM×4：`TLS_ECDHE_RSA/ECDSA_WITH_AES_128_GCM_SHA256`、
//!   `..._WITH_AES_256_GCM_SHA384`；
//! - ChaCha×2（RFC 7905，仅默认模式）：
//!   `TLS_ECDHE_RSA/ECDSA_WITH_CHACHA20_POLY1305_SHA256`；
//! - CCM×4（RFC 6655/7251，仅 ECDSA）：
//!   `TLS_ECDHE_ECDSA_WITH_AES_128/256_CCM` 与 `..._CCM_8`
//!   （CCM_8 仅默认模式）。
//!
//! 记录层格式（RFC 5246 §6.2.3.3）：GCM/CCM 的 nonce = key-block
//! salt(4) ‖ explicit(8，随记录携带)；ChaCha 的 nonce = 12 字节
//! key-block IV ⊕ 序号。AAD = seq(8) ‖ type(1) ‖ version(2) ‖
//! plaintext_len(2)；记录保留原始 type/version（不同于 TLS 1.3 的
//! 内层 content type 封装）。解密路径先验证后返回明文。
//!
//! `fips()` 认证（阶段 C）落地前恒为 `FipsStatus::Unvalidated`
//! （AGENTS.md 规则 3）。

use rustls::crypto::CipherSuiteCommon;
use rustls::crypto::cipher::{
    AeadKey, InboundOpaque, Iv, KeyBlockShape, Nonce, OutboundPlain, Record, RecordDecrypter,
    RecordEncrypter, Tls12AeadAlgorithm, UnsupportedOperationError, encode_record_header,
    make_tls12_aad,
};
use rustls::crypto::kx::KeyExchangeAlgorithm;
use rustls::crypto::tls12::PrfUsingHmac;
use rustls::crypto::{CipherSuite, SignatureScheme};
use rustls::pki_types::FipsStatus;
use rustls::version::TLS12_VERSION;
use rustls::{ConnectionTrafficSecrets, Error, Tls12CipherSuite};

use ferritls_core::ccm::{Aes128CcmAny, Aes256CcmAny};
use ferritls_core::chacha20poly1305::ChaCha20Poly1305;

use crate::cipher::{
    GcmInstance, HMAC_SHA256_IMPL, HMAC_SHA384_IMPL, SHA256_HASH, SHA384_HASH, gcm_of, key_bytes,
};

/// RFC 5246 §6.2.1 的明文分片上限（rustls 的同名常量是 `pub(crate)`，
/// 外部 provider 按协议常量使用）。
const MAX_FRAGMENT_LEN: usize = 16_384;

/// GCM/CCM 记录携带的 explicit nonce 长度（RFC 5288 §3 / RFC 6655 §3）。
const EXPLICIT_NONCE_LEN: usize = 8;
/// GCM/CCM 的 key-block salt（fixed IV）长度。
const GCM_SALT_LEN: usize = 4;
/// GCM 标签长度（RFC 5288）。
const GCM_TAG_LEN: usize = 16;
/// ChaCha20-Poly1305 标签长度（RFC 7905）。
const CHACHA_TAG_LEN: usize = 16;

// ---------------------------------------------------------------------------
// PRF（复用 rustls PrfUsingHmac + 本 crate 的 HMAC 适配）
// ---------------------------------------------------------------------------

static PRF_SHA256: PrfUsingHmac<'static> = PrfUsingHmac(&HMAC_SHA256_IMPL);
static PRF_SHA384: PrfUsingHmac<'static> = PrfUsingHmac(&HMAC_SHA384_IMPL);

// ---------------------------------------------------------------------------
// AEAD 核心抽象：GCM 与 CCM 共用 explicit-nonce 记录形态
// ---------------------------------------------------------------------------

/// 记录层 AEAD 的最小接口（nonce 已是最终 12 字节值；就地形态，
/// 标签经 `tag_out`/`tag` 切片传递以兼容 CCM 的运行时 M）。
trait AeadCore: Send + Sync {
    fn seal_in_place(&self, nonce: &[u8; 12], aad: &[u8], buf: &mut [u8], tag_out: &mut [u8]);
    fn open_in_place(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Error>;
}

impl AeadCore for GcmInstance {
    fn seal_in_place(&self, nonce: &[u8; 12], aad: &[u8], buf: &mut [u8], tag_out: &mut [u8]) {
        let tag = GcmInstance::seal_in_place(self, nonce, aad, buf);
        tag_out.copy_from_slice(&tag);
    }

    fn open_in_place(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Error> {
        GcmInstance::open_in_place(self, nonce, aad, buf, tag)
    }
}

/// CCM 实例（按密钥长度选择 AES-128/256；M 由 TLS 套件固定）。
enum CcmInstance {
    Aes128(Aes128CcmAny),
    Aes256(Aes256CcmAny),
}

impl AeadCore for CcmInstance {
    fn seal_in_place(&self, nonce: &[u8; 12], aad: &[u8], buf: &mut [u8], tag_out: &mut [u8]) {
        // nonce 恒 12 字节、tag_out 长度恒为套件固定的 M——参数校验
        // 必过（构造期不变式，同 ccm_of 的 expect 论证）。
        match self {
            Self::Aes128(ccm) => ccm.seal_in_place(nonce, aad, buf, tag_out),
            Self::Aes256(ccm) => ccm.seal_in_place(nonce, aad, buf, tag_out),
        }
        .expect("fixed TLS nonce/tag parameters");
    }

    fn open_in_place(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Error> {
        match self {
            Self::Aes128(ccm) => ccm.open_in_place(nonce, aad, buf, tag),
            Self::Aes256(ccm) => ccm.open_in_place(nonce, aad, buf, tag),
        }
        .map_err(|_| Error::DecryptError)
    }
}

fn ccm_of<const KEY: usize, const M: usize>(key: &AeadKey) -> CcmInstance {
    const {
        assert!(KEY == 16 || KEY == 32, "CCM supports AES-128/256 only");
        assert!(M == 8 || M == 16, "TLS CCM uses M=8/16 only");
    }
    if KEY == 16 {
        // M 为编译期常量，构造必不失败
        CcmInstance::Aes128(Aes128CcmAny::new(&key_bytes::<16>(key), M).expect("fixed tag length"))
    } else {
        CcmInstance::Aes256(Aes256CcmAny::new(&key_bytes::<32>(key), M).expect("fixed tag length"))
    }
}

// ---------------------------------------------------------------------------
// 记录层：GCM/CCM 形态（4B salt + 8B explicit nonce）
// ---------------------------------------------------------------------------

struct EivEncrypter<A, const TAG: usize> {
    aead: A,
    iv: Iv,
}

struct EivDecrypter<A, const TAG: usize> {
    aead: A,
    salt: [u8; GCM_SALT_LEN],
}

impl<A: AeadCore, const TAG: usize> RecordEncrypter for EivEncrypter<A, TAG> {
    fn encrypt(
        &mut self,
        record: Record<OutboundPlain<'_>>,
        seq: u64,
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        let total_len = self.encrypted_payload_len(record.payload.len());
        let header = encode_record_header(record.typ, record.version, total_len as u16);
        out.reserve(header.len() + total_len);
        out.extend_from_slice(&header);

        let nonce: [u8; 12] = Nonce::new(&self.iv, seq).to_array()?;
        let aad = make_tls12_aad(
            seq,
            record.typ,
            record.version.encode(),
            record.payload.len(),
        );

        // 记录 = explicit nonce(8) || 密文 || 标签：明文一次拷入记录
        // 缓冲（rustls 出站 API 是借用切片，此拷贝不可免），就地密封。
        out.extend_from_slice(&nonce[GCM_SALT_LEN..]);
        let start = out.len();
        record.payload.copy_to_vec(out);
        let mut tag = [0u8; TAG];
        self.aead
            .seal_in_place(&nonce, &aad, &mut out[start..], &mut tag);
        out.extend_from_slice(&tag);
        Ok(())
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + EXPLICIT_NONCE_LEN + TAG
    }
}

impl<A: AeadCore, const TAG: usize> RecordDecrypter for EivDecrypter<A, TAG> {
    fn decrypt<'a>(
        &mut self,
        mut record: Record<InboundOpaque<'a>>,
        seq: u64,
    ) -> Result<Record<&'a [u8]>, Error> {
        if record.payload.len() < EXPLICIT_NONCE_LEN + TAG {
            return Err(Error::DecryptError);
        }

        // 记录携带的 explicit nonce 已是 (key-block extra ⊕ seq)。0.24
        // 的 `Nonce` 只经 `Nonce::new(iv, seq)` 构造（内部再异或 seq），
        // 故先把 explicit 与 seq 预异或：结果恰为 salt‖explicit。
        let seq_bytes = seq.to_be_bytes();
        let mut iv_bytes = [0u8; 12];
        iv_bytes[..GCM_SALT_LEN].copy_from_slice(&self.salt);
        for (i, b) in record.payload[..EXPLICIT_NONCE_LEN].iter().enumerate() {
            iv_bytes[GCM_SALT_LEN + i] = b ^ seq_bytes[i];
        }
        let nonce: [u8; 12] =
            Nonce::new(&Iv::new(&iv_bytes).expect("12-byte IV"), seq).to_array()?;

        let plain_len = record.payload.len() - EXPLICIT_NONCE_LEN - TAG;
        let aad = make_tls12_aad(seq, record.typ, record.version.version(), plain_len);
        {
            let payload: &mut [u8] = &mut record.payload;
            let (_explicit, rest) = payload.split_at_mut(EXPLICIT_NONCE_LEN);
            let (ct, tag) = rest.split_at_mut(plain_len);
            self.aead.open_in_place(&nonce, &aad, ct, tag)?;
        }
        if plain_len > MAX_FRAGMENT_LEN {
            return Err(Error::PeerSentOversizedRecord);
        }

        // 明文留在 explicit nonce 之后的原位——以范围切片返回，
        // 零回拷（rustls 解帧器按切片消费；aws-lc-rs provider 同款）。
        Ok(record.into_plain_record_range(EXPLICIT_NONCE_LEN..EXPLICIT_NONCE_LEN + plain_len))
    }
}

// ---------------------------------------------------------------------------
// 记录层：ChaCha20-Poly1305 形态（12B IV ⊕ seq，无 explicit nonce）
// ---------------------------------------------------------------------------

struct ChaChaEncrypter {
    aead: ChaCha20Poly1305,
    iv: Iv,
}

struct ChaChaDecrypter {
    aead: ChaCha20Poly1305,
    iv: Iv,
}

impl RecordEncrypter for ChaChaEncrypter {
    fn encrypt(
        &mut self,
        record: Record<OutboundPlain<'_>>,
        seq: u64,
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        let total_len = self.encrypted_payload_len(record.payload.len());
        let header = encode_record_header(record.typ, record.version, total_len as u16);
        out.reserve(header.len() + total_len);
        out.extend_from_slice(&header);

        let nonce: [u8; 12] = Nonce::new(&self.iv, seq).to_array()?;
        let aad = make_tls12_aad(
            seq,
            record.typ,
            record.version.encode(),
            record.payload.len(),
        );

        let start = out.len();
        record.payload.copy_to_vec(out);
        let tag = self.aead.seal_in_place(&nonce, &aad, &mut out[start..]);
        out.extend_from_slice(&tag);
        Ok(())
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + CHACHA_TAG_LEN
    }
}

impl RecordDecrypter for ChaChaDecrypter {
    fn decrypt<'a>(
        &mut self,
        mut record: Record<InboundOpaque<'a>>,
        seq: u64,
    ) -> Result<Record<&'a [u8]>, Error> {
        if record.payload.len() < CHACHA_TAG_LEN {
            return Err(Error::DecryptError);
        }
        let nonce: [u8; 12] = Nonce::new(&self.iv, seq).to_array()?;
        let plain_len = record.payload.len() - CHACHA_TAG_LEN;
        let aad = make_tls12_aad(seq, record.typ, record.version.version(), plain_len);
        {
            let payload: &mut [u8] = &mut record.payload;
            let (ct, tag) = payload.split_at_mut(plain_len);
            self.aead
                .open_in_place(&nonce, &aad, ct, tag)
                .map_err(|_| Error::DecryptError)?;
        }
        if plain_len > MAX_FRAGMENT_LEN {
            return Err(Error::PeerSentOversizedRecord);
        }

        Ok(record.into_plain_record_range(0..plain_len))
    }
}

// ---------------------------------------------------------------------------
// Tls12AeadAlgorithm 实现
// ---------------------------------------------------------------------------

struct Tls12Gcm<const N: usize>;

impl<const N: usize> Tls12AeadAlgorithm for Tls12Gcm<N> {
    fn encrypter(&self, key: AeadKey, iv: &[u8], extra: &[u8]) -> Box<dyn RecordEncrypter> {
        debug_assert_eq!(iv.len(), GCM_SALT_LEN);
        debug_assert_eq!(extra.len(), EXPLICIT_NONCE_LEN);
        Box::new(EivEncrypter::<_, GCM_TAG_LEN> {
            aead: gcm_of::<N>(&key),
            iv: gcm_iv(iv, extra),
        })
    }

    fn decrypter(&self, key: AeadKey, iv: &[u8]) -> Box<dyn RecordDecrypter> {
        debug_assert_eq!(iv.len(), GCM_SALT_LEN);
        let mut salt = [0u8; GCM_SALT_LEN];
        salt.copy_from_slice(iv);
        Box::new(EivDecrypter::<_, GCM_TAG_LEN> {
            aead: gcm_of::<N>(&key),
            salt,
        })
    }

    fn key_block_shape(&self) -> KeyBlockShape {
        KeyBlockShape {
            enc_key_len: N,
            fixed_iv_len: GCM_SALT_LEN,
            explicit_nonce_len: EXPLICIT_NONCE_LEN,
        }
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: &[u8],
        explicit: &[u8],
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        let iv = gcm_iv(iv, explicit);
        Ok(match N {
            16 => ConnectionTrafficSecrets::Aes128Gcm { key, iv },
            32 => ConnectionTrafficSecrets::Aes256Gcm { key, iv },
            _ => unreachable!("gcm_of constrains N to 16/32"),
        })
    }

    fn fips(&self) -> FipsStatus {
        // 认证（阶段 C）落地前恒 Unvalidated（AGENTS.md 规则 3）。
        FipsStatus::Unvalidated
    }
}

struct Tls12ChaCha;

impl Tls12AeadAlgorithm for Tls12ChaCha {
    fn encrypter(&self, key: AeadKey, iv: &[u8], _extra: &[u8]) -> Box<dyn RecordEncrypter> {
        debug_assert_eq!(iv.len(), 12);
        Box::new(ChaChaEncrypter {
            aead: ChaCha20Poly1305::new(&key_bytes::<32>(&key)),
            iv: Iv::new(iv).expect("iv length validated by key_block_shape"),
        })
    }

    fn decrypter(&self, key: AeadKey, iv: &[u8]) -> Box<dyn RecordDecrypter> {
        debug_assert_eq!(iv.len(), 12);
        Box::new(ChaChaDecrypter {
            aead: ChaCha20Poly1305::new(&key_bytes::<32>(&key)),
            iv: Iv::new(iv).expect("iv length validated by key_block_shape"),
        })
    }

    fn key_block_shape(&self) -> KeyBlockShape {
        KeyBlockShape {
            enc_key_len: 32,
            fixed_iv_len: 12,
            explicit_nonce_len: 0,
        }
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: &[u8],
        _explicit: &[u8],
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(ConnectionTrafficSecrets::Chacha20Poly1305 {
            key,
            iv: Iv::new(iv).expect("iv length validated by key_block_shape"),
        })
    }

    fn fips(&self) -> FipsStatus {
        // 非批准套件；认证前恒 Unvalidated（AGENTS.md 规则 3）。
        FipsStatus::Unvalidated
    }
}

struct Tls12Ccm<const KEY: usize, const M: usize>;

impl<const KEY: usize, const M: usize> Tls12AeadAlgorithm for Tls12Ccm<KEY, M> {
    fn encrypter(&self, key: AeadKey, iv: &[u8], extra: &[u8]) -> Box<dyn RecordEncrypter> {
        debug_assert_eq!(iv.len(), GCM_SALT_LEN);
        debug_assert_eq!(extra.len(), EXPLICIT_NONCE_LEN);
        Box::new(EivEncrypter::<_, M> {
            aead: ccm_of::<KEY, M>(&key),
            iv: gcm_iv(iv, extra),
        })
    }

    fn decrypter(&self, key: AeadKey, iv: &[u8]) -> Box<dyn RecordDecrypter> {
        debug_assert_eq!(iv.len(), GCM_SALT_LEN);
        let mut salt = [0u8; GCM_SALT_LEN];
        salt.copy_from_slice(iv);
        Box::new(EivDecrypter::<_, M> {
            aead: ccm_of::<KEY, M>(&key),
            salt,
        })
    }

    fn key_block_shape(&self) -> KeyBlockShape {
        KeyBlockShape {
            enc_key_len: KEY,
            fixed_iv_len: GCM_SALT_LEN,
            explicit_nonce_len: EXPLICIT_NONCE_LEN,
        }
    }

    fn extract_keys(
        &self,
        _key: AeadKey,
        _iv: &[u8],
        _explicit: &[u8],
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        // ConnectionTrafficSecrets 无 CCM 变体（同 TLS 1.3 CCM）。
        Err(UnsupportedOperationError)
    }

    fn fips(&self) -> FipsStatus {
        // 认证（阶段 C）落地前恒 Unvalidated（AGENTS.md 规则 3）。
        FipsStatus::Unvalidated
    }
}

/// GCM/CCM 的 12 字节 IV：key-block salt(4) ‖ explicit(8)。
fn gcm_iv(salt: &[u8], explicit: &[u8]) -> Iv {
    debug_assert_eq!(salt.len(), GCM_SALT_LEN);
    debug_assert_eq!(explicit.len(), EXPLICIT_NONCE_LEN);
    let mut iv = [0u8; 12];
    iv[..GCM_SALT_LEN].copy_from_slice(salt);
    iv[GCM_SALT_LEN..].copy_from_slice(explicit);
    Iv::new(&iv).expect("IV length is 12, within MAX_LEN")
}

// ---------------------------------------------------------------------------
// 套件静态表
// ---------------------------------------------------------------------------

static TLS12_GCM128: Tls12Gcm<16> = Tls12Gcm;
static TLS12_GCM256: Tls12Gcm<32> = Tls12Gcm;
static TLS12_CHACHA: Tls12ChaCha = Tls12ChaCha;
static TLS12_CCM128_M16: Tls12Ccm<16, 16> = Tls12Ccm;
static TLS12_CCM256_M16: Tls12Ccm<32, 16> = Tls12Ccm;
static TLS12_CCM128_M8: Tls12Ccm<16, 8> = Tls12Ccm;
static TLS12_CCM256_M8: Tls12Ccm<32, 8> = Tls12Ccm;

/// TLS 1.2 的 RSA 签名方案（PSS 优先，随后 PKCS#1 v1.5）。
static TLS12_RSA_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PKCS1_SHA512,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PKCS1_SHA256,
];

/// TLS 1.2 的 ECDSA 签名方案（Ed25519 见 RFC 8422 §5.10）。
static TLS12_ECDSA_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::ED25519,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::ECDSA_NISTP256_SHA256,
];

/// 批准模式的 ECDSA 签名方案：排除 Ed25519（EdDSA 非批准）。
///
/// TLS 1.3 的批准签名面由 provider 级 `FIPS_SUPPORTED_ALGORITHMS`
/// 排除 Ed25519；TLS 1.2 的服务端签名方案取自套件级 `sign` 清单
/// （rustls `Tls12CipherSuite::resolve_sig_schemes`），故批准模式的
/// 套件必须是独立静态实例，不能复用含 Ed25519 的默认表。
static TLS12_ECDSA_FIPS_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::ECDSA_NISTP256_SHA256,
];

static TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: Tls12CipherSuite = Tls12CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        hash_provider: SHA256_HASH,
        confidentiality_limit: 1 << 24,
    },
    protocol_version: TLS12_VERSION,
    prf_provider: &PRF_SHA256,
    kx: KeyExchangeAlgorithm::ECDHE,
    sign: TLS12_ECDSA_SCHEMES,
    aead_alg: &TLS12_GCM128,
};

static TLS12_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384: Tls12CipherSuite = Tls12CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        hash_provider: SHA384_HASH,
        confidentiality_limit: 1 << 24,
    },
    protocol_version: TLS12_VERSION,
    prf_provider: &PRF_SHA384,
    kx: KeyExchangeAlgorithm::ECDHE,
    sign: TLS12_ECDSA_SCHEMES,
    aead_alg: &TLS12_GCM256,
};

static TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256: Tls12CipherSuite = Tls12CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        hash_provider: SHA256_HASH,
        confidentiality_limit: 1 << 24,
    },
    protocol_version: TLS12_VERSION,
    prf_provider: &PRF_SHA256,
    kx: KeyExchangeAlgorithm::ECDHE,
    sign: TLS12_RSA_SCHEMES,
    aead_alg: &TLS12_GCM128,
};

static TLS12_ECDHE_RSA_WITH_AES_256_GCM_SHA384: Tls12CipherSuite = Tls12CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        hash_provider: SHA384_HASH,
        confidentiality_limit: 1 << 24,
    },
    protocol_version: TLS12_VERSION,
    prf_provider: &PRF_SHA384,
    kx: KeyExchangeAlgorithm::ECDHE,
    sign: TLS12_RSA_SCHEMES,
    aead_alg: &TLS12_GCM256,
};

static TLS12_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256: Tls12CipherSuite = Tls12CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        hash_provider: SHA256_HASH,
        confidentiality_limit: u64::MAX,
    },
    protocol_version: TLS12_VERSION,
    prf_provider: &PRF_SHA256,
    kx: KeyExchangeAlgorithm::ECDHE,
    sign: TLS12_ECDSA_SCHEMES,
    aead_alg: &TLS12_CHACHA,
};

static TLS12_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256: Tls12CipherSuite = Tls12CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        hash_provider: SHA256_HASH,
        confidentiality_limit: u64::MAX,
    },
    protocol_version: TLS12_VERSION,
    prf_provider: &PRF_SHA256,
    kx: KeyExchangeAlgorithm::ECDHE,
    sign: TLS12_RSA_SCHEMES,
    aead_alg: &TLS12_CHACHA,
};

static TLS12_ECDHE_ECDSA_WITH_AES_128_CCM: Tls12CipherSuite = Tls12CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CCM,
        hash_provider: SHA256_HASH,
        confidentiality_limit: 1 << 23,
    },
    protocol_version: TLS12_VERSION,
    // RFC 6655 §3: 全部 AES-CCM 套件使用默认 TLS 1.2 PRF（HMAC-SHA-256），
    // 与 AES 密钥长度无关。曾误用 SHA-384（AES-256-GCM 的惯例），由
    // OpenSSL 握手仲裁以 bad_record_mac 拦截。
    prf_provider: &PRF_SHA256,
    kx: KeyExchangeAlgorithm::ECDHE,
    sign: TLS12_ECDSA_SCHEMES,
    aead_alg: &TLS12_CCM128_M16,
};

static TLS12_ECDHE_ECDSA_WITH_AES_256_CCM: Tls12CipherSuite = Tls12CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_CCM,
        hash_provider: SHA256_HASH,
        confidentiality_limit: 1 << 23,
    },
    protocol_version: TLS12_VERSION,
    // RFC 6655 §3: 同 AES_128_CCM，PRF 固定 SHA-256。
    prf_provider: &PRF_SHA256,
    kx: KeyExchangeAlgorithm::ECDHE,
    sign: TLS12_ECDSA_SCHEMES,
    aead_alg: &TLS12_CCM256_M16,
};

static TLS12_ECDHE_ECDSA_WITH_AES_128_CCM_8: Tls12CipherSuite = Tls12CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8,
        hash_provider: SHA256_HASH,
        confidentiality_limit: 1 << 23,
    },
    protocol_version: TLS12_VERSION,
    prf_provider: &PRF_SHA256,
    kx: KeyExchangeAlgorithm::ECDHE,
    sign: TLS12_ECDSA_SCHEMES,
    aead_alg: &TLS12_CCM128_M8,
};

static TLS12_ECDHE_ECDSA_WITH_AES_256_CCM_8: Tls12CipherSuite = Tls12CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8,
        hash_provider: SHA256_HASH,
        confidentiality_limit: 1 << 23,
    },
    protocol_version: TLS12_VERSION,
    // RFC 6655 §3: 同 AES_256_CCM，PRF 固定 SHA-256。
    prf_provider: &PRF_SHA256,
    kx: KeyExchangeAlgorithm::ECDHE,
    sign: TLS12_ECDSA_SCHEMES,
    aead_alg: &TLS12_CCM256_M8,
};

// 批准子集中的 ECDSA 套件：与默认实例仅 `sign` 不同（无 Ed25519）。
// CipherSuite ID、PRF、AEAD 与 key-block 形状必须保持一致。
static FIPS_TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: Tls12CipherSuite = Tls12CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        hash_provider: SHA256_HASH,
        confidentiality_limit: 1 << 24,
    },
    protocol_version: TLS12_VERSION,
    prf_provider: &PRF_SHA256,
    kx: KeyExchangeAlgorithm::ECDHE,
    sign: TLS12_ECDSA_FIPS_SCHEMES,
    aead_alg: &TLS12_GCM128,
};

static FIPS_TLS12_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384: Tls12CipherSuite = Tls12CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        hash_provider: SHA384_HASH,
        confidentiality_limit: 1 << 24,
    },
    protocol_version: TLS12_VERSION,
    prf_provider: &PRF_SHA384,
    kx: KeyExchangeAlgorithm::ECDHE,
    sign: TLS12_ECDSA_FIPS_SCHEMES,
    aead_alg: &TLS12_GCM256,
};

static FIPS_TLS12_ECDHE_ECDSA_WITH_AES_128_CCM: Tls12CipherSuite = Tls12CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CCM,
        hash_provider: SHA256_HASH,
        confidentiality_limit: 1 << 23,
    },
    protocol_version: TLS12_VERSION,
    prf_provider: &PRF_SHA256,
    kx: KeyExchangeAlgorithm::ECDHE,
    sign: TLS12_ECDSA_FIPS_SCHEMES,
    aead_alg: &TLS12_CCM128_M16,
};

static FIPS_TLS12_ECDHE_ECDSA_WITH_AES_256_CCM: Tls12CipherSuite = Tls12CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_CCM,
        hash_provider: SHA256_HASH,
        confidentiality_limit: 1 << 23,
    },
    protocol_version: TLS12_VERSION,
    // RFC 6655 §3: PRF 固定 SHA-256。
    prf_provider: &PRF_SHA256,
    kx: KeyExchangeAlgorithm::ECDHE,
    sign: TLS12_ECDSA_FIPS_SCHEMES,
    aead_alg: &TLS12_CCM256_M16,
};

// ---------------------------------------------------------------------------
// 公开访问器与装配
// ---------------------------------------------------------------------------

/// 套件清单（顺序即偏好）。同时被 `tests/api.rs` 断言，防止清单与
/// 文档漂移。
pub const TLS12_SUITE_NAMES: &[&str] = &[
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_128_CCM",
    "TLS_ECDHE_ECDSA_WITH_AES_256_CCM",
    "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8",
    "TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8",
];

/// `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`（批准）。
pub fn tls12_ecdhe_ecdsa_with_aes_128_gcm_sha256() -> &'static Tls12CipherSuite {
    &TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
}

/// `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`（批准）。
pub fn tls12_ecdhe_ecdsa_with_aes_256_gcm_sha384() -> &'static Tls12CipherSuite {
    &TLS12_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
}

/// `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`（批准）。
pub fn tls12_ecdhe_rsa_with_aes_128_gcm_sha256() -> &'static Tls12CipherSuite {
    &TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256
}

/// `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`（批准）。
pub fn tls12_ecdhe_rsa_with_aes_256_gcm_sha384() -> &'static Tls12CipherSuite {
    &TLS12_ECDHE_RSA_WITH_AES_256_GCM_SHA384
}

/// `TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256`（非批准，仅默认模式）。
pub fn tls12_ecdhe_ecdsa_with_chacha20_poly1305_sha256() -> &'static Tls12CipherSuite {
    &TLS12_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
}

/// `TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256`（非批准，仅默认模式）。
pub fn tls12_ecdhe_rsa_with_chacha20_poly1305_sha256() -> &'static Tls12CipherSuite {
    &TLS12_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
}

/// `TLS_ECDHE_ECDSA_WITH_AES_128_CCM`（批准，RFC 6655，M=16）。
pub fn tls12_ecdhe_ecdsa_with_aes_128_ccm() -> &'static Tls12CipherSuite {
    &TLS12_ECDHE_ECDSA_WITH_AES_128_CCM
}

/// `TLS_ECDHE_ECDSA_WITH_AES_256_CCM`（批准，RFC 6655，M=16）。
pub fn tls12_ecdhe_ecdsa_with_aes_256_ccm() -> &'static Tls12CipherSuite {
    &TLS12_ECDHE_ECDSA_WITH_AES_256_CCM
}

/// `TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8`（非批准套件面，仅默认模式）。
pub fn tls12_ecdhe_ecdsa_with_aes_128_ccm_8() -> &'static Tls12CipherSuite {
    &TLS12_ECDHE_ECDSA_WITH_AES_128_CCM_8
}

/// `TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8`（非批准套件面，仅默认模式）。
pub fn tls12_ecdhe_ecdsa_with_aes_256_ccm_8() -> &'static Tls12CipherSuite {
    &TLS12_ECDHE_ECDSA_WITH_AES_256_CCM_8
}

/// 默认模式全部 TLS 1.2 套件（偏好序：GCM → ChaCha → CCM）。
static ALL_TLS12_SUITES: [&Tls12CipherSuite; 10] = [
    &TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    &TLS12_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    &TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    &TLS12_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    &TLS12_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    &TLS12_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    &TLS12_ECDHE_ECDSA_WITH_AES_128_CCM,
    &TLS12_ECDHE_ECDSA_WITH_AES_256_CCM,
    &TLS12_ECDHE_ECDSA_WITH_AES_128_CCM_8,
    &TLS12_ECDHE_ECDSA_WITH_AES_256_CCM_8,
];

/// 默认模式全部 TLS 1.2 套件（偏好序：GCM → ChaCha → CCM）。
pub fn all_tls12_suites() -> &'static [&'static Tls12CipherSuite] {
    &ALL_TLS12_SUITES
}

/// 批准模式 TLS 1.2 套件（GCM×4 + CCM M=16×2；无 ChaCha/CCM_8）。
///
/// ECDSA 套件使用独立静态实例（`sign` 清单无 Ed25519）；RSA 套件的
/// 签名清单本就只含 RSA 方案，可与默认实例共用。
static FIPS_TLS12_SUITES: [&Tls12CipherSuite; 6] = [
    &FIPS_TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    &FIPS_TLS12_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    &TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    &TLS12_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    &FIPS_TLS12_ECDHE_ECDSA_WITH_AES_128_CCM,
    &FIPS_TLS12_ECDHE_ECDSA_WITH_AES_256_CCM,
];

/// 批准模式 TLS 1.2 套件（GCM×4 + CCM M=16×2；无 ChaCha/CCM_8）。
pub fn fips_tls12_suites() -> &'static [&'static Tls12CipherSuite] {
    &FIPS_TLS12_SUITES
}

// ---------------------------------------------------------------------------
// 测试：PRF 官方向量、记录层固定向量（python-cryptography/OpenSSL 生成）、
// key-block 形状与 secrets 映射。
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::crypto::cipher::{EncodableVersion, OutboundPlain, Record};
    use rustls::crypto::hmac::Hmac;
    use rustls::crypto::tls12::prf;
    use rustls::enums::{ContentType, ProtocolVersion};

    fn hex(s: &str) -> Vec<u8> {
        assert!(s.len().is_multiple_of(2));
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    /// IETF TLS 邮件列表 PRF 向量（同 rustls testdata prf-result.1/3.bin，
    /// 2026-11-21 取自 rustls v/0.23.46；文件 SHA-256 见 VECTOR-PROVENANCE）。
    #[test]
    fn prf_matches_ietf_vectors() {
        let secret = hex("9bbe436ba940f017b17652849a71db35");
        let seed = hex("a0ba9f936cda311827a6f796ffd5198c");
        let mut out = [0u8; 100];
        prf(
            &mut out,
            &*HMAC_SHA256_IMPL.with_key(&secret),
            b"test label",
            &seed,
        );
        assert_eq!(
            hex(
                "e3f229ba727be17b8d122620557cd453c2aab21d07c3d495329b52d4e61edb5a\
                 6b301791e90d35c9c9a46b4e14baf9af0fa022f7077def17abfd3797c0564bab\
                 4fbc91666e9def9b97fce34f796789baa48082d122ee42c5a72e5a5110fff701\
                 87347b66"
            ),
            out.to_vec()
        );

        let secret = hex("b80b733d6ceefcdc71566ea48e5567df");
        let seed = hex("cd665cf6a8447dd6ff8b27555edb7465");
        let mut out = [0u8; 148];
        prf(
            &mut out,
            &*HMAC_SHA384_IMPL.with_key(&secret),
            b"test label",
            &seed,
        );
        assert_eq!(
            hex(
                "7b0c18e9ced410ed1804f2cfa34a336a1c14dffb4900bb5fd7942107e81c83cd\
                 e9ca0faa60be9fe34f82b1233c9146a0e534cb400fed2700884f9dc236f80edd\
                 8bfa961144c9e8d792eca722a7b32fc3d416d473ebc2c5fd4abfdad05d918425\
                 9b5bf8cd4d90fa0d31e2dec479e4f1a26066f2eea9a69236a3e52655c9e9aee6\
                 91c8f3a26854308d5eaa3be85e0990703d73e56f"
            ),
            out.to_vec()
        );
    }

    const PAYLOAD: &[u8] = b"tls12 record payload";
    const SEQ: u64 = 0x0102_0304_0506_0708;
    const SALT: [u8; 4] = [0x10, 0x11, 0x12, 0x13];
    const EXTRA: [u8; 8] = [0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27];

    fn key_bytes_32(key: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[..key.len()].copy_from_slice(key);
        out
    }

    fn record_for(plain: OutboundPlain<'_>) -> Record<OutboundPlain<'_>> {
        Record::new(
            ContentType::ApplicationData,
            EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
            plain,
        )
    }

    fn encrypt_record_chunks(
        aead: &'static dyn Tls12AeadAlgorithm,
        key: &[u8],
        iv: &[u8],
        extra: &[u8],
        chunks: &[&[u8]],
    ) -> Vec<u8> {
        let mut enc = aead.encrypter(AeadKey::from(key_bytes_32(key)), iv, extra);
        let mut out = Vec::new();
        enc.encrypt(record_for(OutboundPlain::new(chunks)), SEQ, &mut out)
            .expect("encrypt");
        // 记录层固定向量只覆盖负载（explicit nonce||ct||tag），去掉
        // 5 字节 wire header。
        out[5..].to_vec()
    }

    fn encrypt_record(
        aead: &'static dyn Tls12AeadAlgorithm,
        key: &[u8],
        iv: &[u8],
        extra: &[u8],
    ) -> Vec<u8> {
        encrypt_record_chunks(aead, key, iv, extra, &[PAYLOAD])
    }

    fn decrypt_record(
        aead: &'static dyn Tls12AeadAlgorithm,
        key: &[u8],
        iv: &[u8],
        record: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let mut dec = aead.decrypter(AeadKey::from(key_bytes_32(key)), iv);
        let mut buf = record.to_vec();
        let rec = Record::new(
            ContentType::ApplicationData,
            EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
            InboundOpaque(&mut buf),
        );
        dec.decrypt(rec, SEQ).map(|m| m.payload.to_vec())
    }

    /// 固定记录向量由 python-cryptography（OpenSSL 后端）按 RFC 5246
    /// §6.2.3.3 / RFC 5288 / RFC 6655 / RFC 7905 的 nonce/AAD 构造生成
    /// （2026-11-21）：nonce = (salt‖extra)⊕seq，AAD = seq‖type‖
    /// version‖len；GCM/CCM 记录前缀 = nonce[4..]。
    #[test]
    fn record_vectors_match_openssl() {
        let key128 = hex("404142434445464748494a4b4c4d4e4f");
        let key256 = hex("404142434445464748494a4b4c4d4e4f\
                          505152535455565758595a5b5c5d5e5f");
        let chacha_iv = hex("101112132021222324252627");

        type RecordCase<'a> = (
            &'static dyn Tls12AeadAlgorithm,
            &'a [u8],
            &'a [u8],
            &'a [u8],
            &'static str,
        );
        let cases: [RecordCase<'_>; 6] = [
            (
                &TLS12_GCM128,
                &key128,
                &SALT,
                &EXTRA,
                "212321272123212fdc53de4094c335d452c2652891329b0734b5dd428f61c696\
                 32aa4f34b209e71470215969",
            ),
            (
                &TLS12_CCM128_M16,
                &key128,
                &SALT,
                &EXTRA,
                "212321272123212f8e35c4893fe74f5864df3404817af2f4dfa602d45d59a634\
                 16ddb6558452e774699a7b80",
            ),
            (
                &TLS12_CCM128_M8,
                &key128,
                &SALT,
                &EXTRA,
                "212321272123212f8e35c4893fe74f5864df3404817af2f4dfa602d4d67612fb\
                 de814dab",
            ),
            (
                &TLS12_CCM256_M16,
                &key256,
                &SALT,
                &EXTRA,
                "212321272123212f8a0752e22a08c7dfeca64b6904fb330487e8ad0d3f518f21\
                 de3e9ede59fdc34f0a24eabf",
            ),
            (
                &TLS12_CCM256_M8,
                &key256,
                &SALT,
                &EXTRA,
                "212321272123212f8a0752e22a08c7dfeca64b6904fb330487e8ad0d226529da\
                 28399a8f",
            ),
            (
                &TLS12_CHACHA,
                &key256,
                &chacha_iv,
                &[],
                "543ef5a966c661584ba6d10587c871541839eb22c0a2ffe8ce65d20dbcf84333\
                 0bad60b1",
            ),
        ];

        for (aead, key, iv, extra, expected) in cases {
            let record = encrypt_record(aead, key, iv, extra);
            assert_eq!(record, hex(expected), "record construction");
            assert_eq!(
                decrypt_record(aead, key, iv, &record).expect("round trip"),
                PAYLOAD,
                "record decryption"
            );
            let mut bad = record.clone();
            let last = bad.len() - 1;
            bad[last] ^= 1;
            assert_eq!(
                decrypt_record(aead, key, iv, &bad),
                Err(Error::DecryptError),
                "tampered tag must fail"
            );
        }
    }

    /// 零长度明文记录（合法：RFC 5246 §6.2.1 只限上界）——记录退化为
    /// explicit nonce + tag，AAD 的 length 字段为 0。期望值同
    /// `record_vectors_match_openssl` 的生成方式（python-cryptography
    /// 50.0.0 / OpenSSL 后端，2026-11-21）。
    #[test]
    fn empty_payload_record_vectors_match_openssl() {
        let key128 = hex("404142434445464748494a4b4c4d4e4f");
        let key256 = hex("404142434445464748494a4b4c4d4e4f\
                          505152535455565758595a5b5c5d5e5f");
        let chacha_iv = hex("101112132021222324252627");

        type RecordCase<'a> = (
            &'static dyn Tls12AeadAlgorithm,
            &'a [u8],
            &'a [u8],
            &'a [u8],
            &'static str,
        );
        let cases: [RecordCase<'_>; 6] = [
            (
                &TLS12_GCM128,
                &key128,
                &SALT,
                &EXTRA,
                "212321272123212f06a2cae15663e1dddadb5505ad8ec187",
            ),
            (
                &TLS12_CCM128_M16,
                &key128,
                &SALT,
                &EXTRA,
                "212321272123212fe319d6cfc9b5b67e047493958bcbf7e8",
            ),
            (
                &TLS12_CCM128_M8,
                &key128,
                &SALT,
                &EXTRA,
                "212321272123212fc5bfca4bed3449f3",
            ),
            (
                &TLS12_CCM256_M16,
                &key256,
                &SALT,
                &EXTRA,
                "212321272123212f2427893eede98ffd45eef814aab54346",
            ),
            (
                &TLS12_CCM256_M8,
                &key256,
                &SALT,
                &EXTRA,
                "212321272123212ffd710eef5935498e",
            ),
            (
                &TLS12_CHACHA,
                &key256,
                &chacha_iv,
                &[],
                "82a8e00de0e0daf1ae313e02b97f5fbe",
            ),
        ];

        for (aead, key, iv, extra, expected) in cases {
            let record = encrypt_record_chunks(aead, key, iv, extra, &[]);
            assert_eq!(record, hex(expected), "empty record construction");
            assert_eq!(
                decrypt_record(aead, key, iv, &record).expect("empty round trip"),
                Vec::<u8>::new(),
                "empty record decryption"
            );
        }
    }

    /// `OutboundPlain` 多分片输入必须与拼接后的单分片等价（记录层不
    /// 保留分片边界）。GCM 与 ChaCha 各取一条形态。
    #[test]
    fn outbound_chunks_are_concatenated() {
        let key128 = hex("404142434445464748494a4b4c4d4e4f");
        let key256 = hex("404142434445464748494a4b4c4d4e4f\
                          505152535455565758595a5b5c5d5e5f");
        let chunks: [&[u8]; 3] = [b"tls12 ", b"record ", b"payload"];
        assert_eq!(chunks.concat(), PAYLOAD);

        let gcm = encrypt_record_chunks(&TLS12_GCM128, &key128, &SALT, &EXTRA, &chunks);
        assert_eq!(gcm, encrypt_record(&TLS12_GCM128, &key128, &SALT, &EXTRA));
        assert_eq!(
            decrypt_record(&TLS12_GCM128, &key128, &SALT, &gcm).expect("gcm chunks"),
            PAYLOAD
        );

        let chacha_iv = hex("101112132021222324252627");
        let chacha = encrypt_record_chunks(&TLS12_CHACHA, &key256, &chacha_iv, &[], &chunks);
        assert_eq!(
            chacha,
            encrypt_record(&TLS12_CHACHA, &key256, &chacha_iv, &[])
        );
        assert_eq!(
            decrypt_record(&TLS12_CHACHA, &key256, &chacha_iv, &chacha).expect("chacha chunks"),
            PAYLOAD
        );
    }

    #[test]
    fn suite_surface_and_key_block_shapes() {
        assert_eq!(all_tls12_suites().len(), 10);
        assert_eq!(fips_tls12_suites().len(), 6);
        for suite in all_tls12_suites() {
            assert_eq!(suite.fips(), FipsStatus::Unvalidated);
        }

        // 批准模式的 TLS 1.2 签名面：EdDSA 非批准。TLS 1.3 由 provider
        // 级算法表排除，TLS 1.2 必须由套件级 sign 清单排除。
        for suite in fips_tls12_suites() {
            assert!(
                !suite.sign.contains(&SignatureScheme::ED25519),
                "approved {:?} must not offer Ed25519",
                suite.common.suite
            );
        }
        // 默认模式保留 RFC 8422 §5.10 的 Ed25519（webpki TLS 1.2 链测试
        // 与 `tls12_ecdsa_signature_scheme_variants` 依赖此面）。
        assert!(
            tls12_ecdhe_ecdsa_with_aes_128_gcm_sha256()
                .sign
                .contains(&SignatureScheme::ED25519)
        );

        let shape = |aead: &'static dyn Tls12AeadAlgorithm| {
            let s = aead.key_block_shape();
            (s.enc_key_len, s.fixed_iv_len, s.explicit_nonce_len)
        };
        assert_eq!(shape(&TLS12_GCM128), (16, 4, 8));
        assert_eq!(shape(&TLS12_GCM256), (32, 4, 8));
        assert_eq!(shape(&TLS12_CHACHA), (32, 12, 0));
        assert_eq!(shape(&TLS12_CCM128_M16), (16, 4, 8));
        assert_eq!(shape(&TLS12_CCM256_M16), (32, 4, 8));
        assert_eq!(shape(&TLS12_CCM128_M8), (16, 4, 8));
        assert_eq!(shape(&TLS12_CCM256_M8), (32, 4, 8));
    }

    #[test]
    fn extract_keys_mapping() {
        let key = AeadKey::from([0x11u8; 32]);
        let key2 = AeadKey::from([0x11u8; 32]);

        let secrets = TLS12_GCM128
            .extract_keys(key, &SALT, &EXTRA)
            .expect("gcm128 extract_keys");
        match secrets {
            ConnectionTrafficSecrets::Aes128Gcm { iv, .. } => {
                assert_eq!(
                    iv.as_ref(),
                    &[
                        0x10, 0x11, 0x12, 0x13, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27
                    ]
                );
            }
            _ => panic!("GCM-128 must map to Aes128Gcm"),
        }

        let secrets = TLS12_GCM256
            .extract_keys(key2, &SALT, &EXTRA)
            .expect("gcm256 extract_keys");
        match secrets {
            ConnectionTrafficSecrets::Aes256Gcm { .. } => {}
            _ => panic!("GCM-256 must map to Aes256Gcm"),
        }

        let iv12 = hex("101112132021222324252627");
        let secrets = TLS12_CHACHA
            .extract_keys(AeadKey::from([0x22u8; 32]), &iv12, &[])
            .expect("chacha extract_keys");
        match secrets {
            ConnectionTrafficSecrets::Chacha20Poly1305 { iv, .. } => {
                assert_eq!(iv.as_ref(), iv12.as_slice());
            }
            _ => panic!("ChaCha must map to Chacha20Poly1305"),
        }

        assert!(
            TLS12_CCM128_M16
                .extract_keys(AeadKey::from([0x33u8; 32]), &SALT, &EXTRA)
                .is_err(),
            "CCM has no ConnectionTrafficSecrets variant"
        );
    }
}
