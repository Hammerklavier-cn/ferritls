//! RFC 8998 商密（ShangMi）TLS 1.3 套件适配（M9.4，`sm` feature；
//! rustls 0.24 Record* 层）。
//!
//! 由 `sm` cargo feature 门控（转发 `ferritls-core/sm`）。套件面（2，
//! **仅 TLS 1.3**——RFC 8998 §3.1 MUST NOT 用于旧版本）：
//!
//! - `TLS_SM4_GCM_SM3`（0x00C6）：SM4-GCM + SM3 + HMAC-SM3 HKDF；
//! - `TLS_SM4_CCM_SM3`（0x00C7）：SM4-CCM（M=16/nonce 12/L=3）。
//!
//! 配套：`curveSM2`（0x0029）密钥交换组（普通 ECDHE，RFC 8998 §3.4——
//! **不是** GB/T 32918.3 密钥交换协议）、`sm2sig_sm3`（0x0708）签名
//! 方案（Signer 用握手 ID `TLSv1.3+GM+Cipher+Suite`；webpki 验证算法
//! 按消息形态分派：证书 TBS 用默认 ID `1234567812345678`，TLS 1.3
//! CertificateVerify 用握手 ID——见 [`Sm2SigSm3`]）。
//!
//! **混合栈与严格 profile**：`default_provider()` 只是把 SM 套件/组/
//! 验证算法追加到混合栈，组与证书类型仍可与 SM 套件自由组合，
//! **不是** RFC 8998 的严格 profile。仅国密配置（仅两套件、仅
//! curveSM2、仅 SM2 证书/密钥）使用 `crate::provider::sm_provider()`。
//!
//! 码点经 `Unknown(u16)` 变体注册：
//! - SM3 = `HashAlgorithm(7)`，两套件一致——`can_resume_from`
//!   的哈希兼容性成立；但跨套件恢复还受 rustls 服务端精确套件检查
//!   限制，GCM ticket 到 CCM 服务器实际退回 Full（同套件恢复正常，
//!   见 interop `sm_cross_suite_resumption_*`）。
//!
//! **extract_keys 恒 Err**（`ConnectionTrafficSecrets` 无 SM4 变体，
//! CCM 同款事实）；**quic: None**（RFC 8998 套件 DTLS-OK = No）。
//! KeyLog 不受影响——rustls 直供原始 traffic secret（AGENTS §4）。
//!
//! 装配双门控：本模块 `cfg(sm)`；provider 装配另加 `not(fips)`
//! （[`crate::provider::default_provider`]），批准模式清单永不 SM。
//! SM 算法全部非批准，`fips()` 恒 `Unvalidated`（AGENTS 规则 3）。
//!
//! confidentiality_limit：SM4 与 AES 同 128-bit 块形态，
//! draft-irtf-aead-limits 无 SM4 条目——保守取 AES-GCM/CCM 同值
//! （1<<24 / 1<<23，ROADMAP M9.4 记录）。

use rustls::crypto::cipher::{
    AeadKey, InboundOpaque, Iv, Nonce, OutboundPlain, Record, RecordDecrypter, RecordEncrypter,
    Tls13AeadAlgorithm, UnsupportedOperationError, encode_record_header, make_tls13_aad,
};
use rustls::crypto::hash::{Context, Hash, Output};
use rustls::crypto::hmac::{self, Hmac, Key};
use rustls::crypto::kx::{
    ActiveKeyExchange, NamedGroup, SharedSecret, StartedKeyExchange, SupportedKxGroup,
};
use rustls::crypto::tls13::HkdfUsingHmac;
use rustls::crypto::{
    CipherSuite, CipherSuiteCommon, HashAlgorithm, KeyProvider, SignatureScheme, Signer,
    SigningKey, WebPkiSupportedAlgorithms, public_key_to_spki,
};
use rustls::enums::ContentType;
use rustls::error::PeerMisbehaved;
use rustls::pki_types::{
    AlgorithmIdentifier, FipsStatus, InvalidSignature, PrivateKeyDer,
    SignatureVerificationAlgorithm, SubjectPublicKeyInfoDer,
};
use rustls::version::TLS13_VERSION;
use rustls::{ConnectionTrafficSecrets, Error, Tls13CipherSuite};

use ferritls_core::ccm::Sm4Ccm;
use ferritls_core::ecdh::sm2 as ecdh_sm2;
use ferritls_core::gcm::Sm4Gcm;
use ferritls_core::sign::sm2::{self as sign_sm2, ID_DEFAULT, ID_TLS13};

use crate::cipher::key_bytes;

/// 套件码点（RFC 8998 §2，IANA 分配）。
pub const SM4_GCM_SM3_SUITE: CipherSuite = CipherSuite(0x00C6);
/// 套件码点（RFC 8998 §2，IANA 分配）。
pub const SM4_CCM_SM3_SUITE: CipherSuite = CipherSuite(0x00C7);
/// 签名方案码点（RFC 8998 §2，sm2sig_sm3）。
pub const SM2SIG_SM3: SignatureScheme = SignatureScheme(0x0708);
/// 曲线组码点（RFC 8998 §2，curveSM2 = 41）。
pub const CURVESM2: NamedGroup = NamedGroup(0x0029);

/// 套件清单（顺序即偏好；同时被 `tests/api.rs` sm 断言）。
pub const SM_SUITE_NAMES: &[&str] = &["TLS_SM4_GCM_SM3", "TLS_SM4_CCM_SM3"];

// ---------------------------------------------------------------------------
// SM3 Hash 适配（HashAlgorithm(7)——sm2sig_sm3 的哈希字节）
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct Sm3Hash;

struct Sm3Ctx(ferritls_core::sm3::Sm3);

impl Context for Sm3Ctx {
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

impl Hash for Sm3Hash {
    fn start(&self) -> Box<dyn Context> {
        Box::new(Sm3Ctx(ferritls_core::sm3::Sm3::new()))
    }

    fn hash(&self, data: &[u8]) -> Output {
        Output::new(&ferritls_core::sm3::Sm3::one_shot(data))
    }

    fn output_len(&self) -> usize {
        32
    }

    fn algorithm(&self) -> HashAlgorithm {
        // SM3 无 IANA HashAlgorithm 命名值；0x07 与 sm2sig_sm3 的
        // 哈希字节一致（GM/T 0024 口径）。两 SM 套件同值 → 会话恢复
        // 的 can_resume_from 哈希兼容性成立（实际跨套件恢复受服务端
        // 精确套件检查限制，见 interop `sm_cross_suite_resumption_*`）。
        HashAlgorithm(7)
    }
}

pub(crate) static SM3_HASH: &dyn Hash = &Sm3Hash;

// ---------------------------------------------------------------------------
// HMAC-SM3 适配（供 rustls HkdfUsingHmac 复用——密钥调度不在边界内重写）
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub(crate) struct HmacSm3Impl;

struct HmacSm3Key(Vec<u8>);

impl Key for HmacSm3Key {
    fn sign_concat(&self, first: &[u8], middle: &[&[u8]], last: &[u8]) -> hmac::Tag {
        let mut buf = Vec::with_capacity(first.len() + 16 * middle.len() + last.len());
        buf.extend_from_slice(first);
        for m in middle {
            buf.extend_from_slice(m);
        }
        buf.extend_from_slice(last);
        hmac::Tag::new(&ferritls_core::hmac::HmacSm3::one_shot(&self.0, &buf))
    }

    fn tag_len(&self) -> usize {
        32
    }
}

impl Hmac for HmacSm3Impl {
    fn with_key(&self, key: &[u8]) -> Box<dyn Key> {
        Box::new(HmacSm3Key(key.to_vec()))
    }

    fn hash_output_len(&self) -> usize {
        32
    }
}

pub(crate) static HMAC_SM3_IMPL: HmacSm3Impl = HmacSm3Impl;
static HKDF_USING_HMAC_SM3: HkdfUsingHmac<'static> = HkdfUsingHmac(&HMAC_SM3_IMPL);
pub(crate) static HKDF_SM3_PROVIDER: &dyn rustls::crypto::tls13::Hkdf = &HKDF_USING_HMAC_SM3;

// ---------------------------------------------------------------------------
// AEAD 适配：SM4-GCM（nonce 12 / tag 16，与 AES-GCM 记录形态同构）
// ---------------------------------------------------------------------------

const TAG_LEN: usize = 16;

#[derive(Debug)]
pub struct Sm4GcmAead;

/// SM4-GCM 的 TLS 1.3 记录加/解密器（Record* 共用同一 AEAD 实例）。
struct Sm4GcmCrypter<const CCM: bool> {
    gcm: Sm4Gcm,
    iv: Iv,
}

impl<const CCM: bool> Sm4GcmCrypter<CCM> {
    fn encrypt_record(
        &mut self,
        record: Record<OutboundPlain<'_>>,
        seq: u64,
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        let total_len = record.payload.len() + 1 + TAG_LEN;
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
        let tag = self.gcm.seal_in_place(&nonce, &aad, &mut out[start..]);
        out.extend_from_slice(&tag);
        // CCM 参数化仅复用 const，避免未使用参数告警。
        let _ = CCM;
        let _ = base;
        Ok(())
    }

    fn decrypt_record<'a>(
        &mut self,
        mut record: Record<InboundOpaque<'a>>,
        seq: u64,
    ) -> Result<Record<&'a [u8]>, Error> {
        let payload = &mut record.payload;
        if payload.len() < TAG_LEN + 1 {
            return Err(Error::DecryptError);
        }
        let nonce: [u8; 12] = Nonce::new(&self.iv, seq).to_array()?;
        let aad = make_tls13_aad(record.typ, record.version.version(), payload.len());
        let plain_len = payload.len() - TAG_LEN;
        let (ct, tag) = payload.split_at_mut(plain_len);
        self.gcm
            .open_in_place(&nonce, &aad, ct, tag)
            .map_err(|_| Error::DecryptError)?;
        payload.truncate(plain_len);
        record.into_tls13_unpadded_record()
    }
}

impl<const CCM: bool> RecordEncrypter for Sm4GcmCrypter<CCM> {
    fn encrypt(
        &mut self,
        record: Record<OutboundPlain<'_>>,
        seq: u64,
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        self.encrypt_record(record, seq, out)
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + TAG_LEN
    }
}

impl<const CCM: bool> RecordDecrypter for Sm4GcmCrypter<CCM> {
    fn decrypt<'a>(
        &mut self,
        record: Record<InboundOpaque<'a>>,
        seq: u64,
    ) -> Result<Record<&'a [u8]>, Error> {
        self.decrypt_record(record, seq)
    }
}

impl Tls13AeadAlgorithm for Sm4GcmAead {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn RecordEncrypter> {
        Box::new(Sm4GcmCrypter::<false> {
            gcm: Sm4Gcm::new(&key_bytes::<16>(&key)),
            iv,
        })
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn RecordDecrypter> {
        Box::new(Sm4GcmCrypter::<false> {
            gcm: Sm4Gcm::new(&key_bytes::<16>(&key)),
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
        // ConnectionTrafficSecrets 无 SM4 变体（CCM 同款事实，AGENTS §4）：
        // secrets 导出对 SM 套件不可用；KeyLog 不经此路径，不受影响。
        Err(UnsupportedOperationError)
    }

    fn fips(&self) -> FipsStatus {
        // SM4 非批准；认证前亦恒 Unvalidated（AGENTS 规则 3）。
        FipsStatus::Unvalidated
    }
}

// ---------------------------------------------------------------------------
// AEAD 适配：SM4-CCM（RFC 8998 §3.5.2：M=16 / nonce 12 / q=3，固定形态）
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct Sm4CcmAead;

struct Sm4CcmCrypter {
    ccm: Sm4Ccm,
    iv: Iv,
}

impl Sm4CcmCrypter {
    fn encrypt_record(
        &mut self,
        record: Record<OutboundPlain<'_>>,
        seq: u64,
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        let total_len = record.payload.len() + 1 + TAG_LEN;
        let total_len_u16 = u16::try_from(total_len).map_err(|_| Error::EncryptError)?;
        let typ = ContentType::ApplicationData;
        let header = encode_record_header(typ, record.version, total_len_u16);
        out.reserve(header.len() + total_len);
        out.extend_from_slice(&header);

        let nonce: [u8; 12] = Nonce::new(&self.iv, seq).to_array()?;
        let aad = make_tls13_aad(typ, record.version.encode(), total_len);

        let start = out.len();
        record.payload.copy_to_vec(out);
        out.extend_from_slice(&record.typ.to_array());
        let mut tag = [0u8; TAG_LEN];
        self.ccm
            .seal_in_place(&nonce, &aad, &mut out[start..], &mut tag)
            .map_err(|_| Error::EncryptError)?;
        out.extend_from_slice(&tag);
        Ok(())
    }

    fn decrypt_record<'a>(
        &mut self,
        mut record: Record<InboundOpaque<'a>>,
        seq: u64,
    ) -> Result<Record<&'a [u8]>, Error> {
        let payload = &mut record.payload;
        if payload.len() < TAG_LEN + 1 {
            return Err(Error::DecryptError);
        }
        let nonce: [u8; 12] = Nonce::new(&self.iv, seq).to_array()?;
        let aad = make_tls13_aad(record.typ, record.version.version(), payload.len());
        let plain_len = payload.len() - TAG_LEN;
        let (ct, tag) = payload.split_at_mut(plain_len);
        self.ccm
            .open_in_place(&nonce, &aad, ct, tag)
            .map_err(|_| Error::DecryptError)?;
        payload.truncate(plain_len);
        record.into_tls13_unpadded_record()
    }
}

impl RecordEncrypter for Sm4CcmCrypter {
    fn encrypt(
        &mut self,
        record: Record<OutboundPlain<'_>>,
        seq: u64,
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        self.encrypt_record(record, seq, out)
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + TAG_LEN
    }
}

impl RecordDecrypter for Sm4CcmCrypter {
    fn decrypt<'a>(
        &mut self,
        record: Record<InboundOpaque<'a>>,
        seq: u64,
    ) -> Result<Record<&'a [u8]>, Error> {
        self.decrypt_record(record, seq)
    }
}

impl Tls13AeadAlgorithm for Sm4CcmAead {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn RecordEncrypter> {
        Box::new(Sm4CcmCrypter {
            ccm: Sm4Ccm::new(&key_bytes::<16>(&key)),
            iv,
        })
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn RecordDecrypter> {
        Box::new(Sm4CcmCrypter {
            ccm: Sm4Ccm::new(&key_bytes::<16>(&key)),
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
        Err(UnsupportedOperationError)
    }

    fn fips(&self) -> FipsStatus {
        FipsStatus::Unvalidated
    }
}

// ---------------------------------------------------------------------------
// 套件静态表与装配
// ---------------------------------------------------------------------------

static SM4_GCM_AEAD: Sm4GcmAead = Sm4GcmAead;
static SM4_CCM_AEAD: Sm4CcmAead = Sm4CcmAead;

pub(crate) static TLS13_SM4_GCM_SM3: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: SM4_GCM_SM3_SUITE,
        hash_provider: SM3_HASH,
        // SM4 同 AES 128-bit 块形态；draft-irtf-aead-limits 无 SM4
        // 条目，保守取 AES-GCM 同界（ROADMAP M9.4）。
        confidentiality_limit: 1 << 24,
    },
    protocol_version: TLS13_VERSION,
    hkdf_provider: HKDF_SM3_PROVIDER,
    aead_alg: &SM4_GCM_AEAD,
    // RFC 8998 套件 DTLS-OK = No；ConnectionTrafficSecrets 无 SM4 变体。
    quic: None,
};

pub(crate) static TLS13_SM4_CCM_SM3: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: SM4_CCM_SM3_SUITE,
        hash_provider: SM3_HASH,
        // 与 AES-CCM 同源（draft-irtf-aead-limits-08 §5.3 口径）。
        confidentiality_limit: 1 << 23,
    },
    protocol_version: TLS13_VERSION,
    hkdf_provider: HKDF_SM3_PROVIDER,
    aead_alg: &SM4_CCM_AEAD,
    quic: None,
};

/// `TLS_SM4_GCM_SM3`（RFC 8998，非批准，仅默认模式）。
pub fn tls13_sm4_gcm_sm3() -> &'static Tls13CipherSuite {
    &TLS13_SM4_GCM_SM3
}

/// `TLS_SM4_CCM_SM3`（RFC 8998，非批准，仅默认模式）。
pub fn tls13_sm4_ccm_sm3() -> &'static Tls13CipherSuite {
    &TLS13_SM4_CCM_SM3
}

/// SM 套件清单（偏好序；default_provider 在 `cfg(all(sm, not(fips)))`
/// 下追加到 TLS 1.3 套件末尾）。
pub fn sm_tls13_suites() -> Vec<&'static Tls13CipherSuite> {
    vec![tls13_sm4_gcm_sm3(), tls13_sm4_ccm_sm3()]
}

// ---------------------------------------------------------------------------
// curveSM2 密钥交换组（普通 ECDHE，RFC 8998 §3.4）
// ---------------------------------------------------------------------------

/// curveSM2（RFC 8998，codepoint 0x0029）密钥交换组。
#[derive(Debug)]
pub struct CurveSm2;

/// 进行中的 curveSM2 密钥交换。
pub(crate) struct ActiveCurveSm2 {
    sk: ecdh_sm2::SecretKey,
    pk: [u8; ecdh_sm2::PUBLIC_KEY_LEN],
}

impl std::fmt::Debug for ActiveCurveSm2 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ActiveCurveSm2")
    }
}

impl SupportedKxGroup for CurveSm2 {
    fn start(&self) -> Result<StartedKeyExchange, Error> {
        let sk = ecdh_sm2::SecretKey::generate()
            .map_err(|_| Error::General("local entropy source failed".into()))?;
        let pk = sk
            .public_key()
            .map_err(|_| Error::General("local entropy source failed".into()))?;
        Ok(StartedKeyExchange::Single(Box::new(ActiveCurveSm2 {
            sk,
            pk,
        })))
    }

    fn name(&self) -> NamedGroup {
        CURVESM2
    }

    fn fips(&self) -> FipsStatus {
        // SM2 非批准；认证前亦恒 Unvalidated（AGENTS 规则 3）。
        FipsStatus::Unvalidated
    }
}

impl ActiveKeyExchange for ActiveCurveSm2 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let ss = self.sk.diffie_hellman(peer_pub_key).map_err(|e| match e {
            ferritls_core::Error::InvalidInput | ferritls_core::Error::VerificationFailed => {
                Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare)
            }
            // OS 熵失败（标量盲化）是本地故障，不应报成对端 misbehavior。
            _ => Error::General("local SM2 ECDH failure".into()),
        })?;
        Ok(SharedSecret::from(ss.as_bytes().to_vec()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.pk
    }

    fn group(&self) -> NamedGroup {
        CURVESM2
    }
}

/// curveSM2 组单例。
pub static CURVESM2_GROUP: &dyn SupportedKxGroup = &CurveSm2;

// ---------------------------------------------------------------------------
// SM2 签名验证算法（webpki；按消息形态分派证书/握手 ID）
// ---------------------------------------------------------------------------

/// ecPublicKey + curveSM2 OID（SEQUENCE 内容，SM.md §4 自编译
/// OpenSSL 3.5.5 实测 DER）。
const PK_SM2: &[u8] = &[
    0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x81, 0x1c, 0xcf, 0x55,
    0x01, 0x82, 0x2d,
];
/// SM2-with-SM3（1.2.156.10197.1.501，参数 absent；SM.md §4）。
const SIG_SM2_SM3: &[u8] = &[0x06, 0x08, 0x2a, 0x81, 0x1c, 0xcf, 0x55, 0x01, 0x83, 0x75];

/// TLS 1.3 CertificateVerify 签名内容的前导空格数（RFC 8446 §4.4.3；
/// ID 分派见 [`sm2_id_for_message`]）。
const SM2_TLS13_CONTEXT_SPACES: usize = 64;

/// 根据待验消息形态选择 SM2 ID（RFC 8998 §3.2.1）。
///
/// rustls 的 `SignatureVerificationAlgorithm` 没有上下文参数，证书链
/// 校验（TBS 证书 DER）与 TLS 1.3 CertificateVerify 共用同一个算法。
/// 但两者的消息形态是协议固定的：
/// - TLS 1.3 CertificateVerify 的签名内容以 **64 个 0x20** 开头
///   （RFC 8446 §4.4.3；rustls `VerifyMessage` 由 64 空格 + 上下文 +
///   转录哈希构成）；
/// - X.509 证书/CRL 的 TBS 是 DER `SEQUENCE`，首字节 0x30。
///
/// 因此按前 64 字节是否为空格即可精确分派，不需要“两个 ID 都试”，
/// 也不会把握手 ID 签发的证书当作默认 ID 证书接受。
fn sm2_id_for_message(message: &[u8]) -> &'static [u8] {
    if message.len() >= SM2_TLS13_CONTEXT_SPACES
        && message[..SM2_TLS13_CONTEXT_SPACES]
            .iter()
            .all(|&b| b == 0x20)
    {
        ID_TLS13
    } else {
        ID_DEFAULT
    }
}

/// SM2-with-SM3 签名验证（RFC 8998；非批准）。
///
/// **ID 分派**：证书链 TBS 使用默认 ID `1234567812345678`；TLS 1.3
/// CertificateVerify 使用 `TLSv1.3+GM+Cipher+Suite`。rustls 的验证
/// trait 无上下文参数，但消息形态由协议固定（见 `sm2_id_for_message`），
/// 据此精确分派；Signer 侧固定握手 ID（[`Sm2Signer`]）。CA 用其他 ID
/// 签发的证书不在接受面（RFC 提示 SHOULD 自行确认 ID，docs/SM.md §3）。
#[derive(Debug)]
pub struct Sm2SigSm3;

impl SignatureVerificationAlgorithm for Sm2SigSm3 {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let vk = sign_sm2::VerifyKey::from_sec1_point(public_key).map_err(|_| InvalidSignature)?;
        vk.verify(sm2_id_for_message(message), message, signature)
            .map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        AlgorithmIdentifier::from_slice(PK_SM2)
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        AlgorithmIdentifier::from_slice(SIG_SM2_SM3)
    }

    fn fips(&self) -> bool {
        false
    }
}

/// sm 扩展验证算法清单（= [`crate::verify::ALL_VERIFIERS`] + SM2；
/// 基础清单变更须同步此处）。
pub static SM_ALL_VERIFIERS: &[&dyn SignatureVerificationAlgorithm] = &[
    &crate::verify::EcdsaP256Sha256,
    &crate::verify::EcdsaP384Sha384,
    &crate::verify::Ed25519,
    &crate::verify::RsaPkcs1Sha256,
    &crate::verify::RsaPkcs1Sha384,
    &crate::verify::RsaPkcs1Sha512,
    &crate::verify::RsaPssSha256,
    &crate::verify::RsaPssSha384,
    &crate::verify::RsaPssSha512,
    &Sm2SigSm3,
];

/// sm 扩展 scheme 映射（= [`crate::verify::SCHEME_MAP`] + sm2sig_sm3）。
pub static SM_SCHEME_MAP: &[(SignatureScheme, &[&dyn SignatureVerificationAlgorithm])] = &[
    (
        SignatureScheme::ECDSA_NISTP256_SHA256,
        &[&crate::verify::EcdsaP256Sha256],
    ),
    (
        SignatureScheme::ECDSA_NISTP384_SHA384,
        &[&crate::verify::EcdsaP384Sha384],
    ),
    (SignatureScheme::ED25519, &[&crate::verify::Ed25519]),
    (
        SignatureScheme::RSA_PKCS1_SHA256,
        &[&crate::verify::RsaPkcs1Sha256],
    ),
    (
        SignatureScheme::RSA_PKCS1_SHA384,
        &[&crate::verify::RsaPkcs1Sha384],
    ),
    (
        SignatureScheme::RSA_PKCS1_SHA512,
        &[&crate::verify::RsaPkcs1Sha512],
    ),
    (
        SignatureScheme::RSA_PSS_SHA256,
        &[&crate::verify::RsaPssSha256],
    ),
    (
        SignatureScheme::RSA_PSS_SHA384,
        &[&crate::verify::RsaPssSha384],
    ),
    (
        SignatureScheme::RSA_PSS_SHA512,
        &[&crate::verify::RsaPssSha512],
    ),
    (SM2SIG_SM3, &[&Sm2SigSm3]),
];

/// sm 扩展 webpki 验证算法集（default_provider 在
/// `cfg(all(sm, not(fips)))` 下使用）。
pub static SM_SUPPORTED_ALGORITHMS: WebPkiSupportedAlgorithms =
    match WebPkiSupportedAlgorithms::new(SM_ALL_VERIFIERS, SM_SCHEME_MAP) {
        Ok(v) => v,
        Err(_) => panic!("static SM signature-verification tables are invalid"),
    };

/// 严格 RFC 8998 profile 的验证算法集：只有 sm2sig_sm3 / SM2。
///
/// 供 `crate::provider::sm_provider()` 使用，确保证书链与
/// CertificateVerify 都不会接受 RSA/ECDSA/Ed25519。
static SM2_ONLY_VERIFIERS: &[&dyn SignatureVerificationAlgorithm] = &[&Sm2SigSm3];
static SM2_ONLY_SCHEME_MAP: &[(SignatureScheme, &[&dyn SignatureVerificationAlgorithm])] =
    &[(SM2SIG_SM3, &[&Sm2SigSm3])];

/// 严格 RFC 8998 profile 的 webpki 算法集（仅 SM2）。
pub static SM_ONLY_SUPPORTED_ALGORITHMS: WebPkiSupportedAlgorithms =
    match WebPkiSupportedAlgorithms::new(SM2_ONLY_VERIFIERS, SM2_ONLY_SCHEME_MAP) {
        Ok(v) => v,
        Err(_) => panic!("static SM2-only verification tables are invalid"),
    };

// ---------------------------------------------------------------------------
// SM2 签名密钥/签名器（握手 CertificateVerify 用 TLSv1.3 ID）
// ---------------------------------------------------------------------------

/// SM2 签名密钥（RFC 8998 sm2sig_sm3；非批准）。
pub struct Sm2Key {
    key: sign_sm2::SigningKey,
    spki: SubjectPublicKeyInfoDer<'static>,
}

impl std::fmt::Debug for Sm2Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Sm2Key")
    }
}

impl Sm2Key {
    /// 由 32 字节 BE 标量构造（d ∈ [1, n−2] 校验在 core 装载层）。
    ///
    /// SPKI 派生需要 core 的盲化标量乘；OS 熵失败时构造失败（与
    /// ECDSA 密钥的装载路径口径一致，由密钥加载显式报错）。
    pub fn new(d: &[u8; 32]) -> Result<Self, Error> {
        let key = sign_sm2::SigningKey::from_scalar(d)
            .map_err(|_| Error::General("invalid SM2 private key".into()))?;
        let pk = key
            .public_key_sec1()
            .map_err(|_| Error::General("failed to derive SM2 public key".into()))?;
        let spki = public_key_to_spki(&AlgorithmIdentifier::from_slice(PK_SM2), pk);
        Ok(Self { key, spki })
    }
}

impl SigningKey for Sm2Key {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        if offered.contains(&SM2SIG_SM3) {
            Some(Box::new(Sm2Signer(self.key.clone())))
        } else {
            None
        }
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(self.spki.clone())
    }
}

/// 严格 RFC 8998 profile 的密钥装载器：只接受 SM2 PKCS#8 私钥。
///
/// 供 `sm_provider()` 使用，防止严格 SM 服务器/客户端在配置期
/// 意外装载 RSA/ECDSA/Ed25519 密钥（RFC 8998 §3.3.3/§3.3.4）。
#[derive(Debug)]
pub struct Sm2KeyLoader;

impl KeyProvider for Sm2KeyLoader {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Box<dyn SigningKey>, Error> {
        let parsed = ferritls_core::der::parse_pkcs8_private_key(key_der.secret_der())
            .map_err(|_| Error::General("invalid SM2 private key".into()))?;
        match parsed {
            ferritls_core::der::ParsedPrivateKey::Sm2 { scalar, .. } => {
                Sm2Key::new(&scalar).map(|k| Box::new(k) as Box<dyn SigningKey>)
            }
            _ => Err(Error::General(
                "sm_provider accepts only SM2 private keys".into(),
            )),
        }
    }

    fn fips(&self) -> FipsStatus {
        FipsStatus::Unvalidated
    }
}

/// 严格 RFC 8998 profile 的 key provider 单例。
pub static SM2_KEY_LOADER: &dyn KeyProvider = &Sm2KeyLoader;

/// SM2 签名器（`choose_scheme` 的产物；握手 ID = `ID_TLS13`）。
#[derive(Debug)]
pub struct Sm2Signer(sign_sm2::SigningKey);

impl Signer for Sm2Signer {
    fn sign(self: Box<Self>, message: &[u8]) -> Result<Vec<u8>, Error> {
        // RFC 8998 §3.2.1：握手 CertificateVerify 的 ZA 用
        // "TLSv1.3+GM+Cipher+Suite"（不是证书默认 ID）。
        self.0
            .sign(ID_TLS13, message)
            .map_err(|_| Error::General("signing failed".into()))
    }

    fn scheme(&self) -> SignatureScheme {
        SM2SIG_SM3
    }
}

// ---------------------------------------------------------------------------
// 单元测试
// ---------------------------------------------------------------------------
#[cfg(test)]
mod tests {
    use super::*;
    use rustls::crypto::cipher::{EncodableVersion, OutboundPlain, Record};
    use rustls::enums::ProtocolVersion;

    fn hex(s: &str) -> Vec<u8> {
        assert!(s.len().is_multiple_of(2));
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    /// SM3("abc") 官方 KAT（GB/T 32905-2016 附录 A.1，M9.1 已核对）
    /// + Context 增量/fork 语义。
    #[test]
    fn sm3_hash_kat_and_context() {
        let abc = hex("66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0");
        assert_eq!(SM3_HASH.hash(b"abc").as_ref(), &abc[..]);
        assert_eq!(SM3_HASH.output_len(), 32);
        assert_eq!(SM3_HASH.algorithm(), HashAlgorithm(7));

        let mut ctx = SM3_HASH.start();
        ctx.update(b"a");
        let mut forked = ctx.fork();
        ctx.update(b"bc");
        assert_eq!(ctx.finish().as_ref(), &abc[..]);
        forked.update(b"bc");
        assert_eq!(forked.finish().as_ref(), &abc[..]);
    }

    /// HMAC-SM3 RFC 4231 TC1 形态（key = 0x0b×20，data = "Hi There"；
    /// 期望值来自 M9.1 独立参照 + OpenSSL 交叉，sm3_vectors.json）。
    #[test]
    fn hmac_sm3_rfc4231_tc1_shape() {
        let key = [0x0bu8; 20];
        let tag = HMAC_SM3_IMPL
            .with_key(&key)
            .sign_concat(&[], &[], b"Hi There");
        assert_eq!(
            tag.as_ref(),
            &hex("51b00d1fb49832bfb01c3ce27848e59f871d9ba938dc563b338ca964755cce70")[..]
        );
        assert_eq!(tag.as_ref().len(), 32);
        assert_eq!(HMAC_SM3_IMPL.hash_output_len(), 32);
        // sign_concat 拼接契约（HkdfUsingHmac 依赖）。
        let expect = ferritls_core::hmac::HmacSm3::one_shot(&key, b"ab");
        let tag = HMAC_SM3_IMPL.with_key(&key).sign_concat(b"a", &[], b"b");
        assert_eq!(tag.as_ref(), &expect[..]);
    }

    /// extract_keys 恒 Err（ConnectionTrafficSecrets 无 SM4 变体）；
    /// 套件形状：key_len 16、quic None、码点、fips Unvalidated。
    #[test]
    fn sm_suite_shapes() {
        let key32: [u8; 32] = core::array::from_fn(|i| i as u8);
        let iv12: [u8; 12] = core::array::from_fn(|i| 0xa0u8.wrapping_add(i as u8));
        for aead in [&SM4_GCM_AEAD as &dyn Tls13AeadAlgorithm, &SM4_CCM_AEAD] {
            assert!(
                aead.extract_keys(AeadKey::from(key32), Iv::new(&iv12).unwrap())
                    .is_err()
            );
            assert_eq!(aead.key_len(), 16);
        }
        for suite in sm_tls13_suites() {
            assert!(suite.quic.is_none(), "RFC 8998 DTLS-OK = No");
            assert_eq!(suite.fips(), FipsStatus::Unvalidated);
        }
        assert_eq!(tls13_sm4_gcm_sm3().common.suite, SM4_GCM_SM3_SUITE);
        assert_eq!(tls13_sm4_ccm_sm3().common.suite, SM4_CCM_SM3_SUITE);
        assert_eq!(u16::from(SM4_GCM_SM3_SUITE), 0x00C6);
        assert_eq!(u16::from(SM4_CCM_SM3_SUITE), 0x00C7);
        assert_eq!(u16::from(SM2SIG_SM3), 0x0708);
        assert_eq!(u16::from(CURVESM2), 0x0029);
        // 两套件哈希一致 → can_resume_from 哈希兼容（仅此；实际
        // 跨套件握手被 rustls 服务端精确套件检查退回 Full，见 interop
        // sm_cross_suite_resumption_falls_back_to_full）。
        assert!(
            TLS13_SM4_GCM_SM3
                .can_resume_from(&TLS13_SM4_CCM_SM3)
                .is_some()
        );
        assert!(
            TLS13_SM4_CCM_SM3
                .can_resume_from(&TLS13_SM4_GCM_SM3)
                .is_some()
        );
    }

    /// SM 记录往返（两 AEAD × 空/短/长载荷）+ 篡改失败 + 短记录守卫。
    #[test]
    fn sm_record_roundtrip_and_tamper() {
        let key32: [u8; 32] = core::array::from_fn(|i| i as u8);
        let iv12: [u8; 12] = core::array::from_fn(|i| 0x30u8.wrapping_add(i as u8));
        let iv = Iv::new(&iv12).unwrap();
        for aead in [&SM4_GCM_AEAD as &dyn Tls13AeadAlgorithm, &SM4_CCM_AEAD] {
            for plen in [0usize, 1, 16, 1350, 16384] {
                let payload = vec![0x5au8; plen];
                let chunks: &[&[u8]] = &[&payload];
                let mut enc = aead.encrypter(AeadKey::from(key32), iv.clone());
                let plain = OutboundPlain::new(chunks);
                let rec = Record::new(
                    ContentType::ApplicationData,
                    EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
                    plain,
                );
                let mut wire = Vec::new();
                enc.encrypt(rec, 42, &mut wire).expect("encrypt");
                assert_eq!(wire.len(), 5 + plen + 1 + TAG_LEN);

                let mut dec = aead.decrypter(AeadKey::from(key32), iv.clone());
                let mut body = wire[5..].to_vec();
                let rec = Record::new(
                    ContentType::ApplicationData,
                    EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
                    InboundOpaque(&mut body),
                );
                let plain = dec.decrypt(rec, 42).expect("decrypt");
                assert_eq!(plain.payload, payload.as_slice(), "plen {plen}");
                assert_eq!(plain.typ, ContentType::ApplicationData);

                // 篡改一位 → DecryptError。
                let mut bad = wire[5..].to_vec();
                bad[0] ^= 1;
                let mut dec = aead.decrypter(AeadKey::from(key32), iv.clone());
                let rec = Record::new(
                    ContentType::ApplicationData,
                    EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
                    InboundOpaque(&mut bad),
                );
                assert!(dec.decrypt(rec, 42).is_err());
            }
            // 短记录守卫（< tag+1）。
            let mut short = vec![0u8; TAG_LEN];
            let mut dec = aead.decrypter(AeadKey::from(key32), iv.clone());
            let rec = Record::new(
                ContentType::ApplicationData,
                EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
                InboundOpaque(&mut short),
            );
            assert!(dec.decrypt(rec, 0).is_err());
        }
    }

    /// SM2 alg id 锚（SM.md §4 自编译 OpenSSL 实测 DER 的 SEQUENCE
    /// 内容）+ 消息形态 ID 分派：64×0x20 开头 = 握手 CertificateVerify
    /// （ID_TLS13），否则 = 证书 TBS（ID_DEFAULT）。
    #[test]
    fn sm2_alg_ids_and_context_dispatch() {
        assert_eq!(
            Sm2SigSm3.public_key_alg_id().as_ref(),
            &hex("06072a8648ce3d020106082a811ccf5501822d")[..]
        );
        assert_eq!(
            Sm2SigSm3.signature_alg_id().as_ref(),
            &hex("06082a811ccf55018375")[..]
        );
        assert!(!Sm2SigSm3.fips());

        // 固定测试标量（M9.3 向量同源）。
        let d: [u8; 32] = hex("3945208f7b2144b13f36e38ac6d39f95889393692860b51a42fb81ef4df7c5b8")
            .try_into()
            .unwrap();
        let key = Sm2Key::new(&d).unwrap();
        assert!(key.public_key().is_some());
        let signer = key.choose_scheme(&[SM2SIG_SM3]).expect("scheme offered");
        assert_eq!(signer.scheme(), SM2SIG_SM3);
        assert!(key.choose_scheme(&[SignatureScheme::ED25519]).is_none());
        let pk = key.key.public_key_sec1().unwrap();
        let vk = sign_sm2::VerifyKey::from_sec1_point(&pk).unwrap();

        // TLS 1.3 CertificateVerify 形态：64 个空格 + 上下文 + 哈希。
        let mut cv_msg = vec![0x20u8; 64];
        cv_msg.extend_from_slice(b"TLS 1.3, server CertificateVerify\x00");
        cv_msg.extend_from_slice(&[0x42u8; 32]);
        assert_eq!(sm2_id_for_message(&cv_msg), ID_TLS13);
        // Signer 固定握手 ID；验证器按消息形态选 ID_TLS13。
        let cv_sig = signer.sign(&cv_msg).unwrap();
        vk.verify(ID_TLS13, &cv_msg, &cv_sig).unwrap();
        assert!(vk.verify(ID_DEFAULT, &cv_msg, &cv_sig).is_err());
        Sm2SigSm3.verify_signature(&pk, &cv_msg, &cv_sig).unwrap();
        // 用默认 ID 签同一个 CV 形态消息必须被拒绝（不再双 ID 尝试）。
        let cv_sig_default = key.key.sign(ID_DEFAULT, &cv_msg).unwrap();
        assert!(
            Sm2SigSm3
                .verify_signature(&pk, &cv_msg, &cv_sig_default)
                .is_err()
        );

        // 证书 TBS 形态：DER SEQUENCE 首字节 0x30 → ID_DEFAULT。
        let tbs = [0x30u8, 0x03, 0x02, 0x01, 0x01];
        assert_eq!(sm2_id_for_message(&tbs), ID_DEFAULT);
        let tbs_sig = key.key.sign(ID_DEFAULT, &tbs).unwrap();
        Sm2SigSm3.verify_signature(&pk, &tbs, &tbs_sig).unwrap();
        let tbs_sig_tls = key.key.sign(ID_TLS13, &tbs).unwrap();
        assert!(Sm2SigSm3.verify_signature(&pk, &tbs, &tbs_sig_tls).is_err());

        // 篡改消息/错误公钥长度/离曲线 → InvalidSignature。
        assert!(Sm2SigSm3.verify_signature(&pk, b"other", &tbs_sig).is_err());
        assert!(
            Sm2SigSm3
                .verify_signature(&pk[..64], &tbs, &tbs_sig)
                .is_err()
        );
    }

    /// curveSM2 组形状 + 密钥交换往返（自洽）。
    #[test]
    fn curvesm2_group_roundtrip() {
        assert_eq!(CURVESM2_GROUP.name(), CURVESM2);
        assert_eq!(CURVESM2_GROUP.fips(), FipsStatus::Unvalidated);
        assert!(CURVESM2.usable_for_version(ProtocolVersion::TLSv1_3));
        assert!(!CURVESM2.usable_for_version(ProtocolVersion::TLSv1_2));
        let a = CURVESM2_GROUP.start().unwrap().into_single();
        let b = CURVESM2_GROUP.start().unwrap().into_single();
        let pa = a.pub_key().to_vec();
        let pb = b.pub_key().to_vec();
        assert_eq!(pa.len(), 65);
        assert_eq!(pa[0], 0x04);
        let sa = a.complete(&pb).unwrap();
        let sb = b.complete(&pa).unwrap();
        assert_eq!(sa.secret_bytes(), sb.secret_bytes());
        assert_eq!(sa.secret_bytes().len(), 32);
        // 非法对端公钥 → InvalidKeyShare。
        let c = CURVESM2_GROUP.start().unwrap().into_single();
        assert!(c.complete(&pb[..64]).is_err());
    }
}
