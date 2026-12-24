//! `CryptoProvider` 装配（M6；rustls 0.24 / 0.11 线）。
//!
//! rustls 0.24 的 `CryptoProvider` 共 **7 个字段**：
//! `tls12_cipher_suites` / `tls13_cipher_suites` / `kx_groups` /
//! `signature_verification_algorithms` / `secure_random` / `key_provider` /
//! `ticketer_factory`。本模块从 [`crate::cipher`]、[`crate::tls12`]、
//! [`crate::sm`]、[`crate::kx`]、[`crate::verify`]、[`crate::random`]、
//! [`crate::sign`]、[`crate::ticketer`] 的静态表组装出厂配置。

use std::borrow::Cow;

use rustls::crypto::CryptoProvider;

/// 默认 provider（非批准模式）：全部 TLS 1.3 套件，并在 `tls12`
/// feature（默认启用）下追加 10 个 TLS 1.2 套件；七组密钥交换
/// （经典 ECDH 3 + X25519MLKEM768 混合 1 + 纯 ML-KEM 3；`sm` 开启时
/// 追加 curveSM2，共八组）、全部验证算法、OS 熵直读、AES-256-GCM
/// stateless ticketer。
///
/// `fips()` 返回 `FipsStatus::Unvalidated`（见 lib.rs“fips() 语义”）。
///
/// **`sm` 开启时这是混合栈，不是严格 RFC 8998 profile**：SM 套件与
/// curveSM2 只被追加，组/证书类型仍可按普通 TLS 协商（例如 SM 套件
/// 可配 X25519MLKEM768 或 RSA 证书）。严格仅国密配置请使用
/// `sm_provider()`。
pub fn default_provider() -> CryptoProvider {
    #[cfg_attr(not(feature = "tls12"), allow(unused_mut))]
    let mut tls12_cipher_suites: Vec<&'static rustls::Tls12CipherSuite> = Vec::new();
    #[cfg(feature = "tls12")]
    tls12_cipher_suites.extend_from_slice(crate::tls12::all_tls12_suites());

    #[cfg_attr(not(all(feature = "sm", not(feature = "fips"))), allow(unused_mut))]
    let mut tls13_cipher_suites = crate::cipher::all_tls13_suites().to_vec();
    // RFC 8998 SM 套件（M9.4）：双门控——sm 开且 fips 关；追加在
    // 偏好序末尾（RFC 8998 非 IETF 背书）。批准模式清单永不 SM。
    #[cfg(all(feature = "sm", not(feature = "fips")))]
    tls13_cipher_suites.extend(crate::sm::sm_tls13_suites());

    #[cfg_attr(not(all(feature = "sm", not(feature = "fips"))), allow(unused_mut))]
    let mut kx_groups = crate::kx::ALL_KX_GROUPS.to_vec();
    #[cfg(all(feature = "sm", not(feature = "fips")))]
    kx_groups.push(crate::sm::CURVESM2_GROUP);

    #[cfg(all(feature = "sm", not(feature = "fips")))]
    let signature_verification_algorithms = crate::sm::SM_SUPPORTED_ALGORITHMS;
    #[cfg(not(all(feature = "sm", not(feature = "fips"))))]
    let signature_verification_algorithms = crate::verify::SUPPORTED_ALGORITHMS;

    CryptoProvider {
        tls12_cipher_suites: Cow::Owned(tls12_cipher_suites),
        tls13_cipher_suites: Cow::Owned(tls13_cipher_suites),
        kx_groups: Cow::Owned(kx_groups),
        signature_verification_algorithms,
        secure_random: crate::random::SYSTEM_RANDOM,
        key_provider: crate::sign::KEY_LOADER,
        ticketer_factory: crate::ticketer::TICKETER_FACTORY,
    }
}

/// 严格 RFC 8998 profile 的 provider（`sm` feature，非 fips）。
///
/// 只装配：
/// - 两个 SM TLS 1.3 套件（`TLS_SM4_GCM_SM3` / `TLS_SM4_CCM_SM3`）；
/// - 唯一密钥交换组 curveSM2；
/// - 唯一验证/签名方案 sm2sig_sm3（SM2）；
/// - 只接受 SM2 PKCS#8 私钥的 key provider。
///
/// 这样同时满足 RFC 8998 §3.3.1.1/§3.3.1.2（ClientHello/ServerHello
/// key_share 只能 curveSM2）、§3.3.2（CertificateRequest 只
/// sm2sig_sm3）、§3.3.3/§3.3.4（证书与 CertificateVerify 只 SM2）。
/// 应用需要严格国密配置时应使用本 provider，而不是把 SM 套件追加到
/// 默认混合 provider 上。
#[cfg(all(feature = "sm", not(feature = "fips")))]
pub fn sm_provider() -> CryptoProvider {
    CryptoProvider {
        tls12_cipher_suites: Cow::Borrowed(&[]),
        tls13_cipher_suites: Cow::Owned(crate::sm::sm_tls13_suites()),
        kx_groups: Cow::Owned(vec![crate::sm::CURVESM2_GROUP]),
        signature_verification_algorithms: crate::sm::SM_ONLY_SUPPORTED_ALGORITHMS,
        secure_random: crate::random::SYSTEM_RANDOM,
        key_provider: crate::sm::SM2_KEY_LOADER,
        ticketer_factory: crate::ticketer::TICKETER_FACTORY,
    }
}

/// 批准模式 provider：仅 FIPS 批准套件/组/算法（AES-GCM/CCM、P-256/384、
/// RSA、ECDSA）+ CTR-DRBG 随机源 + 上电自检路径。`tls12` feature 下
/// 追加批准 TLS 1.2 子集（GCM×4 + CCM M=16×2）。
///
/// `fips()` 仍返回 `Unvalidated`——它描述的是“按 FIPS 批准模式运行的
/// 配置”，不是 CMVP 认证声明。
pub fn fips_mode_provider() -> CryptoProvider {
    #[cfg_attr(not(feature = "tls12"), allow(unused_mut))]
    let mut tls12_cipher_suites: Vec<&'static rustls::Tls12CipherSuite> = Vec::new();
    #[cfg(feature = "tls12")]
    tls12_cipher_suites.extend_from_slice(crate::tls12::fips_tls12_suites());

    CryptoProvider {
        tls12_cipher_suites: Cow::Owned(tls12_cipher_suites),
        tls13_cipher_suites: Cow::Borrowed(crate::cipher::FIPS_TLS13_SUITES),
        kx_groups: Cow::Borrowed(crate::kx::FIPS_KX_GROUPS),
        signature_verification_algorithms: crate::verify::FIPS_SUPPORTED_ALGORITHMS,
        secure_random: crate::random::FIPS_RANDOM,
        key_provider: crate::sign::KEY_LOADER,
        ticketer_factory: crate::ticketer::TICKETER_FACTORY,
    }
}
