//! `CryptoProvider` 装配（M6；rustls 0.24 / 0.10 线）。
//!
//! rustls 0.24 的 `CryptoProvider` 共 **7 个字段**：
//! `tls12_cipher_suites` / `tls13_cipher_suites` / `kx_groups` /
//! `signature_verification_algorithms` / `secure_random` / `key_provider` /
//! `ticketer_factory`。ferritls 只提供 TLS 1.3，TLS 1.2 列表为空；
//! 本模块从 [`crate::cipher`]、[`crate::kx`]、[`crate::verify`]、
//! [`crate::random`]、[`crate::sign`]、[`crate::ticketer`] 的静态表
//! 组装两个出厂配置。

use std::borrow::Cow;

use rustls::crypto::CryptoProvider;

/// 默认 provider（非批准模式）：全部 TLS 1.3 套件、七组密钥交换
/// （经典 ECDH 3 + X25519MLKEM768 混合 1 + 纯 ML-KEM 3）、全部验证
/// 算法、OS 熵直读、AES-256-GCM stateless ticketer。
///
/// `fips()` 返回 `FipsStatus::Unvalidated`（见 lib.rs“fips() 语义”）。
pub fn default_provider() -> CryptoProvider {
    CryptoProvider {
        tls12_cipher_suites: Cow::Borrowed(&[]),
        tls13_cipher_suites: Cow::Borrowed(crate::cipher::ALL_TLS13_SUITES),
        kx_groups: Cow::Borrowed(crate::kx::ALL_KX_GROUPS),
        signature_verification_algorithms: crate::verify::SUPPORTED_ALGORITHMS,
        secure_random: crate::random::SYSTEM_RANDOM,
        key_provider: crate::sign::KEY_LOADER,
        ticketer_factory: crate::ticketer::TICKETER_FACTORY,
    }
}

/// 批准模式 provider：仅 FIPS 批准套件/组/算法（AES-GCM/CCM、P-256/384、
/// RSA、ECDSA）+ CTR-DRBG 随机源 + 上电自检路径。
///
/// `fips()` 仍返回 `Unvalidated`——它描述的是“按 FIPS 批准模式运行的
/// 配置”，不是 CMVP 认证声明。
pub fn fips_mode_provider() -> CryptoProvider {
    CryptoProvider {
        tls12_cipher_suites: Cow::Borrowed(&[]),
        tls13_cipher_suites: Cow::Borrowed(crate::cipher::FIPS_TLS13_SUITES),
        kx_groups: Cow::Borrowed(crate::kx::FIPS_KX_GROUPS),
        signature_verification_algorithms: crate::verify::FIPS_SUPPORTED_ALGORITHMS,
        secure_random: crate::random::FIPS_RANDOM,
        key_provider: crate::sign::KEY_LOADER,
        ticketer_factory: crate::ticketer::TICKETER_FACTORY,
    }
}
