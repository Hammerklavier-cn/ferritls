//! `CryptoProvider` 装配（M6）。
//!
//! rustls 0.23.43 的 `CryptoProvider` 共 **5 个字段**：
//! `cipher_suites` / `kx_groups` / `signature_verification_algorithms` /
//! `secure_random` / `key_provider`。本模块从 [`crate::cipher`]、
//! [`crate::kx`]、[`crate::verify`]、[`crate::random`]、[`crate::sign`]
//! 的静态表组装两个出厂配置。

use rustls::crypto::CryptoProvider;

/// 默认 provider（非批准模式）：全部 TLS 1.3 套件，并在 `tls12`
/// feature（默认启用）下追加 10 个 TLS 1.2 套件；七组密钥交换
/// （经典 ECDH 3 + X25519MLKEM768 混合 1 + 纯 ML-KEM 3）、全部验证
/// 算法、OS 熵直读。
///
/// `fips()` 返回 `false`（见 lib.rs“fips() 语义”）。
pub fn default_provider() -> CryptoProvider {
    #[cfg_attr(not(feature = "tls12"), allow(unused_mut))]
    let mut cipher_suites = crate::cipher::all_tls13_suites();
    #[cfg(feature = "tls12")]
    cipher_suites.extend(crate::tls12::all_tls12_suites());
    // RFC 8998 SM 套件（M9.4）：双门控——gm 开且 fips 关；追加在
    // 偏好序末尾（RFC 8998 非 IETF 背书）。批准模式清单永不 SM。
    #[cfg(all(feature = "gm", not(feature = "fips")))]
    cipher_suites.extend(crate::gm::gm_tls13_suites());

    #[cfg_attr(not(all(feature = "gm", not(feature = "fips"))), allow(unused_mut))]
    let mut kx_groups = crate::kx::ALL_KX_GROUPS.to_vec();
    #[cfg(all(feature = "gm", not(feature = "fips")))]
    kx_groups.push(crate::gm::CURVESM2_GROUP);

    #[cfg(all(feature = "gm", not(feature = "fips")))]
    let signature_verification_algorithms = crate::gm::GM_SUPPORTED_ALGORITHMS;
    #[cfg(not(all(feature = "gm", not(feature = "fips"))))]
    let signature_verification_algorithms = crate::verify::SUPPORTED_ALGORITHMS;

    CryptoProvider {
        cipher_suites,
        kx_groups,
        signature_verification_algorithms,
        secure_random: crate::random::SYSTEM_RANDOM,
        key_provider: crate::sign::KEY_LOADER,
    }
}

/// 批准模式 provider：仅 FIPS 批准套件/组/算法（AES-GCM/CCM、P-256/384、
/// RSA、ECDSA）+ CTR-DRBG 随机源 + 上电自检路径。`tls12` feature 下
/// 追加批准 TLS 1.2 子集（GCM×4 + CCM M=16×2）。
///
/// `fips()` 仍返回 `false`——它描述的是“按 FIPS 批准模式运行的配置”，
/// 不是 CMVP 认证声明。
pub fn fips_mode_provider() -> CryptoProvider {
    #[cfg_attr(not(feature = "tls12"), allow(unused_mut))]
    let mut cipher_suites = crate::cipher::fips_tls13_suites();
    #[cfg(feature = "tls12")]
    cipher_suites.extend(crate::tls12::fips_tls12_suites());

    CryptoProvider {
        cipher_suites,
        kx_groups: crate::kx::FIPS_KX_GROUPS.to_vec(),
        signature_verification_algorithms: crate::verify::FIPS_SUPPORTED_ALGORITHMS,
        secure_random: crate::random::FIPS_RANDOM,
        key_provider: crate::sign::KEY_LOADER,
    }
}
