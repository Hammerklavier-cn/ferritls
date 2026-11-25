#![cfg(feature = "tls12")]

//! TLS 1.2 套件装配矩阵（M8.6）。
//!
//! - 全 10 套件（GCM×4、ChaCha×2、CCM×4）× 经典组
//!   （X25519/P-256/P-384）自互操作；
//! - GCM×4 + ChaCha×2 与 ring 双向交叉（ring 无 TLS 1.2 CCM，CCM 仅
//!   自互操作）；
//! - 签名面变体：ECDSA 套件分别配 P-256/P-384/Ed25519 leaf 证书。
//!
//! 证书按套件签名面选择：ECDSA 套件用 P-256 leaf，RSA 套件用
//! RSA-2048 leaf；客户端用 accept-all 验证器（provider 测试惯例）。

mod common;

use common::{ferritls_pinned, ring_pinned};
use rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, OutboundChunks, OutboundPlainMessage, Tls12AeadAlgorithm,
};
use rustls::{ContentType, ProtocolVersion, SupportedCipherSuite};

const ECDSA_CERT: (&str, &str) = ("leaf.pem", "leaf.key.der");
const RSA_CERT: (&str, &str) = ("rsa_leaf.pem", "rsa_leaf.key.der");

fn self_handshake(
    suite: SupportedCipherSuite,
    group: &'static dyn rustls::crypto::SupportedKxGroup,
    cert: (&str, &str),
) {
    let server = common::server_config_with_cert(ferritls_pinned(suite, group), cert.0, cert.1)
        .unwrap_or_else(|e| panic!("{:?}: server config: {e}", suite.suite()));
    let client = common::client_config(ferritls_pinned(suite, group));
    common::handshake_ping_pong(server, client, suite.suite())
        .unwrap_or_else(|e| panic!("{:?}: handshake: {e}", suite.suite()));
}

fn cross_handshake(suite: SupportedCipherSuite, ring_is_client: bool, cert: (&str, &str)) {
    let ferritls = ferritls_pinned(suite, ferritls_rustls::kx::X25519_GROUP);
    let ring = ring_pinned(suite);
    let (client, server) = if ring_is_client {
        (ring, ferritls)
    } else {
        (ferritls, ring)
    };
    let server_cfg = common::server_config_with_cert(server, cert.0, cert.1)
        .unwrap_or_else(|e| panic!("{:?}: server config: {e}", suite.suite()));
    common::handshake_ping_pong(server_cfg, common::client_config(client), suite.suite())
        .unwrap_or_else(|e| panic!("{:?}: cross handshake: {e}", suite.suite()));
}

#[test]
fn tls12_all_suites_self_handshake() {
    use ferritls_rustls::kx::{SECP256R1_GROUP, SECP384R1_GROUP, X25519_GROUP};
    use ferritls_rustls::tls12::{
        tls12_ecdhe_ecdsa_with_aes_128_ccm, tls12_ecdhe_ecdsa_with_aes_128_ccm_8,
        tls12_ecdhe_ecdsa_with_aes_128_gcm_sha256, tls12_ecdhe_ecdsa_with_aes_256_ccm,
        tls12_ecdhe_ecdsa_with_aes_256_ccm_8, tls12_ecdhe_ecdsa_with_aes_256_gcm_sha384,
        tls12_ecdhe_ecdsa_with_chacha20_poly1305_sha256, tls12_ecdhe_rsa_with_aes_128_gcm_sha256,
        tls12_ecdhe_rsa_with_aes_256_gcm_sha384, tls12_ecdhe_rsa_with_chacha20_poly1305_sha256,
    };

    let groups = [X25519_GROUP, SECP256R1_GROUP, SECP384R1_GROUP];
    let ecdsa_suites = [
        tls12_ecdhe_ecdsa_with_aes_128_gcm_sha256(),
        tls12_ecdhe_ecdsa_with_aes_256_gcm_sha384(),
        tls12_ecdhe_ecdsa_with_chacha20_poly1305_sha256(),
        tls12_ecdhe_ecdsa_with_aes_128_ccm(),
        tls12_ecdhe_ecdsa_with_aes_256_ccm(),
        tls12_ecdhe_ecdsa_with_aes_128_ccm_8(),
        tls12_ecdhe_ecdsa_with_aes_256_ccm_8(),
    ];
    let rsa_suites = [
        tls12_ecdhe_rsa_with_aes_128_gcm_sha256(),
        tls12_ecdhe_rsa_with_aes_256_gcm_sha384(),
        tls12_ecdhe_rsa_with_chacha20_poly1305_sha256(),
    ];

    for suite in ecdsa_suites {
        for &group in &groups {
            self_handshake(suite, group, ECDSA_CERT);
        }
    }
    for suite in rsa_suites {
        for &group in &groups {
            self_handshake(suite, group, RSA_CERT);
        }
    }
}

#[test]
fn tls12_gcm_chacha_cross_handshake_with_ring() {
    use ferritls_rustls::tls12::{
        tls12_ecdhe_ecdsa_with_aes_128_gcm_sha256, tls12_ecdhe_ecdsa_with_aes_256_gcm_sha384,
        tls12_ecdhe_ecdsa_with_chacha20_poly1305_sha256, tls12_ecdhe_rsa_with_aes_128_gcm_sha256,
        tls12_ecdhe_rsa_with_aes_256_gcm_sha384, tls12_ecdhe_rsa_with_chacha20_poly1305_sha256,
    };

    let ecdsa_suites = [
        tls12_ecdhe_ecdsa_with_aes_128_gcm_sha256(),
        tls12_ecdhe_ecdsa_with_aes_256_gcm_sha384(),
        tls12_ecdhe_ecdsa_with_chacha20_poly1305_sha256(),
    ];
    let rsa_suites = [
        tls12_ecdhe_rsa_with_aes_128_gcm_sha256(),
        tls12_ecdhe_rsa_with_aes_256_gcm_sha384(),
        tls12_ecdhe_rsa_with_chacha20_poly1305_sha256(),
    ];

    for suite in ecdsa_suites {
        cross_handshake(suite, true, ECDSA_CERT);
        cross_handshake(suite, false, ECDSA_CERT);
    }
    for suite in rsa_suites {
        cross_handshake(suite, true, RSA_CERT);
        cross_handshake(suite, false, RSA_CERT);
    }
}

/// 签名面变体：同一 ECDSA 套件分别使用 P-384 与 Ed25519 leaf，
/// 覆盖 TLS 1.2 sign 清单中的 ECDSA_NISTP384_SHA384 与 ED25519。
#[test]
fn tls12_ecdsa_signature_scheme_variants() {
    use ferritls_rustls::kx::X25519_GROUP;
    use ferritls_rustls::tls12::tls12_ecdhe_ecdsa_with_aes_128_gcm_sha256;

    let suite = tls12_ecdhe_ecdsa_with_aes_128_gcm_sha256();
    self_handshake(suite, X25519_GROUP, ("p384_leaf.pem", "p384_leaf.key.der"));
    self_handshake(
        suite,
        X25519_GROUP,
        ("ed25519_leaf.pem", "ed25519_leaf.key.der"),
    );
}

const RECORD_PAYLOAD: &[u8] = b"tls12 record payload";
const RECORD_SEQ: u64 = 0x0102_0304_0506_0708;

fn tls12_aead(suite: SupportedCipherSuite) -> &'static dyn Tls12AeadAlgorithm {
    match suite {
        SupportedCipherSuite::Tls12(suite) => suite.aead_alg,
        _ => panic!("expected a TLS 1.2 suite"),
    }
}

fn encrypt_record(
    aead: &'static dyn Tls12AeadAlgorithm,
    key: &[u8; 32],
    iv: &[u8],
    extra: &[u8],
) -> Vec<u8> {
    let mut enc = aead.encrypter(AeadKey::from(*key), iv, extra);
    let chunks = [RECORD_PAYLOAD];
    let msg = OutboundPlainMessage {
        typ: ContentType::ApplicationData,
        version: ProtocolVersion::TLSv1_2,
        payload: OutboundChunks::new(&chunks),
    };
    enc.encrypt(msg, RECORD_SEQ)
        .expect("encrypt")
        .payload
        .as_ref()
        .to_vec()
}

fn decrypt_record(
    aead: &'static dyn Tls12AeadAlgorithm,
    key: &[u8; 32],
    iv: &[u8],
    record: &[u8],
) -> Vec<u8> {
    let mut dec = aead.decrypter(AeadKey::from(*key), iv);
    let mut buf = record.to_vec();
    let msg = InboundOpaqueMessage::new(
        ContentType::ApplicationData,
        ProtocolVersion::TLSv1_2,
        &mut buf,
    );
    dec.decrypt(msg, RECORD_SEQ)
        .expect("decrypt")
        .payload
        .to_vec()
}

/// ring 记录层差分：同一 key/iv/seq 下 ferritls 与 rustls-ring 的记录
/// 字节必须逐字节一致，并双向交叉解密。只覆盖 32 B 密钥的
/// AES-256-GCM 与 ChaCha；ring 的 `AeadKey` 只能从 `[u8; 32]` 构造，
/// 16 B 的 AES-128-GCM/CCM 无法走这条差分，继续由适配层
/// `record_vectors_match_openssl` 的 OpenSSL 固定向量锚定。
#[test]
fn tls12_record_bytes_match_rustls_ring() {
    let key = [0x5au8; 32];
    let salt = [0x10u8, 0x11, 0x12, 0x13];
    let extra = [0x20u8, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27];
    let chacha_iv = [
        0x10u8, 0x11, 0x12, 0x13, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
    ];
    let no_extra: &[u8] = &[];

    let cases: [(SupportedCipherSuite, SupportedCipherSuite, &[u8], &[u8]); 2] = [
        (
            ferritls_rustls::tls12::tls12_ecdhe_ecdsa_with_aes_256_gcm_sha384(),
            rustls::crypto::ring::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            salt.as_slice(),
            extra.as_slice(),
        ),
        (
            ferritls_rustls::tls12::tls12_ecdhe_ecdsa_with_chacha20_poly1305_sha256(),
            rustls::crypto::ring::cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            chacha_iv.as_slice(),
            no_extra,
        ),
    ];

    for (ferritls_suite, ring_suite, iv, extra) in cases {
        let ferritls = tls12_aead(ferritls_suite);
        let ring = tls12_aead(ring_suite);
        let ferritls_record = encrypt_record(ferritls, &key, iv, extra);
        let ring_record = encrypt_record(ring, &key, iv, extra);
        assert_eq!(
            ferritls_record,
            ring_record,
            "{:?}: record bytes differ from rustls-ring",
            ferritls_suite.suite()
        );
        assert_eq!(
            decrypt_record(ferritls, &key, iv, &ring_record),
            RECORD_PAYLOAD,
            "{:?}: ferritls cannot open ring record",
            ferritls_suite.suite()
        );
        assert_eq!(
            decrypt_record(ring, &key, iv, &ferritls_record),
            RECORD_PAYLOAD,
            "{:?}: ring cannot open ferritls record",
            ferritls_suite.suite()
        );
    }
}

/// PQ 组的 TLS 1.2 门禁（握手级）：客户端 provider 只保留
/// X25519MLKEM768（`usable_for_version` 仅 TLS 1.3）。TLS 1.2-only
/// 配置若能在构建阶段通过，握手必须以错误终止；不能把 PQ 组带进
/// supported_groups。
#[test]
fn tls12_pq_only_kx_group_handshake_fails() {
    use std::sync::Arc;

    let suite = ferritls_rustls::tls12::tls12_ecdhe_ecdsa_with_aes_128_gcm_sha256();
    let mut client_provider = ferritls_pinned(suite, ferritls_rustls::kx::X25519_GROUP);
    client_provider.kx_groups = vec![ferritls_rustls::kx::X25519MLKEM768_GROUP];

    let server_cfg =
        common::server_config(ferritls_pinned(suite, ferritls_rustls::kx::X25519_GROUP))
            .expect("server config");

    // 配置构建若已拒绝（无 TLS 1.2 可用组），同样满足门禁。
    let Ok(client_cfg) = common::try_client_config_tls12_only(Arc::new(client_provider)) else {
        return;
    };

    let err = common::expect_handshake_failure(server_cfg, client_cfg);
    assert_eq!(
        err,
        rustls::Error::InvalidMessage(rustls::InvalidMessage::IllegalEmptyList("NamedGroups")),
        "TLS 1.2 must filter PQ groups out of supported_groups"
    );
}
