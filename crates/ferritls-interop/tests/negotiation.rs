//! 套件协商顺序互操作：服务端偏好序（provider 声明序）对客户端 offer
//! 集的裁决，与批准模式（fips provider）的协商面拒绝。
//!
//! 此前的握手全部钉扎单套件——「多套件 offer 时服务端按自身偏好
//! 选择」与「无公共套件时协商失败」从未被执行过。

mod common;

use std::borrow::Cow;
use std::sync::Arc;

use common::handshake_ping_pong;
use rustls::Error;
use rustls::crypto::CipherSuite;
use rustls::crypto::CryptoProvider;
use rustls::error::AlertDescription;

const AES128: CipherSuite = CipherSuite::TLS13_AES_128_GCM_SHA256;
const AES256: CipherSuite = CipherSuite::TLS13_AES_256_GCM_SHA384;
const CHACHA: CipherSuite = CipherSuite::TLS13_CHACHA20_POLY1305_SHA256;

/// 默认 provider，但套件面收窄为给定子集（保持声明序的相对顺序）。
fn provider_with_suites(suites: &[CipherSuite]) -> CryptoProvider {
    let base = ferritls_rustls::default_provider();
    let tls13_cipher_suites: Vec<_> = suites
        .iter()
        .map(|want| {
            *base
                .tls13_cipher_suites
                .iter()
                .find(|s| s.common.suite == *want)
                .unwrap_or_else(|| panic!("suite {want:?} not in default provider"))
        })
        .collect();
    CryptoProvider {
        tls13_cipher_suites: Cow::Owned(tls13_cipher_suites),
        ..base
    }
}

/// 客户端全开 vs 服务端默认：服务端按声明序选首选（AES128-GCM）。
#[test]
fn server_preference_picks_top_suite_from_wide_offer() {
    let provider = ferritls_rustls::default_provider();
    handshake_ping_pong(
        common::server_config(provider.clone()).expect("server config"),
        common::client_config(provider),
        AES128,
    )
    .expect("wide-offer handshake");
}

/// rustls 服务端默认尊重客户端 offer 顺序（`PreferClientOrder`）：
/// 客户端只开 {ChaCha, AES256} 且 ChaCha 在前 → 协商 ChaCha。
#[test]
fn client_offer_order_honored_by_default() {
    let client = provider_with_suites(&[CHACHA, AES256]);
    handshake_ping_pong(
        common::server_config(ferritls_rustls::default_provider()).expect("server config"),
        common::client_config(client),
        CHACHA,
    )
    .expect("client-order handshake");
}

/// 服务端偏好（`PreferServerOrder`）：同样只开 {ChaCha, AES256} 的
/// 客户端，服务端按自身声明序选 AES256-GCM。
#[test]
fn server_preference_wins_when_client_order_ignored() {
    let client = provider_with_suites(&[CHACHA, AES256]);
    let mut server_cfg =
        common::server_config(ferritls_rustls::default_provider()).expect("server config");
    server_cfg.cipher_suite_selector = &rustls::server::PreferServerOrder;
    handshake_ping_pong(server_cfg, common::client_config(client), AES256)
        .expect("server-preference handshake");
}

/// 客户端只开 ChaCha：服务端在其偏好序中找不到更靠前者，回退到
/// ChaCha（多套件 offer 的回退路径）。
#[test]
fn chacha_only_offer_falls_through_to_chacha() {
    let client = provider_with_suites(&[CHACHA]);
    handshake_ping_pong(
        common::server_config(ferritls_rustls::default_provider()).expect("server config"),
        common::client_config(client),
        CHACHA,
    )
    .expect("chacha-only handshake");
}

/// 批准模式正向对照：fips 服务端与 AES256-only 客户端按批准套件协商。
#[test]
fn fips_provider_negotiates_approved_suite() {
    let client = provider_with_suites(&[AES256]);
    handshake_ping_pong(
        common::server_config(ferritls_rustls::fips_mode_provider()).expect("server config"),
        common::client_config(client),
        AES256,
    )
    .expect("fips approved handshake");
}

/// 批准模式协商面拒绝：fips 服务端 vs ChaCha-only 客户端——无公共
/// 套件，服务端必须立刻以 handshake_failure alert 拒绝 ClientHello
/// （非批准套件不能在协商层混入 fips provider）。
#[test]
fn fips_provider_rejects_non_approved_suite() {
    let server_cfg =
        common::server_config(ferritls_rustls::fips_mode_provider()).expect("server config");
    let client_cfg = common::client_config(provider_with_suites(&[CHACHA]));

    let (server_io, client_io) = common::tcp_pair();
    let server = std::thread::spawn(move || {
        common::TlsStream::accept(server_io, Arc::new(server_cfg)).map(|_| ())
    });
    let client_err = common::TlsStream::connect(
        client_io,
        Arc::new(client_cfg),
        rustls::pki_types::ServerName::try_from("localhost".to_string()).expect("name"),
    )
    .err()
    .expect("client handshake completed — fips negotiation surface was breached");

    assert_eq!(
        client_err,
        Error::AlertReceived(AlertDescription::HandshakeFailure),
        "fips server must reject with handshake_failure"
    );

    match server.join() {
        Ok(Ok(())) => panic!("server handshake completed — fips negotiation surface was breached"),
        Ok(Err(_)) => {}
        Err(panic) => std::panic::panic_any(panic),
    }
}

/// TLS 1.2-only 客户端（ring provider）vs ferritls 服务端（默认 provider
/// 已装配 TLS 1.2 套件）：协商必须成功。0.24 服务端默认按自身偏好序
/// 裁决（ferritls 的 TLS 1.2 清单以 AES-128-GCM 为首），故期望该
/// 套件。这是适配层记录层、PRF 与签名选择的端到端锚点。
#[cfg(feature = "tls12")]
#[test]
fn tls12_only_client_negotiates_with_bundled_provider() {
    let server_cfg =
        common::server_config(ferritls_rustls::default_provider()).expect("server config");
    let mut ring = rustls_ring::DEFAULT_PROVIDER.clone();
    ring.tls13_cipher_suites = Cow::Borrowed(&[]);
    let client_cfg = common::client_config_tls12_only(Arc::new(ring));

    let got = handshake_ping_pong(
        server_cfg,
        client_cfg,
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    )
    .expect("TLS 1.2 handshake must succeed");
    assert_eq!(got, "pong");
}

/// 批准模式的 TLS 1.2 正向面：fips provider 的 6 个套件各自按证书类型
/// 握手成功（ECDSA 套件用 P-256 leaf，RSA 套件用 RSA-2048 leaf）。
#[cfg(feature = "tls12")]
#[test]
fn fips_provider_negotiates_all_tls12_suites() {
    let ecdsa = ("leaf.pem", "leaf.key.der");
    let rsa = ("rsa_leaf.pem", "rsa_leaf.key.der");
    for (suite, (cert, key)) in [
        (
            ferritls_rustls::tls12::tls12_ecdhe_ecdsa_with_aes_128_gcm_sha256(),
            ecdsa,
        ),
        (
            ferritls_rustls::tls12::tls12_ecdhe_ecdsa_with_aes_256_gcm_sha384(),
            ecdsa,
        ),
        (
            ferritls_rustls::tls12::tls12_ecdhe_rsa_with_aes_128_gcm_sha256(),
            rsa,
        ),
        (
            ferritls_rustls::tls12::tls12_ecdhe_rsa_with_aes_256_gcm_sha384(),
            rsa,
        ),
        (
            ferritls_rustls::tls12::tls12_ecdhe_ecdsa_with_aes_128_ccm(),
            ecdsa,
        ),
        (
            ferritls_rustls::tls12::tls12_ecdhe_ecdsa_with_aes_256_ccm(),
            ecdsa,
        ),
    ] {
        let server_cfg =
            common::server_config_tls12_with_cert(ferritls_rustls::fips_mode_provider(), cert, key)
                .unwrap_or_else(|e| panic!("{:?}: server config: {e}", suite.common.suite));
        let client = common::ferritls_pinned_tls12(suite, ferritls_rustls::kx::SECP256R1_GROUP);
        handshake_ping_pong(
            server_cfg,
            common::client_config(client),
            suite.common.suite,
        )
        .unwrap_or_else(|e| panic!("{:?}: fips TLS 1.2 handshake: {e}", suite.common.suite));
    }
}

/// 批准模式的 TLS 1.2 拒绝面：ChaCha20-Poly1305 与 CCM_8 不在批准
/// 子集（GCM×4 + CCM M=16×2），fips 服务端必须在协商层拒绝。
#[cfg(feature = "tls12")]
#[test]
fn fips_provider_rejects_tls12_non_approved_suites() {
    for suite in [
        ferritls_rustls::tls12::tls12_ecdhe_ecdsa_with_chacha20_poly1305_sha256(),
        ferritls_rustls::tls12::tls12_ecdhe_ecdsa_with_aes_128_ccm_8(),
    ] {
        let client = common::ferritls_pinned_tls12(suite, ferritls_rustls::kx::SECP256R1_GROUP);
        let server_cfg =
            common::server_config(ferritls_rustls::fips_mode_provider()).expect("server config");
        let err = common::expect_handshake_failure(server_cfg, common::client_config(client));
        assert!(
            matches!(
                err,
                rustls::Error::AlertReceived(AlertDescription::HandshakeFailure)
                    | rustls::Error::PeerIncompatible(_)
            ),
            "{:?}: expected handshake-level rejection, got {err:?}",
            suite.common.suite
        );
    }
}

/// 批准模式的 TLS 1.2 签名面：EdDSA 非批准算法，即便客户端 offer
/// （ring 的 TLS 1.2 清单含 Ed25519）也不得用于 ServerKeyExchange。
/// TLS 1.3 由 provider 级 `FIPS_SUPPORTED_ALGORITHMS` 排除 Ed25519；
/// TLS 1.2 的套件级 `sign` 清单必须给出同样的批准面。
#[cfg(feature = "tls12")]
#[test]
fn fips_provider_rejects_ed25519_tls12_server_auth() {
    let fips_suites = ferritls_rustls::tls12::fips_tls12_suites();
    for suite in [
        ferritls_rustls::tls12::tls12_ecdhe_ecdsa_with_aes_128_gcm_sha256(),
        ferritls_rustls::tls12::tls12_ecdhe_ecdsa_with_aes_256_gcm_sha384(),
        ferritls_rustls::tls12::tls12_ecdhe_ecdsa_with_aes_128_ccm(),
        ferritls_rustls::tls12::tls12_ecdhe_ecdsa_with_aes_256_ccm(),
    ] {
        // 钉扎该套件的批准实例（而非让服务端在 6 个套件里自选），
        // 确保 4 个 `sign` 清单各自都被执行。
        let fips_suite = fips_suites
            .iter()
            .copied()
            .find(|s| s.common.suite == suite.common.suite)
            .unwrap_or_else(|| panic!("{:?} missing from fips list", suite.common.suite));
        let server_provider = CryptoProvider {
            tls12_cipher_suites: Cow::Owned(vec![fips_suite]),
            tls13_cipher_suites: Cow::Borrowed(&[]),
            kx_groups: Cow::Owned(vec![ferritls_rustls::kx::SECP256R1_GROUP]),
            ..ferritls_rustls::fips_mode_provider()
        };
        let server_cfg = common::server_config_tls12_with_cert(
            server_provider,
            "ed25519_leaf.pem",
            "ed25519_leaf.key.der",
        )
        .expect("fips server config");
        let client_cfg =
            common::client_config_tls12_only(Arc::new(rustls_ring::DEFAULT_PROVIDER.clone()));
        let err = common::expect_handshake_failure(server_cfg, client_cfg);
        assert!(
            matches!(err, rustls::Error::General(_))
                | matches!(
                    err,
                    rustls::Error::AlertReceived(AlertDescription::HandshakeFailure)
                )
                | matches!(err, rustls::Error::PeerIncompatible(_)),
            "{:?}: expected signing-side rejection, got {err:?}",
            suite.common.suite
        );
    }
}
