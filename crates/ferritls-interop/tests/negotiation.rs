//! 套件协商顺序互操作：服务端偏好序（provider 声明序）对客户端 offer
//! 集的裁决，与批准模式（fips provider）的协商面拒绝。
//!
//! 此前的握手全部钉扎单套件——「多套件 offer 时服务端按自身偏好
//! 选择」与「无公共套件时协商失败」从未被执行过。

mod common;

use std::sync::Arc;

use common::handshake_ping_pong;
use rustls::crypto::CryptoProvider;
use rustls::{AlertDescription, CipherSuite, ClientConnection, ServerConnection};

const AES128: CipherSuite = CipherSuite::TLS13_AES_128_GCM_SHA256;
const AES256: CipherSuite = CipherSuite::TLS13_AES_256_GCM_SHA384;
const CHACHA: CipherSuite = CipherSuite::TLS13_CHACHA20_POLY1305_SHA256;

/// 默认 provider，但套件面收窄为给定子集（保持声明序的相对顺序）。
fn provider_with_suites(suites: &[CipherSuite]) -> CryptoProvider {
    let base = ferritls_rustls::default_provider();
    let cipher_suites: Vec<_> = suites
        .iter()
        .map(|want| {
            base.cipher_suites
                .iter()
                .find(|s| s.suite() == *want)
                .copied()
                .unwrap_or_else(|| panic!("suite {want:?} not in default provider"))
        })
        .collect();
    CryptoProvider {
        cipher_suites,
        kx_groups: base.kx_groups,
        signature_verification_algorithms: base.signature_verification_algorithms,
        secure_random: base.secure_random,
        key_provider: base.key_provider,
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

/// rustls 服务端默认尊重客户端 offer 顺序（`ignore_client_order =
/// false`）：客户端只开 {ChaCha, AES256} 且 ChaCha 在前 → 协商 ChaCha。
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

/// 服务端偏好（`ignore_client_order = true`）：同样只开 {ChaCha,
/// AES256} 的客户端，服务端按自身声明序选 AES256-GCM。
#[test]
fn server_preference_wins_when_client_order_ignored() {
    let client = provider_with_suites(&[CHACHA, AES256]);
    let mut server_cfg =
        common::server_config(ferritls_rustls::default_provider()).expect("server config");
    server_cfg.ignore_client_order = true;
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

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server_io = std::net::TcpStream::connect(addr).expect("connect");
    let client_io = listener
        .incoming()
        .next()
        .expect("incoming")
        .expect("accept");

    let server = std::thread::spawn(move || -> Result<(), rustls::Error> {
        let mut conn = ServerConnection::new(Arc::new(server_cfg))?;
        let mut io = server_io;
        while conn.is_handshaking() {
            common::drive_server(&mut conn, &mut io)?;
        }
        Err(rustls::Error::General(
            "server handshake completed — fips negotiation surface was breached".into(),
        ))
    });

    let mut conn = ClientConnection::new(
        Arc::new(client_cfg),
        rustls::pki_types::ServerName::try_from("localhost".to_string()).expect("name"),
    )
    .expect("client conn");
    let mut io = client_io;
    let client_err = loop {
        match common::drive_client(&mut conn, &mut io) {
            Err(e) => break e,
            Ok(()) => assert!(
                conn.is_handshaking(),
                "client handshake completed — fips negotiation surface was breached"
            ),
        }
    };
    assert_eq!(
        client_err,
        rustls::Error::AlertReceived(AlertDescription::HandshakeFailure),
        "fips server must reject with handshake_failure"
    );

    match server.join() {
        Ok(Ok(())) => panic!("server handshake completed — fips negotiation surface was breached"),
        Ok(Err(_)) => {}
        Err(panic) => std::panic::panic_any(panic),
    }
}

/// TLS 1.2-only 客户端（ring provider）vs ferritls 服务端（默认 provider
/// 已装配 TLS 1.2 套件）：协商必须成功。ring 客户端默认套件序把
/// `ECDHE_ECDSA_WITH_AES_256_GCM_SHA384` 放在 TLS 1.2 首位，而 rustls
/// 服务端尊重客户端 offer 顺序，故期望该套件。这是适配层记录层、PRF
/// 与签名选择的端到端锚点（此前该测试钉扎的是「无 TLS 1.2 套件」的
/// 拒绝面）。
#[cfg(feature = "tls12")]
#[test]
// rustls 0.23.48 起 `ring::default_provider` 标注 deprecated（无后量子
// 算法）；ring 在本仓仅作独立互操作基线，仍是有意选用的固定 provider。
#[allow(deprecated)]
fn tls12_only_client_negotiates_with_bundled_provider() {
    let server_cfg =
        common::server_config(ferritls_rustls::default_provider()).expect("server config");
    let client_cfg =
        common::client_config_tls12_only(Arc::new(rustls::crypto::ring::default_provider()));

    let got = handshake_ping_pong(
        server_cfg,
        client_cfg,
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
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
                .unwrap_or_else(|e| panic!("{:?}: server config: {e}", suite.suite()));
        let client = common::ferritls_pinned(suite, ferritls_rustls::kx::SECP256R1_GROUP);
        handshake_ping_pong(server_cfg, common::client_config(client), suite.suite())
            .unwrap_or_else(|e| panic!("{:?}: fips TLS 1.2 handshake: {e}", suite.suite()));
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
        let client = common::ferritls_pinned(suite, ferritls_rustls::kx::SECP256R1_GROUP);
        let server_cfg =
            common::server_config(ferritls_rustls::fips_mode_provider()).expect("server config");
        let err = common::expect_handshake_failure(server_cfg, common::client_config(client));
        assert!(
            matches!(
                err,
                rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure)
                    | rustls::Error::PeerIncompatible(_)
            ),
            "{:?}: expected handshake-level rejection, got {err:?}",
            suite.suite()
        );
    }
}

/// 批准模式的 TLS 1.2 签名面：EdDSA 非批准算法，即便客户端 offer
/// （ring 的 TLS 1.2 清单含 Ed25519）也不得用于 ServerKeyExchange。
/// TLS 1.3 由 provider 级 `FIPS_SUPPORTED_ALGORITHMS` 排除 Ed25519；
/// TLS 1.2 的套件级 `sign` 清单必须给出同样的批准面。
#[cfg(feature = "tls12")]
#[test]
// rustls 0.23.48 起 `ring::default_provider` 标注 deprecated（无后量子
// 算法）；ring 在本仓仅作独立互操作基线，仍是有意选用的固定 provider。
#[allow(deprecated)]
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
            .find(|s| s.suite() == suite.suite())
            .unwrap_or_else(|| panic!("{:?} missing from fips list", suite.suite()));
        let server_provider = CryptoProvider {
            cipher_suites: vec![fips_suite],
            kx_groups: vec![ferritls_rustls::kx::SECP256R1_GROUP],
            ..ferritls_rustls::fips_mode_provider()
        };
        let server_cfg = common::server_config_tls12_with_cert(
            server_provider,
            "ed25519_leaf.pem",
            "ed25519_leaf.key.der",
        )
        .expect("fips server config");
        let client_cfg =
            common::client_config_tls12_only(Arc::new(rustls::crypto::ring::default_provider()));
        let err = common::expect_handshake_failure(server_cfg, client_cfg);
        assert!(
            matches!(err, rustls::Error::General(_))
                | matches!(
                    err,
                    rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure)
                )
                | matches!(err, rustls::Error::PeerIncompatible(_)),
            "{:?}: expected signing-side rejection, got {err:?}",
            suite.suite()
        );
    }
}
