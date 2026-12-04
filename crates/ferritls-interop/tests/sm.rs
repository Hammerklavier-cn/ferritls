#![cfg(all(feature = "sm", not(feature = "fips")))]

//! RFC 8998 商密套件互操作矩阵（M9.4，`sm` feature）。
//!
//! fips 构建下 SM 装配双门控关闭（default_provider 无 SM 面），
//! 本文件编译为空——批准模式排除面由 api.rs 的 sm 断言覆盖。
//!
//! 自互操作面（双方 ferritls，独立实现仲裁见 `tongsuo.rs`）：
//! - 两 SM 套件（TLS_SM4_GCM_SM3 / TLS_SM4_CCM_SM3）× curveSM2 完整
//!   握手 + ping/pong + 大负载多记录传输；
//! - **SM2 真实证书链校验**（webpki 经 Sm2SigSm3，按消息形态分派
//!   证书默认 ID / 握手 ID——见 sm.rs 文档）：leaf+int → sm2_root
//!   信任锚；不可信根负例；
//! - mTLS：SM2 客户端证书链（client_root 锚）+ 客户端 CertificateVerify
//!   （握手 ID）；
//! - KeyLog：SM 套件 extract_keys 恒 Err 但 key log 直供原始 traffic
//!   secret（AGENTS §4，CCM 同款事实）——5 个 label 齐全；
//! - 会话恢复：每个 SM 套件各自 Full → Resumed；**跨套件**
//!   （GCM ticket → CCM）在 rustls 0.23.46 因服务端要求精确套件相等
//!   而安全退回 Full，专门测试锁定该事实；
//! - 门禁：fips provider 无 SM 面（双向协商失败）；SM 套件仅 TLS 1.3
//!   （TLS 1.2-only 配置构建即拒绝）；
//! - `sm_provider()` 严格 profile：仅 SM 套件 + curveSM2 + SM2 认证，
//!   RSA/ECDSA 证书/密钥被拒绝；见 `sm_strict_provider_*`；
//! - dangerous_extract_secrets 对 SM 套件恒 Err（端到端）。
//!
//! 证书：tests/certs/sm2_*（自编译 OpenSSL 3.5.5 生成，SM2-with-SM3
//! 默认 ID 签发；再生成命令见该目录 README.md）。

mod common;

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use common::{ClientConn, ServerConn};
use rustls::pki_types::CertificateDer;
use rustls::{ClientConfig, HandshakeKind, KeyLog, RootCertStore, ServerConfig, Tls13CipherSuite};

use ferritls_rustls::sm::{CURVESM2_GROUP, SM2SIG_SM3, tls13_sm4_ccm_sm3, tls13_sm4_gcm_sm3};

fn sm_suite_cases() -> [&'static Tls13CipherSuite; 2] {
    [tls13_sm4_gcm_sm3(), tls13_sm4_ccm_sm3()]
}

fn cert(name: &str) -> CertificateDer<'static> {
    common::cert_from_certs_dir(name)
}

fn sm2_roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add(cert("sm2_root.pem")).expect("sm2 root");
    roots
}

/// SM 服务端：leaf+int 链 + PKCS#8 DER 私钥，钉扎 (套件, curveSM2)。
fn sm_server_config(suite: &'static Tls13CipherSuite) -> ServerConfig {
    let provider = common::ferritls_pinned(suite, CURVESM2_GROUP);
    let identity = Arc::new(
        rustls::crypto::Identity::from_cert_chain(vec![cert("sm2_leaf.pem"), cert("sm2_int.pem")])
            .expect("non-empty chain"),
    );
    ServerConfig::builder(Arc::new(provider))
        .with_no_client_auth()
        .with_single_cert(identity, common::key_from_certs_dir("sm2_leaf.key.der"))
        .expect("sm2 server config")
}

/// SM 客户端：真实 webpki 链校验（sm2_root 信任锚）。
fn sm_client_config(suite: &'static Tls13CipherSuite) -> ClientConfig {
    let provider = common::ferritls_pinned(suite, CURVESM2_GROUP);
    ClientConfig::builder(Arc::new(provider))
        .with_root_certificates(sm2_roots())
        .with_no_client_auth()
        .expect("sm2 client config")
}

/// 严格 RFC 8998 server：sm_provider（仅 SM 套件/curveSM2/SM2 密钥）。
fn sm_strict_server_config() -> ServerConfig {
    let identity = Arc::new(
        rustls::crypto::Identity::from_cert_chain(vec![cert("sm2_leaf.pem"), cert("sm2_int.pem")])
            .expect("non-empty chain"),
    );
    ServerConfig::builder(Arc::new(ferritls_rustls::sm_provider()))
        .with_no_client_auth()
        .with_single_cert(identity, common::key_from_certs_dir("sm2_leaf.key.der"))
        .expect("strict sm server config")
}

/// 严格 RFC 8998 client：sm_provider + SM2 信任锚。
fn sm_strict_client_config() -> ClientConfig {
    ClientConfig::builder(Arc::new(ferritls_rustls::sm_provider()))
        .with_root_certificates(sm2_roots())
        .with_no_client_auth()
        .expect("strict sm client config")
}

/// 两套件完整握手 + ping/pong（SM2 链校验全程）。
#[test]
fn sm_self_interop_both_suites() {
    for suite in sm_suite_cases() {
        let pong = common::handshake_ping_pong(
            sm_server_config(suite),
            sm_client_config(suite),
            suite.common.suite,
        )
        .unwrap_or_else(|e| panic!("{:?}: handshake: {e}", suite.common.suite));
        assert_eq!(pong, "pong");
    }
}

/// 严格 RFC 8998 profile：仅两 SM 套件、仅 curveSM2、仅 SM2 证书/密钥。
#[test]
fn sm_strict_provider_profile() {
    let p = ferritls_rustls::sm_provider();
    assert_eq!(p.tls13_cipher_suites.len(), 2);
    assert_eq!(p.kx_groups.len(), 1);
    assert_eq!(p.kx_groups[0].name(), CURVESM2_GROUP.name());
    assert_eq!(p.signature_verification_algorithms.mapping().len(), 1);
    assert_eq!(p.signature_verification_algorithms.mapping().len(), 1);
    assert_eq!(
        p.signature_verification_algorithms.mapping()[0].0,
        SM2SIG_SM3
    );
    assert_eq!(p.fips(), rustls::pki_types::FipsStatus::Unvalidated);

    let pong = common::handshake_ping_pong_with(
        sm_strict_server_config(),
        sm_strict_client_config(),
        tls13_sm4_gcm_sm3().common.suite,
        |s: &mut ServerConn| {
            assert_eq!(
                s.negotiated_key_exchange_group().map(|g| g.name()),
                Some(CURVESM2_GROUP.name())
            );
        },
        |c: &mut ClientConn| {
            assert_eq!(
                c.negotiated_key_exchange_group().map(|g| g.name()),
                Some(CURVESM2_GROUP.name())
            );
        },
    )
    .expect("strict sm handshake");
    assert_eq!(pong, "pong");
}

/// 严格 profile 的认证面：RSA 服务器证书、RSA 私钥、ECDSA 客户端证书
/// 都必须被拒绝（RFC 8998 §3.3.2/§3.3.3/§3.3.4）。
#[test]
fn sm_strict_provider_rejects_non_sm2_auth() {
    // 严格 key provider 在配置期拒绝 RSA 私钥。
    let rsa_identity = Arc::new(
        rustls::crypto::Identity::from_cert_chain(vec![cert("rsa_leaf.pem"), cert("rsa_int.pem")])
            .expect("non-empty chain"),
    );
    let rsa_cfg = ServerConfig::builder(Arc::new(ferritls_rustls::sm_provider()))
        .with_no_client_auth()
        .with_single_cert(rsa_identity, common::key_from_certs_dir("rsa_leaf.key.der"));
    let rsa_err = rsa_cfg.expect_err("strict sm_provider must reject RSA private keys");
    assert!(
        matches!(rsa_err, rustls::Error::General(_)),
        "strict sm_provider must reject RSA keys at load time: {rsa_err:?}"
    );

    // 非严格 server（混合 provider + RSA 证书）对严格 client：链/证书
    // 算法不在 SM2-only 验证面内，握手必须失败。
    let mixed_server = common::ferritls_pinned(tls13_sm4_gcm_sm3(), CURVESM2_GROUP);
    let rsa_identity = Arc::new(
        rustls::crypto::Identity::from_cert_chain(vec![cert("rsa_leaf.pem"), cert("rsa_int.pem")])
            .expect("non-empty chain"),
    );
    let server_cfg = ServerConfig::builder(Arc::new(mixed_server))
        .with_no_client_auth()
        .with_single_cert(rsa_identity, common::key_from_certs_dir("rsa_leaf.key.der"))
        .expect("mixed RSA server config");
    let mut rsa_roots = RootCertStore::empty();
    rsa_roots.add(cert("rsa_root.pem")).expect("rsa root");
    let strict_client = ClientConfig::builder(Arc::new(ferritls_rustls::sm_provider()))
        .with_root_certificates(rsa_roots)
        .with_no_client_auth()
        .expect("strict client config");
    let err = common::expect_handshake_failure(server_cfg, strict_client);
    assert!(
        matches!(
            err,
            rustls::Error::InvalidCertificate(_)
                | rustls::Error::PeerIncompatible(_)
                | rustls::Error::PeerMisbehaved(
                    rustls::error::PeerMisbehaved::NoCertificatesPresented
                )
                | rustls::Error::AlertReceived(_)
        ),
        "strict client must reject RSA server auth: {err:?}"
    );

    // 严格 server 的 CertificateRequest 只允许 sm2sig_sm3：混合 provider
    // 的 P-256 客户端证书必须被拒绝。
    let mut client_roots = RootCertStore::empty();
    client_roots
        .add(cert("client_root.pem"))
        .expect("client root");
    let verifier = Arc::new(
        rustls::server::WebPkiClientVerifier::builder(
            Arc::new(client_roots),
            &ferritls_rustls::sm_provider(),
        )
        .build()
        .expect("strict client verifier"),
    );
    let sm2_identity = Arc::new(
        rustls::crypto::Identity::from_cert_chain(vec![cert("sm2_leaf.pem"), cert("sm2_int.pem")])
            .expect("non-empty chain"),
    );
    let strict_server = ServerConfig::builder(Arc::new(ferritls_rustls::sm_provider()))
        .with_client_cert_verifier(verifier)
        .with_single_cert(sm2_identity, common::key_from_certs_dir("sm2_leaf.key.der"))
        .expect("strict mTLS server config");
    let mixed_client_provider = common::ferritls_pinned(tls13_sm4_gcm_sm3(), CURVESM2_GROUP);
    let client_identity = Arc::new(
        rustls::crypto::Identity::from_cert_chain(vec![cert("client_leaf.pem")])
            .expect("non-empty chain"),
    );
    let mixed_client = ClientConfig::builder(Arc::new(mixed_client_provider))
        .with_root_certificates(sm2_roots())
        .with_client_auth_cert(
            client_identity,
            common::key_from_certs_dir("client_leaf.key.der"),
        )
        .expect("mixed P-256 client config");
    let err = common::expect_handshake_failure(strict_server, mixed_client);
    assert!(
        matches!(
            err,
            rustls::Error::InvalidCertificate(_)
                | rustls::Error::PeerIncompatible(_)
                | rustls::Error::PeerMisbehaved(
                    rustls::error::PeerMisbehaved::NoCertificatesPresented
                )
                | rustls::Error::AlertReceived(_)
        ),
        "strict server must reject non-SM2 client auth: {err:?}"
    );
}

/// 大负载多记录传输（48 KiB = 3 满记录；rustls 明文缓冲上限 64 KiB，
/// 单次 write_all 不得超限）。
#[test]
fn sm_large_payload_multi_record() {
    let payload: Vec<u8> = (0..48 * 1024).map(|i| (i % 251) as u8).collect();
    for suite in sm_suite_cases() {
        common::transfer_roundtrip(sm_server_config(suite), sm_client_config(suite), &payload)
            .unwrap_or_else(|e| panic!("{:?}: transfer: {e}", suite.common.suite));
    }
}

/// 不可信根负例：root2.pem 不在 SM2 链的信任锚内 → 握手必须失败。
#[test]
fn sm_webpki_untrusted_root_rejected() {
    let mut roots = RootCertStore::empty();
    roots.add(cert("root2.pem")).expect("root2");
    for suite in sm_suite_cases() {
        let provider = common::ferritls_pinned(suite, CURVESM2_GROUP);
        let client_cfg = ClientConfig::builder(Arc::new(provider))
            .with_root_certificates(roots.clone())
            .with_no_client_auth()
            .expect("client config");
        let err = common::expect_handshake_failure(sm_server_config(suite), client_cfg);
        assert!(
            matches!(err, rustls::Error::InvalidCertificate(_)),
            "{:?}: expected InvalidCertificate, got {err:?}",
            suite.common.suite
        );
    }
}

/// mTLS：SM2 客户端证书（sm2_client_leaf，client_root 锚）+ 客户端
/// CertificateVerify（sm2sig_sm3，握手 ID）。
#[test]
fn sm_mtls_sm2_client_auth() {
    for suite in sm_suite_cases() {
        let provider = common::ferritls_pinned(suite, CURVESM2_GROUP);
        let mut client_roots = RootCertStore::empty();
        client_roots
            .add(cert("sm2_client_root.pem"))
            .expect("client root");
        let verifier = Arc::new(
            rustls::server::WebPkiClientVerifier::builder(Arc::new(client_roots), &provider)
                .build()
                .expect("client verifier"),
        );
        let sm2_identity = Arc::new(
            rustls::crypto::Identity::from_cert_chain(vec![
                cert("sm2_leaf.pem"),
                cert("sm2_int.pem"),
            ])
            .expect("non-empty chain"),
        );
        let server_cfg = ServerConfig::builder(Arc::new(provider.clone()))
            .with_client_cert_verifier(verifier)
            .with_single_cert(sm2_identity, common::key_from_certs_dir("sm2_leaf.key.der"))
            .expect("mtls server config");
        let client_identity = Arc::new(
            rustls::crypto::Identity::from_cert_chain(vec![cert("sm2_client_leaf.pem")])
                .expect("non-empty chain"),
        );
        let client_cfg = ClientConfig::builder(Arc::new(provider))
            .with_root_certificates(sm2_roots())
            .with_client_auth_cert(
                client_identity,
                common::key_from_certs_dir("sm2_client_leaf.key.der"),
            )
            .expect("sm2 client auth cert");
        common::handshake_ping_pong_with(
            server_cfg,
            client_cfg,
            suite.common.suite,
            |server: &mut ServerConn| {
                let identity = server.peer_identity().expect("client identity present");
                let leaf = common::peer_leaf(identity.identity());
                assert_eq!(leaf, &cert("sm2_client_leaf.pem"));
            },
            |_| {},
        )
        .unwrap_or_else(|e| panic!("{:?}: mtls handshake: {e}", suite.common.suite));
    }
}

/// 捕获型 KeyLog（同 session.rs）。
type LogEntry = (String, Vec<u8>, Vec<u8>);

#[derive(Debug, Default)]
struct CaptureLog(Mutex<Vec<LogEntry>>);

impl KeyLog for CaptureLog {
    fn log(&self, label: &str, client_random: &[u8], secret: &[u8]) {
        self.0
            .lock()
            .unwrap()
            .push((label.to_string(), client_random.to_vec(), secret.to_vec()));
    }
    fn will_log(&self, _label: &str) -> bool {
        true
    }
}

/// KeyLog：SM 套件 extract_keys 恒 Err，但 key log 由 rustls 直供原始
/// traffic secret——两套件均产生全部 5 个 label（CCM 同款事实守护）。
#[test]
fn sm_keylog_works_despite_extract_keys_err() {
    for suite in sm_suite_cases() {
        let log = Arc::new(CaptureLog::default());
        let mut client_cfg = sm_client_config(suite);
        client_cfg.key_log = log.clone();
        common::handshake_ping_pong(sm_server_config(suite), client_cfg, suite.common.suite)
            .unwrap_or_else(|e| panic!("{:?}: handshake: {e}", suite.common.suite));
        let labels: HashSet<String> = log
            .0
            .lock()
            .unwrap()
            .iter()
            .map(|(l, _, _)| l.clone())
            .collect();
        for expected in [
            "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
            "SERVER_HANDSHAKE_TRAFFIC_SECRET",
            "CLIENT_TRAFFIC_SECRET_0",
            "SERVER_TRAFFIC_SECRET_0",
            "EXPORTER_SECRET",
        ] {
            assert!(
                labels.contains(expected),
                "{:?}: keylog missing {expected} (got {labels:?})",
                suite.common.suite
            );
        }
    }
}

/// 会话恢复：两 SM 套件各自 Full → Resumed（PSK binder/恢复密钥调度
/// 走 HMAC-SM3 HKDF）。
#[test]
fn sm_session_resumption_both_suites() {
    for suite in sm_suite_cases() {
        let mut server_cfg = sm_server_config(suite);
        server_cfg.ticketer = Some(
            ferritls_rustls::ticketer::TICKETER_FACTORY
                .ticketer()
                .expect("ticketer"),
        );
        let mut client_cfg = sm_client_config(suite);
        client_cfg.resumption = rustls::client::Resumption::in_memory_sessions(16);

        common::handshake_ping_pong_with(
            server_cfg.clone(),
            client_cfg.clone(),
            suite.common.suite,
            |server: &mut ServerConn| {
                assert_eq!(server.handshake_kind(), Some(HandshakeKind::Full));
            },
            |client: &mut ClientConn| {
                assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
            },
        )
        .unwrap_or_else(|e| panic!("{:?}: first (full) handshake: {e}", suite.common.suite));

        common::handshake_ping_pong_with(
            server_cfg,
            client_cfg,
            suite.common.suite,
            |server: &mut ServerConn| {
                assert_eq!(server.handshake_kind(), Some(HandshakeKind::Resumed));
            },
            |client: &mut ClientConn| {
                assert_eq!(client.handshake_kind(), Some(HandshakeKind::Resumed));
            },
        )
        .unwrap_or_else(|e| panic!("{:?}: second (resumed) handshake: {e}", suite.common.suite));
    }
}

/// 跨套件恢复在 rustls 0.23.46 不发生：服务端 `can_resume` 要求
/// `resumedata.cipher_suite == suite.common.suite`（精确套件），客户端
/// `can_resume_from` 只比较哈希。GCM ticket → CCM 服务器会安全地退回
/// Full，而不是 Resumed；本测试锁定这一事实，避免文档再次写成“可互恢复”。
#[test]
fn sm_cross_suite_resumption_falls_back_to_full() {
    let gcm = tls13_sm4_gcm_sm3();
    let ccm = tls13_sm4_ccm_sm3();
    let ticketer = ferritls_rustls::ticketer::TICKETER_FACTORY
        .ticketer()
        .expect("ticketer");

    let mut gcm_server = sm_server_config(gcm);
    gcm_server.ticketer = Some(ticketer.clone());
    let mut gcm_server_control = sm_server_config(gcm);
    gcm_server_control.ticketer = Some(ticketer.clone());
    let mut ccm_server = sm_server_config(ccm);
    ccm_server.ticketer = Some(ticketer);

    let mut client = sm_client_config(gcm);
    client.resumption = rustls::client::Resumption::in_memory_sessions(16);
    common::handshake_ping_pong_with(
        gcm_server,
        client.clone(),
        gcm.common.suite,
        |server: &mut ServerConn| {
            assert_eq!(server.handshake_kind(), Some(HandshakeKind::Full));
        },
        |c: &mut ClientConn| {
            assert_eq!(c.handshake_kind(), Some(HandshakeKind::Full));
        },
    )
    .expect("GCM full handshake");

    // 同套件对照：证明 ticket store 确实共享且可恢复，排除“第二次本来
    // 就没带 ticket”导致的假 Full。
    common::handshake_ping_pong_with(
        gcm_server_control,
        client.clone(),
        gcm.common.suite,
        |server: &mut ServerConn| {
            assert_eq!(
                server.handshake_kind(),
                Some(HandshakeKind::Resumed),
                "same-suite ticket must resume (control)"
            );
        },
        |c: &mut ClientConn| {
            assert_eq!(
                c.handshake_kind(),
                Some(HandshakeKind::Resumed),
                "same-suite ticket must resume (control)"
            );
        },
    )
    .expect("same-suite resumption control");

    // 第二个 client 使用 CCM provider，但共享第一个 client 的 ticket
    // store（Resumption::clone 共享 Arc<ClientSessionStore>）。
    let mut client2 = sm_client_config(ccm);
    client2.resumption = client.resumption.clone();
    common::handshake_ping_pong_with(
        ccm_server,
        client2,
        ccm.common.suite,
        |server: &mut ServerConn| {
            assert_eq!(
                server.handshake_kind(),
                Some(HandshakeKind::Full),
                "rustls server requires exact cipher suite for resumption"
            );
        },
        |c: &mut ClientConn| {
            assert_eq!(
                c.handshake_kind(),
                Some(HandshakeKind::Full),
                "cross-suite ticket must fall back to a full handshake"
            );
        },
    )
    .expect("cross-suite fallback handshake");
}

/// 门禁：fips provider 与 SM 钉扎对端无公共套件（双向）。
#[test]
fn sm_fips_provider_has_no_sm_surface() {
    for suite in sm_suite_cases() {
        // fips 客户端 ↔ SM 服务端。
        let fips_client = common::client_config(ferritls_rustls::fips_mode_provider());
        let err = common::expect_handshake_failure(sm_server_config(suite), fips_client);
        assert!(
            matches!(
                err,
                rustls::Error::PeerIncompatible(_)
                    | rustls::Error::AlertReceived(
                        rustls::error::AlertDescription::HandshakeFailure
                    )
            ),
            "{:?}: fips client expected negotiation rejection, got {err:?}",
            suite.common.suite
        );
        // SM 客户端 ↔ fips 服务端（P-256 证书）。
        let fips_server = common::server_config(ferritls_rustls::fips_mode_provider())
            .expect("fips server config");
        let err = common::expect_handshake_failure(fips_server, sm_client_config(suite));
        assert!(
            matches!(
                err,
                rustls::Error::PeerIncompatible(_)
                    | rustls::Error::AlertReceived(
                        rustls::error::AlertDescription::HandshakeFailure
                    )
            ),
            "{:?}: fips server expected negotiation rejection, got {err:?}",
            suite.common.suite
        );
    }
}

/// SM 套件仅 TLS 1.3：TLS 1.2-only 客户端配置构建即拒绝（无可用
/// 套件）；curveSM2 不进入 TLS 1.2 supported_groups。
#[test]
fn sm_suites_tls13_only() {
    for suite in sm_suite_cases() {
        let provider = common::ferritls_pinned(suite, CURVESM2_GROUP);
        if let Ok(client_cfg) = common::try_client_config_tls12_only(Arc::new(provider)) {
            let err = common::expect_handshake_failure(sm_server_config(suite), client_cfg);
            assert!(
                matches!(
                    err,
                    rustls::Error::AlertReceived(_)
                        | rustls::Error::PeerIncompatible(_)
                        | rustls::Error::PeerMisbehaved(_)
                ),
                "{:?}: TLS 1.2-only handshake must fail, got {err:?}",
                suite.common.suite
            );
        }
    }
    assert!(
        !CURVESM2_GROUP
            .name()
            .usable_for_version(rustls::enums::ProtocolVersion::TLSv1_2)
    );
}

/// dangerous_extract_secrets 对 SM 套件恒 Err（extract_keys 无 SM4
/// 变体；端到端，同 session.rs CCM 契约）。
#[test]
fn sm_extract_secrets_unsupported() {
    for suite in sm_suite_cases() {
        let mut client_cfg = sm_client_config(suite);
        client_cfg.enable_secret_extraction = true;
        let mut server_cfg = sm_server_config(suite);
        server_cfg.enable_secret_extraction = true;

        let (server, client) = common::establish_pair(server_cfg, client_cfg).expect("handshake");
        assert!(
            client.into_conn().dangerous_extract_secrets().is_err(),
            "{:?}: client extract must Err",
            suite.common.suite
        );
        assert!(
            server.into_conn().dangerous_extract_secrets().is_err(),
            "{:?}: server extract must Err",
            suite.common.suite
        );
    }
}

/// SM2 密钥在 TLS 1.2 套件下必须被签名方案过滤拒绝（RFC 8998 §3.1：
/// 新套件仅 TLS 1.3；Sm2Key::algorithm() = Unknown(8) 不应匹配任何
/// 命名 TLS 1.2 签名方案）。
#[cfg(feature = "tls12")]
#[test]
fn sm_sm2_key_rejected_for_tls12_server_auth() {
    let suite = ferritls_rustls::tls12::tls12_ecdhe_ecdsa_with_aes_128_gcm_sha256();
    let provider = common::ferritls_pinned_tls12(suite, ferritls_rustls::kx::SECP256R1_GROUP);
    let server_cfg =
        common::server_config_tls12_with_cert(provider, "sm2_leaf.pem", "sm2_leaf.key.der")
            .expect("TLS 1.2 SM2-key server config should build for the negative handshake");
    let client_cfg =
        common::client_config_tls12_only(Arc::new(rustls_ring::DEFAULT_PROVIDER.clone()));
    let err = common::expect_handshake_failure(server_cfg, client_cfg);
    assert!(
        matches!(
            err,
            rustls::Error::General(_)
                | rustls::Error::PeerIncompatible(_)
                | rustls::Error::AlertReceived(_)
        ),
        "TLS 1.2 must reject an SM2 signing key: {err:?}"
    );
}
