#![cfg(all(feature = "gm", not(feature = "fips")))]

//! RFC 8998 商密套件互操作矩阵（M9.4，`gm` feature）。
//!
//! fips 构建下 SM 装配双门控关闭（default_provider 无 SM 面），
//! 本文件编译为空——批准模式排除面由 api.rs 的 gm 断言覆盖。
//!
//! 自互操作面（双方 ferritls，独立实现仲裁见 `tongsuo.rs`）：
//! - 两 SM 套件（TLS_SM4_GCM_SM3 / TLS_SM4_CCM_SM3）× curveSM2 完整
//!   握手 + ping/pong + 大负载多记录传输；
//! - **SM2 真实证书链校验**（webpki 经 Sm2SigSm3，双 ID 接受——
//!   rustls 链校验与 CertificateVerify 共用验证算法，见 gm.rs 文档）：
//!   leaf+int → sm2_root 信任锚；不可信根负例；
//! - mTLS：SM2 客户端证书链（client_root 锚）+ 客户端 CertificateVerify
//!   （握手 ID）；
//! - KeyLog：SM 套件 extract_keys 恒 Err 但 key log 直供原始 traffic
//!   secret（AGENTS §4，CCM 同款事实）——5 个 label 齐全；
//! - 会话恢复：SM4-GCM_SM3 ↔ SM4-CCM_SM3 跨套件恢复（SM3 哈希一致，
//!   can_resume_from 成立）；
//! - 门禁：fips provider 无 SM 面（双向协商失败）；SM 套件仅 TLS 1.3
//!   （TLS 1.2-only 配置构建即拒绝）；
//! - dangerous_extract_secrets 对 SM 套件恒 Err（端到端）。
//!
//! 证书：tests/certs/sm2_*（自编译 OpenSSL 3.5.5 生成，SM2-with-SM3
//! 默认 ID 签发；再生成命令见该目录 README.md）。

mod common;

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, HandshakeKind, KeyLog, RootCertStore, ServerConfig,
    ServerConnection, SupportedCipherSuite,
};

use ferritls_rustls::gm::{CURVESM2_GROUP, tls13_sm4_ccm_sm3, tls13_sm4_gcm_sm3};

fn sm_suite_cases() -> [SupportedCipherSuite; 2] {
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
fn gm_server_config(suite: SupportedCipherSuite) -> ServerConfig {
    let provider = common::ferritls_pinned(suite, CURVESM2_GROUP);
    ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert("sm2_leaf.pem"), cert("sm2_int.pem")],
            common::key_from_certs_dir("sm2_leaf.key.der"),
        )
        .expect("sm2 server config")
}

/// SM 客户端：真实 webpki 链校验（sm2_root 信任锚）。
fn gm_client_config(suite: SupportedCipherSuite) -> ClientConfig {
    let provider = common::ferritls_pinned(suite, CURVESM2_GROUP);
    ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(sm2_roots())
        .with_no_client_auth()
}

/// 两套件完整握手 + ping/pong（SM2 链校验全程）。
#[test]
fn gm_self_interop_both_suites() {
    for suite in sm_suite_cases() {
        let pong = common::handshake_ping_pong(
            gm_server_config(suite),
            gm_client_config(suite),
            suite.suite(),
        )
        .unwrap_or_else(|e| panic!("{:?}: handshake: {e}", suite.suite()));
        assert_eq!(pong, "pong");
    }
}

/// 大负载多记录传输（48 KiB = 3 满记录；rustls 明文缓冲上限 64 KiB，
/// 单次 write_all 不得超限）。
#[test]
fn gm_large_payload_multi_record() {
    let payload: Vec<u8> = (0..48 * 1024).map(|i| (i % 251) as u8).collect();
    for suite in sm_suite_cases() {
        common::transfer_roundtrip(gm_server_config(suite), gm_client_config(suite), &payload)
            .unwrap_or_else(|e| panic!("{:?}: transfer: {e}", suite.suite()));
    }
}

/// 不可信根负例：root2.pem 不在 SM2 链的信任锚内 → 握手必须失败。
#[test]
fn gm_webpki_untrusted_root_rejected() {
    let mut roots = RootCertStore::empty();
    roots.add(cert("root2.pem")).expect("root2");
    for suite in sm_suite_cases() {
        let provider = common::ferritls_pinned(suite, CURVESM2_GROUP);
        let client_cfg = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
        let err = common::expect_handshake_failure(gm_server_config(suite), client_cfg);
        assert!(
            matches!(err, rustls::Error::InvalidCertificate(_)),
            "{:?}: expected InvalidCertificate, got {err:?}",
            suite.suite()
        );
    }
}

/// mTLS：SM2 客户端证书（sm2_client_leaf，client_root 锚）+ 客户端
/// CertificateVerify（sm2sig_sm3，握手 ID）。
#[test]
fn gm_mtls_sm2_client_auth() {
    for suite in sm_suite_cases() {
        let provider = common::ferritls_pinned(suite, CURVESM2_GROUP);
        let mut client_roots = RootCertStore::empty();
        client_roots
            .add(cert("sm2_client_root.pem"))
            .expect("client root");
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(client_roots),
            Arc::new(provider.clone()),
        )
        .build()
        .expect("client verifier");
        let server_cfg = ServerConfig::builder_with_provider(Arc::new(provider.clone()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![cert("sm2_leaf.pem"), cert("sm2_int.pem")],
                common::key_from_certs_dir("sm2_leaf.key.der"),
            )
            .expect("mtls server config");
        let client_cfg = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(sm2_roots())
            .with_client_auth_cert(
                vec![cert("sm2_client_leaf.pem")],
                common::key_from_certs_dir("sm2_client_leaf.key.der"),
            )
            .expect("sm2 client auth cert");
        common::handshake_ping_pong_with(
            server_cfg,
            client_cfg,
            suite.suite(),
            |server: &mut ServerConnection| {
                let peer = server.peer_certificates().expect("client cert present");
                assert_eq!(peer[0], cert("sm2_client_leaf.pem"));
            },
            |_| {},
        )
        .unwrap_or_else(|e| panic!("{:?}: mtls handshake: {e}", suite.suite()));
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
fn gm_keylog_works_despite_extract_keys_err() {
    for suite in sm_suite_cases() {
        let log = Arc::new(CaptureLog::default());
        let mut client_cfg = gm_client_config(suite);
        client_cfg.key_log = log.clone();
        common::handshake_ping_pong(gm_server_config(suite), client_cfg, suite.suite())
            .unwrap_or_else(|e| panic!("{:?}: handshake: {e}", suite.suite()));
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
                suite.suite()
            );
        }
    }
}

/// 会话恢复：两 SM 套件各自 Full → Resumed（PSK binder/恢复密钥调度
/// 走 HMAC-SM3 HKDF）。跨套件恢复的哈希一致性（can_resume_from）由
/// gm.rs 单元测试锚定。
#[test]
fn gm_session_resumption_both_suites() {
    for suite in sm_suite_cases() {
        let mut server_cfg = gm_server_config(suite);
        server_cfg.ticketer = rustls::crypto::ring::Ticketer::new().expect("ticketer");
        let mut client_cfg = gm_client_config(suite);
        client_cfg.resumption = rustls::client::Resumption::in_memory_sessions(16);

        common::handshake_ping_pong_with(
            server_cfg.clone(),
            client_cfg.clone(),
            suite.suite(),
            |server: &mut ServerConnection| {
                assert_eq!(server.handshake_kind(), Some(HandshakeKind::Full));
            },
            |client: &mut ClientConnection| {
                assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
            },
        )
        .unwrap_or_else(|e| panic!("{:?}: first (full) handshake: {e}", suite.suite()));

        common::handshake_ping_pong_with(
            server_cfg,
            client_cfg,
            suite.suite(),
            |server: &mut ServerConnection| {
                assert_eq!(server.handshake_kind(), Some(HandshakeKind::Resumed));
            },
            |client: &mut ClientConnection| {
                assert_eq!(client.handshake_kind(), Some(HandshakeKind::Resumed));
            },
        )
        .unwrap_or_else(|e| panic!("{:?}: second (resumed) handshake: {e}", suite.suite()));
    }
}

/// 门禁：fips provider 与 SM 钉扎对端无公共套件（双向）。
#[test]
fn gm_fips_provider_has_no_sm_surface() {
    for suite in sm_suite_cases() {
        // fips 客户端 ↔ SM 服务端。
        let fips_client = common::client_config(ferritls_rustls::fips_mode_provider());
        let err = common::expect_handshake_failure(gm_server_config(suite), fips_client);
        assert!(
            matches!(err, rustls::Error::PeerIncompatible(_)),
            "{:?}: fips client expected PeerIncompatible, got {err:?}",
            suite.suite()
        );
        // SM 客户端 ↔ fips 服务端（P-256 证书）。
        let fips_server = common::server_config(ferritls_rustls::fips_mode_provider())
            .expect("fips server config");
        let err = common::expect_handshake_failure(fips_server, gm_client_config(suite));
        assert!(
            matches!(err, rustls::Error::PeerIncompatible(_)),
            "{:?}: fips server expected PeerIncompatible, got {err:?}",
            suite.suite()
        );
    }
}

/// SM 套件仅 TLS 1.3：TLS 1.2-only 客户端配置构建即拒绝（无可用
/// 套件）；curveSM2 不进入 TLS 1.2 supported_groups。
#[test]
fn gm_suites_tls13_only() {
    for suite in sm_suite_cases() {
        let provider = common::ferritls_pinned(suite, CURVESM2_GROUP);
        assert!(
            common::try_client_config_tls12_only(Arc::new(provider)).is_err(),
            "{:?}: TLS 1.2-only config must be rejected",
            suite.suite()
        );
    }
    assert!(!CURVESM2_GROUP.usable_for_version(rustls::ProtocolVersion::TLSv1_2));
}

/// dangerous_extract_secrets 对 SM 套件恒 Err（extract_keys 无 SM4
/// 变体；端到端，同 session.rs CCM 契约）。
#[test]
fn gm_extract_secrets_unsupported() {
    for suite in sm_suite_cases() {
        let mut client_cfg = gm_client_config(suite);
        client_cfg.enable_secret_extraction = true;
        let mut server_cfg = gm_server_config(suite);
        server_cfg.enable_secret_extraction = true;

        let (mut server_io, mut client_io) = common::raw_tcp_pair();
        let mut client = rustls::Connection::from(
            ClientConnection::new(
                Arc::new(client_cfg),
                ServerName::try_from("localhost".to_string()).unwrap(),
            )
            .expect("client conn"),
        );
        let mut server = rustls::Connection::from(
            ServerConnection::new(Arc::new(server_cfg)).expect("server conn"),
        );
        common::drive_handshake_pair(&mut client, &mut client_io, &mut server, &mut server_io)
            .expect("handshake");
        assert!(
            client.dangerous_extract_secrets().is_err(),
            "{:?}: client extract must Err",
            suite.suite()
        );
        assert!(
            server.dangerous_extract_secrets().is_err(),
            "{:?}: server extract must Err",
            suite.suite()
        );
    }
}
