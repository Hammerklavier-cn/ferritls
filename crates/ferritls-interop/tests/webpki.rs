//! webpki 真实证书链校验测试（M7）。
//!
//! 以 rustls 内建的 webpki 验证器（`with_root_certificates` 路径）走
//! 完整 X.509 链校验：本仓库 `verify.rs` 的 9 个
//! `SignatureVerificationAlgorithm` 在真实证书链下被 webpki 驱动
//! （链上签名、CertificateVerify、时间与 EKU/SAN 校验）。
//!
//! 证书链（tests/certs/，openssl 生成，profile 与再生成命令见
//! tests/certs/README.md）：
//! - P-256 链：root（CA:TRUE pathlen:1）→ intermediate（CA:TRUE
//!   pathlen:0）→ leaf（CN=localhost，EKU serverAuth，SAN DNS:localhost）；
//!   root2 为无关自签根，用于「不可信根」负例。
//! - RSA 链：rsa_root → rsa_int（2048 位全链）→ rsa_leaf
//!   （CN=localhost，SAN DNS:localhost）——驱动 6 条 RSA 验证路径
//!   （PKCS#1 v1.5 / PSS × SHA-256/384/512）在真实 webpki 链校验下执行。
//! - Ed25519 链（ed25519_*）与 P-384 链（p384_*）：补齐默认表其余两条
//!   签名族的真实链校验。

mod common;

use std::io::{Read, Write};
use std::sync::Arc;

use rustls::crypto::Identity;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ServerConfig};

const CERTS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/certs");

fn pem(name: &str) -> CertificateDer<'static> {
    let path = format!("{CERTS}/{name}");
    CertificateDer::from_pem_file(&path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

fn leaf_key() -> PrivateKeyDer<'static> {
    let path = format!("{CERTS}/leaf.key.der");
    let der = std::fs::read(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    PrivateKeyDer::Pkcs8(der.into())
}

fn rsa_leaf_key() -> PrivateKeyDer<'static> {
    let path = format!("{CERTS}/rsa_leaf.key.der");
    let der = std::fs::read(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    PrivateKeyDer::Pkcs8(der.into())
}

fn ed25519_leaf_key() -> PrivateKeyDer<'static> {
    let path = format!("{CERTS}/ed25519_leaf.key.der");
    let der = std::fs::read(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    PrivateKeyDer::Pkcs8(der.into())
}

fn p384_leaf_key() -> PrivateKeyDer<'static> {
    let path = format!("{CERTS}/p384_leaf.key.der");
    let der = std::fs::read(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    PrivateKeyDer::Pkcs8(der.into())
}

fn provider() -> rustls::crypto::CryptoProvider {
    ferritls_rustls::default_provider()
}

/// 服务端配置（P-256 链）：叶 + 中间证书，ferritls provider 签名。
fn server_config() -> ServerConfig {
    server_config_from(vec![pem("leaf.pem"), pem("int.pem")], leaf_key())
}

/// 服务端配置（RSA 链）。
fn server_config_rsa() -> ServerConfig {
    server_config_from(
        vec![pem("rsa_leaf.pem"), pem("rsa_int.pem")],
        rsa_leaf_key(),
    )
}

/// 服务端配置（Ed25519 链）。
fn server_config_ed25519() -> ServerConfig {
    server_config_from(
        vec![pem("ed25519_leaf.pem"), pem("ed25519_int.pem")],
        ed25519_leaf_key(),
    )
}

/// 服务端配置（P-384 链）。
fn server_config_p384() -> ServerConfig {
    server_config_from(
        vec![pem("p384_leaf.pem"), pem("p384_int.pem")],
        p384_leaf_key(),
    )
}

fn server_config_from(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> ServerConfig {
    let identity = Arc::new(Identity::from_cert_chain(chain).expect("non-empty chain"));
    ServerConfig::builder(Arc::new(provider()))
        .with_no_client_auth()
        .with_single_cert(identity, key)
        .expect("server config")
}

/// TLS 1.2-only 服务端配置：链与密钥语义同 [`server_config_from`]，
/// 但版本面钉死，确保 CertificateVerify 与链签名走 TLS 1.2 路径。
#[cfg(feature = "tls12")]
fn server_config_tls12_from(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> rustls::ServerConfig {
    let provider = rustls::crypto::CryptoProvider {
        tls13_cipher_suites: std::borrow::Cow::Borrowed(&[]),
        ..provider()
    };
    let identity = Arc::new(Identity::from_cert_chain(chain).expect("non-empty chain"));
    rustls::ServerConfig::builder(Arc::new(provider))
        .with_no_client_auth()
        .with_single_cert(identity, key)
        .expect("server config")
}

/// 客户端配置：webpki 验证器 + 指定信任根（ferritls provider 的验证算法）。
fn client_config(root: &str) -> ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(pem(root)).expect("add root");
    ClientConfig::builder(Arc::new(provider()))
        .with_root_certificates(roots)
        .with_no_client_auth()
        .expect("client config")
}

/// TLS 1.2-only 客户端：信任根与验证算法同上，版本面钉死。
#[cfg(feature = "tls12")]
fn client_config_tls12(root: &str) -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(pem(root)).expect("add root");
    let provider = rustls::crypto::CryptoProvider {
        tls13_cipher_suites: std::borrow::Cow::Borrowed(&[]),
        ..provider()
    };
    rustls::ClientConfig::builder(Arc::new(provider))
        .with_root_certificates(roots)
        .with_no_client_auth()
        .expect("client config")
}

/// 驱动一次完整握手并交换 ping/pong；任何失败即 panic。
fn assert_handshake_ok(client_cfg: ClientConfig) {
    assert_handshake_ok_with(client_cfg, server_config())
}

fn assert_handshake_ok_with(client_cfg: ClientConfig, server_cfg: ServerConfig) {
    let (mut server, mut client) =
        common::establish_pair(server_cfg, client_cfg).expect("handshake");
    // 数据面同样可用（握手与记录层共用同一组密钥）。
    client.write_all(b"ping").expect("client write");
    let mut buf = [0u8; 4];
    server.read_exact(&mut buf).expect("server read");
    assert_eq!(&buf, b"ping");
    server.write_all(b"pong").expect("server write");
    client.read_exact(&mut buf).expect("client read");
    assert_eq!(&buf, b"pong");
}

/// 驱动握手直到客户端返回证书错误；返回该错误。
fn assert_handshake_rejected(client_cfg: ClientConfig, what: &str) -> rustls::Error {
    assert_handshake_rejected_with(client_cfg, server_config(), what)
}

fn assert_handshake_rejected_with(
    client_cfg: ClientConfig,
    server_cfg: ServerConfig,
    what: &str,
) -> rustls::Error {
    let (server_io, client_io) = common::tcp_pair();
    let server = std::thread::spawn(move || {
        common::TlsStream::accept(server_io, Arc::new(server_cfg)).map(|_| ())
    });

    let err = match common::TlsStream::connect(
        client_io,
        Arc::new(client_cfg),
        ServerName::try_from("localhost".to_string()).expect("name"),
    ) {
        Err(e) => e,
        Ok(_) => panic!("{what}: handshake unexpectedly completed"),
    };
    server.join().ok();
    err
}

#[test]
fn webpki_chain_handshake_ok() {
    assert_handshake_ok(client_config("root.pem"));
}

#[test]
fn webpki_rejects_untrusted_root() {
    let e = assert_handshake_rejected(client_config("root2.pem"), "untrusted root");
    assert!(
        format!("{e}").to_lowercase().contains("cert"),
        "expected certificate error, got: {e}"
    );
}

#[test]
fn webpki_rejects_tampered_leaf() {
    // 篡改叶证书签名区最后一个字节（HMAC/AEAD 之外的真实签名路径负例）
    let mut leaf = pem("leaf.pem").to_vec();
    let n = leaf.len();
    leaf[n - 1] ^= 0x01;
    let leaf = CertificateDer::from(leaf);

    let identity = Arc::new(Identity::from_cert_chain(vec![leaf, pem("int.pem")]).expect("chain"));
    let server_cfg = ServerConfig::builder(Arc::new(provider()))
        .with_no_client_auth()
        .with_single_cert(identity, leaf_key())
        .expect("tampered cert still DER-parsable at config time");

    let e = assert_handshake_rejected_with(client_config("root.pem"), server_cfg, "tampered leaf");
    assert!(
        format!("{e}").to_lowercase().contains("cert"),
        "expected certificate error, got: {e}"
    );
}

// ---------------------------------------------------------------------------
// RSA 链（rsa_root → rsa_int → rsa_leaf）：驱动 6 条 RSA 验证路径
// 在真实 webpki 链校验下执行（曾因 core 期望 SPKI 而 webpki 传裸
// RSAPublicKey 导致全部 RSA 验证失败的回归防线）。
// ---------------------------------------------------------------------------

#[test]
fn webpki_rsa_chain_handshake_ok() {
    assert_handshake_ok_with(client_config("rsa_root.pem"), server_config_rsa());
}

#[test]
fn webpki_rsa_rejects_untrusted_root() {
    // 用 P-256 链服务端 + RSA 根信任库：签名算法与信任根都不可信
    let e = assert_handshake_rejected_with(
        client_config("rsa_root.pem"),
        server_config(),
        "rsa untrusted chain",
    );
    assert!(
        format!("{e}").to_lowercase().contains("cert"),
        "expected certificate error, got: {e}"
    );
}

#[test]
fn webpki_rsa_rejects_tampered_leaf() {
    let mut leaf = pem("rsa_leaf.pem").to_vec();
    let n = leaf.len();
    leaf[n - 1] ^= 0x01;
    let leaf = CertificateDer::from(leaf);

    let identity =
        Arc::new(Identity::from_cert_chain(vec![leaf, pem("rsa_int.pem")]).expect("chain"));
    let server_cfg = ServerConfig::builder(Arc::new(provider()))
        .with_no_client_auth()
        .with_single_cert(identity, rsa_leaf_key())
        .expect("tampered cert still DER-parsable at config time");

    let e = assert_handshake_rejected_with(
        client_config("rsa_root.pem"),
        server_cfg,
        "rsa tampered leaf",
    );
    assert!(
        format!("{e}").to_lowercase().contains("cert"),
        "expected certificate error, got: {e}"
    );
}

// ---------------------------------------------------------------------------
// Ed25519 链（ed25519_root → ed25519_int → ed25519_leaf）：补齐 Ed25519
// verifier 的真实 webpki 链校验（链签名与 CertificateVerify 同路径）。
// ---------------------------------------------------------------------------

#[test]
fn webpki_ed25519_chain_handshake_ok() {
    assert_handshake_ok_with(client_config("ed25519_root.pem"), server_config_ed25519());
}

#[test]
fn webpki_ed25519_rejects_untrusted_root() {
    // 用 P-256 链信任库 + Ed25519 链服务端：信任根与链都不可信
    let e = assert_handshake_rejected_with(
        client_config("root.pem"),
        server_config_ed25519(),
        "ed25519 untrusted chain",
    );
    assert!(
        format!("{e}").to_lowercase().contains("cert"),
        "expected certificate error, got: {e}"
    );
}

#[test]
fn webpki_ed25519_rejects_tampered_leaf() {
    let mut leaf = pem("ed25519_leaf.pem").to_vec();
    let n = leaf.len();
    leaf[n - 1] ^= 0x01;
    let leaf = CertificateDer::from(leaf);

    let identity =
        Arc::new(Identity::from_cert_chain(vec![leaf, pem("ed25519_int.pem")]).expect("chain"));
    let server_cfg = ServerConfig::builder(Arc::new(provider()))
        .with_no_client_auth()
        .with_single_cert(identity, ed25519_leaf_key())
        .expect("tampered cert still DER-parsable at config time");

    let e = assert_handshake_rejected_with(
        client_config("ed25519_root.pem"),
        server_cfg,
        "ed25519 tampered leaf",
    );
    assert!(
        format!("{e}").to_lowercase().contains("cert"),
        "expected certificate error, got: {e}"
    );
}

// ---------------------------------------------------------------------------
// P-384 链（p384_root → p384_int → p384_leaf）：补齐 ECDSA
// P-384/SHA-384 verifier 的真实 webpki 链校验。
// ---------------------------------------------------------------------------

#[test]
fn webpki_p384_chain_handshake_ok() {
    assert_handshake_ok_with(client_config("p384_root.pem"), server_config_p384());
}

#[test]
fn webpki_p384_rejects_untrusted_root() {
    let e = assert_handshake_rejected_with(
        client_config("root.pem"),
        server_config_p384(),
        "p384 untrusted chain",
    );
    assert!(
        format!("{e}").to_lowercase().contains("cert"),
        "expected certificate error, got: {e}"
    );
}

#[test]
fn webpki_p384_rejects_tampered_leaf() {
    let mut leaf = pem("p384_leaf.pem").to_vec();
    let n = leaf.len();
    leaf[n - 1] ^= 0x01;
    let leaf = CertificateDer::from(leaf);

    let identity =
        Arc::new(Identity::from_cert_chain(vec![leaf, pem("p384_int.pem")]).expect("chain"));
    let server_cfg = ServerConfig::builder(Arc::new(provider()))
        .with_no_client_auth()
        .with_single_cert(identity, p384_leaf_key())
        .expect("tampered cert still DER-parsable at config time");

    let e = assert_handshake_rejected_with(
        client_config("p384_root.pem"),
        server_cfg,
        "p384 tampered leaf",
    );
    assert!(
        format!("{e}").to_lowercase().contains("cert"),
        "expected certificate error, got: {e}"
    );
}

// ---------------------------------------------------------------------------
// TLS 1.2 真实链：同一批 root → intermediate → leaf 在 TLS 1.2 版本面下
// 重跑，驱动 TLS 1.2 CertificateVerify 与链签名（scheme 列表由适配层的
// TLS12_ECDSA_SCHEMES/TLS12_RSA_SCHEMES 提供）。
// ---------------------------------------------------------------------------

#[cfg(feature = "tls12")]
#[test]
fn webpki_chain_handshake_ok_tls12() {
    assert_handshake_ok_with(
        client_config_tls12("root.pem"),
        server_config_tls12_from(vec![pem("leaf.pem"), pem("int.pem")], leaf_key()),
    );
}

#[cfg(feature = "tls12")]
#[test]
fn webpki_rsa_chain_handshake_ok_tls12() {
    assert_handshake_ok_with(
        client_config_tls12("rsa_root.pem"),
        server_config_tls12_from(
            vec![pem("rsa_leaf.pem"), pem("rsa_int.pem")],
            rsa_leaf_key(),
        ),
    );
}

#[cfg(feature = "tls12")]
#[test]
fn webpki_ed25519_chain_handshake_ok_tls12() {
    assert_handshake_ok_with(
        client_config_tls12("ed25519_root.pem"),
        server_config_tls12_from(
            vec![pem("ed25519_leaf.pem"), pem("ed25519_int.pem")],
            ed25519_leaf_key(),
        ),
    );
}

#[cfg(feature = "tls12")]
#[test]
fn webpki_p384_chain_handshake_ok_tls12() {
    assert_handshake_ok_with(
        client_config_tls12("p384_root.pem"),
        server_config_tls12_from(
            vec![pem("p384_leaf.pem"), pem("p384_int.pem")],
            p384_leaf_key(),
        ),
    );
}

/// TLS 1.2 下的不可信根拒绝（负例与 TLS 1.3 同源，仅版本面不同）。
#[cfg(feature = "tls12")]
#[test]
fn webpki_rejects_untrusted_root_tls12() {
    let e = assert_handshake_rejected_with(
        client_config_tls12("root2.pem"),
        server_config_tls12_from(vec![pem("leaf.pem"), pem("int.pem")], leaf_key()),
        "tls12 untrusted root",
    );
    assert!(
        format!("{e}").to_lowercase().contains("cert"),
        "expected certificate error, got: {e}"
    );
}

/// TLS 1.2 下的篡改 RSA 叶证书拒绝：钉住 TLS 1.2 CertificateVerify 与
/// 链签名失败路径。
#[cfg(feature = "tls12")]
#[test]
fn webpki_rsa_rejects_tampered_leaf_tls12() {
    let mut leaf = pem("rsa_leaf.pem").to_vec();
    let n = leaf.len();
    leaf[n - 1] ^= 0x01;
    let leaf = CertificateDer::from(leaf);

    let e = assert_handshake_rejected_with(
        client_config_tls12("rsa_root.pem"),
        server_config_tls12_from(vec![leaf, pem("rsa_int.pem")], rsa_leaf_key()),
        "tls12 rsa tampered leaf",
    );
    assert!(
        format!("{e}").to_lowercase().contains("cert"),
        "expected certificate error, got: {e}"
    );
}
