#![cfg(all(target_os = "linux", feature = "tls12"))]

//! TLS 1.2 全套件面的 OpenSSL 握手仲裁（M8.6）。
//!
//! ring/aws-lc 均未实现 TLS 1.2 CCM（0xc0ac–0xc0af），固定记录向量只能
//! 证明单条记录的字节形态；本文件让 OpenSSL 作为独立实现对完整握手
//! 与数据面做裁决。全部 10 个套件各跑双向：
//!
//! - ferritls 客户端 ↔ OpenSSL 服务端；
//! - OpenSSL 客户端 ↔ ferritls 服务端。
//!
//! GCM/ChaCha 另有 `tls12.rs` 对 rustls-ring 的同 key/iv/seq 记录差分；
//! 这里补的是独立 TLS 栈的握手面（PRF、signature_algorithms、
//! ServerKeyExchange/CertificateVerify 签名与记录层全程）。
//!
//! OpenSSL 侧强制 TLS 1.2、显式 cipher list、`security level 0`
//! （CCM_8 的 64 位标签在默认安全级别下可能被拒）。ECDSA 套件用
//! `leaf.pem` + `leaf.key.der`，RSA 套件用 `rsa_leaf.pem` +
//! `rsa_leaf.key.der`；客户端不校验证书（仲裁目标是记录层/PRF，而非
//! PKI）。
//!
//! 密钥交换组固定 P-256：OpenSSL 3.5 的 TLS 1.2 CCM 服务端对
//! X25519-only ClientHello 返回 no shared cipher（OpenSSL-to-OpenSSL
//! 同样复现），故这里不把组策略差异混入 AEAD 仲裁；X25519 已由
//! `tls12.rs` 的 ferritls/ring 交叉握手覆盖。

mod common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

use openssl::pkey::PKey;
use openssl::ssl::{
    Ssl, SslAcceptor, SslConnector, SslMethod, SslStream, SslVerifyMode, SslVersion,
};
use openssl::x509::X509;
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, ServerConnection, SupportedCipherSuite};

const CERTS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/certs");

struct Case {
    /// OpenSSL cipher 名称。
    cipher: &'static str,
    suite: SupportedCipherSuite,
    cert: &'static str,
    key: &'static str,
}

/// 全部 TLS 1.2 套件的 OpenSSL 名称与对应的证书/私钥。
fn suite_cases() -> [Case; 10] {
    let ecdsa = ("leaf.pem", "leaf.key.der");
    let rsa = ("rsa_leaf.pem", "rsa_leaf.key.der");
    [
        Case {
            cipher: "ECDHE-ECDSA-AES128-GCM-SHA256",
            suite: ferritls_rustls::tls12::tls12_ecdhe_ecdsa_with_aes_128_gcm_sha256(),
            cert: ecdsa.0,
            key: ecdsa.1,
        },
        Case {
            cipher: "ECDHE-ECDSA-AES256-GCM-SHA384",
            suite: ferritls_rustls::tls12::tls12_ecdhe_ecdsa_with_aes_256_gcm_sha384(),
            cert: ecdsa.0,
            key: ecdsa.1,
        },
        Case {
            cipher: "ECDHE-RSA-AES128-GCM-SHA256",
            suite: ferritls_rustls::tls12::tls12_ecdhe_rsa_with_aes_128_gcm_sha256(),
            cert: rsa.0,
            key: rsa.1,
        },
        Case {
            cipher: "ECDHE-RSA-AES256-GCM-SHA384",
            suite: ferritls_rustls::tls12::tls12_ecdhe_rsa_with_aes_256_gcm_sha384(),
            cert: rsa.0,
            key: rsa.1,
        },
        Case {
            cipher: "ECDHE-ECDSA-CHACHA20-POLY1305",
            suite: ferritls_rustls::tls12::tls12_ecdhe_ecdsa_with_chacha20_poly1305_sha256(),
            cert: ecdsa.0,
            key: ecdsa.1,
        },
        Case {
            cipher: "ECDHE-RSA-CHACHA20-POLY1305",
            suite: ferritls_rustls::tls12::tls12_ecdhe_rsa_with_chacha20_poly1305_sha256(),
            cert: rsa.0,
            key: rsa.1,
        },
        Case {
            cipher: "ECDHE-ECDSA-AES128-CCM",
            suite: ferritls_rustls::tls12::tls12_ecdhe_ecdsa_with_aes_128_ccm(),
            cert: ecdsa.0,
            key: ecdsa.1,
        },
        Case {
            cipher: "ECDHE-ECDSA-AES256-CCM",
            suite: ferritls_rustls::tls12::tls12_ecdhe_ecdsa_with_aes_256_ccm(),
            cert: ecdsa.0,
            key: ecdsa.1,
        },
        Case {
            cipher: "ECDHE-ECDSA-AES128-CCM8",
            suite: ferritls_rustls::tls12::tls12_ecdhe_ecdsa_with_aes_128_ccm_8(),
            cert: ecdsa.0,
            key: ecdsa.1,
        },
        Case {
            cipher: "ECDHE-ECDSA-AES256-CCM8",
            suite: ferritls_rustls::tls12::tls12_ecdhe_ecdsa_with_aes_256_ccm_8(),
            cert: ecdsa.0,
            key: ecdsa.1,
        },
    ]
}

fn cert_pem(name: &str) -> X509 {
    let path = format!("{CERTS}/{name}");
    let pem = std::fs::read(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    X509::from_pem(&pem).unwrap_or_else(|e| panic!("parse {path}: {e}"))
}

fn leaf_key(name: &str) -> PKey<openssl::pkey::Private> {
    let path = format!("{CERTS}/{name}");
    let der = std::fs::read(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    PKey::private_key_from_der(&der).unwrap_or_else(|e| panic!("parse {path}: {e}"))
}

/// OpenSSL TLS 1.2 服务端上下文：指定 leaf 证书/私钥，单一 cipher，
/// 安全级别 0 以允许 CCM_8。
fn openssl_server(cipher: &str, cert: &str, key: &str) -> SslAcceptor {
    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server())
        .expect("openssl acceptor builder");
    builder
        .set_certificate(&cert_pem(cert))
        .expect("set leaf certificate");
    builder
        .set_private_key(&leaf_key(key))
        .expect("set private key");
    builder.check_private_key().expect("check private key");
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_2))
        .expect("min TLS 1.2");
    builder
        .set_max_proto_version(Some(SslVersion::TLS1_2))
        .expect("max TLS 1.2");
    builder.set_security_level(0);
    builder
        .set_cipher_list(cipher)
        .unwrap_or_else(|e| panic!("openssl cipher list {cipher}: {e}"));
    builder.build()
}

/// OpenSSL TLS 1.2 客户端上下文：不校验证书，单一 cipher。
fn openssl_client(cipher: &str) -> SslConnector {
    let mut builder = SslConnector::builder(SslMethod::tls_client()).expect("openssl connector");
    builder.set_verify(SslVerifyMode::NONE);
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_2))
        .expect("min TLS 1.2");
    builder
        .set_max_proto_version(Some(SslVersion::TLS1_2))
        .expect("max TLS 1.2");
    builder.set_security_level(0);
    builder
        .set_cipher_list(cipher)
        .unwrap_or_else(|e| panic!("openssl cipher list {cipher}: {e}"));
    builder.build()
}

fn read_exact_client(conn: &mut ClientConnection, io: &mut TcpStream, buf: &mut [u8]) {
    let mut got = 0;
    while got < buf.len() {
        match conn.reader().read(&mut buf[got..]) {
            Ok(0) => panic!("client eof"),
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                conn.complete_io(io).expect("drive client");
            }
            Err(e) => panic!("client read: {e}"),
        }
    }
}

fn read_exact_server(conn: &mut ServerConnection, io: &mut TcpStream, buf: &mut [u8]) {
    let mut got = 0;
    while got < buf.len() {
        match conn.reader().read(&mut buf[got..]) {
            Ok(0) => panic!("server eof"),
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                conn.complete_io(io).expect("drive server");
            }
            Err(e) => panic!("server read: {e}"),
        }
    }
}

/// ferritls 客户端 → OpenSSL 服务端。
fn ferritls_client_against_openssl_server(case: &Case) {
    let (cipher, suite, cert, key) = (case.cipher, case.suite, case.cert, case.key);
    let acceptor = openssl_server(cipher, cert, key);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");

    let server = std::thread::spawn(move || -> Result<String, String> {
        let (tcp, _) = listener.accept().map_err(|e| format!("accept: {e}"))?;
        let ssl = Ssl::new(acceptor.context()).map_err(|e| format!("ssl: {e}"))?;
        let mut stream = SslStream::new(ssl, tcp).map_err(|e| format!("stream: {e}"))?;
        stream.accept().map_err(|e| {
            eprintln!("{cipher} openssl server handshake error: {e}");
            format!("openssl server handshake: {e}")
        })?;
        assert_eq!(
            stream.ssl().version_str(),
            "TLSv1.2",
            "{cipher}: OpenSSL server must stay on TLS 1.2"
        );
        let negotiated = stream
            .ssl()
            .current_cipher()
            .map(|c| c.name().to_string())
            .unwrap_or_default();
        let mut buf = [0u8; 4];
        stream
            .read_exact(&mut buf)
            .map_err(|e| format!("read ping: {e}"))?;
        assert_eq!(&buf, b"ping");
        stream
            .write_all(b"pong")
            .map_err(|e| format!("write pong: {e}"))?;
        Ok(negotiated)
    });

    let provider = common::ferritls_pinned(suite, ferritls_rustls::kx::SECP256R1_GROUP);
    let client_cfg = common::client_config_tls12_only(Arc::new(provider));
    let mut client = ClientConnection::new(
        Arc::new(client_cfg),
        ServerName::try_from("localhost".to_string()).expect("server name"),
    )
    .expect("client conn");
    let mut io = TcpStream::connect(addr).expect("connect");
    while client.is_handshaking() {
        client
            .complete_io(&mut io)
            .unwrap_or_else(|e| panic!("{cipher} ferritls client handshake: {e}"));
    }
    assert_eq!(
        client.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_2),
        "{cipher}: ferritls client must stay on TLS 1.2"
    );
    assert_eq!(
        client
            .negotiated_cipher_suite()
            .expect("negotiated")
            .suite(),
        suite.suite(),
        "{cipher}: ferritls client negotiated suite"
    );

    client.writer().write_all(b"ping").expect("write ping");
    while client.wants_write() {
        client.complete_io(&mut io).expect("flush ping");
    }
    let mut pong = [0u8; 4];
    read_exact_client(&mut client, &mut io, &mut pong);
    assert_eq!(&pong, b"pong");

    let negotiated = server
        .join()
        .expect("server thread")
        .unwrap_or_else(|e| panic!("{cipher} openssl server: {e}"));
    assert_eq!(
        negotiated, cipher,
        "{cipher}: OpenSSL server negotiated cipher"
    );
}

/// OpenSSL 客户端 → ferritls 服务端。
fn openssl_client_against_ferritls_server(case: &Case) {
    let (cipher, suite, cert, key) = (case.cipher, case.suite, case.cert, case.key);
    let provider = common::ferritls_pinned(suite, ferritls_rustls::kx::SECP256R1_GROUP);
    let server_cfg = common::server_config_tls12_with_cert(provider, cert, key)
        .unwrap_or_else(|e| panic!("{cipher} ferritls server config: {e}"));
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");

    let server = std::thread::spawn(move || -> Result<(), String> {
        let (tcp, _) = listener.accept().map_err(|e| format!("accept: {e}"))?;
        let mut conn =
            ServerConnection::new(Arc::new(server_cfg)).map_err(|e| format!("server conn: {e}"))?;
        let mut io = tcp;
        while conn.is_handshaking() {
            conn.complete_io(&mut io)
                .map_err(|e| format!("ferritls server handshake: {e}"))?;
        }
        assert_eq!(
            conn.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_2),
            "{cipher}: ferritls server must stay on TLS 1.2"
        );
        assert_eq!(
            conn.negotiated_cipher_suite().expect("negotiated").suite(),
            suite.suite(),
            "{cipher}: ferritls server negotiated suite"
        );
        let mut ping = [0u8; 4];
        read_exact_server(&mut conn, &mut io, &mut ping);
        assert_eq!(&ping, b"ping");
        conn.writer().write_all(b"pong").expect("write pong");
        while conn.wants_write() {
            conn.complete_io(&mut io).expect("flush pong");
        }
        Ok(())
    });

    let connector = openssl_client(cipher);
    let tcp = TcpStream::connect(addr).expect("connect");
    let mut stream = connector
        .connect("localhost", tcp)
        .unwrap_or_else(|e| panic!("{cipher} openssl client handshake: {e}"));
    assert_eq!(
        stream.ssl().version_str(),
        "TLSv1.2",
        "{cipher}: OpenSSL client must stay on TLS 1.2"
    );
    assert_eq!(
        stream
            .ssl()
            .current_cipher()
            .expect("openssl negotiated cipher")
            .name(),
        cipher,
        "{cipher}: OpenSSL client negotiated cipher"
    );
    stream.write_all(b"ping").expect("write ping");
    let mut pong = [0u8; 4];
    stream.read_exact(&mut pong).expect("read pong");
    assert_eq!(&pong, b"pong");

    server
        .join()
        .expect("server thread")
        .unwrap_or_else(|e| panic!("{cipher} ferritls server: {e}"));
}

#[test]
fn openssl_tls12_all_suites_bidirectional_arbitration() {
    eprintln!(
        "OpenSSL {} TLS 1.2 all-suite arbitration",
        openssl::version::version()
    );
    for case in &suite_cases() {
        ferritls_client_against_openssl_server(case);
        openssl_client_against_ferritls_server(case);
    }
}
