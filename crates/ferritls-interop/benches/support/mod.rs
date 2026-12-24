//! 握手基准共享助手（`mod support;` 引入）。
//!
//! rustls 0.24 的连接层是 sans-I/O 状态机；基准用内存方向缓冲
//! （`c2s` / `s2c`）交替推进两端，不经过任何系统调用或线程调度。
//! 证书见 `tests/interop.rs` 说明（本地 openssl 生成，仅测试用）。

#![allow(dead_code)]

#[cfg(feature = "tls12")]
pub mod tls12;

use std::borrow::Cow;
use std::hash::Hasher;
use std::sync::Arc;

use rustls::client::danger::{
    HandshakeSignatureValid, ServerIdentity, ServerVerifier, SignatureVerificationInput,
};
use rustls::client::{ClientHandshake, ClientSide};
use rustls::crypto::{CipherSuite, CryptoProvider, Identity, SignatureScheme, VerifiedIdentity};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::{ServerHandshake, ServerSide};
use rustls::{ClientConfig, Connection, ServerConfig, SliceInput, Tcp};

pub const SERVER_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgmvMELbMpk80AriRp
9ziET+oQW/VEDoUDU0vOtNRL/nihRANCAAR5VqwUQcBLC/nJ3d0leiS05y0hOe0p
mw/TJE1qoN/vWDObPnA6i0KK4Px+D3bD/EyHiujuMZu9SPpjIu2iOIMZ
-----END PRIVATE KEY-----";
pub const SERVER_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIBpDCCAUmgAwIBAgIUIMpnrSkCuY/asPTMYZ0M3jATn9owCgYIKoZIzj0EAwIw
FDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MDkwNzExMzc0NFoXDTQ2MDkwMjEx
Mzc0NFowFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZIzj0D
AQcDQgAEeVasFEHASwv5yd3dJXoktOctITntKZsP0yRNaqDf71gzmz5wOotCiuD8
fg92w/xMh4ro7jGbvUj6YyLtojiDGaN5MHcwHQYDVR0OBBYEFPMUyJHCqRFUWP8l
YiqYB5WYDxwJMB8GA1UdIwQYMBaAFPMUyJHCqRFUWP8lYiqYB5WYDxwJMA8GA1Ud
EwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgKEMBQGA1UdEQQNMAuCCWxvY2FsaG9z
dDAKBggqhkjOPQQDAgNJADBGAiEAxMTCFdG5zEdRC7SiR6BsD1syeb1HqOWu5L4G
PYooUoQCIQDGzgE0BjOm/J0tYRP/VOq6Ci+thSSUMBBXu3pakHhj+A==
-----END CERTIFICATE-----";

/// 客户端连接类型（rustls 0.24）。
pub type ClientConn = Connection<ClientSide, Tcp>;

/// 服务端连接类型（rustls 0.24）。
pub type ServerConn = Connection<ServerSide, Tcp>;

/// 接受任意服务器证书的验证器（基准惯例；链校验开销不属被测路径）。
#[derive(Debug)]
pub struct AcceptAll;

impl ServerVerifier for AcceptAll {
    fn verify_identity<'a>(
        &self,
        identity: &ServerIdentity<'a, '_>,
    ) -> Result<VerifiedIdentity<'a>, rustls::Error> {
        Ok(VerifiedIdentity::assertion(identity.identity.clone()))
    }

    fn verify_tls12_signature(
        &self,
        _input: &SignatureVerificationInput<'_>,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _input: &SignatureVerificationInput<'_>,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }

    fn request_ocsp_response(&self) -> bool {
        false
    }

    fn hash_config(&self, h: &mut dyn Hasher) {
        h.write(std::any::type_name::<Self>().as_bytes());
    }
}

/// 从 provider 的套件/组列表里按标识取一个（基准钉扎用）。
pub fn pinned_provider(
    mut base: CryptoProvider,
    group: rustls::crypto::kx::NamedGroup,
) -> CryptoProvider {
    let tls13: Vec<_> = base
        .tls13_cipher_suites
        .iter()
        .copied()
        .filter(|s| s.common.suite == CipherSuite::TLS13_AES_128_GCM_SHA256)
        .collect();
    let kx: Vec<_> = base
        .kx_groups
        .iter()
        .copied()
        .filter(|g| g.name() == group)
        .collect();
    assert_eq!(tls13.len(), 1, "suite pinning");
    assert_eq!(kx.len(), 1, "group pinning");
    base.tls12_cipher_suites = Cow::Borrowed(&[]);
    base.tls13_cipher_suites = Cow::Owned(tls13);
    base.kx_groups = Cow::Owned(kx);
    base
}

/// 钉扎到指定 TLS 1.3 套件 + 单个密钥交换组（记录层微基准用）。
pub fn pinned_suite_provider(
    mut base: CryptoProvider,
    suite: &'static rustls::Tls13CipherSuite,
    group: rustls::crypto::kx::NamedGroup,
) -> CryptoProvider {
    let kx: Vec<_> = base
        .kx_groups
        .iter()
        .copied()
        .filter(|g| g.name() == group)
        .collect();
    assert_eq!(kx.len(), 1, "group pinning");
    base.tls12_cipher_suites = Cow::Borrowed(&[]);
    base.tls13_cipher_suites = Cow::Owned(vec![suite]);
    base.kx_groups = Cow::Owned(kx);
    base
}

pub fn server_config(provider: CryptoProvider) -> ServerConfig {
    let cert = CertificateDer::from_pem_slice(SERVER_CERT_PEM.as_bytes()).expect("cert");
    let key = PrivateKeyDer::from_pem_slice(SERVER_KEY_PEM.as_bytes()).expect("key");
    let identity = Arc::new(Identity::from_cert_chain(vec![cert]).expect("non-empty chain"));
    ServerConfig::builder(Arc::new(provider))
        .with_no_client_auth()
        .with_single_cert(identity, key)
        .expect("server cert")
}

pub fn client_config(provider: CryptoProvider) -> ClientConfig {
    ClientConfig::builder(Arc::new(provider))
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAll))
        .with_no_client_auth()
        .expect("client config")
}

/// 驱动一次完整握手并返回两端连接（记录层微基准用的密钥来源）。
pub fn full_handshake_conns(
    client_cfg: &Arc<ClientConfig>,
    server_cfg: &Arc<ServerConfig>,
    name: &ServerName<'static>,
) -> (ClientConn, ServerConn) {
    // `c2s`：客户端 → 服务端的 TLS 字节；`s2c`：反方向。
    let mut c2s = Vec::new();
    let mut s2c = Vec::new();

    let mut client_state = Some(ClientHandshake::NeedsInput(
        client_cfg
            .connect(name.clone())
            .start_handshake(&mut c2s)
            .expect("client handshake start"),
    ));
    let mut server_state = Some(ServerHandshake::NeedsInput(ServerHandshake::start()));

    let mut client = None;
    let mut server = None;
    for _ in 0..64 {
        if client.is_none() {
            match client_state.take().expect("client state") {
                ClientHandshake::NeedsInput(ni) if s2c.is_empty() => {
                    client_state = Some(ClientHandshake::NeedsInput(ni));
                }
                ClientHandshake::NeedsInput(ni) => {
                    let (next, used) = {
                        let mut input = SliceInput::new(&mut s2c);
                        let next = ni.process(&mut input, &mut c2s).expect("client process");
                        (next, input.into_used())
                    };
                    s2c.drain(..used);
                    client_state = Some(next);
                }
                ClientHandshake::VerifyServerIdentity(verify) => {
                    client_state = Some(verify.with_config(&mut c2s).expect("client verify"));
                }
                ClientHandshake::Complete(conn) => {
                    client = Some(conn);
                }
                _ => panic!("unsupported client handshake state"),
            }
        }
        if server.is_none() {
            match server_state.take().expect("server state") {
                ServerHandshake::NeedsInput(ni) if c2s.is_empty() => {
                    server_state = Some(ServerHandshake::NeedsInput(ni));
                }
                ServerHandshake::NeedsInput(ni) => {
                    let (next, used) = {
                        let mut input = SliceInput::new(&mut c2s);
                        let next = ni.process(&mut input, &mut s2c).expect("server process");
                        (next, input.into_used())
                    };
                    c2s.drain(..used);
                    server_state = Some(next);
                }
                ServerHandshake::Accepted(accepted) => {
                    server_state = Some(
                        accepted
                            .choose_config(server_cfg.clone(), &mut s2c)
                            .expect("server choose config"),
                    );
                }
                ServerHandshake::VerifyClientIdentity(verify) => {
                    server_state = Some(verify.with_config(&mut s2c).expect("server verify"));
                }
                ServerHandshake::EarlyData(early) => {
                    let (_data, ni) = early.into_next();
                    let (next, used) = {
                        let mut input = SliceInput::new(&mut c2s);
                        let next = ni
                            .process(&mut input, &mut s2c)
                            .expect("early data process");
                        (next, input.into_used())
                    };
                    c2s.drain(..used);
                    server_state = Some(next);
                }
                ServerHandshake::Complete(conn) => {
                    server = Some(conn);
                }
                _ => panic!("unsupported server handshake state"),
            }
        }
        // 两端连接对象都已产出：握手边界与 0.23 的 `is_handshaking()`
        // 判定一致；对端后续记录不属被测路径。
        match (client.take(), server.take()) {
            (Some(client_conn), Some(server_conn)) => return (client_conn, server_conn),
            (client_conn, server_conn) => {
                client = client_conn;
                server = server_conn;
            }
        }
    }
    panic!("handshake did not complete in 64 rounds");
}

/// 驱动一次完整握手至双方均退出 handshaking。
pub fn full_handshake(
    client_cfg: &Arc<ClientConfig>,
    server_cfg: &Arc<ServerConfig>,
    name: &ServerName<'static>,
) {
    let _ = full_handshake_conns(client_cfg, server_cfg, name);
}
