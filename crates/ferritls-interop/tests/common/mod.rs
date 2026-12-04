//! 互操作测试共享助手（每个集成测试通过 `mod common;` 引入）。
//!
//! 仅测试基础设施：证书、AcceptAll 验证器、provider 钉扎、TLS 流式
//! 驱动、QUIC 内存回环。真正的密码学实现绝不出现在 tests/ 下。
//!
//! rustls 0.24 的连接层是 sans-I/O 状态机：握手由
//! `ClientHandshake`/`ServerHandshake` 驱动，应用数据经
//! `Connection::read_tls(...).handle_all(...)` / `Connection::write(...)`
//! 收发。本模块把这两层封装成阻塞式 [`TlsStream`]，测试语义与 0.23
//! 线的 `StreamOwned` 用法保持一致。

#![allow(dead_code)]

/// Ni 后端预 main 安装钩子（`FERRITLS_TEST_NI=1` 时）。
///
/// `install()` 是进程级且不可撤销的，必须早于任何密钥/provider 构造；
/// `#[ctor::ctor]` 保证本钩子在测试 harness 入口之前执行，既有测试一行
/// 不改、未来新增测试自动被覆盖。与
/// `crates/ferritls-rustls/tests/common/mod.rs` 中的同名钩子保持同步
/// （两处逻辑一致，改动时同步）。
#[cfg(target_arch = "x86_64")]
#[ctor::ctor(unsafe)]
fn install_ni_backends_for_tests() {
    if std::env::var_os("FERRITLS_TEST_NI").is_none() {
        return;
    }
    // 硬失败：显式要求 Ni 腿时，安装失败若静默降级会变成"软件重跑"的
    // 假覆盖。CI 在调用前按 /proc/cpuinfo 探测 CPU 扩展，缺失时显式
    // 跳过该腿（见 .github/workflows/ci.yml）；本地调用不受影响。
    // 批准模式（fips）构建下 core 拒绝一切安装，故该变量不得与 fips
    // feature 腿叠加。
    ferritls_backend_x86_64::install()
        .expect("FERRITLS_TEST_NI=1 but AES-NI backend install failed");
    ferritls_backend_x86_64::install_hash()
        .expect("FERRITLS_TEST_NI=1 but SHA-NI backend install failed");
    eprintln!("[ni-test] AES-NI + SHA-NI backends installed for this test binary");
}

pub mod quic;

use std::borrow::Cow;
use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{
    HandshakeSignatureValid, ServerIdentity, ServerVerifier, SignatureVerificationInput,
};
use rustls::client::{ClientHandshake, ClientSide};
use rustls::crypto::{CipherSuite, CryptoProvider, Identity, SignatureScheme, VerifiedIdentity};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::{ServerHandshake, ServerSide};
use rustls::{ClientConfig, Connection, ServerConfig, Tcp, TlsInputBuffer, VecInput};

const SERVER_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgmvMELbMpk80AriRp
9ziET+oQW/VEDoUDU0vOtNRL/nihRANCAAR5VqwUQcBLC/nJ3d0leiS05y0hOe0p
mw/TJE1qoN/vWDObPnA6i0KK4Px+D3bD/EyHiujuMZu9SPpjIu2iOIMZ
-----END PRIVATE KEY-----";
const SERVER_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----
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

/// 接受任意服务器证书的验证器（测试惯例）。
///
/// 0.24 的 `ServerVerifier` 以 `verify_identity` 取代了
/// `verify_server_cert`，并要求实现 `hash_config` /
/// `request_ocsp_response`。
#[derive(Debug)]
struct AcceptAll;

impl ServerVerifier for AcceptAll {
    fn verify_identity<'a>(
        &self,
        identity: &ServerIdentity<'a, '_>,
    ) -> Result<VerifiedIdentity<'a>, rustls::Error> {
        // 证书链未解析、未校验：直接把对端 identity 标记为已接受。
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
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PKCS1_SHA256,
        ]
    }

    fn request_ocsp_response(&self) -> bool {
        false
    }

    fn hash_config(&self, h: &mut dyn std::hash::Hasher) {
        // 本类型无配置；以类型名区分不同 verifier 实现。
        h.write(std::any::type_name::<Self>().as_bytes());
    }
}

/// ferritls provider，钉扎到单个 (套件, 组)。
pub fn ferritls_pinned(
    suite: &'static rustls::Tls13CipherSuite,
    group: &'static dyn rustls::crypto::kx::SupportedKxGroup,
) -> CryptoProvider {
    let base = ferritls_rustls::default_provider();
    CryptoProvider {
        tls12_cipher_suites: Cow::Borrowed(&[]),
        tls13_cipher_suites: Cow::Owned(vec![suite]),
        kx_groups: Cow::Owned(vec![group]),
        ..base
    }
}

/// ring provider，钉扎到单个 TLS 1.3 套件（组用 ring 全集）。
pub fn ring_pinned(suite: &'static rustls::Tls13CipherSuite) -> CryptoProvider {
    let base = rustls_ring::DEFAULT_PROVIDER.clone();
    CryptoProvider {
        tls13_cipher_suites: Cow::Owned(vec![suite]),
        ..base
    }
}

/// ferritls provider，钉扎到单个 TLS 1.2 套件与组（TLS 1.3 列表清空）。
pub fn ferritls_pinned_tls12(
    suite: &'static rustls::Tls12CipherSuite,
    group: &'static dyn rustls::crypto::kx::SupportedKxGroup,
) -> CryptoProvider {
    let base = ferritls_rustls::default_provider();
    CryptoProvider {
        tls12_cipher_suites: Cow::Owned(vec![suite]),
        tls13_cipher_suites: Cow::Borrowed(&[]),
        kx_groups: Cow::Owned(vec![group]),
        ..base
    }
}

/// ring provider，钉扎到单个 TLS 1.2 套件（组用 ring 全集）。
pub fn ring_pinned_tls12(suite: &'static rustls::Tls12CipherSuite) -> CryptoProvider {
    let base = rustls_ring::DEFAULT_PROVIDER.clone();
    CryptoProvider {
        tls12_cipher_suites: Cow::Owned(vec![suite]),
        tls13_cipher_suites: Cow::Borrowed(&[]),
        ..base
    }
}

/// 服务端身份：本地测试证书（CN=localhost）+ PKCS#8 私钥。
fn server_identity() -> (Arc<Identity<'static>>, PrivateKeyDer<'static>) {
    let cert = CertificateDer::from_pem_slice(SERVER_CERT_PEM.as_bytes()).expect("server cert pem");
    let key = PrivateKeyDer::from_pem_slice(SERVER_KEY_PEM.as_bytes()).expect("server key pem");
    let identity = Identity::from_cert_chain(vec![cert]).expect("non-empty cert chain");
    (Arc::new(identity), key)
}

pub fn server_config(provider: CryptoProvider) -> Result<ServerConfig, Box<dyn std::error::Error>> {
    let (identity, key) = server_identity();
    ServerConfig::builder(Arc::new(provider))
        .with_no_client_auth()
        .with_single_cert(identity, key)
        .map_err(|e| format!("server config: {e}").into())
}

/// 用 `tests/certs/` 下任意 leaf 证书与 PKCS#8 DER 私钥构造服务端配置
/// （TLS 1.2 矩阵的 ECDSA/RSA/P-384/Ed25519 变体）。
pub fn server_config_with_cert(
    provider: CryptoProvider,
    cert_name: &str,
    key_name: &str,
) -> Result<ServerConfig, Box<dyn std::error::Error>> {
    let certs = vec![cert_from_certs_dir(cert_name)];
    let key = key_from_certs_dir(key_name);
    let identity = Identity::from_cert_chain(certs).expect("non-empty cert chain");
    ServerConfig::builder(Arc::new(provider))
        .with_no_client_auth()
        .with_single_cert(Arc::new(identity), key)
        .map_err(|e| format!("server config: {e}").into())
}

/// 同 [`server_config_with_cert`]，但版本面钉到 TLS 1.2（webpki 与
/// OpenSSL 互操作腿用）：0.24 的版本面由 provider 套件列表决定——
/// 清空 TLS 1.3 列表即可。
pub fn server_config_tls12_with_cert(
    provider: CryptoProvider,
    cert_name: &str,
    key_name: &str,
) -> Result<ServerConfig, Box<dyn std::error::Error>> {
    let provider = CryptoProvider {
        tls13_cipher_suites: Cow::Borrowed(&[]),
        ..provider
    };
    server_config_with_cert(provider, cert_name, key_name)
}

/// 带客户端认证的服务端配置：客户端证书由调用方提供的验证器校验
/// （`WebPkiClientVerifier::builder(roots, provider)`，验证算法面取自
/// ferritls provider）。
pub fn server_config_with_client_auth(
    provider: CryptoProvider,
    verifier: Arc<dyn rustls::server::danger::ClientVerifier>,
) -> Result<ServerConfig, Box<dyn std::error::Error>> {
    let (identity, key) = server_identity();
    ServerConfig::builder(Arc::new(provider))
        .with_client_cert_verifier(verifier)
        .with_single_cert(identity, key)
        .map_err(|e| format!("server config: {e}").into())
}

/// tests/certs/ 下的证书文件（PemObject 解析）。
pub fn cert_from_certs_dir(name: &str) -> CertificateDer<'static> {
    let path = format!("{}/tests/certs/{name}", env!("CARGO_MANIFEST_DIR"));
    CertificateDer::from_pem_file(&path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

/// tests/certs/ 下的私钥文件（PKCS#8 DER）。
pub fn key_from_certs_dir(name: &str) -> PrivateKeyDer<'static> {
    let path = format!("{}/tests/certs/{name}", env!("CARGO_MANIFEST_DIR"));
    let der = std::fs::read(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    PrivateKeyDer::Pkcs8(der.into())
}

/// 携带客户端证书的客户端配置（密钥经 provider 的 KeyProvider 加载）。
pub fn client_config_with_certs(
    provider: CryptoProvider,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> ClientConfig {
    let identity = Arc::new(Identity::from_cert_chain(chain).expect("non-empty client chain"));
    ClientConfig::builder(Arc::new(provider))
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAll))
        .with_client_auth_cert(identity, key)
        .expect("client auth cert")
}

pub fn client_config(provider: CryptoProvider) -> ClientConfig {
    ClientConfig::builder(Arc::new(provider))
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAll))
        .with_no_client_auth()
        .expect("client config")
}

/// 版本面收窄到 TLS 1.2 的客户端配置：0.24 没有独立的版本选择器，
/// 协议版本面由 provider 的套件列表决定——清空 TLS 1.3 列表即可。
/// ferritls 无 TLS 1.2 套件，此类客户端用 rustls-ring 装配。用于钉扎
/// ferritls 服务端「无任何 TLS 1.2 套件 → 协商层拒绝」的协议版本面。
pub fn client_config_tls12_only(provider: Arc<CryptoProvider>) -> ClientConfig {
    try_client_config_tls12_only(provider).expect("TLS 1.2 client config")
}

/// [`client_config_tls12_only`] 的可失败版本：0.24 的组过滤发生在握手
/// 阶段（provider 套件列表决定版本面），配置构建本身不会因组不可用
/// 而失败。保留 `Result` 形状让 PQ 门禁负例可同时容忍两种拒绝面。
pub fn try_client_config_tls12_only(
    provider: Arc<CryptoProvider>,
) -> Result<ClientConfig, rustls::Error> {
    let base = (*provider).clone();
    let provider = Arc::new(CryptoProvider {
        tls13_cipher_suites: Cow::Borrowed(&[]),
        ..base
    });
    ClientConfig::builder(provider)
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAll))
        .with_no_client_auth()
}

/// 阻塞式 TLS 流：封装 rustls 0.24 的连接状态机与底层 `TcpStream`。
///
/// 握手完成后可像普通 `Read + Write` 一样使用；`conn()` 暴露 rustls
/// 观察点（协商套件、`handshake_kind`、`peer_identity` 等）。
pub struct TlsStream<S: rustls::SideData> {
    conn: Connection<S, Tcp>,
    io: std::net::TcpStream,
    input: VecInput,
    /// 待写往对端的 TLS 记录。
    out: Vec<u8>,
    /// 已解密、尚未被上层读走的数据。
    plain: Vec<u8>,
    plain_pos: usize,
    peer_closed: bool,
}

fn io_err(e: std::io::Error) -> rustls::Error {
    rustls::Error::General(format!("io: {e}"))
}

/// 读取更多 TLS 字节；`0` 表示对端关闭。
fn read_more(input: &mut VecInput, io: &mut std::net::TcpStream) -> Result<usize, rustls::Error> {
    input.read(io).map_err(io_err)
}

/// 把 `NeedsInput` 状态推进到下一个握手状态。
///
/// 优先消费已缓冲的字节；仅当缓冲数据无法推进时才从套接字读取，
/// 避免对端在等待本端输出时双向阻塞。
fn feed_client(
    mut state: rustls::NeedsInput<ClientSide>,
    input: &mut VecInput,
    tls: &mut Vec<u8>,
    io: &mut std::net::TcpStream,
) -> Result<ClientHandshake, rustls::Error> {
    loop {
        let before = input.slice_mut().len();
        let next = state.process(input, tls)?;
        let progressed = input.slice_mut().len() < before;
        if progressed {
            return Ok(next);
        }
        match next {
            ClientHandshake::NeedsInput(ni) => {
                if read_more(input, io)? == 0 {
                    return Err(rustls::Error::General("eof during client handshake".into()));
                }
                state = ni;
            }
            other => return Ok(other),
        }
    }
}

/// 同 [`feed_client`]，服务端侧。
fn feed_server(
    mut state: rustls::NeedsInput<ServerSide>,
    input: &mut VecInput,
    tls: &mut Vec<u8>,
    io: &mut std::net::TcpStream,
) -> Result<ServerHandshake, rustls::Error> {
    loop {
        let before = input.slice_mut().len();
        let next = state.process(input, tls)?;
        let progressed = input.slice_mut().len() < before;
        if progressed {
            return Ok(next);
        }
        match next {
            ServerHandshake::NeedsInput(ni) => {
                if read_more(input, io)? == 0 {
                    return Err(rustls::Error::General("eof during server handshake".into()));
                }
                state = ni;
            }
            other => return Ok(other),
        }
    }
}

fn write_pending(io: &mut std::net::TcpStream, out: &mut Vec<u8>) -> std::io::Result<()> {
    if !out.is_empty() {
        io.write_all(out)?;
        out.clear();
    }
    Ok(())
}

impl TlsStream<ClientSide> {
    /// 建立客户端连接并完成握手。
    pub fn connect(
        mut io: std::net::TcpStream,
        config: Arc<ClientConfig>,
        name: ServerName<'static>,
    ) -> Result<Self, rustls::Error> {
        let mut input = VecInput::default();
        let mut out = Vec::new();
        let mut state =
            ClientHandshake::NeedsInput(config.connect(name).start_handshake(&mut out)?);
        loop {
            write_pending(&mut io, &mut out).map_err(io_err)?;
            let next = match state {
                ClientHandshake::NeedsInput(ni) => feed_client(ni, &mut input, &mut out, &mut io),
                ClientHandshake::VerifyServerIdentity(verify) => verify.with_config(&mut out),
                ClientHandshake::Complete(conn) => {
                    write_pending(&mut io, &mut out).map_err(io_err)?;
                    return Ok(Self::new(conn, io, input, out));
                }
                _ => Err(rustls::Error::General(
                    "unsupported client handshake state".into(),
                )),
            };
            match next {
                Ok(next) => state = next,
                Err(e) => {
                    // 错误路径可能已生成 fatal alert：先尽力送出。
                    let _ = write_pending(&mut io, &mut out);
                    return Err(e);
                }
            }
        }
    }
}

impl TlsStream<ServerSide> {
    /// 接受服务端连接并完成握手。
    pub fn accept(
        mut io: std::net::TcpStream,
        config: Arc<ServerConfig>,
    ) -> Result<Self, rustls::Error> {
        let mut input = VecInput::default();
        let mut out = Vec::new();
        let mut state = ServerHandshake::NeedsInput(ServerHandshake::start());
        loop {
            write_pending(&mut io, &mut out).map_err(io_err)?;
            let next = match state {
                ServerHandshake::NeedsInput(ni) => feed_server(ni, &mut input, &mut out, &mut io),
                ServerHandshake::Accepted(accepted) => {
                    accepted.choose_config(config.clone(), &mut out)
                }
                ServerHandshake::VerifyClientIdentity(verify) => verify.with_config(&mut out),
                ServerHandshake::EarlyData(early) => {
                    let (_data, ni) = early.into_next();
                    feed_server(ni, &mut input, &mut out, &mut io)
                }
                ServerHandshake::Complete(conn) => {
                    write_pending(&mut io, &mut out).map_err(io_err)?;
                    return Ok(Self::new(conn, io, input, out));
                }
                _ => Err(rustls::Error::General(
                    "unsupported server handshake state".into(),
                )),
            };
            match next {
                Ok(next) => state = next,
                Err(e) => {
                    // 错误路径（如无公共套件/TLS 1.2 拒绝）的 fatal alert
                    // 在 `out` 中：必须先送出再关闭套接字。
                    let _ = write_pending(&mut io, &mut out);
                    return Err(e);
                }
            }
        }
    }
}

impl<S: rustls::SideData> TlsStream<S> {
    fn new(
        conn: Connection<S, Tcp>,
        io: std::net::TcpStream,
        input: VecInput,
        out: Vec<u8>,
    ) -> Self {
        Self {
            conn,
            io,
            input,
            out,
            plain: Vec::new(),
            plain_pos: 0,
            peer_closed: false,
        }
    }

    /// rustls 连接（观察点）。
    pub fn conn(&self) -> &Connection<S, Tcp> {
        &self.conn
    }

    /// 可变 rustls 连接（握手后观察/导出）。
    pub fn conn_mut(&mut self) -> &mut Connection<S, Tcp> {
        &mut self.conn
    }

    /// 取出底层 rustls 连接（`dangerous_extract_secrets` 等消费式 API）。
    pub fn into_conn(self) -> Connection<S, Tcp> {
        self.conn
    }

    /// 直接访问底层 TCP 流（失败注入测试绕过 rustls 写裸记录）。
    pub fn raw_stream(&mut self) -> &mut std::net::TcpStream {
        &mut self.io
    }

    /// 发送 `close_notify` 并刷新到线路。
    pub fn send_close_notify(&mut self) -> std::io::Result<()> {
        self.conn
            .send_close_notify(&mut self.out)
            .map_err(std::io::Error::other)?;
        write_pending(&mut self.io, &mut self.out)
    }

    fn flush_out(&mut self) -> std::io::Result<()> {
        write_pending(&mut self.io, &mut self.out)
    }

    fn fill_plain(&mut self) -> std::io::Result<usize> {
        loop {
            if self.plain_pos < self.plain.len() {
                return Ok(self.plain.len() - self.plain_pos);
            }
            self.flush_out()?;
            self.plain.clear();
            self.plain_pos = 0;

            // 先消费已缓冲的 TLS 字节：握手最后一读可能把对端的
            // Finished 与首条应用数据合并在同一 TCP 段中（finish 阶段
            // 的 `VecInput` 会保留超出握手记录的字节）。若此时直接读
            // 套接字，应用数据已在内核缓冲之外却永远等不到新字节。
            let before = self.input.slice_mut().len();
            if before == 0 {
                let n = self.input.read(&mut self.io)?;
                if n == 0 {
                    self.peer_closed = true;
                    return Ok(0);
                }
            }

            let mut out = std::mem::take(&mut self.out);
            let state = self
                .conn
                .read_tls(&mut self.input, &mut out)
                .handle_all(&mut self.plain);
            self.out = out;
            let state = match state {
                Ok(state) => state,
                Err(e) => {
                    // 错误路径上 rustls 可能已把 fatal alert 追加到
                    // `out`：先尽力送出，再返回原始错误。
                    let _ = self.flush_out();
                    return Err(std::io::Error::other(e));
                }
            };
            self.flush_out()?;
            if state.peer_has_closed() {
                self.peer_closed = true;
            }
            if !self.plain.is_empty() || self.peer_closed {
                return Ok(self.plain.len() - self.plain_pos);
            }

            // 缓冲中的数据不足以组成完整记录：再取更多字节。
            if self.input.slice_mut().len() == before {
                let n = self.input.read(&mut self.io)?;
                if n == 0 {
                    self.peer_closed = true;
                    return Ok(0);
                }
            }
        }
    }
}

impl<S: rustls::SideData> Read for TlsStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut waits = 0u32;
        loop {
            match self.fill_plain() {
                Ok(0) => return Ok(0),
                Ok(_) => {
                    let n = (self.plain.len() - self.plain_pos).min(buf.len());
                    buf[..n].copy_from_slice(&self.plain[self.plain_pos..self.plain_pos + n]);
                    self.plain_pos += n;
                    return Ok(n);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    waits += 1;
                    assert!(waits < 30_000, "timeout waiting for peer data");
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(e) => return Err(e),
            }
        }
    }
}

impl<S: rustls::SideData> Write for TlsStream<S> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.conn
            .write(buf.into(), &mut self.out)
            .map_err(std::io::Error::other)?;
        self.flush_out()?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.flush_out()
    }
}

/// 以一对 TCP 套接字同时完成双侧握手（服务端在独立线程）。
pub fn establish_pair(
    server_cfg: ServerConfig,
    client_cfg: ClientConfig,
) -> Result<(TlsStream<ServerSide>, TlsStream<ClientSide>), Box<dyn std::error::Error>> {
    let (server_io, client_io) = tcp_pair();
    let server = std::thread::spawn(move || TlsStream::accept(server_io, Arc::new(server_cfg)));
    let client = TlsStream::connect(
        client_io,
        Arc::new(client_cfg),
        ServerName::try_from("localhost".to_string()).expect("server name"),
    )
    .map_err(|e| format!("client handshake: {e}"))?;
    let server = match server.join() {
        Ok(Ok(server)) => server,
        Ok(Err(e)) => return Err(format!("server handshake: {e}").into()),
        Err(e) => return Err(format!("server thread panicked: {e:?}").into()),
    };
    Ok((server, client))
}

/// 跑一次完整握手 + ping/pong；断言协商出的套件。
pub fn handshake_ping_pong(
    server_cfg: ServerConfig,
    client_cfg: ClientConfig,
    expect: CipherSuite,
) -> Result<String, Box<dyn std::error::Error>> {
    handshake_ping_pong_with(server_cfg, client_cfg, expect, |_| {}, |_| {})
}

/// 同上，但两侧握手完成后先分别执行回调（用于断言 `peer_identity`、
/// `handshake_kind` 等观察点），再进入 ping/pong。
pub fn handshake_ping_pong_with(
    server_cfg: ServerConfig,
    client_cfg: ClientConfig,
    expect: CipherSuite,
    on_server_handshake_done: impl FnOnce(&mut ServerConn) + Send + 'static,
    on_client_handshake_done: impl FnOnce(&mut ClientConn),
) -> Result<String, Box<dyn std::error::Error>> {
    let (server_io, client_io) = tcp_pair();

    let server = std::thread::spawn(
        move || -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            let mut stream = TlsStream::accept(server_io, Arc::new(server_cfg))?;
            on_server_handshake_done(stream.conn_mut());
            // 先读 ping 再回 pong（避免服务端先退出导致 RST 竞态）
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf)?;
            assert_eq!(&buf, b"ping");
            stream.write_all(b"pong")?;
            stream.flush()?;
            Ok(())
        },
    );

    let mut stream = TlsStream::connect(
        client_io,
        Arc::new(client_cfg),
        ServerName::try_from("localhost".to_string()).expect("server name"),
    )
    .map_err(|e| format!("client handshake: {e}"))?;
    let negotiated = stream.conn().negotiated_cipher_suite().expect("negotiated");
    assert_eq!(negotiated.suite(), expect, "negotiated suite");
    on_client_handshake_done(stream.conn_mut());

    stream.write_all(b"ping")?;
    stream.flush()?;
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf)?;

    match server.join() {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(format!("server thread: {e}").into()),
        Err(e) => return Err(format!("server thread panicked: {e:?}").into()),
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// 以限定 (套件, 组) 的 ferritls provider 跑完整握手。
pub fn run_handshake(
    suite: &'static rustls::Tls13CipherSuite,
    group: &'static dyn rustls::crypto::kx::SupportedKxGroup,
) -> Result<String, Box<dyn std::error::Error>> {
    let mk = || ferritls_pinned(suite, group);
    handshake_ping_pong(
        server_config(mk())?,
        client_config(mk()),
        suite.common.suite,
    )
}

/// 建立一对未设超时的原始 TCP 套接字（`server_io` 由服务端驱动、
/// `client_io` 由客户端驱动）。
pub fn tcp_pair() -> (std::net::TcpStream, std::net::TcpStream) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server_io = std::net::TcpStream::connect(addr).expect("connect");
    let client_io = listener
        .incoming()
        .next()
        .expect("incoming")
        .expect("accept");
    server_io.set_nodelay(true).ok();
    client_io.set_nodelay(true).ok();
    (server_io, client_io)
}

/// 建立一对带 200ms 读超时的原始 TCP 套接字——失败注入类测试用：
/// 读超时返回 `WouldBlock`，配合测试内的轮数上限保证不挂死。
pub fn raw_tcp_pair() -> (std::net::TcpStream, std::net::TcpStream) {
    let (server_io, client_io) = tcp_pair();
    let timeout = Some(Duration::from_millis(200));
    server_io
        .set_read_timeout(timeout)
        .expect("server read timeout");
    client_io
        .set_read_timeout(timeout)
        .expect("client read timeout");
    (server_io, client_io)
}

/// 驱动一次必须失败的握手，返回首个观察到的 rustls 错误；任一侧
/// 完成握手则 panic。用于「无公共套件/组」这类协商层负例。
pub fn expect_handshake_failure(
    server_cfg: ServerConfig,
    client_cfg: ClientConfig,
) -> rustls::Error {
    let (server_io, client_io) = tcp_pair();
    let server = std::thread::spawn(move || TlsStream::accept(server_io, Arc::new(server_cfg)));
    let err = match TlsStream::connect(
        client_io,
        Arc::new(client_cfg),
        ServerName::try_from("localhost".to_string()).expect("server name"),
    ) {
        Err(e) => e,
        Ok(mut stream) => {
            // 客户端单侧完成：继续读，服务端 alert 必须显式浮出。
            let mut buf = [0u8; 16];
            match stream.read(&mut buf) {
                Ok(0) => panic!("client saw EOF before the fatal alert"),
                Ok(_) => panic!("handshake unexpectedly completed"),
                Err(e) => unpack_tls_error(e),
            }
        }
    };
    // 对端线程的结果不参与断言（失败面可能只在一侧显式）。
    let _ = server.join();
    err
}

/// 完整握手后传输任意长度负载：客户端发 `payload`，服务端读全并回显，
/// 客户端读回比对。超过单条记录容量（16384 B）时由 rustls 分片——
/// 用于 16 KiB 满记录与 `max_fragment_size` 强制多片传输。
pub fn transfer_roundtrip(
    server_cfg: ServerConfig,
    client_cfg: ClientConfig,
    payload: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    let (server_io, client_io) = tcp_pair();

    let expected = payload.to_vec();
    let server = std::thread::spawn(
        move || -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            let mut stream = TlsStream::accept(server_io, Arc::new(server_cfg))?;
            let mut received = vec![0u8; expected.len()];
            stream.read_exact(&mut received)?;
            assert_eq!(received, expected, "server received altered payload");
            stream.write_all(&expected)?;
            stream.flush()?;
            Ok(())
        },
    );

    let mut stream = TlsStream::connect(
        client_io,
        Arc::new(client_cfg),
        ServerName::try_from("localhost".to_string()).expect("server name"),
    )
    .map_err(|e| format!("client handshake: {e}"))?;
    stream.write_all(payload)?;
    stream.flush()?;
    let mut echoed = vec![0u8; payload.len()];
    stream.read_exact(&mut echoed)?;
    assert_eq!(echoed, payload, "echo roundtrip mismatch");

    match server.join() {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(format!("server thread: {e}").into()),
        Err(e) => Err(format!("server thread panicked: {e:?}").into()),
    }
}

pub fn assert_handshake(
    suite: &'static rustls::Tls13CipherSuite,
    group: &'static dyn rustls::crypto::kx::SupportedKxGroup,
) {
    run_handshake(suite, group).unwrap_or_else(|e| panic!("handshake failed: {e}"));
}

/// 双向交叉：一个 provider 作客户端、另一个作服务端，双方钉扎同一套件。
pub fn cross_handshake(client: CryptoProvider, server: CryptoProvider, expect: CipherSuite) {
    handshake_ping_pong(
        server_config(server).unwrap_or_else(|e| panic!("server config: {e}")),
        client_config(client),
        expect,
    )
    .unwrap_or_else(|e| panic!("handshake failed: {e}"));
}

/// 还原 `TlsStream` 的 IO 错误中包装的 rustls 错误（非 TLS 错误归一
/// 为 `General`）。
pub fn unpack_tls_error(e: std::io::Error) -> rustls::Error {
    if let Some(tls) = e
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    {
        return tls.clone();
    }
    rustls::Error::General(format!("io: {e}"))
}

/// 证书身份中的叶证书（测试观察点辅助）。
pub fn peer_leaf<'a, 'b>(identity: &'b Identity<'a>) -> &'b CertificateDer<'a> {
    match identity {
        Identity::X509(cert) => &cert.end_entity,
        Identity::RawPublicKey(_) => panic!("expected X.509 identity"),
        other => panic!("unexpected identity variant: {other:?}"),
    }
}

/// 当前时间（供需要 `UnixTime` 的测试）。
pub fn now() -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_secs(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system time")
            .as_secs(),
    ))
}
