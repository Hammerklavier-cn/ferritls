//! TLS 1.2 基准共享测量面（M8.6）：记录层 + 全握手。
//!
//! `tls12`（软件路径）与 `tls12_ni`（启动时安装后端）两个基准二进制
//! 共用本模块，仅 criterion 组名不同——测量方法逐行同构，A/B 可比。
//!
//! 记录层经 `Tls12AeadAlgorithm` 公开面（与外部 provider 消费者同一
//! 路径）：encrypter/decrypter 每案例构造一次（密钥编排摊销，与
//! openssl_matrix 的 GCM 复用形态同构）；解密腿用 `iter_batched` 把
//! 记录模板恢复拷贝移出计时区。seq 为公开递增计数，循环内无 OS 熵。

use std::cell::Cell;
use std::sync::Arc;

use criterion::{BatchSize, Criterion, Throughput};
use rustls::crypto::CryptoProvider;
use rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, OutboundChunks, OutboundPlainMessage, Tls12AeadAlgorithm,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{
    ClientConfig, ContentType, NamedGroup, ProtocolVersion, ServerConfig, SupportedCipherSuite,
};

use super::{AcceptAll, SERVER_CERT_PEM, SERVER_KEY_PEM, pipe_pair};

/// xorshift32 填充（与 perf.rs 同式；内容无密码学意义）。
fn fill_pseudo(buf: &mut [u8]) {
    let mut x = 0x9E37_79B9u32;
    for b in buf.iter_mut() {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        *b = x as u8;
    }
}

/// 记录层用例：(名称, 套件访问器)。覆盖三种记录形态（EIV-GCM、
/// EIV-CCM、ChaCha IV⊕seq）× 两种密钥长度 × M=16/8。
type RecordCase = (&'static str, fn() -> SupportedCipherSuite);

fn record_cases() -> Vec<RecordCase> {
    use ferritls_rustls::tls12::{
        tls12_ecdhe_ecdsa_with_aes_128_ccm, tls12_ecdhe_ecdsa_with_aes_128_ccm_8,
        tls12_ecdhe_ecdsa_with_aes_128_gcm_sha256, tls12_ecdhe_ecdsa_with_aes_256_ccm,
        tls12_ecdhe_ecdsa_with_aes_256_gcm_sha384, tls12_ecdhe_ecdsa_with_chacha20_poly1305_sha256,
    };
    vec![
        ("gcm128", tls12_ecdhe_ecdsa_with_aes_128_gcm_sha256),
        ("gcm256", tls12_ecdhe_ecdsa_with_aes_256_gcm_sha384),
        ("chacha", tls12_ecdhe_ecdsa_with_chacha20_poly1305_sha256),
        ("ccm128", tls12_ecdhe_ecdsa_with_aes_128_ccm),
        ("ccm256", tls12_ecdhe_ecdsa_with_aes_256_ccm),
        ("ccm128-8", tls12_ecdhe_ecdsa_with_aes_128_ccm_8),
    ]
}

fn aead_of(suite: SupportedCipherSuite) -> &'static dyn Tls12AeadAlgorithm {
    match suite {
        SupportedCipherSuite::Tls12(suite) => suite.aead_alg,
        _ => panic!("expected a TLS 1.2 suite"),
    }
}

/// 记录层 seal/open 吞吐（1350 B 典型记录 + 16 KiB 满记录）。
pub fn bench_records(c: &mut Criterion, group_name: &str) {
    let mut group = c.benchmark_group(group_name);

    let mut key = [0u8; 32];
    fill_pseudo(&mut key);

    for (case_name, suite_fn) in record_cases() {
        let aead = aead_of(suite_fn());
        let shape = aead.key_block_shape();
        let mut iv = vec![0u8; shape.fixed_iv_len];
        fill_pseudo(&mut iv);
        let mut extra = vec![0u8; shape.explicit_nonce_len];
        fill_pseudo(&mut extra);

        for &size in &[1350usize, 16 * 1024] {
            let mut pt = vec![0u8; size];
            fill_pseudo(&mut pt);

            let mut enc = aead.encrypter(AeadKey::from(key), &iv, &extra);
            let mut dec = aead.decrypter(AeadKey::from(key), &iv);

            // 模板记录（seq=0）：解密腿的输入与正确性锚点。
            let chunks = [pt.as_slice()];
            let template = enc
                .encrypt(
                    OutboundPlainMessage {
                        typ: ContentType::ApplicationData,
                        version: ProtocolVersion::TLSv1_2,
                        payload: OutboundChunks::new(&chunks),
                    },
                    0,
                )
                .expect("bench setup: encrypt")
                .payload
                .as_ref()
                .to_vec();
            {
                let mut buf = template.clone();
                let msg = InboundOpaqueMessage::new(
                    ContentType::ApplicationData,
                    ProtocolVersion::TLSv1_2,
                    &mut buf,
                );
                let plain = dec.decrypt(msg, 0).expect("bench setup: decrypt");
                assert_eq!(
                    plain.payload,
                    pt.as_slice(),
                    "{case_name}/{size}: roundtrip"
                );
            }

            group.throughput(Throughput::Bytes(size as u64));
            let seq = Cell::new(1u64);
            group.bench_function(format!("{case_name}/{size}/seal"), |b| {
                b.iter(|| {
                    let s = seq.get();
                    seq.set(s.wrapping_add(1));
                    let chunks = [pt.as_slice()];
                    let msg = OutboundPlainMessage {
                        typ: ContentType::ApplicationData,
                        version: ProtocolVersion::TLSv1_2,
                        payload: OutboundChunks::new(&chunks),
                    };
                    let out = enc.encrypt(msg, s).expect("seal");
                    std::hint::black_box(out);
                })
            });
            group.bench_function(format!("{case_name}/{size}/open"), |b| {
                b.iter_batched(
                    || template.clone(),
                    |mut buf| {
                        let msg = InboundOpaqueMessage::new(
                            ContentType::ApplicationData,
                            ProtocolVersion::TLSv1_2,
                            &mut buf,
                        );
                        let plain = dec.decrypt(msg, 0).expect("open");
                        std::hint::black_box(plain.payload);
                    },
                    BatchSize::SmallInput,
                )
            });
        }
    }

    group.finish();
}

/// TLS 1.2-only 配置（版本面钉到 TLS 1.2，套件/组由 provider 钉扎）。
///
/// **会话恢复必须双侧禁用**：rustls 默认带客户端/服务端会话缓存，
/// TLS 1.2 的 session ID 在 ServerHello 内交付——不禁用时第二次迭代
/// 起全部走恢复握手（无 ECDHE/签名），基准测到的不是全握手。
/// （TLS 1.3 的 ticket 在握手后交付、duplex 驱动先退出，故 `handshake`
/// 基准不受此影响——两种版本的恢复语义差异在此显式对齐。）
fn server_config(provider: CryptoProvider) -> ServerConfig {
    let certs = vec![CertificateDer::from_pem_slice(SERVER_CERT_PEM.as_bytes()).expect("cert")];
    let key = PrivateKeyDer::from_pem_slice(SERVER_KEY_PEM.as_bytes()).expect("key");
    let mut cfg = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS12])
        .expect("TLS 1.2 versions")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("server cert");
    cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    cfg
}

fn client_config(provider: CryptoProvider) -> ClientConfig {
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS12])
        .expect("TLS 1.2 versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAll))
        .with_no_client_auth();
    cfg.resumption = rustls::client::Resumption::disabled();
    cfg
}

fn ferritls_pinned(suite: SupportedCipherSuite, group: NamedGroup) -> CryptoProvider {
    let base = ferritls_rustls::default_provider();
    let kx = base
        .kx_groups
        .into_iter()
        .find(|g| g.name() == group)
        .expect("group offered by ferritls");
    CryptoProvider {
        cipher_suites: vec![suite],
        kx_groups: vec![kx],
        ..base
    }
}

// rustls 0.23.48 起 `ring::default_provider` 标注 deprecated（无后量子
// 算法）；ring 在本仓仅作独立互操作基线，仍是有意选用的固定 provider。
#[allow(deprecated)]
fn ring_pinned(suite: SupportedCipherSuite, group: NamedGroup) -> CryptoProvider {
    let base = rustls::crypto::ring::default_provider();
    let kx = base
        .kx_groups
        .into_iter()
        .find(|g| g.name() == group)
        .expect("group offered by ring");
    CryptoProvider {
        cipher_suites: vec![suite],
        kx_groups: vec![kx],
        ..base
    }
}

/// 驱动一次完整握手至双方均退出 handshaking，返回客户端协商结果
/// （套件 + 版本）——基准有效性断言用（钉扎必须真正生效）。
/// `verify_data` 为 true 时追加一次 ping-pong（仅 setup 用；计时迭代
/// 只测握手本身，与 TLS 1.3 `handshake` 基准同口径）。
fn full_handshake_checked(
    client_cfg: &Arc<ClientConfig>,
    server_cfg: &Arc<ServerConfig>,
    name: &ServerName<'static>,
    verify_data: bool,
) -> (rustls::CipherSuite, ProtocolVersion) {
    use std::io::{ErrorKind, Read, Write};

    let mut client =
        rustls::ClientConnection::new(Arc::clone(client_cfg), name.clone()).expect("client conn");
    let mut server = rustls::ServerConnection::new(Arc::clone(server_cfg)).expect("server conn");
    let (mut c_io, mut s_io) = pipe_pair();

    while client.is_handshaking() || server.is_handshaking() {
        let mut progress = false;
        if client.is_handshaking() {
            match client.complete_io(&mut c_io) {
                Ok(_) => progress = true,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(e) => panic!("client io: {e}"),
            }
        }
        if server.is_handshaking() {
            match server.complete_io(&mut s_io) {
                Ok(_) => progress = true,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(e) => panic!("server io: {e}"),
            }
        }
        assert!(
            progress || (!client.is_handshaking() && !server.is_handshaking()),
            "handshake stalled"
        );
    }
    let suite = client
        .negotiated_cipher_suite()
        .expect("negotiated suite")
        .suite();
    let version = client.protocol_version().expect("negotiated version");

    if verify_data {
        // 握手后真实数据往返：连接必须真正可用（每案例 setup 一次）。
        client.writer().write_all(b"ping").expect("setup write");
        while client.wants_write() {
            client.complete_io(&mut c_io).expect("setup flush");
        }
        let mut buf = [0u8; 4];
        let mut got = 0;
        while got < 4 {
            match server.reader().read(&mut buf[got..]) {
                Ok(0) => panic!("setup eof"),
                Ok(n) => got += n,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    server.complete_io(&mut s_io).expect("setup server io");
                }
                Err(e) => panic!("setup read: {e}"),
            }
        }
        assert_eq!(&buf, b"ping");
    }
    (suite, version)
}

/// TLS 1.2 内存全握手（与 TLS 1.3 `handshake` 同法：duplex 管道驱动）。
pub fn bench_handshake(c: &mut Criterion, group_name: &str) {
    use ferritls_rustls::tls12::{
        tls12_ecdhe_ecdsa_with_aes_128_ccm, tls12_ecdhe_ecdsa_with_aes_128_gcm_sha256,
    };

    let mut group = c.benchmark_group(group_name);
    group.throughput(Throughput::Elements(1));

    let name = ServerName::try_from("localhost".to_string()).expect("server name");

    type Case = (&'static str, CryptoProvider);
    let cases: Vec<Case> = vec![
        (
            "ferritls-x25519-gcm128",
            ferritls_pinned(
                tls12_ecdhe_ecdsa_with_aes_128_gcm_sha256(),
                NamedGroup::X25519,
            ),
        ),
        (
            "ferritls-p256-gcm128",
            ferritls_pinned(
                tls12_ecdhe_ecdsa_with_aes_128_gcm_sha256(),
                NamedGroup::secp256r1,
            ),
        ),
        (
            "ferritls-x25519-ccm128",
            ferritls_pinned(tls12_ecdhe_ecdsa_with_aes_128_ccm(), NamedGroup::X25519),
        ),
        (
            "ring-baseline-x25519-gcm128",
            ring_pinned(
                rustls::crypto::ring::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                NamedGroup::X25519,
            ),
        ),
    ];

    for (case_name, provider) in cases {
        let expect_suite = provider.cipher_suites[0].suite();
        let server_cfg = Arc::new(server_config(provider.clone()));
        let client_cfg = Arc::new(client_config(provider));
        let (suite, version) = full_handshake_checked(&client_cfg, &server_cfg, &name, true);
        assert_eq!(
            version,
            ProtocolVersion::TLSv1_2,
            "{case_name}: version pin"
        );
        assert_eq!(suite, expect_suite, "{case_name}: suite pin");
        group.bench_function(case_name, |b| {
            b.iter(|| full_handshake_checked(&client_cfg, &server_cfg, &name, false))
        });
    }

    group.finish();
}
