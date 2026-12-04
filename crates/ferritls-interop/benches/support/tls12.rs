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
use rustls::Tls12CipherSuite;
use rustls::crypto::CipherSuite;
use rustls::crypto::CryptoProvider;
use rustls::crypto::cipher::{
    AeadKey, EncodableVersion, InboundOpaque, OutboundPlain, Record, RecordDecrypter,
    RecordEncrypter, Tls12AeadAlgorithm,
};
use rustls::enums::{ContentType, ProtocolVersion};
use rustls::pki_types::ServerName;

use super::{
    AcceptAll, SERVER_CERT_PEM, SERVER_KEY_PEM, client_config, full_handshake,
    full_handshake_conns, server_config,
};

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
type RecordCase = (&'static str, fn() -> &'static Tls12CipherSuite);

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

fn record_for(payload: OutboundPlain<'_>) -> Record<OutboundPlain<'_>> {
    Record::new(
        ContentType::ApplicationData,
        EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
        payload,
    )
}

/// 记录层 seal/open 吞吐（1350 B 典型记录 + 16 KiB 满记录）。
pub fn bench_records(c: &mut Criterion, group_name: &str) {
    let mut group = c.benchmark_group(group_name);

    let mut key = [0u8; 32];
    fill_pseudo(&mut key);

    for (case_name, suite_fn) in record_cases() {
        let aead: &'static dyn Tls12AeadAlgorithm = suite_fn().aead_alg;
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
            let mut wire = Vec::new();
            enc.encrypt(record_for(OutboundPlain::new(&chunks)), 0, &mut wire)
                .expect("bench setup: encrypt");
            // 解密接口收负载（不含 5 字节 wire header）。
            let template = wire[5..].to_vec();
            {
                let mut buf = template.clone();
                let rec = Record::new(
                    ContentType::ApplicationData,
                    EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
                    InboundOpaque(&mut buf),
                );
                let plain = dec.decrypt(rec, 0).expect("bench setup: decrypt");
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
                    let mut out = Vec::new();
                    enc.encrypt(record_for(OutboundPlain::new(&chunks)), s, &mut out)
                        .expect("seal");
                    std::hint::black_box(out);
                })
            });
            group.bench_function(format!("{case_name}/{size}/open"), |b| {
                b.iter_batched(
                    || template.clone(),
                    |mut buf| {
                        let rec = Record::new(
                            ContentType::ApplicationData,
                            EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
                            InboundOpaque(&mut buf),
                        );
                        let plain = dec.decrypt(rec, 0).expect("open");
                        std::hint::black_box(plain.payload);
                    },
                    BatchSize::SmallInput,
                )
            });
        }
    }

    group.finish();
}

/// TLS 1.2-only 配置（版本面钉到 TLS 1.2：清空 provider 的 TLS 1.3
/// 套件列表）。会话恢复必须双侧禁用：TLS 1.2 的 session ID 在
/// ServerHello 内交付，不禁用时第二次迭代起全部走恢复握手（无
/// ECDHE/签名），基准测到的不是全握手。
fn tls12_server_config(provider: CryptoProvider) -> rustls::ServerConfig {
    let provider = CryptoProvider {
        tls13_cipher_suites: std::borrow::Cow::Borrowed(&[]),
        ..provider
    };
    let mut cfg = server_config(provider);
    cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    cfg
}

fn tls12_client_config(provider: CryptoProvider) -> rustls::ClientConfig {
    let provider = CryptoProvider {
        tls13_cipher_suites: std::borrow::Cow::Borrowed(&[]),
        ..provider
    };
    let mut cfg = client_config(provider);
    cfg.resumption = rustls::client::Resumption::disabled();
    cfg
}

fn ferritls_pinned(
    suite: &'static Tls12CipherSuite,
    group: rustls::crypto::kx::NamedGroup,
) -> CryptoProvider {
    let base = ferritls_rustls::default_provider();
    pin_provider(base, suite, group)
}

fn ring_pinned(
    suite: &'static Tls12CipherSuite,
    group: rustls::crypto::kx::NamedGroup,
) -> CryptoProvider {
    pin_provider(rustls_ring::DEFAULT_PROVIDER.clone(), suite, group)
}

fn pin_provider(
    base: CryptoProvider,
    suite: &'static Tls12CipherSuite,
    group: rustls::crypto::kx::NamedGroup,
) -> CryptoProvider {
    let kx: Vec<_> = base
        .kx_groups
        .iter()
        .copied()
        .filter(|g| g.name() == group)
        .collect();
    assert_eq!(kx.len(), 1, "group pinning");
    CryptoProvider {
        tls12_cipher_suites: std::borrow::Cow::Owned(vec![suite]),
        tls13_cipher_suites: std::borrow::Cow::Borrowed(&[]),
        kx_groups: std::borrow::Cow::Owned(kx),
        ..base
    }
}

/// TLS 1.2 内存全握手（与 TLS 1.3 `handshake` 同法：sans-I/O 方向
/// 缓冲驱动）——setup 用 `full_handshake_conns` 校验钉扎真正生效，
/// 计时迭代只测握手本身。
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
                rustls::crypto::kx::NamedGroup::X25519,
            ),
        ),
        (
            "ferritls-p256-gcm128",
            ferritls_pinned(
                tls12_ecdhe_ecdsa_with_aes_128_gcm_sha256(),
                rustls::crypto::kx::NamedGroup::secp256r1,
            ),
        ),
        (
            "ferritls-x25519-ccm128",
            ferritls_pinned(
                tls12_ecdhe_ecdsa_with_aes_128_ccm(),
                rustls::crypto::kx::NamedGroup::X25519,
            ),
        ),
        (
            "ring-baseline-x25519-gcm128",
            ring_pinned(
                rustls_ring::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                rustls::crypto::kx::NamedGroup::X25519,
            ),
        ),
    ];

    for (case_name, provider) in cases {
        let expect_suite = provider.tls12_cipher_suites[0].common.suite;
        let server_cfg = Arc::new(tls12_server_config(provider.clone()));
        let client_cfg = Arc::new(tls12_client_config(provider));
        let (client, _server) = full_handshake_conns(&client_cfg, &server_cfg, &name);
        assert_eq!(
            client.protocol_version(),
            Some(ProtocolVersion::TLSv1_2),
            "{case_name}: version pin"
        );
        assert_eq!(
            client.negotiated_cipher_suite().expect("suite").suite(),
            expect_suite,
            "{case_name}: suite pin"
        );

        group.bench_function(case_name, |b| {
            b.iter(|| full_handshake(&client_cfg, &server_cfg, &name))
        });
    }

    group.finish();
}

// 保持与旧测量面相同的导入面（证书常量仅用于编译期链接检查）。
#[allow(dead_code)]
fn _assert_consts() {
    let _ = CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256;
    let _ = SERVER_CERT_PEM;
    let _ = SERVER_KEY_PEM;
    let _ = AcceptAll;
    let _: Option<&dyn RecordDecrypter> = None;
    let _: Option<&dyn RecordEncrypter> = None;
}
