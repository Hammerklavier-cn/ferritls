//! TLS 1.3 记录层微基准（rustls 0.24 `RecordEncrypter` / `RecordDecrypter`）。
//!
//! 直接测量适配层的记录保护路径，绕开握手与套接字 IO：
//! - 密钥来自一次真实握手后 `dangerous_extract_secrets()` 的
//!   `ConnectionTrafficSecrets`（client tx / server rx，seq 0）；
//! - `AeadKey` / `Iv` 直接构造 `Tls13AeadAlgorithm::encrypter` /
//!   `decrypter`，每轮替换完整 wire record（含 5 字节头）；
//! - CCM 没有 `ConnectionTrafficSecrets` 变体（`extract_keys` 恒 Err），
//!   用固定测试密钥构造同一形态的加解密器。
//!
//! 运行：`cargo bench -p ferritls-interop --bench records`。

mod support;

use std::sync::Arc;

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use rustls::crypto::cipher::{
    AeadKey, EncodableVersion, InboundOpaque, Iv, OutboundPlain, Record, RecordDecrypter,
    RecordEncrypter,
};
use rustls::crypto::kx::NamedGroup;
use rustls::enums::{ContentType, ProtocolVersion};
use rustls::pki_types::ServerName;
use rustls::{ConnectionTrafficSecrets, Tls13CipherSuite};

const SIZES: [usize; 2] = [1350, 16384];

fn pattern(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

/// 握手里的 traffic secret → (AeadKey, Iv)。
fn split_secrets(secrets: ConnectionTrafficSecrets) -> (AeadKey, Iv) {
    match secrets {
        ConnectionTrafficSecrets::Aes128Gcm { key, iv }
        | ConnectionTrafficSecrets::Aes256Gcm { key, iv }
        | ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => (key, iv),
        _ => panic!("unsupported traffic-secret variant for this bench"),
    }
}

/// 真实握手后导出 client tx / server rx 密钥并构造记录加解密器。
fn crypters_from_handshake(
    suite: &'static Tls13CipherSuite,
) -> (Box<dyn RecordEncrypter>, Box<dyn RecordDecrypter>) {
    let provider = support::pinned_suite_provider(
        ferritls_rustls::default_provider(),
        suite,
        NamedGroup::X25519,
    );
    let mut client_cfg = support::client_config(provider.clone());
    client_cfg.enable_secret_extraction = true;
    let mut server_cfg = support::server_config(provider);
    server_cfg.enable_secret_extraction = true;
    let name = ServerName::try_from("localhost".to_string()).expect("server name");
    let (client, server) =
        support::full_handshake_conns(&Arc::new(client_cfg), &Arc::new(server_cfg), &name);
    let client_secrets = client
        .dangerous_extract_secrets()
        .expect("client secret extraction");
    let server_secrets = server
        .dangerous_extract_secrets()
        .expect("server secret extraction");
    let (tx_seq, tx) = client_secrets.tx;
    let (rx_seq, rx) = server_secrets.rx;
    assert_eq!(tx_seq, 0, "fresh connection starts at sequence 0");
    assert_eq!(rx_seq, 0, "fresh connection starts at sequence 0");
    let (tx_key, tx_iv) = split_secrets(tx);
    let (rx_key, rx_iv) = split_secrets(rx);

    (
        suite.aead_alg.encrypter(tx_key, tx_iv),
        suite.aead_alg.decrypter(rx_key, rx_iv),
    )
}

/// CCM 路径：`extract_keys` 恒 Err，用固定测试密钥构造同一形态。
fn crypters_fixed_key(
    suite: &'static Tls13CipherSuite,
    key: [u8; 16],
    iv: Iv,
) -> (Box<dyn RecordEncrypter>, Box<dyn RecordDecrypter>) {
    (
        suite.aead_alg.encrypter(AeadKey::from(key), iv.clone()),
        suite.aead_alg.decrypter(AeadKey::from(key), iv),
    )
}

fn bench_one(
    c: &mut Criterion,
    label: &str,
    mut enc: Box<dyn RecordEncrypter>,
    mut dec: Box<dyn RecordDecrypter>,
) {
    let mut group = c.benchmark_group("record-layer");
    for size in SIZES {
        group.throughput(Throughput::Bytes(size as u64));
        let plain = pattern(0x5a, size);

        // 先产生一条完整 wire record，供 open 侧反复解密。
        let mut wire = Vec::new();
        enc.encrypt(
            Record::new(
                ContentType::ApplicationData,
                EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
                OutboundPlain::Single(&plain),
            ),
            0,
            &mut wire,
        )
        .expect("warmup encrypt");
        let body = wire[5..].to_vec();

        group.bench_with_input(
            BenchmarkId::new(format!("{label}-seal"), size),
            &size,
            |b, _| {
                let mut out = Vec::with_capacity(wire.len());
                b.iter(|| {
                    out.clear();
                    enc.encrypt(
                        Record::new(
                            ContentType::ApplicationData,
                            EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
                            OutboundPlain::Single(&plain),
                        ),
                        0,
                        &mut out,
                    )
                    .expect("encrypt");
                    let _ = std::hint::black_box(&out);
                });
            },
        );

        group.bench_with_input(
            BenchmarkId::new(format!("{label}-open"), size),
            &size,
            |b, _| {
                let mut buf = body.clone();
                b.iter(|| {
                    buf.copy_from_slice(&body);
                    let record = Record::new(
                        ContentType::ApplicationData,
                        EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
                        InboundOpaque(&mut buf),
                    );
                    let plain = dec.decrypt(record, 0).expect("decrypt");
                    let _ = std::hint::black_box(plain);
                });
            },
        );
    }
    group.finish();
}

fn bench_records(c: &mut Criterion) {
    let gcm128 = ferritls_rustls::cipher::tls13_aes_128_gcm_sha256();
    let (enc, dec) = crypters_from_handshake(gcm128);
    bench_one(c, "gcm128", enc, dec);

    let chacha = ferritls_rustls::cipher::tls13_chacha20_poly1305_sha256();
    let (enc, dec) = crypters_from_handshake(chacha);
    bench_one(c, "chacha20", enc, dec);

    // CCM 的 traffic secret 无公开变体：固定测试密钥。
    let ccm = ferritls_rustls::cipher::tls13_aes_128_ccm_sha256();
    let (enc, dec) = crypters_fixed_key(ccm, [0x01u8; 16], Iv::from([0x42u8; 12]));
    bench_one(c, "ccm", enc, dec);

    let ccm8 = ferritls_rustls::cipher::tls13_aes_128_ccm_8_sha256();
    let (enc, dec) = crypters_fixed_key(ccm8, [0x01u8; 16], Iv::from([0x42u8; 12]));
    bench_one(c, "ccm8", enc, dec);
}

criterion_group!(benches, bench_records);
criterion_main!(benches);
