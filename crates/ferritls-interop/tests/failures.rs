//! 失败路径互操作：握手完成后向线路注入畸形 TLS 记录，钉扎记录层
//! 解密面的「失败即断连」契约。
//!
//! 动机：适配层三个 `RecordDecrypter`（GCM/ChaCha/CCM，cipher.rs）的
//! 短记录守卫（`payload.len() < tag + 1 → DecryptError`）此前零端到端
//! 覆盖——decrypter 单测绕过了 rustls deframer → decrypter → fatal
//! alert 的全链路。这里以裸 TCP 字节注入两类记录：
//! - 短记录：声明长度低于 tag+1 下界，命中守卫分支；
//! - 合法长度垃圾密文：绕过守卫，命中 AEAD 标签校验失败分支。
//!
//! 两侧断言：接收侧本地以 `DecryptError` 终结并向对端发 fatal alert；
//! 注入侧读回的 wire alert 为 `bad_record_mac`（RFC 8446 对记录解密
//! 失败的惯例告警）。任一情形连接必须终结于错误，绝不静默接受或挂死。

mod common;

use std::io::{Read, Write};

use rustls::Error;
use rustls::error::AlertDescription;

/// 组装一条裸 TLS 记录：外层 TLSPlaintext（type = application_data +
/// legacy version 0x0303 + 16 位长度），payload 原样作为「密文」字节。
fn opaque_record(payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x17, 0x03, 0x03];
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// 确定性伪随机密文形态字节（pattern 风格，非秘密）：合法长度但
/// AEAD 标签必然校验失败。
fn garbage(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i.wrapping_mul(31).wrapping_add(7)) as u8)
        .collect()
}

/// 完成一次正常握手，随后向线路注入 `record` 裸字节，断言两侧都以
/// 错误收场（服务端本地 `DecryptError`；客户端收到 `bad_record_mac`
/// fatal alert）。
fn inject_and_expect_decrypt_error(suite: &'static rustls::Tls13CipherSuite, record: &[u8]) {
    let provider = common::ferritls_pinned(suite, ferritls_rustls::kx::X25519_GROUP);
    let server_cfg = common::server_config(provider.clone()).expect("server config");
    let client_cfg = common::client_config(provider);

    let (mut server, mut client) =
        common::establish_pair(server_cfg, client_cfg).expect("baseline handshake");

    // 注入畸形记录（绕过 rustls 直接写原始字节）。
    client
        .raw_stream()
        .write_all(record)
        .expect("inject raw record");
    client.raw_stream().flush().expect("flush injected record");

    // 接收侧：解密失败 → 本地 DecryptError + 对外 fatal alert。
    let mut buf = [0u8; 64];
    let server_err = match server.read(&mut buf) {
        Ok(0) => panic!("server closed without surfacing DecryptError"),
        Ok(_) => panic!("server accepted a malformed record"),
        Err(e) => common::unpack_tls_error(e),
    };
    assert_eq!(
        server_err,
        Error::DecryptError,
        "malformed record must surface DecryptError on the receiving side"
    );

    // 注入侧：读回服务端的 fatal alert。
    let client_err = match client.read(&mut buf) {
        Ok(0) => panic!("client saw EOF instead of a fatal alert"),
        Ok(_) => panic!("client accepted plaintext from a failed connection"),
        Err(e) => common::unpack_tls_error(e),
    };
    assert_eq!(
        client_err,
        Error::AlertReceived(AlertDescription::BadRecordMac),
        "wire alert for TLS 1.3 decrypt failure must be bad_record_mac"
    );
}

/// TLS 1.2 版本：套件是 `Tls12CipherSuite`，provider 需要清空 TLS 1.3
/// 列表；解密失败同样映射为 bad_record_mac。
#[cfg(feature = "tls12")]
fn inject_and_expect_decrypt_error_tls12(suite: &'static rustls::Tls12CipherSuite, record: &[u8]) {
    let provider = common::ferritls_pinned_tls12(suite, ferritls_rustls::kx::X25519_GROUP);
    let server_cfg = common::server_config(provider.clone()).expect("server config");
    let client_cfg = common::client_config(provider);

    let (mut server, mut client) =
        common::establish_pair(server_cfg, client_cfg).expect("baseline handshake");

    client
        .raw_stream()
        .write_all(record)
        .expect("inject raw record");
    client.raw_stream().flush().expect("flush injected record");

    let mut buf = [0u8; 64];
    let server_err = match server.read(&mut buf) {
        Ok(0) => panic!("server closed without surfacing DecryptError"),
        Ok(_) => panic!("server accepted a malformed record"),
        Err(e) => common::unpack_tls_error(e),
    };
    assert_eq!(
        server_err,
        Error::DecryptError,
        "malformed TLS 1.2 record must surface DecryptError on the receiving side"
    );

    let client_err = match client.read(&mut buf) {
        Ok(0) => panic!("client saw EOF instead of a fatal alert"),
        Ok(_) => panic!("client accepted plaintext from a failed connection"),
        Err(e) => common::unpack_tls_error(e),
    };
    assert_eq!(
        client_err,
        Error::AlertReceived(AlertDescription::BadRecordMac),
        "wire alert for TLS 1.2 decrypt failure must be bad_record_mac"
    );
}

// ---------- GCM（RecordDecrypter：短记录守卫 + 标签校验） ----------

/// 5 字节 payload < tag(16)+1：命中 GCM 短记录守卫。
#[test]
fn gcm128_short_record_below_tag_bound_fails() {
    inject_and_expect_decrypt_error(
        ferritls_rustls::cipher::tls13_aes_128_gcm_sha256(),
        &opaque_record(&[0xa5; 5]),
    );
}

/// 合法长度（200 B）垃圾密文：绕过守卫，GCM 标签校验失败。
#[test]
fn gcm128_garbage_ciphertext_fails() {
    inject_and_expect_decrypt_error(
        ferritls_rustls::cipher::tls13_aes_128_gcm_sha256(),
        &opaque_record(&garbage(200)),
    );
}

// ---------- ChaCha20-Poly1305 ----------

/// 5 字节 payload < tag(16)+1：命中 ChaCha 短记录守卫。
#[test]
fn chacha_short_record_below_tag_bound_fails() {
    inject_and_expect_decrypt_error(
        ferritls_rustls::cipher::tls13_chacha20_poly1305_sha256(),
        &opaque_record(&[0xa5; 5]),
    );
}

/// 合法长度（200 B）垃圾密文：Poly1305 标签校验失败。
#[test]
fn chacha_garbage_ciphertext_fails() {
    inject_and_expect_decrypt_error(
        ferritls_rustls::cipher::tls13_chacha20_poly1305_sha256(),
        &opaque_record(&garbage(200)),
    );
}

// ---------- CCM（M=16 / M=8 两档） ----------

/// 5 字节 payload < M(16)+1：命中 CCM 短记录守卫。
#[test]
fn ccm_short_record_below_tag_bound_fails() {
    inject_and_expect_decrypt_error(
        ferritls_rustls::cipher::tls13_aes_128_ccm_sha256(),
        &opaque_record(&[0xa5; 5]),
    );
}

/// 合法长度（200 B）垃圾密文：CCM 标签校验失败（M=16）。
#[test]
fn ccm_garbage_ciphertext_fails() {
    inject_and_expect_decrypt_error(
        ferritls_rustls::cipher::tls13_aes_128_ccm_sha256(),
        &opaque_record(&garbage(200)),
    );
}

/// 5 字节 payload < M(8)+1：CCM_8 档的短记录守卫（M=8 下界与
/// GCM/ChaCha 的 17 不同，守卫是按 M 参数化的同一分支）。
#[test]
fn ccm8_short_record_below_tag_bound_fails() {
    inject_and_expect_decrypt_error(
        ferritls_rustls::cipher::tls13_aes_128_ccm_8_sha256(),
        &opaque_record(&[0xa5; 5]),
    );
}

/// 合法长度（200 B）垃圾密文：CCM 标签校验失败（M=8）。
#[test]
fn ccm8_garbage_ciphertext_fails() {
    inject_and_expect_decrypt_error(
        ferritls_rustls::cipher::tls13_aes_128_ccm_8_sha256(),
        &opaque_record(&garbage(200)),
    );
}

// ---------- TLS 1.2（EivDecrypter / ChaChaDecrypter） ----------
//
// TLS 1.2 的 GCM/CCM 短记录下界是 explicit nonce(8) + tag(16/8)，
// ChaCha 是 tag(16)；与 TLS 1.3 的 CcmDecrypter 守卫参数不同。rustls
// 对两代协议的解密失败都映射为 bad_record_mac；若实测有差异，按实际
// 变体修正断言（不要放宽）。
#[cfg(feature = "tls12")]
mod tls12 {
    use super::*;

    #[test]
    fn gcm128_short_record_below_tag_bound_fails() {
        inject_and_expect_decrypt_error_tls12(
            ferritls_rustls::tls12::tls12_ecdhe_ecdsa_with_aes_128_gcm_sha256(),
            &opaque_record(&[0xa5; 5]),
        );
    }

    #[test]
    fn gcm128_garbage_ciphertext_fails() {
        inject_and_expect_decrypt_error_tls12(
            ferritls_rustls::tls12::tls12_ecdhe_ecdsa_with_aes_128_gcm_sha256(),
            &opaque_record(&garbage(200)),
        );
    }

    #[test]
    fn ccm128_m16_short_record_below_tag_bound_fails() {
        inject_and_expect_decrypt_error_tls12(
            ferritls_rustls::tls12::tls12_ecdhe_ecdsa_with_aes_128_ccm(),
            &opaque_record(&[0xa5; 5]),
        );
    }

    #[test]
    fn ccm128_m16_garbage_ciphertext_fails() {
        inject_and_expect_decrypt_error_tls12(
            ferritls_rustls::tls12::tls12_ecdhe_ecdsa_with_aes_128_ccm(),
            &opaque_record(&garbage(200)),
        );
    }

    #[test]
    fn ccm128_m8_short_record_below_tag_bound_fails() {
        inject_and_expect_decrypt_error_tls12(
            ferritls_rustls::tls12::tls12_ecdhe_ecdsa_with_aes_128_ccm_8(),
            &opaque_record(&[0xa5; 5]),
        );
    }

    #[test]
    fn ccm128_m8_garbage_ciphertext_fails() {
        inject_and_expect_decrypt_error_tls12(
            ferritls_rustls::tls12::tls12_ecdhe_ecdsa_with_aes_128_ccm_8(),
            &opaque_record(&garbage(200)),
        );
    }

    #[test]
    fn chacha_short_record_below_tag_bound_fails() {
        inject_and_expect_decrypt_error_tls12(
            ferritls_rustls::tls12::tls12_ecdhe_ecdsa_with_chacha20_poly1305_sha256(),
            &opaque_record(&[0xa5; 5]),
        );
    }

    #[test]
    fn chacha_garbage_ciphertext_fails() {
        inject_and_expect_decrypt_error_tls12(
            ferritls_rustls::tls12::tls12_ecdhe_ecdsa_with_chacha20_poly1305_sha256(),
            &opaque_record(&garbage(200)),
        );
    }
}
