//! ChaCha20-Poly1305 向量测试（M2）。
//!
//! 来源：RFC 8439 §2.8.2。向量为人工录入——启用前必须与 RFC 原文核对。

mod common;

use common::{assert_hex, hex};
use ferritls_core::chacha20poly1305::ChaCha20Poly1305;

#[test]
fn chacha20poly1305_rfc8439_2_8_2() {
    let key = hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    let nonce = hex("070000004041424344454647");
    let aad = hex("50515253c0c1c2c3c4c5c6c7");
    let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you \
only one tip for the future, sunscreen would be it.";

    let expect_ct_and_tag = hex("d31a8d34648e60db7b86afbc53ef7ec2\
         a4aded51296e08fea9e2b5a736ee62d6\
         3dbea45e8ca9671282fafb69da92728b\
         1a71de0a9e060b2905d6a5b67ecd3b36\
         92ddbd7f2d778b8c9803aee328091b58\
         fab324e4fad675945585808b4831d7bc\
         3ff4def08e4b7a9de576d26586cec64b\
         6116\
         1ae10b594f09e26a7e902ecbd0600691");

    let aead = ChaCha20Poly1305::new(key.as_slice().try_into().unwrap());
    let out = aead.seal(nonce.as_slice().try_into().unwrap(), &aad, plaintext);
    assert_hex(
        &out,
        &common::to_hex(&expect_ct_and_tag),
        "RFC 8439 §2.8.2 CT||tag",
    );

    let rt = aead
        .open(nonce.as_slice().try_into().unwrap(), &aad, &out)
        .expect("round-trip");
    assert_eq!(rt.as_slice(), plaintext.as_slice());

    // 篡改密文首字节必须失败。
    let mut bad = out.clone();
    bad[0] ^= 1;
    assert_eq!(
        aead.open(nonce.as_slice().try_into().unwrap(), &aad, &bad),
        Err(ferritls_core::Error::VerificationFailed)
    );
}

/// open() 鲁棒性（对齐 tests/aes_gcm.rs 的同名负用例，补齐本 AEAD
/// 缺失的负面路径）：密文+标签总长不足 16 字节（0/1/15）统一返回
/// `VerificationFailed`——标签域不足即视为认证失败，绝不 panic、
/// 绝不越界读。
#[test]
fn chacha20poly1305_rejects_short_ciphertext_and_tag() {
    let key = hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    let nonce = hex("070000004041424344454647");
    let aead = ChaCha20Poly1305::new(key.as_slice().try_into().unwrap());

    for n in [0usize, 1, 15] {
        assert_eq!(
            aead.open(nonce.as_slice().try_into().unwrap(), b"", &vec![0u8; n]),
            Err(ferritls_core::Error::VerificationFailed),
            "ct_and_tag len {n} must fail"
        );
    }
}

/// 就地 API（记录层热路径）：与 Vec API 逐字节一致 + 往返 + 失败
/// 路径统一错误 + 标签长度错误归一。边界长度全覆盖。
#[test]
fn chacha20poly1305_in_place_api() {
    let key = [0x04u8; 32];
    let nonce = [0x42u8; 12];
    let aad = b"tls record aad";
    let aead = ChaCha20Poly1305::new(&key);
    for len in [
        0usize, 1, 15, 16, 17, 63, 64, 65, 255, 256, 257, 1350, 16384,
    ] {
        let pt: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
        let sealed = aead.seal(&nonce, aad, &pt);

        let mut buf = pt.clone();
        let tag = aead.seal_in_place(&nonce, aad, &mut buf);
        assert_eq!(buf, sealed[..len], "ct len={len}");
        assert_eq!(tag.as_slice(), &sealed[len..], "tag len={len}");
        aead.open_in_place(&nonce, aad, &mut buf, &tag)
            .expect("in-place open");
        assert_eq!(buf, pt, "roundtrip len={len}");

        // 交叉：Vec seal 产物经就地 open。
        let mut buf2 = sealed[..len].to_vec();
        aead.open_in_place(&nonce, aad, &mut buf2, &sealed[len..])
            .expect("cross open");
        assert_eq!(buf2, pt);

        // 篡改标签：统一错误；先验后出——buf 保持密文原样。
        let mut bad_tag = tag;
        bad_tag[0] ^= 1;
        let mut buf3 = sealed[..len].to_vec();
        assert_eq!(
            aead.open_in_place(&nonce, aad, &mut buf3, &bad_tag),
            Err(ferritls_core::Error::VerificationFailed),
            "tampered tag len={len}"
        );
        assert_eq!(
            buf3,
            sealed[..len],
            "failed open leaves ciphertext len={len}"
        );
        assert!(
            aead.open_in_place(&nonce, aad, &mut buf3, &tag[..15])
                .is_err(),
            "short tag len={len}"
        );
    }
}
