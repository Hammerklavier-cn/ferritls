//! SM4 / SM4-GCM / SM4-CCM 向量测试（M9.2，`sm` feature）。
//!
//! 来源与核对（docs/VECTOR-PROVENANCE.md）：
//! - 官方 KAT：GB/T 32907-2016 附录 A.1（单块）/A.2（10⁶ 次迭代），
//!   2026-11-27 与 gmbz.org.cn 官方 PDF 原文逐字节核对（全部 32 轮
//!   密钥锚在 src/sm4.rs 单元测试）；RFC 8998 附录 A.1/A.2
//!   （SM4-GCM/SM4-CCM）与 RFC 原文逐字节核对。
//! - 派生向量 `tests/vectors/sm/sm4_vectors.json`：SM4-ECB 64 块经
//!   自编译 OpenSSL 3.5.5 交叉；AEAD 40 组由独立 Python 参照生成，
//!   参照先对 RFC 8998 官方向量锚定（tools/gen_sm4_vectors.py，
//!   同 ccm.rs M=16 链路）。

#![cfg(feature = "sm")]

mod common;

use common::{assert_hex, hex};
use ferritls_core::ccm::Sm4Ccm;
use ferritls_core::gcm::Sm4Gcm;
use ferritls_core::sm4::Sm4;

fn load() -> serde_json::Value {
    let data = include_str!("vectors/sm/sm4_vectors.json");
    serde_json::from_str(data).unwrap_or_else(|e| panic!("parse sm4_vectors.json: {e}"))
}

/// GB/T 32907-2016 附录 A.1 官方单块示例（key = plaintext）。
#[test]
fn sm4_official_gbt32907_single_block() {
    let key = hex("0123456789abcdeffedcba9876543210");
    let sm4 = Sm4::new(&key.clone().try_into().unwrap());
    let mut block: [u8; 16] = key.clone().try_into().unwrap();
    sm4.encrypt_block(&mut block);
    assert_hex(&block, "681edf34d206965e86b3e94f536e4246", "GB/T 32907 A.1");
    sm4.decrypt_block(&mut block);
    assert_eq!(block.to_vec(), key, "decrypt roundtrip");
}

/// GB/T 32907-2016 附录 A.2：固定密钥下对同一明文加密 10⁶ 次。
#[test]
fn sm4_official_gbt32907_million_iterations() {
    let key: [u8; 16] = hex("0123456789abcdeffedcba9876543210").try_into().unwrap();
    let sm4 = Sm4::new(&key);
    let mut block = key;
    for _ in 0..1_000_000 {
        sm4.encrypt_block(&mut block);
    }
    assert_hex(
        &block,
        "595298c7c6fd271f0402f804c33d3f66",
        "GB/T 32907 A.2 (10^6 iterations)",
    );
}

/// SM4-ECB 派生向量（独立参照 + 自编译 OpenSSL 交叉，64 块）。
#[test]
fn sm4_ecb_cross_checked_vectors() {
    let doc = load();
    for case in doc["ecb"].as_array().unwrap() {
        let key: [u8; 16] = hex(case["key"].as_str().unwrap()).try_into().unwrap();
        let mut block: [u8; 16] = hex(case["pt"].as_str().unwrap()).try_into().unwrap();
        let sm4 = Sm4::new(&key);
        sm4.encrypt_block(&mut block);
        assert_hex(&block, case["ct"].as_str().unwrap(), "SM4-ECB cross");
        // 解密方向独立走一遍（同向量反向；避免只测加密路径）。
        sm4.decrypt_block(&mut block);
        assert_hex(
            &block,
            case["pt"].as_str().unwrap(),
            "SM4-ECB decrypt cross",
        );
    }
}

/// RFC 8998 附录 A.1 官方 SM4-GCM 向量：seal 逐字节 + open 往返。
#[test]
fn sm4_gcm_rfc8998_official() {
    let doc = load();
    let v = &doc["official"]["rfc8998"];
    let key: [u8; 16] = hex(doc["official"]["key"].as_str().unwrap())
        .try_into()
        .unwrap();
    let nonce: [u8; 12] = hex(v["nonce"].as_str().unwrap()).try_into().unwrap();
    let pt = hex(v["pt"].as_str().unwrap());
    let aad = hex(v["aad"].as_str().unwrap());

    let gcm = Sm4Gcm::new(&key);
    let sealed = gcm.seal(&nonce, &aad, &pt);
    let mut expected = hex(v["gcm_ct"].as_str().unwrap());
    expected.extend_from_slice(&hex(v["gcm_tag"].as_str().unwrap()));
    assert_eq!(sealed, expected, "RFC 8998 A.1 seal");
    assert_eq!(
        gcm.open(&nonce, &aad, &sealed).unwrap(),
        pt,
        "RFC 8998 A.1 open"
    );
}

/// RFC 8998 附录 A.2 官方 SM4-CCM 向量：seal 逐字节 + open 往返。
#[test]
fn sm4_ccm_rfc8998_official() {
    let doc = load();
    let v = &doc["official"]["rfc8998"];
    let key: [u8; 16] = hex(doc["official"]["key"].as_str().unwrap())
        .try_into()
        .unwrap();
    let nonce: [u8; 12] = hex(v["nonce"].as_str().unwrap()).try_into().unwrap();
    let pt = hex(v["pt"].as_str().unwrap());
    let aad = hex(v["aad"].as_str().unwrap());

    let ccm = Sm4Ccm::new(&key);
    let sealed = ccm.seal(&nonce, &aad, &pt).unwrap();
    let mut expected = hex(v["ccm_ct"].as_str().unwrap());
    expected.extend_from_slice(&hex(v["ccm_tag"].as_str().unwrap()));
    assert_eq!(sealed, expected, "RFC 8998 A.2 seal");
    assert_eq!(
        ccm.open(&nonce, &aad, &sealed).unwrap(),
        pt,
        "RFC 8998 A.2 open"
    );
}

/// 派生 AEAD 向量（40 组：空/部分块/整块/长明文 × 空/短/长 AAD，
/// 覆盖 GHASH 逐位与瞬态表两条路径）：GCM/CCM seal 逐字节 + open 往返。
#[test]
fn sm4_aead_derived_vectors() {
    let doc = load();
    for (idx, case) in doc["aead"].as_array().unwrap().iter().enumerate() {
        let key: [u8; 16] = hex(case["key"].as_str().unwrap()).try_into().unwrap();
        let nonce: [u8; 12] = hex(case["nonce"].as_str().unwrap()).try_into().unwrap();
        let pt = hex(case["pt"].as_str().unwrap());
        let aad = hex(case["aad"].as_str().unwrap());

        let gcm = Sm4Gcm::new(&key);
        let mut gcm_expected = hex(case["gcm_ct"].as_str().unwrap());
        gcm_expected.extend_from_slice(&hex(case["gcm_tag"].as_str().unwrap()));
        assert_eq!(
            gcm.seal(&nonce, &aad, &pt),
            gcm_expected,
            "case {idx} GCM seal"
        );
        assert_eq!(
            gcm.open(&nonce, &aad, &gcm_expected).unwrap(),
            pt,
            "case {idx} GCM open"
        );

        let ccm = Sm4Ccm::new(&key);
        let mut ccm_expected = hex(case["ccm_ct"].as_str().unwrap());
        ccm_expected.extend_from_slice(&hex(case["ccm_tag"].as_str().unwrap()));
        assert_eq!(
            ccm.seal(&nonce, &aad, &pt).unwrap(),
            ccm_expected,
            "case {idx} CCM seal"
        );
        assert_eq!(
            ccm.open(&nonce, &aad, &ccm_expected).unwrap(),
            pt,
            "case {idx} CCM open"
        );
    }
}

/// 就地 API == Vec API（P3 形态等价性）+ 失败 open 零化。
#[test]
fn sm4_aead_in_place_equivalence_and_zeroization() {
    let key = [0x42u8; 16];
    let nonce = [0x11u8; 12];
    let pt: Vec<u8> = (0..100u8).collect();
    let aad = b"in-place equivalence aad";

    // GCM
    let gcm = Sm4Gcm::new(&key);
    let sealed = gcm.seal(&nonce, aad, &pt);
    let mut buf = pt.clone();
    let tag = gcm.seal_in_place(&nonce, aad, &mut buf);
    assert_eq!(buf, sealed[..pt.len()]);
    assert_eq!(tag.to_vec(), sealed[pt.len()..]);
    gcm.open_in_place(&nonce, aad, &mut buf, &tag).unwrap();
    assert_eq!(buf, pt);
    // 篡改标签 → 失败且缓冲零化。
    let mut bad_tag = tag;
    bad_tag[0] ^= 1;
    let mut buf = sealed[..pt.len()].to_vec();
    assert!(gcm.open_in_place(&nonce, aad, &mut buf, &bad_tag).is_err());
    assert!(buf.iter().all(|&b| b == 0), "GCM failed open must zeroize");

    // CCM
    let ccm = Sm4Ccm::new(&key);
    let sealed = ccm.seal(&nonce, aad, &pt).unwrap();
    let mut buf = pt.clone();
    let mut tag = [0u8; 16];
    ccm.seal_in_place(&nonce, aad, &mut buf, &mut tag).unwrap();
    assert_eq!(buf, sealed[..pt.len()]);
    assert_eq!(tag.to_vec(), sealed[pt.len()..]);
    ccm.open_in_place(&nonce, aad, &mut buf, &tag).unwrap();
    assert_eq!(buf, pt);
    let mut bad_tag = tag;
    bad_tag[15] ^= 1;
    let mut buf = sealed[..pt.len()].to_vec();
    assert!(ccm.open_in_place(&nonce, aad, &mut buf, &bad_tag).is_err());
    assert!(buf.iter().all(|&b| b == 0), "CCM failed open must zeroize");
}

/// 篡改/短输入/错误标签长度统一拒绝（不得 panic）。
#[test]
fn sm4_aead_tamper_and_short_input() {
    let key = [0x07u8; 16];
    let nonce = [0x22u8; 12];
    let gcm = Sm4Gcm::new(&key);
    let ccm = Sm4Ccm::new(&key);
    let pt = b"tamper matrix payload, longer than one block";

    let gsealed = gcm.seal(&nonce, b"aad", pt);
    let csealed = ccm.seal(&nonce, b"aad", pt).unwrap();

    for i in [0usize, 20, gsealed.len() - 1] {
        let mut bad = gsealed.clone();
        bad[i] ^= 1;
        assert!(gcm.open(&nonce, b"aad", &bad).is_err(), "GCM flip {i}");
        let mut bad = csealed.clone();
        bad[i] ^= 1;
        assert!(ccm.open(&nonce, b"aad", &bad).is_err(), "CCM flip {i}");
    }
    // AAD 篡改同样失败。
    assert!(gcm.open(&nonce, b"other", &gsealed).is_err());
    assert!(ccm.open(&nonce, b"other", &csealed).is_err());
    // 短输入（< 标签长）统一 VerificationFailed。
    for len in [0usize, 1, 15] {
        assert!(gcm.open(&nonce, b"aad", &gsealed[..len]).is_err());
        assert!(ccm.open(&nonce, b"aad", &csealed[..len]).is_err());
    }
    // CCM 错误标签长度。
    let mut buf = csealed[..pt.len()].to_vec();
    assert!(
        ccm.open_in_place(&nonce, b"aad", &mut buf, &csealed[pt.len()..pt.len() + 8])
            .is_err()
    );
    // GCM 错误标签长度。
    let mut buf = gsealed[..pt.len()].to_vec();
    assert!(
        gcm.open_in_place(&nonce, b"aad", &mut buf, &gsealed[pt.len()..pt.len() + 8])
            .is_err()
    );
}

/// CCM 长度域拒绝（L=3：明文 < 2^24、AAD < 2^16−2^8）；
/// seal 侧 InvalidInput、open 侧 VerificationFailed，先于任何运算。
#[test]
fn sm4_ccm_length_domain_rejections() {
    let ccm = Sm4Ccm::new(&[0x07u8; 16]);
    let nonce = [0x33u8; 12];
    let big = vec![0u8; 1 << 24];
    assert_eq!(
        ccm.seal(&nonce, b"", &big),
        Err(ferritls_core::Error::InvalidInput)
    );
    let big_aad = vec![0u8; 0xff00];
    assert_eq!(
        ccm.seal(&nonce, &big_aad, b"pt"),
        Err(ferritls_core::Error::InvalidInput)
    );
    // open 侧同样拒绝超长 AAD（与 seal 对称；先于任何 SM4 运算）。
    let mut empty = [];
    assert_eq!(
        ccm.open_in_place(&nonce, &big_aad, &mut empty, &[0u8; 16]),
        Err(ferritls_core::Error::VerificationFailed)
    );
    // open 侧：密文超长度域 → VerificationFailed（不 panic）。
    let mut big_ct = vec![0u8; (1 << 24) + 16];
    assert!(
        ccm.open_in_place(&nonce, b"", &mut big_ct[..1 << 24], &[0u8; 16])
            .is_err()
    );
    // tag_out 长度非 16 → InvalidInput。
    let mut buf = [0u8; 16];
    let mut short_tag = [0u8; 8];
    assert_eq!(
        ccm.seal_in_place(&nonce, b"", &mut buf, &mut short_tag),
        Err(ferritls_core::Error::InvalidInput)
    );
}

/// 公开实例保持 UnwindSafe/RefUnwindSafe（同 ccm.rs 的 semver 防线；
/// SM4 类型软件直通、无 Box<dyn>，auto trait 自动成立——钉住防回归）。
#[test]
fn sm4_public_types_keep_unwind_safety() {
    fn assert_unwind_safe<T: std::panic::UnwindSafe + std::panic::RefUnwindSafe>() {}
    assert_unwind_safe::<Sm4>();
    assert_unwind_safe::<Sm4Gcm>();
    assert_unwind_safe::<Sm4Ccm>();
}
