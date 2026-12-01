//! SM2 曲线/ECDH/签名/密钥装载向量测试（M9.3，`sm` feature）。
//!
//! 来源与核对（docs/VECTOR-PROVENANCE.md）：
//! - **官方锚**：GB/T 32918.2-2016 附录 A.2 示例 1（示例曲线，
//!   RFC 8998 §3.2.1 允许测试用例使用其他参数集）——独立 Python
//!   参照（tools/gen_sm2_vectors.py）逐字节复现全部中间值，与
//!   gmbz.org.cn 官方 PDF 核对（2026-11-30）；本文件的
//!   `sm2_official_anchor_transcription` 以内联 PDF 值守护转录。
//! - **curveSM2 参数**：RFC 8998 §3.2.1 与 GB/T 32918.5-2017 双重
//!   逐字节核对（内联于 `sm2_curve_params_match_official`）。
//! - **派生向量** `tests/vectors/sm/sm2_vectors.json`：k·G/ECDH 经
//!   第三方 `ecdsa` 库独立核对（OpenSSL 3.5 SM2 密钥类型无普通
//!   ECDH derive）；签名经自编译 OpenSSL 3.5.5 双向交叉
//!   （`pkeyutl -rawin -digest sm3 -pkeyopt distid`，错误 ID 必须
//!   失败）；空 ID 一例仅参照链覆盖（CLI distid 不接受空值）。

#![cfg(feature = "sm")]

mod common;

use common::{assert_hex, hex, to_hex};
use ferritls_core::Error;
use ferritls_core::der::{self, ParsedPrivateKey};
use ferritls_core::ecdh::sm2 as ecdh;
use ferritls_core::sign::sm2::{ID_DEFAULT, ID_TLS13, SigningKey, VerifyKey};

fn load() -> serde_json::Value {
    let data = include_str!("vectors/sm/sm2_vectors.json");
    serde_json::from_str(data).unwrap_or_else(|e| panic!("parse sm2_vectors.json: {e}"))
}

fn scalar(v: &serde_json::Value) -> [u8; 32] {
    hex(v.as_str().unwrap()).try_into().unwrap()
}

fn sec1_point(p: &serde_json::Value) -> Vec<u8> {
    let mut out = vec![0x04];
    out.extend_from_slice(&hex(p["x"].as_str().unwrap()));
    out.extend_from_slice(&hex(p["y"].as_str().unwrap()));
    out
}

/// 官方锚转录守护：内联值 2026-11-30 与 GB/T 32918.2-2016 附录 A.2
/// 示例 1 原文逐字节核对；JSON 由参照复现同一组值（参照锚定链）。
#[test]
fn sm2_official_anchor_transcription() {
    let doc = load();
    let a = &doc["official_anchor"];
    assert_hex(
        &hex(a["za"].as_str().unwrap()),
        "f4a38489e32b45b6f876e3ac2168ca392362dc8f23459c1d1146fc3dbfb7bc9a",
        "official ZA",
    );
    assert_hex(
        &hex(a["r"].as_str().unwrap()),
        "40f1ec59f793d9f49e09dcef49130d4194f79fb1eed2caa55bacdb49c4e755d1",
        "official r",
    );
    assert_hex(
        &hex(a["s"].as_str().unwrap()),
        "6fc6dac32c5d5cf10c77dfb20f7c2eb667a457872fb09ec56327a67ec7deebe7",
        "official s",
    );
    assert_hex(
        &hex(a["e"].as_str().unwrap()),
        "b524f552cd82b8b028476e005c377fb19a87e6fc682d48bb5d42e3d9b9effe76",
        "official e",
    );
    assert_eq!(a["id"].as_str().unwrap(), to_hex(b"ALICE123@YAHOO.COM"));
    assert_eq!(a["message"].as_str().unwrap(), to_hex(b"message digest"));
}

/// curveSM2 参数内联守护（RFC 8998 §3.2.1 + GB/T 32918.5 双重核对）。
#[test]
fn sm2_curve_params_match_official() {
    let doc = load();
    let c = &doc["curve"];
    assert_hex(
        &hex(c["p"].as_str().unwrap()),
        "fffffffeffffffffffffffffffffffffffffffff00000000ffffffffffffffff",
        "p",
    );
    assert_hex(
        &hex(c["a"].as_str().unwrap()),
        "fffffffeffffffffffffffffffffffffffffffff00000000fffffffffffffffc",
        "a",
    );
    assert_hex(
        &hex(c["b"].as_str().unwrap()),
        "28e9fa9e9d9f5e344d5a9e4bcf6509a7f39789f515ab8f92ddbcbd414d940e93",
        "b",
    );
    assert_hex(
        &hex(c["n"].as_str().unwrap()),
        "fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54123",
        "n",
    );
    assert_hex(
        &hex(c["gx"].as_str().unwrap()),
        "32c4ae2c1f1981195f9904466a39c9948fe30bbff2660be1715a4589334c74c7",
        "Gx",
    );
    assert_hex(
        &hex(c["gy"].as_str().unwrap()),
        "bc3736a2f4f6779c59bdcee36b692153d0a9877cc62a474002df32e52139f0a0",
        "Gy",
    );
    // 实现侧一致性：1·G = G（from_seed 经 mod n 归约，k=1 无损）。
    let one = ecdh::SecretKey::from_seed({
        let mut b = [0u8; 32];
        b[31] = 1;
        b
    });
    assert_hex(
        &one.public_key().unwrap(),
        &format!(
            "04{}{}",
            c["gx"].as_str().unwrap(),
            c["gy"].as_str().unwrap()
        ),
        "1·G = G",
    );
}

/// k·G 锚（派生向量，第三方 ecdsa 库交叉）。
#[test]
fn sm2_mul_base_anchors() {
    let doc = load();
    for case in doc["mul_base"].as_array().unwrap() {
        let k = scalar(&case["k"]);
        let sk = ecdh::SecretKey::from_seed(k);
        let pk = sk.public_key().unwrap();
        let mut expect = vec![0x04];
        expect.extend_from_slice(&hex(case["x"].as_str().unwrap()));
        expect.extend_from_slice(&hex(case["y"].as_str().unwrap()));
        assert_eq!(pk.to_vec(), expect, "k·G (k={})", case["k"]);
    }
}

/// ECDH 共享秘密（派生向量，ecdsa 库交叉；对称性双向）。
#[test]
fn sm2_ecdh_vectors() {
    let doc = load();
    for case in doc["ecdh"].as_array().unwrap() {
        let a = ecdh::SecretKey::from_seed(scalar(&case["dA"]));
        let b = ecdh::SecretKey::from_seed(scalar(&case["dB"]));
        let pa = sec1_point(&case["PA"]);
        let pb = sec1_point(&case["PB"]);
        assert_eq!(a.public_key().unwrap().to_vec(), pa, "PA = dA·G");
        assert_eq!(b.public_key().unwrap().to_vec(), pb, "PB = dB·G");
        let shared = hex(case["shared"].as_str().unwrap());
        assert_eq!(a.diffie_hellman(&pb).unwrap().as_bytes(), shared, "dA·PB");
        assert_eq!(b.diffie_hellman(&pa).unwrap().as_bytes(), shared, "dB·PA");
    }
}

/// ECDH 对端公钥错误矩阵：一切失败 Err 不 panic。
#[test]
fn sm2_ecdh_peer_key_error_matrix() {
    let doc = load();
    let case = &doc["ecdh"][0];
    let sk = ecdh::SecretKey::from_seed(scalar(&case["dA"]));
    let good = sec1_point(&case["PB"]);
    // 长度错。
    assert!(sk.diffie_hellman(&good[..64]).is_err());
    assert!(sk.diffie_hellman(&[]).is_err());
    let mut long = good.clone();
    long.push(0);
    assert!(sk.diffie_hellman(&long).is_err());
    // 压缩/混合前缀拒绝（只接受 0x04）。
    for prefix in [0x02u8, 0x03, 0x06, 0x07, 0x00] {
        let mut bad = good.clone();
        bad[0] = prefix;
        assert!(sk.diffie_hellman(&bad).is_err(), "prefix {prefix:#x}");
    }
    // 离曲线：y 翻一位。
    let mut off = good.clone();
    off[64] ^= 1;
    assert!(sk.diffie_hellman(&off).is_err());
    // x ≥ p（非规范坐标）。
    let mut big_x = good.clone();
    big_x[1..33].fill(0xff);
    assert!(sk.diffie_hellman(&big_x).is_err());
    // (0,0) 不在曲线上（b ≠ 0）。
    let mut zero = vec![0x04];
    zero.extend_from_slice(&[0u8; 64]);
    assert!(sk.diffie_hellman(&zero).is_err());
}

/// 确定性签名向量（固定 d,k；sign_with_k_for_test 逐字节 + 验证 + 随机 k
/// 签名往返）。
#[test]
fn sm2_sign_deterministic_vectors() {
    let doc = load();
    for (idx, case) in doc["sign"].as_array().unwrap().iter().enumerate() {
        let d = scalar(&case["d"]);
        let k = scalar(&case["k"]);
        let id = hex(case["id"].as_str().unwrap());
        let msg = hex(case["message"].as_str().unwrap());
        let sk = SigningKey::from_scalar(&d).unwrap();
        let sig = sk.sign_with_k_for_test(&id, &msg, &k).unwrap();
        assert_hex(
            &sig,
            case["sig_der"].as_str().unwrap(),
            &format!("case {idx} sig"),
        );
        // 公钥与向量一致。
        assert_hex(
            &sk.public_key_sec1().unwrap(),
            &to_hex(&sec1_point(&case["public"])),
            &format!("case {idx} public"),
        );
        let vk = VerifyKey::from_sec1_point(&sec1_point(&case["public"])).unwrap();
        vk.verify(&id, &msg, &sig).unwrap();
        // 随机 k 签名 → 验证往返（双 ID 各一次）。
        for rid in [ID_DEFAULT, ID_TLS13] {
            let rsig = sk.sign(rid, &msg).unwrap();
            vk.verify(rid, &msg, &rsig).unwrap();
        }
    }
}

/// 双 ID 语义：错误 ID 验证必须失败（RFC 8998 §3.2.1）。
#[test]
fn sm2_dual_id_semantics() {
    let doc = load();
    let case = &doc["sign"][0]; // ID_DEFAULT 签名
    let id = hex(case["id"].as_str().unwrap());
    let msg = hex(case["message"].as_str().unwrap());
    let sig = hex(case["sig_der"].as_str().unwrap());
    let vk = VerifyKey::from_sec1_point(&sec1_point(&case["public"])).unwrap();
    vk.verify(&id, &msg, &sig).unwrap();
    assert_eq!(
        vk.verify(ID_TLS13, &msg, &sig),
        Err(Error::VerificationFailed),
        "wrong ID must fail"
    );
    assert_eq!(
        vk.verify(b"", &msg, &sig),
        Err(Error::VerificationFailed),
        "empty ID must fail"
    );
    // 篡改消息必须失败。
    let mut bad_msg = msg.clone();
    bad_msg.push(0x00);
    assert!(vk.verify(&id, &bad_msg, &sig).is_err());
}

/// 验证对抗矩阵：r/s 边界、畸形 DER、错误公钥——全部 Err 不 panic。
#[test]
fn sm2_verify_adversarial() {
    let doc = load();
    let case = &doc["sign"][0];
    let id = hex(case["id"].as_str().unwrap());
    let msg = hex(case["message"].as_str().unwrap());
    let sig = hex(case["sig_der"].as_str().unwrap());
    let vk = VerifyKey::from_sec1_point(&sec1_point(&case["public"])).unwrap();
    let n = hex(doc["curve"]["n"].as_str().unwrap());
    let r = hex(case["r"].as_str().unwrap());
    let s = hex(case["s"].as_str().unwrap());

    let der_sig = |r: &[u8], s: &[u8]| -> Vec<u8> {
        // 与 encode_der_sig 同形态（最小正整数编码）。
        let enc = |v: &[u8]| -> Vec<u8> {
            let mut m = v;
            while m.len() > 1 && m[0] == 0 {
                m = &m[1..];
            }
            let mut c = Vec::new();
            if m[0] & 0x80 != 0 {
                c.push(0x00);
            }
            c.extend_from_slice(m);
            let mut out = vec![0x02, c.len() as u8];
            out.extend_from_slice(&c);
            out
        };
        let body = [enc(r), enc(s)].concat();
        let mut out = vec![0x30, body.len() as u8];
        out.extend_from_slice(&body);
        out
    };

    let zero = [0u8; 32];
    let mut n_plus_1 = n.clone();
    for b in n_plus_1.iter_mut().rev() {
        let (v, c) = b.overflowing_add(1);
        *b = v;
        if !c {
            break;
        }
    }
    // r/s = 0 / n / n+1 拒绝。
    for bad in [&zero[..], &n[..], &n_plus_1[..]] {
        assert!(vk.verify(&id, &msg, &der_sig(bad, &s)).is_err(), "bad r");
        assert!(vk.verify(&id, &msg, &der_sig(&r, bad)).is_err(), "bad s");
    }
    // r/s 互换拒绝。
    assert!(vk.verify(&id, &msg, &der_sig(&s, &r)).is_err());
    // 负数 INTEGER（首字节高位 1 无前导零）。
    let mut neg = der_sig(&r, &s);
    let rpos = 4; // SEQUENCE 头 2 + INTEGER 头 2
    neg[rpos] |= 0x80;
    assert!(vk.verify(&id, &msg, &neg).is_err());
    // 非最短编码（多余前导零）。
    let mut padded = vec![0x30, (sig.len() - 2 + 1) as u8];
    padded.extend_from_slice(&sig[2..4]); // r INTEGER 头
    padded.push(0x00); // 多余前导零（r 首字节 < 0x80 时非法）
    padded.extend_from_slice(&sig[4..]);
    // 修正 r 长度字节
    padded[3] += 1;
    assert!(vk.verify(&id, &msg, &padded).is_err());
    // 尾随字节 / 截断 / 空。
    let mut trailing = sig.clone();
    trailing.push(0x00);
    assert!(vk.verify(&id, &msg, &trailing).is_err());
    for cut in [0, 1, 2, 5, sig.len() - 1] {
        assert!(vk.verify(&id, &msg, &sig[..cut]).is_err(), "cut {cut}");
    }
    // 错误公钥（另一案例的公钥）。
    let other = &doc["sign"][2];
    let vk2 = VerifyKey::from_sec1_point(&sec1_point(&other["public"])).unwrap();
    assert!(vk2.verify(&id, &msg, &sig).is_err());
    // 公钥构造错误矩阵。
    let good = sec1_point(&case["public"]);
    assert!(VerifyKey::from_sec1_point(&good[..64]).is_err());
    let mut off = good.clone();
    off[64] ^= 1;
    assert!(VerifyKey::from_sec1_point(&off).is_err());
    let mut compressed = good.clone();
    compressed[0] = 0x02;
    assert!(VerifyKey::from_sec1_point(&compressed).is_err());
}

/// 私钥装载范围校验：d ∈ [1, n−2]（GB/T 32918.2 §6.1）。
#[test]
fn sm2_key_loading_range() {
    let doc = load();
    let n = hex(doc["curve"]["n"].as_str().unwrap());
    let mut n_minus_1 = n.clone();
    for b in n_minus_1.iter_mut().rev() {
        let (v, br) = b.overflowing_sub(1);
        *b = v;
        if !br {
            break;
        }
    }
    let mut n_minus_2 = n_minus_1.clone();
    for b in n_minus_2.iter_mut().rev() {
        let (v, br) = b.overflowing_sub(1);
        *b = v;
        if !br {
            break;
        }
    }
    let mut n_plus_1 = n.clone();
    for b in n_plus_1.iter_mut().rev() {
        let (v, c) = b.overflowing_add(1);
        *b = v;
        if !c {
            break;
        }
    }
    // 拒绝：0 / n−1 / n / n+1 / 全 0xff。
    for bad in [
        vec![0u8; 32],
        n_minus_1.clone(),
        n.clone(),
        n_plus_1,
        vec![0xffu8; 32],
    ] {
        let arr: [u8; 32] = bad.try_into().unwrap();
        assert_eq!(
            SigningKey::from_scalar(&arr).err(),
            Some(Error::InvalidInput),
            "d={}",
            to_hex(&arr)
        );
    }
    // 接受：1 / n−2。
    let mut one = [0u8; 32];
    one[31] = 1;
    SigningKey::from_scalar(&one).unwrap();
    SigningKey::from_scalar(&n_minus_2.try_into().unwrap()).unwrap();
    // generate → sign/verify 往返。
    let sk = SigningKey::generate().unwrap();
    let pk = sk.public_key_sec1().unwrap();
    let vk = VerifyKey::from_sec1_point(&pk).unwrap();
    let sig = sk.sign(ID_TLS13, b"generate roundtrip").unwrap();
    vk.verify(ID_TLS13, b"generate roundtrip", &sig).unwrap();
}

/// PKCS#8 装载（与 P-256 同构）：解析 → Sm2 变体 → 签名复现。
#[test]
fn sm2_pkcs8_loading() {
    let doc = load();
    for (idx, case) in doc["sign"].as_array().unwrap().iter().enumerate() {
        let pk8 = hex(case["pk8_der"].as_str().unwrap());
        match der::parse_pkcs8_private_key(&pk8) {
            Ok(ParsedPrivateKey::Sm2 {
                scalar: d_bytes,
                public_sec1,
            }) => {
                assert_hex(
                    &d_bytes,
                    case["d"].as_str().unwrap(),
                    &format!("case {idx} d"),
                );
                assert_eq!(
                    public_sec1.unwrap(),
                    sec1_point(&case["public"]),
                    "case {idx} embedded public"
                );
                let sk = SigningKey::from_scalar(&d_bytes).unwrap();
                let id = hex(case["id"].as_str().unwrap());
                let msg = hex(case["message"].as_str().unwrap());
                let k = scalar(&case["k"]);
                let sig = sk.sign_with_k_for_test(&id, &msg, &k).unwrap();
                assert_hex(&sig, case["sig_der"].as_str().unwrap(), "pkcs8 → sign");
            }
            other => panic!("case {idx}: expected Sm2, got {other:?}"),
        }
        // SPKI 与内嵌公钥一致（M9.4 webpki 透传形态）。
        let spki = hex(case["spki_der"].as_str().unwrap());
        let (body, rest) = der::sequence(&spki).unwrap();
        assert!(rest.is_empty());
        let (_alg, rest) = der::sequence(body).unwrap();
        let (bits, rest) = der::bit_string(rest).unwrap();
        assert!(rest.is_empty());
        assert_eq!(bits, sec1_point(&case["public"]));
    }
}

/// PKCS#8 畸形矩阵：一切失败 Err 不 panic（SM2 分支与 P-256 共用
/// SEC1 解析，逐形态守护）。
#[test]
fn sm2_pkcs8_malformed_matrix() {
    let doc = load();
    let pk8 = hex(doc["sign"][0]["pk8_der"].as_str().unwrap());
    // 截断（逐长度）。
    for cut in [0, 1, 2, 10, 30, pk8.len() - 1] {
        assert!(
            der::parse_pkcs8_private_key(&pk8[..cut]).is_err(),
            "cut {cut}"
        );
    }
    // 尾随字节。
    let mut trailing = pk8.clone();
    trailing.push(0x00);
    assert!(der::parse_pkcs8_private_key(&trailing).is_err());
    // 版本错（PKCS#8 version=1；外层可能是长形式长度，按模式定位）。
    let mut bad_ver = pk8.clone();
    let vp = bad_ver
        .windows(3)
        .position(|w| w == [0x02, 0x01, 0x00])
        .unwrap();
    bad_ver[vp + 2] = 1;
    assert!(der::parse_pkcs8_private_key(&bad_ver).is_err());
    // 曲线 OID 换成未知值。
    let mut bad_oid = pk8.clone();
    let pos = bad_oid
        .windows(8)
        .position(|w| w == hex("2a811ccf5501822d"))
        .unwrap();
    bad_oid[pos] = 0x2b;
    assert!(der::parse_pkcs8_private_key(&bad_oid).is_err());
    // 标量长度错（SEC1 privateKey OCTET STRING 31 字节）：重建内层。
    // 直接改外层 OCTET STRING 内容长度会破坏结构——用截断内层模拟：
    // 找到内层 SEC1 的 privateKey OCTET STRING（04 20）并改长度为 0x1f，
    // 同时删一字节保持外层长度一致太复杂——改用独立构造的畸形样本。
    let mut short_scalar = pk8.clone();
    let p = short_scalar
        .windows(2)
        .rposition(|w| w == [0x04, 0x20])
        .unwrap();
    short_scalar[p + 1] = 0x1f;
    // 外层长度相应减 1（两处：SEC1 SEQUENCE 与 PKCS#8 OCTET STRING）。
    // 简化：仅改长度不改内容 → 解析必 Err（长度/内容不一致）。
    assert!(der::parse_pkcs8_private_key(&short_scalar).is_err());
    // 随机 garbage 不 panic。
    let mut st = 0x243f6a8885a308d3u64;
    for _ in 0..256 {
        let mut b = Vec::new();
        for _ in 0..64 {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            b.push(st as u8);
        }
        let _ = der::parse_pkcs8_private_key(&b);
    }
}

/// sign_with_k_for_test 的 k 范围校验与 ID 长度边界（ENTL 16 比特）。
#[test]
fn sm2_nonce_and_id_bounds() {
    let doc = load();
    let case = &doc["sign"][0];
    let d = scalar(&case["d"]);
    let sk = SigningKey::from_scalar(&d).unwrap();
    let n = hex(doc["curve"]["n"].as_str().unwrap());
    let msg = b"bounds";
    // k = 0 / n / n+1 拒绝。
    let mut n_plus_1 = n.clone();
    for b in n_plus_1.iter_mut().rev() {
        let (v, c) = b.overflowing_add(1);
        *b = v;
        if !c {
            break;
        }
    }
    for bad in [vec![0u8; 32], n.clone(), n_plus_1] {
        assert_eq!(
            sk.sign_with_k_for_test(ID_DEFAULT, msg, &bad.try_into().unwrap()),
            Err(Error::InvalidInput),
            "bad k"
        );
    }
    // ID 长度：8191 字节合法（ENTL=0xFFF8），8192 拒绝。
    let id_max = vec![0x41u8; 8191];
    let sig = sk.sign(&id_max, msg).unwrap();
    let vk = VerifyKey::from_sec1_point(&sk.public_key_sec1().unwrap()).unwrap();
    vk.verify(&id_max, msg, &sig).unwrap();
    let id_over = vec![0x41u8; 8192];
    assert_eq!(sk.sign(&id_over, msg), Err(Error::InvalidInput));
    assert_eq!(vk.verify(&id_over, msg, &sig), Err(Error::InvalidInput));
}

/// 零种子/模 n 为零的 ECDH 私钥必须显式拒绝，不能输出 0x04||0…0。
#[test]
fn sm2_zero_scalar_public_key_rejected() {
    for seed in [[0u8; 32], {
        // d = n 经 mod n 归约为 0（n 的 BE 字节）。
        let mut n = [0u8; 32];
        n.copy_from_slice(&hex(
            "fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54123",
        ));
        n
    }] {
        let sk = ecdh::SecretKey::from_seed(seed);
        assert_eq!(sk.public_key(), Err(Error::InvalidInput));
    }
}
