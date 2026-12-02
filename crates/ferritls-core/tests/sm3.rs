//! SM3 / HMAC-SM3 / HKDF-SM3 向量测试（M9.1，`sm` feature）。
//!
//! 来源与核对（docs/VECTOR-PROVENANCE.md）：
//! - 官方 KAT：GB/T 32905-2016 附录 A.1/A.2（"abc"、"abcd"×16），
//!   2026-11-27 与 gmbz.org.cn 官方 PDF 原文逐字节核对（IV/T 常量/
//!   P0/P1/扩展式/异或链值更新同页核对）。
//! - 派生向量（填充边界/长消息/百万字节 'a'/蒙特卡洛/HMAC/HKDF）：
//!   `tests/vectors/sm/sm3_vectors.json`，由独立 Python 参照
//!   （tools/gen_sm3_vectors.py）生成，全部经自编译 OpenSSL 3.5.5
//!   交叉核对（docs/SM.md §5.1）。蒙特卡洛无官方 SM3 MCT——结构仿
//!   SHAVS §4.3 滚动三摘要链，100 检查点 × 100 迭代（规模自定）。
//! - HMAC-SM3 输入形态取 RFC 4231（含 131 B 超块长密钥），HKDF-SM3
//!   取 RFC 5869 TC1–3 形态；期望值非官方文档值，由参照链生成。

#![cfg(feature = "sm")]

mod common;

use common::{assert_hex, hex};
use ferritls_core::hkdf::{expand_sm3, extract_sm3};
use ferritls_core::hmac::HmacSm3;
use ferritls_core::sm3::Sm3;

fn load() -> serde_json::Value {
    let data = include_str!("vectors/sm/sm3_vectors.json");
    serde_json::from_str(data).unwrap_or_else(|e| panic!("parse sm3_vectors.json: {e}"))
}

/// 确定性模式字节（与生成脚本一致）：byte(i) = (13i + 7) mod 256。
fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| ((13 * i + 7) % 256) as u8).collect()
}

/// GB/T 32905-2016 附录 A.1/A.2 官方示例（与原文逐字节核对）。
#[test]
fn sm3_official_gbt32905() {
    assert_hex(
        &Sm3::one_shot(b"abc"),
        "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0",
        "GB/T 32905 A.1 (abc)",
    );
    assert_hex(
        &Sm3::one_shot(&b"abcd".repeat(16)),
        "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732",
        "GB/T 32905 A.2 (abcd x16)",
    );
}

/// 空串摘要（参照链 + OpenSSL 核对；非官方文档示例值）。
#[test]
fn sm3_empty_string() {
    assert_hex(
        &Sm3::one_shot(b""),
        "1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b",
        "SM3(empty)",
    );
}

/// 流式 == 一次性（多种分块形态，覆盖缓冲拼接/整块/尾部路径）。
#[test]
fn sm3_streaming_consistency() {
    let data: Vec<u8> = (0u8..200).collect();
    let expected = Sm3::one_shot(&data);
    for chunk_size in [1usize, 7, 63, 64, 65, 199] {
        let mut h = Sm3::new();
        for chunk in data.chunks(chunk_size) {
            h.update(chunk);
        }
        assert_eq!(h.finalize(), expected, "chunks({chunk_size})");
    }
}

/// 填充边界：SM3 块 64 / 长度域 56 的全部转折点（向量文件含消息）。
#[test]
fn sm3_boundary_lengths() {
    let doc = load();
    for case in doc["boundary"].as_array().unwrap() {
        let msg = hex(case["msg"].as_str().unwrap());
        let n = case["len"].as_u64().unwrap() as usize;
        assert_eq!(msg.len(), n);
        assert_hex(
            &Sm3::one_shot(&msg),
            case["digest"].as_str().unwrap(),
            &format!("SM3 boundary len {n}"),
        );
    }
}

/// 长消息（模式字节由测试重构，摘要来自参照链 + OpenSSL）。
#[test]
fn sm3_long_messages() {
    let doc = load();
    for case in doc["long_msg"].as_array().unwrap() {
        let n = case["len"].as_u64().unwrap() as usize;
        assert_hex(
            &Sm3::one_shot(&pattern(n)),
            case["digest"].as_str().unwrap(),
            &format!("SM3 long len {n}"),
        );
    }
}

/// 百万字节 'a'（FIPS 180-4 风格长消息锚，参照链 + OpenSSL）。
#[test]
fn sm3_million_a() {
    let doc = load();
    let million = vec![b'a'; 1_000_000];
    assert_hex(
        &Sm3::one_shot(&million),
        doc["million_a_digest"].as_str().unwrap(),
        "SM3(million a)",
    );
}

/// 蒙特卡洛：SHAVS §4.3 滚动三摘要链 MD_i = SM3(MD_{i-3}‖MD_{i-2}‖MD_{i-1})，
/// 100 检查点 × 100 迭代，从固定种子完整复算并逐检查点比对。
#[test]
fn sm3_monte_carlo() {
    let doc = load();
    let seed = hex(doc["monte"]["seed"].as_str().unwrap());
    let mut md = [seed.clone(), seed.clone(), seed];
    for (cp, expected) in doc["monte"]["checkpoints"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        for _ in 0..100 {
            let input = [md[0].clone(), md[1].clone(), md[2].clone()].concat();
            let next = Sm3::one_shot(&input).to_vec();
            md = [md[1].clone(), md[2].clone(), next];
        }
        assert_hex(
            &md[2],
            expected.as_str().unwrap(),
            &format!("MCT checkpoint {cp}"),
        );
    }
}

/// HMAC-SM3 向量（RFC 4231 输入形态 + 密钥边界；参照链 + OpenSSL）。
/// 每例：一次性 == 期望、流式 == 一次性、verify 通过、篡改失败。
#[test]
fn hmac_sm3_vectors() {
    let doc = load();
    for case in doc["hmac_sm3"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let key = hex(case["key"].as_str().unwrap());
        let data = hex(case["data"].as_str().unwrap());
        let tag = hex(case["tag"].as_str().unwrap());

        assert_hex(
            &HmacSm3::one_shot(&key, &data),
            case["tag"].as_str().unwrap(),
            name,
        );

        let mut m = HmacSm3::new(&key);
        m.update(&data);
        assert_eq!(m.finalize().to_vec(), tag, "{name}: streaming == one_shot");

        let mut m = HmacSm3::new(&key);
        m.update(&data);
        assert!(m.verify(&tag).is_ok(), "{name}: verify");

        let mut bad = tag.clone();
        bad[0] ^= 1;
        let mut m = HmacSm3::new(&key);
        m.update(&data);
        assert_eq!(
            m.verify(&bad),
            Err(ferritls_core::Error::VerificationFailed),
            "{name}: tamper"
        );
    }
}

/// HMAC-SM3 密钥长度边界矩阵（RFC 2104 三种密钥形态）+ 超块长密钥
/// 先哈希性质（同 tests/hmac.rs 的 SHA-2 矩阵形态）。
#[test]
fn hmac_sm3_key_length_boundaries() {
    let data = b"boundary matrix payload";
    let block = HmacSm3::BLOCK_LEN;
    assert_eq!(block, 64);
    for key_len in [0usize, block - 1, block, block + 1] {
        let key = vec![0xaau8; key_len];
        let tag = HmacSm3::one_shot(&key, data);
        assert_eq!(
            HmacSm3::one_shot(&key, data),
            tag,
            "deterministic {key_len}"
        );

        let mut m = HmacSm3::new(&key);
        m.update(data);
        assert_eq!(m.finalize(), tag, "streaming {key_len}");

        let mut m = HmacSm3::new(&key);
        m.update(data);
        assert!(m.verify(&tag).is_ok(), "verify {key_len}");

        let mut flipped = tag;
        flipped[0] ^= 0x01;
        let mut m = HmacSm3::new(&key);
        m.update(data);
        assert!(m.verify(&flipped).is_err(), "tamper {key_len}");
    }

    // 超块长密钥必须先哈希再填充（RFC 2104）。
    let long_key = vec![0xaau8; block + 1];
    let hashed = Sm3::one_shot(&long_key);
    assert_eq!(
        HmacSm3::one_shot(&long_key, b"data"),
        HmacSm3::one_shot(&hashed, b"data"),
        "key longer than block must be hashed first"
    );
}

/// HKDF-SM3 向量（RFC 5869 TC1–3 输入形态；参照链 + OpenSSL kdf）。
#[test]
fn hkdf_sm3_vectors() {
    let doc = load();
    for case in doc["hkdf_sm3"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let ikm = hex(case["ikm"].as_str().unwrap());
        let salt = hex(case["salt"].as_str().unwrap());
        let info = hex(case["info"].as_str().unwrap());
        let len = case["len"].as_u64().unwrap() as usize;

        let prk = extract_sm3(&salt, &ikm);
        assert_hex(&prk, case["prk"].as_str().unwrap(), &format!("{name} PRK"));

        let mut okm = vec![0u8; len];
        expand_sm3(&prk, &info, &mut okm).unwrap();
        assert_hex(&okm, case["okm"].as_str().unwrap(), &format!("{name} OKM"));
    }
}

/// HKDF-Expand 前缀性质（RFC 5869 §2.3 构造推论，同 tests/hkdf.rs）。
#[test]
fn hkdf_sm3_prefix_property() {
    let prk = extract_sm3(&hex("000102030405060708090a0b0c"), &[0x0bu8; 22]);
    let info = hex("f0f1f2f3f4f5f6f7f8f9");
    let mut long = vec![0u8; 255 * 32];
    expand_sm3(&prk, &info, &mut long).expect("255 blocks within limit");
    for l1 in [1usize, 31, 32, 33, 64, 1000, 255 * 32 - 1] {
        let mut short = vec![0u8; l1];
        expand_sm3(&prk, &info, &mut short).unwrap();
        assert_eq!(short, long[..l1], "OKM({l1}) prefix");
    }
}

/// HKDF-SM3 拒绝面：短 PRK（< HashLen）与超 255×HashLen 的 OKM。
#[test]
fn hkdf_sm3_rejections() {
    let short_prk = [0x07u8; 31];
    let mut okm = [0u8; 32];
    assert_eq!(
        expand_sm3(&short_prk, b"info", &mut okm),
        Err(ferritls_core::Error::InvalidInput)
    );
    let prk = [0x07u8; 32];
    let mut too_long = vec![0u8; 255 * 32 + 1];
    assert_eq!(
        expand_sm3(&prk, b"info", &mut too_long),
        Err(ferritls_core::Error::InvalidInput)
    );
}
