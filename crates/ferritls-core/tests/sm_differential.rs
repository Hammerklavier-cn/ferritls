//! M9 国密实现的社区参照差分测试（`sm` feature）。
//!
//! 目标不是再抄一遍官方向量，而是用**独立代码基**交叉验证本实现的
//! 每一条秘密/公开路径，覆盖官方 KAT 难以枚举的随机长度、分块、
//! 密钥与签名形态：
//!
//! - **RustCrypto**（`sm3` 0.5 / `sm4` 0.6 / `sm2` 0.14）：SM3 摘要与
//!   流式分块、SM4 单块加解密、SM2 公钥/ECDH/签名验证与生成。
//!   `sm2` 的 `example@rustcrypto.org` 固定向量由其仓库提供（OpenSSL
//!   生成），在此作为独立锚点。
//! - **gmcrypto-core** 1.21：SM3/HMAC-SM3/HKDF-SM3、SM4-GCM/CCM
//!   （RustCrypto 无 SM4 AEAD）与 SM2 验证。其 GCM/CCM KAT 分别经
//!   gmssl 3.1.1 与 OpenSSL 3.x EVP 生成（来源见该 crate 的
//!   `tests/sm4_gcm_kat.rs` / `tests/sm4_ccm_kat.rs`），本文件把其中
//!   与本实现参数面（nonce 12 / tag 16）重合的固定向量内联为编译期
//!   锚点。
//!
//! 差分测试只依赖 `sm` feature；dev-dependencies 不进入发布依赖或
//! FIPS 边界（AGENTS.md §2 规则 2）。

#![cfg(feature = "sm")]

mod common;

use common::{hex, to_hex};
use ferritls_core::ccm::Sm4Ccm;
use ferritls_core::ecdh::sm2 as ecdh;
use ferritls_core::gcm::Sm4Gcm;
use ferritls_core::hkdf::{expand_sm3, extract_sm3};
use ferritls_core::hmac::HmacSm3;
use ferritls_core::sign::sm2::{ID_DEFAULT, ID_TLS13, SigningKey, VerifyKey};
use ferritls_core::sm3::Sm3;
use ferritls_core::sm4::Sm4;
use sm2::dsa::signature::{Signer as _, Verifier as _};

/// 确定性 xorshift64*（测试数据生成，不用于任何安全目的）。
struct TestRng(u64);

impl TestRng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let word = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        self.fill(&mut out);
        out
    }
}

fn sm3_rustcrypto(data: &[u8]) -> [u8; 32] {
    use sm3::digest::Digest as _;
    let out = sm3::Sm3::digest(data);
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&out);
    digest
}

fn sm4_rustcrypto_encrypt(key: &[u8; 16], block: &mut [u8; 16]) {
    use sm4::cipher::{BlockCipherEncrypt, KeyInit};
    let cipher = sm4::Sm4::new(&(*key).into());
    let mut b = (*block).into();
    cipher.encrypt_block(&mut b);
    block.copy_from_slice(&b);
}

fn sm4_rustcrypto_decrypt(key: &[u8; 16], block: &mut [u8; 16]) {
    use sm4::cipher::{BlockCipherDecrypt, KeyInit};
    let cipher = sm4::Sm4::new(&(*key).into());
    let mut b = (*block).into();
    cipher.decrypt_block(&mut b);
    block.copy_from_slice(&b);
}

/// SM3：随机长度（含填充边界两侧）、流式分块与两个独立实现逐字节一致。
#[test]
fn sm3_differential_random_lengths_and_chunking() {
    let mut rng = TestRng::new(0x534d_3300_0000_0001);
    let mut lengths: Vec<usize> = (0..=130).collect();
    lengths.extend([
        191, 192, 193, 255, 256, 257, 511, 512, 513, 1023, 1024, 1025, 4095, 4096, 4097, 65_536,
    ]);
    for len in lengths {
        let data = rng.bytes(len);
        let ours = Sm3::one_shot(&data);
        assert_eq!(ours, sm3_rustcrypto(&data), "RustCrypto SM3 len {len}");
        assert_eq!(
            ours,
            gmcrypto_core::sm3::hash(&data),
            "gmcrypto-core SM3 len {len}"
        );

        for chunk in [1usize, 3, 7, 63, 64, 65, 127, 128, 129] {
            let mut h = Sm3::new();
            for part in data.chunks(chunk) {
                h.update(part);
            }
            assert_eq!(h.finalize(), ours, "streaming SM3 len {len} chunk {chunk}");
        }
        // 空 update 不得改变状态（流式 API 的常见调用形态）。
        let mut h = Sm3::new();
        h.update(&[]);
        h.update(&data);
        h.update(&[]);
        assert_eq!(h.finalize(), ours, "empty update len {len}");
    }
}

/// HMAC-SM3：RFC 2104 三种密钥形态 × 随机消息，与 gmcrypto-core 一致。
#[test]
fn hmac_sm3_differential_key_and_message_matrix() {
    let mut rng = TestRng::new(0x534d_3300_0000_0002);
    for key_len in [0usize, 1, 8, 20, 31, 32, 63, 64, 65, 127, 128, 131, 200] {
        let key = rng.bytes(key_len);
        for msg_len in [0usize, 1, 31, 32, 63, 64, 65, 127, 128, 1000] {
            let msg = rng.bytes(msg_len);
            let ours = HmacSm3::one_shot(&key, &msg);
            assert_eq!(
                ours,
                gmcrypto_core::hmac::hmac_sm3(&key, &msg),
                "HMAC-SM3 key {key_len} msg {msg_len}"
            );
            for chunk in [1usize, 16, 64, 65] {
                let mut m = HmacSm3::new(&key);
                for part in msg.chunks(chunk) {
                    m.update(part);
                }
                assert_eq!(
                    m.finalize(),
                    ours,
                    "streaming HMAC key {key_len} msg {msg_len} chunk {chunk}"
                );
            }
        }
    }
}

/// HKDF-SM3：随机 salt/IKM/info 与输出长度（含 255×HashLen 上限）。
#[test]
fn hkdf_sm3_differential_extract_expand() {
    let mut rng = TestRng::new(0x534d_3300_0000_0003);
    for salt_len in [0usize, 1, 32, 64, 100] {
        let salt = rng.bytes(salt_len);
        for ikm_len in [0usize, 1, 16, 32, 100, 500] {
            let ikm = rng.bytes(ikm_len);
            let ours_prk = extract_sm3(&salt, &ikm);
            assert_eq!(
                ours_prk,
                gmcrypto_core::kdf::hkdf_sm3_extract(&salt, &ikm),
                "HKDF-SM3 extract salt {salt_len} ikm {ikm_len}"
            );
            for info_len in [0usize, 1, 10, 100] {
                let info = rng.bytes(info_len);
                for okm_len in [1usize, 31, 32, 33, 64, 255, 256, 8160] {
                    let mut ours = vec![0u8; okm_len];
                    expand_sm3(&ours_prk, &info, &mut ours).unwrap();
                    let mut theirs = vec![0u8; okm_len];
                    gmcrypto_core::kdf::hkdf_sm3_expand(&ours_prk, &info, &mut theirs)
                        .expect("output length within RFC 5869 limit");
                    assert_eq!(
                        ours, theirs,
                        "HKDF-SM3 expand salt {salt_len} ikm {ikm_len} info {info_len} okm {okm_len}"
                    );
                }
            }
        }
    }
}

/// SM4 单块：随机密钥/明文双向一致（含 RustCrypto 解我们的密文与反向）。
#[test]
fn sm4_block_differential_against_rustcrypto() {
    let mut rng = TestRng::new(0x534d_3400_0000_0001);
    for case in 0..512 {
        let mut key = [0u8; 16];
        let mut block = [0u8; 16];
        rng.fill(&mut key);
        rng.fill(&mut block);
        let ours = Sm4::new(&key);

        let mut ours_ct = block;
        ours.encrypt_block(&mut ours_ct);
        let mut reference_ct = block;
        sm4_rustcrypto_encrypt(&key, &mut reference_ct);
        assert_eq!(ours_ct, reference_ct, "SM4 encrypt case {case}");

        let mut ours_pt = ours_ct;
        ours.decrypt_block(&mut ours_pt);
        assert_eq!(ours_pt, block, "SM4 decrypt roundtrip case {case}");

        let mut reference_pt = ours_ct;
        sm4_rustcrypto_decrypt(&key, &mut reference_pt);
        assert_eq!(
            reference_pt, block,
            "RustCrypto decrypts our ciphertext case {case}"
        );

        let mut rustcrypto_pt = reference_ct;
        ours.decrypt_block(&mut rustcrypto_pt);
        assert_eq!(
            rustcrypto_pt, block,
            "we decrypt RustCrypto ciphertext case {case}"
        );
    }
}

fn aead_length_pairs() -> Vec<(usize, usize)> {
    let mut pairs = Vec::new();
    for pt in [
        0usize, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 1024,
    ] {
        for aad in [0usize, 1, 15, 16, 17, 31, 32, 33, 100] {
            pairs.push((pt, aad));
        }
    }
    pairs
}

/// SM4-GCM：随机密钥/nonce × 长度矩阵，与 gmcrypto-core 逐字节一致，
/// 并验证双向 open 与篡改拒绝。
#[test]
fn sm4_gcm_differential_against_gmcrypto() {
    let mut rng = TestRng::new(0x534d_3400_0000_0002);
    for (idx, (pt_len, aad_len)) in aead_length_pairs().into_iter().enumerate() {
        let mut key = [0u8; 16];
        let mut nonce = [0u8; 12];
        rng.fill(&mut key);
        rng.fill(&mut nonce);
        let pt = rng.bytes(pt_len);
        let aad = rng.bytes(aad_len);

        let ours = Sm4Gcm::new(&key);
        let ours_sealed = ours.seal(&nonce, &aad, &pt);
        let (reference_ct, reference_tag) =
            gmcrypto_core::sm4::mode_gcm::encrypt(&key, &nonce, &aad, &pt)
                .expect("GCM input below counter ceiling");
        let mut expected = reference_ct.clone();
        expected.extend_from_slice(&reference_tag);
        assert_eq!(
            ours_sealed, expected,
            "SM4-GCM seal case {idx} pt {pt_len} aad {aad_len}"
        );

        // 双向 open：我们解参照密文，参照解我们的密文。
        assert_eq!(
            ours.open(&nonce, &aad, &expected).unwrap(),
            pt,
            "open reference GCM case {idx}"
        );
        let our_tag: &[u8; 16] = ours_sealed[pt_len..].try_into().unwrap();
        assert_eq!(
            gmcrypto_core::sm4::mode_gcm::decrypt(
                &key,
                &nonce,
                &aad,
                &ours_sealed[..pt_len],
                our_tag,
            )
            .unwrap(),
            pt,
            "reference opens our GCM case {idx}"
        );

        // 标签/密文/AAD 篡改必须失败（两个实现一致）。
        let mut bad_tag = reference_tag;
        bad_tag[idx % 16] ^= 1;
        assert!(
            gmcrypto_core::sm4::mode_gcm::decrypt(&key, &nonce, &aad, &reference_ct, &bad_tag)
                .is_none(),
            "reference accepts bad tag case {idx}"
        );
        let mut bad_sealed = ours_sealed.clone();
        let pos = (idx * 7) % bad_sealed.len();
        bad_sealed[pos] ^= 1;
        assert!(ours.open(&nonce, &aad, &bad_sealed).is_err());
    }
}

/// SM4-CCM：随机密钥/nonce × 长度矩阵，与 gmcrypto-core 逐字节一致；
/// 二者均为 nonce 12 / tag 16（RFC 8998 参数面）。
#[test]
fn sm4_ccm_differential_against_gmcrypto() {
    let mut rng = TestRng::new(0x534d_3400_0000_0003);
    for (idx, (pt_len, aad_len)) in aead_length_pairs().into_iter().enumerate() {
        let mut key = [0u8; 16];
        let mut nonce = [0u8; 12];
        rng.fill(&mut key);
        rng.fill(&mut nonce);
        let pt = rng.bytes(pt_len);
        let aad = rng.bytes(aad_len);

        let ours = Sm4Ccm::new(&key);
        let ours_sealed = ours.seal(&nonce, &aad, &pt).unwrap();
        let reference_sealed = gmcrypto_core::sm4::mode_ccm::encrypt(&key, &nonce, &aad, &pt, 16)
            .expect("CCM parameters are in range");
        assert_eq!(
            ours_sealed, reference_sealed,
            "SM4-CCM seal case {idx} pt {pt_len} aad {aad_len}"
        );

        assert_eq!(
            ours.open(&nonce, &aad, &reference_sealed).unwrap(),
            pt,
            "open reference CCM case {idx}"
        );
        assert_eq!(
            gmcrypto_core::sm4::mode_ccm::decrypt(&key, &nonce, &aad, &ours_sealed, 16).unwrap(),
            pt,
            "reference opens our CCM case {idx}"
        );

        let mut bad_sealed = ours_sealed.clone();
        let pos = (idx * 5) % bad_sealed.len();
        bad_sealed[pos] ^= 1;
        assert!(ours.open(&nonce, &aad, &bad_sealed).is_err());
        assert!(
            gmcrypto_core::sm4::mode_ccm::decrypt(&key, &nonce, &aad, &bad_sealed, 16).is_none()
        );
    }
}

/// 社区固定 KAT：gmcrypto-core 的 SM4-GCM 向量（gmssl 3.1.1 生成）
/// 与 SM4-CCM 向量（OpenSSL 3.x EVP 生成），在本实现逐字节复现。
#[test]
fn sm4_gcm_ccm_community_kat_vectors() {
    // gmssl 3.1.1 `sm4 -gcm`（gmcrypto-core tests/sm4_gcm_kat.rs）。
    const GCM_KEY: [u8; 16] = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32,
        0x10,
    ];
    const GCM_NONCE: [u8; 12] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
    ];
    let gcm_cases: [(&[u8], &[u8], &str); 4] = [
        (
            b"associated data",
            b"Hello, SM4-GCM",
            "1d4474fdde9d894c29b4aeec9811a3055d9b60b9464caf6014df52627020",
        ),
        (b"aad-only", b"", "3851d05078362a9b8e555817e87a4aca"),
        (b"", b"Hello", "1d4474fdde370804ad0cdbb563ea8ecef2e237be5d"),
        (
            b"short",
            b"ABCDE",
            "14635bd5f4362593119af91e14a32bc25c6b30599e",
        ),
    ];
    let gcm = Sm4Gcm::new(&GCM_KEY);
    for (aad, pt, expected_hex) in gcm_cases {
        let expected = hex(expected_hex);
        assert_eq!(
            gcm.seal(&GCM_NONCE, aad, pt),
            expected,
            "gmssl GCM KAT aad {aad:?} pt {pt:?}"
        );
        assert_eq!(gcm.open(&GCM_NONCE, aad, &expected).unwrap(), pt);
    }

    // OpenSSL 3.x EVP SM4-CCM（gmcrypto-core tests/sm4_ccm_kat.rs，
    // 仅取本实现支持的 nonce 12 / tag 16 形态）。
    let ccm = Sm4Ccm::new(&GCM_KEY);
    let ccm_cases: [(&[u8], &[u8], &str); 3] = [
        (
            &[
                0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef, 0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad,
                0xbe, 0xef,
            ],
            &[
                0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb,
                0xbb, 0xbb, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
            ],
            "bdc07260cb3c00cd1144bb9bd492353fbc9391492c2fc81a575b95ef901b592c5f6dc0235c897a3c",
        ),
        (
            &[0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef],
            &[],
            "2afaf407a1f584cd4de301dcffa848ec",
        ),
        (&[], &[], "98d9fe4d818909e980f414f846aa09f4"),
    ];
    for (aad, pt, expected_hex) in ccm_cases {
        let expected = hex(expected_hex);
        assert_eq!(
            ccm.seal(&GCM_NONCE, aad, pt).unwrap(),
            expected,
            "OpenSSL CCM KAT aad {aad:?} pt {pt:?}"
        );
        assert_eq!(ccm.open(&GCM_NONCE, aad, &expected).unwrap(), pt);
    }
}

/// 把 32 字节 BE 标量限制在 SM2 阶内（RustCrypto 的 SecretKey 要求）。
fn scalar_below_n(rng: &mut TestRng) -> [u8; 32] {
    const N: [u8; 32] = [
        0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x72, 0x03, 0xdf, 0x6b, 0x21, 0xc6, 0x05, 0x2b, 0x53, 0xbb, 0xf4, 0x09, 0x39, 0xd5,
        0x41, 0x23,
    ];
    loop {
        let mut d = [0u8; 32];
        rng.fill(&mut d);
        // 全零/≥n 重抽；n−1 也被本实现的签名装载拒绝（1+d 不可逆），
        // 这里一并避开，便于两边共用同一批标量。
        if d.iter().all(|&b| b == 0) || d >= N {
            continue;
        }
        let mut n_minus_1 = N;
        for b in n_minus_1.iter_mut().rev() {
            let (v, borrow) = b.overflowing_sub(1);
            *b = v;
            if !borrow {
                break;
            }
        }
        if d == n_minus_1 {
            continue;
        }
        return d;
    }
}

/// SM2 公钥与 ECDH：随机标量的 SEC1 公钥、共享秘密 x 坐标与
/// RustCrypto `elliptic_curve::ecdh` 一致（双向交换）。
#[test]
fn sm2_public_key_and_ecdh_differential_against_rustcrypto() {
    let mut rng = TestRng::new(0x534d_3200_0000_0001);
    for case in 0..32 {
        let d_a = scalar_below_n(&mut rng);
        let d_b = scalar_below_n(&mut rng);
        let ours_a = ecdh::SecretKey::from_seed(d_a);
        let ours_b = ecdh::SecretKey::from_seed(d_b);
        let pk_a = ours_a.public_key().unwrap();
        let pk_b = ours_b.public_key().unwrap();

        let reference_a = sm2::SecretKey::from_slice(&d_a).unwrap();
        let reference_b = sm2::SecretKey::from_slice(&d_b).unwrap();
        assert_eq!(
            pk_a.as_slice(),
            reference_a.public_key().to_sec1_bytes().as_ref(),
            "SM2 public key d_a case {case}"
        );
        assert_eq!(
            pk_b.as_slice(),
            reference_b.public_key().to_sec1_bytes().as_ref(),
            "SM2 public key d_b case {case}"
        );

        let ours_shared = ours_a.diffie_hellman(&pk_b).unwrap();
        let reference_shared = sm2::elliptic_curve::ecdh::diffie_hellman(
            reference_a.to_nonzero_scalar(),
            reference_b.public_key().as_affine(),
        );
        assert_eq!(
            ours_shared.as_bytes(),
            reference_shared.raw_secret_bytes().as_slice(),
            "SM2 ECDH x-coordinate case {case}"
        );
        // 对称性：两个方向必须得到同一 x 坐标。
        assert_eq!(
            ours_b.diffie_hellman(&pk_a).unwrap().as_bytes(),
            ours_shared.as_bytes(),
            "SM2 ECDH symmetry case {case}"
        );
    }
}

/// 把本实现的 DER 签名拆成 r‖s（供 RustCrypto 的定长 Signature 使用）。
fn der_to_rs(sig_der: &[u8]) -> [u8; 64] {
    let (body, rest) = ferritls_core::der::sequence(sig_der).unwrap();
    assert!(rest.is_empty());
    let (r, rest) = ferritls_core::der::integer(body).unwrap();
    let (s, rest) = ferritls_core::der::integer(rest).unwrap();
    assert!(rest.is_empty());
    let mut out = [0u8; 64];
    out[32 - r.len()..32].copy_from_slice(r);
    out[64 - s.len()..].copy_from_slice(s);
    out
}

/// SM2 签名：本实现签名 → RustCrypto/gmcrypto-core 验证；
/// RustCrypto 签名 → 本实现验证。ID 覆盖默认 ID、TLS 1.3 ID、
/// 空 ID、任意 UTF-8 与二进制 ID。
#[test]
fn sm2_signature_differential_against_rustcrypto_and_gmcrypto() {
    let mut rng = TestRng::new(0x534d_3200_0000_0002);
    let d = scalar_below_n(&mut rng);
    let sk = SigningKey::from_scalar(&d).unwrap();
    let pk = sk.public_key_sec1().unwrap();
    let vk = VerifyKey::from_sec1_point(&pk).unwrap();
    let gmcrypto_pk = gmcrypto_core::sm2::Sm2PublicKey::from_sec1_bytes(&pk).unwrap();

    let ids: [&[u8]; 6] = [
        ID_DEFAULT,
        ID_TLS13,
        b"",
        b"ALICE123@YAHOO.COM",
        b"example@rustcrypto.org",
        &[0x00, 0x80, 0xff, 0x7f, 0x01],
    ];
    let long_message = b"long-message-".repeat(100);
    let messages: [&[u8]; 6] = [
        b"",
        b"message digest",
        b"a",
        b"0123456789abcdef0123456789abcdef",
        b"The quick brown fox jumps over the lazy dog",
        &long_message,
    ];

    for id in ids {
        // RustCrypto 的 DistId 是 &str；二进制 ID 只走 gmcrypto 与自家往返。
        let id_utf8 = core::str::from_utf8(id).ok();
        for msg in messages {
            let ours_sig = sk.sign(id, msg).unwrap();
            vk.verify(id, msg, &ours_sig).unwrap();

            let rustcrypto_verifier = id_utf8.map(|id_str| {
                sm2::dsa::VerifyingKey::from_sec1_bytes(id_str, &pk)
                    .unwrap_or_else(|_| panic!("RustCrypto rejects key for id {id_str:?}"))
            });
            if let Some(verifier) = &rustcrypto_verifier {
                let rs: sm2::dsa::SignatureBytes = der_to_rs(&ours_sig).into();
                let sig = sm2::dsa::Signature::from_bytes(&rs).unwrap();
                verifier
                    .verify(msg, &sig)
                    .unwrap_or_else(|_| panic!("RustCrypto rejects our signature id {id:?}"));
            }
            assert!(
                gmcrypto_core::sm2::verify_with_id(&gmcrypto_pk, id, msg, &ours_sig),
                "gmcrypto-core rejects our signature id {} msg len {}",
                to_hex(id),
                msg.len()
            );

            // 反方向：RustCrypto 的确定性签名由本实现验证。
            if rustcrypto_verifier.is_some() {
                let their_sig = {
                    use sm2::dsa::SigningKey as RustCryptoSigningKey;
                    let d_field: sm2::FieldBytes = d.into();
                    let sk_ref =
                        RustCryptoSigningKey::from_slice(id_utf8.unwrap(), &d_field).unwrap();
                    sk_ref.sign(msg)
                };
                let der = their_sig.to_der().to_vec();
                vk.verify(id, msg, &der)
                    .unwrap_or_else(|e| panic!("we reject RustCrypto signature id {id:?}: {e:?}"));
            }

            // 单比特篡改：三家都必须拒绝（避免“都接受同一错误签名”）。
            let mut tampered = ours_sig.clone();
            let pos = (msg.len() + id.len()) % tampered.len();
            tampered[pos] ^= 1;
            assert!(vk.verify(id, msg, &tampered).is_err());
            assert!(!gmcrypto_core::sm2::verify_with_id(
                &gmcrypto_pk,
                id,
                msg,
                &tampered
            ));
        }
    }
}

/// SM2 标量边界：d = 1/2/3/n−2 与高位/稀疏标量，签名与固定 k
/// （k = 1/2/n−1）均须与 RustCrypto/gmcrypto-core 互验。
#[test]
fn sm2_signature_scalar_edge_cases() {
    let n: [u8; 32] = hex("fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54123")
        .try_into()
        .unwrap();
    let mut n_minus_1 = n;
    for b in n_minus_1.iter_mut().rev() {
        let (v, borrow) = b.overflowing_sub(1);
        *b = v;
        if !borrow {
            break;
        }
    }
    let mut n_minus_2 = n_minus_1;
    for b in n_minus_2.iter_mut().rev() {
        let (v, borrow) = b.overflowing_sub(1);
        *b = v;
        if !borrow {
            break;
        }
    }
    let mut sparse = [0u8; 32];
    sparse[0] = 0x80;
    sparse[31] = 0x01;
    let mut one = [0u8; 32];
    one[31] = 1;
    let mut two = [0u8; 32];
    two[31] = 2;
    let mut three = [0u8; 32];
    three[31] = 3;

    let msg = b"SM2 scalar edge case";
    let id = ID_TLS13;
    for d in [one, two, three, n_minus_2, sparse] {
        let sk = SigningKey::from_scalar(&d).unwrap();
        let pk = sk.public_key_sec1().unwrap();
        let vk = VerifyKey::from_sec1_point(&pk).unwrap();
        let gmcrypto_pk = gmcrypto_core::sm2::Sm2PublicKey::from_sec1_bytes(&pk).unwrap();
        let rustcrypto_vk =
            sm2::dsa::VerifyingKey::from_sec1_bytes("TLSv1.3+GM+Cipher+Suite", &pk).unwrap();

        for k in [one, two, n_minus_1] {
            let sig = sk.sign_with_k_for_test(id, msg, &k).unwrap();
            vk.verify(id, msg, &sig).unwrap();
            let rs: sm2::dsa::SignatureBytes = der_to_rs(&sig).into();
            rustcrypto_vk
                .verify(msg, &sm2::dsa::Signature::from_bytes(&rs).unwrap())
                .unwrap();
            assert!(gmcrypto_core::sm2::verify_with_id(
                &gmcrypto_pk,
                id,
                msg,
                &sig
            ));
        }

        // 生产随机 k 路径同标量也要能互验。
        let sig = sk.sign(id, msg).unwrap();
        vk.verify(id, msg, &sig).unwrap();
        let rs: sm2::dsa::SignatureBytes = der_to_rs(&sig).into();
        rustcrypto_vk
            .verify(msg, &sm2::dsa::Signature::from_bytes(&rs).unwrap())
            .unwrap();
        assert!(gmcrypto_core::sm2::verify_with_id(
            &gmcrypto_pk,
            id,
            msg,
            &sig
        ));
    }
}

/// SM2 验证必须拒绝 `[s]G + [r+s]P = O` 的伪造签名（RustCrypto 的
/// `verify_rejects_point_at_infinity` 同构用例）：若验证器在无穷远点
/// 上把 x 当 0，r = e 的伪造会通过。此处用 gmcrypto-core 的 `compute_z`
/// 复算 e，再以 `s = −r·d/(1+d)` 构造。
#[test]
fn sm2_verify_rejects_point_at_infinity_forgery() {
    use sm2::elliptic_curve::{PrimeField as _, ops::Reduce};

    let d: [u8; 32] = hex("3945208f7b2144b13f36e38ac6d39f95889393692860b51a42fb81ef4df7c5b8")
        .try_into()
        .unwrap();
    let sk = SigningKey::from_scalar(&d).unwrap();
    let pk = sk.public_key_sec1().unwrap();
    let vk = VerifyKey::from_sec1_point(&pk).unwrap();
    let gmcrypto_pk = gmcrypto_core::sm2::Sm2PublicKey::from_sec1_bytes(&pk).unwrap();
    let id = ID_DEFAULT;
    let msg = b"point-at-infinity forgery";
    let za = gmcrypto_core::sm2::compute_z(&gmcrypto_pk, id);
    let e = Sm3::one_shot(&[za.as_slice(), msg.as_slice()].concat());

    let d_scalar = <sm2::Scalar as Reduce<sm2::FieldBytes>>::reduce(&d.into());
    let r = <sm2::Scalar as Reduce<sm2::FieldBytes>>::reduce(&e.into());
    assert!(!bool::from(r.is_zero()), "e accidentally zero mod n");
    let s = -(r * d_scalar) * (d_scalar + sm2::Scalar::ONE).invert().unwrap();
    assert!(!bool::from(s.is_zero()));

    let forged = sm2::dsa::Signature::from_scalars(r.to_repr(), s.to_repr())
        .unwrap()
        .to_der()
        .to_vec();
    assert_eq!(
        vk.verify(id, msg, &forged),
        Err(ferritls_core::Error::VerificationFailed),
        "point-at-infinity forgery must be rejected"
    );
    assert!(!gmcrypto_core::sm2::verify_with_id(
        &gmcrypto_pk,
        id,
        msg,
        &forged
    ));
}

/// SM2 公钥解析差分：对有效公钥的每个坐标字节做变异，本实现与
/// RustCrypto 的接受/拒绝面必须一致；双方都接受时，ECDH 结果一致。
#[test]
fn sm2_public_key_parser_differential() {
    let mut rng = TestRng::new(0x534d_3200_0000_0003);
    let d = scalar_below_n(&mut rng);
    let ours = ecdh::SecretKey::from_seed(d);
    let pk = ours.public_key().unwrap();
    let reference_sk = sm2::SecretKey::from_slice(&d).unwrap();

    let mut candidates: Vec<Vec<u8>> = vec![pk.to_vec()];
    candidates.push(vec![0x00]); // SEC1 infinity 单字节
    for i in 1..pk.len() {
        for mask in [0x00u8, 0xff, 0x01, 0x80] {
            let mut c = pk;
            c[i] = mask;
            candidates.push(c.to_vec());
        }
        let mut c = pk;
        c[i] ^= 1;
        candidates.push(c.to_vec());
    }
    for _ in 0..128 {
        let mut c = vec![0x04];
        c.extend_from_slice(&rng.bytes(64));
        candidates.push(c);
    }

    let mut accepted = 0usize;
    for candidate in candidates {
        let ours_key = VerifyKey::from_sec1_point(&candidate);
        let reference_key = sm2::PublicKey::from_sec1_bytes(&candidate);
        assert_eq!(
            ours_key.is_ok(),
            reference_key.is_ok(),
            "public-key acceptance differs for {}",
            to_hex(&candidate)
        );
        if let (Ok(_), Ok(reference)) = (ours_key, reference_key) {
            accepted += 1;
            let ours_shared = ours.diffie_hellman(&candidate).unwrap();
            let reference_shared = sm2::elliptic_curve::ecdh::diffie_hellman(
                reference_sk.to_nonzero_scalar(),
                reference.as_affine(),
            );
            assert_eq!(
                ours_shared.as_bytes(),
                reference_shared.raw_secret_bytes().as_slice(),
                "accepted point yields different ECDH x-coordinate"
            );
        }
    }
    // 原始公钥 + 至少一个坐标变异点必须走“双方接受”分支，避免
    // 测试退化为“全部拒绝”的真空一致。
    assert!(
        accepted > 1,
        "public-key mutation matrix exercised no accepted candidate"
    );
}

/// RustCrypto 仓库的固定 SM2 向量（OpenSSL 3.x 生成）：
/// ID="example@rustcrypto.org", M="testing"。本实现必须验证通过，
/// 且篡改任意签名字节都必须失败。
#[test]
fn sm2_rustcrypto_openssl_fixed_vector() {
    let pk = hex(
        "0408D77AE04C01CC4C1104360DD8AF6B6F7DF334283D7C1A6AFD5652407B87BEE5014E2A57C36C150D16324DC664E31E6432359609C4E79847A5B161C8C7364C8A",
    );
    let sig = hex(
        "3046022100d1dcccedd9fb785e0f67c16b7c52901625c0b69de9bca2144acc7be713cad2fc022100f7d1eae6e3a157b36c65f672f738ca8b46298bf149a6510072c431b49cd88b1c",
    );
    let id = b"example@rustcrypto.org";
    let msg = b"testing";
    let vk = VerifyKey::from_sec1_point(&pk).unwrap();
    vk.verify(id, msg, &sig).unwrap();

    for i in 0..sig.len() {
        for bit in [0x01u8, 0x80] {
            let mut bad = sig.clone();
            bad[i] ^= bit;
            assert!(
                vk.verify(id, msg, &bad).is_err(),
                "tampered DER byte {i} bit {bit:#x} accepted"
            );
        }
    }
}
