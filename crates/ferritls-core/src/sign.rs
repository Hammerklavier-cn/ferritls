//! 数字签名：ECDSA（P-256/P-384，RFC 6979 确定性 nonce）、Ed25519
//! （RFC 8032）、RSA（PKCS#1 v1.5 / PSS，M4b 落地）。`sm` feature 下
//! 另有 SM2（GB/T 32918.2 / RFC 8998，随机 k，M9.3）。
//!
//! 批准状态：ECDSA P-256/384 与 RSA 为 FIPS 批准；**Ed25519 非批准**
//! （FIPS 186-5 不含 EdDSA）；SM2 非批准。
//!
//! **显式省略**：Ed448（需 Goldilocks 域 GF(2^448−2^224−1) 与
//! SHAKE-256，域类型不存在）与 `ecdsa_secp521r1_sha512`（依赖 P-521，
//! 见 [`crate::ecdh`] 省略注记）——均未进入原始里程碑范围，候选余项
//! 出口条件见 docs/ROADMAP.md「M8 发布后方向」。
//!
//! 签名 API：`sign` 接收**未哈希**消息，内部按算法完成哈希（与 rustls
//! `Signer::sign` 约定一致）。
//!
//! 向量：RFC 6979 A.2.5（P-256 "sample"）、RFC 8032 §7.1（Ed25519
//! TEST 1/2），人工录入并与官方原文核对；RSA 向量在 M4b。
//!
//! 安全：
//! - ECDSA nonce 一律 RFC 6979 确定性生成（FIPS 186-5 允许）；标量乘
//!   经 ecdh 模块统一盲化；
//! - 验证路径一切失败归一化为同一错误，不泄露失败阶段；
//! - 私钥材料 ZeroizeOnDrop。

use crate::fields::{Fp256Scalar, Fp384Scalar, Fp25519};
use crate::sha2::Sha512;
use std::sync::OnceLock;

/// 最小长度 BE 整数的 DER INTEGER 编码。
fn der_integer(value_be: &[u8]) -> Vec<u8> {
    let mut m = value_be;
    while m.len() > 1 && m[0] == 0 {
        m = &m[1..];
    }
    let mut content = Vec::with_capacity(m.len() + 1);
    if m[0] & 0x80 != 0 {
        content.push(0x00);
    }
    content.extend_from_slice(m);
    let mut out = Vec::with_capacity(content.len() + 2);
    out.push(0x02);
    out.push(content.len() as u8);
    out.extend_from_slice(&content);
    out
}

/// 编码 ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }。
pub fn encode_der_sig(r_be: &[u8], s_be: &[u8]) -> Vec<u8> {
    let r = der_integer(r_be);
    let s = der_integer(s_be);
    let mut out = Vec::with_capacity(r.len() + s.len() + 5);
    out.push(0x30);
    out.push((r.len() + s.len()) as u8);
    out.extend_from_slice(&r);
    out.extend_from_slice(&s);
    out
}

/// 生成一条曲线的 ECDSA 模块。
macro_rules! ecdsa_curve {
    ($modname:ident, $curve:ident, $sfield:ident, $coordlen:expr, $hash:ident, $hmac:ident, $doc:expr) => {
        #[doc = $doc]
        pub mod $modname {
            use super::*;
            use crate::ecdh::$curve as crv;
            use crate::hmac::$hmac;
            use crate::sha2::$hash;

            type S = $sfield;

            const SEED_LEN: usize = $coordlen;
            const HLEN: usize = $hmac::OUTPUT_LEN;

            /// 私钥（模 n 规范标量，`ZeroizeOnDrop`）。
            #[derive(Clone)]
            pub struct SigningKey {
                d: [u64; S::LIMBS],
            }

            impl SigningKey {
                /// 本算法在 FIPS 140-3 下的批准状态。
                pub const APPROVAL: crate::Approval = crate::Approval::Approved;

                /// 由种子确定性构造（int2octets(x)，mod n 归约）。
                pub fn from_seed(seed: [u8; SEED_LEN]) -> Self {
                    let d = S::from_bytes_be_mod(&seed);
                    Self { d: d.to_raw() }
                }

                /// 公钥（未压缩 SEC1：0x04 || X || Y）。
                /// OS 熵不可用（标量盲化需要）返回 `Error::EntropyFailed`。
                pub fn public_key_sec1(&self) -> Result<[u8; 1 + 2 * SEED_LEN], crate::Error> {
                    let (x, y) = crv::mul_base(&self.d)?;
                    let mut out = [0u8; 1 + 2 * SEED_LEN];
                    out[0] = 0x04;
                    out[1..1 + SEED_LEN].copy_from_slice(&x.to_bytes_be());
                    out[1 + SEED_LEN..].copy_from_slice(&y.to_bytes_be());
                    Ok(out)
                }

                /// 对消息签名：返回 DER 编码的 ECDSA-Sig-Value。
                /// nonce 按 RFC 6979 确定性生成。
                pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, crate::Error> {
                    let digest = $hash::one_shot(message);
                    let z = S::from_bytes_be_mod(&digest);
                    let d_m = S::from_raw(self.d);
                    let x_oct = S::from_raw(self.d).to_bytes_be();
                    let z_oct = z.to_bytes_be();

                    // RFC 6979 §3.2 步骤 b–g：V = 0x01^hlen，K = 0x00^hlen；
                    // K = HMAC_K(V || {0x00,0x01} || int2octets(x) || bits2octets(h1))，
                    // 每次 K 更新后先 V = HMAC_K(V)。两次输入仅分隔字节不同，复用 buf。
                    let mut v = [0x01u8; HLEN];
                    let mut k = [0u8; HLEN];
                    let mut buf = [0u8; HLEN + 1 + 2 * SEED_LEN];
                    buf[..HLEN].copy_from_slice(&v);
                    buf[HLEN] = 0x00;
                    buf[HLEN + 1..HLEN + 1 + SEED_LEN].copy_from_slice(&x_oct);
                    buf[HLEN + 1 + SEED_LEN..].copy_from_slice(&z_oct);
                    k = $hmac::one_shot(&k, &buf); // d
                    v = $hmac::one_shot(&k, &v); // e
                    buf[..HLEN].copy_from_slice(&v); // f 必须用更新后的 V
                    buf[HLEN] = 0x01;
                    k = $hmac::one_shot(&k, &buf); // f
                    v = $hmac::one_shot(&k, &v); // g

                    loop {
                        // h：V = HMAC_K(V)；候选 k = bits2int(V)——按 RFC 与 q
                        // 比较拒绝（不取模）；k = 0（V 全零）同样拒绝。
                        v = $hmac::one_shot(&k, &v);
                        let n_be = n_bytes_be();
                        let mut ge_n = false;
                        for i in 0..SEED_LEN {
                            if v[i] < n_be[i] {
                                break;
                            }
                            if v[i] > n_be[i] {
                                ge_n = true;
                                break;
                            }
                        }
                        let mut nonzero = false;
                        for &b in &v {
                            if b != 0 {
                                nonzero = true;
                                break;
                            }
                        }
                        let k_s = S::from_bytes_be_mod(&v); // v < n 时无损
                        let (x, _) = crv::mul_base(&k_s.to_raw())?;
                        let r_s = S::from_bytes_be_mod(&x.to_bytes_be());
                        let s = k_s.invert().mul(&z.add(&r_s.mul(&d_m)));
                        if nonzero && !ge_n && !r_s.is_zero() && !s.is_zero() {
                            let r_be = r_s.to_bytes_be();
                            let s_be = s.to_bytes_be();
                            return Ok(encode_der_sig(&r_be, &s_be));
                        }
                        // h.5 重试：K = HMAC_K(V || 0x00)；V = HMAC_K(V)
                        let mut b2 = [0u8; HLEN + 1];
                        b2[..HLEN].copy_from_slice(&v);
                        b2[HLEN] = 0x00;
                        k = $hmac::one_shot(&k, &b2);
                        v = $hmac::one_shot(&k, &v);
                    }
                }
            }

            /// 私钥标量 Drop 零化（同 Ed25519/RSA 两实例的纪律）。
            impl Drop for SigningKey {
                fn drop(&mut self) {
                    self.d.fill(0);
                }
            }

            /// 模数 n 的规范 BE 字节（S::P 即 n 的普通形式 limbs；
            /// 严禁经 from_raw/to_raw 转换——模数在 mod n 下映射为 0）。
            fn n_bytes_be() -> [u8; SEED_LEN] {
                let mut out = [0u8; SEED_LEN];
                for j in 0..S::LIMBS {
                    out[(S::LIMBS - 1 - j) * 8..(S::LIMBS - j) * 8]
                        .copy_from_slice(&S::P[j].to_be_bytes());
                }
                out
            }

            /// 解析 DER 签名并返回 (r, s) 的定长 BE 形式。
            fn parse_sig(
                signature_der: &[u8],
            ) -> Result<([u8; SEED_LEN], [u8; SEED_LEN]), crate::Error> {
                let (rs_body, rest) = crate::der::sequence(signature_der)?;
                if !rest.is_empty() {
                    return Err(crate::Error::InvalidInput);
                }
                let (r_bytes, rest) = crate::der::integer(rs_body)?;
                let (s_bytes, rest2) = crate::der::integer(rest)?;
                if !rest2.is_empty() || r_bytes.len() > SEED_LEN || s_bytes.len() > SEED_LEN {
                    return Err(crate::Error::VerificationFailed);
                }
                let mut rb = [0u8; SEED_LEN];
                rb[SEED_LEN - r_bytes.len()..].copy_from_slice(r_bytes);
                let mut sb = [0u8; SEED_LEN];
                sb[SEED_LEN - s_bytes.len()..].copy_from_slice(s_bytes);
                // r、s 必须严格小于 n：与 n 的规范 BE 字节逐字节比较
                let n_bytes = n_bytes_be();
                for i in 0..SEED_LEN {
                    if rb[i] < n_bytes[i] {
                        break;
                    }
                    if rb[i] > n_bytes[i] {
                        return Err(crate::Error::VerificationFailed);
                    }
                }
                for i in 0..SEED_LEN {
                    if sb[i] < n_bytes[i] {
                        break;
                    }
                    if sb[i] > n_bytes[i] {
                        return Err(crate::Error::VerificationFailed);
                    }
                }
                if rb == [0u8; SEED_LEN] || sb == [0u8; SEED_LEN] {
                    return Err(crate::Error::VerificationFailed);
                }
                Ok((rb, sb))
            }

            /// ECDSA 验证公钥。
            ///
            /// 唯一构造路径 [`VerifyKey::from_sec1_point`]：输入必须是
            /// **未压缩 SEC1 点**（`0x04 ‖ X ‖ Y`，RFC 5480），不含
            /// SPKI/AlgorithmIdentifier 包装——X.509 剥离由调用方完成
            /// （rustls 适配层直接透传 webpki 的 `key_value`）。
            pub struct VerifyKey {
                qx: crv::F,
                qy: crv::F,
            }

            impl VerifyKey {
                /// 解析未压缩 SEC1 点（含规范性与在曲线校验）。
                pub fn from_sec1_point(bytes: &[u8]) -> Result<Self, crate::Error> {
                    let (qx, qy) = crv::parse_public(bytes)?;
                    Ok(Self { qx, qy })
                }

                /// 验证 DER 编码的 ECDSA 签名。
                pub fn verify(
                    &self,
                    message: &[u8],
                    signature_der: &[u8],
                ) -> Result<(), crate::Error> {
                    let (rb, sb) = parse_sig(signature_der)?;
                    let digest = $hash::one_shot(message);
                    let z = S::from_bytes_be_mod(&digest);
                    let r_s = S::from_bytes_be_mod(&rb);
                    let s_s = S::from_bytes_be_mod(&sb);

                    let w = s_s.invert();
                    let u1 = z.mul(&w);
                    let u2 = r_s.mul(&w);

                    let g = (crv::gx(), crv::gy());
                    let p1 = crv::mul_point_pub(&u1.to_raw(), &g.0, &g.1);
                    if p1.is_infinity() {
                        return Err(crate::Error::VerificationFailed);
                    }
                    let p2 = crv::mul_point_pub(&u2.to_raw(), &self.qx, &self.qy);
                    if p2.is_infinity() {
                        return Err(crate::Error::VerificationFailed);
                    }
                    let (x, _) = crv::add_points_affine_pub(
                        &crv::to_affine_pub(&p1),
                        &crv::to_affine_pub(&p2),
                    )?;
                    let r_prime = S::from_bytes_be_mod(&x.to_bytes_be());
                    if r_prime == r_s {
                        Ok(())
                    } else {
                        Err(crate::Error::VerificationFailed)
                    }
                }
            }
        }
    };
}

pub mod ecdsa {
    // 宏展开在模块作用域内需要可见的项
    use super::{Fp256Scalar, Fp384Scalar, encode_der_sig};

    ecdsa_curve!(
        p256,
        p256,
        Fp256Scalar,
        32,
        Sha256,
        HmacSha256,
        "P-256 ECDSA（SHA-256，RFC 6979 确定性 nonce）。"
    );

    ecdsa_curve!(
        p384,
        p384,
        Fp384Scalar,
        48,
        Sha384,
        HmacSha384,
        "P-384 ECDSA（SHA-384，RFC 6979 确定性 nonce）。"
    );
}

// ---------------------------------------------------------------------------
// SM2（GB/T 32918.2 / RFC 8998，M9.3）——FIPS 非批准，sm feature
// ---------------------------------------------------------------------------

/// SM2 签名命名空间（curveSM2 固定，RFC 8998 §3.2.1；`sm` feature）。
///
/// 与 ECDSA 的算法差异（GB/T 32918.2）：
/// - 消息先与 ZA 联合哈希：`e = SM3(ZA‖M)`，其中
///   `ZA = SM3(ENTL‖ID‖a‖b‖Gx‖Gy‖Px‖Py)`（ENTL = ID 比特长的 2 字节
///   BE）；**ID 由调用方显式传入**——RFC 8998 双 ID 语义（握手
///   CertificateVerify 用 `ID_TLS13`，证书链验证用 `ID_DEFAULT`，
///   见 docs/SM.md §3）；
/// - nonce k **随机**（GB/T 32918.2 要求；OS 熵 64 字节 mod n 归约，
///   偏置 ≤ 2⁻²⁵⁶，同 `ecdh::SecretKey::generate` 先例），不套 RFC 6979；
/// - `r = (e + x(k·G)) mod n`，`s = (1+d)⁻¹·(k − r·d) mod n`；
///   签名 DER 编码 SEQUENCE{r, s}（与 ECDSA 同形态）。
///
/// 侧信道设计（详见 docs/ROADMAP.md M9.3 设计说明）：标量乘经
/// `ecdh::sm2` 的盲化阶梯（d′ = d + r·n）；标量域算术全 ct
/// Montgomery；重试条件 r=0 / r+k=n / s=0 为概率 ~2⁻²⁵⁶ 的秘密分支
/// （ECDSA `sign` 零检查同先例）；验证路径全公开数据。私钥 d 与
/// 熵种子 Drop/显式零化。公钥点 (d·G) 懒缓存（公开数据，见
/// `SigningKey`）——签名稳态只剩 k·G 一次盲化标量乘。
///
/// 向量：GB/T 32918.2-2016 附录 A.2 示例（示例曲线，独立 Python
/// 参照锚定）+ curveSM2 派生向量（OpenSSL 交叉），见
/// `tests/sm2.rs` 与 docs/VECTOR-PROVENANCE.md。
#[cfg(feature = "sm")]
pub mod sm2 {
    use crate::ct::zeroize::Zeroize;
    use crate::ecdh::sm2 as crv;
    use crate::fields::FpSm2Scalar as S;
    use crate::sm3::Sm3;

    /// 坐标/标量字节数。
    pub const SEED_LEN: usize = 32;
    /// RFC 8998 §3.2.1 握手 CertificateVerify 的 SM2 ID。
    pub const ID_TLS13: &[u8] = b"TLSv1.3+GM+Cipher+Suite";
    /// GM/T 0009-2012 默认 ID（证书链验证，RFC 8998 §3.2.1）。
    pub const ID_DEFAULT: &[u8] = b"1234567812345678";

    /// 随机 k / 密钥生成的最大尝试次数（同 `ecdh::SecretKey::generate`
    /// 先例；每轮拒绝概率 ~2⁻²⁵⁶，全部失败视为熵源异常）。
    const GEN_ATTEMPTS: usize = 8;

    /// SM2 签名私钥（d ∈ [1, n−2]，`ZeroizeOnDrop`）。
    ///
    /// 公钥点 (d·G) 经 `OnceLock` 懒缓存：ZA 每次签名都要用公钥，
    /// 缓存后签名只剩 k·G 一次盲化标量乘（公钥是公开数据，缓存无
    /// ct/零化顾虑；首次计算仍走盲化路径，熵失败照常传播）。
    #[derive(Clone)]
    pub struct SigningKey {
        d: [u64; S::LIMBS],
        pk: std::sync::OnceLock<(crv::F, crv::F)>,
    }

    impl SigningKey {
        /// 本算法在 FIPS 140-3 下的批准状态。
        pub const APPROVAL: crate::Approval = crate::Approval::NonApproved;

        /// 由 32 字节 BE 标量装载：要求 d ∈ [1, n−2]（GB/T 32918.2
        /// §6.1：d=0 非法；d=n−1 使 1+d ≡ 0 不可逆）。全宽比较，
        /// 趟数与 d 无关（装载期一次，同 RSA 装载校验层级注记）。
        pub fn from_scalar(bytes: &[u8; SEED_LEN]) -> Result<Self, crate::Error> {
            let mut limbs = [0u64; S::LIMBS];
            for (i, chunk) in bytes.rchunks(8).enumerate() {
                let mut w = [0u8; 8];
                w[8 - chunk.len()..].copy_from_slice(chunk);
                limbs[i] = u64::from_be_bytes(w);
            }
            // d = 0 / d ≥ n / d = n−1 一律拒绝（掩码合成，无提前返回）。
            let mut acc = 0u64;
            for &l in limbs.iter() {
                acc |= l;
            }
            let zero = ((acc | acc.wrapping_neg()) >> 63).wrapping_sub(1);
            let geq_n = (S::geq_canonical(&limbs) as u64).wrapping_neg();
            let mut n1 = S::P;
            n1[0] -= 1; // n 为奇数，无借位
            let mut diff = 0u64;
            for (l, n1l) in limbs.iter().zip(n1.iter()) {
                diff |= l ^ n1l;
            }
            let eq_n1 = ((diff | diff.wrapping_neg()) >> 63).wrapping_sub(1);
            if (zero | geq_n | eq_n1) != 0 {
                return Err(crate::Error::InvalidInput);
            }
            Ok(Self {
                d: limbs,
                pk: std::sync::OnceLock::new(),
            })
        }

        /// 生成新私钥（OS 熵直读 + mod n 归约，拒绝 0 与 n−1）。
        pub fn generate() -> Result<Self, crate::Error> {
            for _ in 0..GEN_ATTEMPTS {
                let mut seed = [0u8; 2 * SEED_LEN];
                crate::entropy::fill(&mut seed)?;
                let d = S::from_bytes_be_mod(&seed);
                seed.zeroize(); // 熵衍生的标量材料，导入后零化
                let mut n1 = S::P;
                n1[0] -= 1;
                if !d.is_zero() && d.to_raw() != n1 {
                    return Ok(Self {
                        d: d.to_raw(),
                        pk: std::sync::OnceLock::new(),
                    });
                }
            }
            Err(crate::Error::EntropyFailed)
        }

        /// 公钥（未压缩 SEC1：0x04 || X || Y）。
        /// 首次调用计算 d·G（盲化标量乘），OS 熵不可用返回
        /// `Error::EntropyFailed`；结果缓存，后续调用不再消耗熵。
        pub fn public_key_sec1(&self) -> Result<[u8; 1 + 2 * SEED_LEN], crate::Error> {
            let (x, y) = self.public_point()?;
            let mut out = [0u8; 1 + 2 * SEED_LEN];
            out[0] = 0x04;
            out[1..1 + SEED_LEN].copy_from_slice(&x.to_bytes_be());
            out[1 + SEED_LEN..].copy_from_slice(&y.to_bytes_be());
            Ok(out)
        }

        /// 公钥点（懒缓存；公开数据）。并发首次调用可能重复计算，
        /// `get_or_init` 只保留一份——结果确定性一致，无正确性影响。
        fn public_point(&self) -> Result<(crv::F, crv::F), crate::Error> {
            if let Some(p) = self.pk.get() {
                return Ok(*p);
            }
            let p = crv::mul_base(&self.d)?;
            Ok(*self.pk.get_or_init(|| p))
        }

        /// 对消息签名（随机 k，GB/T 32918.2）：返回 DER 编码的
        /// SEQUENCE{r, s}。`id` 为 SM2 用户标识（双 ID 语义见模块文档）。
        /// OS 熵不可用返回 `Error::EntropyFailed`。
        pub fn sign(&self, id: &[u8], message: &[u8]) -> Result<Vec<u8>, crate::Error> {
            let e = self.digest_e(id, message)?;
            for _ in 0..GEN_ATTEMPTS {
                let mut seed = [0u8; 2 * SEED_LEN];
                crate::entropy::fill(&mut seed)?;
                let k = S::from_bytes_be_mod(&seed);
                seed.zeroize(); // 熵衍生的 nonce 材料，导入后零化
                if k.is_zero() {
                    continue;
                }
                if let Some(sig) = self.try_sign(&e, &k)? {
                    return Ok(sig);
                }
                // r=0 / r+k=n / s=0：概率 ~2⁻²⁵⁶，重抽 k（GB/T A5/A7）。
            }
            Err(crate::Error::EntropyFailed)
        }

        /// **测试/向量专用**：固定 nonce k 的确定性签名入口（生产
        /// 路径必须用 [`SigningKey::sign`] 的随机 k）。k 必须严格属于
        /// [1, n−1]；k 触发 r=0 / r+k=n / s=0 退化时返回 `InvalidInput`。
        ///
        /// # 安全警告
        ///
        /// 调用方必须保证 k 来自密码学安全随机源且**每个签名唯一**。
        /// 固定、可预测或重复的 k 会直接泄漏私钥 d（SM2/ECDSA 通用
        /// 结论）；本入口只为 ACVP/官方向量复现而公开，生产代码不得使用。
        #[doc(hidden)]
        pub fn sign_with_k_for_test(
            &self,
            id: &[u8],
            message: &[u8],
            k: &[u8; SEED_LEN],
        ) -> Result<Vec<u8>, crate::Error> {
            let n_be = n_bytes_be();
            // k ≥ n 拒绝（全等即 k = n 也拒绝——先假设 ≥，遇到更小
            // 字节才推翻；k = 0 由 nonzero 检查拒绝）。
            let mut ge_n = true;
            let mut nonzero = false;
            for i in 0..SEED_LEN {
                if k[i] < n_be[i] {
                    ge_n = false;
                    break;
                }
                if k[i] > n_be[i] {
                    break;
                }
            }
            for &b in k {
                nonzero |= b != 0;
            }
            if ge_n || !nonzero {
                return Err(crate::Error::InvalidInput);
            }
            let e = self.digest_e(id, message)?;
            let k_s = S::from_bytes_be_mod(k); // k < n，无损
            self.try_sign(&e, &k_s)?.ok_or(crate::Error::InvalidInput)
        }

        /// e = SM3(ZA‖M)（mod n 导入；ZA 含公钥，经懒缓存取公钥点）。
        fn digest_e(&self, id: &[u8], message: &[u8]) -> Result<S, crate::Error> {
            let (px, py) = self.public_point()?;
            let za = za(id, &px, &py)?;
            let mut h = Sm3::new();
            h.update(&za);
            h.update(message);
            Ok(S::from_bytes_be_mod(&h.finalize()))
        }

        /// 单次签名尝试：`Ok(None)` = r/s 退化需重抽 k。
        fn try_sign(&self, e: &S, k: &S) -> Result<Option<Vec<u8>>, crate::Error> {
            let d_m = S::from_raw(self.d);
            let (x1, _) = crv::mul_base(&k.to_raw())?;
            let r = e.add(&S::from_bytes_be_mod(&x1.to_bytes_be()));
            // GB/T 32918.2 A5：r=0 或 r+k=n 重试。
            if r.is_zero() || r.add(k).is_zero() {
                return Ok(None);
            }
            let s = S::one().add(&d_m).invert().mul(&k.sub(&r.mul(&d_m)));
            // A7：s=0 重试。
            if s.is_zero() {
                return Ok(None);
            }
            Ok(Some(super::encode_der_sig(
                &r.to_bytes_be(),
                &s.to_bytes_be(),
            )))
        }
    }

    impl Drop for SigningKey {
        fn drop(&mut self) {
            self.d.fill(0);
        }
    }

    impl std::fmt::Debug for SigningKey {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("sm2::SigningKey")
        }
    }

    /// ZA = SM3(ENTL‖ID‖a‖b‖Gx‖Gy‖Px‖Py)（GB/T 32918.2 §5.5）。
    /// 曲线参数全部由域常数派生（a = p−3），不手抄字节。
    /// ENTL 为 16 比特比特长——ID 超过 8191 字节返回 `InvalidInput`。
    fn za(id: &[u8], px: &crv::F, py: &crv::F) -> Result<[u8; 32], crate::Error> {
        if id.len() > 8191 {
            return Err(crate::Error::InvalidInput);
        }
        let entl = ((id.len() as u16) * 8).to_be_bytes();
        let a = crv::F::zero().sub(&crv::F::three()); // a = −3 mod p
        let mut h = Sm3::new();
        h.update(&entl);
        h.update(id);
        h.update(&a.to_bytes_be());
        h.update(&crv::curve_b().to_bytes_be());
        h.update(&crv::gx().to_bytes_be());
        h.update(&crv::gy().to_bytes_be());
        h.update(&px.to_bytes_be());
        h.update(&py.to_bytes_be());
        Ok(h.finalize())
    }

    /// 模数 n 的规范 BE 字节（S::P 即 n 的普通形式 limbs；严禁经
    /// from_raw/to_raw 转换——模数在 mod n 下映射为 0，ECDSA 同款注记）。
    fn n_bytes_be() -> [u8; SEED_LEN] {
        let mut out = [0u8; SEED_LEN];
        for j in 0..S::LIMBS {
            out[(S::LIMBS - 1 - j) * 8..(S::LIMBS - j) * 8].copy_from_slice(&S::P[j].to_be_bytes());
        }
        out
    }

    /// 解析 DER 签名并返回 (r, s) 的定长 BE 形式（与 ECDSA parse_sig
    /// 同形态：严格最短编码、r/s ∈ [1, n−1]、无尾随字节）。
    fn parse_sig(signature_der: &[u8]) -> Result<([u8; SEED_LEN], [u8; SEED_LEN]), crate::Error> {
        let (rs_body, rest) = crate::der::sequence(signature_der)?;
        if !rest.is_empty() {
            return Err(crate::Error::InvalidInput);
        }
        let (r_bytes, rest) = crate::der::integer(rs_body)?;
        let (s_bytes, rest2) = crate::der::integer(rest)?;
        if !rest2.is_empty() || r_bytes.len() > SEED_LEN || s_bytes.len() > SEED_LEN {
            return Err(crate::Error::VerificationFailed);
        }
        let mut rb = [0u8; SEED_LEN];
        rb[SEED_LEN - r_bytes.len()..].copy_from_slice(r_bytes);
        let mut sb = [0u8; SEED_LEN];
        sb[SEED_LEN - s_bytes.len()..].copy_from_slice(s_bytes);
        let n_bytes = n_bytes_be();
        // r/s ≥ n 拒绝（全等即 = n 也拒绝）。
        let mut r_ge_n = true;
        for i in 0..SEED_LEN {
            if rb[i] < n_bytes[i] {
                r_ge_n = false;
                break;
            }
            if rb[i] > n_bytes[i] {
                break;
            }
        }
        let mut s_ge_n = true;
        for i in 0..SEED_LEN {
            if sb[i] < n_bytes[i] {
                s_ge_n = false;
                break;
            }
            if sb[i] > n_bytes[i] {
                break;
            }
        }
        if r_ge_n || s_ge_n {
            return Err(crate::Error::VerificationFailed);
        }
        if rb == [0u8; SEED_LEN] || sb == [0u8; SEED_LEN] {
            return Err(crate::Error::VerificationFailed);
        }
        Ok((rb, sb))
    }

    /// SM2 验证公钥。
    ///
    /// 唯一构造路径 [`VerifyKey::from_sec1_point`]：输入必须是
    /// **未压缩 SEC1 点**（`0x04 ‖ X ‖ Y`），不含 SPKI 包装——
    /// X.509 剥离由调用方完成（rustls 适配层透传 webpki 的
    /// `key_value`，ECDSA 同款约定）。
    pub struct VerifyKey {
        qx: crv::F,
        qy: crv::F,
    }

    impl std::fmt::Debug for VerifyKey {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("sm2::VerifyKey")
        }
    }

    impl VerifyKey {
        /// 解析未压缩 SEC1 点（含规范性与在曲线校验）。
        pub fn from_sec1_point(bytes: &[u8]) -> Result<Self, crate::Error> {
            let (qx, qy) = crv::parse_public(bytes)?;
            Ok(Self { qx, qy })
        }

        /// 验证 DER 编码的 SM2 签名（GB/T 32918.2 §7）：
        /// t = (r+s) mod n ≠ 0，(x₁,y₁) = s·G + t·P，R = (e+x₁) mod n
        /// 与 r 比对。`id` 必须与签名时一致（双 ID 语义见模块文档）。
        pub fn verify(
            &self,
            id: &[u8],
            message: &[u8],
            signature_der: &[u8],
        ) -> Result<(), crate::Error> {
            let (rb, sb) = parse_sig(signature_der)?;
            let za = za(id, &self.qx, &self.qy)?;
            let mut h = Sm3::new();
            h.update(&za);
            h.update(message);
            let e = S::from_bytes_be_mod(&h.finalize());
            let r_s = S::from_bytes_be_mod(&rb);
            let s_s = S::from_bytes_be_mod(&sb);

            let t = r_s.add(&s_s);
            if t.is_zero() {
                return Err(crate::Error::VerificationFailed);
            }
            // 公开数据路径：s·G 与 t·P（mul_point_pub 入口 k mod n
            // 规范化，AGENTS §9 注记）。
            let p1 = crv::mul_point_pub(&s_s.to_raw(), &crv::gx(), &crv::gy());
            if p1.is_infinity() {
                return Err(crate::Error::VerificationFailed);
            }
            let p2 = crv::mul_point_pub(&t.to_raw(), &self.qx, &self.qy);
            if p2.is_infinity() {
                return Err(crate::Error::VerificationFailed);
            }
            let (x1, _) =
                crv::add_points_affine_pub(&crv::to_affine_pub(&p1), &crv::to_affine_pub(&p2))?;
            let r_prime = e.add(&S::from_bytes_be_mod(&x1.to_bytes_be()));
            if r_prime == r_s {
                Ok(())
            } else {
                Err(crate::Error::VerificationFailed)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Ed25519（RFC 8032）——FIPS 非批准
// ---------------------------------------------------------------------------

/// Ed25519 命名空间。
pub mod ed25519 {
    use super::*;
    use crate::fields::Fp25519ScalarL as ScL;

    /// 私钥种子字节数。
    pub const SEED_LEN: usize = 32;
    /// 公钥字节数。
    pub const PUBLIC_KEY_LEN: usize = 32;
    /// 签名字节数。
    pub const SIGNATURE_LEN: usize = 64;

    /// 基点压缩编码（RFC 8032：y = 4/5，x 为偶）。
    pub(crate) const G_COMPRESSED: [u8; 32] = [
        0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
        0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
        0x66, 0x66,
    ];

    /// 扭曲 Edwards 曲线参数 d（= −121665/121666），首次调用时推导、
    /// 之后缓存（`OnceLock`）。派生含一次 Fermat 模逆（~253 次平方 +
    /// ~250 次乘法）——旧形态每次调用重算，而每次点加法都要用 2d，
    /// 256 轮 double-and-add 即 ~1024 次重推导（Ed25519 sign/verify
    /// 26 ms 的主导项，2026-09 性能修复）。d 是公开的曲线常数（非
    /// 秘密），缓存无零化/常数时间顾虑；值由同一派生式计算，与旧
    /// 实现逐位一致。
    pub(crate) fn curve_d() -> &'static Fp25519 {
        static D: OnceLock<Fp25519> = OnceLock::new();
        D.get_or_init(|| {
            let um = Fp25519::from_raw([121665, 0, 0, 0]);
            let vm = Fp25519::from_raw([121666, 0, 0, 0]);
            um.neg().mul(&vm.invert())
        })
    }

    /// 扩展坐标点 (X : Y : Z : T)，恒等元 = (0, 1, 1, 0)。
    #[derive(Clone, Copy)]
    pub(crate) struct Point {
        pub(crate) x: Fp25519,
        pub(crate) y: Fp25519,
        pub(crate) z: Fp25519,
        pub(crate) t: Fp25519,
    }

    impl Point {
        pub(crate) fn identity() -> Self {
            Self {
                x: Fp25519::zero(),
                y: Fp25519::one(),
                z: Fp25519::one(),
                t: Fp25519::zero(),
            }
        }

        /// 统一加法（add-2008-hwcd-3，a = −1）。
        pub(crate) fn add(&self, other: &Self) -> Self {
            let dd = curve_d().add(curve_d());
            let a = self.y.sub(&self.x).mul(&other.y.sub(&other.x));
            let b = self.y.add(&self.x).mul(&other.y.add(&other.x));
            let c = self.t.mul(&other.t).mul(&dd);
            let d = self.z.add(&self.z).mul(&other.z);
            let e = b.sub(&a);
            let f = d.sub(&c);
            let g = d.add(&c);
            let h = b.add(&a);
            Self {
                x: e.mul(&f),
                y: g.mul(&h),
                z: f.mul(&g),
                t: e.mul(&h),
            }
        }

        fn double(&self) -> Self {
            self.add(self)
        }

        /// 压缩编码。
        pub(crate) fn compress(&self) -> [u8; 32] {
            // 扩展坐标仿射转换：x = X/Z，y = Y/Z（不是 Jacobian 的 Z²/Z³）
            let zinv = self.z.invert();
            let x = self.x.mul(&zinv);
            let y = self.y.mul(&zinv);
            let mut out = y.to_bytes_le();
            // 符号位 = 仿射 x（规范普通形式）的奇偶；必须先转出 Montgomery 形式
            out[31] |= ((x.to_raw()[0] & 1) as u8) << 7;
            out
        }
    }

    /// 从 32 字节压缩编码恢复点（含在曲线校验）。
    pub(crate) fn decompress(bytes: &[u8; 32]) -> Result<Point, crate::Error> {
        let mut y_bytes = *bytes;
        let sign = y_bytes[31] >> 7;
        y_bytes[31] &= 127;
        let y = {
            let mut limbs = [0u64; 4];
            for j in 0..4 {
                let mut w = [0u8; 8];
                w.copy_from_slice(&y_bytes[j * 8..j * 8 + 8]);
                limbs[j] = u64::from_le_bytes(w);
            }
            // 非规范编码拒绝（RFC 8032 §5.1.3 步骤 2/3；与 dalek 严格
            // 模式一致）：y ∈ [p, 2^255) 不是合法编码，宽容归约会给同一
            // 签名/公钥留下第二种编码（malleability 面）。
            if Fp25519::geq_canonical(&limbs) {
                return Err(crate::Error::VerificationFailed);
            }
            // 统一转换到 Montgomery 形式（后续运算均为 Montgomery 域）
            Fp25519::from_raw(limbs)
        };
        // x² = (y² − 1) / (d·y² + 1)，RFC 8032 §5.1.3 恢复配方
        let d = curve_d();
        let y2 = y.square();
        let u = y2.sub(&Fp25519::one());
        let v = d.mul(&y2).add(&Fp25519::one());
        let v3 = v.square().mul(&v);
        let v7 = v3.square().mul(&v);
        let uv7 = u.mul(&v7);
        let e = [
            0xfffffffffffffffd,
            0xffffffffffffffff,
            0xffffffffffffffff,
            0x0fffffffffffffff,
        ]; // (q−5)/8
        let pow_e = uv7.pow(&e);
        let mut x = u.mul(&v3).mul(&pow_e);
        let vx2 = v.mul(&x.square());
        if vx2 == u {
            // 有效
        } else if vx2 == u.neg() {
            // x *= 2^((q−1)/4)
            let e2 = [
                0xfffffffffffffffb,
                0xffffffffffffffff,
                0xffffffffffffffff,
                0x1fffffffffffffff,
            ]; // (q−1)/4 = 2^253 − 5
            x = x.mul(&Fp25519::from_raw([2, 0, 0, 0]).pow(&e2));
        } else {
            return Err(crate::Error::VerificationFailed);
        }
        // 符号修正：比较仿射 x 的规范奇偶（to_raw 先出 Montgomery 形式）。
        // RFC 8032 §5.1.3：奇偶必须与符号位一致——x=0 且 sign=1 无法通过
        // 取负满足（-0 = 0，奇偶仍为 0），必须拒绝解码。
        let neg = ((x.to_raw()[0] ^ u64::from(sign)) & 1).wrapping_neg();
        x = Fp25519::select(neg, &x.neg(), &x);
        if (x.to_raw()[0] ^ u64::from(sign)) & 1 == 1 {
            return Err(crate::Error::VerificationFailed);
        }
        Ok(Point {
            x,
            y,
            z: Fp25519::one(),
            t: x.mul(&y),
        })
    }

    /// 标量乘（倍加 + 统一加法，天然处理所有例外输入）。
    pub(crate) fn scalar_mult(k_bytes: &[u8; 32], base: &Point) -> Point {
        let mut acc = Point::identity();
        for i in (0..256).rev() {
            acc = acc.double();
            let bit = ((k_bytes[i / 8] >> (i % 8)) & 1) as u64;
            let bit_mask = bit.wrapping_neg();
            let sum = acc.add(base);
            acc = Point {
                x: Fp25519::select(bit_mask, &sum.x, &acc.x),
                y: Fp25519::select(bit_mask, &sum.y, &acc.y),
                z: Fp25519::select(bit_mask, &sum.z, &acc.z),
                t: Fp25519::select(bit_mask, &sum.t, &acc.t),
            };
        }
        acc
    }

    /// 标准基点 G（`G_COMPRESSED` 解压，首次调用后缓存——解压含一次
    /// 模幂（sqrt），旧形态每次 public_key/sign/verify 都重做）。G 是
    /// 公开曲线常数，缓存无零化/常数时间顾虑。
    pub(crate) fn base_point() -> Point {
        static G: OnceLock<Point> = OnceLock::new();
        *G.get_or_init(|| decompress(&G_COMPRESSED).expect("standard base point"))
    }

    /// 私钥种子（`ZeroizeOnDrop`）。
    #[derive(Clone)]
    pub struct SigningKey {
        seed: [u8; 32],
    }

    impl SigningKey {
        /// 本算法在 FIPS 140-3 下的批准状态。
        pub const APPROVAL: crate::Approval = crate::Approval::NonApproved;

        /// 生成新密钥（OS 熵直读；M5 起批准模式走边界内 CTR-DRBG）。
        pub fn generate() -> Result<Self, crate::Error> {
            let mut seed = [0u8; 32];
            crate::entropy::fill(&mut seed)?;
            Ok(Self { seed })
        }

        /// 由种子构造（测试/向量入口）。
        pub fn from_seed(seed: [u8; 32]) -> Self {
            Self { seed }
        }

        /// 公钥（32 字节压缩）。
        pub fn public_key(&self) -> [u8; 32] {
            let h = Sha512::one_shot(&self.seed);
            let mut a = [0u8; 32];
            a.copy_from_slice(&h[..32]);
            a[0] &= 248;
            a[31] &= 127;
            a[31] |= 64;
            scalar_mult(&a, &base_point()).compress()
        }

        /// 对消息签名（PureEdDSA，64 字节：R || S）。
        pub fn sign(&self, message: &[u8]) -> [u8; 64] {
            let h = Sha512::one_shot(&self.seed);
            let mut a = [0u8; 32];
            a.copy_from_slice(&h[..32]);
            a[0] &= 248;
            a[31] &= 127;
            a[31] |= 64;
            let a_s = ScL::from_bytes_le_mod(&a);
            let prefix = &h[32..64];

            // r = H(prefix || M) mod L
            let mut rh = Sha512::new();
            rh.update(prefix);
            rh.update(message);
            let r_digest = rh.finalize();
            let r = ScL::from_bytes_le_mod(&r_digest);
            let big_r = scalar_mult(&r.to_bytes_le(), &base_point()).compress();

            // k = H(R || A || M) mod L
            let mut kh = Sha512::new();
            kh.update(&big_r);
            kh.update(&self.public_key());
            kh.update(message);
            let k_digest = kh.finalize();
            let k = ScL::from_bytes_le_mod(&k_digest);

            // S = (r + k·a) mod L
            let s = r.add(&k.mul(&a_s));
            let s_le = s.to_bytes_le();

            let mut sig = [0u8; 64];
            sig[..32].copy_from_slice(&big_r);
            sig[32..].copy_from_slice(&s_le);
            sig
        }
    }

    impl Drop for SigningKey {
        fn drop(&mut self) {
            self.seed.fill(0);
        }
    }

    impl std::fmt::Debug for SigningKey {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("ed25519::SigningKey")
        }
    }

    /// Ed25519 验证公钥。
    ///
    /// 唯一构造路径 [`VerifyKey::from_raw_bytes`]：输入是 32 字节
    /// 压缩编码（RFC 8032 §5.1.5，含规范性与在曲线校验）。
    #[derive(Clone, Copy)]
    pub struct VerifyKey {
        bytes: [u8; 32],
    }

    impl std::fmt::Debug for VerifyKey {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("ed25519::VerifyKey")
        }
    }

    impl VerifyKey {
        /// 解析 32 字节压缩公钥编码。
        pub fn from_raw_bytes(public_key: &[u8]) -> Result<Self, crate::Error> {
            if public_key.len() != PUBLIC_KEY_LEN {
                return Err(crate::Error::InvalidInput);
            }
            let mut bytes = [0u8; PUBLIC_KEY_LEN];
            bytes.copy_from_slice(public_key);
            // 构造期校验规范性与在曲线（验证期 decompress 确定性地成功）
            decompress(&bytes)?;
            Ok(Self { bytes })
        }

        /// 验证 64 字节 Ed25519 签名。
        pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), crate::Error> {
            if signature.len() != SIGNATURE_LEN {
                return Err(crate::Error::InvalidInput);
            }
            let a_bytes = self.bytes;
            let a_pt = decompress(&a_bytes)?;

            let mut r_bytes = [0u8; 32];
            r_bytes.copy_from_slice(&signature[..32]);
            let r_pt = decompress(&r_bytes)?;

            // S 必须规范（0 ≤ S < L）：LE 字节自最高位比较；全部相等（S == L）也拒绝
            let l_bytes: [u8; 32] = [
                0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
                0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
            ];
            let mut s_lt_l = false;
            for i in (0..32).rev() {
                if signature[32 + i] < l_bytes[i] {
                    s_lt_l = true;
                    break;
                }
                if signature[32 + i] > l_bytes[i] {
                    return Err(crate::Error::VerificationFailed);
                }
            }
            if !s_lt_l {
                return Err(crate::Error::VerificationFailed);
            }
            let mut s_bytes = [0u8; 32];
            s_bytes.copy_from_slice(&signature[32..]);
            let s_s = ScL::from_bytes_le_mod(&s_bytes);

            let mut kh = Sha512::new();
            kh.update(&signature[..32]);
            kh.update(&a_bytes);
            kh.update(message);
            let k_digest = kh.finalize();
            let k = ScL::from_bytes_le_mod(&k_digest);

            // [S]G == R + [k]A
            let lhs = scalar_mult(&s_s.to_bytes_le(), &base_point());
            let ka = scalar_mult(&k.to_bytes_le(), &a_pt);
            let rhs = r_pt.add(&ka);
            if lhs.compress() == rhs.compress() {
                Ok(())
            } else {
                Err(crate::Error::VerificationFailed)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// RSA（M4b/M4c：固定宽度大数模幂 + CRT + 盲化 + PKCS#1 v1.5/PSS，RFC 8017）
// ---------------------------------------------------------------------------

/// RSA 签名/验证（RSASSA-PKCS1-v1_5 与 RSASSA-PSS，RFC 8017）。
///
/// 批准状态：FIPS 批准（FIPS 186-5 RSASSA；TLS 1.3 首选 PSS）。
///
/// 安全：
/// - 私钥运算走 CRT（p/q 各自模幂，Garner 重组），指数位经掩码选择，
///   对秘密指数常数时间（见 `rsabig` 模块）；Garner 回绕修正为
///   常数时间掩码选择；
/// - 乘法盲化（Kocher，M4c）：每次签名取单次使用随机 r ∈ [1, n)
///   （OS 熵 + 拒绝采样），先算 EM′ = EM·rᵉ mod n 的 CRT 私钥运算，
///   再乘 r⁻¹ 去盲——CRT 内全部中间值随 r 随机化，秘密与观测
///   时序/访存解耦；r⁻¹ 经变量时间 binary xgcd 求得，输入为单次
///   随机值与公开模数，时序不泄露可利用信息（Go/OpenSSL 同实践，
///   见 `rsabig::mod_inverse_odd`）；r 与盲化中间值退出前零化；
/// - 验证 padding 检查严格，一切失败归一化为
///   [`Error::VerificationFailed`](crate::Error::VerificationFailed)；
/// - 模长 < 2048 位拒绝（[`crate::sign::rsa::MIN_MODULUS_LEN`]），
///   > 4096 位拒绝（受 `rsabig::MAX_LIMBS` 限制）；
/// - 密钥装载做结构校验：p·q = n、q·qInv ≡ 1 (mod p)、dp < p、
///   dq < q、qInv < p、n/p/q 为奇数、e ≥ 3 且为奇数；不做素性检测
///   （密钥来源为本机信任输入，素性由密钥生成方保证）。
pub mod rsa {
    use crate::ct::zeroize::Zeroize;
    use crate::rsabig;
    use crate::sha2::{Sha256, Sha384, Sha512};

    /// 盲化因子采样/求逆的最大尝试次数。每轮拒绝概率 ≤ 1/2
    /// （n 顶位为 1），128 轮全部失败概率 ≤ 2⁻¹²⁸，视为熵源异常。
    const BLIND_ATTEMPTS: usize = 128;

    /// 最短允许的模长字节数（2048 位）。
    pub const MIN_MODULUS_LEN: usize = 256;
    /// 最长支持的模长字节数（4096 位）。
    pub const MAX_MODULUS_LEN: usize = rsabig::MAX_LIMBS * 8;

    /// 返回 `bytes` 中首个非零字节的下标；全零时返回 `len`。
    fn strip_leading_zeros(bytes: &[u8]) -> usize {
        bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len())
    }

    /// DER 长度编码（短形式 / 长形式）。
    fn push_der_length(out: &mut Vec<u8>, len: usize) {
        if len < 0x80 {
            out.push(len as u8);
            return;
        }
        let be = len.to_be_bytes();
        let first = strip_leading_zeros(&be);
        let used = &be[first..];
        out.push(0x80 | used.len() as u8);
        out.extend_from_slice(used);
    }

    /// DER 正整数编码：最小大端内容，最高位为 1 时补 0x00。
    fn push_der_integer(out: &mut Vec<u8>, bytes: &[u8]) {
        out.push(0x02); // INTEGER
        let pad = bytes.first().is_some_and(|b| b & 0x80 != 0);
        push_der_length(out, usize::from(pad) + bytes.len());
        if pad {
            out.push(0);
        }
        out.extend_from_slice(bytes);
    }

    /// RSA 私钥（CRT 参数；`Drop` 零化秘密分量）。
    #[derive(Clone)]
    pub struct SigningKey {
        n_len: usize,
        n_bytes: usize,
        em_mask: u8,
        // 公开参数（盲化的预乘 rᵉ 与去盲 r⁻¹ 在 mod n 下进行）
        n: Vec<u64>,
        e: Vec<u64>,
        e_bits: usize,
        n0_n: u64,
        r2_n: Vec<u64>,
        // 秘密参数（CRT）
        p: Vec<u64>,
        q: Vec<u64>,
        dp: Vec<u64>,
        dq: Vec<u64>,
        qinv: Vec<u64>,
        n0_p: u64,
        r2_p: Vec<u64>,
        n0_q: u64,
        r2_q: Vec<u64>,
        pl: usize,
    }

    impl SigningKey {
        /// 本算法在 FIPS 140-3 下的批准状态。
        pub const APPROVAL: crate::Approval = crate::Approval::Approved;

        /// 从 PKCS#8 DER（内层 PKCS#1 RSAPrivateKey）解析。模长 < 2048 位
        /// 返回 [`Error::Unsupported`](crate::Error::Unsupported)。
        pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, crate::Error> {
            match crate::der::parse_pkcs8_private_key(der)? {
                crate::der::ParsedPrivateKey::RsaPkcs1(pkcs1) => Self::from_pkcs1_der(&pkcs1),
                _ => Err(crate::Error::InvalidInput),
            }
        }

        /// 解析 PKCS#1 RSAPrivateKey DER 并做结构一致性校验
        ///（rustls KeyProvider 的 PKCS#1 入口）。
        ///
        /// 装载期校验层级（对齐 BoringSSL 解析期检查 / RFC 8017）：
        /// 模长 2048..=4096 字节、n/e/p/q 奇、e ∈ [3, 2^64)、
        /// p·q = n、CRT 分量范围（dp < p、dq < q、qInv < p、全部
        /// ≥ 2）、d ↔ CRT 一致（d mod (p−1) == dp 且 d mod (q−1) ==
        /// dq，等式强制完全约简）、e·d ≡ 1 mod lcm(p−1, q−1)、
        /// q·qInv ≡ 1 mod p。素性、√2 下界、|p−q| 距离与 n 小因子
        /// 检验属 SP 800-56B 密钥生成层级，不在装载路径（见
        /// docs/VECTOR-PROVENANCE.md 的权威实现校验语义对照）。
        pub fn from_pkcs1_der(der: &[u8]) -> Result<Self, crate::Error> {
            let (seq, rest) = crate::der::sequence(der)?;
            if !rest.is_empty() {
                return Err(crate::Error::InvalidInput);
            }
            let (version, rest) = crate::der::integer(seq)?;
            if version.len() != 1 || version[0] != 0 {
                return Err(crate::Error::InvalidInput);
            }
            // RSAPrivateKey ::= SEQUENCE { version, n, e, d, p, q,
            //   d mod p-1, d mod q-1, qInv, otherPrimeInfos [0] OPTIONAL }
            let (n_b, rest) = crate::der::integer(rest)?;
            let (e_b, rest) = crate::der::integer(rest)?;
            let (d_b, rest) = crate::der::integer(rest)?;
            let (p_b, rest) = crate::der::integer(rest)?;
            let (q_b, rest) = crate::der::integer(rest)?;
            let (dp_b, rest) = crate::der::integer(rest)?;
            let (dq_b, rest) = crate::der::integer(rest)?;
            let (qinv_b, rest) = crate::der::integer(rest)?;
            // 多素数扩展不支持
            if !rest.is_empty() {
                return Err(crate::Error::InvalidInput);
            }

            // 模长范围
            let n_bytes = n_b.len();
            if n_bytes < MIN_MODULUS_LEN {
                return Err(crate::Error::Unsupported);
            }
            if n_bytes > MAX_MODULUS_LEN {
                return Err(crate::Error::InvalidInput);
            }
            let n_len = n_bytes.div_ceil(8);
            let pl = n_len.div_ceil(2);
            // EM 左端必须清零的位数 = 8·emLen − emBits（emBits = modBits − 1）
            let n_bitlen = 8 * n_bytes - n_b[0].leading_zeros() as usize;
            let em_left_bits = 8 * n_bytes + 1 - n_bitlen;
            let em_mask: u8 = (0xffu32 >> em_left_bits) as u8;

            let mut n = vec![0u64; n_len];
            rsabig::os2ip_be(n_b, &mut n);
            if n[0] & 1 == 0 {
                return Err(crate::Error::InvalidInput); // n 必须为奇
            }

            // e：≤ 8 字节、奇数且 ≥ 3
            if e_b.is_empty() || e_b.len() > 8 {
                return Err(crate::Error::InvalidInput);
            }
            let mut e = vec![0u64; 1];
            rsabig::os2ip_be(e_b, &mut e);
            if e[0] < 3 || e[0] & 1 == 0 {
                return Err(crate::Error::InvalidInput);
            }

            // p、q：≤ pl limbs、奇数
            if p_b.len() > pl * 8 || q_b.len() > pl * 8 {
                return Err(crate::Error::InvalidInput);
            }
            let mut p = vec![0u64; pl];
            let mut q = vec![0u64; pl];
            rsabig::os2ip_be(p_b, &mut p);
            rsabig::os2ip_be(q_b, &mut q);
            if p[0] & 1 == 0
                || q[0] & 1 == 0
                || p.iter().all(|&x| x == 0)
                || q.iter().all(|&x| x == 0)
            {
                return Err(crate::Error::InvalidInput);
            }

            // dp < p、dq < q、qInv < p
            if dp_b.len() > pl * 8 || dq_b.len() > pl * 8 || qinv_b.len() > pl * 8 {
                return Err(crate::Error::InvalidInput);
            }
            let mut dp = vec![0u64; pl];
            let mut dq = vec![0u64; pl];
            let mut qinv = vec![0u64; pl];
            rsabig::os2ip_be(dp_b, &mut dp);
            rsabig::os2ip_be(dq_b, &mut dq);
            rsabig::os2ip_be(qinv_b, &mut qinv);
            if rsabig::geq(&dp, &p) || rsabig::geq(&dq, &q) || rsabig::geq(&qinv, &p) {
                return Err(crate::Error::InvalidInput);
            }

            // p·q = n
            let pq = rsabig::mul_full(&p, &q);
            if pq[..n_len] != n[..] || pq[n_len..].iter().any(|&x| x != 0) {
                return Err(crate::Error::InvalidInput);
            }

            // CRT 分量下界：dp、dq、qInv ≥ 2（0/1 不可能满足同余合同；
            // 与上方上界一起构成完整的范围检查，对齐 BoringSSL 解析期
            // `RSA_check_key` 层级的"每个 CRT 分量 +1 必失败"）。
            for v in [&dp, &dq, &qinv] {
                if v[0] < 2 && v[1..].iter().all(|&x| x == 0) {
                    return Err(crate::Error::InvalidInput);
                }
            }

            // d ↔ CRT 一致性 + 私钥指数合同（装载期一次；对齐
            // BoringSSL 解析期"d+1 / d 垃圾值必拒绝"与 RFC 8017 的
            // d·e ≡ 1 mod λ(n) 定义）：
            //   d mod (p−1) == dp 且 d mod (q−1) == dq（等式同时强制
            //   完全约简：dP + (p−1) 形态的未约简编码在 dp < p 下仍会
            //   被等式拒绝）；
            //   e·d ≡ 1 (mod lcm(p−1, q−1)) —— 由 mod (p−1) 与 mod
            //   (q−1) 两个检查合成（x ≡ 1 mod lcm ⟺ x ≡ 1 mod 两者），
            //   无需实现大数长除。
            // 时机说明：本块操作密钥文件材料、装载时一次，不涉消息级
            // 秘密（与 OpenSSL 非认证校验层级同级；常数时间纪律针对
            // 每消息秘密运算，见 §5.1）。
            if d_b.len() > n_bytes + 8 {
                // d0 < λ < n 需 n_bytes 字节；+8 容纳 d0 + k·λ 的合理
                // 表示（k < 2^64），更长必然是垃圾或放大输入。
                return Err(crate::Error::InvalidInput);
            }
            let mut d = vec![0u64; n_len + 1];
            rsabig::os2ip_be(d_b, &mut d);

            // p、q 为奇 → p−1 / q−1 仅需清 limb0 最低位
            let mut pm1 = p.clone();
            pm1[0] &= !1u64;
            let mut qm1 = q.clone();
            qm1[0] &= !1u64;

            let mut rem = vec![0u64; pl];
            rsabig::reduce_limbs(&d, &pm1, &mut rem);
            if rem != dp {
                return Err(crate::Error::InvalidInput);
            }
            rsabig::reduce_limbs(&d, &qm1, &mut rem);
            if rem != dq {
                return Err(crate::Error::InvalidInput);
            }

            let mut e_ext = vec![0u64; d.len()];
            e_ext[0] = e[0];
            let mut prod = rsabig::mul_full(&d, &e_ext);
            rsabig::reduce_limbs(&prod, &pm1, &mut rem);
            if rem[0] != 1 || rem[1..].iter().any(|&x| x != 0) {
                return Err(crate::Error::InvalidInput);
            }
            rsabig::reduce_limbs(&prod, &qm1, &mut rem);
            if rem[0] != 1 || rem[1..].iter().any(|&x| x != 0) {
                return Err(crate::Error::InvalidInput);
            }
            // 校验缓冲全部派生自密钥材料，离开前零化（错误路径不在此
            // 处理，与上方 pq 中间积的既有层级一致）。
            d.zeroize();
            e_ext.zeroize();
            prod.zeroize();
            rem.zeroize();
            pm1.zeroize();
            qm1.zeroize();

            // Montgomery 常数（CRT 侧 + 盲化用的 n 侧）
            let n0_p = rsabig::n0_inv(p[0]);
            let n0_q = rsabig::n0_inv(q[0]);
            let r2_p = rsabig::compute_r2(&p);
            let r2_q = rsabig::compute_r2(&q);
            let n0_n = rsabig::n0_inv(n[0]);
            let r2_n = rsabig::compute_r2(&n);
            let e_bits = 64 - e[0].leading_zeros() as usize;

            // q·qInv ≡ 1 (mod p)
            let mut mq = vec![0u64; pl];
            let mut mqinv = vec![0u64; pl];
            rsabig::to_mont(&q, &r2_p, &p, n0_p, &mut mq);
            rsabig::to_mont(&qinv, &r2_p, &p, n0_p, &mut mqinv);
            let mut chk = vec![0u64; pl];
            rsabig::mont_mul(&mq, &mqinv, &p, n0_p, &mut chk);
            rsabig::from_mont(&mut chk, &p, n0_p);
            if chk[0] != 1 || chk[1..].iter().any(|&x| x != 0) {
                return Err(crate::Error::InvalidInput);
            }

            Ok(Self {
                n_len,
                n_bytes,
                em_mask,
                n,
                e,
                e_bits,
                n0_n,
                r2_n,
                p,
                q,
                dp,
                dq,
                qinv,
                n0_p,
                r2_p,
                n0_q,
                r2_q,
                pl,
            })
        }

        /// 均匀采样 r ∈ [1, n)：OS 熵 + 拒绝采样（n 顶位为 1，每轮
        /// 拒绝概率 ≤ 1/2）。任何失败路径上 `out` 与采样缓冲均已零化。
        fn sample_blinding_factor(&self, out: &mut [u64]) -> Result<(), crate::Error> {
            debug_assert_eq!(out.len(), self.n_len);
            let mut buf = vec![0u8; self.n_bytes];
            for _ in 0..BLIND_ATTEMPTS {
                if let Err(e) = crate::entropy::fill(&mut buf) {
                    buf.zeroize();
                    out.zeroize();
                    return Err(e);
                }
                rsabig::os2ip_be(&buf, out);
                let zero = out.iter().all(|&w| w == 0);
                if !zero && !rsabig::geq(out, &self.n) {
                    buf.zeroize();
                    return Ok(());
                }
            }
            buf.zeroize();
            out.zeroize();
            Err(crate::Error::EntropyFailed)
        }

        /// CRT 私钥运算：m^d mod n（m 为普通形式 limbs 且 m < n，
        /// 返回 n_len limbs）。本函数的输入应为**盲化后**的值——
        /// 内部中间值（mp/mq/sp/sq/h 等）随盲化因子随机化；
        /// 秘密中间缓冲退出前零化。
        fn crt(&self, m: &[u64]) -> Vec<u64> {
            let l = self.pl;
            let nl = self.n_len;

            let mut mp = vec![0u64; l];
            rsabig::reduce_limbs(m, &self.p, &mut mp);
            let mut mq = vec![0u64; l];
            rsabig::reduce_limbs(m, &self.q, &mut mq);

            // sp = m^dp mod p、sq = m^dq mod q（Montgomery 域内完成）
            let mut sp = vec![0u64; l];
            let mut sq = vec![0u64; l];
            {
                let mut base = vec![0u64; l];
                let mut res = vec![0u64; l];
                rsabig::to_mont(&mp, &self.r2_p, &self.p, self.n0_p, &mut base);
                rsabig::mont_exp(
                    &base,
                    &self.dp,
                    64 * l,
                    &self.p,
                    self.n0_p,
                    &self.r2_p,
                    &mut res,
                );
                rsabig::from_mont(&mut res, &self.p, self.n0_p);
                sp.copy_from_slice(&res);
                rsabig::to_mont(&mq, &self.r2_q, &self.q, self.n0_q, &mut base);
                rsabig::mont_exp(
                    &base,
                    &self.dq,
                    64 * l,
                    &self.q,
                    self.n0_q,
                    &self.r2_q,
                    &mut res,
                );
                rsabig::from_mont(&mut res, &self.q, self.n0_q);
                sq.copy_from_slice(&res);
                base.zeroize();
                res.zeroize();
            }

            // Garner（qInv = q⁻¹ mod p）：h = (sp − sq)·qInv mod p；
            // s′ = sq + q·h ≤ (q−1) + q(p−1) = n − 1 < n。
            // 回绕修正无条件计算 diff + p，按借位掩码选取（常数时间；
            // 借位为 1 时加法跨过 2^(64l) 恰一次，进位按同余定义丢弃，
            // 结果落在 [0, p)）。
            let mut diff = vec![0u64; l];
            let borrow = rsabig::sub_limbs(&sp, &sq, &mut diff);
            let mut sum = vec![0u64; l];
            {
                let mut carry = 0u64;
                for ((dv, pv), sv) in diff.iter().zip(self.p.iter()).zip(sum.iter_mut()) {
                    let (v, c1) = dv.overflowing_add(*pv);
                    let (v, c2) = v.overflowing_add(carry);
                    *sv = v;
                    carry = (c1 as u64) | (c2 as u64);
                }
            }
            let mut fixed = vec![0u64; l];
            rsabig::select(borrow.wrapping_neg(), &sum, &diff, &mut fixed);
            sum.zeroize();
            diff.copy_from_slice(&fixed); // 修正后的 (sp − sq) mod p
            fixed.zeroize();
            // h = diff·qInv mod p：diff 先入 Montgomery 域，与 raw qInv 相乘
            // 的结果即为 raw（mont(diff)·qInv·R⁻¹ = diff·qInv）
            let mut hm = vec![0u64; l];
            rsabig::to_mont(&diff, &self.r2_p, &self.p, self.n0_p, &mut hm);
            let mut h = vec![0u64; l];
            rsabig::mont_mul(&hm, &self.qinv, &self.p, self.n0_p, &mut h);

            let mut qh = rsabig::mul_full(&self.q, &h); // 2l limbs
            qh.truncate(nl);
            let mut sqx = vec![0u64; nl];
            sqx[..l].copy_from_slice(&sq);
            let mut sres = vec![0u64; nl];
            rsabig::add_limbs(&sqx, &qh, &mut sres); // < n，无进位

            for v in [
                &mut mp, &mut mq, &mut sp, &mut sq, &mut diff, &mut hm, &mut h, &mut qh, &mut sqx,
            ] {
                v.zeroize();
            }
            sres
        }

        /// 公开的 PKCS#1 `RSAPublicKey` DER（`SEQUENCE { n, e }`）。
        ///
        /// 只导出公开参数 `n/e`，不触碰 CRT 私钥分量；供 rustls 0.24
        /// `SigningKey::public_key()` 生成 SPKI。返回编码为
        /// RFC 8017 §A.1.1 的裸 `RSAPublicKey`，不含 SPKI 包装。
        pub fn public_key_pkcs1_der(&self) -> Vec<u8> {
            let mut n_bytes = vec![0u8; self.n_len * 8];
            rsabig::i2osp_be(&self.n, &mut n_bytes);
            let n_len = strip_leading_zeros(&n_bytes);
            let n = &n_bytes[n_len..];

            let mut e_bytes = [0u8; 8];
            rsabig::i2osp_be(&self.e, &mut e_bytes);
            let e_len = strip_leading_zeros(&e_bytes);
            let e = &e_bytes[e_len..];

            let mut body = Vec::with_capacity(n.len() + e.len() + 16);
            push_der_integer(&mut body, n);
            push_der_integer(&mut body, e);

            let mut out = Vec::with_capacity(body.len() + 8);
            out.push(0x30); // SEQUENCE
            push_der_length(&mut out, body.len());
            out.extend_from_slice(&body);
            out
        }

        /// 对消息代表元 EM 私钥运算（乘法盲化 + CRT + Garner 重组），
        /// 返回定长签名。
        ///
        /// 盲化（M4c）：单次随机 r ∈ [1, n)，s = (EM·rᵉ)^d·r⁻¹ mod n
        /// ——盲化在数学上精确抵消，签名结果与无盲化实现逐字节一致
        /// （PKCS#1 v1.5 的 openssl 逐字节锚定与 selftest KAT 即为
        /// 盲化正确性的回归门）。
        fn sign_em(&self, em: &[u8]) -> Result<Vec<u8>, crate::Error> {
            debug_assert_eq!(em.len(), self.n_bytes);
            let nl = self.n_len;

            let mut m = vec![0u64; nl];
            rsabig::os2ip_be(em, &mut m);

            let mut r = vec![0u64; nl];
            let mut rinv = vec![0u64; nl];
            let mut re = vec![0u64; nl]; // rᵉ（Montgomery 域）
            let mut t = vec![0u64; nl];
            let mut t2 = vec![0u64; nl];
            let mut sig = vec![0u64; nl];
            let mut ok = false;
            let mut err = None;
            'blind: for _ in 0..BLIND_ATTEMPTS {
                if let Err(e) = self.sample_blinding_factor(&mut r) {
                    err = Some(e);
                    break 'blind;
                }
                // gcd(r, n) ≠ 1：合法密钥（n = p·q，p/q 为大素数）下
                // 概率 ~2⁻¹⁰²³；换 r 重试
                match rsabig::mod_inverse_odd(&r, &self.n) {
                    Some(inv) => rinv.copy_from_slice(&inv),
                    None => continue,
                }
                // re = rᵉ mod n（e 为公开指数，mont_exp 对其常数时间）
                rsabig::to_mont(&r, &self.r2_n, &self.n, self.n0_n, &mut t);
                rsabig::mont_exp(
                    &t,
                    &self.e,
                    self.e_bits,
                    &self.n,
                    self.n0_n,
                    &self.r2_n,
                    &mut re,
                );
                // m′ = m·rᵉ mod n
                rsabig::to_mont(&m, &self.r2_n, &self.n, self.n0_n, &mut t);
                rsabig::mont_mul(&t, &re, &self.n, self.n0_n, &mut t2);
                rsabig::from_mont(&mut t2, &self.n, self.n0_n);
                // s′ = CRT(m′)；s = s′·r⁻¹ mod n（去盲）
                let mut s_blind = self.crt(&t2);
                rsabig::to_mont(&s_blind, &self.r2_n, &self.n, self.n0_n, &mut t);
                rsabig::to_mont(&rinv, &self.r2_n, &self.n, self.n0_n, &mut t2);
                rsabig::mont_mul(&t, &t2, &self.n, self.n0_n, &mut sig);
                rsabig::from_mont(&mut sig, &self.n, self.n0_n);
                s_blind.zeroize();
                ok = true;
                break 'blind;
            }
            // 零化盲化因子与中间值（成功/失败路径统一覆盖）
            for v in [&mut m, &mut r, &mut rinv, &mut re, &mut t, &mut t2] {
                v.zeroize();
            }
            if let Some(e) = err {
                return Err(e);
            }
            if !ok {
                // 全部尝试的 r 均与 n 不互素：模数不是半素数（结构异常）
                return Err(crate::Error::Unsupported);
            }
            let mut out = vec![0u8; self.n_bytes];
            rsabig::i2osp_be(&sig, &mut out);
            sig.zeroize();
            Ok(out)
        }

        /// RSA-PSS 签名（salt 长度 = 哈希长度；TLS 1.3 使用）。
        pub fn sign_pss(&self, hash_bits: u16, message: &[u8]) -> Result<Vec<u8>, crate::Error> {
            let mhash = hash_msg(hash_bits, message)?;
            let hlen = mhash.len();
            let emlen = self.n_bytes;
            // emLen ≥ hLen + sLen + 2（sLen = hLen）
            if emlen < 2 * hlen + 2 {
                return Err(crate::Error::InvalidInput);
            }
            let mut salt = vec![0u8; hlen];
            crate::entropy::fill(&mut salt)?;
            // M' = 0x00 × 8 || mHash || salt
            let mut mprime = vec![0u8; 8 + 2 * hlen];
            mprime[8..8 + hlen].copy_from_slice(&mhash);
            mprime[8 + hlen..].copy_from_slice(&salt);
            let h = hash_msg(hash_bits, &mprime)?;
            // DB = PS(0x00 × (emLen − hLen − sLen − 2)) || 0x01 || salt
            let dblen = emlen - hlen - 1;
            let mut db = vec![0u8; dblen];
            db[dblen - hlen - 1] = 0x01;
            db[dblen - hlen..].copy_from_slice(&salt);
            let mut dbmask = vec![0u8; dblen];
            mgf1(hash_bits, &h, &mut dbmask)?;
            for i in 0..dblen {
                db[i] ^= dbmask[i];
            }
            db[0] &= self.em_mask;
            let mut em = Vec::with_capacity(emlen);
            em.extend_from_slice(&db);
            em.extend_from_slice(&h);
            em.push(0xbc);
            self.sign_em(&em)
        }

        /// RSA PKCS#1 v1.5 签名（TLS 1.2 遗留套件与证书链验证使用）。
        pub fn sign_pkcs1v15(
            &self,
            hash_bits: u16,
            message: &[u8],
        ) -> Result<Vec<u8>, crate::Error> {
            let mhash = hash_msg(hash_bits, message)?;
            let prefix = digestinfo_prefix(hash_bits)?;
            let tlen = prefix.len() + mhash.len();
            let emlen = self.n_bytes;
            if emlen < tlen + 11 {
                return Err(crate::Error::InvalidInput);
            }
            let mut em = vec![0u8; emlen];
            em[0] = 0x00;
            em[1] = 0x01;
            for b in em[2..emlen - tlen - 1].iter_mut() {
                *b = 0xff;
            }
            em[emlen - tlen - 1] = 0x00;
            em[emlen - tlen..emlen - mhash.len()].copy_from_slice(prefix);
            em[emlen - mhash.len()..].copy_from_slice(&mhash);
            self.sign_em(&em)
        }
    }

    impl Drop for SigningKey {
        fn drop(&mut self) {
            // n/e 及其 Montgomery 常数（n0_n/r2_n）是公开钥分量，不零化；
            // r2_p/r2_q/n0_p/n0_q 派生自秘密素数，随秘密一并零化。
            for v in [
                &mut self.p,
                &mut self.q,
                &mut self.dp,
                &mut self.dq,
                &mut self.qinv,
                &mut self.r2_p,
                &mut self.r2_q,
            ] {
                for w in v.iter_mut() {
                    *w = 0;
                }
            }
            self.n0_p = 0;
            self.n0_q = 0;
        }
    }

    impl std::fmt::Debug for SigningKey {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("rsa::SigningKey")
        }
    }

    /// RSA 验证公钥（RSASSA-PKCS1-v1_5 / RSASSA-PSS，RFC 8017）。
    ///
    /// 两条显式命名的构造路径，名字即契约：
    /// - [`VerifyKey::from_rsapublickey_der`]：**裸 `RSAPublicKey` DER**
    ///   （`SEQUENCE { INTEGER n, INTEGER e }`）——X.509 之下的密钥本体；
    /// - [`VerifyKey::from_spki_der`]：完整 SPKI（`SEQUENCE { AlgId,
    ///   BIT STRING }`）——X.509 公钥包装，便利入口。
    ///
    /// X.509 剥离由调用方选择；rustls 适配层直接透传 webpki 的
    /// `key_value`（裸格式），见 `ferritls-rustls::verify`。
    #[derive(Clone)]
    pub struct VerifyKey {
        n: Vec<u64>,
        e: Vec<u64>,
        n0_n: u64,
        r2_n: Vec<u64>,
        n_len: usize,
        n_bytes: usize,
        e_len: usize,
        em_mask: u8,
    }

    impl std::fmt::Debug for VerifyKey {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("rsa::VerifyKey")
        }
    }

    impl VerifyKey {
        /// 解析裸 `RSAPublicKey` DER（`SEQUENCE { INTEGER n, INTEGER e }`，
        /// RFC 8017）。结构校验：外层 SEQUENCE 无尾字节、模长 2048–4096
        /// 位、n 奇、e ≥ 3 且为奇。
        pub fn from_rsapublickey_der(der: &[u8]) -> Result<Self, crate::Error> {
            let (keyseq, krest) = crate::der::sequence(der)?;
            if !krest.is_empty() {
                return Err(crate::Error::InvalidInput);
            }
            let (n_b, r) = crate::der::integer(keyseq)?;
            let (e_b, erest) = crate::der::integer(r)?;
            if !erest.is_empty() {
                return Err(crate::Error::InvalidInput);
            }
            if n_b.len() < MIN_MODULUS_LEN || n_b.len() > MAX_MODULUS_LEN {
                return Err(crate::Error::Unsupported);
            }
            if e_b.is_empty() || e_b.len() > 8 {
                return Err(crate::Error::InvalidInput);
            }
            let n_len = n_b.len().div_ceil(8);
            let n_bitlen = 8 * n_b.len() - n_b[0].leading_zeros() as usize;
            let em_left_bits = 8 * n_b.len() + 1 - n_bitlen;
            let mut n = vec![0u64; n_len];
            rsabig::os2ip_be(n_b, &mut n);
            if n[0] & 1 == 0 {
                return Err(crate::Error::InvalidInput);
            }
            let mut e = vec![0u64; 1];
            rsabig::os2ip_be(e_b, &mut e);
            if e[0] < 3 || e[0] & 1 == 0 {
                return Err(crate::Error::InvalidInput);
            }
            let n0_n = rsabig::n0_inv(n[0]);
            let r2_n = rsabig::compute_r2(&n);
            Ok(Self {
                n,
                e,
                n0_n,
                r2_n,
                n_len,
                n_bytes: n_b.len(),
                e_len: 1,
                em_mask: (0xffu32 >> em_left_bits) as u8,
            })
        }

        /// 解析完整 SPKI（SubjectPublicKeyInfo，`SEQUENCE { AlgId,
        /// BIT STRING }`）：校验 AlgorithmIdentifier 为 rsaEncryption，
        /// 再按裸 `RSAPublicKey` 解析 BIT STRING 内容。便利入口——
        /// 已持有 X.509 公钥包装的调用方（如自检 KAT 向量）可直用。
        pub fn from_spki_der(spki: &[u8]) -> Result<Self, crate::Error> {
            let (seq, rest) = crate::der::sequence(spki)?;
            if !rest.is_empty() {
                return Err(crate::Error::InvalidInput);
            }
            let (alg, rest) = crate::der::sequence(seq)?;
            let (oid, _params) = crate::der::object_identifier(alg)?;
            if oid != crate::der::oid::RSA_ENCRYPTION {
                return Err(crate::Error::InvalidInput);
            }
            let (keybits, rest) = crate::der::bit_string(rest)?;
            if !rest.is_empty() {
                return Err(crate::Error::InvalidInput);
            }
            Self::from_rsapublickey_der(keybits)
        }

        /// s^e mod n，返回 I2OSP 定长编码（含签名长度与 s < n 校验）。
        fn public_exponentiate(&self, signature: &[u8]) -> Result<Vec<u8>, crate::Error> {
            if signature.len() != self.n_bytes {
                return Err(crate::Error::InvalidInput);
            }
            let mut s = vec![0u64; self.n_len];
            rsabig::os2ip_be(signature, &mut s);
            if rsabig::geq(&s, &self.n) {
                return Err(crate::Error::VerificationFailed);
            }
            let mut base = vec![0u64; self.n_len];
            rsabig::to_mont(&s, &self.r2_n, &self.n, self.n0_n, &mut base);
            let mut m = vec![0u64; self.n_len];
            rsabig::mont_exp(
                &base,
                &self.e,
                64 * self.e_len,
                &self.n,
                self.n0_n,
                &self.r2_n,
                &mut m,
            );
            rsabig::from_mont(&mut m, &self.n, self.n0_n);
            let mut out = vec![0u8; self.n_bytes];
            rsabig::i2osp_be(&m, &mut out);
            Ok(out)
        }
    }

    fn hash_msg(hash_bits: u16, message: &[u8]) -> Result<Vec<u8>, crate::Error> {
        match hash_bits {
            256 => Ok(Sha256::one_shot(message).to_vec()),
            384 => Ok(Sha384::one_shot(message).to_vec()),
            512 => Ok(Sha512::one_shot(message).to_vec()),
            _ => Err(crate::Error::Unsupported),
        }
    }

    /// DigestInfo 前缀（RFC 8017 §9.2 注 1）。
    fn digestinfo_prefix(hash_bits: u16) -> Result<&'static [u8], crate::Error> {
        match hash_bits {
            256 => Ok(&[
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x01, 0x05, 0x00, 0x04, 0x20,
            ]),
            384 => Ok(&[
                0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x02, 0x05, 0x00, 0x04, 0x30,
            ]),
            512 => Ok(&[
                0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x03, 0x05, 0x00, 0x04, 0x40,
            ]),
            _ => Err(crate::Error::Unsupported),
        }
    }

    /// MGF1（RFC 8017 附录 B.2.1）。
    fn mgf1(hash_bits: u16, seed: &[u8], mask: &mut [u8]) -> Result<(), crate::Error> {
        let mut counter = 0u32;
        let mut filled = 0usize;
        while filled < mask.len() {
            let mut input = Vec::with_capacity(seed.len() + 4);
            input.extend_from_slice(seed);
            input.extend_from_slice(&counter.to_be_bytes());
            let h = hash_msg(hash_bits, &input)?;
            let take = core::cmp::min(h.len(), mask.len() - filled);
            mask[filled..filled + take].copy_from_slice(&h[..take]);
            filled += take;
            counter += 1;
        }
        Ok(())
    }

    impl VerifyKey {
        /// 验证 RSA-PSS 签名（RFC 8017 §9.1；盐长按编码严格解码——
        /// PS 必须全零、终止于 0x01 分隔符，salt 为其后的任意长度
        /// 尾部，包含 sLen = 0 与 sLen ≠ hLen 的合法编码；MGF1 哈希
        /// 固定与消息哈希相同——TLS 1.3 与本实现 API 面的既定约定）。
        /// 重复验证同一把公钥时应复用 `VerifyKey`，模幂前的解析开销均摊。
        pub fn verify_pss(
            &self,
            hash_bits: u16,
            message: &[u8],
            signature: &[u8],
        ) -> Result<(), crate::Error> {
            let em = self.public_exponentiate(signature)?;
            let mhash = hash_msg(hash_bits, message)?;
            let hlen = mhash.len();
            let emlen = em.len();
            // 一切 padding 失败归一化为同一错误（不泄露失败阶段）
            if emlen < hlen + 2 || em[emlen - 1] != 0xbc {
                return Err(crate::Error::VerificationFailed);
            }
            if em[0] & !self.em_mask != 0 {
                return Err(crate::Error::VerificationFailed);
            }
            let h = &em[emlen - hlen - 1..emlen - 1];
            let dblen = emlen - hlen - 1;
            let mut db = em[..dblen].to_vec();
            let mut dbmask = vec![0u8; dblen];
            mgf1(hash_bits, h, &mut dbmask)?;
            for i in 0..dblen {
                db[i] ^= dbmask[i];
            }
            db[0] &= self.em_mask;
            // 严格 RFC 8017 读法：DB = PS ‖ 0x01 ‖ salt，PS 全零 →
            // 分隔符 = 首个非零字节，必须是 0x01；salt 为其后任意长度
            // （Wycheproof rsa_pss_misc 的 sLen ∈ {0, 20, 28, 32, 48, 64}
            // 参数变体在此全部可验证）。
            let sep = db.iter().position(|&b| b != 0);
            let sep = match sep {
                Some(i) if db[i] == 0x01 => i,
                _ => return Err(crate::Error::VerificationFailed),
            };
            let salt = &db[sep + 1..];
            let mut mprime = vec![0u8; 8 + hlen + salt.len()];
            mprime[8..8 + hlen].copy_from_slice(&mhash);
            mprime[8 + hlen..].copy_from_slice(salt);
            let h2 = hash_msg(hash_bits, &mprime)?;
            if h2[..] != *h {
                return Err(crate::Error::VerificationFailed);
            }
            Ok(())
        }

        /// 验证 RSA PKCS#1 v1.5 签名（严格 padding 检查，防 Bleichenbacher）。
        pub fn verify_pkcs1v15(
            &self,
            hash_bits: u16,
            message: &[u8],
            signature: &[u8],
        ) -> Result<(), crate::Error> {
            let em = self.public_exponentiate(signature)?;
            let mhash = hash_msg(hash_bits, message)?;
            let prefix = digestinfo_prefix(hash_bits)?;
            let tlen = prefix.len() + mhash.len();
            let emlen = em.len();
            if emlen < tlen + 11 {
                return Err(crate::Error::VerificationFailed);
            }
            // 逐字节重构期望 EM 并全等比较（拒绝非规范 0xFF 串等一切变体）
            let mut expected = vec![0u8; emlen];
            expected[0] = 0x00;
            expected[1] = 0x01;
            for b in expected[2..emlen - tlen - 1].iter_mut() {
                *b = 0xff;
            }
            expected[emlen - tlen - 1] = 0x00;
            expected[emlen - tlen..emlen - mhash.len()].copy_from_slice(prefix);
            expected[emlen - mhash.len()..].copy_from_slice(&mhash);
            if em != expected {
                return Err(crate::Error::VerificationFailed);
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 非规范压缩编码必须拒绝（RFC 8032 §5.1.3）：y ∈ [p, 2^255) 的
    /// 32 字节编码不是合法点编码。此前实现会对 y 条件减 p 后静默接受，
    /// 给同一验证结果留下第二种签名/公钥编码（malleability 面）。
    #[test]
    fn ed25519_decompress_rejects_noncanonical_y() {
        // y' = p（2^255 − 19）：LE 字节 = ed ff…ff 7f
        let mut b = [0xffu8; 32];
        b[0] = 0xed;
        b[31] = 0x7f;
        assert!(
            matches!(
                ed25519::decompress(&b),
                Err(crate::Error::VerificationFailed)
            ),
            "y == p must be rejected"
        );
        // y' = p + 18 = 2^255 − 1（该区间最大值）
        let mut b2 = [0xffu8; 32];
        b2[31] = 0x7f;
        assert!(ed25519::decompress(&b2).is_err());
        // 区间内其余值同样拒绝
        let mut b3 = [0xffu8; 32];
        b3[0] = 0xf0;
        b3[31] = 0x7f;
        assert!(ed25519::decompress(&b3).is_err());
    }

    /// 严格化不得误伤：恒等元 (0,1) 的规范编码（y=1，x 偶）必须仍可
    /// 解码——验证方程允许 R = 恒等元。
    #[test]
    fn ed25519_decompress_accepts_canonical_identity() {
        let mut id = [0u8; 32];
        id[0] = 0x01;
        let p = ed25519::decompress(&id).expect("canonical identity decodes");
        // t = x·y = 0、z = 1
        assert!(p.x.is_zero());
        assert_eq!(p.compress(), id, "identity round-trips");
    }

    /// 基点压缩编码往返（decompress 严格化后的规范路径回归）。
    #[test]
    fn ed25519_base_point_round_trip() {
        let g = ed25519::base_point();
        let enc = g.compress();
        assert_eq!(enc, ed25519::G_COMPRESSED);
        let back = ed25519::decompress(&enc).expect("base point decodes");
        assert_eq!(back.compress(), enc);
    }
}
