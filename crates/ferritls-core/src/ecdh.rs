//! 椭圆曲线 Diffie-Hellman 密钥交换：X25519（RFC 7748）与
//! NIST P-256/P-384（SP 800-56A）。`gm` feature 下另有 SM2
//! （curveSM2，RFC 8998，M9.3）——非批准。
//!
//! 批准状态：P-256/P-384 为 FIPS 批准；**X25519 独立使用为非批准**。
//!
//! **显式省略**：X448（RFC 7748）与 P-521——未进入原始里程碑范围
//! （M3 只定义了 X25519/P-256/384），基础设施已参数化（`fp_field!`/
//! `sw_curve!` 宏加实例即可），但域算术需新增 Fp448/Fp521 类型与
//! 向量集；候选余项，出口条件见 docs/ROADMAP.md「M8 发布后方向」。
//!
//! 安全设计：
//! - 全部标量乘使用 (R0, R1 = R0 + Q) 不变式阶梯：无穷远/等点/互逆点
//!   由 `add_or_copy` 显式处理（等点返回预计算 2Q，M9.3 完备化——
//!   对任意标量正确，含小标量与盲化 d′ = d + r·n）；
//! - 位选择/点选择全部常数时间；P-256/384 的 ECDH 标量加盲
//!   （d' = d + r·n，r 为 64 位随机整数，整数加法不取模）；
//! - 私钥、共享秘密 ZeroizeOnDrop；
//! - 对端公钥必须通过长度/编码/在曲线校验；X25519 全零输出（小阶点）
//!   返回 `VerificationFailed`。
//!
//! 向量：RFC 7748 §6.1（tests/x25519.rs）；k·G 与 n·G 锚值由独立实现
//! 交叉核对（ecdh 内嵌测试）；Wycheproof ECDH 在 M4 一并引入。

use crate::ct::zeroize::Zeroize;
use crate::fields::{Fp256, Fp256Scalar, Fp384, Fp384Scalar, Fp25519};
#[cfg(feature = "gm")]
use crate::fields::{FpSm2, FpSm2Scalar};

/// 单字节 -> 掩码（全 1 / 全 0）。
#[inline]
fn bit_mask(bit: u8) -> u64 {
    (bit as u64).wrapping_neg()
}

/// X25519 标量乘（Montgomery 阶梯）。`k` 为已钳制标量（LE）。
fn x25519_ladder(k: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
    // u 坐标导入：屏蔽最高位，若 ≥ p 做一次条件减（输入 < 2p 恒成立）。
    let mut u = *u;
    u[31] &= 127;
    let x1 = {
        let mut limbs = [0u64; 4];
        for j in 0..4 {
            let mut w = [0u8; 8];
            w.copy_from_slice(&u[j * 8..j * 8 + 8]);
            limbs[j] = u64::from_le_bytes(w);
        }
        let mut f = Fp25519(limbs);
        let cond = (Fp25519::geq_canonical(&f.0) as u64).wrapping_neg();
        f.cond_sub_p(cond);
        // 进入 Montgomery 域——后续运算均为 Montgomery 语义
        Fp25519::from_raw(f.0)
    };

    let a24 = Fp25519::from_raw([121665, 0, 0, 0]);

    let mut x2 = Fp25519::one();
    let mut z2 = Fp25519::zero();
    let mut x3 = x1;
    let mut z3 = Fp25519::one();
    let mut swap: u8 = 0;

    for t in (0..255).rev() {
        let kt = (k[t / 8] >> (t % 8)) & 1;
        swap ^= kt;
        // 常数时间条件交换（按 limb 掩码）。
        let mask = bit_mask(swap);
        for (pa, pb) in [(&mut x2, &mut x3), (&mut z2, &mut z3)] {
            for j in 0..4 {
                let xor = pa.0[j] ^ pb.0[j];
                pa.0[j] ^= xor & mask;
                pb.0[j] ^= xor & mask;
            }
        }
        swap = kt;

        let a = x2.add(&z2);
        let aa = a.square();
        let b = x2.sub(&z2);
        let bb = b.square();
        let e = aa.sub(&bb);
        let c = x3.add(&z3);
        let d = x3.sub(&z3);
        let da = d.mul(&a);
        let cb = c.mul(&b);
        x3 = da.add(&cb).square();
        let dcc = da.sub(&cb).square();
        z3 = x1.mul(&dcc);
        x2 = aa.mul(&bb);
        let a24e = a24.mul(&e);
        z2 = e.mul(&aa.add(&a24e));
    }
    let mask = bit_mask(swap);
    for (pa, pb) in [(&mut x2, &mut x3), (&mut z2, &mut z3)] {
        for j in 0..4 {
            let xor = pa.0[j] ^ pb.0[j];
            pa.0[j] ^= xor & mask;
            pb.0[j] ^= xor & mask;
        }
    }

    let zinv = z2.invert();
    x2.mul(&zinv).to_bytes_le()
}

/// X25519 命名空间。
pub mod x25519 {
    use super::*;

    /// 私钥字节数。
    pub const SECRET_KEY_LEN: usize = 32;
    /// 公钥字节数。
    pub const PUBLIC_KEY_LEN: usize = 32;
    /// 共享秘密字节数。
    pub const SHARED_LEN: usize = 32;

    /// ECDH 私钥（内部持有已钳制标量，`ZeroizeOnDrop`）。
    #[derive(Clone)]
    pub struct SecretKey {
        scalar: [u8; 32],
    }

    impl SecretKey {
        /// 本曲线在 FIPS 140-3 下的批准状态。
        pub const APPROVAL: crate::Approval = crate::Approval::NonApproved;

        /// 生成新私钥（OS 熵直读；M5 起批准模式改走边界内 CTR-DRBG）。
        pub fn generate() -> Result<Self, crate::Error> {
            let mut seed = [0u8; 32];
            crate::entropy::fill(&mut seed)?;
            let sk = Self::from_seed(seed);
            seed.fill(0); // 熵衍生的标量材料，构造后零化
            Ok(sk)
        }

        /// 由种子确定性构造（RFC 7748 钳制）。测试/向量入口。
        pub fn from_seed(mut seed: [u8; 32]) -> Self {
            seed[0] &= 248;
            seed[31] &= 127;
            seed[31] |= 64;
            Self { scalar: seed }
        }

        /// 导出对应公钥（u 坐标小端 32 字节）= X25519(k, 9)。
        pub fn public_key(&self) -> [u8; 32] {
            let mut base = [0u8; 32];
            base[0] = 9;
            x25519_ladder(&self.scalar, &base)
        }

        /// 计算共享秘密。对端公钥长度非法返回 `InvalidInput`；
        /// 结果为全零（小阶点攻击）返回 `VerificationFailed`——TLS 必须
        /// 终止握手。
        pub fn diffie_hellman(&self, peer_public: &[u8]) -> Result<SharedSecret, crate::Error> {
            let peer: [u8; 32] = peer_public
                .try_into()
                .map_err(|_| crate::Error::InvalidInput)?;
            let shared = x25519_ladder(&self.scalar, &peer);
            let mut acc = 0u8;
            for &b in &shared {
                acc |= b;
            }
            if acc == 0 {
                return Err(crate::Error::VerificationFailed);
            }
            Ok(SharedSecret { bytes: shared })
        }
    }

    impl Drop for SecretKey {
        fn drop(&mut self) {
            self.scalar.fill(0);
        }
    }

    impl std::fmt::Debug for SecretKey {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("x25519::SecretKey")
        }
    }

    /// 共享秘密（`ZeroizeOnDrop`）。
    pub struct SharedSecret {
        bytes: [u8; 32],
    }

    impl SharedSecret {
        /// 共享秘密字节（TLS 1.3 中作为 HKDF-Extract 的 IKM）。
        pub fn as_bytes(&self) -> &[u8] {
            &self.bytes
        }
    }

    impl Drop for SharedSecret {
        fn drop(&mut self) {
            self.bytes.fill(0);
        }
    }

    impl std::fmt::Debug for SharedSecret {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("x25519::SharedSecret")
        }
    }
}

// ---------------------------------------------------------------------------
// 短 Weierstrass（P-256 / P-384）
// ---------------------------------------------------------------------------

/// 生成一条短 Weierstrass 曲线的 ECDH 模块。
///
/// `$approval` 为该曲线的 FIPS 批准状态（P-256/384 = Approved；
/// SM2（gm）= NonApproved，M9.3 参数化）。曲线公式固定 a = −3。
macro_rules! sw_curve {
    (
        $modname:ident, $field:ident, $scalar:ident, $bits:expr,
        $b:expr, $gx:expr, $gy:expr, $doc:expr, $approval:expr
    ) => {
        pub mod $modname {
            use super::*;

            pub(crate) type F = $field;
            pub(crate) type S = $scalar;

            /// 坐标字节数。
            pub const COORD_LEN: usize = F::LIMBS * 8;
            /// 私钥字节数。
            pub const SECRET_KEY_LEN: usize = COORD_LEN;
            /// 公钥字节数（未压缩 SEC1：0x04 || X || Y）。
            pub const PUBLIC_KEY_LEN: usize = 1 + 2 * COORD_LEN;
            /// 共享秘密字节数。
            pub const SHARED_LEN: usize = COORD_LEN;

            /// 曲线参数 b。
            pub(crate) fn curve_b() -> F {
                F::from_raw($b)
            }
            /// 基点坐标。
            pub(crate) fn gx() -> F {
                F::from_raw($gx)
            }
            pub(crate) fn gy() -> F {
                F::from_raw($gy)
            }

            /// 雅可比坐标点（z = 0 表示无穷远）。
            #[derive(Clone, Copy)]
            pub(crate) struct Jac {
                pub(crate) x: F,
                pub(crate) y: F,
                pub(crate) z: F,
            }

            impl Jac {
                fn infinity() -> Self {
                    Self {
                        x: F::zero(),
                        y: F::one(),
                        z: F::zero(),
                    }
                }

                pub(crate) fn is_infinity(&self) -> bool {
                    self.z.is_zero()
                }

                /// 倍点（一般 a 公式）。
                fn double(&self) -> Self {
                    let delta = self.z.square();
                    let gamma = self.y.square();
                    let beta = self.x.mul(&gamma);
                    let alpha = self.x.sub(&delta).mul(&self.x.add(&delta)).mul(&F::three());
                    let beta4 = beta.add(&beta).add(&beta).add(&beta);
                    let x3 = alpha.square().sub(&beta4.add(&beta4));
                    let g2 = gamma.square();
                    // 8γ² = g2 的 7 次自身相加
                    let gamma8 = g2
                        .add(&g2)
                        .add(&g2)
                        .add(&g2)
                        .add(&g2)
                        .add(&g2)
                        .add(&g2)
                        .add(&g2);
                    let y3 = alpha.mul(&beta4.sub(&x3)).sub(&gamma8);
                    let z3 = self.y.add(&self.z).square().sub(&gamma).sub(&delta);
                    Self {
                        x: x3,
                        y: y3,
                        z: z3,
                    }
                }
            }

            /// 雅可比 + 仿射（madd-2007-bl 公式，含 2/4 缩放因子）；
            /// p1 为无穷远时复制仿射点；**h=0 ∧ r=0（等点相加，
            /// p1 = Q）显式返回预计算的 2Q**——madd 公式在该情形退化
            /// 为无穷远而真值为 2Q（M9.3 修复：盲化标量 d′ = r·n + d
            /// 的二进制前缀对**小标量**高频命中 (n+1)/2 mod n——r 奇
            /// 时 j=1 前缀即触发，d=2 失败率 ~50%；旧"~2⁻²⁵⁶ 不可达"
            /// 论证仅对均匀随机标量成立。详见 ROADMAP M9.3 出口条件 5）。
            /// （h == 0 且 r != 0 为互逆点，公式自然给出 z3 = 0，正确。）
            fn add_or_copy(p1: &Jac, qx: &F, qy: &F, dbl_q: &Jac) -> Jac {
                let z1z1 = p1.z.square();
                let u2 = qx.mul(&z1z1);
                let s2 = qy.mul(&p1.z).mul(&z1z1);
                let h = u2.sub(&p1.x);
                let hh = h.square();
                let i = hh.add(&hh).add(&hh).add(&hh);
                let j = h.mul(&i);
                let dy = s2.sub(&p1.y);
                let r = dy.add(&dy);
                let v = p1.x.mul(&i);
                let x3 = r.square().sub(&j).sub(&v.add(&v));
                let y3 = r.mul(&v.sub(&x3)).sub(&p1.y.mul(&j).add(&p1.y.mul(&j)));
                let z3 = p1.z.add(&h).square().sub(&z1z1).sub(&hh);
                let std = Jac {
                    x: x3,
                    y: y3,
                    z: z3,
                };
                let copy = Jac {
                    x: *qx,
                    y: *qy,
                    z: F::one(),
                };
                let mask = p1.z.is_zero_mask();
                let sel = Jac {
                    x: F::select(mask, &copy.x, &std.x),
                    y: F::select(mask, &copy.y, &std.y),
                    z: F::select(mask, &copy.z, &std.z),
                };
                // 等点分支（p1 = ∞ 时 r = −2·p1.y ≠ 0，不会误触发）。
                let eq = h.is_zero_mask() & r.is_zero_mask();
                Jac {
                    x: F::select(eq, &dbl_q.x, &sel.x),
                    y: F::select(eq, &dbl_q.y, &sel.y),
                    z: F::select(eq, &dbl_q.z, &sel.z),
                }
            }

            /// 常数时间 (R0, R1) 阶梯。不变式 R1 = R0 + Q；无穷远/
            /// 等点/互逆点全部由 `add_or_copy` 显式处理（M9.3 完备化），
            /// 对**任意**标量正确（含盲化 d′ = d + r·n 与小标量）。
            /// 返回 R0 = k·Q。
            fn ladder(k: &[u64], bits: usize, qx: &F, qy: &F) -> Jac {
                let mut r0 = Jac::infinity();
                let mut r1 = Jac {
                    x: *qx,
                    y: *qy,
                    z: F::one(),
                };
                // 预计算 2Q（雅可比倍点，无模逆）：等点分支用。
                let dbl_q = r1.double();
                for i in (0..bits).rev() {
                    let bit = (((k[i / 64] >> (i % 64)) & 1) as u64).wrapping_neg();
                    let d0 = r0.double();
                    let d1 = r1.double();
                    // sum = R0 + R1 = 2·R0 + Q
                    let sum = add_or_copy(&d0, qx, qy, &dbl_q);
                    r0 = Jac {
                        x: F::select(bit, &sum.x, &d0.x),
                        y: F::select(bit, &sum.y, &d0.y),
                        z: F::select(bit, &sum.z, &d0.z),
                    };
                    r1 = Jac {
                        x: F::select(bit, &d1.x, &sum.x),
                        y: F::select(bit, &d1.y, &sum.y),
                        z: F::select(bit, &d1.z, &sum.z),
                    };
                }
                r0
            }

            /// 标量盲化：d' = d + r·n（整数加法，宽 L+2 limbs）。
            fn blind(d: &[u64; S::LIMBS]) -> Result<(Vec<u64>, usize), crate::Error> {
                let mut rbytes = [0u8; 8];
                crate::entropy::fill(&mut rbytes)?;
                let r = u64::from_le_bytes(rbytes);
                let l = S::LIMBS;
                let mut out = vec![0u64; l + 2];
                // out = r * n
                let mut carry = 0u128;
                for j in 0..l {
                    let prod = (r as u128) * (S::P[j] as u128) + (out[j] as u128) + carry;
                    out[j] = prod as u64;
                    carry = prod >> 64;
                }
                out[l] = carry as u64;
                // out += d
                let mut carry = 0u128;
                for j in 0..l {
                    let s = (out[j] as u128) + (d[j] as u128) + carry;
                    out[j] = s as u64;
                    carry = s >> 64;
                }
                let mut j = l;
                while carry > 0 && j < l + 2 {
                    let s = (out[j] as u128) + carry;
                    out[j] = s as u64;
                    carry = s >> 64;
                    j += 1;
                }
                Ok((out, (l + 2) * 64))
            }

            /// 解析并校验对端公钥（未压缩 SEC1），返回仿射点。
            pub(crate) fn parse_public(bytes: &[u8]) -> Result<(F, F), crate::Error> {
                if bytes.len() != PUBLIC_KEY_LEN || bytes[0] != 0x04 {
                    return Err(crate::Error::InvalidInput);
                }
                let x = canonical_field(&bytes[1..1 + COORD_LEN])?;
                let y = canonical_field(&bytes[1 + COORD_LEN..])?;
                // 在曲线检查：y² = x³ − 3x + b
                let y2 = y.square();
                let x2 = x.square();
                let x3 = x2.mul(&x);
                let three_x = x.add(&x).add(&x);
                let rhs = x3.sub(&three_x).add(&curve_b());
                if y2 != rhs {
                    return Err(crate::Error::VerificationFailed);
                }
                Ok((x, y))
            }

            /// 大端字节 -> 域元素（必须 < p，否则 InvalidInput）。
            fn canonical_field(bytes: &[u8]) -> Result<F, crate::Error> {
                let mut limbs = [0u64; F::LIMBS];
                for (i, chunk) in bytes.rchunks(8).enumerate() {
                    let mut w = [0u8; 8];
                    w[8 - chunk.len()..].copy_from_slice(chunk);
                    limbs[i] = u64::from_be_bytes(w);
                }
                if F::geq_canonical(&limbs) {
                    return Err(crate::Error::InvalidInput);
                }
                Ok(F::from_raw(limbs))
            }

            #[doc = $doc]
            #[derive(Clone)]
            pub struct SecretKey {
                /// 规范标量（mod n，普通形式 limbs）。
                d: [u64; S::LIMBS],
            }

            impl SecretKey {
                /// 本曲线在 FIPS 140-3 下的批准状态。
                pub const APPROVAL: crate::Approval = $approval;

                /// 生成新私钥（OS 熵直读 + mod n 归约；M5 起批准模式走
                /// 边界内 CTR-DRBG）。
                pub fn generate() -> Result<Self, crate::Error> {
                    for _ in 0..8 {
                        let mut seed = vec![0u8; 2 * COORD_LEN];
                        crate::entropy::fill(&mut seed)?;
                        let d = S::from_bytes_be_mod(&seed);
                        seed.zeroize(); // 熵衍生的标量材料，导入后零化
                        if !d.is_zero() {
                            return Ok(Self { d: d.to_raw() });
                        }
                    }
                    Err(crate::Error::EntropyFailed)
                }

                /// 由种子确定性构造（mod n 归约；测试/向量入口）。
                pub fn from_seed(seed: [u8; SECRET_KEY_LEN]) -> Self {
                    let d = S::from_bytes_be_mod(&seed);
                    Self { d: d.to_raw() }
                }

                /// 导出对应公钥（未压缩 SEC1：0x04 || X || Y）。
                /// OS 熵不可用（标量盲化需要）返回 `Error::EntropyFailed`；
                /// 归约后标量为零（退化种子）返回 `InvalidInput`。
                pub fn public_key(&self) -> Result<[u8; PUBLIC_KEY_LEN], crate::Error> {
                    let (mut dk, bits) = blind(&self.d)?;
                    let p = ladder(&dk, bits, &gx(), &gy());
                    dk.zeroize(); // d + r·n，秘密等价
                    if p.is_infinity() {
                        return Err(crate::Error::InvalidInput);
                    }
                    let (x, y) = to_affine(&p);
                    let mut out = [0u8; PUBLIC_KEY_LEN];
                    out[0] = 0x04;
                    out[1..1 + COORD_LEN].copy_from_slice(&x.to_bytes_be());
                    out[1 + COORD_LEN..].copy_from_slice(&y.to_bytes_be());
                    Ok(out)
                }

                /// 计算共享秘密（对端公钥须为 0x04 || X || Y；点须在
                /// 曲线上；结果为无穷远返回 `VerificationFailed`）。
                pub fn diffie_hellman(
                    &self,
                    peer_public: &[u8],
                ) -> Result<SharedSecret, crate::Error> {
                    let (qx, qy) = parse_public(peer_public)?;
                    let (mut dk, bits) = blind(&self.d)?;
                    let p = ladder(&dk, bits, &qx, &qy);
                    dk.zeroize(); // d + r·n，秘密等价
                    if p.is_infinity() {
                        return Err(crate::Error::VerificationFailed);
                    }
                    let (x, _) = to_affine(&p);
                    let xb = x.to_bytes_be();
                    let mut bytes = [0u8; SHARED_LEN];
                    bytes.copy_from_slice(&xb);
                    Ok(SharedSecret { bytes })
                }
            }

            impl Drop for SecretKey {
                fn drop(&mut self) {
                    self.d.fill(0);
                }
            }

            impl std::fmt::Debug for SecretKey {
                fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str(stringify!($modname))
                }
            }

            fn to_affine(p: &Jac) -> (F, F) {
                let zinv = p.z.invert();
                let zinv2 = zinv.square();
                let zinv3 = zinv2.mul(&zinv);
                (p.x.mul(&zinv2), p.y.mul(&zinv3))
            }

            /// 共享秘密（`ZeroizeOnDrop`；TLS 1.3 中作为 HKDF-Extract 的
            /// IKM，取 x 坐标）。
            pub struct SharedSecret {
                bytes: [u8; SHARED_LEN],
            }

            impl SharedSecret {
                /// 共享秘密字节。
                pub fn as_bytes(&self) -> &[u8] {
                    &self.bytes
                }
            }

            impl Drop for SharedSecret {
                fn drop(&mut self) {
                    self.bytes.fill(0);
                }
            }

            impl std::fmt::Debug for SharedSecret {
                fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str(stringify!($modname))
                }
            }

            /// M4 复用：标量乘基点（ECDSA r = x(k·G)）。
            /// OS 熵不可用（标量盲化需要）返回 `Error::EntropyFailed`。
            #[allow(dead_code)]
            pub(crate) fn mul_base(d: &[u64; S::LIMBS]) -> Result<(F, F), crate::Error> {
                let (mut dk, bits) = blind(d)?;
                let p = ladder(&dk, bits, &gx(), &gy());
                dk.zeroize(); // d + r·n，秘密等价
                if p.is_infinity() {
                    return Err(crate::Error::InvalidInput);
                }
                Ok(to_affine(&p))
            }

            /// M4/测试复用：任意点标量乘（验证路径，公开数据）。
            ///
            /// 入口先做 k mod n 规范化（公开数据，可变时间无妨）：
            /// k·Q 只依赖 k mod n，规范化缩短阶梯前缀。历史注记：
            /// 旧 madd 在等点（h=0∧r=0）退化，k ≥ n 的前缀 k' = (n+1)/2
            /// 曾污染 r0——M9.3 起 `add_or_copy` 显式返回 2Q，阶梯对
            /// 任意 k 诚实（规范化保留为效率优化）。生产路径（ECDSA
            /// 验证 u1/u2 恒 < n）规范化为恒等，无额外成本。
            #[allow(dead_code)]
            pub(crate) fn mul_point_pub(k: &[u64], qx: &F, qy: &F) -> Jac {
                let mut be = vec![0u8; k.len() * 8];
                for (i, limb) in k.iter().enumerate() {
                    let off = be.len() - (i + 1) * 8;
                    be[off..off + 8].copy_from_slice(&limb.to_be_bytes());
                }
                let kn = S::from_bytes_be_mod(&be);
                ladder(&kn.to_raw(), S::LIMBS * 64, qx, qy)
            }

            /// M4/测试复用：雅可比 -> 仿射。
            #[allow(dead_code)]
            pub(crate) fn to_affine_pub(p: &Jac) -> (F, F) {
                to_affine(p)
            }

            /// M4 复用：两仿射点相加（ECDSA 验证 u1G + u2Q；公开数据，
            /// 可变时间；相等点走仿射倍点，互逆点返回无穷远错误）。
            #[allow(dead_code)]
            pub(crate) fn add_points_affine_pub(
                p1: &(F, F),
                p2: &(F, F),
            ) -> Result<(F, F), crate::Error> {
                let (x1, y1) = *p1;
                let (x2, y2) = *p2;
                if x1 == x2 {
                    if y1 == y2 {
                        // 仿射倍点：λ = (3x² + a) / (2y)，a = −3
                        let x2m = x1.square();
                        let num = x2m.add(&x2m).add(&x2m).sub(&F::three());
                        let den = y1.add(&y1);
                        let lam = num.mul(&den.invert());
                        let x3 = lam.square().sub(&x1).sub(&x1);
                        let y3 = lam.mul(&x1.sub(&x3)).sub(&y1);
                        return Ok((x3, y3));
                    }
                    return Err(crate::Error::VerificationFailed); // 无穷远
                }
                // 一般弦切公式
                let h = x2.sub(&x1);
                let lam = y2.sub(&y1).mul(&h.invert());
                let x3 = lam.square().sub(&x1).sub(&x2);
                let y3 = lam.mul(&x1.sub(&x3)).sub(&y1);
                Ok((x3, y3))
            }
        }
    };
}

sw_curve!(
    p256,
    Fp256,
    Fp256Scalar,
    256,
    [
        0x3bce3c3e27d2604b,
        0x651d06b0cc53b0f6,
        0xb3ebbd55769886bc,
        0x5ac635d8aa3a93e7,
    ],
    [
        0xf4a13945d898c296,
        0x77037d812deb33a0,
        0xf8bce6e563a440f2,
        0x6b17d1f2e12c4247,
    ],
    [
        0xcbb6406837bf51f5,
        0x2bce33576b315ece,
        0x8ee7eb4a7c0f9e16,
        0x4fe342e2fe1a7f9b,
    ],
    "P-256（secp256r1）ECDH 命名空间。",
    crate::Approval::Approved
);

sw_curve!(
    p384,
    Fp384,
    Fp384Scalar,
    384,
    [
        0x2a85c8edd3ec2aef,
        0xc656398d8a2ed19d,
        0x0314088f5013875a,
        0x181d9c6efe814112,
        0x988e056be3f82d19,
        0xb3312fa7e23ee7e4,
    ],
    [
        0x3a545e3872760ab7,
        0x5502f25dbf55296c,
        0x59f741e082542a38,
        0x6e1d3b628ba79b98,
        0x8eb1c71ef320ad74,
        0xaa87ca22be8b0537,
    ],
    [
        0x7a431d7c90ea0e5f,
        0x0a60b1ce1d7e819d,
        0xe9da3113b5f0b8c0,
        0xf8f41dbd289a147c,
        0x5d9e98bf9292dc29,
        0x3617de4a96262c6f,
    ],
    "P-384（secp384r1）ECDH 命名空间。",
    crate::Approval::Approved
);

// SM2（curveSM2，RFC 8998 §3.2.1 / GB/T 32918.5，M9.3，gm feature）：
// 非批准。a = p − 3（−3 mod p），上方 a=−3 公式直接适用；cofactor
// h = 1。RFC 8998 §3.4 的密钥交换就是本模块的普通 ECDHE（共享秘密
// 取 x 坐标）——**不是** GB/T 32918.3 的 SM2 密钥交换协议。
#[cfg(feature = "gm")]
sw_curve!(
    sm2,
    FpSm2,
    FpSm2Scalar,
    256,
    [
        0xddbcbd414d940e93,
        0xf39789f515ab8f92,
        0x4d5a9e4bcf6509a7,
        0x28e9fa9e9d9f5e34,
    ],
    [
        0x715a4589334c74c7,
        0x8fe30bbff2660be1,
        0x5f9904466a39c994,
        0x32c4ae2c1f198119,
    ],
    [
        0x02df32e52139f0a0,
        0xd0a9877cc62a4740,
        0x59bdcee36b692153,
        0xbc3736a2f4f6779c,
    ],
    "SM2（curveSM2）ECDH 命名空间（RFC 8998，非批准）。",
    crate::Approval::NonApproved
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p256_generator_on_curve_and_order() {
        let gx = p256::gx();
        let gy = p256::gy();
        let b = p256::curve_b();
        let lhs = gy.square();
        let x3 = gx.square().mul(&gx);
        let rhs = x3.sub(&gx.add(&gx).add(&gx)).add(&b);
        assert_eq!(lhs, rhs, "G must be on P-256");

        let p = p256::mul_point_pub(&Fp256Scalar::P, &gx, &gy);
        assert!(p.is_infinity(), "n·G must be infinity");
    }

    #[test]
    fn p384_generator_on_curve_and_order() {
        let gx = p384::gx();
        let gy = p384::gy();
        let b = p384::curve_b();
        let lhs = gy.square();
        // 逐步锚值（独立计算）定位域运算
        assert_eq!(
            lhs.to_raw(),
            [
                0x526d1dda240d560e,
                0x08dff93308d2ee64,
                0xc2701ace3fc91bf7,
                0xbc27d9e01dd940b9,
                0xe1d86567d28802d3,
                0xdda3f84d36cf26f1,
            ],
            "gy^2"
        );
        let x3 = gx.square().mul(&gx);
        let x3_m = x3;
        assert_eq!(
            x3_m.to_raw(),
            [
                0xd6e46f93a7834b46,
                0x419296c0bca3990b,
                0xcd41d7e076b21347,
                0xee61ef98c24ed270,
                0xf55fb558c7f1de17,
                0x2a0a270d90314eb3,
            ],
            "x^3"
        );
        let rhs = x3_m.sub(&gx.add(&gx).add(&gx)).add(&b);
        assert_eq!(
            rhs.to_raw(),
            [
                0x526d1dda240d560e,
                0x08dff93308d2ee64,
                0xc2701ace3fc91bf7,
                0xbc27d9e01dd940b9,
                0xe1d86567d28802d3,
                0xdda3f84d36cf26f1,
            ],
            "rhs"
        );
        assert_eq!(lhs, rhs, "G must be on P-384");

        let p = p384::mul_point_pub(&Fp384Scalar::P, &gx, &gy);
        assert!(p.is_infinity(), "n·G must be infinity");
    }

    #[test]
    fn p256_scalar_mult_anchored() {
        // k·G 锚值（x/y 坐标）由独立实现交叉核对。
        let cases: [(u64, [u64; 4], [u64; 4]); 4] = [
            (
                2,
                [
                    0xa60b48fc47669978,
                    0xc08969e277f21b35,
                    0x8a52380304b51ac3,
                    0x7cf27b188d034f7e,
                ],
                [
                    0x9e04b79d227873d1,
                    0xba7dade63ce98229,
                    0x293d9ac69f7430db,
                    0x7775510db8ed040,
                ],
            ),
            (
                3,
                [
                    0xfb41661bc6e7fd6c,
                    0xe6c6b721efada985,
                    0xc8f7ef951d4bf165,
                    0x5ecbe4d1a6330a44,
                ],
                [
                    0x9a79b127a27d5032,
                    0xd82ab036384fb83d,
                    0x374b06ce1a64a2ec,
                    0x8734640c4998ff7e,
                ],
            ),
            (
                5,
                [
                    0x21554a0dc3d033ed,
                    0xef8c82fd1f5be524,
                    0xd784c85608668fdf,
                    0x51590b7a515140d2,
                ],
                [
                    0xd1d0bb44fda16da4,
                    0x0d012f00d4d80888,
                    0x8ae1bf36bf8a7926,
                    0xe0c17da8904a727d,
                ],
            ),
            (
                12345,
                [
                    0xf9f921e9f9dad812,
                    0xb2f733945b649cc9,
                    0x669187e18b3a9122,
                    0x26efcebd0ee9e34a,
                ],
                [
                    0xbf4070745872d0e6,
                    0xe7055205744b6f31,
                    0xd150c67704dd25a,
                    0x90238bde9cc7bb33,
                ],
            ),
        ];
        let gx = p256::gx();
        let gy = p256::gy();
        for (k, x_exp, y_exp) in cases {
            let p = p256::mul_point_pub(&[k, 0, 0, 0], &gx, &gy);
            assert!(!p.is_infinity(), "{k}G infinity");
            let (x, y) = p256::to_affine_pub(&p);
            assert_eq!(x.to_raw(), x_exp, "{k}G x");
            assert_eq!(y.to_raw(), y_exp, "{k}G y");
        }
    }

    /// k ≥ n 的标量乘正确性（历史缺陷回归）：`mul_point_pub` 现在入口
    /// 做 k mod n 规范化——k ≥ n 时中间前缀 k' = (n+1)/2 使 madd 落入
    /// h=0 ∧ r=0 退化（2k'·Q = Q，公式给出无穷远而真值为 2Q），曾污染
    /// r0（k = n+2 时错误返回无穷远）。规范化后 k·Q 对任意 k 正确；
    /// 本测试断言 (n+2)·G = 2G（锚值与上方 k·G 表中 k=2 一致，来源
    /// 独立实现交叉核对）。
    ///
    /// 注：M9.3 起 `ladder` 的等点退化已完备化（`add_or_copy` 显式
    /// 返回 2Q）——盲化路径对小标量也正确（旧"~2⁻²⁵⁶ 不可达"论证
    /// 仅对均匀随机标量成立，d=2 时 r 奇即触发，实测 ~50%）；
    /// 详见 ROADMAP M9.3 出口条件 5 与 `sm2_blind_probe` 回归。
    #[test]
    fn p256_mul_point_pub_scalar_ge_n_reduced_mod_n() {
        // n + 2（n = P-256 群阶）
        let k = [
            0xf3b9cac2fc632553u64,
            0xbce6faada7179e84,
            0xffffffffffffffff,
            0xffffffff00000000,
        ];
        let p = p256::mul_point_pub(&k, &p256::gx(), &p256::gy());
        // (n+2)·G ≡ 2·G (mod n)——修复前此断言因例外路径失败（返回无穷远）
        assert!(!p.is_infinity(), "(n+2)G must not be infinity");
        let (x, y) = p256::to_affine_pub(&p);
        assert_eq!(
            x.to_raw(),
            [
                0xa60b48fc47669978,
                0xc08969e277f21b35,
                0x8a52380304b51ac3,
                0x7cf27b188d034f7e
            ],
            "(n+2)G x must equal 2G x"
        );
        assert_eq!(
            y.to_raw(),
            [
                0x9e04b79d227873d1,
                0xba7dade63ce98229,
                0x293d9ac69f7430db,
                0x7775510db8ed040
            ],
            "(n+2)G y must equal 2G y"
        );
    }

    // SM2（M9.3，gm）：锚值由独立 Python 实现交叉核对
    //（tools/gen_sm2_vectors.py 同源算法；参数 RFC 8998 §3.2.1 +
    // GB/T 32918.5 双重核对）。
    #[cfg(feature = "gm")]
    #[test]
    fn sm2_generator_on_curve_and_order() {
        let gx = sm2::gx();
        let gy = sm2::gy();
        let b = sm2::curve_b();
        let lhs = gy.square();
        let x3 = gx.square().mul(&gx);
        let rhs = x3.sub(&gx.add(&gx).add(&gx)).add(&b);
        assert_eq!(lhs, rhs, "G must be on curveSM2");

        let p = sm2::mul_point_pub(&FpSm2Scalar::P, &gx, &gy);
        assert!(p.is_infinity(), "n·G must be infinity");
    }

    #[cfg(feature = "gm")]
    #[test]
    fn sm2_scalar_mult_anchored() {
        let cases: [(u64, [u64; 4], [u64; 4]); 4] = [
            (
                2,
                [
                    0x495c2e1da3f2bd52,
                    0x9c0dfa08c08a7331,
                    0xd58ef57fa73ba4d,
                    0x56cefd60d7c87c00,
                ],
                [
                    0x6f780d3a970a23c3,
                    0x6de84c182f6c8e71,
                    0x68535ce0f8eaf1bd,
                    0x31b7e7e6cc8189f6,
                ],
            ),
            (
                3,
                [
                    0xe26918f1d0509ebf,
                    0xa13f6bd945302244,
                    0xbe2daa8cdb41e24c,
                    0xa97f7cd4b3c993b4,
                ],
                [
                    0xaaacdd037458f6e6,
                    0x7c400ee5cd045292,
                    0xccc5cec08a72150f,
                    0x530b5dd88c688ef5,
                ],
            ),
            (
                5,
                [
                    0xa575da57cc372a9e,
                    0x344a417b7fce19db,
                    0x040e008fdd5eb77a,
                    0xc749061668652e26,
                ],
                [
                    0xa6976eff5fbe6480,
                    0x5006206eb579ff7d,
                    0x4504c622b51cf38f,
                    0xf2df5db2d144e945,
                ],
            ),
            (
                12345,
                [
                    0xa0f4d790645a8741,
                    0xfd1db186fba1ebc0,
                    0xade377d29d2e6d31,
                    0x559ed850b19d627d,
                ],
                [
                    0xa82bb99b6841b06d,
                    0xa363670a7d993b3c,
                    0x04007fac427b7910,
                    0x7e3918ff4645ae2c,
                ],
            ),
        ];
        let gx = sm2::gx();
        let gy = sm2::gy();
        for (k, x_exp, y_exp) in cases {
            let p = sm2::mul_point_pub(&[k, 0, 0, 0], &gx, &gy);
            assert!(!p.is_infinity(), "{k}G infinity");
            let (x, y) = sm2::to_affine_pub(&p);
            assert_eq!(x.to_raw(), x_exp, "{k}G x");
            assert_eq!(y.to_raw(), y_exp, "{k}G y");
        }
    }

    /// k ≥ n 规范化回归（P-256 同款历史缺陷面）：(n+2)·G = 2G。
    #[cfg(feature = "gm")]
    #[test]
    fn sm2_mul_point_pub_scalar_ge_n_reduced_mod_n() {
        // n + 2（n = curveSM2 群阶）
        let k = [
            0x53bbf40939d54125u64,
            0x7203df6b21c6052b,
            0xffffffffffffffff,
            0xfffffffeffffffff,
        ];
        let p = sm2::mul_point_pub(&k, &sm2::gx(), &sm2::gy());
        assert!(!p.is_infinity(), "(n+2)G must not be infinity");
        let (x, y) = sm2::to_affine_pub(&p);
        assert_eq!(
            x.to_raw(),
            [
                0x495c2e1da3f2bd52,
                0x9c0dfa08c08a7331,
                0xd58ef57fa73ba4d,
                0x56cefd60d7c87c00
            ],
            "(n+2)G x must equal 2G x"
        );
        assert_eq!(
            y.to_raw(),
            [
                0x6f780d3a970a23c3,
                0x6de84c182f6c8e71,
                0x68535ce0f8eaf1bd,
                0x31b7e7e6cc8189f6
            ],
            "(n+2)G y must equal 2G y"
        );
    }

    /// M9.3 等点完备化回归：**小标量**经盲化路径（`public_key`）
    /// 必须与 `mul_point_pub` 锚值一致。旧 madd 等点退化在 d=2 时
    /// 失败率 ~50%（r 奇 → d′ = r·n + 2 的 j=1 前缀 ≡ (n+1)/2 mod n）；
    /// 均匀随机标量概率 ~2⁻²⁵⁶ 故既有向量未暴露。每标量 20 次独立
    /// 盲化抽样，修复前必然命中。
    #[test]
    fn p256_small_scalar_blind_path_regression() {
        for k in [1u64, 2, 3, 5, 12345] {
            let expect = p256::mul_point_pub(&[k, 0, 0, 0], &p256::gx(), &p256::gy());
            let (ex, ey) = p256::to_affine_pub(&expect);
            let mut eb = [0u8; 65];
            eb[0] = 0x04;
            eb[1..33].copy_from_slice(&ex.to_bytes_be());
            eb[33..].copy_from_slice(&ey.to_bytes_be());
            for i in 0..20 {
                let sk = p256::SecretKey::from_seed({
                    let mut b = [0u8; 32];
                    b[24..32].copy_from_slice(&k.to_be_bytes());
                    b
                });
                assert_eq!(sk.public_key().unwrap(), eb, "k={k} iter={i}");
            }
        }
    }

    #[cfg(feature = "gm")]
    #[test]
    fn sm2_small_scalar_blind_path_regression() {
        for k in [1u64, 2, 3, 5, 12345] {
            let expect = sm2::mul_point_pub(&[k, 0, 0, 0], &sm2::gx(), &sm2::gy());
            let (ex, ey) = sm2::to_affine_pub(&expect);
            let mut eb = [0u8; 65];
            eb[0] = 0x04;
            eb[1..33].copy_from_slice(&ex.to_bytes_be());
            eb[33..].copy_from_slice(&ey.to_bytes_be());
            for i in 0..20 {
                let sk = sm2::SecretKey::from_seed({
                    let mut b = [0u8; 32];
                    b[24..32].copy_from_slice(&k.to_be_bytes());
                    b
                });
                assert_eq!(sk.public_key().unwrap(), eb, "k={k} iter={i}");
            }
        }
    }
}
